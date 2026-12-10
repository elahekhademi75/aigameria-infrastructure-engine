//! Persistent agent tasks: validation, approval gates, idempotent enqueue and lease-based claiming.
//!
//! Lifecycle: `waiting_approval` (sensitive kinds) -> `queued` -> `running` -> `succeeded` |
//! `failed` | `human_required`, and `rejected` if a human declines. A failed attempt that is
//! transient goes back to `queued` with exponential backoff until `max_attempts` is used.

use serde::Serialize;
use serde_json::Value;
use sqlx::SqlitePool;

use crate::{
    browser,
    db::{audit, new_id, now},
    email,
    error::{ApiError, ApiResult},
    providers,
    tenancy::Actor,
    vault, AppState,
};

pub const MAX_INPUT_BYTES: usize = 64 * 1024;
pub const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;
pub const LEASE_SECS: i64 = 300;
const LIST_LIMIT: i64 = 200;
const TASK_COLUMNS: &str = "id, org_id, kind, status, requested_by, requester_kind, approved_by, \
     attempts, max_attempts, last_error, result_json, created_at, updated_at";

pub const TASK_KINDS: &[&str] = &[
    "ai.complete",
    "email.send",
    "browser.run",
    "account.provision",
    "subscription.change",
];

/// Sensitive kinds never run until a human admin other than the requester approves them.
pub fn requires_approval(kind: &str) -> bool {
    matches!(
        kind,
        "email.send" | "browser.run" | "account.provision" | "subscription.change"
    )
}

/// Retry delay after the given (1-based) attempt: 30 s, doubling, capped at one hour.
pub fn backoff_secs(attempts: i64) -> i64 {
    let exponent = (attempts.clamp(1, 12) - 1) as u32;
    (30i64 << exponent).min(3600)
}

#[derive(Debug, Serialize, sqlx::FromRow)]
struct TaskRow {
    id: String,
    org_id: String,
    kind: String,
    status: String,
    requested_by: String,
    requester_kind: String,
    approved_by: Option<String>,
    attempts: i64,
    max_attempts: i64,
    last_error: Option<String>,
    result_json: Option<String>,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct TaskView {
    pub id: String,
    pub org_id: String,
    pub kind: String,
    pub status: String,
    pub requested_by: String,
    pub requester_kind: String,
    pub approved_by: Option<String>,
    pub attempts: i64,
    pub max_attempts: i64,
    pub last_error: Option<String>,
    pub result: Option<Value>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<TaskRow> for TaskView {
    fn from(row: TaskRow) -> Self {
        let result = row
            .result_json
            .as_deref()
            .and_then(|text| serde_json::from_str(text).ok());
        Self {
            id: row.id,
            org_id: row.org_id,
            kind: row.kind,
            status: row.status,
            requested_by: row.requested_by,
            requester_kind: row.requester_kind,
            approved_by: row.approved_by,
            attempts: row.attempts,
            max_attempts: row.max_attempts,
            last_error: row.last_error,
            result,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

pub struct Enqueued {
    pub id: String,
    pub status: String,
    pub created: bool,
}

fn str_field(input: &Value, name: &str) -> ApiResult<String> {
    input
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| ApiError::BadRequest(format!("input.{name} is required")))
}

/// Per-kind input checks. Runs at enqueue time so bad requests fail fast, not in the worker.
async fn validate_input(
    state: &AppState,
    org_id: &str,
    kind: &str,
    input: &Value,
) -> ApiResult<()> {
    match kind {
        "ai.complete" => {
            let credential_id = str_field(input, "credential_id")?;
            vault::ensure_live(&state.pool, org_id, &credential_id).await?;
            let model = str_field(input, "model")?;
            let model_ok = model.len() <= 100
                && model
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._:/".contains(c));
            if !model_ok {
                return Err(ApiError::BadRequest(
                    "input.model is not a valid model id".into(),
                ));
            }
            let prompt = str_field(input, "prompt")?;
            if prompt.chars().count() > providers::MAX_PROMPT_CHARS {
                return Err(ApiError::BadRequest("input.prompt is too long".into()));
            }
            Ok(())
        }
        "email.send" => email::validate_message(input),
        "browser.run" => browser::validate_request(input, &state.config),
        "account.provision" => {
            let provider = str_field(input, "provider")?;
            if providers::find(&provider).is_none() {
                return Err(ApiError::BadRequest("input.provider is not known".into()));
            }
            Ok(())
        }
        "subscription.change" => {
            let subscription_id = str_field(input, "subscription_id")?;
            let action = str_field(input, "action")?;
            if action != "cancel" {
                return Err(ApiError::BadRequest("input.action must be cancel".into()));
            }
            let found: Option<String> = sqlx::query_scalar(
                "SELECT id FROM subscriptions WHERE id = ? AND org_id = ? AND status = 'active'",
            )
            .bind(&subscription_id)
            .bind(org_id)
            .fetch_optional(&state.pool)
            .await?;
            found.map(|_| ()).ok_or(ApiError::NotFound)
        }
        _ => Err(ApiError::BadRequest("unknown task kind".into())),
    }
}

/// Creates a task. With an idempotency key, a repeated request returns the original task
/// (the payload of a repeat is not compared).
pub async fn enqueue(
    state: &AppState,
    org_id: &str,
    requested_by: &str,
    requester_kind: &str,
    kind: &str,
    input: Value,
    idempotency_key: Option<String>,
) -> ApiResult<Enqueued> {
    if !TASK_KINDS.contains(&kind) {
        return Err(ApiError::BadRequest("unknown task kind".into()));
    }
    if let Some(key) = &idempotency_key {
        if key.is_empty() || key.chars().count() > MAX_IDEMPOTENCY_KEY_CHARS {
            return Err(ApiError::BadRequest(
                "idempotency_key must be 1-128 characters".into(),
            ));
        }
    }
    let input_json = serde_json::to_string(&input)
        .map_err(|_| ApiError::BadRequest("input is not valid JSON".into()))?;
    if input_json.len() > MAX_INPUT_BYTES {
        return Err(ApiError::BadRequest("task input exceeds 64 KB".into()));
    }
    validate_input(state, org_id, kind, &input).await?;

    let id = new_id();
    let status = if requires_approval(kind) {
        "waiting_approval"
    } else {
        "queued"
    };
    let created_at = now();
    let inserted = sqlx::query(
        "INSERT INTO agent_tasks (id, org_id, kind, status, input_json, requested_by, requester_kind, \
         idempotency_key, next_run_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (org_id, idempotency_key) DO NOTHING",
    )
    .bind(&id)
    .bind(org_id)
    .bind(kind)
    .bind(status)
    .bind(&input_json)
    .bind(requested_by)
    .bind(requester_kind)
    .bind(idempotency_key.as_deref())
    .bind(created_at)
    .bind(created_at)
    .bind(created_at)
    .execute(&state.pool)
    .await?;
    if inserted.rows_affected() == 0 {
        let (existing_id, existing_status): (String, String) = sqlx::query_as(
            "SELECT id, status FROM agent_tasks WHERE org_id = ? AND idempotency_key = ?",
        )
        .bind(org_id)
        .bind(idempotency_key.as_deref())
        .fetch_one(&state.pool)
        .await?;
        return Ok(Enqueued {
            id: existing_id,
            status: existing_status,
            created: false,
        });
    }
    audit(
        &state.pool,
        Some(org_id),
        Some(requested_by),
        "task.enqueue",
        &format!("{id}:{kind}"),
    )
    .await?;
    Ok(Enqueued {
        id,
        status: status.to_string(),
        created: true,
    })
}

/// Approves or rejects a task that is waiting for approval. Humans with admin rights only,
/// and never the user who requested the task.
pub async fn decide(
    state: &AppState,
    actor: &Actor,
    task_id: &str,
    approve: bool,
) -> ApiResult<()> {
    if !actor.can_manage() {
        return Err(ApiError::Forbidden);
    }
    let requested_by: Option<String> =
        sqlx::query_scalar("SELECT requested_by FROM agent_tasks WHERE id = ? AND org_id = ?")
            .bind(task_id)
            .bind(&actor.org_id)
            .fetch_optional(&state.pool)
            .await?;
    let requested_by = requested_by.ok_or(ApiError::NotFound)?;
    if requested_by == actor.user_id {
        return Err(ApiError::Forbidden);
    }
    let updated_at = now();
    let result = if approve {
        sqlx::query(
            "UPDATE agent_tasks SET status = 'queued', approved_by = ?, next_run_at = ?, updated_at = ? \
             WHERE id = ? AND org_id = ? AND status = 'waiting_approval'",
        )
        .bind(&actor.user_id)
        .bind(updated_at)
        .bind(updated_at)
        .bind(task_id)
        .bind(&actor.org_id)
        .execute(&state.pool)
        .await?
    } else {
        sqlx::query(
            "UPDATE agent_tasks SET status = 'rejected', updated_at = ? \
             WHERE id = ? AND org_id = ? AND status = 'waiting_approval'",
        )
        .bind(updated_at)
        .bind(task_id)
        .bind(&actor.org_id)
        .execute(&state.pool)
        .await?
    };
    if result.rows_affected() == 0 {
        return Err(ApiError::Conflict(
            "task is not waiting for approval".into(),
        ));
    }
    let action = if approve {
        "task.approve"
    } else {
        "task.reject"
    };
    audit(
        &state.pool,
        Some(actor.org_id.as_str()),
        Some(actor.user_id.as_str()),
        action,
        task_id,
    )
    .await?;
    Ok(())
}

pub async fn list(pool: &SqlitePool, org_id: &str) -> ApiResult<Vec<TaskView>> {
    let sql = format!(
        "SELECT {TASK_COLUMNS} FROM agent_tasks WHERE org_id = ? ORDER BY created_at DESC, id LIMIT ?"
    );
    let rows: Vec<TaskRow> = sqlx::query_as(&sql)
        .bind(org_id)
        .bind(LIST_LIMIT)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(TaskView::from).collect())
}

pub async fn get(pool: &SqlitePool, org_id: &str, task_id: &str) -> ApiResult<TaskView> {
    let sql = format!("SELECT {TASK_COLUMNS} FROM agent_tasks WHERE id = ? AND org_id = ?");
    let row: TaskRow = sqlx::query_as(&sql)
        .bind(task_id)
        .bind(org_id)
        .fetch_optional(pool)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(TaskView::from(row))
}

/// A task leased to one worker.
#[derive(Debug, sqlx::FromRow)]
pub struct Claimed {
    pub id: String,
    pub org_id: String,
    pub kind: String,
    pub input_json: String,
    pub attempts: i64,
    pub max_attempts: i64,
}

/// Claims the oldest runnable task with one atomic statement.
pub async fn claim_next(pool: &SqlitePool, owner: &str) -> ApiResult<Option<Claimed>> {
    let now = now();
    let claimed: Option<Claimed> = sqlx::query_as(
        "UPDATE agent_tasks SET status = 'running', lease_owner = ?, lease_expires_at = ?, \
         attempts = attempts + 1, updated_at = ? \
         WHERE id = (SELECT id FROM agent_tasks WHERE status = 'queued' AND next_run_at <= ? \
                     ORDER BY next_run_at, created_at LIMIT 1) \
         RETURNING id, org_id, kind, input_json, attempts, max_attempts",
    )
    .bind(owner)
    .bind(now + LEASE_SECS)
    .bind(now)
    .bind(now)
    .fetch_optional(pool)
    .await?;
    Ok(claimed)
}

/// Returns tasks whose worker died (lease expired) to the queue, or fails them if out of attempts.
pub async fn recover_expired(pool: &SqlitePool) -> ApiResult<u64> {
    let now = now();
    let result = sqlx::query(
        "UPDATE agent_tasks SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END, \
         lease_owner = NULL, lease_expires_at = NULL, next_run_at = ?, \
         last_error = 'lease expired; task recovered', updated_at = ? \
         WHERE status = 'running' AND lease_expires_at < ?",
    )
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

pub enum Outcome {
    Succeeded(Value),
    /// Transient failure: retried with backoff until attempts are exhausted.
    Retry(String),
    Failed(String),
    /// A person has to act. Never retried.
    HumanRequired(String),
}

/// Records the outcome, only if this worker still holds the lease.
pub async fn finish(
    pool: &SqlitePool,
    task: &Claimed,
    owner: &str,
    outcome: Outcome,
) -> ApiResult<()> {
    let now = now();
    let (status, result, error, next_run_at) = match outcome {
        Outcome::Succeeded(value) => ("succeeded", Some(value.to_string()), None, now),
        Outcome::Failed(message) => ("failed", None, Some(message), now),
        Outcome::HumanRequired(message) => ("human_required", None, Some(message), now),
        Outcome::Retry(message) if task.attempts >= task.max_attempts => (
            "failed",
            None,
            Some(format!("{message}; attempts exhausted")),
            now,
        ),
        Outcome::Retry(message) => (
            "queued",
            None,
            Some(message),
            now + backoff_secs(task.attempts),
        ),
    };
    sqlx::query(
        "UPDATE agent_tasks SET status = ?, result_json = ?, last_error = ?, next_run_at = ?, \
         lease_owner = NULL, lease_expires_at = NULL, updated_at = ? WHERE id = ? AND lease_owner = ?",
    )
    .bind(status)
    .bind(result)
    .bind(error)
    .bind(next_run_at)
    .bind(now)
    .bind(&task.id)
    .bind(owner)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_kinds_need_approval() {
        assert!(requires_approval("email.send"));
        assert!(requires_approval("browser.run"));
        assert!(requires_approval("account.provision"));
        assert!(requires_approval("subscription.change"));
        assert!(!requires_approval("ai.complete"));
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff_secs(1), 30);
        assert_eq!(backoff_secs(2), 60);
        assert_eq!(backoff_secs(3), 120);
        assert_eq!(backoff_secs(50), 3600);
    }
}
