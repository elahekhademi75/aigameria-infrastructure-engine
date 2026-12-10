//! Subscription registry. The engine records what an organization subscribes to and keeps the
//! record in step with approved changes. It does not move money and does not call provider billing
//! APIs. A cancellation is approval-gated, and the operator completes it at the provider.

use serde::Serialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;

use crate::{
    db::{audit, new_id, now},
    error::{ApiError, ApiResult},
    tasks::Outcome,
};

pub const MAX_MONTHLY_CENTS: i64 = 100_000_000;

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct SubscriptionView {
    pub id: String,
    pub provider: String,
    pub plan: String,
    pub monthly_cents: i64,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub async fn create(
    pool: &SqlitePool,
    org_id: &str,
    created_by: &str,
    provider: &str,
    plan: &str,
    monthly_cents: i64,
) -> ApiResult<String> {
    let provider = provider.trim();
    let plan = plan.trim();
    let provider_ok = !provider.is_empty()
        && provider.len() <= 64
        && provider
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !provider_ok {
        return Err(ApiError::BadRequest(
            "provider must be 1-64 letters, digits, '-', '_' or '.'".into(),
        ));
    }
    if plan.is_empty() || plan.chars().count() > 100 {
        return Err(ApiError::BadRequest("plan must be 1-100 characters".into()));
    }
    if !(0..=MAX_MONTHLY_CENTS).contains(&monthly_cents) {
        return Err(ApiError::BadRequest("monthly_cents is out of range".into()));
    }
    let id = new_id();
    let at = now();
    sqlx::query(
        "INSERT INTO subscriptions (id, org_id, provider, plan, monthly_cents, status, created_by, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)",
    )
    .bind(&id)
    .bind(org_id)
    .bind(provider)
    .bind(plan)
    .bind(monthly_cents)
    .bind(created_by)
    .bind(at)
    .bind(at)
    .execute(pool)
    .await?;
    audit(
        pool,
        Some(org_id),
        Some(created_by),
        "subscription.create",
        &id,
    )
    .await?;
    Ok(id)
}

pub async fn list(pool: &SqlitePool, org_id: &str) -> ApiResult<Vec<SubscriptionView>> {
    Ok(sqlx::query_as::<_, SubscriptionView>(
        "SELECT id, provider, plan, monthly_cents, status, created_at, updated_at FROM subscriptions \
         WHERE org_id = ? ORDER BY created_at, id",
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?)
}

/// Applies an approved cancellation to the registry. The provider-side cancellation is a manual
/// step, so the result says so.
pub async fn execute_change(pool: &SqlitePool, org_id: &str, input: &Value) -> Outcome {
    let subscription_id = input["subscription_id"].as_str().unwrap_or_default();
    let result = sqlx::query(
        "UPDATE subscriptions SET status = 'cancelled', updated_at = ? \
         WHERE id = ? AND org_id = ? AND status = 'active'",
    )
    .bind(now())
    .bind(subscription_id)
    .bind(org_id)
    .execute(pool)
    .await;
    match result {
        Ok(done) if done.rows_affected() == 1 => Outcome::Succeeded(json!({
            "subscription_id": subscription_id,
            "status": "cancelled",
            "provider_action_required": true,
        })),
        Ok(_) => Outcome::Failed("subscription is no longer active".into()),
        Err(_) => Outcome::Retry("database unavailable".into()),
    }
}
