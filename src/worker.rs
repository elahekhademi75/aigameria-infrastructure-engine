//! Background worker. Each tick first returns expired leases to the queue, then claims at most one
//! runnable task, executes it and records the outcome. Work is idempotent: a task's side effect
//! is recorded in the same database, and email sends check for an existing record first.

use std::time::Duration;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{
    browser,
    db::new_id,
    email,
    error::ApiResult,
    providers::{self, ProviderError},
    subscriptions,
    tasks::{self, Claimed, Outcome},
    vault::{self, OpenedCredential},
    AppState,
};

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const DEFAULT_MAX_TOKENS: u32 = 512;

pub async fn run(state: AppState) {
    let owner = format!("worker-{}", new_id());
    tracing::info!(%owner, "worker started");
    loop {
        match tick(&state, &owner).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => tracing::error!(?error, "worker tick failed"),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Runs one unit of work. Returns true when a task was processed.
pub async fn tick(state: &AppState, owner: &str) -> ApiResult<bool> {
    tasks::recover_expired(&state.pool).await?;
    let Some(task) = tasks::claim_next(&state.pool, owner).await? else {
        return Ok(false);
    };
    let outcome = execute(state, &task).await;
    tasks::finish(&state.pool, &task, owner, outcome).await?;
    Ok(true)
}

async fn execute(state: &AppState, task: &Claimed) -> Outcome {
    let input: Value = match serde_json::from_str(&task.input_json) {
        Ok(value) => value,
        Err(_) => return Outcome::Failed("stored task input is not valid JSON".into()),
    };
    match task.kind.as_str() {
        "ai.complete" => ai_complete(state, &task.org_id, &input).await,
        "email.send" => email::execute(state, &task.org_id, &task.id, &input).await,
        "browser.run" => browser::execute(state, &task.id, &input).await,
        "account.provision" => Outcome::HumanRequired(
            "provider account creation must be completed by a person; the request is recorded"
                .into(),
        ),
        "subscription.change" => {
            subscriptions::execute_change(&state.pool, &task.org_id, &input).await
        }
        _ => Outcome::Failed("unknown task kind".into()),
    }
}

async fn ai_complete(state: &AppState, org_id: &str, input: &Value) -> Outcome {
    let Some(credential_id) = input["credential_id"].as_str() else {
        return Outcome::Failed("input.credential_id is missing".into());
    };
    let model = input["model"].as_str().unwrap_or_default();
    let prompt = input["prompt"].as_str().unwrap_or_default();
    let max_tokens = input["max_tokens"]
        .as_u64()
        .map_or(DEFAULT_MAX_TOKENS, |requested| {
            requested.min(u64::from(providers::MAX_OUTPUT_TOKENS)) as u32
        });

    let opened = match vault::open_secret(state, org_id, credential_id).await {
        Ok(Some(opened)) => opened,
        Ok(None) => return Outcome::Failed("credential is missing or revoked".into()),
        Err(_) => return Outcome::Failed("credential could not be opened".into()),
    };
    let OpenedCredential {
        provider,
        auth_type,
        secret,
    } = opened;
    let key: Zeroizing<Vec<u8>> = if auth_type == "oauth" {
        let token = serde_json::from_slice::<Value>(&secret)
            .ok()
            .and_then(|value| value["access_token"].as_str().map(str::to_string));
        match token {
            Some(token) => Zeroizing::new(token.into_bytes()),
            None => return Outcome::Failed("stored OAuth token is unusable".into()),
        }
    } else {
        secret
    };

    match providers::complete(state, &provider, &key, model, prompt, max_tokens).await {
        Ok(text) => Outcome::Succeeded(json!({
            "provider": provider,
            "model": model,
            "text": text,
        })),
        Err(ProviderError::Rejected) => Outcome::Failed("provider rejected the credential".into()),
        Err(ProviderError::Unavailable(message)) => Outcome::Retry(message),
        Err(ProviderError::Unexpected(message)) => Outcome::Failed(message),
    }
}
