//! Outbound email through Postmark's Email API (`POST /email`, authenticated with the
//! `X-Postmark-Server-Token` header; see https://postmarkapp.com/developer/api/email-api).
//! Sending is reached only through an approved `email.send` task. The sender address and the
//! server token come from operator configuration, never from task input.

use reqwest::{header::ACCEPT, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    db::{audit, new_id, now},
    error::{ApiError, ApiResult},
    identity::normalize_email,
    tasks::Outcome,
    AppState,
};

pub const MAX_SUBJECT_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 10_000;

fn text_field(input: &Value, name: &str, max_chars: usize) -> ApiResult<String> {
    let value = input
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if value.is_empty() || value.chars().count() > max_chars {
        return Err(ApiError::BadRequest(format!(
            "input.{name} must be 1-{max_chars} characters"
        )));
    }
    Ok(value.to_string())
}

/// Checks an `email.send` request: one recipient, a single-line subject and a text body.
/// Sender, custom headers and attachments are not accepted from task input.
pub fn validate_message(input: &Value) -> ApiResult<()> {
    let to = text_field(input, "to", 254)?;
    if to.contains(',') || to.contains(';') {
        return Err(ApiError::BadRequest(
            "input.to must be a single address".into(),
        ));
    }
    normalize_email(&to)?;
    let subject = text_field(input, "subject", MAX_SUBJECT_CHARS)?;
    if subject.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "input.subject must be a single line".into(),
        ));
    }
    text_field(input, "text_body", MAX_BODY_CHARS)?;
    Ok(())
}

#[derive(Deserialize)]
struct PostmarkReply {
    #[serde(rename = "MessageID")]
    message_id: Option<String>,
    #[serde(rename = "ErrorCode")]
    error_code: i64,
}

/// Sends the message of an approved task. A task that already sent is not sent again, so a
/// retry after a crash does not duplicate the email.
pub async fn execute(state: &AppState, org_id: &str, task_id: &str, input: &Value) -> Outcome {
    let (Some(token), Some(from)) = (
        state.config.email_api_token.as_deref(),
        state.config.email_from.as_deref(),
    ) else {
        return Outcome::Failed("email sending is not configured on this server".into());
    };
    let already: Result<Option<String>, sqlx::Error> =
        sqlx::query_scalar("SELECT id FROM email_messages WHERE task_id = ?")
            .bind(task_id)
            .fetch_optional(&state.pool)
            .await;
    match already {
        Ok(Some(_)) => return Outcome::Succeeded(json!({ "already_sent": true })),
        Ok(None) => {}
        Err(_) => return Outcome::Retry("database unavailable".into()),
    }

    let to = input["to"].as_str().unwrap_or_default();
    let subject = input["subject"].as_str().unwrap_or_default();
    let body = json!({
        "From": from,
        "To": to,
        "Subject": subject,
        "TextBody": input["text_body"],
        "MessageStream": "outbound",
    });
    let response = match state
        .http
        .post(&state.config.email_api_url)
        .header("X-Postmark-Server-Token", token)
        .header(ACCEPT, "application/json")
        .json(&body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return Outcome::Retry("email provider unreachable".into()),
    };
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Outcome::Failed("email provider rejected the server token".into());
    }
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        return Outcome::Retry(format!("email provider returned HTTP {}", status.as_u16()));
    }
    let Some(reply) = response.json::<PostmarkReply>().await.ok() else {
        return Outcome::Failed(format!(
            "email provider returned HTTP {} without a usable reply",
            status.as_u16()
        ));
    };
    if !status.is_success() || reply.error_code != 0 {
        return Outcome::Failed(format!(
            "email provider refused the message (code {})",
            reply.error_code
        ));
    }
    let Some(message_id) = reply.message_id else {
        return Outcome::Failed("email provider reply had no message id".into());
    };

    // The message has been accepted by the provider; a failure to record it is logged, not retried.
    let recorded = sqlx::query(
        "INSERT INTO email_messages (id, org_id, task_id, to_address, subject, status, provider_message_id, created_at) \
         VALUES (?, ?, ?, ?, ?, 'sent', ?, ?)",
    )
    .bind(new_id())
    .bind(org_id)
    .bind(task_id)
    .bind(to)
    .bind(subject)
    .bind(&message_id)
    .bind(now())
    .execute(&state.pool)
    .await;
    if let Err(error) = recorded {
        tracing::error!(%error, task_id, "email accepted by provider but not recorded");
    }
    if let Err(error) = audit(&state.pool, Some(org_id), None, "email.sent", task_id).await {
        tracing::error!(?error, task_id, "email sent but audit write failed");
    }
    Outcome::Succeeded(json!({ "message_id": message_id }))
}
