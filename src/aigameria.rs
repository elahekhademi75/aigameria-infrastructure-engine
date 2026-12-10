//! AIGAMERIA Backend v2 integration.
//!
//! Inbound: AIGAMERIA posts task events to `POST /v1/integrations/aigameria/events` with
//!   X-AIGAMERIA-Timestamp: unix seconds
//!   X-AIGAMERIA-Signature: sha256=<hex HMAC-SHA256(secret, "<timestamp>.<raw body>")>
//! Requests whose timestamp is more than 300 seconds from the server clock are refused, and each
//! event id is applied at most once (idempotency key `aigameria:<event_id>`).
//!
//! Tenancy: an external tenant maps to exactly one organization (`aigameria_links`). Events for an
//! unlinked tenant are refused. Tasks from AIGAMERIA are attributed to the user who linked the tenant.

use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use sqlx::error::DatabaseError as _;

use crate::{
    db::now,
    error::{ApiError, ApiResult},
    tasks::{self, Enqueued},
    tenancy::Actor,
    AppState,
};

pub const MAX_SKEW_SECS: i64 = 300;
const SIGNATURE_PREFIX: &str = "sha256=";

fn mac(secret: &[u8], timestamp: i64, body: &[u8]) -> Hmac<Sha256> {
    // HMAC accepts keys of any length, so construction cannot fail.
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    mac
}

/// Produces the signature header value. Used by AIGAMERIA's sender and by tests.
pub fn sign(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    format!(
        "{SIGNATURE_PREFIX}{}",
        hex::encode(mac(secret, timestamp, body).finalize().into_bytes())
    )
}

/// Verifies timestamp freshness and the signature (constant-time comparison).
pub fn verify(
    secret: &[u8],
    timestamp_header: &str,
    signature_header: &str,
    body: &[u8],
    now: i64,
) -> bool {
    let Ok(timestamp) = timestamp_header.parse::<i64>() else {
        return false;
    };
    if (now - timestamp).abs() > MAX_SKEW_SECS {
        return false;
    }
    let Some(encoded) = signature_header.strip_prefix(SIGNATURE_PREFIX) else {
        return false;
    };
    let Ok(expected) = hex::decode(encoded) else {
        return false;
    };
    mac(secret, timestamp, body).verify_slice(&expected).is_ok()
}

#[derive(Deserialize)]
struct EventIn {
    event_id: String,
    tenant_id: String,
    kind: String,
    input: Value,
}

/// Handles one signed event: verifies it, maps the tenant to its organization and enqueues the task.
pub async fn ingest(
    state: &AppState,
    timestamp: &str,
    signature: &str,
    body: &[u8],
) -> ApiResult<Enqueued> {
    let secret = state
        .config
        .aigameria_webhook_secret
        .as_deref()
        .ok_or_else(|| ApiError::Unavailable("AIGAMERIA integration is not configured".into()))?;
    if !verify(secret, timestamp, signature, body, now()) {
        return Err(ApiError::Unauthorized);
    }
    let event: EventIn = serde_json::from_slice(body)
        .map_err(|_| ApiError::BadRequest("event body is not valid".into()))?;
    if event.event_id.is_empty() || event.event_id.chars().count() > 100 {
        return Err(ApiError::BadRequest(
            "event_id must be 1-100 characters".into(),
        ));
    }
    let link: Option<(String, String)> = sqlx::query_as(
        "SELECT org_id, linked_by FROM aigameria_links WHERE external_tenant_id = ?",
    )
    .bind(&event.tenant_id)
    .fetch_optional(&state.pool)
    .await?;
    let (org_id, linked_by) = link.ok_or(ApiError::NotFound)?;
    tasks::enqueue(
        state,
        &org_id,
        &linked_by,
        "aigameria",
        &event.kind,
        event.input,
        Some(format!("aigameria:{}", event.event_id)),
    )
    .await
}

/// Links an organization to one AIGAMERIA tenant. Owners only.
pub async fn link(state: &AppState, actor: &Actor, external_tenant_id: &str) -> ApiResult<()> {
    if !actor.is_owner() {
        return Err(ApiError::Forbidden);
    }
    let external = external_tenant_id.trim();
    let valid = !external.is_empty()
        && external.len() <= 128
        && external
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if !valid {
        return Err(ApiError::BadRequest(
            "external_tenant_id must be 1-128 letters, digits, '-' or '_'".into(),
        ));
    }
    let inserted = sqlx::query(
        "INSERT INTO aigameria_links (org_id, external_tenant_id, linked_by, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&actor.org_id)
    .bind(external)
    .bind(&actor.user_id)
    .bind(now())
    .execute(&state.pool)
    .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
            return Err(ApiError::Conflict(
                "organization or tenant is already linked".into(),
            ));
        }
        Err(other) => return Err(other.into()),
    }
    crate::db::audit(
        &state.pool,
        Some(actor.org_id.as_str()),
        Some(actor.user_id.as_str()),
        "aigameria.link",
        external,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn signature_round_trip() {
        let body = br#"{"event_id":"e1"}"#;
        let signature = sign(SECRET, 1_700_000_000, body);
        assert!(verify(
            SECRET,
            "1700000000",
            &signature,
            body,
            1_700_000_100
        ));
    }

    #[test]
    fn tampered_body_fails() {
        let signature = sign(SECRET, 1_700_000_000, b"original");
        assert!(!verify(
            SECRET,
            "1700000000",
            &signature,
            b"changed",
            1_700_000_000
        ));
    }

    #[test]
    fn wrong_secret_fails() {
        let signature = sign(b"another-secret-of-sufficient-length", 1_700_000_000, b"x");
        assert!(!verify(
            SECRET,
            "1700000000",
            &signature,
            b"x",
            1_700_000_000
        ));
    }

    #[test]
    fn stale_timestamp_fails() {
        let signature = sign(SECRET, 1_700_000_000, b"x");
        assert!(!verify(
            SECRET,
            "1700000000",
            &signature,
            b"x",
            1_700_000_000 + MAX_SKEW_SECS + 1
        ));
    }

    #[test]
    fn malformed_headers_fail() {
        assert!(!verify(SECRET, "soon", "sha256=00", b"x", 0));
        assert!(!verify(SECRET, "0", "md5=00", b"x", 0));
        assert!(!verify(SECRET, "0", "sha256=zz", b"x", 0));
    }
}
