use std::sync::OnceLock;

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::http::{header::AUTHORIZATION, HeaderMap};
use base64::Engine as _;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::{error::DatabaseError as _, SqlitePool};

use crate::{
    db::{audit, new_id, now},
    error::{ApiError, ApiResult},
};

pub const HUMAN_SESSION_SECS: i64 = 24 * 3600;
pub const AGENT_TOKEN_MAX_DAYS: i64 = 30;
const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_CHARS: usize = 1024;

/// The caller behind a bearer token. Tenant roles are resolved per request in `tenancy`.
#[derive(Debug, Clone)]
pub struct Principal {
    pub user_id: String,
    pub is_agent: bool,
    /// Set for agent tokens: the only organization this token may touch.
    pub token_org_id: Option<String>,
}

impl Principal {
    pub fn require_human(&self) -> ApiResult<()> {
        if self.is_agent {
            Err(ApiError::Forbidden)
        } else {
            Ok(())
        }
    }

    pub fn kind_label(&self) -> &'static str {
        if self.is_agent {
            "agent"
        } else {
            "human"
        }
    }
}

pub fn normalize_email(raw: &str) -> ApiResult<String> {
    let email = raw.trim().to_ascii_lowercase();
    let valid = email.len() <= 254
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && local.len() <= 64
                && domain.contains('.')
                && !domain.contains('@')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.contains("..")
        });
    if valid {
        Ok(email)
    } else {
        Err(ApiError::BadRequest("invalid email address".into()))
    }
}

fn validate_password(password: &str) -> ApiResult<()> {
    let length = password.chars().count();
    if (MIN_PASSWORD_CHARS..=MAX_PASSWORD_CHARS).contains(&length) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(format!(
            "password must be {MIN_PASSWORD_CHARS}-{MAX_PASSWORD_CHARS} characters"
        )))
    }
}

pub fn hash_password(password: &str) -> ApiResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| ApiError::Internal(format!("password hashing: {e}")))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// A valid hash of a throwaway value, so unknown emails cost the same time as known ones.
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("timing-equaliser-not-a-password").unwrap_or_default())
}

pub fn new_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!(
        "{prefix}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// Tokens are stored only as SHA-256 digests.
pub fn token_digest(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()).as_slice())
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    user_id: String,
    kind: String,
    org_id: Option<String>,
    expires_at: i64,
    revoked: i64,
}

pub async fn authenticate(pool: &SqlitePool, headers: &HeaderMap) -> ApiResult<Principal> {
    let token = bearer_token(headers).ok_or(ApiError::Unauthorized)?;
    let row: SessionRow = sqlx::query_as(
        "SELECT user_id, kind, org_id, expires_at, revoked FROM sessions WHERE id = ?",
    )
    .bind(token_digest(token))
    .fetch_optional(pool)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    if row.revoked != 0 || row.expires_at <= now() {
        return Err(ApiError::Unauthorized);
    }
    Ok(Principal {
        user_id: row.user_id,
        is_agent: row.kind == "agent",
        token_org_id: row.org_id,
    })
}

pub async fn register(
    pool: &SqlitePool,
    email: &str,
    password: &str,
    display_name: &str,
) -> ApiResult<String> {
    let email = normalize_email(email)?;
    validate_password(password)?;
    let display_name = display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 100 {
        return Err(ApiError::BadRequest(
            "display_name must be 1-100 characters".into(),
        ));
    }
    let user_id = new_id();
    let hash = hash_password(password)?;
    let inserted = sqlx::query(
        "INSERT INTO users (id, email, password_hash, display_name, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&user_id)
    .bind(&email)
    .bind(&hash)
    .bind(display_name)
    .bind(now())
    .execute(pool)
    .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
            return Err(ApiError::Conflict("email already registered".into()));
        }
        Err(other) => return Err(other.into()),
    }
    audit(
        pool,
        None,
        Some(user_id.as_str()),
        "user.register",
        &user_id,
    )
    .await?;
    Ok(user_id)
}

pub async fn login(pool: &SqlitePool, email: &str, password: &str) -> ApiResult<(String, i64)> {
    let email = normalize_email(email).map_err(|_| ApiError::Unauthorized)?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT id, password_hash FROM users WHERE email = ?")
            .bind(&email)
            .fetch_optional(pool)
            .await?;
    let Some((user_id, hash)) = row else {
        verify_password(password, dummy_hash());
        return Err(ApiError::Unauthorized);
    };
    if !verify_password(password, &hash) {
        return Err(ApiError::Unauthorized);
    }
    audit(
        pool,
        None,
        Some(user_id.as_str()),
        "session.login",
        &user_id,
    )
    .await?;
    create_session(pool, &user_id, "human", None, "", HUMAN_SESSION_SECS).await
}

pub async fn logout(pool: &SqlitePool, headers: &HeaderMap) -> ApiResult<()> {
    let principal = authenticate(pool, headers).await?;
    let token = bearer_token(headers).ok_or(ApiError::Unauthorized)?;
    sqlx::query("UPDATE sessions SET revoked = 1 WHERE id = ?")
        .bind(token_digest(token))
        .execute(pool)
        .await?;
    audit(
        pool,
        None,
        Some(principal.user_id.as_str()),
        "session.logout",
        &principal.user_id,
    )
    .await?;
    Ok(())
}

/// Agent tokens are created only by a human admin and bound to one organization.
pub async fn issue_agent_token(
    pool: &SqlitePool,
    creator_user_id: &str,
    org_id: &str,
    label: &str,
    days: i64,
) -> ApiResult<(String, i64)> {
    let label = label.trim();
    if label.is_empty() || label.chars().count() > 100 {
        return Err(ApiError::BadRequest(
            "label must be 1-100 characters".into(),
        ));
    }
    if !(1..=AGENT_TOKEN_MAX_DAYS).contains(&days) {
        return Err(ApiError::BadRequest(format!(
            "days must be 1-{AGENT_TOKEN_MAX_DAYS}"
        )));
    }
    let issued = create_session(
        pool,
        creator_user_id,
        "agent",
        Some(org_id),
        label,
        days * 86_400,
    )
    .await?;
    audit(
        pool,
        Some(org_id),
        Some(creator_user_id),
        "agent_token.issue",
        label,
    )
    .await?;
    Ok(issued)
}

async fn create_session(
    pool: &SqlitePool,
    user_id: &str,
    kind: &str,
    org_id: Option<&str>,
    label: &str,
    ttl_secs: i64,
) -> ApiResult<(String, i64)> {
    let prefix = if kind == "agent" {
        "aig_agent_"
    } else {
        "aig_human_"
    };
    let token = new_token(prefix);
    let created = now();
    let expires = created + ttl_secs;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, kind, org_id, label, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
    )
    .bind(token_digest(&token))
    .bind(user_id)
    .bind(kind)
    .bind(org_id)
    .bind(label)
    .bind(created)
    .bind(expires)
    .execute(pool)
    .await?;
    Ok((token, expires))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_verifies() {
        let hash = hash_password("correct horse battery").expect("hash");
        assert!(verify_password("correct horse battery", &hash));
        assert!(!verify_password("wrong horse battery", &hash));
    }

    #[test]
    fn tokens_are_prefixed_and_unique() {
        let a = new_token("aig_human_");
        let b = new_token("aig_human_");
        assert!(a.starts_with("aig_human_"));
        assert_ne!(a, b);
        assert_eq!(token_digest(&a).len(), 64);
    }

    #[test]
    fn email_validation() {
        assert_eq!(
            normalize_email(" User@Example.COM ").expect("valid"),
            "user@example.com"
        );
        assert!(normalize_email("no-at-sign").is_err());
        assert!(normalize_email("a@b@c.com").is_err());
        assert!(normalize_email("a@nodot").is_err());
        assert!(normalize_email("a b@c.com").is_err());
    }
}
