use serde::Serialize;
use sqlx::SqlitePool;
use zeroize::Zeroizing;

use crate::{
    crypto::credential_aad,
    db::{audit, new_id, now},
    error::{ApiError, ApiResult},
    AppState,
};

pub const MAX_SECRET_CHARS: usize = 4096;

/// Metadata only. The ciphertext and key material are never serialized.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct CredentialView {
    pub id: String,
    pub provider: String,
    pub label: String,
    pub auth_type: String,
    pub key_id: String,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

pub fn validate_label(label: &str) -> ApiResult<String> {
    let label = label.trim();
    if label.is_empty() || label.chars().count() > 100 {
        return Err(ApiError::BadRequest(
            "label must be 1-100 characters".into(),
        ));
    }
    Ok(label.to_string())
}

pub fn validate_secret(secret: &str) -> ApiResult<&str> {
    let trimmed = secret.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_SECRET_CHARS {
        return Err(ApiError::BadRequest(format!(
            "secret must be 1-{MAX_SECRET_CHARS} characters"
        )));
    }
    Ok(trimmed)
}

/// Fails with NotFound unless the credential exists, belongs to the organization and is not revoked.
pub async fn ensure_live(pool: &SqlitePool, org_id: &str, credential_id: &str) -> ApiResult<()> {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT id FROM credentials WHERE id = ? AND org_id = ? AND revoked_at IS NULL",
    )
    .bind(credential_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    found.map(|_| ()).ok_or(ApiError::NotFound)
}

/// Encrypts and stores a credential. Permission checks belong to the caller.
pub async fn store(
    state: &AppState,
    org_id: &str,
    created_by: &str,
    provider: &str,
    label: &str,
    auth_type: &str,
    secret: &[u8],
) -> ApiResult<String> {
    let id = new_id();
    let aad = credential_aad(org_id, &id, provider);
    let (blob, key_id) = state.vault.seal(secret, &aad).map_err(ApiError::Internal)?;
    sqlx::query(
        "INSERT INTO credentials (id, org_id, provider, label, auth_type, ciphertext, key_id, created_by, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(org_id)
    .bind(provider)
    .bind(label)
    .bind(auth_type)
    .bind(blob)
    .bind(key_id)
    .bind(created_by)
    .bind(now())
    .execute(&state.pool)
    .await?;
    audit(
        &state.pool,
        Some(org_id),
        Some(created_by),
        "credential.create",
        &id,
    )
    .await?;
    Ok(id)
}

pub async fn list(pool: &SqlitePool, org_id: &str) -> ApiResult<Vec<CredentialView>> {
    let rows = sqlx::query_as::<_, CredentialView>(
        "SELECT id, provider, label, auth_type, key_id, created_at, revoked_at FROM credentials \
         WHERE org_id = ? ORDER BY created_at, id",
    )
    .bind(org_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn revoke(
    pool: &SqlitePool,
    org_id: &str,
    actor_user_id: &str,
    credential_id: &str,
) -> ApiResult<()> {
    let result = sqlx::query(
        "UPDATE credentials SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL",
    )
    .bind(now())
    .bind(credential_id)
    .bind(org_id)
    .execute(pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    audit(
        pool,
        Some(org_id),
        Some(actor_user_id),
        "credential.revoke",
        credential_id,
    )
    .await?;
    Ok(())
}

/// A decrypted credential, held only for the duration of one provider call.
pub struct OpenedCredential {
    pub provider: String,
    pub auth_type: String,
    pub secret: Zeroizing<Vec<u8>>,
}

/// Decrypts a live credential inside its tenant. Used only by background adapters.
pub async fn open_secret(
    state: &AppState,
    org_id: &str,
    credential_id: &str,
) -> ApiResult<Option<OpenedCredential>> {
    let row: Option<(String, String, Vec<u8>, String)> = sqlx::query_as(
        "SELECT provider, auth_type, ciphertext, key_id FROM credentials WHERE id = ? AND org_id = ? AND revoked_at IS NULL",
    )
    .bind(credential_id)
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;
    let Some((provider, auth_type, blob, key_id)) = row else {
        return Ok(None);
    };
    let aad = credential_aad(org_id, credential_id, &provider);
    let secret = state
        .vault
        .open(&key_id, &blob, &aad)
        .map_err(ApiError::Internal)?;
    Ok(Some(OpenedCredential {
        provider,
        auth_type,
        secret,
    }))
}

/// Re-encrypts every credential that is not under the active key. Run after adding a new key
/// to VAULT_KEYS and setting VAULT_ACTIVE_KEY_ID; keep the old key until this returns.
pub async fn rewrap_all(state: &AppState) -> ApiResult<usize> {
    let active = state.vault.active_key_id().to_string();
    let rows: Vec<(String, String, String, Vec<u8>, String)> = sqlx::query_as(
        "SELECT id, org_id, provider, ciphertext, key_id FROM credentials WHERE key_id != ?",
    )
    .bind(&active)
    .fetch_all(&state.pool)
    .await?;
    let mut count = 0;
    for (id, org_id, provider, blob, key_id) in rows {
        let aad = credential_aad(&org_id, &id, &provider);
        let plaintext = state
            .vault
            .open(&key_id, &blob, &aad)
            .map_err(ApiError::Internal)?;
        let (new_blob, new_key) = state
            .vault
            .seal(&plaintext, &aad)
            .map_err(ApiError::Internal)?;
        sqlx::query("UPDATE credentials SET ciphertext = ?, key_id = ? WHERE id = ?")
            .bind(new_blob)
            .bind(new_key)
            .bind(&id)
            .execute(&state.pool)
            .await?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_rules() {
        assert!(validate_secret("   ").is_err());
        assert_eq!(validate_secret(" sk-abc ").expect("valid"), "sk-abc");
        assert!(validate_secret(&"x".repeat(MAX_SECRET_CHARS + 1)).is_err());
    }

    #[test]
    fn label_rules() {
        assert!(validate_label("").is_err());
        assert_eq!(validate_label(" prod ").expect("valid"), "prod");
    }
}
