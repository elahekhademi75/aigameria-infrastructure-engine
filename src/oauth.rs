//! OAuth 2.0 authorization code flow with PKCE (RFC 6749, RFC 7636).
//!
//! Provider endpoints and client registrations come from the file named by OAUTH_PROVIDERS_FILE.
//! The client secret is read from the environment variable that the file names
//! (`client_secret_env`); it is never stored in the file or in the database.
//!
//! Flow: an owner or admin calls `start`, gets an authorization URL, and a person approves the
//! grant at the provider. The provider redirects to `/v1/oauth/callback` with a code and the state.
//! The state is single use, expires after ten minutes, and is bound to the user and organization that
//! started it. Membership is checked again at callback time. The token response is stored encrypted as
//! an `oauth` credential and is never returned to any client.

use std::path::Path;

use reqwest::header::ACCEPT;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    config::require_secure_url,
    db::{audit, now},
    error::{ApiError, ApiResult},
    identity::new_token,
    tenancy::{Actor, Role},
    vault, AppState,
};

const STATE_TTL_SECS: i64 = 600;

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderConfig {
    pub id: String,
    pub authorize_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret_env: String,
    pub scopes: Vec<String>,
}

/// PKCE S256 code challenge: BASE64URL(SHA256(verifier)), without padding.
pub fn code_challenge(verifier: &str) -> String {
    base64_url(&Sha256::digest(verifier.as_bytes()))
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn load_providers(path: &Path) -> ApiResult<Vec<ProviderConfig>> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ApiError::Internal(format!("oauth providers file: {e}")))?;
    let providers: Vec<ProviderConfig> = serde_json::from_str(&text)
        .map_err(|e| ApiError::Internal(format!("oauth providers file: {e}")))?;
    for provider in &providers {
        require_secure_url("authorize_url", &provider.authorize_url)
            .and_then(|_| require_secure_url("token_url", &provider.token_url))
            .map_err(|e| ApiError::Internal(format!("oauth provider {}: {e}", provider.id)))?;
    }
    Ok(providers)
}

fn find_provider(state: &AppState, id: &str) -> ApiResult<ProviderConfig> {
    let path = state
        .config
        .oauth_providers_file
        .as_deref()
        .ok_or_else(|| ApiError::Unavailable("OAuth is not configured on this server".into()))?;
    load_providers(path)?
        .into_iter()
        .find(|provider| provider.id == id)
        .ok_or(ApiError::NotFound)
}

fn callback_url(state: &AppState) -> ApiResult<String> {
    let base = state
        .config
        .public_base_url
        .as_deref()
        .ok_or_else(|| ApiError::Unavailable("PUBLIC_BASE_URL is not set".into()))?;
    Ok(format!("{base}/v1/oauth/callback"))
}

/// Starts an authorization for one provider and returns the URL the person must open.
pub async fn start(state: &AppState, actor: &Actor, provider_id: &str) -> ApiResult<String> {
    if !actor.can_manage() {
        return Err(ApiError::Forbidden);
    }
    let provider = find_provider(state, provider_id)?;
    let redirect_uri = callback_url(state)?;
    let oauth_state = new_token("");
    let verifier = new_token("");
    let issued = now();

    sqlx::query("DELETE FROM oauth_states WHERE expires_at < ?")
        .bind(issued)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "INSERT INTO oauth_states (state, org_id, user_id, provider, code_verifier, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&oauth_state)
    .bind(&actor.org_id)
    .bind(&actor.user_id)
    .bind(&provider.id)
    .bind(&verifier)
    .bind(issued + STATE_TTL_SECS)
    .execute(&state.pool)
    .await?;

    let mut url = reqwest::Url::parse(&provider.authorize_url)
        .map_err(|_| ApiError::Internal("authorize_url is not a valid URL".into()))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &provider.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", &provider.scopes.join(" "))
        .append_pair("state", &oauth_state)
        .append_pair("code_challenge", &code_challenge(&verifier))
        .append_pair("code_challenge_method", "S256");
    audit(
        &state.pool,
        Some(actor.org_id.as_str()),
        Some(actor.user_id.as_str()),
        "oauth.start",
        &provider.id,
    )
    .await?;
    Ok(url.to_string())
}

/// Completes an authorization: exchanges the code and stores the token. Returns the credential id.
pub async fn callback(state: &AppState, code: &str, oauth_state: &str) -> ApiResult<String> {
    let row: Option<(String, String, String, String, i64)> = sqlx::query_as(
        "DELETE FROM oauth_states WHERE state = ? \
         RETURNING org_id, user_id, provider, code_verifier, expires_at",
    )
    .bind(oauth_state)
    .fetch_optional(&state.pool)
    .await?;
    let (org_id, user_id, provider_id, verifier, expires_at) =
        row.ok_or_else(|| ApiError::BadRequest("invalid or already used state".into()))?;
    if expires_at <= now() {
        return Err(ApiError::BadRequest(
            "authorization has expired; start again".into(),
        ));
    }

    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?")
            .bind(&org_id)
            .bind(&user_id)
            .fetch_optional(&state.pool)
            .await?;
    match role.as_deref().and_then(Role::parse) {
        Some(role) if role >= Role::Admin => {}
        _ => return Err(ApiError::Forbidden),
    }

    let provider = find_provider(state, &provider_id)?;
    let client_secret = std::env::var(&provider.client_secret_env)
        .map_err(|_| ApiError::Unavailable("OAuth client secret is not configured".into()))?;
    let redirect_uri = callback_url(state)?;
    let form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", provider.client_id.as_str()),
        ("client_secret", client_secret.as_str()),
        ("code_verifier", verifier.as_str()),
    ];
    let response = state
        .http
        .post(&provider.token_url)
        .header(ACCEPT, "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|_| ApiError::Unavailable("token endpoint unreachable".into()))?;
    if !response.status().is_success() {
        return Err(ApiError::Unavailable(format!(
            "token endpoint returned HTTP {}",
            response.status().as_u16()
        )));
    }
    let token: Value = response
        .json()
        .await
        .map_err(|_| ApiError::Unavailable("token endpoint reply was not understood".into()))?;
    if token["access_token"].as_str().is_none() {
        return Err(ApiError::Unavailable(
            "token endpoint returned no access token".into(),
        ));
    }
    let secret = serde_json::to_vec(&token).map_err(|e| ApiError::Internal(e.to_string()))?;
    let label = format!("{} OAuth", provider.id);
    vault::store(
        state,
        &org_id,
        &user_id,
        &provider.id,
        &label,
        "oauth",
        &secret,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            code_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
