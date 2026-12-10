use std::{env, fs, path::PathBuf};

use base64::Engine as _;

const MIN_WEBHOOK_SECRET_LEN: usize = 32;

/// Runtime configuration read from environment variables. Each secret can also be
/// supplied as NAME_FILE, pointing at a file (Docker secrets style).
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    pub vault_active_key_id: String,
    pub vault_keys: Vec<(String, [u8; 32])>,
    pub aigameria_webhook_secret: Option<Vec<u8>>,
    pub openai_base_url: String,
    pub anthropic_base_url: String,
    pub email_api_url: String,
    pub email_api_token: Option<String>,
    pub email_from: Option<String>,
    pub browser_runner_url: Option<String>,
    pub browser_runner_token: Option<String>,
    pub browser_allowed_domains: Vec<String>,
    pub oauth_providers_file: Option<PathBuf>,
    pub public_base_url: Option<String>,
    pub worker_enabled: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let vault_keys = parse_vault_keys(&required("VAULT_KEYS")?)?;
        let vault_active_key_id = required("VAULT_ACTIVE_KEY_ID")?;

        let webhook_secret = read_var("AIGAMERIA_WEBHOOK_SECRET")?;
        if let Some(secret) = &webhook_secret {
            if secret.len() < MIN_WEBHOOK_SECRET_LEN {
                return Err(format!(
                    "AIGAMERIA_WEBHOOK_SECRET must be at least {MIN_WEBHOOK_SECRET_LEN} characters"
                ));
            }
        }

        let allowed_domains = read_var("BROWSER_ALLOWED_DOMAINS")?
            .unwrap_or_default()
            .split(',')
            .map(|domain| domain.trim().to_ascii_lowercase())
            .filter(|domain| !domain.is_empty())
            .collect();

        Ok(Self {
            bind_addr: with_default("BIND_ADDR", "0.0.0.0:8080")?,
            database_url: with_default("DATABASE_URL", "sqlite:data/infra.db")?,
            vault_active_key_id,
            vault_keys,
            aigameria_webhook_secret: webhook_secret.map(String::into_bytes),
            openai_base_url: require_secure_url(
                "OPENAI_BASE_URL",
                &with_default("OPENAI_BASE_URL", "https://api.openai.com")?,
            )?,
            anthropic_base_url: require_secure_url(
                "ANTHROPIC_BASE_URL",
                &with_default("ANTHROPIC_BASE_URL", "https://api.anthropic.com")?,
            )?,
            email_api_url: require_secure_url(
                "EMAIL_API_URL",
                &with_default("EMAIL_API_URL", "https://api.postmarkapp.com/email")?,
            )?,
            email_api_token: read_var("EMAIL_API_TOKEN")?,
            email_from: read_var("EMAIL_FROM")?,
            browser_runner_url: optional_url("BROWSER_RUNNER_URL")?,
            browser_runner_token: read_var("BROWSER_RUNNER_TOKEN")?,
            browser_allowed_domains: allowed_domains,
            oauth_providers_file: read_var("OAUTH_PROVIDERS_FILE")?.map(PathBuf::from),
            public_base_url: optional_url("PUBLIC_BASE_URL")?,
            worker_enabled: with_default("WORKER_ENABLED", "true")? != "false",
        })
    }
}

impl Config {
    /// Settings for integration tests: no real secrets and no outbound services.
    pub fn for_tests(database_url: &str) -> Self {
        Self {
            bind_addr: "127.0.0.1:0".into(),
            database_url: database_url.into(),
            vault_active_key_id: "test".into(),
            vault_keys: vec![("test".into(), [7u8; 32])],
            aigameria_webhook_secret: Some(b"test-webhook-secret-0123456789abcdef".to_vec()),
            openai_base_url: "https://api.openai.com".into(),
            anthropic_base_url: "https://api.anthropic.com".into(),
            email_api_url: "https://api.postmarkapp.com/email".into(),
            email_api_token: None,
            email_from: None,
            browser_runner_url: None,
            browser_runner_token: None,
            browser_allowed_domains: vec!["example.com".into()],
            oauth_providers_file: None,
            public_base_url: None,
            worker_enabled: false,
        }
    }
}

/// Accepts https URLs, and http only for loopback addresses (used by tests and local mocks).
pub fn require_secure_url(name: &str, url: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| format!("{name} is not a valid URL"))?;
    let loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost"));
    match parsed.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err(format!("{name} must use https")),
    }
    Ok(url.trim_end_matches('/').to_string())
}

fn optional_url(name: &str) -> Result<Option<String>, String> {
    read_var(name)?
        .map(|url| require_secure_url(name, &url))
        .transpose()
}

fn read_var(name: &str) -> Result<Option<String>, String> {
    if let Ok(path) = env::var(format!("{name}_FILE")) {
        let value = fs::read_to_string(&path).map_err(|e| format!("{name}_FILE ({path}): {e}"))?;
        let value = value.trim().to_string();
        return Ok((!value.is_empty()).then_some(value));
    }
    Ok(env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty()))
}

fn required(name: &str) -> Result<String, String> {
    read_var(name)?.ok_or_else(|| format!("{name} is required"))
}

fn with_default(name: &str, default: &str) -> Result<String, String> {
    Ok(read_var(name)?.unwrap_or_else(|| default.to_string()))
}

/// Parses `id:base64key,id:base64key`. Each key must decode to exactly 32 bytes.
pub fn parse_vault_keys(raw: &str) -> Result<Vec<(String, [u8; 32])>, String> {
    let mut keys: Vec<(String, [u8; 32])> = Vec::new();
    for entry in raw
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (id, encoded) = entry
            .split_once(':')
            .ok_or("VAULT_KEYS entries must be id:base64key")?;
        let id = id.trim();
        if id.is_empty() || keys.iter().any(|(existing, _)| existing == id) {
            return Err(format!("VAULT_KEYS key id {id:?} is empty or duplicated"));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .map_err(|_| format!("VAULT_KEYS key {id} is not valid base64"))?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("VAULT_KEYS key {id} must decode to 32 bytes"))?;
        keys.push((id.to_string(), key));
    }
    if keys.is_empty() {
        return Err("VAULT_KEYS holds no keys".into());
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[test]
    fn parses_two_keys() {
        let raw = format!(
            "k1:{},k2:{}",
            base64::engine::general_purpose::STANDARD.encode([1u8; 32]),
            base64::engine::general_purpose::STANDARD.encode([2u8; 32])
        );
        let keys = parse_vault_keys(&raw).expect("valid keys");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1].1, [2u8; 32]);
    }

    #[test]
    fn rejects_short_key() {
        let raw = format!(
            "k1:{}",
            base64::engine::general_purpose::STANDARD.encode([1u8; 16])
        );
        assert!(parse_vault_keys(&raw).is_err());
    }

    #[test]
    fn rejects_duplicate_ids() {
        let key = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        assert!(parse_vault_keys(&format!("k1:{key},k1:{key}")).is_err());
    }

    #[test]
    fn rejects_plain_http_remote() {
        assert!(require_secure_url("X", "http://example.com").is_err());
        assert!(require_secure_url("X", "https://example.com/").is_ok());
        assert!(require_secure_url("X", "http://127.0.0.1:9000").is_ok());
    }
}
