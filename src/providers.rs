//! AI provider registry and adapters. Endpoints follow the providers' public API references:
//! OpenAI `GET /v1/models` and `POST /v1/chat/completions` (Bearer auth), and Anthropic
//! `GET /v1/models` and `POST /v1/messages` (x-api-key and anthropic-version headers).

use reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE},
    StatusCode,
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{config::Config, AppState};

pub const ANTHROPIC_VERSION: &str = "2023-06-01";
pub const MAX_PROMPT_CHARS: usize = 20_000;
pub const MAX_OUTPUT_TOKENS: u32 = 4096;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProviderInfo {
    pub id: &'static str,
    pub display_name: &'static str,
    pub auth_types: &'static [&'static str],
}

pub const PROVIDERS: &[ProviderInfo] = &[
    ProviderInfo {
        id: "openai",
        display_name: "OpenAI",
        auth_types: &["api_key"],
    },
    ProviderInfo {
        id: "anthropic",
        display_name: "Anthropic",
        auth_types: &["api_key"],
    },
];

/// Failure classes the worker and API map to retry, fail or reject decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// The provider refused the credential (401/403). Never retried.
    Rejected,
    /// Network failure, rate limit or provider 5xx. Retried with backoff.
    Unavailable(String),
    /// Any other unexpected response. Not retried.
    Unexpected(String),
}

pub fn find(id: &str) -> Option<&'static ProviderInfo> {
    PROVIDERS.iter().find(|provider| provider.id == id)
}

fn base_url<'a>(config: &'a Config, provider: &str) -> Result<&'a str, ProviderError> {
    match provider {
        "openai" => Ok(&config.openai_base_url),
        "anthropic" => Ok(&config.anthropic_base_url),
        other => Err(ProviderError::Unexpected(format!(
            "unknown provider {other}"
        ))),
    }
}

fn auth_headers(provider: &str, secret: &[u8]) -> Result<HeaderMap, ProviderError> {
    let key = std::str::from_utf8(secret)
        .map_err(|_| ProviderError::Unexpected("credential is not valid text".into()))?;
    let invalid = || ProviderError::Unexpected("credential cannot be sent as a header".into());
    let mut headers = HeaderMap::new();
    match provider {
        "openai" => {
            let value = HeaderValue::from_str(&format!("Bearer {key}")).map_err(|_| invalid())?;
            headers.insert(AUTHORIZATION, value);
        }
        "anthropic" => {
            let value = HeaderValue::from_str(key).map_err(|_| invalid())?;
            headers.insert("x-api-key", value);
            headers.insert(
                "anthropic-version",
                HeaderValue::from_static(ANTHROPIC_VERSION),
            );
        }
        other => {
            return Err(ProviderError::Unexpected(format!(
                "unknown provider {other}"
            )))
        }
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(headers)
}

fn classify(status: StatusCode) -> Option<ProviderError> {
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        Some(ProviderError::Rejected)
    } else if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        Some(ProviderError::Unavailable(format!(
            "provider returned HTTP {}",
            status.as_u16()
        )))
    } else if !status.is_success() {
        Some(ProviderError::Unexpected(format!(
            "provider returned HTTP {}",
            status.as_u16()
        )))
    } else {
        None
    }
}

async fn read_body(response: reqwest::Response) -> Result<Value, ProviderError> {
    if let Some(error) = classify(response.status()) {
        return Err(error);
    }
    response
        .json::<Value>()
        .await
        .map_err(|_| ProviderError::Unexpected("unreadable provider response".into()))
}

fn transport(error: reqwest::Error) -> ProviderError {
    if error.is_timeout() || error.is_connect() {
        ProviderError::Unavailable("provider unreachable".into())
    } else {
        ProviderError::Unexpected("provider request failed".into())
    }
}

/// Checks a key by listing models. Returns the number of models the key can see.
pub async fn verify(
    state: &AppState,
    provider: &str,
    secret: &[u8],
) -> Result<usize, ProviderError> {
    let url = format!("{}/v1/models", base_url(&state.config, provider)?);
    let response = state
        .http
        .get(url)
        .headers(auth_headers(provider, secret)?)
        .send()
        .await
        .map_err(transport)?;
    let body = read_body(response).await?;
    body["data"]
        .as_array()
        .map(Vec::len)
        .ok_or_else(|| ProviderError::Unexpected("unexpected model list".into()))
}

/// Sends one user prompt and returns the reply text.
pub async fn complete(
    state: &AppState,
    provider: &str,
    secret: &[u8],
    model: &str,
    prompt: &str,
    max_tokens: u32,
) -> Result<String, ProviderError> {
    let base = base_url(&state.config, provider)?;
    let messages = json!([{ "role": "user", "content": prompt }]);
    let (url, payload) = match provider {
        "openai" => (
            format!("{base}/v1/chat/completions"),
            json!({ "model": model, "messages": messages, "max_completion_tokens": max_tokens }),
        ),
        _ => (
            format!("{base}/v1/messages"),
            json!({ "model": model, "max_tokens": max_tokens, "messages": messages }),
        ),
    };
    let response = state
        .http
        .post(url)
        .headers(auth_headers(provider, secret)?)
        .json(&payload)
        .send()
        .await
        .map_err(transport)?;
    let body = read_body(response).await?;
    let text = if provider == "openai" {
        body["choices"][0]["message"]["content"].as_str()
    } else {
        body["content"]
            .as_array()
            .and_then(|blocks| blocks.iter().find_map(|block| block["text"].as_str()))
    };
    text.map(str::to_string)
        .ok_or_else(|| ProviderError::Unexpected("no text in provider reply".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lookup() {
        assert!(find("openai").is_some());
        assert!(find("unknown").is_none());
    }

    #[test]
    fn auth_headers_use_documented_schemes() {
        let openai = auth_headers("openai", b"sk-test").expect("headers");
        assert_eq!(openai[AUTHORIZATION], "Bearer sk-test");
        let anthropic = auth_headers("anthropic", b"sk-ant").expect("headers");
        assert_eq!(anthropic["x-api-key"], "sk-ant");
        assert_eq!(anthropic["anthropic-version"], ANTHROPIC_VERSION);
    }

    #[test]
    fn status_classification() {
        assert_eq!(
            classify(StatusCode::UNAUTHORIZED),
            Some(ProviderError::Rejected)
        );
        assert!(matches!(
            classify(StatusCode::BAD_GATEWAY),
            Some(ProviderError::Unavailable(_))
        ));
        assert!(matches!(
            classify(StatusCode::BAD_REQUEST),
            Some(ProviderError::Unexpected(_))
        ));
        assert_eq!(classify(StatusCode::OK), None);
    }
}
