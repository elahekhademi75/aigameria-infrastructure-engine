//! Isolated browser automation. The engine never runs a browser itself. A policy-checked list of
//! actions is sent to a separate runner service (BROWSER_RUNNER_URL, deployed by the operator in its
//! own container). Only navigation to allow-listed https domains and text reading are offered: no
//! form filling, clicking, uploads, logins or credential entry. The runner must report
//! `human_required` on any CAPTCHA, MFA or login challenge; the engine never retries those.

use reqwest::{StatusCode, Url};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    config::Config,
    error::{ApiError, ApiResult},
    tasks::Outcome,
    AppState,
};

pub const MAX_ACTIONS: usize = 10;
pub const MAX_RESULT_CHARS: usize = 8_000;
const MAX_SELECTOR_CHARS: usize = 200;

/// True when `host` is an allow-listed domain or a subdomain of one.
pub fn host_allowed(host: &str, allowed: &[String]) -> bool {
    allowed
        .iter()
        .any(|domain| host == domain || host.ends_with(&format!(".{domain}")))
}

/// Accepts https URLs without credentials whose host is allow-listed.
pub fn check_url(raw: &str, allowed: &[String]) -> ApiResult<()> {
    let url =
        Url::parse(raw).map_err(|_| ApiError::BadRequest("action url is not valid".into()))?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "action url must be https without credentials".into(),
        ));
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if host_allowed(&host, allowed) {
        Ok(())
    } else {
        Err(ApiError::BadRequest(
            "action url domain is not allow-listed".into(),
        ))
    }
}

/// Checks a `browser.run` request against the server's browser configuration.
pub fn validate_request(input: &Value, config: &Config) -> ApiResult<()> {
    if config.browser_runner_url.is_none() || config.browser_allowed_domains.is_empty() {
        return Err(ApiError::Unavailable(
            "browser automation is not configured on this server".into(),
        ));
    }
    let actions = input
        .get("actions")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::BadRequest("input.actions must be a list".into()))?;
    if actions.is_empty() || actions.len() > MAX_ACTIONS {
        return Err(ApiError::BadRequest(format!(
            "input.actions must hold 1-{MAX_ACTIONS} items"
        )));
    }
    for action in actions {
        match action.get("type").and_then(Value::as_str) {
            Some("navigate") => {
                let url = action
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                check_url(url, &config.browser_allowed_domains)?;
            }
            Some("read_text") => {
                if let Some(selector) = action.get("selector") {
                    let valid = selector
                        .as_str()
                        .is_some_and(|text| text.chars().count() <= MAX_SELECTOR_CHARS);
                    if !valid {
                        return Err(ApiError::BadRequest(format!(
                            "read_text selector must be text of up to {MAX_SELECTOR_CHARS} characters"
                        )));
                    }
                }
            }
            _ => {
                return Err(ApiError::BadRequest(
                    "unsupported browser action; allowed: navigate, read_text".into(),
                ))
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct RunnerReply {
    status: String,
    #[serde(default)]
    results: Vec<String>,
    message: Option<String>,
}

/// Runs the actions in the runner. Runner outages are retried; a challenge page becomes
/// `human_required` and is not retried.
pub async fn execute(state: &AppState, task_id: &str, input: &Value) -> Outcome {
    let Some(runner) = state.config.browser_runner_url.as_deref() else {
        return Outcome::Failed("browser runner is not configured".into());
    };
    let mut request = state.http.post(format!("{runner}/v1/runs")).json(&json!({
        "run_id": task_id,
        "actions": input["actions"],
        "allowed_domains": state.config.browser_allowed_domains,
    }));
    if let Some(token) = state.config.browser_runner_token.as_deref() {
        request = request.bearer_auth(token);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(_) => return Outcome::Retry("browser runner unreachable".into()),
    };
    let status = response.status();
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        return Outcome::Retry(format!("browser runner returned HTTP {}", status.as_u16()));
    }
    if !status.is_success() {
        return Outcome::Failed(format!("browser runner returned HTTP {}", status.as_u16()));
    }
    let reply: RunnerReply = match response.json().await {
        Ok(reply) => reply,
        Err(_) => return Outcome::Failed("browser runner reply was not understood".into()),
    };
    match reply.status.as_str() {
        "succeeded" => {
            let results: Vec<String> = reply
                .results
                .into_iter()
                .take(MAX_ACTIONS)
                .map(|text| text.chars().take(MAX_RESULT_CHARS).collect::<String>())
                .collect();
            Outcome::Succeeded(json!({ "results": results }))
        }
        "human_required" => Outcome::HumanRequired(
            reply
                .message
                .map(|message| message.chars().take(200).collect::<String>())
                .unwrap_or_else(|| "a person must complete a challenge".into()),
        ),
        _ => Outcome::Failed("browser run failed".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> Vec<String> {
        vec!["example.com".into()]
    }

    #[test]
    fn subdomains_allowed_lookalikes_refused() {
        assert!(host_allowed("example.com", &allowed()));
        assert!(host_allowed("www.example.com", &allowed()));
        assert!(!host_allowed("example.com.evil.net", &allowed()));
        assert!(!host_allowed("notexample.com", &allowed()));
    }

    #[test]
    fn url_policy() {
        assert!(check_url("https://www.example.com/page", &allowed()).is_ok());
        assert!(check_url("http://www.example.com/", &allowed()).is_err());
        assert!(check_url("https://user:pass@example.com/", &allowed()).is_err());
        assert!(check_url("https://other.org/", &allowed()).is_err());
        assert!(check_url("not a url", &allowed()).is_err());
    }
}
