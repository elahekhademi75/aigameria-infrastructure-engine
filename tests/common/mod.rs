//! Shared helpers for the integration tests: one SQLite file per test, requests made in-process
//! through the router, and small builders for the usual setup steps.
#![allow(dead_code)]

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use infra_engine::{api, config::Config, vault, AppState};
use serde_json::{json, Value};
use tower::ServiceExt;

pub const PASSWORD: &str = "correct horse battery staple";
pub const WEBHOOK_SECRET: &[u8] = b"test-webhook-secret-0123456789abcdef";
pub const NIL_ID: &str = "00000000-0000-0000-0000-000000000000";

pub fn temp_db_url() -> String {
    let path = std::env::temp_dir().join(format!("infra-test-{}.db", uuid::Uuid::new_v4()));
    format!("sqlite:{}", path.display())
}

pub struct TestApp {
    pub state: AppState,
    pub router: Router,
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    pub async fn with_config(tweak: impl FnOnce(&mut Config)) -> Self {
        let mut config = Config::for_tests(&temp_db_url());
        tweak(&mut config);
        let state = AppState::build(config).await.expect("app state");
        let router = api::router(state.clone());
        Self { state, router }
    }

    /// Sends a JSON request, or an empty one, and returns the status with the parsed body.
    pub async fn call(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut headers = Vec::new();
        if let Some(token) = token {
            headers.push(("authorization", format!("Bearer {token}")));
        }
        let payload = match body {
            Some(value) => {
                headers.push(("content-type", "application/json".to_string()));
                value.to_string()
            }
            None => String::new(),
        };
        self.call_raw(method, uri, headers, payload).await
    }

    /// Sends a request with explicit headers and a raw body.
    pub async fn call_raw(
        &self,
        method: &str,
        uri: &str,
        headers: Vec<(&str, String)>,
        body: String,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let request = builder.body(Body::from(body)).expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Registers a user and logs in; returns the session token.
    pub async fn session_for(&self, email: &str) -> String {
        let (status, _) = self
            .call(
                "POST",
                "/v1/auth/register",
                None,
                Some(json!({ "email": email, "password": PASSWORD, "display_name": "Test User" })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "register {email}");
        let (status, body) = self
            .call(
                "POST",
                "/v1/auth/login",
                None,
                Some(json!({ "email": email, "password": PASSWORD })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "login {email}");
        body["token"].as_str().expect("token").to_string()
    }

    pub async fn user_id(&self, email: &str) -> String {
        sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
            .bind(email)
            .fetch_one(&self.state.pool)
            .await
            .expect("user row")
    }

    pub async fn create_org(&self, token: &str, name: &str) -> String {
        let (status, body) = self
            .call(
                "POST",
                "/v1/orgs",
                Some(token),
                Some(json!({ "name": name })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create org {name}");
        body["id"].as_str().expect("org id").to_string()
    }

    pub async fn add_member(&self, token: &str, org: &str, email: &str, role: &str) {
        let (status, _) = self
            .call(
                "POST",
                &format!("/v1/orgs/{org}/members"),
                Some(token),
                Some(json!({ "email": email, "role": role })),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "add member {email}");
    }

    pub async fn agent_token(&self, token: &str, org: &str) -> String {
        let (status, body) = self
            .call(
                "POST",
                &format!("/v1/orgs/{org}/agent-tokens"),
                Some(token),
                Some(json!({ "label": "hermes", "days": 7 })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "agent token");
        body["token"].as_str().expect("token").to_string()
    }

    /// Stores a key directly in the vault, as the REST path does after provider verification.
    pub async fn store_credential(&self, org: &str, email: &str, secret: &str) -> String {
        let user = self.user_id(email).await;
        vault::store(
            &self.state,
            org,
            &user,
            "openai",
            "test key",
            "api_key",
            secret.as_bytes(),
        )
        .await
        .expect("store credential")
    }

    /// Queues a task and returns its id.
    pub async fn enqueue(&self, token: &str, org: &str, task: Value) -> String {
        let (status, body) = self
            .call(
                "POST",
                &format!("/v1/orgs/{org}/tasks"),
                Some(token),
                Some(task),
            )
            .await;
        assert!(
            status == StatusCode::CREATED || status == StatusCode::OK,
            "enqueue returned {status}"
        );
        body["id"].as_str().expect("task id").to_string()
    }
}

/// An email.send task with valid input.
pub fn mail_task(to: &str) -> Value {
    json!({
        "kind": "email.send",
        "input": { "to": to, "subject": "Hello", "text_body": "Body text" }
    })
}
