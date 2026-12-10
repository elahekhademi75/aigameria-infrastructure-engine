//! Security tests: tenant isolation, secret exposure, webhook signatures, input limits, policy
//! gates for browser and subscription actions, and key rotation.

mod common;

use axum::http::StatusCode;
use common::{mail_task, TestApp, PASSWORD, WEBHOOK_SECRET};
use infra_engine::{
    aigameria, config::Config, db::now, identity, identity::Principal, tenancy, vault, AppState,
};
use serde_json::json;

const EVENTS: &str = "/v1/integrations/aigameria/events";

#[tokio::test]
async fn tenants_cannot_reach_each_others_resources() {
    let app = TestApp::new().await;
    let alice = app.session_for("alice@acme.test").await;
    let bob = app.session_for("bob@globex.test").await;
    let org = app.create_org(&alice, "Acme").await;
    let credential = app
        .store_credential(&org, "alice@acme.test", "sk-alice-0123456789")
        .await;
    let task = app
        .enqueue(&alice, &org, mail_task("ops@example.com"))
        .await;

    let cases: Vec<(&str, String, Option<serde_json::Value>)> = vec![
        ("GET", format!("/v1/orgs/{org}/credentials"), None),
        (
            "DELETE",
            format!("/v1/orgs/{org}/credentials/{credential}"),
            None,
        ),
        ("GET", format!("/v1/orgs/{org}/tasks/{task}"), None),
        ("POST", format!("/v1/orgs/{org}/tasks/{task}/approve"), None),
        ("POST", format!("/v1/orgs/{org}/tasks/{task}/reject"), None),
        ("GET", format!("/v1/orgs/{org}/subscriptions"), None),
        (
            "POST",
            format!("/v1/orgs/{org}/agent-tokens"),
            Some(json!({ "label": "x", "days": 1 })),
        ),
        (
            "POST",
            format!("/v1/orgs/{org}/aigameria-link"),
            Some(json!({ "external_tenant_id": "t-1" })),
        ),
    ];
    for (method, uri, body) in cases {
        let (status, _) = app.call(method, &uri, Some(&bob), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
    }

    // Bob's own organization is empty, and Alice's data does not appear in it.
    let bobs_org = app.create_org(&bob, "Globex").await;
    let (status, body) = app
        .call(
            "GET",
            &format!("/v1/orgs/{bobs_org}/tasks"),
            Some(&bob),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!([]));
}

#[tokio::test]
async fn secrets_never_appear_in_api_responses() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    app.store_credential(&org, "owner@acme.test", "sk-LEAK-CHECK-0123456789abcdef")
        .await;

    let (status, body) = app
        .call(
            "GET",
            &format!("/v1/orgs/{org}/credentials"),
            Some(&owner),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().map(Vec::len), Some(1));
    let text = body.to_string();
    assert!(!text.contains("LEAK-CHECK"));
    assert!(!text.contains("ciphertext"));
}

#[tokio::test]
async fn revoked_credentials_cannot_back_new_tasks() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    let credential = app
        .store_credential(&org, "owner@acme.test", "sk-revoke-0123456789")
        .await;

    let (status, _) = app
        .call(
            "DELETE",
            &format!("/v1/orgs/{org}/credentials/{credential}"),
            Some(&owner),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let task = json!({
        "kind": "ai.complete",
        "input": { "credential_id": credential, "model": "gpt-4o-mini", "prompt": "hi" }
    });
    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/tasks"),
            Some(&owner),
            Some(task),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn members_cannot_manage_credentials_tokens_or_subscriptions() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let member = app.session_for("member@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    app.add_member(&owner, &org, "member@acme.test", "member")
        .await;

    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/credentials"),
            Some(&member),
            Some(json!({ "provider": "openai", "label": "x", "api_key": "sk-member-0123456789" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/agent-tokens"),
            Some(&member),
            Some(json!({ "label": "x", "days": 1 })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/subscriptions"),
            Some(&member),
            Some(json!({ "provider": "acme", "plan": "pro", "monthly_cents": 900 })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn logout_revokes_the_session() {
    let app = TestApp::new().await;
    let token = app.session_for("owner@acme.test").await;
    let (status, _) = app
        .call("POST", "/v1/auth/logout", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = app.call("GET", "/v1/orgs", Some(&token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sql_metacharacters_are_stored_as_plain_text() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let hostile = "x'); DROP TABLE users; --";
    let org = app.create_org(&owner, hostile).await;

    let (status, body) = app.call("GET", "/v1/orgs", Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body[0]["name"], hostile);
    assert_eq!(body[0]["id"].as_str(), Some(org.as_str()));
    // The users table survived: another account can still register.
    app.session_for("second@acme.test").await;
}

#[tokio::test]
async fn oversized_requests_are_refused() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;

    let big = "x".repeat(3 * 1024 * 1024);
    let (status, _) = app
        .call_raw(
            "POST",
            "/v1/auth/register",
            vec![("content-type", "application/json".to_string())],
            big,
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let padded = json!({
        "kind": "email.send",
        "input": {
            "to": "ops@example.com",
            "subject": "Hi",
            "text_body": "Body",
            "padding": "x".repeat(70_000)
        }
    });
    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/tasks"),
            Some(&owner),
            Some(padded),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oauth_callback_rejects_unknown_or_missing_state() {
    let app = TestApp::new().await;
    let (status, _) = app
        .call(
            "GET",
            "/v1/oauth/callback?code=abc&state=forged",
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = app
        .call("GET", "/v1/oauth/callback?code=abc", None, None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn browser_runs_need_configuration_policy_and_approval() {
    let unconfigured = TestApp::new().await;
    let owner = unconfigured.session_for("owner@acme.test").await;
    let org = unconfigured.create_org(&owner, "Acme").await;
    let browse = json!({
        "kind": "browser.run",
        "input": { "actions": [{ "type": "navigate", "url": "https://www.example.com/" }] }
    });
    let (status, _) = unconfigured
        .call(
            "POST",
            &format!("/v1/orgs/{org}/tasks"),
            Some(&owner),
            Some(browse.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let app = TestApp::with_config(|config| {
        config.browser_runner_url = Some("http://127.0.0.1:9".into());
        config.browser_allowed_domains = vec!["example.com".into()];
    })
    .await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    for url in [
        "https://evil.example.net/",
        "http://www.example.com/",
        "https://user:pw@www.example.com/",
    ] {
        let task = json!({
            "kind": "browser.run",
            "input": { "actions": [{ "type": "navigate", "url": url }] }
        });
        let (status, _) = app
            .call(
                "POST",
                &format!("/v1/orgs/{org}/tasks"),
                Some(&owner),
                Some(task),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}");
    }
    let (status, body) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/tasks"),
            Some(&owner),
            Some(browse),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["status"], "waiting_approval");
}

fn signed(timestamp: i64, body: &str) -> Vec<(&'static str, String)> {
    vec![
        ("x-aigameria-timestamp", timestamp.to_string()),
        (
            "x-aigameria-signature",
            aigameria::sign(WEBHOOK_SECRET, timestamp, body.as_bytes()),
        ),
    ]
}

#[tokio::test]
async fn aigameria_events_are_signed_fresh_idempotent_and_tenant_mapped() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/aigameria-link"),
            Some(&owner),
            Some(json!({ "external_tenant_id": "tenant-1" })),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let event = json!({
        "event_id": "evt-1",
        "tenant_id": "tenant-1",
        "kind": "email.send",
        "input": { "to": "ops@example.com", "subject": "Hi", "text_body": "Hello" }
    })
    .to_string();
    let ts = now();
    let (status, first) = app
        .call_raw("POST", EVENTS, signed(ts, &event), event.clone())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(first["created"], true);

    // Redelivery of the same event returns the original task.
    let (status, second) = app
        .call_raw("POST", EVENTS, signed(ts, &event), event.clone())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(second["created"], false);
    assert_eq!(first["id"], second["id"]);

    // A signature made with another secret is refused.
    let mut forged = signed(ts, &event);
    forged[1].1 = aigameria::sign(b"another-secret-of-sufficient-length", ts, event.as_bytes());
    let (status, _) = app.call_raw("POST", EVENTS, forged, event.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Timestamps outside the five-minute window are refused.
    let (status, _) = app
        .call_raw("POST", EVENTS, signed(ts - 3600, &event), event.clone())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A tenant that was never linked is refused even with a valid signature.
    let unknown = json!({
        "event_id": "evt-9",
        "tenant_id": "tenant-9",
        "kind": "email.send",
        "input": { "to": "ops@example.com", "subject": "Hi", "text_body": "Hello" }
    })
    .to_string();
    let (status, _) = app
        .call_raw("POST", EVENTS, signed(ts, &unknown), unknown.clone())
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn key_rotation_reencrypts_credentials_under_the_new_key() {
    let url = common::temp_db_url();
    let old = AppState::build(Config::for_tests(&url))
        .await
        .expect("old state");
    let user = identity::register(&old.pool, "rotate@acme.test", PASSWORD, "Rotate")
        .await
        .expect("register");
    let principal = Principal {
        user_id: user.clone(),
        is_agent: false,
        token_org_id: None,
    };
    let org = tenancy::create_org(&old.pool, &principal, "Rotate Co")
        .await
        .expect("org")
        .id;
    let credential = vault::store(
        &old,
        &org,
        &user,
        "openai",
        "key",
        "api_key",
        b"sk-rotate-me-0123",
    )
    .await
    .expect("store");

    // The new process knows both keys and encrypts under "next".
    let mut rotated_config = Config::for_tests(&url);
    rotated_config.vault_keys = vec![("test".into(), [7u8; 32]), ("next".into(), [9u8; 32])];
    rotated_config.vault_active_key_id = "next".into();
    let rotated = AppState::build(rotated_config)
        .await
        .expect("rotated state");

    assert_eq!(vault::rewrap_all(&rotated).await.expect("rewrap"), 1);
    assert_eq!(vault::rewrap_all(&rotated).await.expect("rewrap again"), 0);
    let opened = vault::open_secret(&rotated, &org, &credential)
        .await
        .expect("open")
        .expect("credential");
    assert_eq!(opened.secret.as_slice(), b"sk-rotate-me-0123");
    let key_id: String = sqlx::query_scalar("SELECT key_id FROM credentials WHERE id = ?")
        .bind(&credential)
        .fetch_one(&rotated.pool)
        .await
        .expect("key id");
    assert_eq!(key_id, "next");
}
