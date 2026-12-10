//! Integration tests for the REST flows: sessions, roles, approvals, agent tokens, the email
//! send path against a local mock provider, and lease recovery.

mod common;

use axum::http::StatusCode;
use common::{mail_task, TestApp, PASSWORD};
use infra_engine::{tasks, worker};
use serde_json::json;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

/// A local stand-in for Postmark's `POST /email`. Counts accepted messages.
async fn mock_email_server() -> (String, Arc<AtomicUsize>) {
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = sent.clone();
    let app = axum::Router::new().route(
        "/email",
        axum::routing::post(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                axum::Json(
                    json!({ "ErrorCode": 0, "Message": "OK", "MessageID": "mock-message-1" }),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock");
    let addr = listener.local_addr().expect("mock address");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("mock server");
    });
    (format!("http://{addr}/email"), sent)
}

#[tokio::test]
async fn session_and_organization_basics() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;

    let (status, orgs) = app.call("GET", "/v1/orgs", Some(&owner), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(orgs.as_array().map(Vec::len), Some(1));
    assert_eq!(orgs[0]["id"].as_str(), Some(org.as_str()));
    assert_eq!(orgs[0]["role"], "owner");
}

#[tokio::test]
async fn login_failures_do_not_reveal_which_part_was_wrong() {
    let app = TestApp::new().await;
    app.session_for("known@acme.test").await;
    let attempt = |email: &str| json!({ "email": email, "password": "not the password at all" });
    let (wrong_password, body_a) = app
        .call(
            "POST",
            "/v1/auth/login",
            None,
            Some(attempt("known@acme.test")),
        )
        .await;
    let (unknown_email, body_b) = app
        .call(
            "POST",
            "/v1/auth/login",
            None,
            Some(attempt("ghost@acme.test")),
        )
        .await;
    assert_eq!(wrong_password, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_email, StatusCode::UNAUTHORIZED);
    assert_eq!(body_a, body_b);
}

#[tokio::test]
async fn admins_can_add_members_but_cannot_grant_ownership() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let admin = app.session_for("admin@acme.test").await;
    app.session_for("new@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    app.add_member(&owner, &org, "admin@acme.test", "admin")
        .await;

    let uri = format!("/v1/orgs/{org}/members");
    let (status, _) = app
        .call(
            "POST",
            &uri,
            Some(&admin),
            Some(json!({ "email": "new@acme.test", "role": "owner" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(
            "POST",
            &uri,
            Some(&admin),
            Some(json!({ "email": "new@acme.test", "role": "member" })),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn sensitive_task_waits_for_a_second_admin() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let admin = app.session_for("admin@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    app.add_member(&owner, &org, "admin@acme.test", "admin")
        .await;

    let (status, created) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/tasks"),
            Some(&owner),
            Some(mail_task("ops@example.com")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(created["status"], "waiting_approval");
    let task = created["id"].as_str().expect("task id").to_string();
    let approve = format!("/v1/orgs/{org}/tasks/{task}/approve");

    let (status, _) = app.call("POST", &approve, Some(&owner), None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the requester cannot approve their own task"
    );

    let (status, _) = app.call("POST", &approve, Some(&admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, view) = app
        .call(
            "GET",
            &format!("/v1/orgs/{org}/tasks/{task}"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(view["status"], "queued");
    let admin_id = app.user_id("admin@acme.test").await;
    assert_eq!(view["approved_by"].as_str(), Some(admin_id.as_str()));

    let (status, _) = app.call("POST", &approve, Some(&admin), None).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an approved task cannot be approved again"
    );
}

#[tokio::test]
async fn agent_token_is_bound_to_one_organization_and_cannot_approve() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org_a = app.create_org(&owner, "Alpha").await;
    let org_b = app.create_org(&owner, "Beta").await;
    let agent = app.agent_token(&owner, &org_a).await;

    let (status, _) = app
        .call(
            "GET",
            &format!("/v1/orgs/{org_a}/tasks"),
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = app
        .call(
            "GET",
            &format!("/v1/orgs/{org_b}/tasks"),
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, created) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org_a}/tasks"),
            Some(&agent),
            Some(mail_task("ops@example.com")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let task = created["id"].as_str().expect("task id").to_string();

    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org_a}/tasks/{task}/approve"),
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org_a}/agent-tokens"),
            Some(&agent),
            Some(json!({ "label": "x", "days": 1 })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app
        .call(
            "POST",
            "/v1/orgs",
            Some(&agent),
            Some(json!({ "name": "Gamma" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn approved_email_is_sent_exactly_once() {
    let (url, sent) = mock_email_server().await;
    let app = TestApp::with_config(|config| {
        config.email_api_url = url;
        config.email_api_token = Some("test-server-token".into());
        config.email_from = Some("ops@acme.test".into());
    })
    .await;
    let owner = app.session_for("owner@acme.test").await;
    let admin = app.session_for("admin@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    app.add_member(&owner, &org, "admin@acme.test", "admin")
        .await;
    let task = app
        .enqueue(&owner, &org, mail_task("ops@example.com"))
        .await;
    let (status, _) = app
        .call(
            "POST",
            &format!("/v1/orgs/{org}/tasks/{task}/approve"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    assert!(worker::tick(&app.state, "test-worker").await.expect("tick"));
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    let (_, view) = app
        .call(
            "GET",
            &format!("/v1/orgs/{org}/tasks/{task}"),
            Some(&owner),
            None,
        )
        .await;
    assert_eq!(view["status"], "succeeded");
    assert_eq!(view["result"]["message_id"], "mock-message-1");

    // A task that is run again (for example after a crash) must not send a second email.
    sqlx::query("UPDATE agent_tasks SET status = 'queued', next_run_at = 0 WHERE id = ?")
        .bind(&task)
        .execute(&app.state.pool)
        .await
        .expect("requeue");
    assert!(worker::tick(&app.state, "test-worker").await.expect("tick"));
    assert_eq!(sent.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn expired_leases_return_tasks_to_the_queue() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    let credential = app
        .store_credential(&org, "owner@acme.test", "sk-lease-0123456789")
        .await;
    let task = app
        .enqueue(
            &owner,
            &org,
            json!({
                "kind": "ai.complete",
                "input": { "credential_id": credential, "model": "gpt-4o-mini", "prompt": "hi" }
            }),
        )
        .await;

    // Simulate a worker that died mid-task: its lease expired long ago.
    sqlx::query(
        "UPDATE agent_tasks SET status = 'running', lease_owner = 'dead-worker', lease_expires_at = 0, attempts = 1 WHERE id = ?",
    )
    .bind(&task)
    .execute(&app.state.pool)
    .await
    .expect("simulate crash");
    assert_eq!(
        tasks::recover_expired(&app.state.pool)
            .await
            .expect("recover"),
        1
    );
    let (_, view) = app
        .call(
            "GET",
            &format!("/v1/orgs/{org}/tasks/{task}"),
            Some(&owner),
            None,
        )
        .await;
    assert_eq!(view["status"], "queued");
}

#[tokio::test]
async fn weak_passwords_are_refused_at_registration() {
    let app = TestApp::new().await;
    let (status, _) = app
        .call(
            "POST",
            "/v1/auth/register",
            None,
            Some(json!({ "email": "short@acme.test", "password": "short", "display_name": "S" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(PASSWORD.len() >= 12);
}
