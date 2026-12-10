//! MCP tests: transport rules, tool schemas, tool execution through the same authorization as REST,
//! and tenant scoping of tool results.

mod common;

use axum::http::StatusCode;
use common::{mail_task, TestApp};
use infra_engine::mcp::{tool_definitions, PROTOCOL_VERSION};
use serde_json::{json, Value};

async fn rpc(app: &TestApp, token: &str, method: &str, params: Value) -> Value {
    let (status, body) = app
        .call(
            "POST",
            "/mcp",
            Some(token),
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{method}");
    body
}

/// Calls a tool and returns (isError, parsed text content).
async fn tool(app: &TestApp, token: &str, name: &str, arguments: Value) -> (bool, Value) {
    let reply = rpc(
        app,
        token,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
    .await;
    let result = &reply["result"];
    let is_error = result["isError"].as_bool().expect("isError flag");
    let text = result["content"][0]["text"].as_str().expect("text content");
    let value = serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()));
    (is_error, value)
}

#[tokio::test]
async fn mcp_requires_an_agent_token() {
    let app = TestApp::new().await;
    let human = app.session_for("owner@acme.test").await;
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });

    let (status, _) = app
        .call("POST", "/mcp", Some(&human), Some(ping.clone()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = app.call("POST", "/mcp", None, Some(ping)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_handshake_and_tool_schemas() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    let agent = app.agent_token(&owner, &org).await;

    let init = rpc(&app, &agent, "initialize", json!({})).await;
    assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
    let listed = rpc(&app, &agent, "tools/list", json!({})).await;
    assert_eq!(listed["result"]["tools"], tool_definitions());

    // A notification has no id and gets no response body.
    let (status, _) = app
        .call(
            "POST",
            "/mcp",
            Some(&agent),
            Some(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn mcp_tools_execute_end_to_end() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org = app.create_org(&owner, "Acme").await;
    let agent = app.agent_token(&owner, &org).await;

    let (err, providers) = tool(&app, &agent, "list_providers", json!({})).await;
    assert!(!err);
    assert_eq!(providers.as_array().map(Vec::len), Some(2));

    let (err, credentials) = tool(&app, &agent, "list_credentials", json!({})).await;
    assert!(!err);
    assert_eq!(credentials, json!([]));

    let arguments = json!({
        "kind": "email.send",
        "input": { "to": "ops@example.com", "subject": "Hi", "text_body": "Body" },
        "idempotency_key": "mcp-1"
    });
    let (err, created) = tool(&app, &agent, "enqueue_task", arguments.clone()).await;
    assert!(!err);
    assert_eq!(created["status"], "waiting_approval");
    assert_eq!(created["created"], true);
    let task = created["id"].as_str().expect("task id").to_string();

    // Repeating the idempotency key returns the original task.
    let (err, again) = tool(&app, &agent, "enqueue_task", arguments).await;
    assert!(!err);
    assert_eq!(again["id"].as_str(), Some(task.as_str()));
    assert_eq!(again["created"], false);

    let (err, fetched) = tool(&app, &agent, "get_task", json!({ "task_id": &task })).await;
    assert!(!err);
    assert_eq!(fetched["status"], "waiting_approval");

    let (err, listed) = tool(&app, &agent, "list_tasks", json!({})).await;
    assert!(!err);
    assert_eq!(listed.as_array().map(Vec::len), Some(1));

    let (err, _) = tool(&app, &agent, "list_subscriptions", json!({})).await;
    assert!(!err);

    // Agents have no approval tool, and unknown task kinds are refused.
    let (err, _) = tool(&app, &agent, "approve_task", json!({ "task_id": &task })).await;
    assert!(err);
    let (err, _) = tool(
        &app,
        &agent,
        "enqueue_task",
        json!({ "kind": "wire.transfer", "input": {} }),
    )
    .await;
    assert!(err);
}

#[tokio::test]
async fn mcp_only_sees_its_own_organization() {
    let app = TestApp::new().await;
    let owner = app.session_for("owner@acme.test").await;
    let org_a = app.create_org(&owner, "Alpha").await;
    let org_b = app.create_org(&owner, "Beta").await;
    let agent = app.agent_token(&owner, &org_a).await;
    let other_task = app
        .enqueue(&owner, &org_b, mail_task("ops@example.com"))
        .await;

    let (err, listed) = tool(&app, &agent, "list_tasks", json!({})).await;
    assert!(!err);
    assert_eq!(listed.as_array().map(Vec::len), Some(0));
    let (err, _) = tool(&app, &agent, "get_task", json!({ "task_id": &other_task })).await;
    assert!(
        err,
        "another organization's task must not be visible through MCP"
    );
}
