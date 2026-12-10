//! MCP (Model Context Protocol) server over Streamable HTTP, JSON-RPC 2.0 in a single POST body.
//! Tools are defined in `mcp/tools.json`, which is both the schema served to clients and the
//! list the tests check against the dispatcher. There is deliberately no tool for approving tasks,
//! creating tokens or managing members: those stay with human sessions in the REST API.

use serde::Serialize;
use serde_json::{json, Value};

use crate::{
    error::{public_message, ApiError, ApiResult},
    identity::Principal,
    providers, subscriptions, tasks, tenancy, vault, AppState,
};

pub const PROTOCOL_VERSION: &str = "2025-03-26";
const TOOLS_JSON: &str = include_str!("../mcp/tools.json");

pub fn tool_definitions() -> Value {
    serde_json::from_str(TOOLS_JSON).expect("mcp/tools.json is valid JSON")
}

/// Handles one JSON-RPC message. Returns None for notifications, which get no reply.
pub async fn handle(state: &AppState, principal: &Principal, request: Value) -> Option<Value> {
    let id = request.get("id").cloned();
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(id, -32600, "invalid request"));
    };
    id.as_ref()?;
    let reply = match method {
        "initialize" => json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "aigameria-infrastructure-engine",
                "version": env!("CARGO_PKG_VERSION"),
            },
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tool_definitions() }),
        "tools/call" => call_tool(state, principal, &request["params"]).await,
        _ => return Some(rpc_error(id, -32601, "method not found")),
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": reply }))
}

fn rpc_error(id: Option<Value>, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn tool_result(value: &Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": value.to_string() }],
        "isError": false,
    })
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true,
    })
}

async fn call_tool(state: &AppState, principal: &Principal, params: &Value) -> Value {
    let name = params["name"].as_str().unwrap_or_default();
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let Some(org_id) = principal.token_org_id.as_deref() else {
        return tool_error("token is not bound to an organization");
    };
    match run_tool(state, principal, org_id, name, &arguments).await {
        Ok(value) => tool_result(&value),
        Err(error) => tool_error(&public_message(&error)),
    }
}

fn to_json<T: Serialize>(value: T) -> ApiResult<Value> {
    serde_json::to_value(value).map_err(|e| ApiError::Internal(e.to_string()))
}

async fn run_tool(
    state: &AppState,
    principal: &Principal,
    org_id: &str,
    name: &str,
    arguments: &Value,
) -> ApiResult<Value> {
    let actor = tenancy::resolve_actor(&state.pool, principal, org_id).await?;
    match name {
        "list_providers" => to_json(providers::PROVIDERS),
        "list_credentials" => to_json(vault::list(&state.pool, &actor.org_id).await?),
        "enqueue_task" => {
            let kind = arguments["kind"].as_str().unwrap_or_default();
            let key = arguments["idempotency_key"].as_str().map(str::to_string);
            let enqueued = tasks::enqueue(
                state,
                &actor.org_id,
                &actor.user_id,
                actor.requester_kind(),
                kind,
                arguments["input"].clone(),
                key,
            )
            .await?;
            Ok(json!({
                "id": enqueued.id,
                "status": enqueued.status,
                "created": enqueued.created,
            }))
        }
        "get_task" => {
            let task_id = arguments["task_id"].as_str().unwrap_or_default();
            to_json(tasks::get(&state.pool, &actor.org_id, task_id).await?)
        }
        "list_tasks" => to_json(tasks::list(&state.pool, &actor.org_id).await?),
        "list_subscriptions" => to_json(subscriptions::list(&state.pool, &actor.org_id).await?),
        _ => Err(ApiError::BadRequest("unknown tool".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::TASK_KINDS;

    #[test]
    fn tool_names_are_unique_and_schemas_are_objects() {
        let tools = tool_definitions();
        let tools = tools.as_array().expect("tool list");
        let mut names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(names.len(), tools.len());
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), tools.len());
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn enqueue_schema_matches_task_kinds() {
        let tools = tool_definitions();
        let enqueue = tools
            .as_array()
            .and_then(|list| list.iter().find(|t| t["name"] == "enqueue_task"))
            .expect("enqueue_task");
        let kinds: Vec<&str> = enqueue["inputSchema"]["properties"]["kind"]["enum"]
            .as_array()
            .expect("enum")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(kinds, TASK_KINDS);
    }
}
