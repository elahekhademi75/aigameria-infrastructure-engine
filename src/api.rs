//! REST API. Every organization route authenticates the caller and resolves a tenant actor
//! (`tenancy::resolve_actor`) before it touches data. Handlers authenticate before they parse
//! the request body, so an unauthenticated caller learns nothing about the payload format.

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    aigameria,
    error::{ApiError, ApiResult},
    identity, mcp, oauth,
    providers::{self, ProviderError},
    subscriptions, tasks, tenancy,
    tenancy::Actor,
    vault, AppState,
};

pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/v1/auth/register", post(register))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/orgs", get(list_orgs).post(create_org))
        .route("/v1/orgs/:org_id/members", post(add_member))
        .route(
            "/v1/orgs/:org_id/credentials",
            get(list_credentials).post(create_credential),
        )
        .route(
            "/v1/orgs/:org_id/credentials/:credential_id",
            delete(revoke_credential),
        )
        .route("/v1/orgs/:org_id/oauth/:provider/start", post(oauth_start))
        .route("/v1/oauth/callback", get(oauth_callback))
        .route("/v1/orgs/:org_id/tasks", get(list_tasks).post(enqueue_task))
        .route("/v1/orgs/:org_id/tasks/:task_id", get(get_task))
        .route(
            "/v1/orgs/:org_id/tasks/:task_id/approve",
            post(approve_task),
        )
        .route("/v1/orgs/:org_id/tasks/:task_id/reject", post(reject_task))
        .route("/v1/orgs/:org_id/agent-tokens", post(issue_agent_token))
        .route(
            "/v1/orgs/:org_id/subscriptions",
            get(list_subscriptions).post(create_subscription),
        )
        .route("/v1/orgs/:org_id/aigameria-link", post(link_aigameria))
        .route("/v1/integrations/aigameria/events", post(aigameria_event))
        .route("/mcp", post(mcp_endpoint))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

fn json_body<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|_| {
        ApiError::BadRequest("request body must be JSON of the documented shape".into())
    })
}

fn json_ok(value: impl Serialize) -> Response {
    Json(value).into_response()
}

fn json_created(value: impl Serialize) -> Response {
    (StatusCode::CREATED, Json(value)).into_response()
}

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

/// Authenticates the bearer token and resolves the caller's role in one organization.
async fn actor_for(state: &AppState, headers: &HeaderMap, org_id: &str) -> ApiResult<Actor> {
    let principal = identity::authenticate(&state.pool, headers).await?;
    tenancy::resolve_actor(&state.pool, &principal, org_id).await
}

fn header_text(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn ready(State(state): State<AppState>) -> Response {
    match sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        Ok(_) => json_ok(json!({ "status": "ready" })),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unavailable" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct RegisterIn {
    email: String,
    password: String,
    display_name: String,
}

async fn register(State(state): State<AppState>, body: Bytes) -> ApiResult<Response> {
    let input: RegisterIn = json_body(&body)?;
    let user_id = identity::register(
        &state.pool,
        &input.email,
        &input.password,
        &input.display_name,
    )
    .await?;
    Ok(json_created(json!({ "user_id": user_id })))
}

#[derive(Deserialize)]
struct LoginIn {
    email: String,
    password: String,
}

async fn login(State(state): State<AppState>, body: Bytes) -> ApiResult<Response> {
    let input: LoginIn = json_body(&body)?;
    let (token, expires_at) = identity::login(&state.pool, &input.email, &input.password).await?;
    Ok(json_ok(json!({
        "token": token,
        "token_type": "Bearer",
        "expires_at": expires_at,
    })))
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    identity::logout(&state.pool, &headers).await?;
    Ok(no_content())
}

async fn list_orgs(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let principal = identity::authenticate(&state.pool, &headers).await?;
    let orgs = tenancy::list_orgs(&state.pool, &principal).await?;
    Ok(json_ok(orgs))
}

#[derive(Deserialize)]
struct NameIn {
    name: String,
}

async fn create_org(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let principal = identity::authenticate(&state.pool, &headers).await?;
    let input: NameIn = json_body(&body)?;
    let org = tenancy::create_org(&state.pool, &principal, &input.name).await?;
    Ok(json_created(org))
}

#[derive(Deserialize)]
struct MemberIn {
    email: String,
    role: String,
}

async fn add_member(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let input: MemberIn = json_body(&body)?;
    tenancy::add_member(&state.pool, &actor, &input.email, &input.role).await?;
    Ok(no_content())
}

async fn list_credentials(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let credentials = vault::list(&state.pool, &actor.org_id).await?;
    Ok(json_ok(credentials))
}

#[derive(Deserialize)]
struct CredentialIn {
    provider: String,
    label: String,
    api_key: String,
}

/// Stores an API key only after the provider accepts it, so a rejected key is never kept.
async fn create_credential(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    if !actor.can_manage() {
        return Err(ApiError::Forbidden);
    }
    let input: CredentialIn = json_body(&body)?;
    let provider = providers::find(&input.provider)
        .ok_or_else(|| ApiError::BadRequest("unknown provider".into()))?;
    if !provider.auth_types.contains(&"api_key") {
        return Err(ApiError::BadRequest(
            "provider does not accept API keys".into(),
        ));
    }
    let label = vault::validate_label(&input.label)?;
    let key = vault::validate_secret(&input.api_key)?;
    match providers::verify(&state, provider.id, key.as_bytes()).await {
        Ok(_) => {}
        Err(ProviderError::Rejected) => {
            return Err(ApiError::BadRequest(
                "provider rejected this API key; nothing was stored".into(),
            ))
        }
        Err(ProviderError::Unavailable(_)) => {
            return Err(ApiError::Unavailable(
                "provider could not be reached to verify the key; nothing was stored".into(),
            ))
        }
        Err(ProviderError::Unexpected(_)) => {
            return Err(ApiError::Unavailable(
                "provider verification failed; nothing was stored".into(),
            ))
        }
    }
    let id = vault::store(
        &state,
        &actor.org_id,
        &actor.user_id,
        provider.id,
        &label,
        "api_key",
        key.as_bytes(),
    )
    .await?;
    Ok(json_created(json!({ "id": id })))
}

async fn revoke_credential(
    State(state): State<AppState>,
    Path((org_id, credential_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    if !actor.can_manage() {
        return Err(ApiError::Forbidden);
    }
    vault::revoke(&state.pool, &actor.org_id, &actor.user_id, &credential_id).await?;
    Ok(no_content())
}

async fn oauth_start(
    State(state): State<AppState>,
    Path((org_id, provider)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let authorization_url = oauth::start(&state, &actor, &provider).await?;
    Ok(json_ok(json!({ "authorization_url": authorization_url })))
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn oauth_callback(
    State(state): State<AppState>,
    Query(query): Query<CallbackQuery>,
) -> ApiResult<Response> {
    if query.error.is_some() {
        return Err(ApiError::BadRequest("authorization was not granted".into()));
    }
    let (Some(code), Some(oauth_state)) = (query.code, query.state) else {
        return Err(ApiError::BadRequest("code and state are required".into()));
    };
    let credential_id = oauth::callback(&state, &code, &oauth_state).await?;
    Ok(json_ok(
        json!({ "credential_id": credential_id, "status": "stored" }),
    ))
}

async fn list_tasks(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let tasks = tasks::list(&state.pool, &actor.org_id).await?;
    Ok(json_ok(tasks))
}

#[derive(Deserialize)]
struct TaskIn {
    kind: String,
    input: Value,
    idempotency_key: Option<String>,
}

async fn enqueue_task(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let request: TaskIn = json_body(&body)?;
    let enqueued = tasks::enqueue(
        &state,
        &actor.org_id,
        &actor.user_id,
        actor.requester_kind(),
        &request.kind,
        request.input,
        request.idempotency_key,
    )
    .await?;
    let reply = json!({ "id": enqueued.id, "status": enqueued.status });
    if enqueued.created {
        Ok(json_created(reply))
    } else {
        Ok(json_ok(reply))
    }
}

async fn get_task(
    State(state): State<AppState>,
    Path((org_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let task = tasks::get(&state.pool, &actor.org_id, &task_id).await?;
    Ok(json_ok(task))
}

async fn approve_task(
    State(state): State<AppState>,
    Path((org_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    tasks::decide(&state, &actor, &task_id, true).await?;
    Ok(no_content())
}

async fn reject_task(
    State(state): State<AppState>,
    Path((org_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    tasks::decide(&state, &actor, &task_id, false).await?;
    Ok(no_content())
}

#[derive(Deserialize)]
struct AgentTokenIn {
    label: String,
    days: i64,
}

async fn issue_agent_token(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    if !actor.can_manage() {
        return Err(ApiError::Forbidden);
    }
    let input: AgentTokenIn = json_body(&body)?;
    let (token, expires_at) = identity::issue_agent_token(
        &state.pool,
        &actor.user_id,
        &actor.org_id,
        &input.label,
        input.days,
    )
    .await?;
    Ok(json_created(json!({
        "token": token,
        "token_type": "Bearer",
        "expires_at": expires_at,
    })))
}

async fn list_subscriptions(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let subscriptions = subscriptions::list(&state.pool, &actor.org_id).await?;
    Ok(json_ok(subscriptions))
}

#[derive(Deserialize)]
struct SubscriptionIn {
    provider: String,
    plan: String,
    monthly_cents: i64,
}

async fn create_subscription(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    if !actor.can_manage() {
        return Err(ApiError::Forbidden);
    }
    let input: SubscriptionIn = json_body(&body)?;
    let id = subscriptions::create(
        &state.pool,
        &actor.org_id,
        &actor.user_id,
        &input.provider,
        &input.plan,
        input.monthly_cents,
    )
    .await?;
    Ok(json_created(json!({ "id": id })))
}

#[derive(Deserialize)]
struct AigameriaLinkIn {
    external_tenant_id: String,
}

async fn link_aigameria(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let actor = actor_for(&state, &headers, &org_id).await?;
    let input: AigameriaLinkIn = json_body(&body)?;
    aigameria::link(&state, &actor, &input.external_tenant_id).await?;
    Ok(no_content())
}

/// Signed inbound events from AIGAMERIA Backend v2. Authentication is the HMAC signature.
async fn aigameria_event(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let timestamp = header_text(&headers, "x-aigameria-timestamp");
    let signature = header_text(&headers, "x-aigameria-signature");
    let enqueued = aigameria::ingest(&state, &timestamp, &signature, &body).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "id": enqueued.id,
            "status": enqueued.status,
            "created": enqueued.created,
        })),
    )
        .into_response())
}

/// MCP endpoint. Only agent tokens are accepted, and each token is bound to one organization.
async fn mcp_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let principal = identity::authenticate(&state.pool, &headers).await?;
    if !principal.is_agent {
        return Err(ApiError::Forbidden);
    }
    let request: Value = json_body(&body)?;
    match mcp::handle(&state, &principal, request).await {
        Some(reply) => Ok(json_ok(reply)),
        None => Ok(StatusCode::ACCEPTED.into_response()),
    }
}
