# Integrating Hermes

Hermes is the operator/installer. It installs, configures and integrates this service, and it may drive
the API and the MCP endpoint as a client. It is **not** asked to write, patch or complete application
code: everything Hermes needs is in this repository, and anything missing is a defect to report, not to
implement.

## 1. Prerequisites

- A Linux host with Docker Engine 24 or newer and the Compose v2 plugin.
- A TLS-terminating reverse proxy (nginx, Caddy, Traefik) for the public hostname.
- The repository at a known commit, and `openssl` available for secret generation.
- Optional: a Postmark account with a confirmed sender signature, an OAuth client registration at the
  provider, and a browser runner deployed separately.

## 2. Authentication for clients

1. Create the first user with `POST /v1/auth/register`.
2. Log in with `POST /v1/auth/login`; the reply holds `token` (24 h).
3. Create an organization with `POST /v1/orgs`; the caller becomes its owner.
4. For an agent, an admin calls `POST /v1/orgs/{org_id}/agent-tokens` with `{"label":"hermes","days":7}`.
   The `token` in the reply is shown once and is bound to that organization.

Send it as `authorization: Bearer <token>`. A human token works on the REST API. An agent token works
on the REST API and on `/mcp`, and only for its own organization.

## 3. REST calls a client usually needs

```bash
BASE=https://infra.example.com
H="authorization: Bearer $TOKEN"

# Organizations this token can see
curl -fsS $BASE/v1/orgs -H "$H"

# Store an AI key (admin). The provider is contacted first; on success the key is sealed.
curl -fsS -X POST $BASE/v1/orgs/$ORG/credentials -H "$H" -H 'content-type: application/json' \
  -d '{"provider":"openai","label":"prod","api_key":"sk-..."}'

# Queue work. ai.complete runs immediately; the rest waits for approval.
curl -fsS -X POST $BASE/v1/orgs/$ORG/tasks -H "$H" -H 'content-type: application/json' \
  -d '{"kind":"ai.complete","input":{"credential_id":"<id>","model":"gpt-4o-mini","prompt":"Hi"},
       "idempotency_key":"req-1"}'

# Poll it
curl -fsS $BASE/v1/orgs/$ORG/tasks/<task_id> -H "$H"

# A human admin approves a sensitive task
curl -fsS -X POST $BASE/v1/orgs/$ORG/tasks/<task_id>/approve -H "authorization: Bearer $HUMAN_TOKEN"
```

## 4. MCP connection

- Transport: Streamable HTTP, JSON-RPC 2.0, one POST per message to `https://infra.example.com/mcp`.
- Header: `authorization: Bearer <agent token>` and `content-type: application/json`.
- A message with an `id` gets a JSON-RPC response. A notification (no `id`) gets `202` and no body.
- Human tokens are refused with `403`; a missing or invalid token is `401`.

Handshake:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
```

The server answers `initialize` with `protocolVersion: "2025-03-26"`, `capabilities.tools: {}` and its
`serverInfo`. It accepts `ping` and treats an unknown method as `-32601`.

Tools (`mcp/tools.json` is the schema served to clients):

| Tool | Arguments | Effect |
|---|---|---|
| `list_providers` | none | Provider ids, names and accepted auth types |
| `list_credentials` | none | Credential metadata of the token's organization |
| `enqueue_task` | `kind`, `input`, optional `idempotency_key` | Queues work; sensitive kinds return `waiting_approval` |
| `get_task` | `task_id` | One task with status, attempts, last error, result |
| `list_tasks` | none | Up to 200 recent tasks, newest first |
| `list_subscriptions` | none | Subscription records |

Example call and reply:

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
  "name":"enqueue_task",
  "arguments":{"kind":"email.send","input":{"to":"ops@example.com","subject":"Hi","text_body":"Hello"},
                "idempotency_key":"mail-1"}}}
```

```json
{"jsonrpc":"2.0","id":3,"result":{
  "content":[{"type":"text","text":"{\"id\":\"…\",\"status\":\"waiting_approval\",\"created\":true}"}],
  "isError":false}}
```

On failure the same shape comes back with `isError: true` and a short message in `content[0].text`
(for example `forbidden`, `resource not found`, `bad_request`, `unknown tool`). A tool never returns
a secret.

There is no approval tool. Hermes, or any agent, cannot approve a sensitive task through MCP; a person
must approve it with their own session. If Hermes is expected to complete a sensitive workflow, it has to
be given the human's decision through an operator step, not through the agent token.

## 5. Error handling and retries

- HTTP 401: the token is missing, expired or revoked. Get a new one (human login or a new agent token).
- HTTP 404 on an organization route: the caller is not a member of that organization, or the agent token
  belongs to another organization. Do not retry; check the organization id.
- HTTP 403: the role is insufficient (for example a member trying to approve or store a key).
- HTTP 409: the idempotency key belongs to a different task, or the task is no longer awaiting
  approval. Re-read the task with `get_task`.
- HTTP 400: input rejected. Read the `message` field; it names the field.
- HTTP 503: a feature is not configured (email, browser, OAuth) or the database is unavailable.
  Retry later for the database case; for the feature case, the operator must configure it.

Retries are safe for `enqueue_task` when an `idempotency_key` is sent: the second call returns the
original task with `created: false`.

## 6. What Hermes must not do

- Do not add, edit or extend application code, tests or migrations. Report defects instead.
- Do not connect this service to any existing production system for verification.
- Do not put credentials in request payloads other than a deliberate `POST /credentials` or a task
  input's `credential_id`.
- Do not call approval endpoints with an agent token; it is refused by design.
- Do not bypass CAPTCHA or MFA. A `human_required` task means a person must act.
