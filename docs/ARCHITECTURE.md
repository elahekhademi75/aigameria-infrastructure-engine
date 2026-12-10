# Architecture

## 1. Shape

```
                Hermes (installer / operator)          MCP client (agent via MCP Gateway)
                          |                                        |
                          |  REST (bearer token)                   |  POST /mcp (JSON-RPC, agent token)
                          v                                        v
+-----------------------------------------------------------------------------------+
| aigameria-infra (one Rust binary, axum)                                            |
|                                                                                   |
|  api (REST)      mcp (tools)      aigameria (signed webhook)                        |
|        \              |                  /                                          |
|         +---- identity, tenancy (membership, roles, token binding) ----+             |
|                                   |                                                |
|   vault | providers | oauth | email | browser | subscriptions | tasks | worker       |
|        \_______     |     |      |      |         |              |    /             |
|                 \____|_____|______|______|_________|______________|___/              |
|                                   |                                                |
|                        SQLite (WAL, one file, embedded migrations)                  |
+-----------------------------------------------------------------------------------+
        |                     |                          |
  AI provider APIs     Email API (Postmark)     Browser runner (separate isolated service)
  (OpenAI, Anthropic)
```

One binary, one database file, no broker. The worker runs inside the same process and claims work from
the `agent_tasks` table. The browser runner is deliberately a separate service: the engine holds no
browser and passes no credentials to it.

## 2. Module map

| Module | Responsibility | Phase |
|---|---|---|
| `config` | Environment parsing, `NAME_FILE` secrets, URL scheme checks, vault key parsing | 1 |
| `db` | Pool, embedded migrations, `now()`/`new_id()`, audit writes, `VACUUM INTO` backup | 1 |
| `error` | `ApiError` with fixed public messages; internal detail is logged only | 1 |
| `crypto` | AES-256-GCM sealing, associated data binding, key lookup | 3 |
| `identity` | Registration, login, sessions (hashed tokens), agent token issuance | 2 |
| `tenancy` | Organizations, memberships, roles, `resolve_actor` for every org route | 2 |
| `vault` | Credential metadata, sealed storage, reveal for adapters only, rotation | 3 |
| `providers` | Provider registry, key verification, chat completion calls | 4 |
| `oauth` | Authorization code + PKCE flow, single-use state, token storage | 3-4 |
| `email` | Message validation and sending through Postmark's Email API | 5 |
| `browser` | Policy checks (https, allow-list, action list) and runner client | 6 |
| `subscriptions` | Subscription records and approval-gated cancellation | 7 |
| `tasks` | Task validation, approval gate, idempotent enqueue, leases, recovery | 8 |
| `worker` | Claim-execute-record loop; per-kind executors | 8 |
| `api` | REST routes, authentication-before-parsing, body limit | 9 |
| `mcp` | JSON-RPC handling, tool schemas, tool dispatch | 9 |
| `aigameria` | Signed webhook events, tenant link, idempotent enqueue | 10 |

## 3. Identity and tenancy model

- `users` are global to the service; an email is unique.
- `organizations` group members through `memberships(org_id, user_id, role)` with
  `owner > admin > member`.
- A **human session** is a bearer token valid 24 hours, bound to a user, not to an organization.
- An **agent token** is a bearer token valid up to 30 days, bound to a user *and* one organization.
  Requests with an agent token to any other organization return 404.
- Every organization route calls `tenancy::resolve_actor`: it rejects a token bound elsewhere and
  resolves the caller's role. Non-members and wrong-tenant tokens both get 404, so organization IDs
  cannot be probed.
- Tokens are stored only as SHA-256 digests. A stolen database cannot be replayed as a session.

## 4. Credential vault

- `credentials` rows hold: provider, label, auth type, ciphertext, key id, creator, timestamps.
- The ciphertext is `12-byte nonce || AES-256-GCM(ciphertext || tag)`.
- The associated data is `org_id|credential_id|provider`, so a ciphertext moved to another row,
  tenant or provider fails to decrypt (threat T3).
- Keys come from `VAULT_KEYS` (`id:base64(32 bytes)[, ...]`) or `VAULT_KEYS_FILE`.
  `VAULT_ACTIVE_KEY_ID` selects the key for new writes. Rotation: add a key, make it active, run
  `rewrap-credentials`, then remove the old key.
- Decryption exists only in `vault::open_secret`, called by the worker. The REST and MCP surfaces
  return `CredentialView` (metadata only).

## 5. Task lifecycle

```
                     (sensitive kinds)
  POST /tasks ─────────────► waiting_approval ──approve──► queued ──► running ──► succeeded
        │                          │                              │      │
        │ (other kinds)            └──reject──► rejected          │      ├──► failed (attempts used)
        └────────────────────────────────────────────────────────┘      ├──► human_required
                                                                       └──► queued (retry, backoff)
```

- **Claim**: `UPDATE ... WHERE id = (SELECT ... LIMIT 1) RETURNING ...` is a single atomic statement,
  so two workers cannot take the same task even without a broker.
- **Lease**: a claim sets `lease_owner` and `lease_expires_at` (300 s). A worker that dies loses its
  lease; the next tick returns the task to the queue, or fails it once `attempts >= max_attempts`.
- **Retry**: transient failures wait `30 s * 2^(attempt-1)`, capped at one hour.
- **Idempotency**: `UNIQUE(org_id, idempotency_key)`. A repeated request returns the existing task
  with `created: false`. AIGAMERIA events use `aigameria:<event_id>`; email sends also record
  `email_messages.task_id UNIQUE`, so a re-run never sends a second message.
- **Approval**: a task in `waiting_approval` can only be moved by `tasks::decide`, which requires a
  human session, an admin or owner role, and a user other than the requester. There is no MCP tool and
  no agent route that approves anything.
- **Results** are provider-derived data only (model reply text, provider message id, browser text
  snippets with a length cap). No secret is ever placed in a result.

## 6. Outbound calls

All outbound requests use one `reqwest::Client` with a 30 s timeout and redirects disabled, so a
provider response can never redirect a request to another host. Base URLs come from operator
configuration only, never from request data, so there is no request-controlled SSRF path. The email API
URL defaults to Postmark's documented endpoint; AI endpoints default to OpenAI's and Anthropic's
documented hosts.

## 7. Database

- SQLite with WAL, foreign keys on, a 5 s busy timeout, and embedded migrations applied at start and
  by `aigameria-infra migrate`.
- One writer at a time is acceptable: the workload is API calls and a single worker.
- Migrations are forward-only. A rollback that changes the schema needs a backup restore (see
  `scripts/rollback.sh`).

## 8. Determinism and limits

| Limit | Value | Where |
|---|---|---|
| Request body | 2 MB | `api::MAX_BODY_BYTES` |
| Task input | 64 KB | `tasks::MAX_INPUT_BYTES` |
| Prompt | 20 000 characters | `providers::MAX_PROMPT_CHARS` |
| Output tokens requested | 4096 | `providers::MAX_OUTPUT_TOKENS` |
| Task list page | 200 rows | `tasks::LIST_LIMIT` |
| Browser actions per run | 10 | `browser::MAX_ACTIONS` |
| Browser result per action | 8 000 characters | `browser::MAX_RESULT_CHARS` |
| Agent token lifetime | 30 days | `identity::AGENT_TOKEN_MAX_DAYS` |
| Human session lifetime | 24 hours | `identity::HUMAN_SESSION_SECS` |
| OAuth authorization window | 10 minutes | `oauth::STATE_TTL_SECS` |
| AIGAMERIA timestamp skew | 300 seconds | `aigameria::MAX_SKEW_SECS` |

## 9. Failure behaviour

| Failure | Behaviour |
|---|---|
| Database unavailable | `/ready` returns 503; other routes return 500 with a generic message |
| AI provider 401/403 | Task failed, credential untouched, no retry |
| AI provider 429/5xx/timeout | Retry with backoff until attempts run out |
| Email API down | Retry; a message already accepted is never resent |
| Browser runner down | Retry; a CAPTCHA/MFA challenge becomes `human_required` |
| Worker killed mid-task | Lease expires, task returns to `queued` |
| Process restart | Queue and leases live in SQLite; the worker resumes on start |
