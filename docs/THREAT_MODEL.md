# AIGAMERIA Infrastructure Engine: Architecture and Threat Model (Phase 0)

Status: design baseline for phases 1 to 13. Every control listed here is either implemented in this repository and covered by a test, or listed under "Known limitations" in HERMES_DEPLOYMENT_HANDOFF.md and ACCEPTANCE_REPORT.md.

## 1. Purpose and boundaries

The engine is a standalone Rust microservice. It stores user identities, organizations, encrypted third-party credentials, approval records, subscription records and persistent agent tasks. It exposes a REST API, an MCP (Model Context Protocol) endpoint and an inbound webhook adapter for AIGAMERIA Backend v2.

Out of scope, on purpose:

- Executing payments. The engine never moves money. Subscription and payment-related changes are recorded and gated behind human approval.
- Creating accounts on third-party sites automatically. The `account.provision` task records a handoff for a human. The engine does not solve CAPTCHAs, bypass MFA or evade provider restrictions.
- Hosting the browser. Browser automation is delegated to a separate, isolated runner service that the operator deploys (see section 5).
- Frontends. The engine returns no secrets to any client, so a frontend cannot receive them.
- Production access. Nothing in this repository connects to, deploys to or modifies any existing AIGAMERIA system.

## 2. Components

```
  Hermes (installer/operator)          MCP client (agent via MCP Gateway)
          |                                       |
          |                              POST /mcp (JSON-RPC, bearer)
          v                                       v
  +-------------------------------------------------------------+
  |  aigameria-infra (single Rust binary, axum)                 |
  |                                                             |
  |  REST API /v1/*      MCP /mcp       AIGAMERIA webhook       |
  |        \                 |               /                  |
  |         +---- auth (sessions, agent tokens, membership) ----+
  |                          |                                  |
  |   tenancy | vault | providers | oauth | email | approvals  |
  |   subscriptions | browser policy | tasks/worker (leases)   |
  |                          |                                  |
  |                  SQLite (WAL, one file)                     |
  +-------------------------------------------------------------+
       |                 |                    |
  AI provider APIs   Email HTTP API     Browser runner (separate
  (OpenAI, Anthropic) (Postmark-style)   isolated service, optional)
       |
  OAuth provider token endpoints (configured in OAUTH_PROVIDERS_FILE)
```

Key choices:

- One binary, one SQLite database file. No broker, no Redis. The task queue lives in the `agent_tasks` table and is claimed with a single atomic `UPDATE ... RETURNING`. SQLite is adequate for a single-node service; moving to Postgres later means swapping the `db` module and the SQL dialect in a few queries.
- Outbound HTTP uses `reqwest` with redirects disabled and a 30 second timeout. All outbound base URLs come from operator configuration, never from request data (no request-controlled SSRF surface).
- Migrations are embedded in the binary with `sqlx::migrate!`, so the runtime image needs no migration files.

## 3. Assets

| Asset | Why it matters |
|---|---|
| Third-party API keys and OAuth tokens | Grant access to paid services on behalf of a tenant |
| Vault master keys (VAULT_KEYS) | Decrypt every stored credential |
| Human session tokens and agent tokens | Act as a user |
| Tenant data (members, approvals, tasks, subscriptions) | Business data; cross-tenant leakage is the top risk |
| AIGAMERIA webhook secret | Lets an external system enqueue work |
| Email sending capability | Can send mail that looks like the organization |
| Browser runner | Can drive a real browser against allow-listed sites |

## 4. Trust boundaries and actors

| Actor | Trust | Notes |
|---|---|---|
| Human user (session token, 24 h) | Authenticated, may approve | Only actor that can approve tasks |
| Agent (agent token, 30 days, scoped to one tenant) | Authenticated, cannot approve or create tokens or orgs | Created by a human session |
| Tenant admin / owner | Authorized inside their tenant | Owner-only: granting owner role |
| AIGAMERIA Backend v2 | Authenticated by HMAC over a timestamped body | Can only enqueue tasks for tenants explicitly linked to it |
| Hermes | Operator tooling; holds deployment secrets only during install | Never writes application code (see handoff) |
| Upstream providers | Untrusted responses | Parsed defensively; response bodies are never returned to clients |
| Browser runner | Trusted only to report status; output is untrusted data | Receives no vault secrets |

## 5. Threat model (STRIDE summary)

| # | Threat | Category | Controls | Test |
|---|---|---|---|---|
| T1 | Tenant A reads or changes tenant B's data by guessing IDs | Information disclosure, elevation | Every query filters by `tenant_id`; non-members get 404 (no existence leak); agent tokens are scoped to one tenant | `tests/security_tests.rs` tenant isolation tests |
| T2 | Secret leakage through API, logs or task results | Information disclosure | Credential views contain metadata only; `Zeroizing` buffers for decrypted secrets; errors map internal details to "internal error"; task results are provider-derived counts only | `security_tests::secrets_never_in_responses` |
| T3 | Ciphertext swapped between rows or tenants | Tampering | AES-256-GCM with associated data `tenant|credential|provider` | `crypto` unit tests, `vault_tests::ciphertext_bound_to_row` |
| T4 | Key compromise | Information disclosure | Keys come from env or `*_FILE` secrets, never from the database; key ids stored per row; rotation by `rewrap-credentials`; documented rotation procedure | `vault_tests::rewrap_keeps_secrets_readable` |
| T5 | Password guessing / account enumeration | Spoofing | Argon2id hashes; generic login error; dummy hash work for unknown emails; session tokens 32 random bytes; sessions hashed (SHA-256) at rest | `identity_tests::login_errors_are_generic` |
| T6 | Stolen session token | Spoofing | Short TTL (24 h human, 30 d agent, revocable with logout); tokens stored as digests; agent tokens cannot approve | `identity_tests::logout_revokes` |
| T7 | Agent self-approves sensitive action | Elevation | Approval requires a human session, an admin role, and a different user than the requester | `approval_tests::agent_cannot_approve`, `approval_tests::requester_cannot_approve_own` |
| T8 | Payment or account changes without human consent | Elevation | `email.send`, `browser.run`, `account.provision`, `subscription.change` start in `waiting_approval`; no payment executor exists | `approval_tests::sensitive_tasks_wait` |
| T9 | Duplicate execution after retry or redelivery | Tampering | Idempotency keys unique per tenant; AIGAMERIA `event_id` mapped to idempotency key | `worker_tests::idempotent_enqueue` |
| T10 | Worker crash leaves a task stuck | Denial of service | Leases with expiry; expired leases are recovered on each tick; attempt limit moves tasks to failed | `worker_tests::expired_lease_recovered` |
| T11 | Forged or replayed AIGAMERIA webhook | Spoofing, replay | HMAC-SHA256 over `timestamp.body`, constant-time verify, 300 s clock skew window | `aigameria_tests::*` |
| T12 | OAuth code interception or CSRF | Spoofing | Single-use `state` (consumed with DELETE ... RETURNING), 10 min expiry, PKCE S256, membership re-checked at callback; HTTPS-only provider URLs (loopback HTTP allowed for tests) | `oauth_tests::*` |
| T13 | Browser used against arbitrary sites or to solve CAPTCHA/MFA | Elevation, abuse | HTTPS-only, domain allow-list, action allow-list, no credentials in URLs, runner must report `human_required` on challenges, failed tasks are not retried | `browser::tests`, `worker_tests::human_required_not_retried` |
| T14 | Mail injection / spam | Tampering | Address and subject validation (no CR/LF), size limits, approval required before sending | `email::tests` |
| T15 | SSRF through configurable URLs | Information disclosure | No request data reaches an outbound URL; redirects disabled | Code review; documented |
| T16 | Oversized or malformed input exhausts resources | Denial of service | Axum 2 MB body limit; task input capped at 64 KB; step and label limits; provider calls time out | `security_tests::oversized_task_input_rejected` |
| T17 | Injection in SQL | Tampering | All queries use bound parameters; no string-built SQL from request data | `security_tests::sql_metacharacters_are_inert` |
| T18 | Rogue MCP client calling privileged tools | Elevation | MCP tools use the same authorization as REST; no approval tool exists in MCP | `mcp_tests::agent_cannot_approve_via_mcp` |
| T19 | Container escape / over-privileged runtime | Elevation | Non-root user, read-only root filesystem recommended in compose, no Docker socket, single writable volume | `docker-compose.yml` review |
| T20 | Audit gaps | Repudiation | `audit_log` rows for registration, org/member changes, credential create/revoke, token issue, approvals, task enqueue | `identity_tests::audit_written` |

## 6. Data protection

- Passwords: Argon2id (argon2 crate defaults), salted per password.
- Session and agent tokens: 32 random bytes, prefixed `aig_human_` or `aig_agent_`. Only the SHA-256 digest is stored.
- Credentials: AES-256-GCM, 96-bit random nonce per seal, key id stored per row, associated data binds tenant, row id and provider. Decrypted material is held in `Zeroizing` buffers.
- Transport: the engine serves plain HTTP inside the Docker network. TLS termination is the reverse proxy's job (see HERMES_DEPLOYMENT_HANDOFF.md). Cookies are not used.

## 7. Phase plan and verification gates

| Phase | Deliverable | Gate |
|---|---|---|
| 0 | This document | Reviewed by the user |
| 1 | Core crate, config, DB, migrations | `cargo build`, migration applies on empty DB (CI) |
| 2 | Identity, tenancy | Identity and isolation tests (CI) |
| 3 | Vault, crypto | Crypto unit tests, vault tests (CI) |
| 4 | Provider registry, AI adapters | Adapter tests against local mock (CI) |
| 5 | Email outbox | Email validation tests, send path test against mock (CI) |
| 6 | Browser policy and runner client | Policy unit tests (CI) |
| 7 | Subscriptions | Subscription tests (CI) |
| 8 | Task orchestration, worker | Worker tests (CI) |
| 9 | REST, OpenAPI, MCP | API contract and MCP tests (CI) |
| 10 | AIGAMERIA adapter | Signature tests (CI) |
| 11 | Automated suite | `cargo test` green (CI) |
| 12 | Docker, compose, scripts | Docker build (CI) |
| 13 | Acceptance report | Logs pasted from CI |

## 8. Assumptions

- One SQLite database per engine instance; horizontal scaling is out of scope.
- The operator provides the TLS proxy, the browser runner (if browser automation is wanted), the email API account and the OAuth client registrations.
- AI provider credentials are supplied by the user; the engine never generates them.
- Argon2 default cost parameters are acceptable for the target hardware (see RESOURCE_REQUIREMENTS.md).
