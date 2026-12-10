# AIGAMERIA Infrastructure Engine

A standalone Rust microservice for multi-tenant infrastructure orchestration: personal and
organization identities, an encrypted credential vault, AI provider adapters, approval-gated
automation, persistent agent tasks, an approval-aware REST API and an MCP endpoint for agents.

It is its own Git repository. It does not depend on, connect to or modify AIGAMERIA Backend v2,
Petros, the MCP Gateway or any other existing AIGAMERIA service. Integration with those systems is
by HTTP at their edges, configured by the operator.

> Honest status: the code in this repository has **not been compiled or run here**. All checks
> (`cargo fmt --check`, `cargo clippy`, `cargo test`, the Docker build and a container smoke
> test) run in GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)). What the CI
> actually reported, including logs, is recorded in
> [docs/ACCEPTANCE_REPORT.md](docs/ACCEPTANCE_REPORT.md). Read that file before trusting any
> claim about behaviour. `Cargo.lock` is resolved by CI on the first run; download it from the
> workflow artifacts and commit it (see the report for the exact reason).

## What it does

- **Identity and tenancy**: users with Argon2id passwords, organizations with owner/admin/member
  roles, human sessions (24 h) and agent tokens bound to one organization (up to 30 days).
- **Credential vault**: AES-256-GCM with named keys from the environment or secret files, ciphertext
  bound to its tenant and row, rotation by re-encryption, and metadata-only API responses.
- **AI providers**: OpenAI and Anthropic adapters using their documented endpoints, with
  credentials verified before they are stored.
- **Approval gate**: `email.send`, `browser.run`, `account.provision` and `subscription.change` never
  run until a human admin other than the requester approves. Agents have no approval tool.
- **Background tasks**: a persistent queue in SQLite with leases, automatic recovery of expired
  leases, retry with exponential backoff, and idempotency keys.
- **REST API** with an OpenAPI document, and an **MCP server** (Streamable HTTP, JSON-RPC 2.0)
  with tool schemas for agents.
- **AIGAMERIA Backend v2 adapter**: signed, replay-protected, idempotent inbound events, with
  every external tenant mapped to exactly one organization.

## Quick start (local, no Docker)

```bash
cp .env.example .env                     # edit VAULT_ACTIVE_KEY_ID / DATABASE_URL as needed
export VAULT_ACTIVE_KEY_ID=k1
export VAULT_KEYS="k1:$(openssl rand -base64 32)"
export DATABASE_URL="sqlite:data/infra.db"
cargo run -- serve                     # applies migrations on start, listens on 0.0.0.0:8080
curl -fsS http://127.0.0.1:8080/ready
```

First use:

```bash
curl -fsS -X POST http://127.0.0.1:8080/v1/auth/register \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"a long passphrase","display_name":"You"}'
TOKEN=$(curl -fsS -X POST http://127.0.0.1:8080/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"a long passphrase"}' | jq -r .token)
ORG=$(curl -fsS -X POST http://127.0.0.1:8080/v1/orgs -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"name":"My org"}' | jq -r .id)
```

## Commands

| Command | Purpose |
|---|---|
| `aigameria-infra serve` (default) | Apply migrations, start the API and the worker |
| `aigameria-infra migrate` | Apply migrations and exit (used by deployment scripts) |
| `aigameria-infra rewrap-credentials` | Re-encrypt credentials under the active vault key |
| `aigameria-infra backup <path>` | Write a consistent copy of the database |
| `aigameria-infra healthcheck` | Ask the running service for `/ready` (used by Docker) |

## API surface

| Method | Path | Auth |
|---|---|---|
| GET | `/health`, `/ready` | none |
| POST | `/v1/auth/register`, `/v1/auth/login` | none |
| POST | `/v1/auth/logout` | session |
| GET, POST | `/v1/orgs` | session |
| POST | `/v1/orgs/{org_id}/members` | admin/owner |
| GET, POST | `/v1/orgs/{org_id}/credentials` | member / admin |
| DELETE | `/v1/orgs/{org_id}/credentials/{credential_id}` | admin |
| POST | `/v1/orgs/{org_id}/oauth/{provider}/start` | admin |
| GET | `/v1/oauth/callback` | state (single use) |
| GET, POST | `/v1/orgs/{org_id}/tasks` | member |
| GET | `/v1/orgs/{org_id}/tasks/{task_id}` | member |
| POST | `/v1/orgs/{org_id}/tasks/{task_id}/approve`, `/reject` | admin human other than the requester |
| POST | `/v1/orgs/{org_id}/agent-tokens` | admin human |
| GET, POST | `/v1/orgs/{org_id}/subscriptions` | member / admin |
| POST | `/v1/orgs/{org_id}/aigameria-link` | owner |
| POST | `/v1/integrations/aigameria/events` | HMAC signature |
| POST | `/mcp` | agent token |

The full contract, including request schemas and error codes, is
[openapi/openapi.json](openapi/openapi.json). MCP tool schemas are
[mcp/tools.json](mcp/tools.json).

## Configuration

Every variable can be given as `NAME_FILE=/path` instead of `NAME`, for Docker secrets. See
[.env.example](.env.example). Secrets (`VAULT_KEYS`, `AIGAMERIA_WEBHOOK_SECRET`,
`EMAIL_API_TOKEN`, `BROWSER_RUNNER_TOKEN`) are never stored in the database or returned by the API.

## Deployment

```bash
scripts/init-secrets.sh     # creates secrets/ (vault key, webhook secret)
cp .env.example .env        # then edit
scripts/deploy.sh           # build, start, wait for readiness, record the image tag
scripts/backup.sh           # consistent database copy into ./backups
scripts/rollback.sh         # return to the previously deployed image
```

The image runs as a non-root user, listens on `127.0.0.1:8080` on the host, and expects a
TLS-terminating reverse proxy in front of it. Exact steps are in
[docs/HERMES_DEPLOYMENT_HANDOFF.md](docs/HERMES_DEPLOYMENT_HANDOFF.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, module map, task lifecycle, tenancy |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, actors, threat table with controls and tests |
| [docs/SECURITY.md](docs/SECURITY.md) | Controls, key management, rotation, hardening |
| [docs/HERMES_DEPLOYMENT_HANDOFF.md](docs/HERMES_DEPLOYMENT_HANDOFF.md) | Exact installation and acceptance commands |
| [docs/INTEGRATION_HERMES.md](docs/INTEGRATION_HERMES.md) | Endpoints, auth, MCP handshake and tool calls |
| [docs/AIGAMERIA_INTEGRATION.md](docs/AIGAMERIA_INTEGRATION.md) | Backend v2 contract and signed events |
| [docs/RESOURCE_REQUIREMENTS.md](docs/RESOURCE_REQUIREMENTS.md) | CPU, memory, disk, network, scaling |
| [docs/ACCEPTANCE_REPORT.md](docs/ACCEPTANCE_REPORT.md) | What was verified, with CI logs and limits |

## Known limitations

- One node. SQLite is a single-file database with one writer; horizontal scaling needs a change to
  Postgres (the `db` module and a few queries) and is not implemented.
- No payment execution. Subscriptions are recorded; cancellations are approval-gated and left for a
  human at the provider.
- Account creation on third-party sites is not automated; the task becomes `human_required`.
- Browser automation needs a separately deployed runner service and stops on any CAPTCHA or MFA.
- OAuth is configured through `OAUTH_PROVIDERS_FILE`; only two providers with API keys are registered
  as AI providers (OpenAI, Anthropic).
- No webhook delivery out of the engine; AIGAMERIA polls task status through its adapter.
