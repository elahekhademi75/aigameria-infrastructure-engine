# HERMES deployment handoff

For the operator (Hermes) who installs, configures and integrates this service. **Hermes installs,
configures and integrates only. Hermes does not write, patch or complete application code, tests or
migrations.** If a step needs code, it is a defect in this repository: report it with the failing
command and its output.

Target: one Linux host, Docker Engine 24+, Compose v2. Nothing here connects to or modifies an
existing AIGAMERIA production system.

---

## 0. What gets installed

| Item | Value |
|---|---|
| Binary | `/usr/local/bin/aigameria-infra` (in the image) |
| Container HTTP port | `8080` (published on `127.0.0.1:8080` only) |
| Public hostname | `infra.example.com` (replace) via a TLS reverse proxy |
| Database | SQLite file at `/data/infra.db` in the `infra-data` volume |
| Secrets | `/run/secrets/{vault_keys,aigameria_webhook_secret,email_api_token,browser_runner_token}` |
| Data volume | `infra-data` (the only writable path) |

---

## 1. Install

```bash
# 1.1 Get the repository (the commit you are deploying)
git clone <repository-url> /opt/aigameria-infra
cd /opt/aigameria-infra
git checkout <commit-or-tag>
git rev-parse HEAD          # record this in the deployment log

# 1.2 Create the secret files (never rotates an existing key)
VAULT_ACTIVE_KEY_ID=k1 scripts/init-secrets.sh
ls -l secrets/              # vault_keys.txt and aigameria_webhook_secret.txt must be 600

# 1.3 Create the environment file
cp .env.example .env
$EDITOR .env                # see section 2

# 1.4 Build and start (waits for readiness, writes .deploy/current_tag)
chmod +x scripts/*.sh
scripts/deploy.sh
```

First start applies every migration automatically. There is no separate database creation step.

---

## 2. Required environment variables

Set these in `.env` (read by Docker Compose). Secret values stay in `secrets/`, not here.

| Variable | Required | Example | Notes |
|---|---|---|---|
| `BIND_ADDR` | yes | `0.0.0.0:8080` | Inside the container |
| `DATABASE_URL` | yes | `sqlite:/data/infra.db` | Must be under the writable volume |
| `VAULT_ACTIVE_KEY_ID` | yes | `k1` | Must match an id in `secrets/vault_keys.txt` |
| `PUBLIC_BASE_URL` | for OAuth | `https://infra.example.com` | Used to build the OAuth redirect URI |
| `VAULT_KEYS` or `VAULT_KEYS_FILE` | yes | via file | `docker-compose.yml` sets `VAULT_KEYS_FILE` |
| `AIGAMERIA_WEBHOOK_SECRET` / `_FILE` | for AIGAMERIA | via file | At least 32 characters |
| `EMAIL_API_URL` | no | `https://api.postmarkapp.com/email` | Default is Postmark's documented endpoint |
| `EMAIL_API_TOKEN` / `_FILE` | for email | Postmark server token | Empty file disables sending |
| `EMAIL_FROM` | for email | `infra@yourdomain.tld` | Must be a confirmed Postmark sender signature |
| `BROWSER_RUNNER_URL` | for browser | `http://runner:8090` | Must be https unless it is loopback |
| `BROWSER_RUNNER_TOKEN` / `_FILE` | for browser | shared bearer token | Matches the runner's token |
| `BROWSER_ALLOWED_DOMAINS` | for browser | `example.com,shop.example` | Comma separated; subdomains allowed |
| `OAUTH_PROVIDERS_FILE` | for OAuth | `/etc/aigameria/oauth_providers.json` | Mount it read-only; see section 6 |
| `WORKER_ENABLED` | no | `true` | `false` on an API-only node |
| `RUST_LOG` | no | `info` | `debug` logs more, never payloads |

Every `NAME` can be given as `NAME_FILE=/path`. The service refuses to start when
`VAULT_ACTIVE_KEY_ID` names a key that is not in `VAULT_KEYS`, when a vault key does not decode to
32 bytes, when `AIGAMERIA_WEBHOOK_SECRET` is shorter than 32 characters, or when a configured URL is
not https (loopback http is allowed for local runners).

---

## 3. Database setup

No manual step is required:

- `scripts/deploy.sh` starts the container, which creates `/data/infra.db` and applies migrations.
- To apply migrations without starting the API:
  `docker compose run --rm infra migrate`
- To inspect:
  `docker compose exec infra sh` is **not** available (no shell in the image). Use
  `docker compose run --rm --entrypoint sh infra -c '<command>'` only if you accept that sh is absent;
  instead use `sqlite3` on the host against a copy made with `scripts/backup.sh`.

Database files: `infra.db`, plus `infra.db-wal` and `infra.db-shm` while running. Back up with
`scripts/backup.sh` (a consistent copy), never by copying `infra.db` alone.

---

## 4. Secret initialization

Created by `scripts/init-secrets.sh`:

| File | Content | Who else needs it |
|---|---|---|
| `secrets/vault_keys.txt` | `k1:<base64 of 32 random bytes>` | Nobody. Never leaves the host |
| `secrets/aigameria_webhook_secret.txt` | 64 hex characters | AIGAMERIA Backend v2 (as the shared HMAC secret) |
| `secrets/email_api_token.txt` | Postmark server token | Nobody. You paste it in yourself |
| `secrets/browser_runner_token.txt` | Shared bearer token | The browser runner |

Rules:

- File mode `600`, directory `700`; `secrets/` is in `.gitignore` and `.dockerignore`.
- The vault key file may hold several keys for rotation (`k1:...,k2:...`, one per line). Add a key,
  set `VAULT_ACTIVE_KEY_ID` to it, restart, run `docker compose exec infra
  /usr/local/bin/aigameria-infra rewrap-credentials`, verify, then remove the old key. Full
  procedure: [SECURITY.md](SECURITY.md) section 3.
- Never commit these files, paste them into a chat, or put them in `.env`.

---

## 5. Service startup

```bash
docker compose up -d          # or: scripts/deploy.sh
docker compose logs -f infra  # expect "listening" with the bind address
docker compose ps             # status must become healthy
```

The container health check runs `aigameria-infra healthcheck`, which calls `/ready` on itself.

---

## 6. Port and reverse proxy

The container listens on `8080` and is published on `127.0.0.1:8080` only. Put TLS in front and do
not expose 8080 publicly.

nginx example (TLS certificates from your usual source):

```nginx
server {
    listen 443 ssl http2;
    server_name infra.example.com;

    ssl_certificate     /etc/letsencrypt/live/infra.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/infra.example.com/privkey.pem;

    client_max_body_size 2m;            # matches the engine's 2 MB body limit

    location / {
        proxy_pass         http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Forwarded-Proto https;
        proxy_read_timeout 60s;         # AI calls can take up to the 30 s client timeout
    }
}
server {
    listen 80;
    server_name infra.example.com;
    return 301 https://$host$request_uri;
}
```

Requirements:

- TLS 1.2 or newer, HSTS if you can, and the hostname must match `PUBLIC_BASE_URL`.
- Do not buffer or rewrite request bodies on `/v1/integrations/aigameria/events`: the HMAC covers the
  exact body bytes.
- Keep the default 2 MB body limit; sizes above it are refused with 413.
- Firewall: allow 443 from the internet; allow 8080 only from the proxy. If the browser runner runs on
  another host, allow the engine to reach it on its port.

Optional sanity checks: `/health` needs no token, `/ready` returns 503 when the database is
unreachable, `/v1/orgs` without a token returns 401.

---

## 7. MCP Gateway connection

Register this engine as one upstream MCP server in the gateway:

| Gateway field | Value |
|---|---|
| URL | `https://infra.example.com/mcp` |
| Transport | Streamable HTTP (POST, JSON-RPC 2.0) |
| Auth header | `authorization: Bearer <agent token>` |
| Health probe | `POST https://infra.example.com/mcp` with `{"jsonrpc":"2.0","id":1,"method":"ping"}` → `200` |

1. A human admin creates an agent token for the organization:
   `POST /v1/orgs/{org_id}/agent-tokens` with `{"label":"mcp-gateway","days":30}`.
2. Store that token in the gateway's secret store; it is the gateway's identity towards the engine and
   it is limited to that one organization.
3. Expect the tools listed in [mcp/tools.json](../mcp/tools.json): `list_providers`,
   `list_credentials`, `enqueue_task`, `get_task`, `list_tasks`, `list_subscriptions`.

The gateway must not use a human token (403) and must not expect an approval tool: there is none.
When the agent token expires (default 30 days or less), issue a new one and update the gateway. Note
the expiry date in the deployment log.

---

## 8. AIGAMERIA Backend integration

1. An owner of the organization links the tenant:
   ```bash
   curl -fsS -X POST https://infra.example.com/v1/orgs/$ORG/aigameria-link \
     -H "authorization: Bearer $OWNER_TOKEN" -H 'content-type: application/json' \
     -d '{"external_tenant_id":"tenant-1"}'
   ```
   Expect `204`. A second link for the same organization or tenant returns `409`.
2. Give AIGAMERIA the value of `secrets/aigameria_webhook_secret.txt` through its own secret store
   (never in a ticket or chat).
3. AIGAMERIA signs `timestamp.body` with HMAC-SHA256 and sends
   `x-aigameria-timestamp` and `x-aigameria-signature: sha256=<hex>` to
   `POST https://infra.example.com/v1/integrations/aigameria/events`. Contract:
   [AIGAMERIA_INTEGRATION.md](AIGAMERIA_INTEGRATION.md).
4. AIGAMERIA reads results with `GET /v1/orgs/{org_id}/tasks/{task_id}` using a session it holds.

No code changes are needed on either side beyond configuration described here.

---

## 9. Health verification

```bash
BASE=https://infra.example.com

curl -fsS $BASE/health                                     # {"status":"ok"}
curl -fsS $BASE/ready                                      # {"status":"ready"}, 503 if DB is down
docker compose ps                                          # healthy
docker compose exec infra /usr/local/bin/aigameria-infra healthcheck  # exit code 0
docker compose logs --tail=50 infra                         # no "error" lines at start
curl -s -o /dev/null -w '%{http_code}\n' $BASE/v1/orgs      # 401 without a token
```

---

## 10. End-to-end acceptance commands

Run these against the deployment. Replace `$BASE`, and use a mailbox you own for the email step.

```bash
BASE=https://infra.example.com

# 10.1 Identity and tenancy
curl -fsS -X POST $BASE/v1/auth/register -H 'content-type: application/json' \
  -d '{"email":"owner@yourdomain.tld","password":"a long passphrase here","display_name":"Owner"}'
TOKEN=$(curl -fsS -X POST $BASE/v1/auth/login -H 'content-type: application/json' \
  -d '{"email":"owner@yourdomain.tld","password":"a long passphrase here"}' | jq -r .token)
ORG=$(curl -fsS -X POST $BASE/v1/orgs -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"name":"Acceptance"}' | jq -r .id)
curl -fsS $BASE/v1/orgs -H "authorization: Bearer $TOKEN" | jq .

# 10.2 Credential vault (needs a real AI key from the operator)
CRED=$(curl -fsS -X POST $BASE/v1/orgs/$ORG/credentials -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"provider":"openai","label":"acceptance","api_key":"'"$OPENAI_API_KEY"'"}' | jq -r .id)
curl -fsS $BASE/v1/orgs/$ORG/credentials -H "authorization: Bearer $TOKEN" | jq .
# The list must show no secret: grep for the key and expect no output
curl -fsS $BASE/v1/orgs/$ORG/credentials -H "authorization: Bearer $TOKEN" \
  | grep -c "$OPENAI_API_KEY" || echo "no secret in response"

# 10.3 AI task end to end
TASK=$(curl -fsS -X POST $BASE/v1/orgs/$ORG/tasks -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"kind":"ai.complete","input":{"credential_id":"'"$CRED"'","model":"gpt-4o-mini",
       "prompt":"Reply with the single word: ready"},"idempotency_key":"acc-1"}' | jq -r .id)
sleep 5
curl -fsS $BASE/v1/orgs/$ORG/tasks/$TASK -H "authorization: Bearer $TOKEN" | jq '.status, .result'
# Expect status "succeeded" and result.text containing "ready"

# 10.4 Idempotency: the same key returns the same task and does not run twice
curl -fsS -X POST $BASE/v1/orgs/$ORG/tasks -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"kind":"ai.complete","input":{"credential_id":"'"$CRED"'","model":"gpt-4o-mini",
       "prompt":"ignored"},"idempotency_key":"acc-1"}' | jq '.id, .status'
# Expect the same id and no second task

# 10.5 Approval gate (sensitive action)
MAIL=$(curl -fsS -X POST $BASE/v1/orgs/$ORG/tasks -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"kind":"email.send","input":{"to":"you@yourdomain.tld","subject":"Acceptance",
       "text_body":"Hello"}}' | jq -r .id)
sleep 5
curl -fsS $BASE/v1/orgs/$ORG/tasks/$MAIL -H "authorization: Bearer $TOKEN" | jq -r .status
# Expect "waiting_approval": nothing was sent yet

# 10.6 The requester cannot approve their own task
curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/v1/orgs/$ORG/tasks/$MAIL/approve \
  -H "authorization: Bearer $TOKEN"
# Expect 403

# 10.7 A second admin approves on a second human session, then the mail is sent once
curl -fsS -X POST $BASE/v1/orgs/$ORG/agent-tokens -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"label":"acceptance","days":1}' | jq -r .token > /tmp/agent.jwt
AGENT=$(cat /tmp/agent.jwt)
curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/v1/orgs/$ORG/tasks/$MAIL/approve \
  -H "authorization: Bearer $AGENT"
# Expect 403: agents cannot approve
# With a human admin session: approve, then poll until "succeeded" or "failed"

# 10.8 Agent token is limited to its organization
curl -s -o /dev/null -w '%{http_code}\n' $BASE/v1/orgs/00000000-0000-0000-0000-000000000000/tasks \
  -H "authorization: Bearer $AGENT"
# Expect 404

# 10.9 MCP handshake and a tool call
curl -fsS -X POST $BASE/mcp -H "authorization: Bearer $AGENT" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | jq .result.protocolVersion
curl -fsS -X POST $BASE/mcp -H "authorization: Bearer $AGENT" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | jq '.result.tools[].name'
curl -fsS -X POST $BASE/mcp -H "authorization: Bearer $AGENT" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}' \
  | jq '.result.isError'
# Expect false, and the task list of this organization only

# 10.10 Signed AIGAMERIA event
BODY='{"event_id":"evt-acceptance-1","tenant_id":"tenant-1","kind":"email.send","input":{"to":"you@yourdomain.tld","subject":"From AIGAMERIA","text_body":"Hello"}}'
TS=$(date +%s)
SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$(cat secrets/aigameria_webhook_secret.txt)" \
  | sed 's/^.*= //')
curl -fsS -X POST $BASE/v1/integrations/aigameria/events \
  -H 'content-type: application/json' -H "x-aigameria-timestamp: $TS" \
  -H "x-aigameria-signature: sha256=$SIG" --data-binary "$BODY" | jq .
# Expect {"id":"...","status":"waiting_approval","created":true}
# Repeat the identical call: same id, "created": false
# Change one character of BODY: expect 401
```

Tenant isolation check: create a second user and organization, and confirm that the second
organization's token gets `404` for every path under the first organization's id (see
`tests/security.rs` for the exact list).

---

## 11. Backup

```bash
scripts/backup.sh                     # consistent copy into ./backups on the host
# Schedule it, for example daily at 03:15:
#   15 3 * * * cd /opt/aigameria-infra && scripts/backup.sh >> /var/log/aigameria-backup.log 2>&1
```

Retention suggestion: 7 daily, 4 weekly, and one before every deploy (the deploy script writes
`pre-deploy-<tag>.db` into the data volume automatically). Keep copies off the host. A backup holds
sealed credentials; treat it like the `secrets/` directory: anyone with both can read the secrets, so
store them separately.

---

## 12. Rollback

Image only (the rest of the schema did not change):

```bash
scripts/rollback.sh
```

Image plus database (needed if the previous image cannot read the new schema; migrations are
forward-only):

```bash
scripts/rollback.sh pre-deploy-<tag>.db
```

The script stops the service, restores the file inside the volume, removes the WAL and SHM files,
starts the previous image and waits for readiness. Manual equivalent:

```bash
docker compose stop infra
docker compose run --rm --entrypoint sh infra -c \
  "cp /data/pre-deploy-<tag>.db /data/infra.db.restore && mv /data/infra.db.restore /data/infra.db && rm -f /data/infra.db-wal /data/infra.db-shm"
IMAGE_TAG=<previous-tag> docker compose up -d
```

If a rollback crosses a key rotation, the previous image also needs the old vault key in
`secrets/vault_keys.txt`; keep the old key until the rollout is settled.

---

## 13. Known limitations

- One node, one SQLite file; horizontal scaling is not supported.
- No payment execution, and no provider billing API calls. Subscription cancellation is a manual
  provider-side step after approval.
- Third-party account creation is not automated; `account.provision` ends as `human_required`.
- Browser automation needs a separately deployed runner and stops at any CAPTCHA or MFA.
- OAuth needs `OAUTH_PROVIDERS_FILE` and the client secret in the environment variable that the file
  names; no provider is preconfigured.
- Two AI providers only (OpenAI, Anthropic). Another provider needs a code change.
- No outbound result webhook; AIGAMERIA polls task state.
- No built-in rate limiting; add it at the reverse proxy.
- `/mcp` accepts no `GET` (no server-initiated stream) and no session id; every POST is independent.
- The service is verified by CI only after the first push; see [ACCEPTANCE_REPORT.md](ACCEPTANCE_REPORT.md).
