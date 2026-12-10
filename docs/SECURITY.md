# Security

This document describes the controls in the code and how to operate them. The threat table with the
tests that cover each threat is [THREAT_MODEL.md](THREAT_MODEL.md).

## 1. Authentication

| Actor | Credential | Lifetime | Stored as | Code |
|---|---|---|---|---|
| Human | Password (Argon2id) then bearer token | 24 h, revocable | Token SHA-256 digest | `identity` |
| Agent | Bearer token issued by an admin | 1-30 days | Token SHA-256 digest | `identity` |
| AIGAMERIA Backend v2 | HMAC-SHA256 over `timestamp.body` | 300 s window | Shared secret in env/secret file | `aigameria` |

- Passwords must be 12-1024 characters; a login attempt against an unknown email still performs a
  hash verification, and both failure cases return the same 401 body.
- Sessions are revoked on logout (`revoked = 1`). There is no refresh token.
- Agent tokens carry `org_id`; every organization route compares it against the path before touching
  data. A token for one organization cannot act in another (404, not 403, so existence is not
  revealed).

## 2. Authorization

Roles: `owner > admin > member`. Rules are enforced in one place (`tenancy::Actor`):

| Action | Member | Admin | Owner | Agent (any role) |
|---|---|---|---|---|
| Read tasks, credentials metadata, subscriptions | yes | yes | yes | own organization only |
| Queue tasks | yes | yes | yes | own organization only |
| Approve or reject tasks | no | yes, not own request | yes, not own request | **never** |
| Create, revoke credentials | no | yes | yes | never |
| Issue agent tokens | no | yes | yes | never |
| Manage subscriptions | no | yes | yes | never |
| Add members | no | yes (not owner role) | yes (any role) | never |
| Create organizations | yes | yes | yes | never |
| Link an AIGAMERIA tenant | no | no | yes | never |

Approval of a sensitive task is the only way to move it from `waiting_approval` to `queued`, and
`tasks::decide` refuses any caller for whom `Actor::can_manage()` is false or whose user id equals
the requester's.

## 3. Credential vault and key management

- Algorithm: AES-256-GCM, 96-bit random nonce per encryption, 128-bit tag.
- Keys live only in the environment or in secret files: `VAULT_KEYS="id1:base64(32),id2:base64(32)"`,
  or `VAULT_KEYS_FILE=/run/secrets/vault_keys`. Keys are never written to the database, logged or
  returned.
- Associated data binds a ciphertext to `org_id|credential_id|provider`; a ciphertext copied to
  another row or tenant fails to decrypt.
- Plaintext is held in `Zeroizing<Vec<u8>>` and dropped after the provider call.
- API keys are verified against the provider before storage, so a rejected key is not kept.

### Key rotation procedure

1. Generate a new key: `openssl rand -base64 32`.
2. Add it to `VAULT_KEYS` and set `VAULT_ACTIVE_KEY_ID` to its id; keep the old key in the list.
3. Restart the service (new key material is read at start).
4. Run `docker compose exec infra /usr/local/bin/aigameria-infra rewrap-credentials`. It re-encrypts
   every row whose `key_id` differs from the active id and prints the count. It is safe to run twice.
5. Verify: `/ready` is 200, and one `ai.complete` task for a stored credential succeeds.
6. Remove the old key from `VAULT_KEYS` and restart.

Removing a key before step 4 completes makes the rows that still use it unreadable. Stop and
investigate if `rewrap-credentials` reports an error; it changes nothing for a row it cannot decrypt.

### Secret rotation (webhook, email, runner)

Replace the value in the secret file, restart the service, and update the sender side:
- `AIGAMERIA_WEBHOOK_SECRET` must match the secret configured in AIGAMERIA Backend v2.
- `EMAIL_API_TOKEN` is a Postmark server token.
- `BROWSER_RUNNER_TOKEN` must match the runner's expected bearer token.

## 4. Secret handling in responses and logs

- `CredentialView` has no ciphertext and no plaintext field; the only `writeOnly` schema in the
  OpenAPI document is the `api_key` request field.
- Provider responses are never forwarded. Task results contain the model's reply text, a provider
  message id, browser text, or a status — nothing derived from a stored secret.
- `ApiError::Internal` logs the detail server-side and returns `{"error":{"code":"internal",
  "message":"internal error"}}`.
- Request bodies are never logged. `tracing` logs addresses, counts and error strings from the database
  layer, not request payloads.

## 5. Sensitive actions need a person

`email.send`, `browser.run`, `account.provision` and `subscription.change` are created in
`waiting_approval`. Nothing in the codebase can execute a payment, and no route or tool can approve a
task without a human admin session.

- `account.provision` exists to record intent. Its executor returns `human_required`; it never creates
  an account anywhere.
- `subscription.change` only updates the local record and reports
  `provider_action_required: true`.
- Nothing in the repository attempts to solve CAPTCHAs or bypass MFA. The browser policy offers only
  `navigate` (https, allow-listed host) and `read_text`; the runner must answer `human_required` on a
  challenge, and that outcome is never retried.

## 6. Auditing

`audit_log` records: `user.register`, `session.login`, `session.logout`, `org.create`,
`membership.set`, `credential.create`, `credential.revoke`, `agent_token.issue`, `task.enqueue`,
`task.approve`, `task.reject`, `oauth.start`, `aigameria.link`, `email.sent`. Each row has the
organization, the acting user (null where a signature authenticated the request), the action, the
target and the time.

## 7. Transport and deployment hardening

- The service speaks HTTP only inside the Docker network and publishes on `127.0.0.1:8080`; TLS is the
  reverse proxy's job. Cookies are not used, so CSRF protection rests on the bearer token model.
- The image runs as UID 10001 with no shell, `read_only: true`, `cap_drop: ALL`,
  `no-new-privileges: true`, and a single writable volume for the database.
- Secrets are mounted files (`/run/secrets/...`), not environment values in the compose file, so they
  do not appear in `docker inspect`.
- Redirects are disabled on outbound HTTP; all base URLs are operator configured (no request-controlled
  SSRF).
- Request bodies are capped at 2 MB; task input at 64 KB.

## 8. Client IP addresses and rate limiting

The service does not rate limit. Put limits at the reverse proxy (for example, a request rate limit per
IP on `/v1/auth/*` and a lower one on `/mcp`). The engine trusts no forwarding header: reject direct
public access to port 8080 at the host firewall.

## 9. Handling an incident

1. Stop public access at the proxy, keep the container running for evidence.
2. Take a database copy with `scripts/backup.sh`.
3. Revoke the affected sessions: `UPDATE sessions SET revoked = 1 WHERE user_id = '<id>';`.
4. If a vault key may have leaked, rotate it with the procedure above; if the database leaked, rotate
   every credential stored in it at the provider, then delete the rows.
5. Rotate `AIGAMERIA_WEBHOOK_SECRET`, `EMAIL_API_TOKEN` and `BROWSER_RUNNER_TOKEN` if relevant.
6. Review `audit_log` for the affected window: `SELECT * FROM audit_log WHERE org_id = '<id>' ORDER BY id;`.

## 10. What this service does not protect against

- An operator with read access to the secret files and the database can decrypt credentials. Physical
  and file-level access control is the host's responsibility.
- A compromised admin session can issue agent tokens and approve its own organization's tasks (but not
  the tasks it requested). Two-person approval is only between requester and approver.
- SQLite is a single file; an attacker with write access to it can corrupt data even though they cannot
  read sealed credentials.
