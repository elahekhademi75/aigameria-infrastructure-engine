# AIGAMERIA Backend v2 integration

The engine and AIGAMERIA Backend v2 meet at two places: a signed inbound webhook (AIGAMERIA → engine)
and the REST API (engine → AIGAMERIA, polling task status). There is no other coupling: no shared
database, no shared code, and no deployment dependency.

## 1. Tenancy mapping

Each external AIGAMERIA tenant maps to exactly one engine organization:

```sql
CREATE TABLE aigameria_links (
    org_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    external_tenant_id TEXT NOT NULL UNIQUE,
    linked_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
```

An owner links it with `POST /v1/orgs/{org_id}/aigameria-link` and
`{"external_tenant_id":"tenant-1"}`. The link is one-to-one in both directions: one organization per
tenant, one tenant per organization (409 on a second attempt). An event for an unlinked tenant gets
404 and creates nothing.

The user who linked the tenant is recorded as the requester of tasks that arrive through the webhook
(`requester_kind = 'aigameria'`), so approval rules and audit stay meaningful.

## 2. Inbound event contract

`POST /v1/integrations/aigameria/events`

Headers:

| Header | Value |
|---|---|
| `content-type` | `application/json` |
| `x-aigameria-timestamp` | Unix seconds, as a string |
| `x-aigameria-signature` | `sha256=<hex>` |

Body:

```json
{
  "event_id": "evt_01HV...",
  "tenant_id": "tenant-1",
  "kind": "ai.complete",
  "input": { "credential_id": "…", "model": "gpt-4o-mini", "prompt": "Summarise this" }
}
```

`kind` and `input` follow the same rules as `POST /v1/orgs/{org_id}/tasks`. `email.send`,
`browser.run`, `account.provision` and `subscription.change` arrive as `waiting_approval` and need a
person. AIGAMERIA therefore cannot use the webhook to send mail or drive a browser without approval.

## 3. Signature

```
signature = "sha256=" + hex( HMAC-SHA256( secret, timestamp + "." + raw_body ) )
```

- `secret` is `AIGAMERIA_WEBHOOK_SECRET` on both sides (at least 32 characters; the engine refuses to
  start with a shorter one).
- `raw_body` is the exact byte sequence received; re-serialising the JSON changes the bytes and fails
  verification.
- Comparison is constant time, and a timestamp more than 300 seconds from the server clock is refused
  (replay window). Combining a fresh timestamp with a stale body is not possible: the timestamp is part
  of the signed string.
- Failures: bad signature or stale timestamp → 401; unlinked tenant → 404.

A sender in another language, for reference:

```python
import hmac, hashlib, time, json, requests
body = json.dumps(payload, separators=(",", ":")).encode()
ts = str(int(time.time()))
sig = "sha256=" + hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
requests.post(url, data=body, headers={
    "content-type": "application/json",
    "x-aigameria-timestamp": ts,
    "x-aigameria-signature": sig,
})
```

## 4. Responses and idempotency

| Status | Meaning |
|---|---|
| 202 | Accepted. Body: `{"id": "...", "status": "queued"\|"waiting_approval", "created": true}` |
| 202 | Redelivery of a known `event_id`. Same `id`, `created: false`, no second task |
| 400 | Body or input invalid |
| 401 | Bad signature, stale timestamp, or integration not configured |
| 404 | Tenant not linked |
| 503 | Database unavailable |

The idempotency key is `aigameria:<event_id>`, unique per organization. AIGAMERIA can therefore
retry a delivery freely; the engine answers with the original task.

## 5. Polling results (engine → AIGAMERIA)

AIGAMERIA reads task state with its reserved link owner's session, or through a human admin's session:
`GET /v1/orgs/{org_id}/tasks/{task_id}`. The reply carries `status`
(`waiting_approval`, `queued`, `running`, `succeeded`, `failed`, `rejected`, `human_required`),
`attempts`, `last_error` and `result`.

Terminal states are `succeeded`, `failed`, `rejected` and `human_required`. `human_required` means a
person must act (a CAPTCHA on a browsed page, or an account that must be created by hand); it is not
retried.

The engine does not push results back to AIGAMERIA. If push delivery becomes a requirement, it needs a
signed outbound webhook with its own replay protection and retry policy; it is not part of this version.

## 6. AI integration through the engine

AIGAMERIA does not need a provider key of its own: an organization admin stores the key once
(`POST /v1/orgs/{org_id}/credentials`, verified with the provider), and AIGAMERIA queues
`ai.complete` tasks referring to `credential_id`. The key never leaves the engine, and AIGAMERIA never
sees it. The result carries the model's reply text, the provider id and the model id.

Supported providers in this version: `openai` (`POST /v1/chat/completions`) and `anthropic`
(`POST /v1/messages`). Adding a provider means a new entry in `PROVIDERS` and a branch in
`providers::base_url`, `auth_headers`, `verify` and `complete`.
