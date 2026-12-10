# Resource requirements

## 1. Container

| Resource | Minimum | Recommended | Notes |
|---|---|---|---|
| CPU | 1 vCPU | 2 vCPU | Argon2id hashing and TLS (if terminated here) are the peaks |
| RAM | 128 MB | 512 MB | See section 2; Argon2id uses ~19 MiB per concurrent hash |
| Disk (image) | ~120 MB | ~250 MB | Debian slim + CA certificates + the binary |
| Disk (data) | 200 MB | 5 GB | SQLite file plus WAL; see section 3 |
| Network | Outbound HTTPS, inbound 443 at the proxy | same | See section 4 |
| Swap | none needed | none | The process holds no large buffers |

One container per host. The API and the background worker run in the same process; set
`WORKER_ENABLED=false` on a node that should only serve requests (not needed for the single-node
deployment described in the handoff).

## 2. Memory

| Component | Use |
|---|---|
| Idle process (tables, 8 pool connections, tracing) | 25-60 MB |
| One Argon2id verification (default params) | ~19 MiB while running |
| One in-flight task (input 64 KB, provider reply) | a few MB |
| SQLite page cache (per connection, default) | up to 2 MB per connection, 8 connections |

Argon2id is the dominant cost: five simultaneous logins need roughly 100 MB on top of the base. If
you expect many parallel logins, raise RAM to 1 GB or rate limit `/v1/auth/*` at the proxy.

## 3. Disk

- `infra.db` starts at ~100 KB after migrations.
- Rows per month, rough: 10 000 tasks ≈ 10 MB (input, result, errors), 10 000 audit rows ≈ 1 MB.
- `infra.db-wal` can grow to the size of an uncommitted burst; it stays small under the workload
  here (one writer). It is removed by checkpointing when the service is idle.
- Backups (`VACUUM INTO`) are the size of the live database each; keep 12 and reserve twice that.

Recommended: 5 GB for data and backups on a busy deployment, 200 MB for a small one. Monitor with
`du -sh /var/lib/docker/volumes/<project>_infra-data`.

## 4. Network

Outbound HTTPS (443) to:

| Destination | When | Why |
|---|---|---|
| `api.openai.com` (or `OPENAI_BASE_URL`) | On key verification and `ai.complete` | Provider API |
| `api.anthropic.com` (or `ANTHROPIC_BASE_URL`) | Same | Provider API |
| `api.postmarkapp.com` (or `EMAIL_API_URL`) | `email.send` | Sending mail |
| Your OAuth provider's token endpoint | OAuth callback | Token exchange |
| The browser runner (internal) | `browser.run` | Browser automation |

Inbound: only from the reverse proxy on `127.0.0.1:8080`. No inbound connection from any provider
is needed (no webhook receiver except AIGAMERIA's, which comes through the proxy).

DNS must resolve the provider hosts. If the host uses an egress proxy, configure it at the Docker
daemon level; this service does not read proxy environment variables.

## 5. Database and write load

- One writer. Writes per request: 1-3 (`agent_tasks` insert, `audit_log` insert, session insert).
- The worker polls every 2 s when idle and claims at most one task per tick. Throughput is bounded by
  the per-task latency of the external provider, not by the database.
- Practical capacity on the recommended sizing: dozens of concurrent API clients and about one task per
  second, dominated by provider latency. Raise `WORKER_ENABLED=false` on extra API nodes only if you
  move to a shared database, which this version does not support (see the limitation in README).

## 6. What to monitor

| Signal | Where | Action |
|---|---|---|
| `/ready` returns 503 | Reverse proxy probe | Check the data volume and permissions |
| Container restarts | `docker compose ps`, host monitoring | Look for OOM (raise memory) or bind failure |
| `failed` tasks with "attempts exhausted" | `GET /v1/orgs/{org_id}/tasks` | Provider outage or a bad credential |
| `human_required` tasks | Same | A person must complete a challenge |
| Disk usage of the data volume | Host | Back up and prune old backups |
| 5xx rate at the proxy | Proxy logs | Database problems or a provider outage |

## 7. Scaling expectations

Vertical only in this version: more CPU and RAM on the same host. The service is a single writer to
one SQLite file; running two containers against the same volume is not supported and will corrupt or
lock the database. Horizontal scaling needs Postgres support (swap `db` and the SQL dialect) and a
shared queue; that work is not in this version.
