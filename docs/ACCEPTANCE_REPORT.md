# Acceptance report

This report lists what was actually verified, where, and what was not. Every claim below is tied
to a command in GitHub Actions or to a file in this repository. Nothing was run on the authoring
machine, which has no shell, no Rust toolchain and no Docker.

- Repository: https://github.com/elahekhademi75/aigameria-infrastructure-engine (public)
- Workflow: [.github/workflows/ci.yml](../.github/workflows/ci.yml)
- Verified commit: recorded in section 6 together with the logs
- Runner: `ubuntu-latest`, Rust stable 1.100.1 (from `rust-toolchain.toml`, `components =
  rustfmt, clippy`)

## 1. What CI verifies

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | passed |
| Lints | `cargo clippy --locked --all-targets --all-features -- -D warnings` | passed, no warnings |
| Unit, integration, security, contract and MCP tests | `cargo test --locked --all-targets --all-features` | passed, 55 tests (31 + 8 + 1 + 4 + 11) |
| Shell scripts parse | `bash -n scripts/*.sh` | passed |
| Image build | `docker build -t aigameria-infra:ci .` | passed, release build in 2m 05s |
| Container runtime | `docker run` with a generated vault key, then `/ready`, `/health` and the binary's own `healthcheck` | passed, `{"status":"ready"}`, `{"status":"ok"}`, readiness probe exit 0 |

Logs: section 6.

Deployment to a production host, TLS termination, real AI provider calls, real email sending and a
real browser runner are **not** part of CI: they need credentials and infrastructure that only the
operator can supply (section 5).

## 2. Test inventory

### Unit tests (in `src/`, run as part of the test suite)

| Module | Tests | What they pin down |
|---|---|---|
| `crypto` | 5 | Round-trip sealing, wrong associated data rejected, tampering rejected, old key still opens after rotation, unknown key id rejected |
| `config` | 4 | Vault key parsing (two keys, short key, duplicate ids), URL scheme policy |
| `identity` | 3 | Password hash verification, token prefix and uniqueness, email normalisation |
| `tenancy` | 2 | Role ordering and parsing, agents can never manage |
| `vault` | 2 | Secret and label validation rules |
| `providers` | 3 | Registry lookup, documented auth headers per provider, HTTP status classification |
| `tasks` | 2 | Which kinds need approval, backoff growth and cap |
| `browser` | 2 | Domain allow-list with subdomains and look-alikes, navigation policy |
| `aigameria` | 5 | Signature round trip, tampered body, wrong secret, stale timestamp, malformed headers |
| `oauth` | 1 | PKCE S256 against the RFC 7636 appendix B vector |
| `mcp` | 2 | Tool names unique, every input schema is an object, `enqueue_task` kind enum equals the dispatcher's kinds |

### Integration tests (`tests/api_integration.rs`)

Sessions and organizations, generic login failures, member role escalation rules, the two-person
approval gate (requester cannot approve their own task, a second admin can, no double approval),
agent tokens confined to one organization and unable to approve or mint tokens, an approved
`email.send` running exactly once against a local mock of the email API (including a re-run that must
not send twice), recovery of a task from an expired lease, and weak-password rejection.

### Security tests (`tests/security.rs`)

Tenant isolation across eight endpoints, secret material absent from responses, revoked credentials
refused for new tasks, members refused credential/token/subscription management, logout revocation,
SQL metacharacters stored as plain text, oversized bodies (413) and oversized task input (400),
OAuth callback state rejection, browser policy (not configured, off-allow-list, http, userinfo) with
approval gating, AIGAMERIA signature/redelivery/staleness/tenant-link behaviour, and vault key
rotation with re-encryption.

### API contract tests (`tests/contract.rs`)

Parses `openapi/openapi.json`, walks every documented path and method, calls it against the real
router without a token, and asserts: the route exists (no 404), the method is served (no 405), it
fails with 401 unless it is on the public list, and it never returns 500. It also asserts the
operation count (24) so a new route must update the spec.

### MCP tests (`tests/mcp.rs`)

Agent-token requirement, `initialize` / `tools/list` / notification handling, schema equality with
`mcp/tools.json`, end-to-end `enqueue_task` with idempotency, `get_task`, `list_tasks`,
`list_subscriptions`, refusal of an approval tool and of unknown kinds, and cross-organization
invisibility.

## 3. Mapping to the threat model

| Threat | Covered by |
|---|---|
| T1 tenant isolation | `tests/security.rs::tenants_cannot_reach_each_others_resources`, `tests/mcp.rs::mcp_only_sees_its_own_organization` |
| T2 secret exposure | `tests/security.rs::secrets_never_appear_in_api_responses` |
| T3 ciphertext rebinding | `src/crypto.rs` unit tests |
| T4 key compromise / rotation | `src/crypto.rs::old_key_still_opens_after_rotation`, `tests/security.rs::key_rotation_reencrypts_credentials_under_the_new_key` |
| T5 enumeration, T6 stolen token | `tests/api_integration.rs::login_failures_do_not_reveal_which_part_was_wrong`, `tests/security.rs::logout_revokes_the_session` |
| T7 agent self-approval | `tests/api_integration.rs::sensitive_task_waits_for_a_second_admin`, `tests/mcp.rs::mcp_tools_execute_end_to_end` |
| T8 unapproved sensitive action | `tests/api_integration.rs::approved_email_is_sent_exactly_once` (approval precedes the send), `tests/security.rs::browser_runs_need_configuration_policy_and_approval` |
| T9 duplicate execution | `tests/api_integration.rs::approved_email_is_sent_exactly_once` (second run sends nothing), `tests/mcp.rs::mcp_tools_execute_end_to_end` (repeat key returns the original task) |
| T10 stuck task after crash | `tests/api_integration.rs::expired_leases_return_tasks_to_the_queue` |
| T11 forged or replayed webhook | `tests/security.rs::aigameria_events_are_signed_fresh_idempotent_and_tenant_mapped`, `src/aigameria.rs` unit tests |
| T12 OAuth interception | `tests/security.rs::oauth_callback_rejects_unknown_or_missing_state`, `src/oauth.rs` PKCE vector |
| T13 browser misuse | `src/browser.rs` unit tests, `tests/security.rs::browser_runs_need_configuration_policy_and_approval` |
| T14 mail injection | `src/email.rs` validation (checked at enqueue time), `tests/api_integration.rs::approved_email_is_sent_exactly_once` |
| T16 oversized input | `tests/security.rs::oversized_requests_are_refused` |
| T17 SQL injection | `tests/security.rs::sql_metacharacters_are_stored_as_plain_text` |
| T18 privileged MCP tools | `tests/mcp.rs::mcp_tools_execute_end_to_end` |
| T19 container privileges | `docker-compose.yml` (non-root, read-only root, dropped capabilities), image build in CI |
| T20 audit gaps | audit writes are exercised by the flows above; `audit_log` rows are written on register, login, org, member, credential, token, task and approval paths |

Threats with no automated test (T15 SSRF, which depends on configuration, not on code paths that a
test can reach) are listed as reviewed by construction in the threat model.

## 4. Cargo.lock

`Cargo.lock` (2797 lines) is committed. It was produced by `cargo generate-lockfile` in CI, because
the authoring environment cannot run Cargo, and it is now the set CI and the image build use
(`cargo clippy --locked`, `cargo test --locked`, `docker build` with `--locked`). Committing it
means the dependency resolution is reviewed and reproducible rather than re-resolved on every build.

## 5. What was not verified, and why

| Item | Reason | What the operator must do |
|---|---|---|
| Real OpenAI and Anthropic calls | No credentials were supplied for this delivery; the user chose tests only | Store a key with `POST /v1/orgs/{org_id}/credentials` and run one `ai.complete` task (handoff section 10.3) |
| Real email delivery | Needs a Postmark server token and a confirmed sender signature | Fill `secrets/email_api_token.txt` and `EMAIL_FROM`, then run the email step of the acceptance commands |
| Real browser automation | Needs the separate runner service deployed | Deploy the runner, set `BROWSER_RUNNER_URL`, `BROWSER_RUNNER_TOKEN`, `BROWSER_ALLOWED_DOMAINS` |
| OAuth sign-in at a provider | Needs a client registration and a person to approve the grant | Provide `OAUTH_PROVIDERS_FILE` and the client secret environment variable |
| TLS, reverse proxy, public hostname | Outside this repository by design | Configure the proxy as in handoff section 6 |
| Deployment to a Linux host | The instructions forbid deploying from this environment | Hermes installs with handoff sections 1-13 |
| Integration with AIGAMERIA Backend v2 and the MCP Gateway | Those are existing systems that must not be touched from here | Point them at this service as in handoff sections 7 and 8 |
| Horizontal scaling, Postgres | Not implemented in this version | Out of scope; documented as a limitation |

## 6. CI evidence

Run: <https://github.com/elahekhademi75/aigameria-infrastructure-engine/actions/runs/48589542706>
on commit `7042700`, `ubuntu-latest`, Rust stable 1.100.1.

### 6.1 Job `fmt, clippy, tests` — passed in 1m 4s

`cargo fmt --all -- --check` passed with no output (a formatted tree). `cargo clippy`:

```
Run cargo clippy --locked --all-targets --all-features -- -D warnings
    Checking aigameria-infrastructure-engine v0.1.0 (...)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 12.78s
```

No warnings: `-D warnings` would have failed the step. `cargo test --locked --all-targets
--all-features` (55 tests, 0 failed):

```
running 31 tests            (unit tests, src/lib.rs)
test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.65s

running 8 tests             (tests/api_integration.rs)
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.70s

running 1 test              (tests/contract.rs)
test openapi_lists_exactly_the_served_operations ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

running 4 tests             (tests/mcp.rs)
test mcp_handshake_and_tool_schemas ... ok
test mcp_only_sees_its_own_organization ... ok
test mcp_tools_execute_end_to_end ... ok
test mcp_requires_an_agent_token ... ok
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.00s

running 11 tests            (tests/security.rs)
test key_rotation_reencrypts_credentials_under_the_new_key ... ok
test aigameria_events_are_signed_fresh_idempotent_and_tenant_mapped ... ok
test oauth_callback_rejects_unknown_or_missing_state ... ok
test logout_revokes_the_session ... ok
test oversized_requests_are_refused ... ok
test revoked_credentials_cannot_back_new_tasks ... ok
test browser_runs_need_configuration_policy_and_approval ... ok
test members_cannot_manage_credentials_tokens_or_subscriptions ... ok
test secrets_never_appear_in_api_responses ... ok
test sql_metacharacters_are_stored_as_plain_text ... ok
test tenants_cannot_reach_each_others_resources ... ok
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.53s
```

The last step, `for f in scripts/*.sh; do bash -n "$f"; done`, passed.

### 6.2 Job `docker build and smoke test` — passed in 2m 37s

Image build (`docker build`, release profile, `--locked`):

```
#13 121.2    Compiling aigameria-infrastructure-engine v0.1.0 (/src)
#13 134.4     Finished `release` profile [optimized] target(s) in 2m 05s
#14 [runtime 3/3] COPY --from=build /src/target/release/aigameria-infra /usr/local/bin/aigameria-infra
#15 naming to docker.io/library/aigameria-infra:ci done
```

Container started with a freshly generated vault key and a SQLite database on `/tmp`, then the
smoke test:

```
{"status":"ready"}
{"status":"ok"}
# docker exec infra /usr/local/bin/aigameria-infra healthcheck   (exit code 0)

# docker logs infra
2026-12-10T16:15:00.573930Z  INFO aigameria_infra: listening addr=0.0.0.0:8080
2026-12-10T16:15:00.573928Z  INFO infra_engine::worker: worker started owner=worker-2ec7bdf1-...
```

This shows the binary starts, applies the embedded migrations, serves `/ready` and `/health`, runs
its own health command as a non-root user, and starts the background worker.

### 6.3 Runs before this one, and what they found

The first attempts failed, and each failure was a real defect that CI found and that was then fixed:

| Run | Failed step | Cause | Fix |
|---|---|---|---|
| `e5cefdd` | resolve dependencies | `reqwest` 0.12 has no `form` feature | feature removed (`d8ddb97`) |
| `d8ddb97` | `cargo fmt --check` | sources not in rustfmt's exact style | rustfmt applied by a one-off workflow and committed (`a215d3a`); that workflow was then deleted |
| `5e08d97` | `cargo clippy` | three unused imports (`DatabaseError` twice, `base64::Engine` in a test module) | imports removed (`49f7b33`) |
| `49f7b33` | all passed | — | confirmed the tree without the lock file |
| `7042700` | all passed | — | this report's reference run, with `Cargo.lock` committed and `--locked` |

The Node.js 20 deprecation warnings in the earlier logs came from `actions/upload-artifact@v4` and
`actions/checkout@v4`; checkout was moved to `v5` and the artifact upload was removed with the
lockfile workflow.

This report is committed after the run above. The commit that adds it changes documentation only, so
the code it describes is exactly the code that run verified.


