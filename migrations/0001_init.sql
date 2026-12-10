-- AIGAMERIA Infrastructure Engine: initial schema.
-- Timestamps are Unix seconds (INTEGER). Identifiers are UUID v4 text.
-- Every tenant-owned table carries org_id; every query must filter on it.

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL
);

CREATE TABLE memberships (
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

-- Bearer tokens. The primary key is the SHA-256 digest of the token; the token itself is never stored.
-- Human sessions have no org_id. Agent tokens are bound to exactly one organization.
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('human', 'agent')),
    org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    CHECK ((kind = 'agent' AND org_id IS NOT NULL) OR (kind = 'human' AND org_id IS NULL))
);
CREATE INDEX sessions_user ON sessions(user_id);

-- OAuth authorization state (single use, short lived). Holds the PKCE verifier.
CREATE TABLE oauth_states (
    state TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

-- Encrypted credentials. ciphertext = 12-byte nonce || AES-256-GCM output.
CREATE TABLE credentials (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    auth_type TEXT NOT NULL CHECK (auth_type IN ('api_key', 'oauth')),
    ciphertext BLOB NOT NULL,
    key_id TEXT NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX credentials_org ON credentials(org_id);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT,
    actor_user_id TEXT,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE INDEX audit_org ON audit_log(org_id);

-- Persistent task queue and approval log.
CREATE TABLE agent_tasks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'waiting_approval', 'queued', 'running', 'succeeded',
        'failed', 'rejected', 'human_required')),
    input_json TEXT NOT NULL,
    result_json TEXT,
    requested_by TEXT NOT NULL REFERENCES users(id),
    requester_kind TEXT NOT NULL CHECK (requester_kind IN ('human', 'agent', 'aigameria')),
    approved_by TEXT REFERENCES users(id),
    idempotency_key TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_run_at INTEGER NOT NULL,
    lease_owner TEXT,
    lease_expires_at INTEGER,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (org_id, idempotency_key)
);
CREATE INDEX agent_tasks_queue ON agent_tasks(status, next_run_at);
CREATE INDEX agent_tasks_org ON agent_tasks(org_id, created_at);

CREATE TABLE email_messages (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL UNIQUE REFERENCES agent_tasks(id) ON DELETE CASCADE,
    to_address TEXT NOT NULL,
    subject TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
    provider_message_id TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE subscriptions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    plan TEXT NOT NULL,
    monthly_cents INTEGER NOT NULL CHECK (monthly_cents >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'cancelled')),
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX subscriptions_org ON subscriptions(org_id);

-- Maps one AIGAMERIA Backend v2 tenant to one engine organization.
CREATE TABLE aigameria_links (
    org_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    external_tenant_id TEXT NOT NULL UNIQUE,
    linked_by TEXT NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL
);
