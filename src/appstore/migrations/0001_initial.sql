-- Fides application data.
--
-- This is a SEPARATE database from the evidence store in src/storage/schema.sql.
-- Evidence is append-only and immutable by design. Application records mutate,
-- so they must never share a schema with evidence. See the decision record.

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'owner', 'approver', 'employee')),
    title TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    origin TEXT NOT NULL DEFAULT 'sample' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL
);

-- Append-only. Every mutation in the application writes one row here.
CREATE TABLE IF NOT EXISTS audit_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at TEXT NOT NULL,
    actor_user_id TEXT REFERENCES users(id),
    actor_name TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_events(entity_type, entity_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_recent ON audit_events(id DESC);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT NOT NULL REFERENCES users(id),
    status TEXT NOT NULL CHECK (status IN ('draft', 'in_review', 'approved', 'published', 'needs_review', 'archived')),
    -- No foreign key here: policies and policy_versions reference each other.
    current_version_id INTEGER,
    review_cadence_months INTEGER NOT NULL DEFAULT 12,
    next_review_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_policies_status ON policies(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS policy_versions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    version TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    change_note TEXT NOT NULL DEFAULT '',
    author_user_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    approved_by_user_id TEXT REFERENCES users(id),
    approved_at TEXT,
    published_at TEXT,
    UNIQUE (policy_id, version)
);

CREATE INDEX IF NOT EXISTS idx_versions_policy ON policy_versions(policy_id, id DESC);

CREATE TABLE IF NOT EXISTS policy_assignments (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    policy_version_id INTEGER NOT NULL REFERENCES policy_versions(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id),
    assigned_at TEXT NOT NULL,
    due_at TEXT,
    acknowledged_at TEXT,
    UNIQUE (policy_version_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_assignments_policy ON policy_assignments(policy_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_assignments_user ON policy_assignments(user_id, acknowledged_at);

CREATE TABLE IF NOT EXISTS policy_control_mappings (
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    control_id TEXT NOT NULL,
    PRIMARY KEY (policy_id, control_id)
);
