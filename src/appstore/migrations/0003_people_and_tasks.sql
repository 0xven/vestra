-- Phase 3: people and tasks.
--
-- Personnel extends `users` rather than living in its own table. A separate
-- personnel table would mean two identities for one human, and every existing
-- reference (policy assignments, control owners, audit decisions, audit events)
-- already points at `users`. One identity, richer attributes.
--
-- `active` stays the authoritative flag for "may be assigned work", because the
-- policy publish fan-out and owner validation already read it. `employment_status`
-- carries the lifecycle, and offboarding sets both.

ALTER TABLE users ADD COLUMN employment_type TEXT NOT NULL DEFAULT 'employee'
    CHECK (employment_type IN ('employee', 'contractor', 'intern', 'service'));
ALTER TABLE users ADD COLUMN employment_status TEXT NOT NULL DEFAULT 'active'
    CHECK (employment_status IN ('candidate', 'onboarding', 'active', 'offboarding', 'offboarded'));
ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN manager_user_id TEXT REFERENCES users(id);
ALTER TABLE users ADD COLUMN started_at TEXT;
ALTER TABLE users ADD COLUMN ended_at TEXT;
ALTER TABLE users ADD COLUMN background_check_status TEXT NOT NULL DEFAULT 'not_required'
    CHECK (background_check_status IN ('not_required', 'pending', 'cleared', 'failed'));
ALTER TABLE users ADD COLUMN background_check_at TEXT;

CREATE INDEX IF NOT EXISTS idx_users_employment ON users(employment_status, name);

CREATE TABLE IF NOT EXISTS security_tasks (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'evidence'
        CHECK (category IN ('training', 'policy', 'device', 'access', 'background_check', 'evidence', 'offboarding')),
    -- Where the task came from. Onboarding and offboarding sets are generated,
    -- so they must be distinguishable from work someone assigned by hand.
    source TEXT NOT NULL DEFAULT 'manual'
        CHECK (source IN ('manual', 'onboarding', 'offboarding')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'completed', 'waived')),
    requires_evidence INTEGER NOT NULL DEFAULT 0 CHECK (requires_evidence IN (0, 1)),
    evidence_document_id TEXT REFERENCES documents(id) ON DELETE SET NULL,
    due_at TEXT,
    completed_at TEXT,
    waived_reason TEXT NOT NULL DEFAULT '',
    waived_by_user_id TEXT REFERENCES users(id),
    created_by_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_user ON security_tasks(user_id, status, due_at);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON security_tasks(status, due_at);

CREATE TABLE IF NOT EXISTS access_requests (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    requester_name TEXT NOT NULL,
    organization TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'trust_center'
        CHECK (kind IN ('trust_center', 'internal_system', 'evidence_package')),
    -- JSON array of scope strings. Kept as text because SQLite has no array type
    -- and the scope is display-only, never queried by element.
    scope TEXT NOT NULL DEFAULT '[]',
    note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied', 'revoked')),
    requested_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by_user_id TEXT REFERENCES users(id),
    decision_note TEXT NOT NULL DEFAULT '',
    expires_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_access_status ON access_requests(status, requested_at DESC);
