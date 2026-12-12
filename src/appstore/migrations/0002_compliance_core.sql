-- Phase 2: compliance core.
--
-- Controls are the hinge. Framework readiness is derived from control state, and
-- documents are the evidence attached to controls and to audit requests. None of
-- these tables duplicate the evidence database; monitoring state is read from
-- there at query time and joined in memory.

CREATE TABLE IF NOT EXISTS frameworks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'in_scope'
        CHECK (status IN ('not_started', 'in_scope', 'ready', 'audit', 'certified', 'retired')),
    scope_note TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS framework_requirements (
    id TEXT PRIMARY KEY,
    framework_id TEXT NOT NULL REFERENCES frameworks(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    position INTEGER NOT NULL DEFAULT 0,
    UNIQUE (framework_id, code)
);

CREATE TABLE IF NOT EXISTS controls (
    id TEXT PRIMARY KEY,
    framework_id TEXT NOT NULL REFERENCES frameworks(id) ON DELETE CASCADE,
    requirement_id TEXT REFERENCES framework_requirements(id) ON DELETE SET NULL,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT REFERENCES users(id),
    implementation_status TEXT NOT NULL DEFAULT 'not_started'
        CHECK (implementation_status IN ('not_started', 'in_progress', 'implemented', 'not_applicable')),
    -- Copied from the catalog so the UI can distinguish declared intent from
    -- what is actually registered and running.
    automation TEXT NOT NULL DEFAULT 'manual'
        CHECK (automation IN ('manual', 'hybrid', 'automatable')),
    check_module TEXT,
    exception_note TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_controls_framework ON controls(framework_id, code);
CREATE INDEX IF NOT EXISTS idx_controls_owner ON controls(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_controls_status ON controls(implementation_status);

CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Evidence',
    description TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'current', 'expired', 'archived')),
    -- Content is held inline. There is no object storage in this build, so a
    -- document records what it is and where it came from, not a binary blob.
    content TEXT NOT NULL DEFAULT '',
    source_name TEXT NOT NULL DEFAULT '',
    external_url TEXT NOT NULL DEFAULT '',
    effective_at TEXT,
    expires_at TEXT,
    review_cadence_months INTEGER NOT NULL DEFAULT 12,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_documents_status ON documents(status, expires_at);

CREATE TABLE IF NOT EXISTS control_documents (
    control_id TEXT NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    linked_at TEXT NOT NULL,
    linked_by_user_id TEXT REFERENCES users(id),
    PRIMARY KEY (control_id, document_id)
);

CREATE TABLE IF NOT EXISTS control_policies (
    control_id TEXT NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    linked_at TEXT NOT NULL,
    PRIMARY KEY (control_id, policy_id)
);

CREATE TABLE IF NOT EXISTS audits (
    id TEXT PRIMARY KEY,
    framework_id TEXT NOT NULL REFERENCES frameworks(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    auditor_org TEXT NOT NULL DEFAULT '',
    auditor_contact TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'planned'
        CHECK (status IN ('planned', 'fieldwork', 'remediation', 'complete')),
    period_start TEXT,
    period_end TEXT,
    lead_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT
);

CREATE TABLE IF NOT EXISTS information_requests (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    control_id TEXT REFERENCES controls(id) ON DELETE SET NULL,
    owner_user_id TEXT REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'submitted', 'accepted', 'rejected')),
    due_at TEXT,
    submitted_at TEXT,
    decided_at TEXT,
    decided_by_user_id TEXT REFERENCES users(id),
    decision_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (audit_id, code)
);

CREATE INDEX IF NOT EXISTS idx_requests_audit ON information_requests(audit_id, status);

CREATE TABLE IF NOT EXISTS information_request_documents (
    request_id INTEGER NOT NULL REFERENCES information_requests(id) ON DELETE CASCADE,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    attached_at TEXT NOT NULL,
    PRIMARY KEY (request_id, document_id)
);
