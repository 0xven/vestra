-- Unified Continuous Tests Engine and Postgres SKIP LOCKED Background Job Queue.
--
-- Three tenant-scoped tables, all protected with FORCE ROW LEVEL SECURITY:
--   1. background_jobs: durable job queue claimed with FOR UPDATE SKIP LOCKED.
--   2. monitored_resources: normalized inventory of real vendor resources seen
--      by non-demo check runs.
--   3. entity_exceptions: time-bound snooze records for individual failing
--      resources, always explicitly disclosed alongside test status.
--
-- The runtime role receives only explicit SELECT, INSERT, UPDATE privileges.
-- No DELETE, TRUNCATE, TRIGGER, or REFERENCES grants are issued.

CREATE TABLE background_jobs (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    kind TEXT NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    result JSONB,
    error TEXT,
    created_by_user_id TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    run_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    locked_by TEXT,
    locked_until TEXT
);
CREATE INDEX idx_background_jobs_org_created ON background_jobs(org_id, created_at DESC);
CREATE INDEX idx_background_jobs_status_run_at ON background_jobs(status, run_at);

CREATE TABLE monitored_resources (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    provider TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    external_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_seen_at TEXT NOT NULL,
    UNIQUE (org_id, provider, resource_type, external_id)
);
CREATE INDEX idx_monitored_resources_org_provider ON monitored_resources(org_id, provider, resource_type);

CREATE TABLE entity_exceptions (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    test_id TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    resource_label TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (length(trim(reason)) >= 5),
    created_by_user_id TEXT,
    created_by_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_by_user_id TEXT,
    revoked_by_name TEXT
);
CREATE INDEX idx_entity_exceptions_org_test_resource ON entity_exceptions(org_id, test_id, resource_key);

ALTER TABLE background_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE background_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY background_jobs_tenant_isolation ON background_jobs
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE monitored_resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE monitored_resources FORCE ROW LEVEL SECURITY;
CREATE POLICY monitored_resources_tenant_isolation ON monitored_resources
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE entity_exceptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE entity_exceptions FORCE ROW LEVEL SECURITY;
CREATE POLICY entity_exceptions_tenant_isolation ON entity_exceptions
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON background_jobs TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON monitored_resources TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON entity_exceptions TO nullexpert_app;
