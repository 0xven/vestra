-- Integration operations: per-connector sync schedules, inbound HMAC webhooks,
-- append-only webhook delivery log, and remediation ticket tracking.
--
-- Every tenant table enforces FORCE ROW LEVEL SECURITY with pool-safe
-- NULLIF(current_setting('app.current_org', true), '')::uuid predicates.
-- The runtime role receives explicit least-privilege grants only (never ALL,
-- TRUNCATE, TRIGGER, or REFERENCES).

-- Allow inbound webhook provenance on check_runs without altering grants.
ALTER TABLE check_runs DROP CONSTRAINT IF EXISTS check_runs_trigger_check;
ALTER TABLE check_runs
    ADD CONSTRAINT check_runs_trigger_check
    CHECK (trigger IN ('manual', 'scheduled', 'webhook', 'demo'));

CREATE TABLE integration_schedules (
    org_id UUID NOT NULL REFERENCES org(id),
    provider_id TEXT NOT NULL,
    cadence TEXT NOT NULL DEFAULT 'manual' CHECK (cadence IN ('manual', 'hourly', 'every_6h', 'daily')),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    alert_on_failure BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at TEXT,
    next_run_at TEXT,
    updated_by_user_id TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, provider_id)
);
CREATE INDEX idx_integration_schedules_due
    ON integration_schedules(enabled, cadence, next_run_at);

CREATE TABLE integration_webhooks (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    provider_id TEXT NOT NULL,
    label TEXT NOT NULL CHECK (length(trim(label)) BETWEEN 1 AND 200),
    secret_sha256 TEXT NOT NULL CHECK (secret_sha256 ~ '^[0-9a-f]{64}$'),
    secret_hint TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    event_count INTEGER NOT NULL DEFAULT 0 CHECK (event_count >= 0),
    last_received_at TEXT,
    created_by_user_id TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX idx_integration_webhooks_org_provider
    ON integration_webhooks(org_id, provider_id, active);

CREATE TABLE webhook_deliveries (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    webhook_id TEXT NOT NULL REFERENCES integration_webhooks(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    signature_valid BOOLEAN NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL
);
CREATE INDEX idx_webhook_deliveries_org_received
    ON webhook_deliveries(org_id, received_at DESC, id DESC);
CREATE INDEX idx_webhook_deliveries_org_webhook
    ON webhook_deliveries(org_id, webhook_id, id DESC);

CREATE TABLE remediation_tickets (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    test_id TEXT NOT NULL,
    resource_key TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT 'jira',
    external_key TEXT NOT NULL,
    external_url TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 1 AND 240),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'resolved', 'dismissed')),
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_by_user_id TEXT,
    created_by_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_remediation_tickets_org_test
    ON remediation_tickets(org_id, test_id, created_at DESC);
CREATE INDEX idx_remediation_tickets_org_status
    ON remediation_tickets(org_id, status, updated_at DESC);

-- Row-Level Security policies
ALTER TABLE integration_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY integration_schedules_tenant_isolation ON integration_schedules
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE integration_webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_webhooks FORCE ROW LEVEL SECURITY;
CREATE POLICY integration_webhooks_tenant_isolation ON integration_webhooks
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

-- Additive PERMISSIVE public lookup and event_count update policies for
-- unauthenticated webhook ingestion by id when app.current_org is unset.
CREATE POLICY integration_webhooks_public_lookup ON integration_webhooks
    AS PERMISSIVE
    FOR SELECT
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

CREATE POLICY integration_webhooks_public_update ON integration_webhooks
    AS PERMISSIVE
    FOR UPDATE
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL)
    WITH CHECK (NULLIF(current_setting('app.current_org', true), '') IS NULL);

ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY webhook_deliveries_tenant_isolation ON webhook_deliveries
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE remediation_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE remediation_tickets FORCE ROW LEVEL SECURITY;
CREATE POLICY remediation_tickets_tenant_isolation ON remediation_tickets
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

-- Explicit least-privilege table and sequence grants
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_schedules TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_webhooks TO nullexpert_app;
GRANT SELECT, INSERT ON webhook_deliveries TO nullexpert_app;
GRANT USAGE ON SEQUENCE webhook_deliveries_id_seq TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON remediation_tickets TO nullexpert_app;
