-- Per-org connector credentials (sub-project 3b). Non-secret provider
-- config (tenant_id, client_id, organization, ...) and one encrypted
-- secret live together per (org, provider) - see AGENTS.md and
-- docs/superpowers/specs/2026-09-06-connector-credentials-design.md.
-- pgp_sym_encrypt/decrypt is keyed by a passphrase resolved from the
-- env var storage.connector_secret_key_env_var names (never logged,
-- never sent to the frontend); the plaintext secret is only ever
-- handled inside a single SQL statement, never held in a Python
-- variable across calls.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE connector_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES org(id),
    provider_id TEXT NOT NULL,
    config JSONB NOT NULL DEFAULT '{}',
    secret BYTEA,
    updated_at TEXT NOT NULL,
    updated_by_user_id TEXT REFERENCES users(id),
    UNIQUE (org_id, provider_id)
);

ALTER TABLE connector_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE connector_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY connector_credentials_tenant_isolation ON connector_credentials
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON connector_credentials TO fides_app;
