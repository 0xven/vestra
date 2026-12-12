-- Custom test definitions (KLR-077). A person describes a condition they want
-- continuously evaluated. No check module runs a custom definition, so it has
-- no result column: it can never be shown as passing.

CREATE TABLE custom_tests (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'Access'
        CHECK (category IN ('Access', 'Infrastructure', 'Logging', 'Network', 'Devices', 'Code')),
    -- The system it would read evidence from, as a person wrote it.
    source TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT REFERENCES users(id),
    framework_id TEXT REFERENCES frameworks(id) ON DELETE SET NULL,
    control_id TEXT REFERENCES controls(id) ON DELETE SET NULL,
    created_by_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, name)
);

ALTER TABLE custom_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_tests FORCE ROW LEVEL SECURITY;
CREATE POLICY custom_tests_tenant_isolation ON custom_tests
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON custom_tests TO fides_app;
