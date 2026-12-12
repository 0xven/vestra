-- Cross-framework common controls ("test once, satisfy many").
--
-- Canonical common controls group equivalent framework controls (for example,
-- PCI DSS v4.0.1 and SOC 2 criteria) so readiness, proving evidence, proving
-- policies, and automated check modules can be derived across frameworks
-- without duplicating work.

CREATE TABLE common_controls (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    code TEXT NOT NULL CHECK (length(trim(code)) BETWEEN 1 AND 64),
    title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 1 AND 240),
    domain TEXT NOT NULL CHECK (length(trim(domain)) BETWEEN 1 AND 120),
    description TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('user', 'catalog', 'sample')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, code)
);

CREATE TABLE common_control_links (
    org_id UUID NOT NULL REFERENCES org(id),
    common_control_id TEXT NOT NULL REFERENCES common_controls(id) ON DELETE CASCADE,
    control_id TEXT NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, common_control_id, control_id)
);

CREATE INDEX idx_common_controls_org_domain
    ON common_controls(org_id, domain);
CREATE INDEX idx_common_control_links_org_control
    ON common_control_links(org_id, control_id);

-- Row-Level Security: strict tenant isolation on both tables.
ALTER TABLE common_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE common_controls FORCE ROW LEVEL SECURITY;
CREATE POLICY common_controls_tenant_isolation ON common_controls
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE common_control_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE common_control_links FORCE ROW LEVEL SECURITY;
CREATE POLICY common_control_links_tenant_isolation ON common_control_links
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

-- Explicit privileges only (never GRANT ALL, TRUNCATE, TRIGGER, or REFERENCES).
GRANT SELECT, INSERT, UPDATE, DELETE ON common_controls TO nullexpert_app;
GRANT SELECT, INSERT, DELETE ON common_control_links TO nullexpert_app;
