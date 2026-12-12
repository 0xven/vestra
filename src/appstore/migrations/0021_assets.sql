-- Asset inventory (KLR-077). A person records each system in scope, who owns
-- it, and whether its encryption and exposure have been confirmed. Nothing
-- here is discovered automatically: no connector syncs assets yet, so the page
-- never claims live coverage. Attention reasons are derived on every read.

CREATE TABLE assets (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'application'
        CHECK (kind IN ('cloud_account', 'database', 'repository', 'endpoint', 'domain', 'network', 'application', 'saas')),
    environment TEXT NOT NULL DEFAULT 'production'
        CHECK (environment IN ('production', 'staging', 'corporate')),
    -- Where the record came from, as a person wrote it (e.g. "AWS"). Not a sync.
    source TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT REFERENCES users(id),
    criticality TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    internet_facing INTEGER NOT NULL DEFAULT 0 CHECK (internet_facing IN (0, 1)),
    encryption_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (encryption_confirmed IN (0, 1)),
    in_scope INTEGER NOT NULL DEFAULT 1 CHECK (in_scope IN (0, 1)),
    -- Required when an asset leaves scope, because shrinking scope is a decision.
    scope_note TEXT NOT NULL DEFAULT '',
    scope_decided_by_user_id TEXT REFERENCES users(id),
    last_reviewed_at TEXT,
    reviewed_by_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE asset_controls (
    asset_id BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    control_id TEXT NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES org(id),
    linked_at TEXT NOT NULL,
    PRIMARY KEY (asset_id, control_id)
);

ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE assets FORCE ROW LEVEL SECURITY;
CREATE POLICY assets_tenant_isolation ON assets
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE asset_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE asset_controls FORCE ROW LEVEL SECURITY;
CREATE POLICY asset_controls_tenant_isolation ON asset_controls
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON assets, asset_controls TO fides_app;
