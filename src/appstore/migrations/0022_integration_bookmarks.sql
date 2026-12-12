-- Saved integrations (KLR-077). A bookmark belongs to one person. The
-- directory itself is static product content in the frontend, so the id is
-- the directory slug rather than a foreign key.

CREATE TABLE integration_bookmarks (
    org_id UUID NOT NULL REFERENCES org(id),
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    integration_id TEXT NOT NULL CHECK (integration_id ~ '^[a-z0-9][a-z0-9-]{0,59}$'),
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id, integration_id)
);

ALTER TABLE integration_bookmarks ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_bookmarks FORCE ROW LEVEL SECURITY;
CREATE POLICY integration_bookmarks_tenant_isolation ON integration_bookmarks
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON integration_bookmarks TO fides_app;
