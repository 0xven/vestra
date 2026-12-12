-- Privacy processing activities (KLR-077): the record of what personal data is
-- processed, why, on what lawful basis, where, and for how long. An activity is
-- active only once every required fact is written down and, where the basis or
-- the data calls for one, a current assessment document is linked.

CREATE TABLE processing_activities (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    lawful_basis TEXT CHECK (lawful_basis IN (
        'consent', 'contract', 'legal_obligation', 'vital_interests', 'public_task', 'legitimate_interests'
    )),
    data_subjects TEXT NOT NULL DEFAULT '[]',
    data_categories TEXT NOT NULL DEFAULT '[]',
    special_categories INTEGER NOT NULL DEFAULT 0 CHECK (special_categories IN (0, 1)),
    locations TEXT NOT NULL DEFAULT '[]',
    retention TEXT NOT NULL DEFAULT '',
    responsible_group TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT REFERENCES users(id),
    assessment_document_id TEXT REFERENCES documents(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'archived')),
    archive_reason TEXT NOT NULL DEFAULT '',
    activated_by_user_id TEXT REFERENCES users(id),
    last_reviewed_at TEXT,
    reviewed_by_user_id TEXT REFERENCES users(id),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE processing_activity_assets (
    activity_id BIGINT NOT NULL REFERENCES processing_activities(id) ON DELETE CASCADE,
    asset_id BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES org(id),
    PRIMARY KEY (activity_id, asset_id)
);

CREATE TABLE processing_activity_vendors (
    activity_id BIGINT NOT NULL REFERENCES processing_activities(id) ON DELETE CASCADE,
    vendor_id TEXT NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES org(id),
    PRIMARY KEY (activity_id, vendor_id)
);

ALTER TABLE processing_activities ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_activities FORCE ROW LEVEL SECURITY;
CREATE POLICY processing_activities_tenant_isolation ON processing_activities
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE processing_activity_assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_activity_assets FORCE ROW LEVEL SECURITY;
CREATE POLICY processing_activity_assets_tenant_isolation ON processing_activity_assets
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE processing_activity_vendors ENABLE ROW LEVEL SECURITY;
ALTER TABLE processing_activity_vendors FORCE ROW LEVEL SECURITY;
CREATE POLICY processing_activity_vendors_tenant_isolation ON processing_activity_vendors
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON processing_activities, processing_activity_assets, processing_activity_vendors TO fides_app;
