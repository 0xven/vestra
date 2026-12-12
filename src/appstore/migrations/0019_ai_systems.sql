-- AI inventory (KLR-077). Every AI system in use, who owns it, what data it
-- touches, and whether a person reviews its output. Approval is a recorded
-- decision by an approver who does not own the system, and it is withdrawn
-- automatically when the system's data handling changes.

CREATE TABLE ai_systems (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    name TEXT NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    hosting TEXT NOT NULL DEFAULT 'vendor_hosted'
        CHECK (hosting IN ('vendor_hosted', 'self_hosted')),
    data_classes TEXT NOT NULL DEFAULT '[]',
    owner_user_id TEXT REFERENCES users(id),
    risk TEXT NOT NULL DEFAULT 'medium' CHECK (risk IN ('critical', 'high', 'medium', 'low')),
    status TEXT NOT NULL DEFAULT 'not_reviewed'
        CHECK (status IN ('not_reviewed', 'in_review', 'approved', 'restricted')),
    human_review INTEGER NOT NULL DEFAULT 0 CHECK (human_review IN (0, 1)),
    trains_on_customer_data INTEGER NOT NULL DEFAULT 0 CHECK (trains_on_customer_data IN (0, 1)),
    -- Required before approval when customer data may be used for training.
    training_justification TEXT NOT NULL DEFAULT '',
    -- Approval and restriction are decisions, so both name who made them.
    decision_reason TEXT NOT NULL DEFAULT '',
    decided_by_user_id TEXT REFERENCES users(id),
    reviewed_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE ai_system_controls (
    ai_system_id BIGINT NOT NULL REFERENCES ai_systems(id) ON DELETE CASCADE,
    control_id TEXT NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES org(id),
    linked_at TEXT NOT NULL,
    PRIMARY KEY (ai_system_id, control_id)
);

ALTER TABLE ai_systems ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_systems FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_systems_tenant_isolation ON ai_systems
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE ai_system_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_system_controls FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_system_controls_tenant_isolation ON ai_system_controls
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON ai_systems, ai_system_controls TO fides_app;
