-- Program roadmap (KLR-077). Milestones sequence the work that moves a
-- framework from scoping to audit. Progress is never stored: it is derived from
-- the implementation state of the controls a milestone links, and schedule
-- state is derived from the due date on every read.

CREATE TABLE roadmap_milestones (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    framework_id TEXT REFERENCES frameworks(id) ON DELETE SET NULL,
    phase TEXT NOT NULL DEFAULT 'scope'
        CHECK (phase IN ('scope', 'implement', 'collect_evidence', 'readiness_review', 'audit')),
    owner_user_id TEXT REFERENCES users(id),
    -- A calendar date, YYYY-MM-DD. Optional: an unscheduled milestone says so.
    due_date TEXT,
    status TEXT NOT NULL DEFAULT 'planned'
        CHECK (status IN ('planned', 'in_progress', 'blocked', 'complete')),
    -- Required while blocked, so the program view says what is in the way.
    blocker_note TEXT NOT NULL DEFAULT '',
    completed_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE milestone_controls (
    milestone_id BIGINT NOT NULL REFERENCES roadmap_milestones(id) ON DELETE CASCADE,
    control_id TEXT NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES org(id),
    linked_at TEXT NOT NULL,
    PRIMARY KEY (milestone_id, control_id)
);

CREATE TABLE milestone_dependencies (
    milestone_id BIGINT NOT NULL REFERENCES roadmap_milestones(id) ON DELETE CASCADE,
    depends_on_id BIGINT NOT NULL REFERENCES roadmap_milestones(id) ON DELETE CASCADE,
    org_id UUID NOT NULL REFERENCES org(id),
    PRIMARY KEY (milestone_id, depends_on_id),
    CHECK (milestone_id <> depends_on_id)
);

ALTER TABLE roadmap_milestones ENABLE ROW LEVEL SECURITY;
ALTER TABLE roadmap_milestones FORCE ROW LEVEL SECURITY;
CREATE POLICY roadmap_milestones_tenant_isolation ON roadmap_milestones
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE milestone_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE milestone_controls FORCE ROW LEVEL SECURITY;
CREATE POLICY milestone_controls_tenant_isolation ON milestone_controls
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE milestone_dependencies ENABLE ROW LEVEL SECURITY;
ALTER TABLE milestone_dependencies FORCE ROW LEVEL SECURITY;
CREATE POLICY milestone_dependencies_tenant_isolation ON milestone_dependencies
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON roadmap_milestones, milestone_controls, milestone_dependencies TO fides_app;
