-- Report runs (KLR-077). Each generation reads the live records at that
-- moment and keeps its output, so a run can be downloaded again exactly as it
-- was produced. Definitions live in code (src/appstore/reports.py); nothing
-- schedules a run.

CREATE TABLE report_runs (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    report_key TEXT NOT NULL,
    title TEXT NOT NULL,
    period TEXT NOT NULL DEFAULT 'snapshot'
        CHECK (period IN ('snapshot', 'last_30', 'quarter', 'year')),
    format TEXT NOT NULL CHECK (format IN ('csv', 'json')),
    row_count INTEGER NOT NULL,
    content TEXT NOT NULL,
    generated_by_user_id TEXT REFERENCES users(id),
    generated_at TEXT NOT NULL
);

CREATE INDEX report_runs_recent ON report_runs (org_id, generated_at DESC);

ALTER TABLE report_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY report_runs_tenant_isolation ON report_runs
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON report_runs TO fides_app;
