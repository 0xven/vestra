-- Business continuity and resilience exercises (SOC 2 CC7.5, CC9.1, A1.2, A1.3):
-- incident response tabletops, disaster recovery tests, backup restore tests,
-- and business continuity walkthroughs, each with a plan, a result, and the
-- remediation that follows a result that was not a clean pass.
--
-- `scheduled_for` and `performed_at` are calendar dates (UTC). `performed_at`
-- is the day the exercise took place; `completed_at` is when the result was
-- recorded. Whether the RTO or RPO was met, the next due date of each kind,
-- and its state are derived on read and never stored.
--
-- The checks below mirror the rules src/appstore/continuity.py enforces, so a
-- row that skips the application still cannot claim a result without an
-- outcome and a summary, or an outcome other than a pass without findings and
-- a follow-up. "Not in the future" cannot be a CHECK (it depends on today), so
-- only the application enforces that one.

CREATE TABLE continuity_exercises (
    -- A UUID the application generates before it writes, so the creation event
    -- is filed under the exercise's own id and its history reads from the start.
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    org_id UUID NOT NULL REFERENCES org(id),
    title TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    kind TEXT NOT NULL CHECK (kind IN (
        'incident_response_tabletop', 'disaster_recovery_test', 'backup_restore_test', 'business_continuity_walkthrough'
    )),
    scope TEXT NOT NULL DEFAULT '',
    scenario TEXT NOT NULL DEFAULT '',
    scheduled_for DATE,
    performed_at DATE,
    facilitator_user_id TEXT REFERENCES users(id),
    participants TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'planned' CHECK (status IN ('planned', 'completed', 'cancelled')),
    outcome TEXT CHECK (outcome IN ('passed', 'passed_with_findings', 'failed')),
    rto_target_minutes INTEGER CHECK (rto_target_minutes BETWEEN 1 AND 525600),
    rto_actual_minutes INTEGER CHECK (rto_actual_minutes BETWEEN 0 AND 525600),
    rpo_target_minutes INTEGER CHECK (rpo_target_minutes BETWEEN 1 AND 525600),
    rpo_actual_minutes INTEGER CHECK (rpo_actual_minutes BETWEEN 0 AND 525600),
    summary TEXT NOT NULL DEFAULT '',
    findings TEXT NOT NULL DEFAULT '',
    follow_up TEXT NOT NULL DEFAULT '',
    follow_up_risk_id TEXT REFERENCES risks(id) ON DELETE SET NULL,
    report_document_id TEXT REFERENCES documents(id) ON DELETE SET NULL,
    cancelled_reason TEXT NOT NULL DEFAULT '',
    cancelled_at TEXT,
    completed_by_user_id TEXT REFERENCES users(id),
    completed_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    -- A completed exercise carries its date, outcome, and summary; no other
    -- status has a date performed or an outcome.
    CHECK (status <> 'completed' OR (performed_at IS NOT NULL AND outcome IS NOT NULL AND length(btrim(summary)) > 0)),
    CHECK (status = 'completed' OR (performed_at IS NULL AND outcome IS NULL)),
    -- A result that was not a clean pass says what was found and what follows.
    CHECK (outcome IS NULL OR outcome = 'passed' OR (length(btrim(findings)) > 0 AND length(btrim(follow_up)) > 0)),
    CHECK (status <> 'cancelled' OR length(btrim(cancelled_reason)) > 0)
);

CREATE INDEX idx_continuity_exercises_kind ON continuity_exercises(org_id, kind, status);

ALTER TABLE continuity_exercises ENABLE ROW LEVEL SECURITY;
ALTER TABLE continuity_exercises FORCE ROW LEVEL SECURITY;
CREATE POLICY continuity_exercises_tenant_isolation ON continuity_exercises
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

-- DELETE is for `purge-samples`; the API has no route that deletes an exercise.
GRANT SELECT, INSERT, UPDATE, DELETE ON continuity_exercises TO nullexpert_app;
