-- Readiness history. Current readiness is still derived from control state on
-- every read (KLR-024); a row here records what that same derivation said on
-- one UTC day, so the Dashboard can chart a trend that was measured rather
-- than typed in. Nothing reads a row back as the current figure.
--
-- One row per org, framework, and day: recording the same day again replaces
-- that day's row. `framework_id` is the catalog id (`pci-dss-4`, `soc2`), the
-- one `/api/dashboard?framework=` takes, not the org-namespaced
-- `frameworks.id`. `trigger` says what recorded the row, so a day recorded
-- after a demo check run stays distinguishable from one recorded after a real
-- run or by the daily snapshot command.

CREATE TABLE readiness_snapshots (
    org_id UUID NOT NULL REFERENCES org(id),
    framework_id TEXT NOT NULL CHECK (length(framework_id) BETWEEN 1 AND 120),
    taken_on DATE NOT NULL,
    passing INTEGER NOT NULL CHECK (passing >= 0),
    total INTEGER NOT NULL CHECK (total >= 0),
    percent INTEGER NOT NULL CHECK (percent BETWEEN 0 AND 100),
    recorded_at TEXT NOT NULL,
    trigger TEXT NOT NULL CHECK (trigger IN ('check_run', 'demo_check_run', 'scheduled')),
    PRIMARY KEY (org_id, framework_id, taken_on),
    CHECK (passing <= total)
);

ALTER TABLE readiness_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE readiness_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY readiness_snapshots_tenant_isolation ON readiness_snapshots
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON readiness_snapshots TO fides_app;
