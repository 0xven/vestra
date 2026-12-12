-- SOC 2 program: one row per organization saying what the SOC 2 report is
-- about (docs/design/specs/2026-10-24-soc2-platform.md, D5).
--
-- A Type 1 report is as of one date; a Type 2 report covers a period of 90 to
-- 366 days. Security (the Common Criteria) is in every SOC 2 report, so it is
-- always in `categories`; Availability, Processing Integrity, Confidentiality,
-- and Privacy are chosen. `status` is where the engagement stands, and
-- 'report_issued' is the one status the API reserves for approvers.
--
-- What is stored is only what a person decided. Readiness by category,
-- criteria counts, and observation progress are derived on every read from
-- the control register and today's date, never written here.
--
-- The CHECK constraints repeat the rules src/appstore/soc2_program.py
-- enforces, so a row that broke one could not be written by any code path.
-- Rules that depend on today's date (an observation cannot start before its
-- period does) cannot be a CHECK and live only in the application.

CREATE TABLE soc2_programs (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL UNIQUE REFERENCES org(id),
    report_type TEXT NOT NULL CHECK (report_type IN ('type_1', 'type_2')),
    as_of_date DATE,
    period_start DATE,
    period_end DATE,
    categories TEXT[] NOT NULL DEFAULT ARRAY['security']::TEXT[],
    system_name TEXT NOT NULL DEFAULT '' CHECK (length(system_name) <= 200),
    auditor_firm TEXT NOT NULL DEFAULT '' CHECK (length(auditor_firm) <= 200),
    status TEXT NOT NULL DEFAULT 'planning'
        CHECK (status IN ('planning', 'readiness', 'observation', 'fieldwork', 'report_issued')),
    report_issued_at DATE,
    notes TEXT NOT NULL DEFAULT '' CHECK (length(notes) <= 4000),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT REFERENCES users(id),
    CHECK ('security' = ANY(categories)),
    CHECK (categories <@ ARRAY['security', 'availability', 'processing_integrity', 'confidentiality', 'privacy']::TEXT[]),
    CHECK (report_type <> 'type_1' OR as_of_date IS NOT NULL),
    CHECK (report_type <> 'type_2' OR (
        period_start IS NOT NULL AND period_end IS NOT NULL
        AND period_end > period_start
        AND period_end - period_start BETWEEN 90 AND 366
    )),
    CHECK (status <> 'observation' OR report_type = 'type_2'),
    CHECK ((status = 'report_issued') = (report_issued_at IS NOT NULL))
);

ALTER TABLE soc2_programs ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc2_programs FORCE ROW LEVEL SECURITY;
CREATE POLICY soc2_programs_tenant_isolation ON soc2_programs
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

-- Explicit privileges only. The runtime role saves and reads the program, and
-- the sample-data purge deletes the sample row.
GRANT SELECT, INSERT, UPDATE, DELETE ON soc2_programs TO nullexpert_app;
