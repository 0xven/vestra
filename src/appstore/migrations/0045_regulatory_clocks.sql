-- Regulator clocks (India pack, first slice): the filing duties one incident
-- creates, with the date each one is due.
--
-- Truth boundary. Every legal deadline is DATA in `regulatory_clock_rules`, with
-- the source it was read from and the date counsel last checked it
-- (`verified_on`). Every seeded rule ships with `verified_on` NULL, which the API
-- reports as an unverified rule. The RBI and SEBI rows are placeholders (`placeholder = 1`):
-- the window they carry is a stand-in until the entity-specific rule is read.
-- Nothing here says an organization is compliant with any of it; these are
-- operating records.
--
-- Nothing derived is stored. Whether a clock is running, due now, overdue, or
-- filed on time is computed on read (src/appstore/regulatory_clocks.py) from
-- the incident's facts, the org's profile, the rule, and the filings.
--
-- `regulatory_clock_rules` is a global catalog: no org_id, no RLS, and the
-- runtime role may only read it. Rules change by migration, never by a request.
-- `regulatory_filings` is evidence of what was filed and when, so the runtime
-- role may insert and read a filing but never rewrite or delete one (the
-- foreign key cascade, which runs as the table owner, is the only way a filing
-- goes, and only when its incident is a sample record being purged).
--
-- Timestamps are UTC ISO-8601 text and booleans are INTEGER 0/1, like the rest
-- of the schema.

CREATE TABLE regulatory_clock_rules (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code TEXT NOT NULL UNIQUE CHECK (length(code) BETWEEN 1 AND 64),
    framework_code TEXT NOT NULL,
    regulator TEXT NOT NULL,
    audience TEXT NOT NULL CHECK (audience IN ('regulator', 'data_principal', 'board', 'exchange')),
    trigger_basis TEXT NOT NULL CHECK (trigger_basis IN ('noticed_at', 'aware_at', 'detected_at')),
    -- NULL means "without delay": no fixed number of hours.
    deadline_hours NUMERIC CHECK (deadline_hours IS NULL OR deadline_hours > 0),
    applies_when TEXT NOT NULL CHECK (applies_when IN (
        'cert_in_reportable', 'personal_data_breach', 'rbi_regulated', 'sebi_regulated'
    )),
    -- YYYY-MM-DD; NULL means in force already.
    effective_from TEXT CHECK (effective_from IS NULL OR effective_from ~ '^\d{4}-\d{2}-\d{2}$'),
    source_ref TEXT NOT NULL,
    -- YYYY-MM-DD of the last check by counsel; NULL means not yet verified.
    verified_on TEXT CHECK (verified_on IS NULL OR verified_on ~ '^\d{4}-\d{2}-\d{2}$'),
    placeholder INTEGER NOT NULL DEFAULT 0 CHECK (placeholder IN (0, 1)),
    notes TEXT NOT NULL DEFAULT ''
);

-- Research grade, as of 2026-11-23. verified_on stays NULL until counsel signs off.
INSERT INTO regulatory_clock_rules
    (code, framework_code, regulator, audience, trigger_basis, deadline_hours, applies_when,
     effective_from, source_ref, placeholder, notes)
VALUES
    ('cert_in_6h', 'cert_in_2022', 'CERT-In', 'regulator', 'noticed_at', 6, 'cert_in_reportable',
     '2022-06-27', 'CERT-In Directions No. 20(3)/2022-CERT-In of 28 April 2022, para (ii) and Annexure I; CERT-In FAQs May 2022, Q24 and Q30', 0,
     'Report within 6 hours of noticing, or being brought to notice of, an Annexure I incident type. A partial report may be completed later.'),
    ('dpdp_notify_dp', 'dpdp', 'Data Principal', 'data_principal', 'aware_at', NULL, 'personal_data_breach',
     '2027-05-13', 'DPDP Rules 2025, G.S.R. 846(E) of 13 November 2025, Rule 7(1)', 0,
     'Inform each affected data principal without delay, to the best of your knowledge, through their account or registered contact. No fixed number of hours. Some commentators read the start date as 14 May 2027.'),
    ('dpdp_notify_board', 'dpdp', 'DPB', 'regulator', 'aware_at', NULL, 'personal_data_breach',
     '2027-05-13', 'DPDP Rules 2025, G.S.R. 846(E) of 13 November 2025, Rule 7(2)(a)', 0,
     'Intimate the Board without delay.'),
    ('dpdp_report_72h', 'dpdp', 'DPB', 'regulator', 'aware_at', 72, 'personal_data_breach',
     '2027-05-13', 'DPDP Rules 2025, G.S.R. 846(E) of 13 November 2025, Rule 7(2)(b)', 0,
     'Detailed report within 72 hours, or a longer period only if the Board allows it on written request.'),
    ('rbi_incident', 'rbi_itgrca', 'RBI', 'regulator', 'detected_at', 6, 'rbi_regulated',
     '2026-07-31', 'RBI entity-wise Directions of 31 July 2026 (commercial banks para 182, small finance banks 181, AIFIs 177, NBFCs 28 and 141); non-bank PSO Master Directions of 5 November 2026, para 22(d)', 0,
     'Report on DAKSH within 6 hours of detection and notify CERT-In. PSO dates phase in by size (large 2025-04-01, medium 2026-04-01, small 2028-04-01). Housing finance companies report to NHB.'),
    ('sebi_incident', 'sebi_cscrf', 'SEBI', 'regulator', 'noticed_at', 6, 'sebi_regulated',
     '2025-01-01', 'SEBI CSCRF circular SEBI/HO/ITD-1/ITD_CSC_EXT/P/CIR/2024/113 of 20 August 2024, Annexure-O (B) para 1', 1,
     'Email SEBI within 6 hours and copy CERT-In, for incidents covered by the CERT-In Directions. Brokers and depository participants also tell exchanges or depositories. Read from exchange copies only; confirm against sebi.gov.in.'),
    ('sebi_portal_24h', 'sebi_cscrf', 'SEBI', 'regulator', 'noticed_at', 24, 'sebi_regulated',
     '2025-01-01', 'SEBI CSCRF circular of 20 August 2024, Annexure-O (B); SEBI portal circular of 24 August 2026', 1,
     'File on the SEBI incident portal within 24 hours. Read from exchange copies only; confirm against sebi.gov.in.');

GRANT SELECT ON regulatory_clock_rules TO nullexpert_app;

-- Which Indian rules apply to this organization. One row per org, written by
-- the org's own managers; an org with no row gets the defaults in code.
CREATE TABLE org_regulatory_profiles (
    org_id UUID PRIMARY KEY REFERENCES org(id),
    cert_in_applicable INTEGER NOT NULL DEFAULT 1 CHECK (cert_in_applicable IN (0, 1)),
    is_data_fiduciary INTEGER NOT NULL DEFAULT 1 CHECK (is_data_fiduciary IN (0, 1)),
    -- Notified by the government, not self-assessed.
    is_significant_fiduciary INTEGER NOT NULL DEFAULT 0 CHECK (is_significant_fiduciary IN (0, 1)),
    rbi_entity_type TEXT CHECK (rbi_entity_type IN (
        'bank', 'nbfc', 'pso_large', 'pso_medium', 'pso_small', 'other_re'
    )),
    sebi_entity_type TEXT CHECK (sebi_entity_type IN (
        'mii', 'qualified_re', 'mid_size_re', 'small_size_re', 'self_certification_re'
    )),
    primary_data_region TEXT NOT NULL DEFAULT 'ap-south-1' CHECK (length(primary_data_region) BETWEEN 1 AND 64),
    updated_at TEXT NOT NULL
);

-- What the incident record must know for the clocks. All nullable: an incident
-- reported today has none of them until someone records them.
--   noticed_at       when the org noticed, or was told of, the incident (CERT-In basis)
--   aware_at         when the org became aware of a personal data breach (DPDP basis)
--   cert_in_category a short code for the CERT-In Annexure I incident type
ALTER TABLE incidents ADD COLUMN noticed_at TEXT;
ALTER TABLE incidents ADD COLUMN aware_at TEXT;
ALTER TABLE incidents ADD COLUMN cert_in_category TEXT CHECK (cert_in_category IN (
    'targeted_scanning', 'critical_system_compromise', 'unauthorised_access', 'website_defacement',
    'malicious_code', 'server_attack', 'phishing_spoofing', 'dos_ddos', 'critical_infrastructure_attack',
    'application_attack', 'data_breach', 'data_leak', 'iot_attack', 'payment_system_attack',
    'malicious_mobile_app', 'fake_mobile_app', 'social_media_account_access', 'cloud_attack',
    'emerging_tech_attack', 'other_listed'
));
ALTER TABLE incidents ADD COLUMN personal_data_involved INTEGER NOT NULL DEFAULT 0
    CHECK (personal_data_involved IN (0, 1));
ALTER TABLE incidents ADD CONSTRAINT incidents_personal_data_needs_aware_at
    CHECK (personal_data_involved = 0 OR aware_at IS NOT NULL);

-- Filings are an append-only ledger. `filed` records a submission, `extension`
-- records a regulator-allowed later due date (the latest one moves the clock),
-- and `not_required` records a decision that the duty does not apply.
CREATE TABLE regulatory_filings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    incident_id BIGINT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    rule_code TEXT NOT NULL REFERENCES regulatory_clock_rules(code),
    kind TEXT NOT NULL CHECK (kind IN ('filed', 'extension', 'not_required')),
    filed_at TEXT,
    reference TEXT NOT NULL DEFAULT '' CHECK (length(reference) <= 200),
    note TEXT NOT NULL DEFAULT '' CHECK (length(note) <= 2000),
    extended_due_at TEXT,
    recorded_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    CHECK (kind <> 'filed' OR filed_at IS NOT NULL),
    CHECK (kind <> 'extension' OR extended_due_at IS NOT NULL)
);

CREATE INDEX idx_regulatory_filings_incident ON regulatory_filings(org_id, incident_id, rule_code, id);

ALTER TABLE org_regulatory_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_regulatory_profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY org_regulatory_profiles_tenant_isolation ON org_regulatory_profiles
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE regulatory_filings ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory_filings FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_filings_tenant_isolation ON regulatory_filings
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

-- Explicit privileges, never ALL. No DELETE: a profile is edited in place, and a
-- filing is never removed by the runtime role.
GRANT SELECT, INSERT, UPDATE ON org_regulatory_profiles TO nullexpert_app;
GRANT SELECT, INSERT ON regulatory_filings TO nullexpert_app;
