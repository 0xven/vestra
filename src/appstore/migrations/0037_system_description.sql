-- System description (SOC 2, DC 200): the nine description sections DC1 to DC9,
-- the complementary user entity controls (CUECs) behind DC6, the subservice
-- organizations and their complementary controls (CSOCs) behind DC7, and the
-- significant changes log behind DC9 (workstream C2 of
-- docs/design/specs/2026-10-24-soc2-platform.md).
--
-- Nothing derived is stored. A subservice organization's vendor name, its
-- status, and the state of its assurance report are read from the vendors and
-- vendor_files registers when the page is read; the not-applicable criteria of
-- DC8 and the criteria count of DC5 are read from the controls register.
--
-- `criteria` columns hold SOC 2 criterion ids such as 'CC6.1'. The application
-- validates them against the SOC 2 catalog (catalogs/soc2.json) on every write,
-- because the catalog is a file and changes with releases, not a table.
--
-- Records are keyed by a UUID the application generates before the insert, so
-- the audit event for a creation names the same entity id as every later event
-- on that record (a record's history is read by entity type and id).
--
-- Rows are tenant data: every table carries org_id and the same row-level
-- security policy as the other registers, enabled and forced. The runtime role
-- gets SELECT, INSERT, UPDATE, DELETE and nothing else (0032, and
-- tests/test_db_privileges.py, forbid ALL, TRUNCATE, TRIGGER, and REFERENCES).

CREATE TABLE system_description_sections (
    org_id UUID NOT NULL REFERENCES org(id),
    section_id TEXT NOT NULL CHECK (section_id IN ('DC1', 'DC2', 'DC3', 'DC4', 'DC5', 'DC6', 'DC7', 'DC8', 'DC9')),
    content TEXT NOT NULL DEFAULT '' CHECK (length(content) <= 20000),
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'in_review', 'approved')),
    last_edited_by TEXT REFERENCES users(id),
    last_edited_at TEXT,
    submitted_by TEXT REFERENCES users(id),
    submitted_at TEXT,
    approved_by TEXT REFERENCES users(id),
    approved_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, section_id),
    -- An approved section says when it was approved.
    CHECK (status <> 'approved' OR approved_at IS NOT NULL)
);

CREATE TABLE soc2_cuecs (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    code TEXT NOT NULL CHECK (length(code) BETWEEN 1 AND 40),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    criteria TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(criteria) <= 80),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, code)
);

CREATE TABLE soc2_subservice_orgs (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    -- One row per vendor. The vendor must belong to the same org; the
    -- application checks that under row-level security, because vendors is
    -- keyed by id alone and a foreign key cannot say so.
    vendor_id TEXT NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    services_provided TEXT NOT NULL CHECK (length(services_provided) BETWEEN 1 AND 2000),
    method TEXT NOT NULL DEFAULT 'carve_out' CHECK (method IN ('carve_out', 'inclusive')),
    criteria TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(criteria) <= 80),
    monitoring_approach TEXT NOT NULL DEFAULT '' CHECK (length(monitoring_approach) <= 2000),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, vendor_id),
    -- The target of the composite key below, so a CSOC cannot name another
    -- org's subservice organization.
    UNIQUE (id, org_id)
);

CREATE TABLE soc2_csocs (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    subservice_id UUID NOT NULL,
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    criteria TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(criteria) <= 80),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (subservice_id, org_id) REFERENCES soc2_subservice_orgs (id, org_id) ON DELETE CASCADE
);

CREATE INDEX idx_soc2_csocs_subservice ON soc2_csocs(org_id, subservice_id);

CREATE TABLE soc2_system_changes (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    changed_on DATE NOT NULL CHECK (changed_on BETWEEN DATE '2000-01-01' AND DATE '2099-12-31'),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 4000),
    criteria TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(criteria) <= 80),
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX idx_soc2_system_changes_date ON soc2_system_changes(org_id, changed_on);

ALTER TABLE system_description_sections ENABLE ROW LEVEL SECURITY;
ALTER TABLE system_description_sections FORCE ROW LEVEL SECURITY;
CREATE POLICY system_description_sections_tenant_isolation ON system_description_sections
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE soc2_cuecs ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc2_cuecs FORCE ROW LEVEL SECURITY;
CREATE POLICY soc2_cuecs_tenant_isolation ON soc2_cuecs
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE soc2_subservice_orgs ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc2_subservice_orgs FORCE ROW LEVEL SECURITY;
CREATE POLICY soc2_subservice_orgs_tenant_isolation ON soc2_subservice_orgs
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE soc2_csocs ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc2_csocs FORCE ROW LEVEL SECURITY;
CREATE POLICY soc2_csocs_tenant_isolation ON soc2_csocs
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE soc2_system_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE soc2_system_changes FORCE ROW LEVEL SECURITY;
CREATE POLICY soc2_system_changes_tenant_isolation ON soc2_system_changes
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON
    system_description_sections, soc2_cuecs, soc2_subservice_orgs, soc2_csocs, soc2_system_changes
    TO nullexpert_app;
