-- Incident register (SOC 2 CC7.3 to CC7.5, DC4): what happened, how it was
-- triaged, contained, resolved, and closed, who was told, and what was learned.
--
-- An incident moves reported -> triaged -> contained -> resolved -> closed.
-- Every step has a gate that the application enforces (src/appstore/incidents.py):
-- triage needs a severity, a classification with its rationale, and an owner;
-- containing needs a summary; resolving needs a root cause and a resolution;
-- closing a security incident needs its post-incident review, and every
-- notification marked required needs the date it was sent. The columns below
-- allow the gaps (a reported incident has no severity yet), because the gate
-- belongs to the transition, not to the row.
--
-- Nothing derived is stored: hours to triage, contain, and resolve, the open
-- age, and whether triage is overdue are computed on read from the timestamps.
--
-- The reference (INC-0001) is a per-org sequence number, `seq`, that is never
-- reused. Booleans are INTEGER 0/1 like the rest of the schema; timestamps are
-- UTC ISO-8601 text like `created_at` elsewhere.
--
-- `incident_updates` is the timeline: a note a person added, or the reason a
-- resolved or closed incident was reopened. It is evidence of what was known
-- and when, so the runtime role may insert and read a note but never rewrite
-- or delete one (the foreign key cascade, which runs as the table owner, is
-- the only way a note goes, and only when its incident is a sample record
-- being purged). Incidents themselves are updated in place and every change is
-- audited with its old and new value.

CREATE TABLE incidents (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    seq INTEGER NOT NULL CHECK (seq > 0),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 4000),
    -- What the reporter thought it was. Severity itself is a triage decision.
    suggested_severity TEXT CHECK (suggested_severity IN ('critical', 'high', 'medium', 'low')),
    severity TEXT CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    category TEXT NOT NULL DEFAULT 'security' CHECK (category IN (
        'security', 'availability', 'processing_integrity', 'confidentiality', 'privacy'
    )),
    classification TEXT CHECK (classification IN ('security_incident', 'security_event')),
    classification_rationale TEXT NOT NULL DEFAULT '' CHECK (length(classification_rationale) <= 2000),
    status TEXT NOT NULL DEFAULT 'reported' CHECK (status IN (
        'reported', 'triaged', 'contained', 'resolved', 'closed'
    )),
    detected_at TEXT NOT NULL,
    reported_at TEXT NOT NULL,
    reported_by TEXT NOT NULL REFERENCES users(id),
    owner_user_id TEXT REFERENCES users(id),
    triaged_at TEXT,
    contained_at TEXT,
    containment_summary TEXT NOT NULL DEFAULT '' CHECK (length(containment_summary) <= 4000),
    resolved_at TEXT,
    root_cause TEXT NOT NULL DEFAULT '' CHECK (length(root_cause) <= 4000),
    resolution_summary TEXT NOT NULL DEFAULT '' CHECK (length(resolution_summary) <= 4000),
    closed_at TEXT,
    closed_by TEXT REFERENCES users(id),
    customer_impact TEXT NOT NULL DEFAULT '' CHECK (length(customer_impact) <= 4000),
    customer_notification_required INTEGER NOT NULL DEFAULT 0 CHECK (customer_notification_required IN (0, 1)),
    customers_notified_at TEXT,
    regulators_notification_required INTEGER NOT NULL DEFAULT 0 CHECK (regulators_notification_required IN (0, 1)),
    regulators_notified_at TEXT,
    -- Lessons learned. Required to close a security incident.
    post_incident_review TEXT NOT NULL DEFAULT '' CHECK (length(post_incident_review) <= 8000),
    post_incident_review_at TEXT,
    -- A significant failure to meet service commitments. Feeds the SOC 2
    -- system description, DC4 (docs/design/specs/2026-10-24-soc2-platform.md).
    significant INTEGER NOT NULL DEFAULT 0 CHECK (significant IN (0, 1)),
    affected_systems TEXT NOT NULL DEFAULT '' CHECK (length(affected_systems) <= 1000),
    related_vendor_id TEXT REFERENCES vendors(id) ON DELETE SET NULL,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, seq)
);

CREATE INDEX idx_incidents_org_status ON incidents(org_id, status);
CREATE INDEX idx_incidents_org_reporter ON incidents(org_id, reported_by);

CREATE TABLE incident_updates (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    incident_id BIGINT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author_user_id TEXT REFERENCES users(id),
    kind TEXT NOT NULL DEFAULT 'note' CHECK (kind IN ('note', 'reopened')),
    note TEXT NOT NULL CHECK (length(note) BETWEEN 1 AND 4000),
    created_at TEXT NOT NULL
);

CREATE INDEX idx_incident_updates_incident ON incident_updates(org_id, incident_id, id);

ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY incidents_tenant_isolation ON incidents
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

ALTER TABLE incident_updates ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_updates FORCE ROW LEVEL SECURITY;
CREATE POLICY incident_updates_tenant_isolation ON incident_updates
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

-- Explicit privileges, never ALL (0032 revokes TRUNCATE, TRIGGER, REFERENCES and
-- tests/test_db_privileges.py fails if a migration brings them back). DELETE on
-- incidents exists only so the sample-data purge can remove origin = 'sample'
-- rows; no route deletes an incident.
GRANT SELECT, INSERT, UPDATE, DELETE ON incidents TO nullexpert_app;
GRANT SELECT, INSERT ON incident_updates TO nullexpert_app;
