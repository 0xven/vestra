-- A per-org counter for incident references (INC-0001). MAX(seq) + 1 handed
-- out a purged top incident's number again; this counter only moves forward.
-- It is bumped inside the transaction that inserts the incident.

CREATE TABLE IF NOT EXISTS incident_counters (
    org_id UUID PRIMARY KEY REFERENCES org(id),
    last_seq INTEGER NOT NULL CHECK (last_seq >= 0)
);

INSERT INTO incident_counters (org_id, last_seq)
SELECT org_id, MAX(seq) FROM incidents GROUP BY org_id
ON CONFLICT (org_id) DO NOTHING;

ALTER TABLE incident_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_counters FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS incident_counters_tenant_isolation ON incident_counters;
CREATE POLICY incident_counters_tenant_isolation ON incident_counters
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

-- Explicit privileges, never ALL.
GRANT SELECT, INSERT, UPDATE ON incident_counters TO nullexpert_app;
