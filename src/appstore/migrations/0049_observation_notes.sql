CREATE TABLE observation_notes (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    snapshot_id BIGINT NOT NULL REFERENCES evidence_snapshots(id),
    author_name TEXT NOT NULL,
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 1000),
    created_at TEXT NOT NULL
);
CREATE INDEX observation_notes_lookup ON observation_notes(org_id, snapshot_id, id);
ALTER TABLE observation_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE observation_notes FORCE ROW LEVEL SECURITY;
CREATE POLICY observation_notes_tenant ON observation_notes
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);
GRANT SELECT, INSERT ON observation_notes TO nullexpert_app;
GRANT USAGE ON SEQUENCE observation_notes_id_seq TO nullexpert_app;
