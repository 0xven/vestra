-- src/appstore/migrations/0016_evidence_payload_column.sql
-- Evidence snapshot content moves from a file on disk into the database
-- itself, now that the evidence store is a normal appstore module instead
-- of a separate SQLite file with its own filesystem writer.
ALTER TABLE evidence_snapshots ADD COLUMN payload JSONB;
ALTER TABLE evidence_snapshots DROP COLUMN evidence_path;
