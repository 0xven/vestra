-- Requests retain a reference to the immutable observation explicitly
-- selected at submission. Existing document-only requests remain valid.
ALTER TABLE information_requests
    ADD COLUMN sample_snapshot_id BIGINT REFERENCES evidence_snapshots(id);

-- Preserve the selected document metadata and period as seen at submission.
ALTER TABLE information_requests ADD COLUMN prepared_manifest JSONB;

ALTER TABLE information_requests DROP CONSTRAINT information_requests_status_check;
ALTER TABLE information_requests ADD CONSTRAINT information_requests_status_check
    CHECK (status IN ('open', 'submitted', 'accepted', 'rejected', 'not_required'));

ALTER TABLE audits ADD COLUMN assigned_reviewer_id TEXT REFERENCES users(id);
