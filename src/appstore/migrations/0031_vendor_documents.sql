-- Vendor documents: a vendor's own assurance and contract files (a SOC 2
-- report, an ISO 27001 certificate, a pen test letter, the contract, the DPA,
-- an insurance certificate), each with an optional validity date, so the
-- register can say when assurance lapses (SOC 2 CC9.2, PCI DSS 12.8.4).
--
-- The table is `vendor_files` because `vendor_documents` (0004) already names
-- the link from a vendor to an evidence document in the Documents register,
-- which the assessment gate reads. That link is unchanged.
--
-- Bytes are kept by src/appstore/file_store.py under the org's folder, named by
-- sha256, exactly as `document_files` (0030) does. The row never holds a
-- filesystem path, and `filename` is a sanitized display name only.
--
-- Rows are evidence, so the runtime role may insert and delete but never
-- rewrite one, with a single exception: `valid_until`, a date a person reads
-- off the report and can mistype. The runtime role may update that column and
-- no other; every change is audited with the old and new value. The kind,
-- title, file, digest, and uploader never change after the insert.
--
-- A SOC 2 or ISO 27001 report must carry its validity date: the vendor's
-- assurance status is derived from it, and without a date it could not be
-- called current or expired.

CREATE TABLE vendor_files (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    vendor_id TEXT NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN (
        'soc2_type2', 'soc2_type1', 'iso27001', 'pen_test', 'contract', 'dpa', 'insurance', 'other'
    )),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
    content_type TEXT NOT NULL CHECK (length(content_type) BETWEEN 1 AND 120),
    filename TEXT NOT NULL CHECK (length(filename) BETWEEN 1 AND 200),
    valid_until DATE,
    uploaded_by_user_id TEXT REFERENCES users(id),
    uploaded_at TEXT NOT NULL,
    UNIQUE (org_id, vendor_id, sha256),
    CHECK (valid_until IS NOT NULL OR kind NOT IN ('soc2_type2', 'soc2_type1', 'iso27001'))
);

CREATE INDEX idx_vendor_files_vendor ON vendor_files(org_id, vendor_id);

ALTER TABLE vendor_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE vendor_files FORCE ROW LEVEL SECURITY;
CREATE POLICY vendor_files_tenant_isolation ON vendor_files
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON vendor_files TO fides_app;
REVOKE UPDATE ON vendor_files FROM fides_app;
GRANT UPDATE (valid_until) ON vendor_files TO fides_app;
