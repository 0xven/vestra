-- Files attached to evidence documents. A document used to be a record only;
-- this is the file itself (a PDF, screenshot, or export), kept by
-- src/appstore/file_store.py under the org's folder and named by its sha256.
-- The row never holds a filesystem path: the store derives one from org_id and
-- sha256, and `filename` is a sanitized display name only.
--
-- Attached files are evidence, so rows are append-only: the runtime role may
-- insert and delete but never update. The application allows a delete only
-- while the document is a draft; removing the document removes its rows.

CREATE TABLE document_files (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
    content_type TEXT NOT NULL CHECK (length(content_type) BETWEEN 1 AND 120),
    filename TEXT NOT NULL CHECK (length(filename) BETWEEN 1 AND 200),
    uploaded_by_user_id TEXT REFERENCES users(id),
    uploaded_at TEXT NOT NULL,
    UNIQUE (org_id, document_id, sha256)
);

CREATE INDEX idx_document_files_document ON document_files(org_id, document_id);

ALTER TABLE document_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_files FORCE ROW LEVEL SECURITY;
CREATE POLICY document_files_tenant_isolation ON document_files
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);

GRANT ALL ON document_files TO fides_app;
REVOKE UPDATE ON document_files FROM fides_app;
