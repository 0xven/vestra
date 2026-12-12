-- Buyer Trust Center access requests, clickwrap NDA versions, and expiring share tokens.
--
-- External buyers can inspect a published Trust Center's clickwrap NDA, submit an
-- access request for currently published (non-withheld) documents, and upon admin
-- approval receive a one-time share token whose SHA-256 digest is stored here.
-- Raw share tokens are never stored in the database.

CREATE TABLE trust_center_ndas (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    version INTEGER NOT NULL CHECK (version > 0),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 100000),
    body_sha256 TEXT NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
    require_nda BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by_user_id TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, version)
);
CREATE INDEX idx_trust_center_ndas_org_version ON trust_center_ndas(org_id, version DESC);

CREATE TABLE trust_access_requests (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    requester_name TEXT NOT NULL CHECK (length(requester_name) BETWEEN 1 AND 200),
    requester_email TEXT NOT NULL CHECK (length(requester_email) BETWEEN 3 AND 254),
    company TEXT NOT NULL CHECK (length(company) BETWEEN 1 AND 200),
    reason TEXT NOT NULL DEFAULT '' CHECK (length(reason) <= 2000),
    requested_document_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    nda_version INTEGER,
    nda_sha256 TEXT,
    nda_accepted_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'revoked')),
    decided_by_user_id TEXT,
    decided_by_name TEXT,
    decided_at TEXT,
    decision_note TEXT NOT NULL DEFAULT '' CHECK (length(decision_note) <= 2000),
    created_at TEXT NOT NULL
);
CREATE INDEX idx_trust_access_requests_org_status_created
    ON trust_access_requests(org_id, status, created_at DESC);

CREATE TABLE trust_share_tokens (
    id TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    request_id TEXT NOT NULL REFERENCES trust_access_requests(id),
    token_sha256 TEXT NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    allowed_document_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    expires_at TEXT NOT NULL,
    max_downloads INTEGER NOT NULL DEFAULT 25 CHECK (max_downloads > 0),
    download_count INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_trust_share_tokens_org_request ON trust_share_tokens(org_id, request_id);

-- Row-Level Security: strict tenant isolation on all three tables.
ALTER TABLE trust_center_ndas ENABLE ROW LEVEL SECURITY;
ALTER TABLE trust_center_ndas FORCE ROW LEVEL SECURITY;
CREATE POLICY trust_center_ndas_tenant_isolation ON trust_center_ndas
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

-- Additive public SELECT policy for /api/v1/public/trust/{slug}/nda when
-- app.current_org is unset before org resolution.
CREATE POLICY trust_center_ndas_public_lookup ON trust_center_ndas
    AS PERMISSIVE
    FOR SELECT
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

-- trust_access_requests uses tenant isolation only: public submissions resolve
-- org_id from the published Trust Center slug first and write org-scoped.
ALTER TABLE trust_access_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE trust_access_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY trust_access_requests_tenant_isolation ON trust_access_requests
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

ALTER TABLE trust_share_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE trust_share_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY trust_share_tokens_tenant_isolation ON trust_share_tokens
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

-- Additive PERMISSIVE public lookup and download_count update policies for
-- unauthenticated token redemption by token_sha256 when app.current_org is unset.
CREATE POLICY trust_share_tokens_public_lookup ON trust_share_tokens
    AS PERMISSIVE
    FOR SELECT
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL);

CREATE POLICY trust_share_tokens_public_update ON trust_share_tokens
    AS PERMISSIVE
    FOR UPDATE
    USING (NULLIF(current_setting('app.current_org', true), '') IS NULL)
    WITH CHECK (NULLIF(current_setting('app.current_org', true), '') IS NULL);

-- Explicit privileges only (no DELETE, TRUNCATE, TRIGGER, or REFERENCES).
GRANT SELECT, INSERT, UPDATE ON trust_center_ndas TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON trust_access_requests TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON trust_share_tokens TO nullexpert_app;
