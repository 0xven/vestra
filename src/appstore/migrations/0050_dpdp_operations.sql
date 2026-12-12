-- DPDP operations (India pack, first slice): versioned privacy notices, an
-- append-only consent ledger, and a data-principal rights-request inbox.
-- These are operating records. Nothing here says an organization complies
-- with the Digital Personal Data Protection Act.
--
-- Notice versions are frozen: the body, its language, and a SHA-256 of both are
-- written once. The runtime role has no UPDATE or DELETE on them, so what a
-- person was shown on a given date can be shown again unchanged.
--
-- The consent ledger is append-only (SELECT, INSERT only). A withdrawal is a
-- new row, never an edit. `principal_ref` is an HMAC-SHA256 of the caller's
-- subject id under a per-org key; the raw subject id is never stored. The key
-- lives in `privacy_principal_keys`, encrypted with pgcrypto under the same
-- server-side passphrase that protects connector credentials
-- (src/appstore/connectors.py), and the runtime role cannot change or delete
-- it, because replacing it would orphan every reference already recorded.
--
-- A rights request carries `due_at`, set when it is received from the org's
-- own policy window (`privacy_settings.rights_response_days`, default 30).
-- That number is organization policy. It is not the legal maximum, which has
-- not been confirmed. Whether a request is overdue is derived on every read.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE privacy_notices (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
    created_by TEXT REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE INDEX idx_privacy_notices_org ON privacy_notices(org_id, id);

CREATE TABLE privacy_notice_versions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    notice_id BIGINT NOT NULL REFERENCES privacy_notices(id),
    version INTEGER NOT NULL CHECK (version > 0),
    language_code TEXT NOT NULL CHECK (language_code ~ '^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$'),
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 100000),
    -- sha256 over language_code, a newline, then body (UTF-8), lowercase hex.
    body_sha256 TEXT NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
    created_by TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    UNIQUE (notice_id, version)
);

CREATE TABLE privacy_principal_keys (
    org_id UUID PRIMARY KEY REFERENCES org(id),
    secret BYTEA NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE consent_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    notice_id BIGINT NOT NULL REFERENCES privacy_notices(id),
    notice_version_id BIGINT NOT NULL REFERENCES privacy_notice_versions(id),
    principal_ref TEXT NOT NULL CHECK (principal_ref ~ '^[0-9a-f]{64}$'),
    kind TEXT NOT NULL CHECK (kind IN ('granted', 'withdrawn')),
    purpose TEXT NOT NULL DEFAULT '' CHECK (length(purpose) <= 500),
    consent_manager_id TEXT NOT NULL DEFAULT '' CHECK (length(consent_manager_id) <= 200),
    recorded_by TEXT REFERENCES users(id),
    recorded_at TEXT NOT NULL
);
CREATE INDEX idx_consent_events_principal ON consent_events(org_id, principal_ref, id);

CREATE TABLE privacy_settings (
    org_id UUID PRIMARY KEY REFERENCES org(id),
    -- Organization policy for answering a rights request, not the legal maximum.
    rights_response_days INTEGER NOT NULL DEFAULT 30 CHECK (rights_response_days BETWEEN 1 AND 365),
    updated_at TEXT,
    updated_by TEXT REFERENCES users(id)
);

CREATE TABLE rights_request_counters (
    org_id UUID PRIMARY KEY REFERENCES org(id),
    last_seq INTEGER NOT NULL CHECK (last_seq >= 0)
);

CREATE TABLE rights_requests (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES org(id),
    seq INTEGER NOT NULL CHECK (seq > 0),
    kind TEXT NOT NULL CHECK (kind IN ('access', 'correction', 'erasure', 'grievance', 'nomination')),
    status TEXT NOT NULL DEFAULT 'received' CHECK (status IN (
        'received', 'verifying', 'in_progress', 'fulfilled', 'rejected'
    )),
    principal_ref TEXT NOT NULL CHECK (principal_ref ~ '^[0-9a-f]{64}$'),
    summary TEXT NOT NULL DEFAULT '' CHECK (length(summary) <= 4000),
    received_at TEXT NOT NULL,
    due_at TEXT NOT NULL,
    owner_user_id TEXT REFERENCES users(id),
    verifying_at TEXT,
    in_progress_at TEXT,
    closed_at TEXT,
    proof_note TEXT NOT NULL DEFAULT '' CHECK (length(proof_note) <= 4000),
    rejection_reason TEXT NOT NULL DEFAULT '' CHECK (length(rejection_reason) <= 4000),
    created_by TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, seq)
);
CREATE INDEX idx_rights_requests_org_status ON rights_requests(org_id, status);
CREATE INDEX idx_rights_requests_principal ON rights_requests(org_id, principal_ref);

DO $$
DECLARE t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'privacy_notices', 'privacy_notice_versions', 'privacy_principal_keys', 'consent_events',
        'privacy_settings', 'rights_request_counters', 'rights_requests'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY %I ON %I USING (org_id = current_setting(''app.current_org'', true)::uuid) '
            'WITH CHECK (org_id = current_setting(''app.current_org'', true)::uuid)',
            t || '_tenant_isolation', t
        );
    END LOOP;
END $$;

-- Explicit privileges, never ALL. Notices, versions, keys, and the consent
-- ledger are insert-only. Nothing here is deleted by the runtime role.
GRANT SELECT, INSERT ON privacy_notices TO nullexpert_app;
GRANT SELECT, INSERT ON privacy_notice_versions TO nullexpert_app;
GRANT SELECT, INSERT ON privacy_principal_keys TO nullexpert_app;
GRANT SELECT, INSERT ON consent_events TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON privacy_settings TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON rights_request_counters TO nullexpert_app;
GRANT SELECT, INSERT, UPDATE ON rights_requests TO nullexpert_app;
