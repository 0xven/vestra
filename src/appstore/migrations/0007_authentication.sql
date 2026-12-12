-- Real authentication: password login, sessions, and SSO account linking.
--
-- Replaces the client-asserted X-Fides-Actor header trust model (KLR-021).
-- password_hash is nullable because an SSO-provisioned account signs in only
-- through its identity provider. sso_provider/sso_subject identify the
-- account at that provider; the partial unique index stops two local
-- accounts from linking to the same provider subject.

ALTER TABLE users ADD COLUMN password_hash TEXT;
ALTER TABLE users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TEXT;
ALTER TABLE users ADD COLUMN sso_provider TEXT;
ALTER TABLE users ADD COLUMN sso_subject TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS ux_users_sso ON users(sso_provider, sso_subject)
    WHERE sso_provider IS NOT NULL;

-- id stores sha256(raw token), never the raw token, so a copy of this
-- database alone cannot be replayed as a session cookie.
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    user_agent TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- One-shot PKCE/state rows for an in-flight SSO login. Deleted on use or
-- expiry; never reused.
CREATE TABLE IF NOT EXISTS sso_login_states (
    state TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    redirect_after TEXT NOT NULL DEFAULT '/',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
