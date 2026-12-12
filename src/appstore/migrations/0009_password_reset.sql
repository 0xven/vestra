-- Self-service password reset via an emailed link (see KLR-058).
--
-- id stores sha256(raw token), never the raw token, mirroring `sessions`
-- (0007_authentication.sql): a copy of this database alone cannot be
-- replayed as a reset link. One row per outstanding request; redeeming a
-- token sets used_at rather than deleting the row, so a reused or expired
-- link fails with the same "invalid or expired" message either way.

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_password_reset_user ON password_reset_tokens(user_id, created_at DESC);
