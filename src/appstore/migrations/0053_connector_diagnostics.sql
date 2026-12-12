-- Per-org connector diagnostics and secret key versioning.
-- Tracks last connection test outcome, last live sync timestamp, and key version.
-- `connector_credentials` already has org-scoped RLS (0018) and explicit
-- SELECT, INSERT, UPDATE, DELETE grants for `nullexpert_app` (0032/0033),
-- so no new table grants are required.

ALTER TABLE connector_credentials ADD COLUMN IF NOT EXISTS last_tested_at TEXT;
ALTER TABLE connector_credentials ADD COLUMN IF NOT EXISTS last_test_ok BOOLEAN;
ALTER TABLE connector_credentials ADD COLUMN IF NOT EXISTS last_test_error TEXT;
ALTER TABLE connector_credentials ADD COLUMN IF NOT EXISTS last_sync_at TEXT;
ALTER TABLE connector_credentials ADD COLUMN IF NOT EXISTS key_version INTEGER NOT NULL DEFAULT 1;
