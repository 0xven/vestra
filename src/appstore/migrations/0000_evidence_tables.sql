-- src/appstore/migrations_pg/0000_evidence_tables.sql
-- Translated from src/storage/schema.sql. Evidence tables move into the same
-- Postgres database as application tables (different tables, same schema),
-- per the spec's schema-split decision. Append-only enforcement moves to
-- REVOKE grants in the tenancy migration (Task 5), not triggers.

CREATE TABLE IF NOT EXISTS check_runs (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_key TEXT NOT NULL UNIQUE,
    trigger TEXT NOT NULL CHECK (trigger IN ('manual', 'scheduled', 'demo')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'completed_with_errors')),
    checks_attempted INTEGER NOT NULL DEFAULT 0,
    checks_completed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS evidence_snapshots (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id BIGINT NOT NULL REFERENCES check_runs(id),
    control_id TEXT NOT NULL,
    check_module TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'check_failed')),
    checked_at TEXT NOT NULL,
    evidence_path TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    error TEXT,
    summary TEXT NOT NULL DEFAULT '',
    expected_interval_hours INTEGER NOT NULL,
    stale_after_hours INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

CREATE INDEX IF NOT EXISTS idx_evidence_control_checked
    ON evidence_snapshots(control_id, checked_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_evidence_module_checked
    ON evidence_snapshots(check_module, checked_at DESC, id DESC);
