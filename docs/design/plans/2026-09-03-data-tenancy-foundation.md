# Data & Tenancy Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace Fides's two single-tenant SQLite databases and hardcoded Demo/real "Environment" split with one multi-tenant Postgres database, where every record carries an `org_id` enforced by both application-layer filtering and Postgres Row-Level Security.

**Architecture:** One shared Postgres database/schema. Every existing appstore and evidence table gains an `org_id` column and an RLS policy comparing it to a per-request `SET LOCAL app.current_org` session variable. The `AppStore` connection layer moves from `sqlite3` to `psycopg`, sets that session variable at the start of every request's transaction from the caller's resolved session, and the hardcoded `Environment` class in `src/dashboard/app.py` is deleted in favor of always-present org context on the session.

**Tech Stack:** Python 3.9+, PostgreSQL 15+, `psycopg` (v3) as the only new dependency, stdlib `unittest` against a real test Postgres database (started via `docker run postgres` for local/CI use — no ORM, no migration framework, keeping with this project's existing dependency-light convention).

**Spec:** `docs/design/specs/2026-09-03-data-tenancy-foundation-design.md`

## Global Constraints

- No data migration from the existing SQLite files. Fresh Postgres database only; old `data/fides_app.db` and `data/pci_mvp.db` are left untouched on disk.
- Every tenant-scoped table has `org_id NOT NULL` plus an enabled RLS policy — no exceptions.
- Application-layer `org_id` filtering remains the primary enforcement; RLS is defense-in-depth, never the only check.
- No endpoint accepts a client-supplied org identifier for read/write scope. Org context always comes from the resolved session.
- Evidence tables (`check_runs`, `evidence_snapshots`) stay append-only, now enforced by Postgres `REVOKE UPDATE, DELETE` grants rather than SQLite triggers.
- The hardcoded `Environment` class and permanent Demo/real split in `src/dashboard/app.py` are deleted entirely.
- One user belongs to exactly one org; email stays globally unique across all orgs.
- Keep the project's existing dependency-light convention: `psycopg` is the only new runtime dependency this plan introduces.

---

## Task 1: Add the Postgres dependency and connection config

**Files:**
- Modify: `pyproject.toml`
- Modify: `src/config.py`
- Modify: `config/config.example.yaml`
- Test: `tests/test_config.py` (new)

**Interfaces:**
- Produces: `load_config()` return value gains `config["storage"]["postgres_dsn"]` (str), replacing `sqlite_path` / `app_sqlite_path`. Later tasks read this key to open connections.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_config.py
import unittest

from src.config import DEFAULT_CONFIG, parse_simple_yaml


class TestPostgresConfig(unittest.TestCase):
    def test_default_config_has_postgres_dsn(self):
        self.assertIn("postgres_dsn", DEFAULT_CONFIG["storage"])
        self.assertNotIn("sqlite_path", DEFAULT_CONFIG["storage"])
        self.assertNotIn("app_sqlite_path", DEFAULT_CONFIG["storage"])

    def test_parses_postgres_dsn_from_yaml(self):
        text = "storage:\n  postgres_dsn: \"postgresql://fides:fides@127.0.0.1:5432/fides\"\n"
        parsed = parse_simple_yaml(text)
        self.assertEqual(
            parsed["storage"]["postgres_dsn"],
            "postgresql://fides:fides@127.0.0.1:5432/fides",
        )


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest tests/test_config.py -v`
Expected: FAIL — `DEFAULT_CONFIG["storage"]` still has `sqlite_path`/`app_sqlite_path`, not `postgres_dsn`.

- [ ] **Step 3: Update `DEFAULT_CONFIG` and the example config**

In `src/config.py`, replace the `storage` block of `DEFAULT_CONFIG`:

```python
DEFAULT_CONFIG: Dict[str, Any] = {
    "storage": {
        "postgres_dsn": "postgresql://fides:fides@127.0.0.1:5432/fides",
        "evidence_dir": "./data/evidence",
    },
    "dashboard": {"host": "127.0.0.1", "port": 5001},
    "sso": {},
    "checks": {
        "entra_mfa_coverage": {"interval_hours": 24, "stale_after_hours": 48},
    },
}
```

In `config/config.example.yaml`, replace the `storage:` block:

```yaml
storage:
  postgres_dsn: "postgresql://fides:fides@127.0.0.1:5432/fides"
  evidence_dir: "./data/evidence"
```

- [ ] **Step 4: Add the dependency**

In `pyproject.toml`, add a `dependencies` list under `[project]`:

```toml
[project]
name = "fides-compliance"
version = "0.1.0"
description = "Honest, local-first PCI DSS control monitoring"
requires-python = ">=3.9"
dependencies = [
    "psycopg[binary]>=3.1,<4",
]
```

Run: `python3 -m pip install -e .`

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m pytest tests/test_config.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add pyproject.toml src/config.py config/config.example.yaml tests/test_config.py
git commit -m "config: switch storage config to a single Postgres DSN"
```

---

## Task 2: Stand up a local/test Postgres instance and a test-database helper

**Files:**
- Create: `scripts/dev_postgres.sh`
- Create: `tests/pg_helper.py`

**Interfaces:**
- Produces: `tests.pg_helper.test_dsn() -> str` (reads `FIDES_TEST_POSTGRES_DSN` env var, defaults to `postgresql://fides:fides@127.0.0.1:5433/fides_test`), and `tests.pg_helper.fresh_database(dsn: str) -> None` (drops and recreates every table in `public` so each test module starts clean). Every later test task imports these two names.

- [ ] **Step 1: Write the dev/test Postgres launch script**

```bash
#!/usr/bin/env bash
# scripts/dev_postgres.sh
# Starts a local Postgres container for development and test use.
# Dev DB on 5432, a separate test DB on 5433 so test runs never touch dev data.
set -euo pipefail

docker rm -f fides-postgres-dev >/dev/null 2>&1 || true
docker run -d --name fides-postgres-dev \
  -e POSTGRES_USER=fides -e POSTGRES_PASSWORD=fides -e POSTGRES_DB=fides \
  -p 5432:5432 postgres:15-alpine

docker rm -f fides-postgres-test >/dev/null 2>&1 || true
docker run -d --name fides-postgres-test \
  -e POSTGRES_USER=fides -e POSTGRES_PASSWORD=fides -e POSTGRES_DB=fides_test \
  -p 5433:5432 postgres:15-alpine

echo "Dev Postgres:  postgresql://fides:fides@127.0.0.1:5432/fides"
echo "Test Postgres: postgresql://fides:fides@127.0.0.1:5433/fides_test"
```

Run: `chmod +x scripts/dev_postgres.sh && ./scripts/dev_postgres.sh`
Expected: two containers start; wait ~2s for Postgres to accept connections.

- [ ] **Step 2: Write the test database helper**

```python
# tests/pg_helper.py
"""Shared helpers for tests that need a real Postgres database.

Every test module that touches the database calls fresh_database() in
setUp() so tests never depend on leftover state from a previous run.
"""

import os

import psycopg


def test_dsn() -> str:
    return os.environ.get(
        "FIDES_TEST_POSTGRES_DSN", "postgresql://fides:fides@127.0.0.1:5433/fides_test"
    )


def fresh_database(dsn: str) -> None:
    """Drops every table in the public schema so each test run starts clean."""
    with psycopg.connect(dsn, autocommit=True) as connection:
        with connection.cursor() as cursor:
            cursor.execute("DROP SCHEMA public CASCADE")
            cursor.execute("CREATE SCHEMA public")
```

- [ ] **Step 3: Verify the helper works against the running container**

Run:
```bash
python3 -c "from tests.pg_helper import test_dsn, fresh_database; fresh_database(test_dsn()); print('ok')"
```
Expected: prints `ok` with no exception. If it fails with a connection error, confirm `./scripts/dev_postgres.sh` finished starting (retry after a couple seconds).

- [ ] **Step 4: Commit**

```bash
git add scripts/dev_postgres.sh tests/pg_helper.py
git commit -m "test: add local Postgres launcher and test-database reset helper"
```

---

## Task 3: Translate the existing SQLite migrations to Postgres dialect

**Files:**
- Create: `scripts/translate_sqlite_migrations.py`
- Create: `src/appstore/migrations_pg/0001_initial.sql` through `0009_password_reset.sql` (generated)
- Create: `src/appstore/migrations_pg/0000_evidence_tables.sql` (hand-written, translated from `src/storage/schema.sql`)

**Interfaces:**
- Produces: nine translated `.sql` files in `src/appstore/migrations_pg/`, syntactically valid Postgres DDL, functionally equivalent to the current SQLite schema (no `org_id`, no RLS yet — those come in Task 4).

The only two SQLite-specific patterns in these files are `INTEGER PRIMARY KEY AUTOINCREMENT` (12 occurrences) and the four append-only enforcement triggers (`audit_events_no_update`/`_no_delete` in `0001_initial.sql`, `evidence_snapshots_no_update`/`_no_delete` in `src/storage/schema.sql`). Everything else (`TEXT`, `CHECK (... IN (...))`, `CREATE INDEX`, `REFERENCES ... ON DELETE CASCADE`, `UNIQUE`) is valid Postgres syntax unchanged. The triggers are dropped here, not translated — Task 5 replaces them with `REVOKE` grants per the spec.

- [ ] **Step 1: Write the translator script**

```python
# scripts/translate_sqlite_migrations.py
"""One-time translator: SQLite migration DDL -> Postgres DDL.

Handles the two SQLite-specific patterns present in this project's
migrations. Everything else in these files is already valid Postgres SQL.
Run once; the output is committed as the new canonical migration set, and
this script is not part of the runtime migration path.
"""

import re
import sys
from pathlib import Path

AUTOINCREMENT_RE = re.compile(r"(\w+)\s+INTEGER PRIMARY KEY AUTOINCREMENT")

# Matches a full "CREATE TRIGGER ... BEGIN ... END;" block, DOTALL so it
# spans the trigger's multiple lines.
TRIGGER_RE = re.compile(
    r"CREATE TRIGGER IF NOT EXISTS \w+\s+BEFORE (?:UPDATE|DELETE) ON \w+\s+BEGIN\s+"
    r"SELECT RAISE\(ABORT, '[^']*'\);\s+END;",
    re.DOTALL,
)


def translate(sql: str) -> str:
    sql = AUTOINCREMENT_RE.sub(r"\1 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY", sql)
    sql = TRIGGER_RE.sub("", sql)
    # Collapse the blank lines the trigger removal leaves behind.
    sql = re.sub(r"\n{3,}", "\n\n", sql)
    return sql.strip() + "\n"


def main() -> int:
    source_dir = Path("src/appstore/migrations")
    dest_dir = Path("src/appstore/migrations_pg")
    dest_dir.mkdir(parents=True, exist_ok=True)
    for source_path in sorted(source_dir.glob("*.sql")):
        translated = translate(source_path.read_text(encoding="utf-8"))
        dest_path = dest_dir / source_path.name
        dest_path.write_text(translated, encoding="utf-8")
        print("wrote", dest_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 2: Run the translator**

Run: `python3 scripts/translate_sqlite_migrations.py`
Expected: nine files written under `src/appstore/migrations_pg/`.

- [ ] **Step 3: Verify no AUTOINCREMENT or trigger syntax remains**

Run: `grep -rn "AUTOINCREMENT\|RAISE(ABORT" src/appstore/migrations_pg/`
Expected: no output (empty grep result, exit code 1).

- [ ] **Step 4: Hand-write the translated evidence-table migration**

`src/storage/schema.sql` has the same two triggers plus a SQLite-only `strftime(...)` default. Translate it by hand since it lives outside the directory the script scans:

```sql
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
```

- [ ] **Step 5: Verify every translated file parses as valid Postgres DDL**

Run:
```bash
python3 - <<'PYEOF'
import psycopg
from tests.pg_helper import test_dsn, fresh_database
from pathlib import Path

dsn = test_dsn()
fresh_database(dsn)
with psycopg.connect(dsn, autocommit=True) as conn:
    with conn.cursor() as cur:
        for path in sorted(Path("src/appstore/migrations_pg").glob("*.sql")):
            cur.execute(path.read_text())
            print("applied", path.name)
print("all migrations applied cleanly")
PYEOF
```
Expected: `applied 0000_evidence_tables.sql` through `applied 0009_password_reset.sql`, then `all migrations applied cleanly`, no exceptions.

- [ ] **Step 6: Commit**

```bash
git add scripts/translate_sqlite_migrations.py src/appstore/migrations_pg/
git commit -m "db: translate SQLite migrations to Postgres dialect"
```

---

## Task 4: Add the `org` and `sso_config` tables

**Files:**
- Create: `src/appstore/migrations_pg/0010_org.sql`

**Interfaces:**
- Produces: `org` table (`id uuid pk`, `name`, `plan_tier`, `created_at`) and `sso_config` table (`org_id`, `provider`, `client_id`, `client_secret_ref`, `allow_signup`), consumed by Task 6 (RLS retrofit references `org.id`) and Task 8 (auth code reads `sso_config`).

- [ ] **Step 1: Write the migration**

```sql
-- src/appstore/migrations_pg/0010_org.sql
CREATE TABLE IF NOT EXISTS org (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    plan_tier TEXT NOT NULL DEFAULT 'standard',
    created_at TEXT NOT NULL DEFAULT (to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
);

-- One row per (org, provider). client_secret_ref points at a server-side
-- secret store; the raw secret is never written to this table.
CREATE TABLE IF NOT EXISTS sso_config (
    org_id UUID NOT NULL REFERENCES org(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    authorize_endpoint TEXT NOT NULL,
    token_endpoint TEXT NOT NULL,
    userinfo_endpoint TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_ref TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    allow_signup INTEGER NOT NULL DEFAULT 0 CHECK (allow_signup IN (0, 1)),
    PRIMARY KEY (org_id, provider)
);
```

`gen_random_uuid()` needs the `pgcrypto` extension. Add it at the top of the same file:

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;
```

(Insert this line before `CREATE TABLE IF NOT EXISTS org`.)

- [ ] **Step 2: Verify it applies on top of the existing migrations**

Run:
```bash
python3 - <<'PYEOF'
import psycopg
from tests.pg_helper import test_dsn, fresh_database
from pathlib import Path

dsn = test_dsn()
fresh_database(dsn)
with psycopg.connect(dsn, autocommit=True) as conn:
    with conn.cursor() as cur:
        for path in sorted(Path("src/appstore/migrations_pg").glob("*.sql")):
            cur.execute(path.read_text())
        cur.execute("INSERT INTO org (name) VALUES ('Acme Inc') RETURNING id")
        print(cur.fetchone())
PYEOF
```
Expected: prints a tuple with a generated UUID, no exceptions.

- [ ] **Step 3: Commit**

```bash
git add src/appstore/migrations_pg/0010_org.sql
git commit -m "db: add org and sso_config tables"
```

---

## Task 5: Retrofit org_id and Row-Level Security onto every existing table

**Files:**
- Create: `src/appstore/migrations_pg/0011_tenancy_rls.sql`

**Interfaces:**
- Produces: every appstore/evidence table gains `org_id UUID NOT NULL REFERENCES org(id)` and an enabled RLS policy. Consumed by Task 7 (`AppStore` sets `app.current_org` expecting these policies to exist) and Task 9 (isolation tests exercise these policies directly).

This is the full list of tables from the translated migrations (`src/appstore/migrations_pg/0000` through `0009`), 36 tables total. Rather than hand-writing 36 near-identical `ALTER TABLE` / `ENABLE ROW LEVEL SECURITY` / `CREATE POLICY` blocks, generate them from one manifest list — every table in this list gets the exact same three statements, so a loop is more reliable than 36 hand-typed copies.

- [ ] **Step 1: Write the migration generator**

```python
# scripts/generate_tenancy_migration.py
"""Generates 0011_tenancy_rls.sql: adds org_id + RLS to every listed table.

users and org_settings are singleton-ish tables that get org_id as their new
identity anchor (org_settings drops its old id=1 CHECK in favor of one row
per org, keyed by org_id). Every other table just gains the column.
"""

TABLES = [
    "users", "audit_events", "policies", "policy_versions", "policy_assignments",
    "policy_control_mappings", "frameworks", "framework_requirements", "controls",
    "documents", "control_documents", "control_policies", "audits",
    "information_requests", "information_request_documents", "vulnerabilities",
    "vendors", "vendor_documents", "vendor_findings", "risks", "risk_controls",
    "risk_vendors", "security_tasks", "access_requests", "answers",
    "answer_sources", "questionnaires", "questionnaire_items", "trust_center",
    "trust_center_items", "org_settings", "sessions", "sso_login_states",
    "password_reset_tokens", "check_runs", "evidence_snapshots",
]

HEADER = """-- Adds org_id + Row-Level Security to every tenant-scoped table.
-- Generated by scripts/generate_tenancy_migration.py — do not hand-edit
-- the per-table blocks below; regenerate instead if the table list changes.

"""

BLOCK = """ALTER TABLE {table} ADD COLUMN org_id UUID NOT NULL REFERENCES org(id);
ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
CREATE POLICY {table}_tenant_isolation ON {table}
    USING (org_id = current_setting('app.current_org', true)::uuid)
    WITH CHECK (org_id = current_setting('app.current_org', true)::uuid);
"""


def main() -> None:
    with open("src/appstore/migrations_pg/0011_tenancy_rls.sql", "w", encoding="utf-8") as handle:
        handle.write(HEADER)
        for table in TABLES:
            handle.write(BLOCK.format(table=table))
            handle.write("\n")


if __name__ == "__main__":
    main()
```

`ADD COLUMN ... NOT NULL` with no default fails on a table that already has rows, but every table here is freshly created in the same migration run (no data migration, per spec), so this is safe.

- [ ] **Step 2: Run the generator**

Run: `python3 scripts/generate_tenancy_migration.py`
Expected: `src/appstore/migrations_pg/0011_tenancy_rls.sql` written with 36 blocks.

- [ ] **Step 3: Fix the `org_settings` singleton constraint**

`org_settings` currently has `id INTEGER PRIMARY KEY CHECK (id = 1)` (one global row). Per the spec it becomes one row per org. Manually edit the generated file to add this line right after the `org_settings` block:

```sql
ALTER TABLE org_settings DROP CONSTRAINT org_settings_id_check;
ALTER TABLE org_settings ADD CONSTRAINT org_settings_one_row_per_org UNIQUE (org_id);
```

(Find the constraint's actual generated name first if `org_settings_id_check` doesn't match — run `\d org_settings` in `psql` against a database with `0008_administration.sql` applied to confirm the name before relying on it.)

- [ ] **Step 4: Apply append-only grants for evidence and audit tables**

Add to the end of `0011_tenancy_rls.sql`:

```sql
-- Append-only enforcement, replacing the SQLite triggers dropped in Task 3.
-- The app connects as fides_app; only a superuser/owner role can UPDATE or
-- DELETE these rows, which the app role is not.
REVOKE UPDATE, DELETE ON audit_events FROM fides_app;
REVOKE UPDATE, DELETE ON check_runs FROM fides_app;
REVOKE UPDATE, DELETE ON evidence_snapshots FROM fides_app;
```

This assumes a `fides_app` role exists — create it earlier in the same file, before any `REVOKE`:

```sql
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        CREATE ROLE fides_app LOGIN PASSWORD 'fides_app_dev_password';
    END IF;
END
$$;

GRANT ALL ON ALL TABLES IN SCHEMA public TO fides_app;
```

(Place this `DO` block and `GRANT` immediately after `HEADER` content, before the per-table `ALTER TABLE` blocks, since the grant needs the tables to already exist — actually run it as the very last statement in the file, after all tables exist, then apply the three `REVOKE` statements after that.)

- [ ] **Step 5: Verify the migration applies and RLS blocks cross-org reads**

Run:
```bash
python3 - <<'PYEOF'
import psycopg
from tests.pg_helper import test_dsn, fresh_database
from pathlib import Path

dsn = test_dsn()
fresh_database(dsn)
with psycopg.connect(dsn, autocommit=True) as conn:
    with conn.cursor() as cur:
        for path in sorted(Path("src/appstore/migrations_pg").glob("*.sql")):
            cur.execute(path.read_text())
        cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
        org_a = cur.fetchone()[0]
        cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
        org_b = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO users (id, org_id, name, email, role, created_at) VALUES "
            "('u1', %s, 'Alice', 'alice@a.com', 'admin', '2026-01-01T00:00:00Z')",
            (org_a,),
        )
        cur.execute(
            "INSERT INTO users (id, org_id, name, email, role, created_at) VALUES "
            "('u2', %s, 'Bob', 'bob@b.com', 'admin', '2026-01-01T00:00:00Z')",
            (org_b,),
        )
        cur.execute("SET app.current_org = %s", (str(org_a),))
        cur.execute("SELECT email FROM users")
        rows = [row[0] for row in cur.fetchall()]
        assert rows == ["alice@a.com"], rows
        print("RLS isolation confirmed:", rows)
PYEOF
```
Expected: `RLS isolation confirmed: ['alice@a.com']` — Bob's row is invisible under Org A's session variable even though no `WHERE org_id = ...` clause was written.

- [ ] **Step 6: Commit**

```bash
git add scripts/generate_tenancy_migration.py src/appstore/migrations_pg/0011_tenancy_rls.sql
git commit -m "db: retrofit org_id and Row-Level Security onto every table"
```

---

## Task 6: Delete the old SQLite migrations and evidence schema

**Files:**
- Delete: `src/appstore/migrations/0001_initial.sql` through `0009_password_reset.sql`
- Delete: `src/appstore/migrations/` directory (now empty)
- Delete: `src/storage/schema.sql`
- Modify: `src/appstore/migrations_pg/` → rename to `src/appstore/migrations/` (the Postgres set becomes the only set)

**Interfaces:**
- Produces: `src/appstore/migrations/*.sql` now means the Postgres migrations (path later tasks and `AppStore.migrate()` already expect).

- [ ] **Step 1: Remove the old SQLite migrations and schema**

```bash
git rm src/appstore/migrations/0001_initial.sql src/appstore/migrations/0002_compliance_core.sql \
  src/appstore/migrations/0003_people_and_tasks.sql src/appstore/migrations/0004_risk_operations.sql \
  src/appstore/migrations/0005_customer_trust.sql src/appstore/migrations/0006_one_policy_control_mapping.sql \
  src/appstore/migrations/0007_authentication.sql src/appstore/migrations/0008_administration.sql \
  src/appstore/migrations/0009_password_reset.sql src/storage/schema.sql
```

- [ ] **Step 2: Move the Postgres migrations into place**

```bash
git mv src/appstore/migrations_pg/0000_evidence_tables.sql src/appstore/migrations/0000_evidence_tables.sql
git mv src/appstore/migrations_pg/0001_initial.sql src/appstore/migrations/0001_initial.sql
git mv src/appstore/migrations_pg/0002_compliance_core.sql src/appstore/migrations/0002_compliance_core.sql
git mv src/appstore/migrations_pg/0003_people_and_tasks.sql src/appstore/migrations/0003_people_and_tasks.sql
git mv src/appstore/migrations_pg/0004_risk_operations.sql src/appstore/migrations/0004_risk_operations.sql
git mv src/appstore/migrations_pg/0005_customer_trust.sql src/appstore/migrations/0005_customer_trust.sql
git mv src/appstore/migrations_pg/0006_one_policy_control_mapping.sql src/appstore/migrations/0006_one_policy_control_mapping.sql
git mv src/appstore/migrations_pg/0007_authentication.sql src/appstore/migrations/0007_authentication.sql
git mv src/appstore/migrations_pg/0008_administration.sql src/appstore/migrations/0008_administration.sql
git mv src/appstore/migrations_pg/0009_password_reset.sql src/appstore/migrations/0009_password_reset.sql
git mv src/appstore/migrations_pg/0010_org.sql src/appstore/migrations/0010_org.sql
git mv src/appstore/migrations_pg/0011_tenancy_rls.sql src/appstore/migrations/0011_tenancy_rls.sql
rmdir src/appstore/migrations_pg
```

- [ ] **Step 3: Verify the directory is exactly the expected 12 files**

Run: `ls src/appstore/migrations/`
Expected: `0000_evidence_tables.sql 0001_initial.sql 0002_compliance_core.sql 0003_people_and_tasks.sql 0004_risk_operations.sql 0005_customer_trust.sql 0006_one_policy_control_mapping.sql 0007_authentication.sql 0008_administration.sql 0009_password_reset.sql 0010_org.sql 0011_tenancy_rls.sql`

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "db: replace SQLite migrations with the Postgres set"
```

---

## Task 7: Port `AppStore` from sqlite3 to psycopg with org-scoped transactions

**Files:**
- Modify: `src/appstore/store.py`
- Test: `tests/test_store_tenancy.py` (new)

**Interfaces:**
- Consumes: `tests.pg_helper.test_dsn()`, `tests.pg_helper.fresh_database()` (Task 2); migration files in `src/appstore/migrations/` (Task 6).
- Produces: `AppStore(dsn: str)` — replaces the old `AppStore(db_path: str)`. `AppStore.migrate() -> List[str]` (same signature, now runs Postgres SQL via psycopg). `AppStore.read(org_id: Optional[str] = None)` and `AppStore.write(actor, action, entity_type, entity_id, org_id, summary="", detail=None)` — both context managers now take a required `org_id` positional/keyword (except for the pre-tenancy migration bootstrap path, which passes `org_id=None` and must not be used for any tenant-scoped query). Every later task (8, auth; app.py) calls `store.read(org_id=...)` / `store.write(..., org_id=...)`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_store_tenancy.py
import unittest

from src.appstore.store import Actor, AppStore
from tests.pg_helper import fresh_database, test_dsn


class TestStoreTenancy(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read() as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()[0])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()[0])
            connection.commit()

    def test_write_sets_org_and_read_is_scoped(self):
        actor = Actor(None, "System", "admin")
        with self.store.write(actor, "create", "user", "u1", org_id=self.org_a) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, created_at) "
                "VALUES ('u1', %s, 'Alice', 'alice@a.com', 'admin', '2026-01-01T00:00:00Z')",
                (self.org_a,),
            )
        with self.store.read(org_id=self.org_b) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT email FROM users")
                rows = cur.fetchall()
        self.assertEqual(rows, [])

    def test_audit_event_recorded_for_org(self):
        actor = Actor(None, "System", "admin")
        with self.store.write(actor, "create", "user", "u1", org_id=self.org_a) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, created_at) "
                "VALUES ('u2', %s, 'Carol', 'carol@a.com', 'admin', '2026-01-01T00:00:00Z')",
                (self.org_a,),
            )
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT action, entity_id FROM audit_events")
                rows = cur.fetchall()
        self.assertEqual(rows, [("create", "u1")])


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest tests/test_store_tenancy.py -v`
Expected: FAIL — `AppStore.__init__` still expects a filesystem path and uses `sqlite3`, not psycopg; `write()`/`read()` don't accept `org_id`.

- [ ] **Step 3: Rewrite `src/appstore/store.py`**

```python
"""Connection handling, migrations, and the audited write path.

Every mutation goes through `write()`, which opens one transaction, sets the
caller's org as the active Row-Level Security context for that transaction,
and records an audit event alongside the change. Callers cannot mutate
without producing an audit trail, because the audit row is written by the
same helper that commits.
"""

import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import psycopg

MIGRATIONS_DIR = Path(__file__).with_name("migrations")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Actor:
    """Who is performing an action. Pre-authentication: identity is asserted, not proven."""

    def __init__(self, user_id: Optional[str], name: str, role: str) -> None:
        self.user_id = user_id
        self.name = name
        self.role = role

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def may_approve(self) -> bool:
        return self.role in {"admin", "approver"}

    def may_author(self) -> bool:
        return self.role in {"admin", "owner", "approver"}

    @classmethod
    def system(cls) -> "Actor":
        return cls(None, "System", "admin")


class AppStore:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn

    # ------------------------------------------------------------------ plumbing

    def _connect(self, org_id: Optional[str]) -> psycopg.Connection:
        connection = psycopg.connect(self.dsn)
        if org_id is not None:
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL app.current_org = %s", (org_id,))
        return connection

    @contextmanager
    def read(self, org_id: Optional[str] = None) -> Iterator[psycopg.Connection]:
        connection = self._connect(org_id)
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def write(
        self,
        actor: Actor,
        action: str,
        entity_type: str,
        entity_id: str,
        org_id: Optional[str],
        summary: str = "",
        detail: Optional[Dict[str, Any]] = None,
    ) -> Iterator[psycopg.Connection]:
        """One transaction covering the change and its audit event.

        If the body raises, the transaction rolls back and no audit row is left
        claiming something happened that did not.
        """
        connection = self._connect(org_id)
        try:
            yield connection
            if org_id is not None:
                connection.execute(
                    "INSERT INTO audit_events "
                    "(at, actor_user_id, actor_name, action, entity_type, entity_id, summary, detail, org_id) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        utc_now(),
                        actor.user_id,
                        actor.name,
                        action,
                        entity_type,
                        entity_id,
                        summary,
                        json.dumps(detail or {}, ensure_ascii=False),
                        org_id,
                    ),
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    # ---------------------------------------------------------------- migrations

    def migrate(self) -> List[str]:
        """Applies pending migrations in filename order. Returns what was applied."""
        applied: List[str] = []
        connection = psycopg.connect(self.dsn, autocommit=True)
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            with connection.cursor() as cursor:
                cursor.execute("SELECT version FROM schema_migrations")
                done = {row[0] for row in cursor.fetchall()}
            for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
                if path.name in done:
                    continue
                connection.execute(path.read_text(encoding="utf-8"))
                connection.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (%s, %s)",
                    (path.name, utc_now()),
                )
                applied.append(path.name)
        finally:
            connection.close()
        return applied
```

Note: `write()` gained a required `org_id` parameter positioned before the existing optional `summary`/`detail` keyword arguments — every existing caller in `src/appstore/*.py` (policies.py, controls.py, people.py, etc.) breaks at this signature change. Fixing those call sites is out of scope for this sub-project (they belong to sub-project 2, the compliance model rebuild, which already has to touch every one of those files to add org scoping to their own queries) — leave them broken for now; this task's test coverage is limited to `store.py` itself, not the callers.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest tests/test_store_tenancy.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/store.py tests/test_store_tenancy.py
git commit -m "db: port AppStore from sqlite3 to psycopg with org-scoped transactions"
```

---

## Task 8: Org-scope authentication and sessions

**Files:**
- Modify: `src/appstore/auth.py`
- Test: `tests/test_auth_tenancy.py` (new)

**Interfaces:**
- Consumes: `AppStore.read(org_id=...)` / `AppStore.write(..., org_id=...)` (Task 7); `sso_config` table (Task 4).
- Produces: `login_with_password(store, email, password, user_agent) -> Tuple[Actor, str, str]` — return tuple gains the resolved `org_id` as its third element. `resolve_session(store, token) -> Optional[Tuple[Actor, str]]` — now returns `(actor, org_id)` instead of just `actor`. `Actor` gains an `org_id` attribute set at construction. Task 9 (`src/dashboard/app.py`) reads `actor.org_id` to scope every request.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_auth_tenancy.py
import unittest

from src.appstore import auth as auth_api
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class TestAuthTenancy(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read() as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()[0])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, password_hash, created_at) "
                    "VALUES ('u1', %s, 'Alice', 'alice@a.com', 'admin', 1, %s, '2026-01-01T00:00:00Z')",
                    (self.org_id, auth_api.hash_password("correct horse battery")),
                )
            connection.commit()

    def test_login_resolves_org(self):
        actor, token, org_id = auth_api.login_with_password(
            self.store, "alice@a.com", "correct horse battery", "pytest"
        )
        self.assertEqual(org_id, self.org_id)
        self.assertEqual(actor.org_id, self.org_id)

    def test_resolve_session_returns_org(self):
        actor, token, org_id = auth_api.login_with_password(
            self.store, "alice@a.com", "correct horse battery", "pytest"
        )
        resolved = auth_api.resolve_session(self.store, token)
        self.assertIsNotNone(resolved)
        resolved_actor, resolved_org_id = resolved
        self.assertEqual(resolved_org_id, self.org_id)
        self.assertEqual(resolved_actor.user_id, "u1")


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest tests/test_auth_tenancy.py -v`
Expected: FAIL — `Actor` has no `org_id`, `login_with_password`/`resolve_session` don't return it, and every `store.read()`/`store.write()` call inside `auth.py` is missing the now-required `org_id` argument.

- [ ] **Step 3: Update `Actor` in `src/appstore/store.py`**

```python
class Actor:
    def __init__(self, user_id: Optional[str], name: str, role: str, org_id: Optional[str] = None) -> None:
        self.user_id = user_id
        self.name = name
        self.role = role
        self.org_id = org_id
```

- [ ] **Step 4: Update `src/appstore/auth.py`**

Login must find the user by email without knowing their org first (email is globally unique, per spec), so the initial lookup runs with `org_id=None` — the only place in the codebase allowed to do this, since it is how org context gets established in the first place:

```python
def login_with_password(
    store: AppStore, email: str, password: str, user_agent: str
) -> Tuple[Actor, str, str]:
    email = email.strip().lower()
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT id, org_id, name, role, active, password_hash, locked_until FROM users WHERE email = %s",
                (email,),
            )
            row = cur.fetchone()
    if row is None:
        raise AuthenticationError("Invalid email or password")
    user_id, org_id, name, role, active, password_hash, locked_until = row
    if not active:
        raise AuthenticationError("Invalid email or password")
    if _in_future(locked_until):
        raise AuthenticationError("Account temporarily locked")
    if not verify_password(password, password_hash):
        raise AuthenticationError("Invalid email or password")
    actor = Actor(user_id, name, role, org_id=str(org_id))
    token = _start_session(store, actor, "auth.login", user_agent)
    return actor, token, str(org_id)
```

`_start_session` must pass `org_id` through to `store.write`, and the `sessions` table insert must carry it:

```python
def _start_session(store: AppStore, actor: Actor, action: str, user_agent: str) -> str:
    token = secrets.token_urlsafe(32)
    now = utc_now()
    with store.write(actor, action, "session", _token_id(token), org_id=actor.org_id) as connection:
        connection.execute(
            "INSERT INTO sessions (id, org_id, user_id, created_at, expires_at, last_seen_at, user_agent) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (_token_id(token), actor.org_id, actor.user_id, now, _future(SESSION_LIFETIME), now, user_agent[:200]),
        )
    return token
```

`resolve_session` looks up by the bare session id, which — like login — must run with `org_id=None` before the org is known, then returns both pieces:

```python
def resolve_session(store: AppStore, token: Optional[str]) -> Optional[Tuple[Actor, str]]:
    if not token:
        return None
    token_id = _token_id(token)
    with store.read(org_id=None) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT s.expires_at, u.id, u.org_id, u.name, u.role, u.active FROM sessions s "
                "JOIN users u ON u.id = s.user_id WHERE s.id = %s",
                (token_id,),
            )
            row = cur.fetchone()
        if row is None or not row[5] or _expired(row[0]):
            return None
        connection.execute(
            "UPDATE sessions SET last_seen_at = %s, expires_at = %s WHERE id = %s",
            (utc_now(), _future(SESSION_LIFETIME), token_id),
        )
        connection.commit()
    _, user_id, org_id, name, role, _active = row
    return Actor(user_id, name, role, org_id=str(org_id)), str(org_id)
```

`revoke_session` needs no org filter change (deleting by session id alone is fine — a forged id from another org still won't match a row), but update it to the new connection API:

```python
def revoke_session(store: AppStore, token: Optional[str]) -> None:
    if not token:
        return
    with store.read(org_id=None) as connection:
        connection.execute("DELETE FROM sessions WHERE id = %s", (_token_id(token),))
        connection.commit()
```

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m pytest tests/test_auth_tenancy.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/appstore/store.py src/appstore/auth.py tests/test_auth_tenancy.py
git commit -m "auth: resolve and carry org_id through login and session lookup"
```

---

## Task 9: Delete the `Environment` class and wire single org-scoped request handling

**Files:**
- Modify: `src/dashboard/app.py`

**Interfaces:**
- Consumes: `auth_api.resolve_session(store, token) -> Optional[Tuple[Actor, str]]` (Task 8).
- Produces: `DashboardState` no longer holds an `environments` dict; it holds one `AppStore` built from `config["storage"]["postgres_dsn"]`. Every request resolves `org_id` from the session instead of a URL/cookie environment segment.

- [ ] **Step 1: Remove the `Environment` class and `environments` dict**

In `src/dashboard/app.py`, delete the `Environment` class entirely (lines defining `class Environment: ...`). Replace `DashboardState.__init__`:

```python
class DashboardState:
    def __init__(self, config: Dict[str, Any], catalog_path: str) -> None:
        self.catalog_path = catalog_path
        self.catalog = load_catalog(catalog_path)
        self.config = config
        self.store = build_store(config)
        storage = config.get("storage", {})
        self.app_store = AppStore(str(storage.get("postgres_dsn")))
        self.app_store.migrate()
        self.router = build_router()

    def payload(self) -> Dict[str, Any]:
        data = aggregate_dashboard(self.catalog, self.store.latest_by_control(), registered_modules())
        data["evidence_count"] = self.store.evidence_count()
        data["recent_runs"] = self.store.recent_runs()
        data["recent_snapshots"] = [
            {key: value for key, value in snapshot.items() if key != "evidence_path"}
            for snapshot in self.store.recent_snapshots()
        ]
        data["mode"] = "local"
        return data

    def integrations(self) -> Dict[str, Any]:
        return {
            "providers": declared_providers(self.config, CHECK_PROVIDERS),
        }
```

(The `payload`/`integrations` bodies above assume the evidence `self.store` — built by `build_store(config)` from `src/runner.py` — is itself made org-aware in sub-project 3, the connector framework; for this sub-project, leave `self.store` calls exactly as they are today. The signature change here is only removing the `environment` parameter, since there is now exactly one `DashboardState` per running server rather than one per environment.)

- [ ] **Step 2: Update the constructor call site**

Find where `DashboardState(...)` is constructed (in `main()` or equivalent bootstrap function) and remove the `prod_config` argument:

```python
state = DashboardState(config, catalog_path)
```

- [ ] **Step 3: Update session cookie handling**

Find `_set_session_cookie` and remove the `environment_id` parameter:

```python
def _set_session_cookie(self, token: str, max_age: int) -> None:
    self.send_header(
        "Set-Cookie",
        "%s=%s; HttpOnly; Path=/; SameSite=Lax; Max-Age=%d" % (SESSION_COOKIE, token, max_age),
    )
```

Find the cookie-parsing counterpart (wherever the docstring "The cookie is `{environment_id}.{token}`" appears) and simplify it to read the whole cookie value as the token directly, then call:

```python
resolved = auth_api.resolve_session(state.app_store, token)
if resolved is None:
    # unauthenticated — existing 401 handling path
    ...
else:
    actor, org_id = resolved
    # every subsequent store.read(org_id=org_id) / store.write(..., org_id=org_id)
    # call in this request's handler uses this org_id
```

- [ ] **Step 4: Update every handler call site that referenced `environment`**

Search for remaining references and update each: `grep -n "environment" src/dashboard/app.py` after the above steps. Each handler that called `state.environments[env_id].app_store` becomes `state.app_store`, passing the request's resolved `org_id` into the `store.read(org_id=...)` / `store.write(..., org_id=...)` call it makes.

- [ ] **Step 5: Run the existing dashboard/auth test suite**

Run: `python3 -m pytest tests/test_mvp.py tests/test_auth.py -v`
Expected: These existing tests still reference the old `Environment`-based fixtures and SQLite paths, so they will fail at this point — that is expected and is resolved by porting them in Task 10, not this task. Confirm the failures are all about environment/SQLite setup, not new unrelated errors (read the failure messages to check).

- [ ] **Step 6: Commit**

```bash
git add src/dashboard/app.py
git commit -m "dashboard: delete the hardcoded Environment split, resolve org from session"
```

---

## Task 10: Port the existing auth/dashboard test suite off SQLite fixtures, add org-isolation regression tests

**Files:**
- Modify: `tests/test_auth.py`
- Modify: `tests/test_mvp.py`
- Create: `tests/test_org_isolation.py`

**Interfaces:**
- Consumes: everything from Tasks 7–9.
- Produces: a green test suite; `tests/test_org_isolation.py` is the permanent regression guard described in the spec's testing section (RLS-alone isolation check, run per appstore table group).

- [ ] **Step 1: Update `tests/test_auth.py` fixtures**

Find the `setUp` (or equivalent fixture) that currently does something like `self.store = AppStore(":memory:")` or a temp SQLite file path. Replace with:

```python
from tests.pg_helper import fresh_database, test_dsn

class TestAuth(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read() as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Test Org') RETURNING id")
                self.org_id = str(cur.fetchone()[0])
            connection.commit()
```

Then update every test method in the file that creates a user or asserts on `login_with_password`/`resolve_session` return values to: (a) insert with `org_id=self.org_id` in the `INSERT INTO users` statements, and (b) unpack the now-three-element tuple from `login_with_password` and the now-tuple-or-None from `resolve_session`, following the same pattern shown in Task 8's `tests/test_auth_tenancy.py`.

- [ ] **Step 2: Run and fix remaining failures one at a time**

Run: `python3 -m pytest tests/test_auth.py -v`
Expected: iterate — each failure names a specific line using the old sqlite3 placeholder style (`?` instead of `%s`) or the old two-element return; fix each occurrence following the patterns already established in Task 8, until this command exits 0.

- [ ] **Step 3: Update `tests/test_mvp.py` fixtures**

Apply the same fixture change as Step 1 (swap any SQLite temp-file `AppStore` construction for the `fresh_database`/`test_dsn` pattern, add an `org_id`), then run and fix remaining failures the same way:

Run: `python3 -m pytest tests/test_mvp.py -v`
Expected: PASS after fixture and call-site updates.

- [ ] **Step 4: Write the org-isolation regression test**

```python
# tests/test_org_isolation.py
"""Regression guard for the spec's core promise: even if an app-layer org_id
filter is accidentally dropped from a query, Row-Level Security still
prevents one org's data from leaking into another's read.
"""

import unittest

from src.appstore.store import Actor, AppStore
from tests.pg_helper import fresh_database, test_dsn


class TestOrgIsolation(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read() as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()[0])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()[0])
            connection.commit()

    def _seed_policy(self, org_id: str, policy_id: str, owner_id: str) -> None:
        actor = Actor(None, "System", "admin", org_id=org_id)
        with self.store.write(actor, "create", "user", owner_id, org_id=org_id) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, created_at) "
                "VALUES (%s, %s, 'Owner', %s, 'admin', '2026-01-01T00:00:00Z')",
                (owner_id, org_id, owner_id + "@example.com"),
            )
        with self.store.write(actor, "create", "policy", policy_id, org_id=org_id) as connection:
            connection.execute(
                "INSERT INTO policies (id, org_id, slug, title, owner_user_id, status, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'A Policy', %s, 'draft', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                (policy_id, org_id, policy_id + "-slug", owner_id),
            )

    def test_policies_are_isolated_by_rls_even_without_app_filter(self):
        self._seed_policy(self.org_a, "p-a", "owner-a")
        self._seed_policy(self.org_b, "p-b", "owner-b")
        # Deliberately no WHERE org_id = ... clause: this is the exact bug
        # RLS exists to catch if an app-layer filter is ever dropped.
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT id FROM policies")
                rows = [row[0] for row in cur.fetchall()]
        self.assertEqual(rows, ["p-a"])

    def test_cross_org_write_is_rejected(self):
        actor = Actor(None, "System", "admin", org_id=self.org_a)
        with self.assertRaises(Exception):
            with self.store.write(actor, "create", "user", "u-cross", org_id=self.org_a) as connection:
                connection.execute(
                    "INSERT INTO users (id, org_id, name, email, role, created_at) "
                    "VALUES ('u-cross', %s, 'Cross', 'cross@b.com', 'admin', '2026-01-01T00:00:00Z')",
                    (self.org_b,),
                )
                connection.commit()


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 5: Run test to verify it passes**

Run: `python3 -m pytest tests/test_org_isolation.py -v`
Expected: PASS — Task 5's `CREATE POLICY` statements include both `USING` (restricts what a query can see) and `WITH CHECK` (restricts what a query can write), so a write to another org's `org_id` is rejected by Postgres itself.

- [ ] **Step 6: Run the full test suite**

Run: `python3 -m pytest tests/ -v`
Expected: All tests pass, or fail only in ways already known and out of scope (any test file under `src/appstore/*.py` callers not yet updated for the new `write(org_id=...)` signature — flag these explicitly in the commit message and the handoff, since fixing them belongs to sub-project 2 per Task 7's note).

- [ ] **Step 7: Commit**

```bash
git add tests/test_auth.py tests/test_mvp.py tests/test_org_isolation.py
git commit -m "test: port auth/dashboard suite to Postgres fixtures, add org-isolation regression tests"
```

---

## Handoff notes for sub-project 2

Left deliberately out of scope for this plan (call these out explicitly when this plan is marked done):

- Every appstore module other than `store.py`/`auth.py` (`policies.py`, `controls.py`, `people.py`, `risks.py`, `vendors.py`, `access.py`, `admin.py`, `answers.py`, `audits.py`, `documents.py`, `questionnaires.py`, `trust_center.py`, `vulnerabilities.py`, `seed*.py`, `cli.py`) still calls `store.write(...)`/`store.read()` with the old signature and will raise `TypeError` at runtime until each call site is updated to pass `org_id`. This is intentional — those files are sub-project 2's territory (framework-agnostic compliance model) and should gain org-scoping as part of that rebuild, not as an incidental fix here.
- `src/runner.py`'s evidence `build_store(config)` path (the Entra/GitHub/Cloudflare check pipeline) is untouched by this plan and still assumes the old single-tenant evidence store shape; sub-project 3 (connector framework) is where that becomes org-aware.
- `frontend/` makes no reference to org context yet; that is sub-project 5.
