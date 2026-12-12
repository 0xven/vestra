# Org-scope the evidence store Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the single-tenant `SQLiteStore` evidence pipeline with an
org-scoped evidence store that writes to the `check_runs`/`evidence_snapshots`
Postgres tables an earlier sub-project already built with Row-Level Security,
fixing a real cross-org evidence leak and the dead `src/storage/schema.sql`
gap in one pass.

**Architecture:** Delete `src/storage/` entirely. Add `src/appstore/evidence.py`
as a free-function module (matching every other `src/appstore/*.py` module's
style — `controls.py`, `audits.py`, etc. — not a class), operating on the
same `AppStore` instance `DashboardState` already builds for everything else.
There is no longer a second store object anywhere in the process: one
Postgres database, one `AppStore`, `org_id` threaded through every call.
Snapshot content moves from a file on disk into a new `payload JSONB` column.

**Tech Stack:** Python 3, `psycopg` (already a dependency), Postgres (RLS
already configured by an earlier migration), `unittest` + `tests/pg_helper.py`.

**Spec:** `docs/design/specs/2026-09-06-org-scope-evidence-store-design.md`

## Global Constraints

- The registered-check truth boundary (KLR-053/KLR-064) is unchanged: only
  `entra_mfa_coverage`, `entra_conditional_access`, `entra_privileged_roles`,
  `entra_stale_accounts`, `github_branch_protection`, `cloudflare_tls_minimum`
  are in `CHECK_REGISTRY`; `entra_password_policy` stays declared-only. This
  plan does not touch `CHECK_REGISTRY` or `src/integrations/registry.py`.
- No demo content is ever described as a real, connected, or verified check
  run. `trigger != 'demo'` filtering in `latest_real_run_by_module` must be
  preserved exactly.
- Credentials remain server-side, in the single global `config.yaml`. This
  plan introduces no per-org credential storage (that is sub-project 3b,
  specced separately).
- No migration script is written for existing SQLite evidence data — per
  AGENTS.md, no registered check has ever recorded a real run in this
  workspace, so there is nothing real to migrate. `src/storage/` is deleted
  outright.
- Every appstore module's existing conventions are followed exactly: org
  id as an explicit parameter (never a hidden default), `store.write(actor,
  action, entity_type, entity_id, org_id=..., summary=...)` for every
  mutation (produces the audit trail automatically), `store.read(org_id=...)`
  for reads, RLS as the real isolation boundary with the Python `WHERE
  org_id = %s` as defense in depth, not the only guard.

---

### Task 1: Migration 0016 and `EvidenceStore` skeleton (start_run, finish_run)

**Files:**
- Create: `src/appstore/migrations/0016_evidence_payload_column.sql`
- Create: `src/appstore/evidence.py`
- Test: `tests/test_evidence_store.py`

**Interfaces:**
- Produces: `start_run(store: AppStore, actor: Actor, org_id: str, trigger: str, checks_attempted: int) -> Dict[str, Any]`
  (keys: `id`, `run_key`, `started_at` — same shape `SQLiteStore.start_run` returned).
  `finish_run(store: AppStore, actor: Actor, org_id: str, run_id: int, checks_completed: int, has_errors: bool = False) -> None`.

- [ ] **Step 1: Write the migration**

```sql
-- src/appstore/migrations/0016_evidence_payload_column.sql
-- Evidence snapshot content moves from a file on disk into the database
-- itself, now that the evidence store is a normal appstore module instead
-- of a separate SQLite file with its own filesystem writer.
ALTER TABLE evidence_snapshots ADD COLUMN payload JSONB;
ALTER TABLE evidence_snapshots DROP COLUMN evidence_path;
```

- [ ] **Step 2: Write the failing test for `start_run`/`finish_run`**

Create `tests/test_evidence_store.py`:

```python
import unittest

from src.appstore import evidence
from src.appstore.store import Actor, AppStore, utc_now
from tests.pg_helper import fresh_database, test_dsn


class EvidenceStoreRunLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()
        self.actor = Actor.system()

    def test_start_run_then_finish_run_round_trips(self):
        run = evidence.start_run(self.store, self.actor, self.org_id, "manual", 3)
        self.assertIn("id", run)
        self.assertIn("run_key", run)
        self.assertIn("started_at", run)

        evidence.finish_run(self.store, self.actor, self.org_id, run["id"], 3, has_errors=False)

        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT status, checks_completed FROM check_runs WHERE id = %s", (run["id"],)
            ).fetchone()
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["checks_completed"], 3)

    def test_finish_run_with_errors_is_recorded_distinctly(self):
        run = evidence.start_run(self.store, self.actor, self.org_id, "demo", 1)
        evidence.finish_run(self.store, self.actor, self.org_id, run["id"], 1, has_errors=True)
        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT status FROM check_runs WHERE id = %s", (run["id"],)
            ).fetchone()
        self.assertEqual(row["status"], "completed_with_errors")


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 3: Run it to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_evidence_store.py -v`
Expected: FAIL — `ImportError: cannot import name 'evidence' from 'src.appstore'`

- [ ] **Step 4: Implement `src/appstore/evidence.py`**

```python
"""Org-scoped persistence for check runs and evidence snapshots.

Every check result belongs to exactly one org. This module is a thin,
org-scoped wrapper over the `check_runs`/`evidence_snapshots` tables (added
in migration 0000, org-scoped with RLS in migration 0011, payload column
added in 0016) using the same `AppStore.read`/`write` every other appstore
module uses. There is no separate evidence database or filesystem writer;
evidence lives in the same Postgres database as everything else.
"""

import uuid
from typing import Any, Dict, List

from src.appstore.store import Actor, AppStore, utc_now


def start_run(store: AppStore, actor: Actor, org_id: str, trigger: str, checks_attempted: int) -> Dict[str, Any]:
    if trigger not in {"manual", "scheduled", "demo"}:
        raise ValueError("Invalid run trigger")
    run_key = "%s-%s" % (utc_now().replace(":", "-"), uuid.uuid4().hex[:8])
    started_at = utc_now()
    with store.write(
        actor, "evidence.start_run", "check_run", run_key, org_id=org_id,
        summary="Started a %s check run" % trigger,
    ) as connection:
        row = connection.execute(
            "INSERT INTO check_runs (run_key, trigger, started_at, status, checks_attempted, org_id) "
            "VALUES (%s, %s, %s, 'running', %s, %s) RETURNING id",
            (run_key, trigger, started_at, checks_attempted, org_id),
        ).fetchone()
    return {"id": row["id"], "run_key": run_key, "started_at": started_at}


def finish_run(store: AppStore, actor: Actor, org_id: str, run_id: int, checks_completed: int, has_errors: bool = False) -> None:
    status = "completed_with_errors" if has_errors else "completed"
    with store.write(
        actor, "evidence.finish_run", "check_run", str(run_id), org_id=org_id,
        summary="Finished a check run (%s)" % status,
    ) as connection:
        connection.execute(
            "UPDATE check_runs SET finished_at = %s, status = %s, checks_completed = %s "
            "WHERE id = %s AND org_id = %s",
            (utc_now(), status, checks_completed, run_id, org_id),
        )
```

- [ ] **Step 5: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_evidence_store.py -v`
Expected: PASS

- [ ] **Step 6: Apply the migration to the local dev database and confirm it's idempotent**

Run: `.venv/bin/python -m src.appstore.cli migrate`
Expected: prints `0016_evidence_payload_column.sql` as newly applied. Running
it again prints nothing new (already recorded in `schema_migrations`).

- [ ] **Step 7: Commit**

```bash
git add src/appstore/migrations/0016_evidence_payload_column.sql src/appstore/evidence.py tests/test_evidence_store.py
git commit -m "feat: add migration 0016 and org-scoped start_run/finish_run"
```

---

### Task 2: `EvidenceStore` — record_result and every read query, plus cross-org isolation

**Files:**
- Modify: `src/appstore/evidence.py`
- Test: `tests/test_evidence_store.py`

**Interfaces:**
- Consumes: `start_run`/`finish_run` from Task 1.
- Produces:
  - `record_result(store: AppStore, actor: Actor, org_id: str, run: Dict[str, Any], result: CheckResult, expected_interval_hours: int, stale_after_hours: int) -> int` (returns the new row's id)
  - `latest_by_control(store: AppStore, org_id: str) -> Dict[str, Dict[str, Any]]`
  - `latest_real_run_by_module(store: AppStore, org_id: str) -> Dict[str, Dict[str, Any]]`
  - `recent_snapshots(store: AppStore, org_id: str, limit: int = 24) -> List[Dict[str, Any]]`
  - `recent_runs(store: AppStore, org_id: str, limit: int = 8) -> List[Dict[str, Any]]`
  - `evidence_count(store: AppStore, org_id: str) -> int`

- [ ] **Step 1: Write the failing tests**

Add to `tests/test_evidence_store.py` (new imports at the top: `from src.checks.base import CheckResult`; new test class):

```python
class EvidenceStoreRecordResultTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        self.actor = Actor.system()

    def test_record_result_stores_the_payload_and_a_matching_sha256(self):
        run = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        result = CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z", {"coverage": 100}, summary="All covered")
        snapshot_id = evidence.record_result(self.store, self.actor, self.org_a, run, result, 24, 48)

        with self.store.read(org_id=self.org_a) as connection:
            row = connection.execute(
                "SELECT * FROM evidence_snapshots WHERE id = %s", (snapshot_id,)
            ).fetchone()
        self.assertEqual(row["payload"]["control_id"], "8.4.2")
        self.assertEqual(row["payload"]["evidence"], {"coverage": 100})
        expected_digest = evidence.digest_for(result.as_dict())
        self.assertEqual(row["evidence_sha256"], expected_digest)

    def test_snapshot_rows_cannot_be_updated_or_deleted(self):
        # RLS (migration 0011) revokes UPDATE/DELETE on evidence_snapshots for
        # the runtime (fides_app) role; enforce that here rather than trusting
        # a SQLite trigger, since the whole point of this migration is to move
        # append-only enforcement to the database.
        from tests.pg_helper import test_app_dsn

        run = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        result = CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z")
        snapshot_id = evidence.record_result(self.store, self.actor, self.org_a, run, result, 24, 48)

        app_store = AppStore(test_app_dsn())
        with self.assertRaises(Exception):
            with app_store.read(org_id=self.org_a) as connection:
                connection.execute(
                    "UPDATE evidence_snapshots SET status = 'fail' WHERE id = %s", (snapshot_id,)
                )
                connection.commit()

    def test_a_demo_run_never_counts_as_a_real_verified_result(self):
        demo_run = evidence.start_run(self.store, self.actor, self.org_a, "demo", 1)
        evidence.record_result(
            self.store, self.actor, self.org_a,
            demo_run, CheckResult("6.2.1", "github_branch_protection", "pass", "2026-08-20T00:00:00Z"), 24, 48,
        )
        self.assertNotIn("github_branch_protection", evidence.latest_real_run_by_module(self.store, self.org_a))

        real_run = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        evidence.record_result(
            self.store, self.actor, self.org_a,
            real_run, CheckResult("6.2.1", "github_branch_protection", "pass", "2026-08-20T01:00:00Z"), 24, 48,
        )
        latest = evidence.latest_real_run_by_module(self.store, self.org_a)
        self.assertEqual(latest["github_branch_protection"]["status"], "pass")

    def test_evidence_never_crosses_an_org_boundary(self):
        run_a = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        evidence.record_result(
            self.store, self.actor, self.org_a,
            run_a, CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z"), 24, 48,
        )
        run_b = evidence.start_run(self.store, self.actor, self.org_b, "manual", 1)
        evidence.record_result(
            self.store, self.actor, self.org_b,
            run_b, CheckResult("8.4.2", "entra_mfa_coverage", "fail", "2026-08-20T00:00:00Z"), 24, 48,
        )

        self.assertEqual(evidence.latest_by_control(self.store, self.org_a)["8.4.2"]["status"], "pass")
        self.assertEqual(evidence.latest_by_control(self.store, self.org_b)["8.4.2"]["status"], "fail")
        self.assertEqual(evidence.evidence_count(self.store, self.org_a), 1)
        self.assertEqual(evidence.evidence_count(self.store, self.org_b), 1)
        self.assertEqual(len(evidence.recent_runs(self.store, self.org_a)), 1)
        self.assertEqual(len(evidence.recent_snapshots(self.store, self.org_a)), 1)
```

- [ ] **Step 2: Run it to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_evidence_store.py -v`
Expected: FAIL — `AttributeError: module 'src.appstore.evidence' has no attribute 'record_result'`

- [ ] **Step 3: Implement the rest of `src/appstore/evidence.py`**

Add these imports at the top: `import hashlib`, `import json`, `from psycopg.types.json import Jsonb`, `from src.checks.base import CheckResult`.

```python
def digest_for(payload: Dict[str, Any]) -> str:
    """The sha256 that identifies a result's content, independent of storage.

    Canonical (sorted-key) JSON encoding, so the same logical result always
    hashes the same way regardless of dict insertion order.
    """
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def record_result(
    store: AppStore,
    actor: Actor,
    org_id: str,
    run: Dict[str, Any],
    result: CheckResult,
    expected_interval_hours: int,
    stale_after_hours: int,
) -> int:
    payload = result.as_dict()
    digest = digest_for(payload)
    with store.write(
        actor, "evidence.record_result", "evidence_snapshot", result.control_id, org_id=org_id,
        summary="Recorded a %s result for %s" % (result.status, result.control_id),
    ) as connection:
        row = connection.execute(
            "INSERT INTO evidence_snapshots ("
            "  run_id, control_id, check_module, status, checked_at, payload,"
            "  evidence_sha256, error, summary, expected_interval_hours, stale_after_hours, org_id"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (
                run["id"], result.control_id, result.check_module, result.status,
                result.checked_at, Jsonb(payload), digest, result.error, result.summary,
                expected_interval_hours, stale_after_hours, org_id,
            ),
        ).fetchone()
    return int(row["id"])


def latest_by_control(store: AppStore, org_id: str) -> Dict[str, Dict[str, Any]]:
    query = """
        SELECT es.* FROM evidence_snapshots es
        JOIN (
            SELECT control_id, MAX(id) AS latest_id
            FROM evidence_snapshots WHERE org_id = %s GROUP BY control_id
        ) latest ON latest.latest_id = es.id
        WHERE es.org_id = %s
    """
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, (org_id, org_id)).fetchall()
    return {str(row["control_id"]): dict(row) for row in rows}


def latest_real_run_by_module(store: AppStore, org_id: str) -> Dict[str, Dict[str, Any]]:
    """Latest evidence per check module from a real run, excluding `demo` runs.

    A demo run's evidence is deterministic fiction, not proof a connector
    actually reached its vendor, so it must never count as verification.
    """
    query = """
        SELECT es.* FROM evidence_snapshots es
        JOIN (
            SELECT es2.check_module, MAX(es2.id) AS latest_id
            FROM evidence_snapshots es2
            JOIN check_runs cr ON cr.id = es2.run_id
            WHERE cr.trigger != 'demo' AND es2.org_id = %s
            GROUP BY es2.check_module
        ) latest ON latest.latest_id = es.id
        WHERE es.org_id = %s
    """
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, (org_id, org_id)).fetchall()
    return {str(row["check_module"]): dict(row) for row in rows}


def recent_snapshots(store: AppStore, org_id: str, limit: int = 24) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM evidence_snapshots WHERE org_id = %s ORDER BY id DESC LIMIT %s",
            (org_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def recent_runs(store: AppStore, org_id: str, limit: int = 8) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM check_runs WHERE org_id = %s ORDER BY id DESC LIMIT %s",
            (org_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def evidence_count(store: AppStore, org_id: str) -> int:
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS count FROM evidence_snapshots WHERE org_id = %s", (org_id,)
        ).fetchone()
    return int(row["count"] if row else 0)
```

(the `WHERE es.org_id = %s` / `WHERE es2.org_id = %s` filters in `latest_by_control`/
`latest_real_run_by_module` are redundant with RLS in production — `store.read(org_id=...)`
already sets `app.current_org` for the connection — but keep them anyway: RLS is
the enforced boundary, the explicit `WHERE` is defense in depth and keeps the
query correct even if RLS were ever misconfigured for a role.)

- [ ] **Step 4: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_evidence_store.py -v`
Expected: PASS (7 tests total across both test classes)

- [ ] **Step 5: Commit**

```bash
git add src/appstore/evidence.py tests/test_evidence_store.py
git commit -m "feat: add record_result and read queries to the evidence store, with cross-org isolation tests"
```

---

### Task 3: Delete `src/storage/`, org-scope `run_checks`, add CLI `--org`

**Files:**
- Delete: `src/storage/store.py`, `src/storage/snapshot.py`, `src/storage/__init__.py` (confirm no other file left in the directory before deleting it)
- Modify: `src/runner.py`
- Modify: `config/config.example.yaml`, `src/config.py` (remove the now-dead `evidence_dir` key)

**Interfaces:**
- Consumes: `src.appstore.evidence`'s functions (Task 1, Task 2).
- Produces: `run_checks(config: Dict[str, Any], store: AppStore, org_id: str, catalog_paths: Optional[List[str]] = None, trigger: str = "manual", client_overrides: Optional[Dict[str, Any]] = None, demo: bool = False) -> Dict[str, Any]`
  — `org_id` is a new required third positional parameter, inserted before
  the existing `catalog_paths`. Every current caller must be updated in
  this same task (found by grep in Step 1).

- [ ] **Step 1: Find every current caller of `run_checks` and `build_store`**

```bash
grep -rn "run_checks(\|build_store(\|from src.runner import\|from src.storage" src/ tests/
```

Expect to find: `src/dashboard/app.py` (Task 4 updates this — for this task,
just confirm you know every call site; do not edit `app.py` yet, that's
Task 4's job, but note here if the grep turns up anything unexpected beyond
what this plan already accounts for).

- [ ] **Step 2: Confirm `src/storage/` has nothing else in it, then delete it**

```bash
ls src/storage/
git rm -r src/storage/
```

- [ ] **Step 3: Rewrite `src/runner.py`**

Replace the whole file:

```python
"""Load the catalog, execute registered checks, and preserve every result."""

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from src.appstore import evidence
from src.appstore.store import Actor, AppStore
from src.catalog import load_catalog, load_catalogs
from src.checks.base import CheckResult, utc_now
from src.checks import (
    cloudflare_tls_minimum,
    entra_conditional_access,
    entra_mfa_coverage,
    entra_privileged_roles,
    entra_stale_accounts,
    github_branch_protection,
)
from src.config import load_config
from src.integrations.base import IntegrationError
from src.integrations.registry import build_client, provider_for_check


CHECK_REGISTRY = {
    "entra_mfa_coverage": entra_mfa_coverage.run,
    "entra_conditional_access": entra_conditional_access.run,
    "entra_privileged_roles": entra_privileged_roles.run,
    "entra_stale_accounts": entra_stale_accounts.run,
    "github_branch_protection": github_branch_protection.run,
    "cloudflare_tls_minimum": cloudflare_tls_minimum.run,
}


def registered_modules() -> List[str]:
    return sorted(CHECK_REGISTRY.keys())


def resolve_clients(
    config: Dict[str, Any],
    overrides: Optional[Dict[str, Any]] = None,
    demo: bool = False,
):
    """Returns a callable that lazily produces the client a check module needs.

    Clients are built once per provider per run. A provider that cannot be built
    raises the same error every time it is asked for, so one misconfiguration
    produces one clear piece of evidence per affected check rather than repeated
    connection attempts.
    """
    supplied = dict(overrides or {})
    built: Dict[str, Any] = {}
    failures: Dict[str, Exception] = {}

    def client_for(module: str) -> Any:
        provider_id = provider_for_check(module)
        if provider_id is None:
            raise IntegrationError(
                "Check module '%s' is not mapped to a provider" % module, kind="unmapped_check"
            )
        if provider_id in supplied:
            return supplied[provider_id]
        if provider_id in failures:
            raise failures[provider_id]
        if provider_id not in built:
            try:
                built[provider_id] = build_client(provider_id, config, demo=demo)
            except Exception as exc:
                failures[provider_id] = exc
                raise
        return built[provider_id]

    return client_for


def run_checks(
    config: Dict[str, Any],
    store: AppStore,
    org_id: str,
    catalog_paths: Optional[List[str]] = None,
    trigger: str = "manual",
    client_overrides: Optional[Dict[str, Any]] = None,
    demo: bool = False,
) -> Dict[str, Any]:
    """`demo` is one switch for the whole run.

    It used to be three parameters, one of which named a single provider, and a
    caller that set some but not all of them got a demo run that reached for real
    credentials. `client_overrides` remains for tests that inject a fake client.

    Every result is scoped to `org_id` in storage. Credentials are not yet
    per-org (see sub-project 3b) - every org's checks reach the same
    provider account configured in `config`, but each org's evidence is
    stored, and later read back, only for that org.
    """
    if catalog_paths is None:
        catalogs = list(load_catalogs().values())
    else:
        catalogs = [load_catalog(path) for path in catalog_paths]
    scheduled: List[Dict[str, Any]] = []
    for catalog in catalogs:
        for family in catalog["requirement_families"]:
            for control in family.get("controls", []):
                module = control.get("check_module")
                if module in CHECK_REGISTRY:
                    scheduled.append(control)

    client_for = resolve_clients(config, client_overrides, demo=demo)
    actor = Actor.system()

    run = evidence.start_run(store, actor, org_id, trigger, len(scheduled))
    results: List[Dict[str, Any]] = []
    has_errors = False
    try:
        for control in scheduled:
            module = str(control["check_module"])
            try:
                result = CHECK_REGISTRY[module](client_for(module))
            except Exception as exc:
                # A connector that cannot be built, and any module that violates the
                # check contract, still produces visible failure evidence.
                configuration_problem = isinstance(exc, IntegrationError)
                result_evidence: Dict[str, Any] = {"exception_type": type(exc).__name__}
                if configuration_problem:
                    result_evidence.update(exc.as_evidence())
                result = CheckResult(
                    str(control["control_id"]),
                    module,
                    "check_failed",
                    utc_now(),
                    result_evidence,
                    error=str(exc) or type(exc).__name__,
                    summary=(
                        "%s could not run because its provider is not connected" % module
                        if configuration_problem
                        else "%s crashed before completing" % module
                    ),
                )
            check_config = config.get("checks", {}).get(module, {})
            interval = int(check_config.get("interval_hours", 24))
            stale_after = int(check_config.get("stale_after_hours", interval * 2))
            evidence.record_result(store, actor, org_id, run, result, interval, stale_after)
            results.append(result.as_dict())
            has_errors = has_errors or result.status == "check_failed"
    finally:
        evidence.finish_run(store, actor, org_id, run["id"], len(results), has_errors)
    return {"run": run, "results": results, "has_errors": has_errors}


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Fides control checks")
    parser.add_argument("--config", help="Path to config.yaml")
    parser.add_argument("--catalogs", help="Comma-separated catalog paths (default: every shipped catalog)")
    parser.add_argument("--demo", action="store_true", help="Use fictional local Entra data")
    parser.add_argument("--org", required=True, help="Org id to scope this run to")
    args = parser.parse_args()
    config = load_config(args.config)
    storage = config.get("storage", {})
    # Same non-superuser role the dashboard's runtime path uses (RUNBOOK.md's
    # storage section explains why: a superuser connection bypasses RLS).
    store = AppStore(str(storage.get("postgres_app_dsn", "postgresql://fides_app:fides_app_dev_password@127.0.0.1:5432/fides")))
    catalog_paths = args.catalogs.split(",") if args.catalogs else None
    outcome = run_checks(
        config,
        store,
        args.org,
        catalog_paths,
        trigger="demo" if args.demo else "manual",
        demo=args.demo,
    )
    print(json.dumps(outcome, indent=2))
    if outcome["has_errors"]:
        sys.exit(2)


if __name__ == "__main__":
    main()
```

(note: `evidence` returns rows containing a `payload` dict already parsed by
psycopg's JSONB adaptation, not a JSON string — nothing in this file needs to
call `json.loads` on it)

- [ ] **Step 4: Remove the dead `evidence_dir` config key**

In `config/config.example.yaml`, delete the line:
```yaml
  evidence_dir: "./data/evidence"
```

In `src/config.py`'s `DEFAULT_CONFIG["storage"]` dict, delete the line:
```python
        "evidence_dir": "./data/evidence",
```

- [ ] **Step 5: Confirm the file compiles and the CLI's `--org` flag works**

Run: `.venv/bin/python -c "import src.runner"`
Expected: no output, no error (confirms no leftover import of `src.storage`).

Run: `.venv/bin/python -m src.runner --help`
Expected: usage text listing `--org` as required.

- [ ] **Step 6: Commit**

```bash
git add -A src/storage src/runner.py config/config.example.yaml src/config.py
git commit -m "feat: delete src/storage, org-scope run_checks, add CLI --org"
```

---

### Task 4: `DashboardState` uses the evidence module directly, org-scoped

**Files:**
- Modify: `src/dashboard/app.py`

**Interfaces:**
- Consumes: `src.appstore.evidence`'s functions (Task 2), `run_checks(config, store, org_id, ...)` (Task 3).
- Produces: `DashboardState.payload(framework_id: str = "pci-dss-4", org_id: str = None) -> Dict[str, Any]` and
  `DashboardState.integrations(org_id: str = None) -> Dict[str, Any]` both gain a required-in-practice
  `org_id` parameter (default `None` only so existing call sites that must
  supply it are forced to at the call site, not silently working with no org —
  every real caller in this codebase always has a real `org_id` by the time
  it calls these).

- [ ] **Step 1: Remove the now-dead `self.store` and `build_store` import**

In `src/dashboard/app.py`, delete this line from the imports:
```python
from src.runner import build_store, registered_modules, run_checks
```
replace with:
```python
from src.appstore import evidence
from src.runner import registered_modules, run_checks
```

In `DashboardState.__init__`, delete the line `self.store = build_store(config)`.
There is now exactly one store (`self.app_store`) for everything.

- [ ] **Step 2: Update `payload()` and `integrations()` to take `org_id` and call the evidence module**

Replace `payload`:

```python
    def payload(self, framework_id: str = "pci-dss-4", org_id: Optional[str] = None) -> Dict[str, Any]:
        if framework_id not in self.catalogs:
            raise NotFoundError("Unknown framework: %s" % framework_id)
        data = aggregate_dashboard(
            self.catalogs[framework_id], evidence.latest_by_control(self.app_store, org_id),
            registered_modules(), framework_id,
        )
        data["available_frameworks"] = [
            {"id": fid, "name": catalog.get("_meta", {}).get("framework", fid)}
            for fid, catalog in self.catalogs.items()
        ]
        data["evidence_count"] = evidence.evidence_count(self.app_store, org_id)
        data["recent_runs"] = evidence.recent_runs(self.app_store, org_id)
        # Where a snapshot's payload used to sit on disk is no longer even a
        # concept - the row's digest identifies the evidence directly.
        data["recent_snapshots"] = evidence.recent_snapshots(self.app_store, org_id)
        data["mode"] = "local"
        return data
```

Replace `integrations`:

```python
    def integrations(self, org_id: Optional[str] = None) -> Dict[str, Any]:
        """Declared providers with the checks each one actually powers.

        `state` reports how far each provider actually got, not just whether a
        check module is registered: `declared_only` (no registered module),
        `registered` (module registered, no credential found), `configured`
        (credential found, never run), `check_failed` (the last recorded
        attempt could not get evidence), or `verified` (the last recorded
        attempt actually reached the vendor and produced evidence). Only
        `verified` and `check_failed` come from a real, non-demo run; a demo
        run's evidence is deterministic fiction and never counts here. The
        rest are inferred with no network call. `configured` reports only
        whether the required environment variable is present; its value is
        never read here and never leaves the server.
        """
        registered = set(registered_modules())
        latest_by_module = evidence.latest_real_run_by_module(self.app_store, org_id)
        providers = []
        for provider in declared_providers():
            modules = sorted(module for module, pid in CHECK_PROVIDERS.items() if pid == provider["id"])
            live = sorted(module for module in modules if module in registered)
            configured = bool(live) and provider_configured(provider["id"], self.config)
            evidence_rows = [latest_by_module[module] for module in live if module in latest_by_module]
            if not live:
                state = "declared_only"
            elif any(row["status"] == "check_failed" for row in evidence_rows):
                state = "check_failed"
            elif evidence_rows:
                state = "verified"
            elif configured:
                state = "configured"
            else:
                state = "registered"
            providers.append({
                **provider,
                "check_modules": modules,
                "registered_check_modules": live,
                "configured": configured,
                "state": state,
            })
        return {
            "providers": providers,
            "registered_check_modules": sorted(registered),
            "generated_at": self.catalogs["pci-dss-4"].get("_meta", {}).get("generated_at", ""),
        }
```

(the local variable inside `integrations` was renamed from `evidence` to
`evidence_rows` since `evidence` is now the imported module name at file scope)

- [ ] **Step 3: Wire real `org_id` through every call site, stop discarding it**

In `do_GET`, the `/api/dashboard`/`/api/integrations` branch:

```python
        if route in ("/api/dashboard", "/api/integrations"):
            actor, org_id, _token = self._session()
            if actor is None:
                self._send_json(AuthenticationError("Sign in to continue").as_dict(), 401)
                return
            if route == "/api/dashboard":
                framework_id = parse_qs(split.query).get("framework", ["pci-dss-4"])[0]
                try:
                    self._send_json(self.state.payload(framework_id, org_id))
                except AppError as exc:
                    self._send_json(exc.as_dict(), exc.status)
            else:
                self._send_json(self.state.integrations(org_id))
            return
```

In `do_POST`'s `/api/checks/run` branch:

```python
        actor, org_id, _token = self._session()
        if actor is None:
            self._send_json(AuthenticationError("Sign in to continue").as_dict(), 401)
            return
        content_length = min(int(self.headers.get("Content-Length", "0") or 0), 4096)
        body = self.rfile.read(content_length) if content_length else b"{}"
        try:
            request = json.loads(body.decode("utf-8"))
            demo_mode = request.get("mode") == "demo"
            outcome = run_checks(
                self.state.config,
                self.state.app_store,
                org_id,
                trigger="demo" if demo_mode else "manual",
                # One switch for the whole run. Every registered provider has a
                # demo client, so none of them reaches for a real credential here.
                demo=demo_mode,
            )
            self._send_json({"outcome": outcome, "dashboard": self.state.payload(org_id=org_id)})
        except Exception as exc:
            # A raw exception string can carry a local path or a provider detail.
            # Log it here and return a bounded message, as the /api/v1 handler does.
            print("[api] check run failed: %s: %s" % (type(exc).__name__, exc))
            self._send_json({"error": "The check run could not be completed"}, 500)
```

In `_dispatch_api`, remove `"evidence_store": self.state.store,` from the
`context` dict passed into `Request(...)` — nothing needs it there anymore
(Task 5 gives `src/api/routes.py` a different, simpler way to reach evidence).

- [ ] **Step 4: Run the currently-passing test slice to catch anything this task broke**

Run: `.venv/bin/python -m pytest tests/test_mvp.py -q`
Expected: the currently-passing tests in `DashboardPayloadTests` and
`IntegrationsEndpointTests` will now FAIL, because their fakes
(`FakeEvidenceStore`, `FakeModuleStore`) mimic the old `self.store.method()`
shape, not the new module-function shape. **This is expected and is fixed in
Task 6**, which rewrites these fakes properly. For this task, just confirm
the *reason* each failure is exactly this (an `AttributeError` on
`self.app_store` not being set on the manually-constructed
`DashboardState.__new__(DashboardState)` fixtures, or similar) and not
something else — run `.venv/bin/python -m pytest tests/test_mvp.py -k "DashboardPayloadTests or IntegrationsEndpointTests" -v`
and read the failure output to confirm.

- [ ] **Step 5: Commit**

```bash
git add src/dashboard/app.py
git commit -m "feat: DashboardState calls the evidence module directly, org-scoped"
```

---

### Task 5: `src/api/routes.py`'s `build_monitoring_view` stops leaking across orgs

**Files:**
- Modify: `src/api/routes.py`

**Interfaces:**
- Consumes: `src.appstore.evidence.latest_by_control(store, org_id)` (Task 2).

- [ ] **Step 1: Write the failing test**

Find `build_monitoring_view`'s existing (if any) direct test coverage:

```bash
grep -rn "build_monitoring_view" tests/
```

If none exists, add one to `tests/test_mvp.py` (or create
`tests/test_routes_monitoring_view.py` if `test_mvp.py` has no equivalent
fixture pattern already — check first). Using the real Postgres fixture
pattern:

```python
import unittest

from src.api.routes import build_monitoring_view
from src.api.router import Request
from src.appstore import evidence
from src.appstore.store import Actor, AppStore
from src.checks.base import CheckResult
from tests.pg_helper import fresh_database, test_dsn


class BuildMonitoringViewOrgScopingTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()

    def test_the_monitoring_view_only_ever_shows_the_requesting_orgs_evidence(self):
        actor = Actor.system()
        run_a = evidence.start_run(self.store, actor, self.org_a, "manual", 1)
        evidence.record_result(
            self.store, actor, self.org_a,
            run_a, CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z"), 24, 48,
        )

        request = Request(
            "GET", "/api/v1/frameworks", {}, {}, {},
            Actor(None, "System", "admin", org_id=self.org_a), self.store, {},
        )
        view_for_a = build_monitoring_view(request)
        self.assertIn("8.4.2", view_for_a)

        request_b = Request(
            "GET", "/api/v1/frameworks", {}, {}, {},
            Actor(None, "System", "admin", org_id=self.org_b), self.store, {},
        )
        view_for_b = build_monitoring_view(request_b)
        self.assertNotIn("8.4.2", view_for_b)


if __name__ == "__main__":
    unittest.main()
```

(save this as `tests/test_routes_monitoring_view.py` if no better home
exists in `test_mvp.py` — confirm by checking whether `test_mvp.py` already
imports from `src.api.routes` anywhere; if not, the new file is cleaner
than adding an unrelated import to that file)

- [ ] **Step 2: Run it to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_routes_monitoring_view.py -v`
Expected: FAIL — the view for org A is empty too, because
`build_monitoring_view` currently reads `request.context.get("evidence_store")`,
which is `None` in this test's `Request(..., {})` (empty context), so it
returns `{}` unconditionally.

- [ ] **Step 3: Implement**

In `src/api/routes.py`, replace `build_monitoring_view`:

```python
def build_monitoring_view(request: Request) -> Dict[str, Dict[str, Any]]:
    """Latest evidence per control, with staleness resolved here rather than stored."""
    from datetime import datetime, timedelta, timezone
    from src.appstore import evidence

    now = datetime.now(timezone.utc)
    view: Dict[str, Dict[str, Any]] = {}
    for control_id, snapshot in evidence.latest_by_control(request.store, request.actor.org_id).items():
        record = dict(snapshot)
        try:
            checked_at = datetime.strptime(str(record["checked_at"])[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            record["is_stale"] = now - checked_at > timedelta(hours=int(record["stale_after_hours"]))
        except (ValueError, KeyError, TypeError):
            record["is_stale"] = False
        view[control_id] = record
    return view
```

(the old `evidence_store = request.context.get("evidence_store"); if
evidence_store is None: return {}` guard is gone — `request.store` is
always a real `AppStore`, never `None`, on every request that reaches this
function; the old filesystem-path redaction line, `record.pop("evidence_path",
None)`, is also gone, since `evidence_path` no longer exists as a column
after migration 0016)

- [ ] **Step 4: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_routes_monitoring_view.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/api/routes.py tests/test_routes_monitoring_view.py
git commit -m "fix: build_monitoring_view scopes evidence to the requesting org"
```

---

### Task 6: Rewrite the four stale test classes against the current architecture

**Files:**
- Modify: `tests/test_mvp.py`

**Interfaces:**
- Consumes: everything from Tasks 1-5.

**Context for this task:** four test classes in `tests/test_mvp.py` are
currently `@unittest.skip`-ed. `StorageTests` is skipped only for the
`schema.sql` gap this plan fixes by deleting `SQLiteStore` entirely — its
tests must move to a real Postgres fixture and drop every reference to
`SQLiteStore`/`store._connect()`/`evidence_path`. The other three
(`DashboardServingTests`, `CheckRunEndpointTests`, `FreshDeploymentTests`)
are skipped for a *second*, deeper reason on top of the schema.sql gap:
they still reference a deleted `Environment` class, an `environments` dict
DashboardState no longer has, and `AppStore.users()` with no `org_id`
argument (a signature that no longer exists - `users()` now requires
`org_id`, per `src/appstore/store.py:154`). These three need a genuine
rewrite against the current single-`DashboardState`, session-cookie,
`org_id`-everywhere architecture, not just an unskip.

Two more currently-*passing* tests break in this task for a related,
smaller reason: `DashboardPayloadTests` and `IntegrationsEndpointTests`
construct `DashboardState.__new__(DashboardState)` fixtures with a fake
`state.store` object shaped like the old `SQLiteStore` (methods with no
`org_id` parameter). Task 4 already changed `payload()`/`integrations()` to
call the module-level `src.appstore.evidence` functions against
`self.app_store` instead - these fixtures need updating to match.

- [ ] **Step 1: Delete `StorageTests`'s run_checks-focused tests entirely (they moved to Task 2/Task 1's new file already)**

`StorageTests.test_demo_runner_persists_every_registered_vertical_slice`,
`test_unconfigured_provider_becomes_visible_evidence_not_a_crash`,
`test_runner_turns_an_uncaught_module_crash_into_evidence`,
`test_run_checks_schedules_controls_from_every_shipped_catalog_by_default`,
`test_run_checks_merges_scheduled_controls_across_multiple_catalogs`, and
`test_run_checks_accepts_an_explicit_single_catalog_for_backward_compatibility`
all call `run_checks(config, self.store, ...)` with the OLD two-positional-
argument shape (no `org_id`). Since `run_checks` now requires `org_id` as
its third positional argument (Task 3), every one of these needs `org_id`
threaded through anyway - do that here, in a single rewritten
`RunChecksTests` class using the real Postgres fixture, replacing the whole
`StorageTests` class (including its two now-covered-by-`test_evidence_store.py`
tests, `test_snapshot_file_and_row_are_immutable_and_hashed` and
`test_a_demo_run_never_counts_as_a_real_verified_result`, which are deleted
here since Task 2 already covers that behavior against the real store).

Delete the whole `StorageTests` class (its `@unittest.skip` decorator and
all ten of its methods) and the now-unused `import hashlib`, `import
sqlite3`, `from src.storage.store import SQLiteStore` at the top of the
file. Replace it with:

```python
class RunChecksTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()

    def test_demo_runner_persists_every_registered_vertical_slice(self):
        config = {"checks": {"entra_mfa_coverage": {"interval_hours": 24, "stale_after_hours": 48}}}
        outcome = run_checks(config, self.store, self.org_id, trigger="demo", demo=True)
        expected = len(registered_modules())
        self.assertEqual(len(outcome["results"]), expected)
        self.assertEqual(evidence.evidence_count(self.store, self.org_id), expected)
        # Deterministic fixtures must not produce transport failures.
        self.assertFalse(outcome["has_errors"])
        self.assertEqual({result["check_module"] for result in outcome["results"]}, set(registered_modules()))

    def test_unconfigured_provider_becomes_visible_evidence_not_a_crash(self):
        config = {"checks": {}}
        # No overrides and no provider configuration at all.
        outcome = run_checks(config, self.store, self.org_id, trigger="manual")
        self.assertTrue(outcome["has_errors"])
        self.assertEqual(len(outcome["results"]), len(registered_modules()))
        for result in outcome["results"]:
            self.assertEqual(result["status"], "check_failed")
            self.assertIn("not connected", result["summary"])
            self.assertTrue(result["error"])
        self.assertEqual(evidence.evidence_count(self.store, self.org_id), len(registered_modules()))

    def test_runner_turns_an_uncaught_module_crash_into_evidence(self):
        config = {"checks": {"entra_mfa_coverage": {"interval_hours": 24, "stale_after_hours": 48}}}

        def crash(_graph):
            raise RuntimeError("unexpected module crash")

        with patch("src.runner.CHECK_REGISTRY", {"entra_mfa_coverage": crash}):
            outcome = run_checks(config, self.store, self.org_id, trigger="demo", demo=True)
        self.assertTrue(outcome["has_errors"])
        self.assertEqual(outcome["results"][0]["status"], "check_failed")
        self.assertEqual(evidence.evidence_count(self.store, self.org_id), 1)

    def test_run_checks_schedules_controls_from_every_shipped_catalog_by_default(self):
        outcome = run_checks({"checks": {}}, self.store, self.org_id, trigger="demo", demo=True)
        modules_seen = {result["check_module"] for result in outcome["results"]}
        self.assertEqual(modules_seen, set(registered_modules()))
        # Both catalogs reference entra_mfa_coverage (8.4.2 and CC6.1), so a
        # module referenced by two catalogs must produce two evidence rows,
        # one per control it was scheduled for.
        mfa_results = [r for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"]
        self.assertEqual({r["control_id"] for r in mfa_results}, {"8.4.2", "CC6.1"})

    def test_run_checks_merges_scheduled_controls_across_multiple_catalogs(self):
        catalog_a = {"requirement_families": [{"controls": [{"control_id": "FAKE-A-1", "check_module": "entra_mfa_coverage"}]}]}
        catalog_b = {"requirement_families": [{"controls": [{"control_id": "FAKE-B-1", "check_module": "entra_mfa_coverage"}]}]}
        with tempfile.TemporaryDirectory() as catalog_dir:
            path_a = str(Path(catalog_dir) / "a.json")
            path_b = str(Path(catalog_dir) / "b.json")
            Path(path_a).write_text(json.dumps(catalog_a))
            Path(path_b).write_text(json.dumps(catalog_b))
            outcome = run_checks({"checks": {}}, self.store, self.org_id, catalog_paths=[path_a, path_b], trigger="manual")
        control_ids = {r["control_id"] for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"}
        self.assertEqual(control_ids, {"FAKE-A-1", "FAKE-B-1"})

    def test_run_checks_accepts_an_explicit_single_catalog_for_backward_compatibility(self):
        outcome = run_checks(
            {"checks": {}}, self.store, self.org_id, catalog_paths=["catalogs/pci_dss.json"], trigger="demo", demo=True,
        )
        control_ids = {r["control_id"] for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"}
        self.assertEqual(control_ids, {"8.4.2"})
```

Add the new imports this class needs at the top of `tests/test_mvp.py`:
```python
from src.appstore import evidence
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn
```

- [ ] **Step 2: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_mvp.py -k RunChecksTests -v`
Expected: PASS (6 tests)

- [ ] **Step 3: Fix `DashboardPayloadTests`'s and `IntegrationsEndpointTests`'s fakes**

These two classes are NOT skipped today; Task 4 broke them by changing what
`payload()`/`integrations()` call. Replace `DashboardPayloadTests` entirely:

```python
class DashboardPayloadTests(unittest.TestCase):
    """What the dashboard API is allowed to say about local evidence."""

    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()
        run = evidence.start_run(self.store, Actor.system(), self.org_id, "demo", 1)
        result = CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-23T09:00:00Z", summary="All accounts covered")
        evidence.record_result(self.store, Actor.system(), self.org_id, run, result, 24, 48)
        evidence.finish_run(self.store, Actor.system(), self.org_id, run["id"], 1)

    def test_the_dashboard_never_reports_where_evidence_sits_on_disk(self):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": load_catalog()}
        state.app_store = self.store
        payload = state.payload(org_id=self.org_id)

        snapshot = payload["recent_snapshots"][0]
        self.assertNotIn("evidence_path", snapshot)
        # The digest still identifies the evidence, so nothing useful is lost.
        serialised = json.dumps(payload, default=str)
        self.assertNotIn("evidence_path", serialised)

    def test_the_payload_reports_available_frameworks_and_honors_the_framework_argument(self):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {
            "pci-dss-4": {"_meta": {"framework": "PCI DSS"}, "requirement_families": []},
            "soc2": {"_meta": {"framework": "SOC 2"}, "requirement_families": []},
        }
        state.app_store = self.store

        payload = state.payload(org_id=self.org_id)
        self.assertEqual(payload["meta"]["framework_id"], "pci-dss-4")
        self.assertEqual(
            payload["available_frameworks"],
            [{"id": "pci-dss-4", "name": "PCI DSS"}, {"id": "soc2", "name": "SOC 2"}],
        )

        soc2_payload = state.payload("soc2", org_id=self.org_id)
        self.assertEqual(soc2_payload["meta"]["framework_id"], "soc2")

    def test_an_unknown_framework_id_raises_a_catchable_not_found_error_instead_of_a_keyerror(self):
        from src.appstore.errors import NotFoundError
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": {"_meta": {"framework": "PCI DSS"}, "requirement_families": []}}
        state.app_store = self.store

        with self.assertRaises(NotFoundError) as ctx:
            state.payload("nope", org_id=self.org_id)
        self.assertEqual(ctx.exception.status, 404)
```

Replace `IntegrationsEndpointTests`'s `state_for` method (keep the class,
its four `test_*` methods, and `cloudflare_provider` unchanged - only
`state_for` and its class-level `FakeModuleStore` need to go):

```python
class IntegrationsEndpointTests(unittest.TestCase):
    """A registered check module must not be reported as if it were verified live."""

    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()

    def state_for(self, latest_status=None):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": load_catalog()}
        state.app_store = self.store
        state.config = {}
        if latest_status is not None:
            run = evidence.start_run(self.store, Actor.system(), self.org_id, "manual", 1)
            result = CheckResult("4.2.1", "cloudflare_tls_minimum", latest_status, "2026-08-23T09:00:00Z", error="boom" if latest_status == "check_failed" else None)
            evidence.record_result(self.store, Actor.system(), self.org_id, run, result, 24, 48)
            evidence.finish_run(self.store, Actor.system(), self.org_id, run["id"], 1)
        return state

    def cloudflare_provider(self, latest_status=None, env=None):
        state = self.state_for(latest_status)
        with patch.dict(os.environ, env or {}, clear=True):
            providers = {p["id"]: p for p in state.integrations(self.org_id)["providers"]}
        return providers["cloudflare"]

    def test_registered_with_no_credential_is_not_verified(self):
        provider = self.cloudflare_provider()
        self.assertIn("cloudflare_tls_minimum", provider["registered_check_modules"])
        self.assertFalse(provider["configured"])
        self.assertEqual(provider["state"], "registered")

    def test_credential_present_with_no_evidence_is_configured_not_verified(self):
        provider = self.cloudflare_provider(env={"FIDES_CLOUDFLARE_API_TOKEN": "x"})
        self.assertTrue(provider["configured"])
        self.assertEqual(provider["state"], "configured")

    def test_a_failed_attempt_is_reported_as_check_failed_not_verified(self):
        provider = self.cloudflare_provider("check_failed", env={"FIDES_CLOUDFLARE_API_TOKEN": "x"})
        self.assertEqual(provider["state"], "check_failed")

    def test_real_evidence_is_the_only_way_to_reach_verified(self):
        provider = self.cloudflare_provider("pass", env={"FIDES_CLOUDFLARE_API_TOKEN": "x"})
        self.assertEqual(provider["state"], "verified")
```

(the old fixture passed a raw `{"cloudflare_tls_minimum": {"status": ...}}`
dict straight in; the rewrite records a real evidence row through
`evidence.record_result` instead, so `integrations()`'s real
`latest_real_run_by_module` query is what's under test, not a hand-built
stand-in for its return shape)

- [ ] **Step 4: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_mvp.py -k "DashboardPayloadTests or IntegrationsEndpointTests" -v`
Expected: PASS (7 tests)

- [ ] **Step 5: Rewrite `DashboardServingTests`, un-skip it**

Delete the `@unittest.skip(...)` decorator and the whole `FakeState`-based
fixture. Replace the class:

```python
class DashboardServingTests(unittest.TestCase):
    def request(self, path, frontend_dist: Path, legacy_static: Path, cookie: str = ""):
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.server = SimpleNamespace(state=self.state)
        handler.headers = {"Cookie": cookie} if cookie else {}
        handler.wfile = BytesIO()
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].update({key: value})
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *args, **kwargs: response.update(status=status)

        with (
            patch("src.dashboard.app.FRONTEND_DIST_DIR", frontend_dist),
            patch("src.dashboard.app.NO_BUILD_DIR", legacy_static),
        ):
            handler.do_GET()

        return response["status"], response["headers"], handler.wfile.getvalue()

    def _real_state_and_cookie(self, root: Path):
        from src.appstore.admin import bootstrap_admin
        from src.appstore import auth as auth_api
        from src.dashboard.app import DashboardState

        dsn = test_dsn()
        fresh_database(dsn)
        store = AppStore(dsn)
        store.migrate()
        with store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                org_id = str(cur.fetchone()["id"])
            connection.commit()
        bootstrap_admin(store, "Tester", "tester@example.test", "correct-horse-battery", org_id)
        _actor, token, _org_id = auth_api.login_with_password(store, "tester@example.test", "correct-horse-battery", "test-agent")

        state = DashboardState.__new__(DashboardState)
        state.catalogs = load_catalogs()
        state.app_store = store
        state.config = {}
        return state, "fides_session=%s" % token

    def test_vite_dist_serves_assets_spa_routes_and_preserves_api_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dist = root / "dist"
            assets = dist / "assets"
            legacy = root / "legacy"
            assets.mkdir(parents=True)
            legacy.mkdir()
            (dist / "index.html").write_text("<html>modern shell</html>", encoding="utf-8")
            (assets / "app-deadbeef.js").write_text("window.modern = true", encoding="utf-8")
            (legacy / "index.html").write_text("<html>legacy shell</html>", encoding="utf-8")
            (root / "secret.txt").write_text("not public", encoding="utf-8")

            self.state, cookie = self._real_state_and_cookie(root)

            status, headers, body = self.request("/", dist, legacy)
            self.assertEqual(status, 200)
            self.assertIn(b"modern shell", body)
            self.assertEqual(headers["Cache-Control"], "no-cache")

            status, headers, body = self.request("/assets/app-deadbeef.js", dist, legacy)
            self.assertEqual(status, 200)
            self.assertEqual(body, b"window.modern = true")
            self.assertEqual(headers["Cache-Control"], "public, max-age=31536000, immutable")
            self.assertIn("javascript", headers["Content-Type"])

            status, _, body = self.request("/frameworks/soc-2?tab=controls", dist, legacy)
            self.assertEqual(status, 200)
            self.assertIn(b"modern shell", body)

            status, headers, body = self.request("/api/dashboard", dist, legacy, cookie)
            self.assertEqual(status, 200)
            self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
            self.assertEqual(json.loads(body)["meta"]["framework_id"], "pci-dss-4")

            self.assertEqual(self.request("/api/dashboard", dist, legacy)[0], 401)

            self.assertEqual(self.request("/api/not-real", dist, legacy)[0], 404)
            self.assertEqual(self.request("/api%2Fnot-real", dist, legacy)[0], 404)
            self.assertEqual(self.request("/assets/missing.js", dist, legacy)[0], 404)
            self.assertEqual(self.request("/assets/%2e%2e/secret.txt", dist, legacy)[0], 404)
            self.assertEqual(self.request("/%2e%2e/secret", dist, legacy)[0], 404)

    def test_a_missing_build_serves_one_page_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dist = root / "dist"
            no_build = root / "no_build"
            dist.mkdir()
            no_build.mkdir()
            (no_build / "index.html").write_text("<html>build the frontend</html>", encoding="utf-8")
            (no_build / "leftover.js").write_text("window.legacy = true", encoding="utf-8")

            self.state = SimpleNamespace()
            status, _, body = self.request("/", dist, no_build)
            self.assertEqual(status, 200)
            self.assertIn(b"build the frontend", body)

            # There is no second dashboard behind this page, so nothing else is served.
            self.assertEqual(self.request("/static/leftover.js", dist, no_build)[0], 404)
            self.assertEqual(self.request("/frameworks/soc-2", dist, no_build)[0], 404)
            self.assertEqual(self.request("/static/%2e%2e/outside.js", dist, no_build)[0], 404)
```

(the payload assertion changed from the old fake's hardcoded `{"mode":
"test", "metrics": {"total_controls": 12}}` to asserting the real payload's
`meta.framework_id`, since this test now exercises the real `DashboardState`
end to end rather than a `FakeState` stand-in)

- [ ] **Step 6: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_mvp.py -k DashboardServingTests -v`
Expected: PASS (2 tests)

- [ ] **Step 7: Rewrite `CheckRunEndpointTests`, un-skip it**

Delete the `@unittest.skip(...)` decorator. Replace `state_for`:

```python
    def state_for(self, root: Path):
        from src.appstore import auth as auth_api
        from src.appstore.admin import bootstrap_admin
        from src.dashboard.app import DashboardState

        dsn = test_dsn()
        fresh_database(dsn)
        store = AppStore(dsn)
        store.migrate()
        with store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                org_id = str(cur.fetchone()["id"])
            connection.commit()
        bootstrap_admin(store, "Tester", "tester@example.test", "correct-horse-battery", org_id)
        _actor, token, _org_id = auth_api.login_with_password(store, "tester@example.test", "correct-horse-battery", "test-agent")

        state = DashboardState.__new__(DashboardState)
        state.catalogs = load_catalogs()
        state.app_store = store
        state.config = {}
        return state, "fides_session=%s" % token
```

The four `test_*` methods in this class (`test_a_demo_run_over_http_is_deterministic_for_every_registered_check`,
`test_a_live_run_over_http_does_not_borrow_the_demo_clients`,
`test_a_failed_run_returns_a_bounded_error`,
`test_the_run_endpoint_refuses_a_request_with_no_session`) need no changes
- they only call `self.state_for(...)` and `self.post(...)`, both of which
keep the same signatures.

- [ ] **Step 8: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_mvp.py -k CheckRunEndpointTests -v`
Expected: PASS (4 tests)

- [ ] **Step 9: Rewrite `FreshDeploymentTests`, un-skip it**

Delete the `@unittest.skip(...)` decorator. Replace the whole class:

```python
class FreshDeploymentTests(unittest.TestCase):
    """A brand new database must never gain sample data just from booting the server."""

    def test_starting_the_dashboard_on_an_empty_database_seeds_nothing(self):
        from src.dashboard.app import DashboardState

        dsn = test_dsn()
        fresh_database(dsn)
        config = {
            "storage": {"postgres_dsn": dsn, "postgres_app_dsn": dsn},
        }
        state = DashboardState(config)
        with state.app_store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                org_id = str(cur.fetchone()["id"])
            connection.commit()
        self.assertEqual(state.app_store.users(org_id), [])
```

(`DashboardState(config)` now really constructs the full state, including
running migrations via the owner DSN and connecting the runtime app_store -
both point at the same test database here since `fresh_database` already
grants full access; this is the one test in this file that constructs
`DashboardState` through its real `__init__` rather than `__new__`)

- [ ] **Step 10: Run it to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_mvp.py -k FreshDeploymentTests -v`
Expected: PASS (1 test)

- [ ] **Step 11: Run the whole file and confirm the total**

Run: `.venv/bin/python -m pytest tests/test_mvp.py -q`
Expected: every test in the file passes, none skipped. Count and record the
real total you observe (do not assume a number - report what you actually
see).

- [ ] **Step 12: Commit**

```bash
git add tests/test_mvp.py
git commit -m "test: rewrite the four stale test classes against the current org-scoped architecture"
```

---

### Task 7: Docs and config closeout

**Files:**
- Modify: `AGENTS.md`, `README.md`, `RUNBOOK.md`, `docs/ai/CURRENT_STATE.md`, `docs/ai/DECISIONS.md`, `docs/ai/REPOSITORY_MAP.md`, `docs/ai/SESSION_LOG.md`, `docs/ai/LAST_SESSION.md`

- [ ] **Step 1: Run the full verification**

Run: `.venv/bin/python -m pytest tests/test_mvp.py tests/test_evidence_store.py tests/test_routes_monitoring_view.py -q`
Expected: all passing, none skipped, none failed. Record the real numbers.

Run: `.venv/bin/python -m pytest tests/ -q`
Expected: report the real, observed result honestly - this repo has a
known, pre-existing, unrelated cross-file Postgres test-order flakiness in
a full-suite run (documented in `docs/ai/LAST_SESSION.md` from an earlier
session); do not treat any specific number as "the" expected baseline, and
do not claim the full suite is clean if it isn't, for reasons unrelated to
this plan.

- [ ] **Step 2: Run the project's own context check**

Run: `scripts/check_ai_context.sh`
Expected: exits 0.

- [ ] **Step 3: Update `AGENTS.md`, `README.md`, `RUNBOOK.md`**

- `RUNBOOK.md`: update `python3 -m src.runner` / `python3 -m src.runner
  --demo` examples to include `--org <id>`. Remove any remaining mention of
  `evidence_dir`/`sqlite_path` (search first: `grep -n "sqlite_path\|evidence_dir\|SQLiteStore" RUNBOOK.md README.md AGENTS.md`).
- `README.md`: update the sentence mentioning `python3 -m src.runner` (the
  one near the "connect real credentials" note) to include `--org <id>`.
- `AGENTS.md`: no truth-boundary content changes (this plan doesn't touch
  `CHECK_REGISTRY`), but note in the checklist of mandatory context files
  or wherever appropriate that the evidence store is now
  `src/appstore/evidence.py`, not a separate `src/storage/` subsystem, if
  any file describes the old layout.

- [ ] **Step 4: Update `docs/ai/REPOSITORY_MAP.md`, `docs/ai/CURRENT_STATE.md`, `docs/ai/DECISIONS.md`**

Record: `src/storage/` is deleted; evidence lives in
`src/appstore/evidence.py`, in the same Postgres database as everything
else, org-scoped with RLS; the cross-org evidence leak in
`build_monitoring_view` is fixed; `data/evidence/`'s old filesystem
snapshots are no longer written (remove `docs/ai/REPOSITORY_MAP.md`'s
`data/evidence/` line, per its earlier content: "immutable local evidence
JSON snapshots" - confirm this line still exists with
`grep -n "data/evidence" docs/ai/REPOSITORY_MAP.md` before editing).
Sub-project 3a (this plan) is complete; sub-project 3b (per-org connector
credentials) is next, not yet specced.

- [ ] **Step 5: Add one `docs/ai/SESSION_LOG.md` entry**

- [ ] **Step 6: Overwrite `docs/ai/LAST_SESSION.md`**

Include: what changed, the real verification numbers from Step 1, and that
sub-project 3b (per-org connector credentials) is the next open item.

- [ ] **Step 7: Final commit**

```bash
git add AGENTS.md README.md RUNBOOK.md docs/ai/
git commit -m "docs: closeout for org-scoping the evidence store (sub-project 3a)"
```
