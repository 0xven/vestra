# Org-scope the evidence store (sub-project 3a)

Sub-project 3a of the Fides rebuild program: the connector framework's
check-running/evidence pipeline (`src/runner.py`, `src/storage/`) is still
single-tenant in a fully multi-tenant product. This is the first of two
pieces of sub-project 3 ("the connector framework"); the second
(per-org connector credentials, replacing the single global `config.yaml`)
is out of scope here and specced separately once this lands.

## The problem

- `src/storage/store.py`'s `SQLiteStore` is one global SQLite file with no
  `org_id` column anywhere. `src/api/routes.py`'s `build_monitoring_view()`
  reads `evidence_store.latest_by_control()` with no org filter and merges
  the result into every org's `/api/v1/frameworks` response. Two real orgs
  running real checks today would see each other's evidence.
- `src/storage/schema.sql` was deleted in an earlier, unrelated task.
  `SQLiteStore.initialize()` still reads that path and raises
  `FileNotFoundError`, which is why `StorageTests`, `DashboardServingTests`,
  `CheckRunEndpointTests`, and `FreshDeploymentTests` (in `tests/test_mvp.py`)
  are all currently `@unittest.skip`-ed.
- `src/dashboard/app.py`'s check-run endpoint already extracts `_org_id`
  from the session and discards it (`actor, _org_id, _token =
  self._session()`) — the value needed to fix this is already sitting
  there, unused.

## What already exists (found during brainstorming, changes the scope)

An earlier sub-project (data-tenancy-foundation) already built org-scoped,
RLS-enforced Postgres tables for exactly this data:
`src/appstore/migrations/0000_evidence_tables.sql` (translated from the old
SQLite schema) and `0011_tenancy_rls.sql` (adds `org_id`, enables RLS,
revokes UPDATE/DELETE for append-only enforcement) already define
`check_runs` and `evidence_snapshots` with the same shape `SQLiteStore` uses
today, already org-scoped, already in the same Postgres database as
everything else. Nothing in the Python code writes to them yet. This is not
a new-schema design — it's finishing a wiring job that was half-done.

## Scope

**In scope:**
- Delete `src/storage/` (`SQLiteStore`, `SnapshotWriter`, the dead
  `schema.sql`) entirely.
- Add an `EvidenceStore` under `src/appstore/`, built on `AppStore`'s
  existing `read`/`write`, writing to the existing `check_runs`/
  `evidence_snapshots` tables. Every method takes a required `org_id`.
- Move evidence snapshot content (currently a file on disk, referenced by
  path) into a new `evidence_snapshots.payload JSONB` column. Keep the
  `sha256` column for integrity; drop the `evidence_path` column and the
  filesystem writer.
- Thread `org_id` through `run_checks`, the CLI (`python3 -m src.runner`
  gains a required `--org <id>`, matching `src/appstore/cli.py`'s existing
  convention), `DashboardState`, and `src/api/routes.py`'s
  `build_monitoring_view()`.
- Rewrite the four currently-skipped test classes against the real
  Postgres fixture pattern (`tests/pg_helper.py`), and add explicit
  cross-org isolation tests.

**Out of scope (sub-project 3b, specced separately):**
- Per-org Entra/GitHub/Cloudflare credentials. Every org's checks still hit
  the one account configured in the single global `config.yaml` — this
  spec only makes *where results are stored* multi-tenant, not *which
  external account gets checked*. A customer cannot yet connect their own
  tenant/org/account.
- Any change to `src/integrations/registry.py`'s provider-building logic.

## Migration & data loss

Per this project's own truth-boundary rule (`AGENTS.md`: "no registered
check has ever recorded a real run in this workspace as of 2026-08-25"),
the existing SQLite evidence file holds only demo/test fixtures, nothing
real. No migration script is written for it — it is deleted outright, not
migrated.

## `EvidenceStore` (new, `src/appstore/evidence.py`)

Replaces `SQLiteStore`'s public interface one-for-one, each method gaining
`org_id`:

- `start_run(store, actor, org_id, trigger, checks_attempted) -> Dict`
- `record_result(store, org_id, run, result, expected_interval_hours,
  stale_after_hours) -> int` — writes `payload` (the full result dict, as
  JSONB) plus `sha256` (computed the same way `SnapshotWriter` did:
  `sha256` of the canonical JSON encoding), no filesystem write.
- `finish_run(store, org_id, run_id, checks_completed, has_errors)`
- `latest_by_control(store, org_id) -> Dict[str, Dict]`
- `latest_real_run_by_module(store, org_id) -> Dict[str, Dict]` (excludes
  `trigger='demo'` runs, same rule as today)
- `recent_snapshots(store, org_id, limit=24) -> List[Dict]`
- `recent_runs(store, org_id, limit=8) -> List[Dict]`
- `evidence_count(store, org_id) -> int`

Every query is a plain `SELECT ... WHERE org_id = %s`, matching the pattern
every other `src/appstore/*.py` module already uses — no new SQL patterns
are introduced. RLS backs every one of these as a second, database-level
guarantee, exactly as it does for `controls`/`frameworks` today.

## Migration `0016`

```sql
ALTER TABLE evidence_snapshots ADD COLUMN payload JSONB;
ALTER TABLE evidence_snapshots DROP COLUMN evidence_path;
```

No backfill: per the migration/data-loss note above, nothing existing needs
migrating. `payload` is added nullable so the migration is a pure schema
change; the application code always writes it going forward.

## `run_checks` and the CLI

`run_checks(config, store, org_id, catalog_paths=None, trigger="manual",
client_overrides=None, demo=False)` — one new required positional `org_id`,
threaded into every `EvidenceStore` call inside the function. Nothing about
`CHECK_REGISTRY`, `resolve_clients`, or how a client gets built changes —
credentials are still global config, per the scope note above.

`src/runner.py`'s `main()`: add `parser.add_argument("--org", required=True,
help="Org id to scope this run to")`, pass `args.org` through to
`run_checks`.

## Dashboard & routes

`DashboardState.store` becomes an `EvidenceStore` instance (constructed
from the same `postgres_dsn`/`postgres_app_dsn` config the appstore
connections already use — no new config keys). `payload(framework_id, ...)`
and `integrations()` take the requesting org's id (already available from
`self._session()`, currently discarded at the one call site that matters)
and pass it to every `EvidenceStore` call.

`src/api/routes.py`'s `build_monitoring_view(request)`: reads
`request.actor.org_id` (already present on every authenticated request) and
passes it to `evidence_store.latest_by_control(org_id)`. This is the actual
fix for the cross-org leak described in "The problem" above.

## Testing

- `EvidenceStore`'s own tests (new `tests/test_evidence_store.py`, replacing
  the deleted `SQLiteStore` coverage): same behavioral guarantees
  `StorageTests` asserted today (immutability via RLS's REVOKE
  UPDATE/DELETE instead of a SQLite trigger, a demo run never counting as
  real evidence, coverage/staleness computation), rewritten against the
  real Postgres fixture pattern (`tests/pg_helper.py`).
- New cross-org isolation test: two orgs each run `run_checks`, and assert
  org A's evidence never appears in org B's `latest_by_control()`,
  `recent_runs()`, or `/api/v1/frameworks` response (`build_monitoring_view`
  end to end).
- `DashboardServingTests`, `CheckRunEndpointTests`, `FreshDeploymentTests`:
  un-skipped and ported to the current `DashboardState`/`AppStore`
  fixture shape (they currently reference a deleted `Environment` class and
  other pre-org-scoping signatures — porting them is part of this work, not
  a new problem introduced by it).

## Non-negotiables carried over from AGENTS.md

- The registered-check truth boundary (KLR-053/KLR-064) is unchanged: this
  work moves *where* evidence is stored, not *which* check modules exist or
  are registered.
- No demo content is ever described as a real, connected, or verified check
  run — `trigger != 'demo'` filtering is preserved exactly in
  `latest_real_run_by_module`.
- Credentials remain server-side only; this spec introduces no new
  credential storage (that's 3b).
