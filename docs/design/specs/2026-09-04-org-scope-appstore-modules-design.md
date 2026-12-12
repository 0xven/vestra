# Org-scope the remaining appstore modules — design spec

Status: Approved for planning
Date: 2026-09-04
Sub-project 2a of 6 in the Fides rebuild (rebuild program context below). Precedes 2b (framework-agnostic catalog model).

## Rebuild program context

Sub-project 1 (data & tenancy foundation — merged to `master`) built the multi-tenant Postgres + Row-Level Security foundation: an `org` table, `org_id` + RLS on every table, `AppStore` ported to psycopg, and `store.py`/`auth.py` fully org-scoped. It deliberately left every other appstore module (policies, controls, people, risks, vendors, access, admin, answers, audits, documents, questionnaires, trust_center, vulnerabilities, seed*, cli) calling the old pre-tenancy `AppStore.write()`/`read()` signature — those calls now raise `TypeError` (missing required `org_id`) or fail against a Postgres DSN with sqlite-shaped fixtures. Roughly 170 tests fail for this reason today.

Sub-project 2 (framework-agnostic compliance model) was split into two pieces during brainstorming:
- **2a (this document):** org-scope every remaining appstore module so the product is fully usable end-to-end again. No schema/catalog redesign.
- **2b (separate, later):** the framework-agnostic catalog schema (multiple independent frameworks, PCI DSS + SOC 2) and its migration off `controls_catalog.json`. Builds on 2a's now-working `controls.py`.

## Problem

15 appstore modules plus `src/api/routes.py` plus `src/appstore/cli.py` are broken:
- Every `store.write(actor, action, entity_type, entity_id, summary=..., detail=...)` call is missing the now-required `org_id` positional argument.
- Every `store.read()` call (bare, no arguments) is invalid now that `read()`'s `org_id` parameter has no default (sub-project 1's final review fix).
- Every raw SQL query in these modules uses sqlite `?` placeholders and (in most cases) `sqlite3.Row` dict-style access — both invalid against psycopg/Postgres.
- `src/api/routes.py` calls three `AppStore` methods deleted in sub-project 1 (`users()`, `audit_events()`, `sample_counts()`) — those need to come back, org-scoped.
- `cli.py`'s `seed`, `purge`, `create-admin` commands have no way to target a specific org, and there is no way to create an org at all outside a raw SQL `INSERT`.

## Goals

- Every function in the 15 affected appstore modules accepts an explicit `org_id` parameter and threads it into every `store.write()`/`store.read()` call it makes.
- Every raw SQL query in these modules is valid Postgres (psycopg-style `%s` placeholders).
- `AppStore` connections use `psycopg.rows.dict_row`, so existing `row["col_name"]` access patterns in these modules keep working unchanged — only the placeholder syntax and org_id threading change, not every row-access site.
- `AppStore.users()`, `AppStore.audit_events()`, `AppStore.sample_counts()` are restored, each taking a required `org_id`.
- `src/api/routes.py`'s handlers pass `request.actor.org_id` (already available since sub-project 1's auth work) into every appstore function call that now needs it.
- `cli.py` gains `create-org` (creates an org, prints its id) and `--org <id>` on `seed`, `purge`, and `create-admin` (all require an already-existing org).
- Every existing test file for these modules is ported off sqlite-shaped fixtures onto the `fresh_database`/`test_dsn`/`test_app_dsn` pattern from sub-project 1, and gains at least one org-isolation regression test per module.

## Non-goals

- Redesigning the controls/catalog schema, adding multi-framework support, or authoring SOC 2 content — that is sub-project 2b, specced separately once this lands.
- Changing any module's business logic, validation rules, or API contract beyond what org-scoping requires. This is a mechanical port, not a feature change.
- Building a real org-provisioning/signup flow. `create-org` is ops CLI tooling (like `migrate`), not a product feature.
- Redesigning `Actor` or the session/auth layer — both already carry `org_id` from sub-project 1 and are unchanged here.

## Design

### org_id threading pattern

Every public function in the 15 modules gains `org_id` as an explicit parameter — not pulled implicitly off `actor` inside the function, even though `Actor.org_id` already exists. Explicit threading was chosen over implicit extraction so that every call site visibly states which org a write/read is scoped to, matching the precedent `store.write()`/`store.read()` themselves already set in sub-project 1 (both require `org_id` explicitly rather than deriving it from the `Actor` argument they also receive).

```python
# src/appstore/policies.py
def create_policy(store: AppStore, actor: Actor, org_id: str, payload: dict) -> dict:
    with store.write(actor, "create", "policy", policy_id, org_id=org_id) as connection:
        connection.execute(
            "INSERT INTO policies (id, org_id, ...) VALUES (%s, %s, ...)",
            (policy_id, org_id, ...),
        )
    ...
```

Callers in `src/api/routes.py` pass `request.actor.org_id` explicitly:

```python
def create_policy(request: Request) -> Tuple[int, Any]:
    payload = ...
    return 201, {"policy": policy_api.create_policy(request.store, request.actor, request.actor.org_id, payload)}
```

`org_id` is positioned as the third parameter, immediately after `store` and `actor`, consistently across every function in every module — a reader who knows the convention from one module knows it in all fifteen.

### Row access: dict_row factory

`AppStore._connect()` (in `store.py`, already the case since sub-project 1 for the connections it opens) is configured with `row_factory=psycopg.rows.dict_row`. This means the sqlite-era pattern used throughout these 15 modules —

```python
row = cursor.fetchone()
title = row["title"]
```

— keeps working unchanged after the port. Only two things change per query: the placeholder syntax (`?` → `%s`) and adding `org_id` to the query's parameters and `WHERE`/`INSERT` clause where the target table is tenant-scoped (every table except `schema_migrations`, `org`, and `sso_config`/`org`'s own special-cased RLS from sub-project 1).

This keeps the diff for each module close to a mechanical find-and-replace plus explicit org_id plumbing, not a full rewrite of every query's result-handling code.

### Restored AppStore methods

```python
class AppStore:
    def users(self, org_id: str, active_only: bool = False) -> List[dict]:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                query = "SELECT * FROM users"
                if active_only:
                    query += " WHERE active = 1"
                cur.execute(query)
                return cur.fetchall()

    def audit_events(self, org_id: str, entity_type: str, entity_id: str, limit: int = 100) -> List[dict]:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "SELECT * FROM audit_events WHERE entity_type = %s AND entity_id = %s "
                    "ORDER BY id DESC LIMIT %s",
                    (entity_type, entity_id, limit),
                )
                return cur.fetchall()

    def sample_counts(self, org_id: str) -> dict:
        # Counts rows tagged origin='sample' across the tables that carry
        # that column, scoped to one org — used by the UI's sample-data
        # badge and by `cli.py purge`.
        ...
```

All three live back on `AppStore` (matching their pre-sub-project-1 shape, just now taking a required `org_id`), not split into a separate module — they're small, general-purpose, cross-cutting queries in the same spirit as `read()`/`write()` themselves.

### CLI changes

- **`create-org <name>`** (new): connects with the owner/superuser DSN (same as `migrate`, since `org` has no RLS policy scoping it — it's the tenant root), inserts a row, prints the new org's UUID.
- **`create-admin <email> <name> --org <id>`**: `--org` becomes required; the command fails with a clear error if the given org_id doesn't exist (a foreign-key violation surfaces as exactly that from Postgres — catch it and print a clear message rather than a raw psycopg traceback).
- **`seed --org <id>`**, **`purge --org <id>`**: required `--org`, scopes every seeded/purged record to that org.
- **`sync-catalog`**: unchanged, no `--org` — the catalog itself is not tenant data (it's the shared framework/control definitions every org reads), so this stays global exactly as it is today.
- **`passwd <email>`**, **`status`**: unchanged — `passwd` looks up a user by globally-unique email (no org needed to find them, matching the login lookup pattern from sub-project 1's migration 0012); `status` reports migration state, which is also not tenant-scoped.

### Testing

- Every existing test file for the 15 modules (`tests/test_policies.py`, `tests/test_people.py`, `tests/test_risk.py`, `tests/test_admin.py`, `tests/test_trust.py`, etc.) has its fixtures ported from sqlite temp-file `AppStore` construction to the `fresh_database(test_dsn())` / `AppStore(test_app_dsn())` pattern established in sub-project 1's `tests/pg_helper.py`, `tests/test_org_isolation.py`, and `tests/test_auth_tenancy.py`.
- Each ported module gains at least one org-isolation regression test in the same shape as sub-project 1's `test_org_isolation.py`: seed two orgs with identically-shaped records (e.g. two policies, two people, two risks), assert org A's queries never return org B's rows even with no app-layer filter mistake introduced, and assert a cross-org write is rejected by Postgres itself (not just the app layer) — proving RLS's `WITH CHECK` backstops this module's writes the same way it does `users`/`sessions`.
- `cli.py`'s new `create-org`/`--org` flags get tests that exercise the actual `main()` entry point (not just the underlying appstore functions), confirming argument parsing and the "org must already exist" failure mode produce a clear error, not a raw traceback.
- After this sub-project, the full test suite (`pytest tests/ -q`) should have zero failures/errors traceable to sqlite-vs-Postgres or missing-org_id issues — the ~170 currently-failing tests are the direct measure of this sub-project's completion.

## Open questions carried forward (not blocking this spec)

- Whether `sample_counts()`'s per-table "which tables carry `origin='sample'`" list should be derived dynamically (via `information_schema`) rather than hardcoded — deferred as a minor implementation detail, not a design decision.
- Real org provisioning (a signup flow, self-service org creation) — explicitly out of scope; `create-org` is ops tooling only.
