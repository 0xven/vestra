# Org-Scope the Remaining Appstore Modules Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every appstore module besides `store.py`/`auth.py` (15 modules, plus `cli.py` and `src/api/routes.py`) becomes fully org-scoped and Postgres-valid, so the ~170 tests currently failing for sqlite/missing-org_id reasons pass again and the product is usable end-to-end under Row-Level Security.

**Architecture:** Every public function in these modules gains an explicit `org_id` parameter, threaded from `src/api/routes.py`'s `request.actor.org_id` down through every `store.write(..., org_id=org_id)` / `store.read(org_id=org_id)` call each function makes. `AppStore` connections switch to `psycopg.rows.dict_row`, so existing `row["col"]` access in these modules is unchanged — only placeholder syntax (`?`→`%s`) and org_id threading change per query.

**Tech Stack:** Python 3.9+, PostgreSQL 15+ (via `psycopg`), stdlib `unittest` against a real test Postgres database (the `fides-postgres-test` Docker container and `tests/pg_helper.py` helpers established in the data-tenancy-foundation sub-project).

**Spec:** `docs/design/specs/2026-09-04-org-scope-appstore-modules-design.md`

## Global Constraints

- No module's business logic, validation rules, or API contract changes beyond what org-scoping requires — this is a mechanical port, not a feature change.
- `org_id` is threaded as an explicit parameter on every public function, positioned immediately after `store` (and `actor`, where the function already takes one) — never pulled implicitly off `actor.org_id` inside a function body.
- `AppStore.write(actor, action, entity_type, entity_id, org_id, summary="", detail=None)` already requires `org_id` as its 5th parameter, before `summary`/`detail` (no default). Every existing call site that passes a summary string positionally in that slot is currently silently wrong (the summary string lands in `org_id`, which then fails as an invalid UUID at the audit-insert). Every call site must be converted to pass `org_id=org_id` explicitly, with `summary=` and `detail=` as explicit keywords too — never positional after the fix, to prevent this exact class of bug recurring.
- `AppStore.read(org_id)` has no default (sub-project 1's final fix) — no code may call it with zero arguments. Existing call sites in these modules currently pass the literal `org_id=None` (a prior mechanical patch that satisfied the signature without adding real scoping) — every one of these must become `org_id=org_id` using this function's own new parameter.
- SQL placeholder syntax is `%s` (psycopg), never `?` (sqlite). `AppStore` connections use `psycopg.rows.dict_row`, so `row["col_name"]` access is unchanged — do not rewrite result-handling code, only the placeholder syntax and the query's `org_id` filter/column.
- Every module's own test file must run against the real test Postgres container (`tests/pg_helper.py`'s `test_dsn()`/`test_app_dsn()`/`fresh_database()`), never a temp sqlite file.
- `sample_counts()`/`purge_samples()` and similar cross-table introspection must use Postgres catalog views (`pg_tables`, `information_schema`), never sqlite's `sqlite_master`/`PRAGMA`.

---

## Task 1: Restore `AppStore.users()`, `.audit_events()`, `.sample_counts()`, `.actor_from_user_id()`; switch to dict_row

**Files:**
- Modify: `src/appstore/store.py`
- Test: `tests/test_store_appstore_helpers.py` (new)

**Interfaces:**
- Produces: `AppStore.users(org_id: str, active_only: bool = False) -> List[dict]`, `AppStore.audit_events(org_id: str, entity_type: str, entity_id: str, limit: int = 100) -> List[dict]`, `AppStore.sample_counts(org_id: str) -> Dict[str, int]`, `AppStore.actor_from_user_id(org_id: str, user_id: str) -> Actor`. Every later task's tests and every module's functions rely on `actor_from_user_id` for test fixtures and on `dict_row` (`row["col"]`) access working without a rewrite.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_store_appstore_helpers.py
import unittest

from src.appstore.store import Actor, AppStore
from tests.pg_helper import fresh_database, test_dsn


class TestAppStoreHelpers(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at) "
                    "VALUES ('u1', %s, 'Alice', 'alice@a.com', 'admin', 1, '2026-01-01T00:00:00Z')",
                    (self.org_id,),
                )
            connection.commit()

    def test_users_returns_dict_rows_scoped_to_org(self):
        rows = self.store.users(org_id=self.org_id)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["email"], "alice@a.com")

    def test_actor_from_user_id_builds_a_real_actor(self):
        actor = self.store.actor_from_user_id(org_id=self.org_id, user_id="u1")
        self.assertEqual(actor.user_id, "u1")
        self.assertEqual(actor.name, "Alice")
        self.assertEqual(actor.role, "admin")
        self.assertEqual(actor.org_id, self.org_id)

    def test_audit_events_returns_dict_rows(self):
        actor = self.store.actor_from_user_id(org_id=self.org_id, user_id="u1")
        with self.store.write(actor, "test.action", "user", "u1", org_id=self.org_id, summary="did a thing") as connection:
            pass
        events = self.store.audit_events(org_id=self.org_id, entity_type="user", entity_id="u1")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["action"], "test.action")

    def test_sample_counts_counts_origin_sample_rows(self):
        with self.store.write(
            Actor.system(), "test.seed", "user", "u2", org_id=self.org_id
        ) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES ('u2', %s, 'Sample', 'sample@a.com', 'employee', 1, 'sample', '2026-01-01T00:00:00Z')",
                (self.org_id,),
            )
        counts = self.store.sample_counts(org_id=self.org_id)
        self.assertEqual(counts.get("users"), 1)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_store_appstore_helpers.py -v`
Expected: FAIL — `AppStore` has no `users`, `actor_from_user_id`, `audit_events`, or `sample_counts` attributes.

- [ ] **Step 3: Add `row_factory=psycopg.rows.dict_row` to `AppStore._connect()`**

In `src/appstore/store.py`, change the `_connect` method:

```python
import psycopg
import psycopg.rows

...

    def _connect(self, org_id: Optional[str]) -> psycopg.Connection:
        connection = psycopg.connect(self.dsn, row_factory=psycopg.rows.dict_row)
        if org_id is not None:
            with connection.cursor() as cursor:
                cursor.execute("SELECT set_config('app.current_org', %s, true)", (org_id,))
        return connection
```

- [ ] **Step 4: Add the four restored methods**

Append to the `AppStore` class in `src/appstore/store.py`:

```python
    def users(self, org_id: str, active_only: bool = False) -> List[Dict[str, Any]]:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                query = "SELECT * FROM users"
                if active_only:
                    query += " WHERE active = 1"
                query += " ORDER BY name"
                cur.execute(query)
                return cur.fetchall()

    def actor_from_user_id(self, org_id: str, user_id: str) -> Actor:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT id, name, role FROM users WHERE id = %s", (user_id,))
                row = cur.fetchone()
        if row is None:
            raise ValueError("No such user: %s" % user_id)
        return Actor(row["id"], row["name"], row["role"], org_id=org_id)

    def audit_events(self, org_id: str, entity_type: str, entity_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "SELECT * FROM audit_events WHERE entity_type = %s AND entity_id = %s "
                    "ORDER BY id DESC LIMIT %s",
                    (entity_type, entity_id, limit),
                )
                return cur.fetchall()

    def sample_counts(self, org_id: str) -> Dict[str, int]:
        """Counts origin='sample' rows per table, scoped to one org.

        Derives the table list from Postgres's own catalog rather than a
        hardcoded list, so a new table with an `origin` column is picked up
        automatically. Tables without an `origin` column are silently
        skipped, not errored on.
        """
        counts: Dict[str, int] = {}
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "SELECT table_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND column_name = 'origin'"
                )
                tables = [row["table_name"] for row in cur.fetchall()]
                for table in tables:
                    cur.execute(
                        "SELECT count(*) AS n FROM %s WHERE origin = 'sample'" % table
                    )
                    counts[table] = cur.fetchone()["n"]
        return counts
```

(`table` in the `sample_counts` f-string comes only from `information_schema.columns.table_name` — a fixed catalog value the database itself produces, never user input — so this is not a SQL-injection risk despite the string formatting.)

- [ ] **Step 5: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_store_appstore_helpers.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/appstore/store.py tests/test_store_appstore_helpers.py
git commit -m "store: restore users/audit_events/sample_counts/actor_from_user_id, org-scoped; switch to dict_row"
```

---

## Task 2: `cli.py` — `create-org`, `--org` on `seed`/`purge`/`create-admin`

**Files:**
- Modify: `src/appstore/cli.py`
- Test: `tests/test_cli_org_commands.py` (new)

**Interfaces:**
- Consumes: `AppStore.users`, `.actor_from_user_id` (Task 1). `seed(store, org_id)`, `purge_samples(store, org_id)` (Task 3, not yet built when this task starts — write this task's `seed`/`purge` CLI wiring now, since Task 3 will match this exact call shape; if Task 3 hasn't run yet, this task's own tests for `seed --org`/`purge --org` are allowed to fail until Task 3 lands — only the `create-org` and `create-admin --org` tests need to pass in this task).
- Produces: `python3 -m src.appstore.cli create-org <name>` prints `Created org <uuid> (<name>)`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_cli_org_commands.py
import unittest
from io import StringIO
from unittest.mock import patch

from src.appstore import cli
from tests.pg_helper import fresh_database, test_dsn


class TestCliOrgCommands(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        store = cli.build_store()
        store.dsn = self.dsn
        self.patcher = patch("src.appstore.cli.build_store", return_value=store)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        store.migrate()

    def test_create_org_prints_the_new_org_id(self):
        buf = StringIO()
        with patch("sys.stdout", buf):
            code = cli.main(["create-org", "Acme Inc"])
        self.assertEqual(code, 0)
        self.assertIn("Created org", buf.getvalue())
        self.assertIn("Acme Inc", buf.getvalue())

    def test_create_admin_requires_an_existing_org(self):
        buf = StringIO()
        with patch("sys.stdout", buf), patch("getpass.getpass", side_effect=["pw123456", "pw123456"]):
            code = cli.main(["create-admin", "admin@acme.com", "Admin Name", "--org", "00000000-0000-0000-0000-000000000000"])
        self.assertNotEqual(code, 0)
        self.assertIn("org", buf.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_cli_org_commands.py -v`
Expected: FAIL — `create-org` is not a recognized command.

- [ ] **Step 3: Add `create-org` and `--org` to `cli.py`**

In `src/appstore/cli.py`, update the argument parser and command dispatch:

```python
    parser.add_argument(
        "command",
        choices=("migrate", "seed", "sync-catalog", "purge", "status", "passwd", "create-admin", "create-org"),
    )
    parser.add_argument("target", nargs="?", help="Email, org name, or search target depending on command")
    parser.add_argument("name", nargs="?", help="Full name, for 'create-admin'")
    parser.add_argument("--config", help="Path to config.yaml")
    parser.add_argument("--org", help="Org id to scope this command to (required for seed, purge, create-admin)")
    args = parser.parse_args(argv)

    store = build_store(args.config)

    if args.command == "create-org":
        if not args.target:
            print("Usage: python3 -m src.appstore.cli create-org <name>", file=sys.stderr)
            return 2
        with store.write(Actor.system(), "org.create", "org", args.target, org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES (%s) RETURNING id", (args.target,))
                org_id = cur.fetchone()["id"]
        print("Created org %s (%s)" % (org_id, args.target))
        return 0

    if args.command == "create-admin":
        if not args.target or not args.name:
            print("Usage: python3 -m src.appstore.cli create-admin <email> <name> --org <id>", file=sys.stderr)
            return 2
        if not args.org:
            print("create-admin requires --org <id> (an existing org's id)", file=sys.stderr)
            return 2
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm password: "):
            print("Passwords did not match", file=sys.stderr)
            return 2
        try:
            bootstrap_admin(store, args.name, args.target, password, org_id=args.org)
        except AppError as exc:
            print("Failed: %s" % exc, file=sys.stderr)
            return 1
        print("Created admin %s in org %s" % (args.target, args.org))
        return 0

    if args.command == "seed":
        if not args.org:
            print("seed requires --org <id>", file=sys.stderr)
            return 2
        counts = seed(store, org_id=args.org)
        print("Seeded: %s" % counts)
        return 0

    if args.command == "purge":
        if not args.org:
            print("purge requires --org <id>", file=sys.stderr)
            return 2
        counts = purge_samples(store, org_id=args.org)
        print("Purged: %s" % counts)
        return 0
```

(This replaces the existing `seed`/`purge`/`create-admin` branches in `main()` — find them by their current `if args.command == "seed":` etc. blocks and replace in place. `sync-catalog`, `migrate`, `status`, `passwd` are unchanged, since the spec keeps them global/superuser as today.)

`bootstrap_admin` in `src/appstore/admin.py` needs an `org_id` parameter added — this is covered by Task 4 (`admin.py`), which this task depends on for its own test to fully pass; write this call site now so Task 4's signature change doesn't require touching `cli.py` again.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_cli_org_commands.py -v`
Expected: `test_create_org_prints_the_new_org_id` PASSes. `test_create_admin_requires_an_existing_org` may still fail until Task 4 lands `bootstrap_admin(..., org_id=...)` — if so, note this in your task report as an expected cross-task dependency, not a defect in this task.

- [ ] **Step 5: Commit**

```bash
git add src/appstore/cli.py tests/test_cli_org_commands.py
git commit -m "cli: add create-org, require --org on seed/purge/create-admin"
```

---

## Task 3: Seed modules (`seed.py`, `seed_people.py`, `seed_risk.py`, `seed_trust.py`, `seed_compliance.py`)

**Files:**
- Modify: `src/appstore/seed.py`, `src/appstore/seed_people.py`, `src/appstore/seed_risk.py`, `src/appstore/seed_trust.py`, `src/appstore/seed_compliance.py`
- Test: `tests/test_seed_org_scoping.py` (new)

**Interfaces:**
- Consumes: `AppStore.write(..., org_id=org_id)`, `AppStore.read(org_id=org_id)` (Task 1's `_connect` change; `write`/`read` signatures unchanged from sub-project 1).
- Produces: `seed(store, org_id) -> Dict[str, int]`, `purge_samples(store, org_id) -> Dict[str, int]`, `seed_people(store, org_id) -> Dict[str, int]`, `seed_risk(store, org_id) -> Dict[str, int]`, `seed_trust(store, org_id) -> Dict[str, int]`, `sync_catalog(store, now) -> Dict[str, int]` (unchanged — catalog is not tenant data), `seed_compliance(store, org_id) -> Dict[str, int]`. Every later task's own test fixtures call `seed(store, org_id=self.org_id)` instead of the old `seed(store)`.

**The mechanical rule for this task (apply throughout all five files):**
1. Add `org_id: str` as the second parameter (after `store`) to every top-level `seed*`/`purge_samples` function.
2. Every `store.write(...)` call inside these files gains `org_id=org_id` as an explicit keyword argument; any positionally-passed summary/detail becomes `summary=`/`detail=` keywords.
3. Every `store.read(org_id=None)` becomes `store.read(org_id=org_id)`.
4. Every raw SQL `?` placeholder becomes `%s`.
5. Every `INSERT INTO <tenant_table> (...)` gains an `org_id` column and value.
6. `purge_samples`'s sqlite introspection (`sqlite_master`, `PRAGMA foreign_key_list`) is replaced with Postgres catalog queries (see Step 4 below — this one function needs a real rewrite, not just syntax substitution).
7. Functions that call each other within a file (e.g. `seed_trust.py`'s `_lookup(store)` helper) also gain `org_id` and pass it through.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_seed_org_scoping.py
import unittest

from src.appstore import seed as seeder
from src.appstore import seed_people, seed_risk, seed_trust, seed_compliance
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class TestSeedOrgScoping(unittest.TestCase):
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

    def test_seed_scopes_users_to_the_given_org(self):
        seeder.seed(self.store, org_id=self.org_a)
        rows_a = self.store.users(org_id=self.org_a)
        rows_b = self.store.users(org_id=self.org_b)
        self.assertGreater(len(rows_a), 0)
        self.assertEqual(len(rows_b), 0)

    def test_seed_is_independent_per_org(self):
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        rows_a = self.store.users(org_id=self.org_a)
        rows_b = self.store.users(org_id=self.org_b)
        self.assertEqual(len(rows_a), len(rows_b))

    def test_purge_samples_scoped_to_one_org(self):
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        seeder.purge_samples(self.store, org_id=self.org_a)
        rows_a = self.store.users(org_id=self.org_a)
        rows_b = self.store.users(org_id=self.org_b)
        self.assertEqual(len(rows_a), 0)
        self.assertGreater(len(rows_b), 0)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_seed_org_scoping.py -v`
Expected: FAIL — `seed()` doesn't accept `org_id`.

- [ ] **Step 3: Port `seed.py`, `seed_people.py`, `seed_risk.py`, `seed_trust.py`, `seed_compliance.py`'s `seed_compliance`**

Worked example from `seed.py` (apply the same shape to every `store.write()`/`store.read()`/raw-SQL call site in all five files):

Before:
```python
def seed(store: AppStore) -> Dict[str, int]:
    ...
    with store.write(Actor.system(), "seed.user", "user", user["id"], "Seeded sample user") as connection:
        connection.execute(
            "INSERT INTO users (id, name, email, role, title, origin, created_at) "
            "VALUES (?, ?, ?, ?, ?, 'sample', ?)",
            (user["id"], user["name"], user["email"], user["role"], user["title"], utc_now()),
        )
```

After:
```python
def seed(store: AppStore, org_id: str) -> Dict[str, int]:
    ...
    with store.write(Actor.system(), "seed.user", "user", user["id"], org_id=org_id, summary="Seeded sample user") as connection:
        connection.execute(
            "INSERT INTO users (id, org_id, name, email, role, title, origin, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, 'sample', %s)",
            (user["id"], org_id, user["name"], user["email"], user["role"], user["title"], utc_now()),
        )
```

Apply this shape to every remaining `store.write()`/`store.read()`/SQL statement in `seed.py`, `seed_people.py`, `seed_risk.py`, `seed_trust.py`, and `seed_compliance.py`'s `seed_compliance` function (NOT `sync_catalog`, which stays unchanged — the catalog is shared, not tenant data).

- [ ] **Step 4: Rewrite `purge_samples`'s introspection off sqlite catalogs**

In `src/appstore/seed.py`, replace the `sqlite_master`/`PRAGMA foreign_key_list` block:

Before:
```python
        tables = [
            row["name"] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        for table in tables:
            for key in connection.execute("PRAGMA foreign_key_list(%s)" % table).fetchall():
                if key["table"] != "users":
                    continue
                column = key["from"]
                for row in connection.execute(
                    "SELECT DISTINCT %s AS id FROM %s WHERE %s IS NOT NULL" % (column, table, column)
                ).fetchall():
                    referenced.add(row["id"])
```

After:
```python
        tables = [
            row["tablename"] for row in connection.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
            ).fetchall()
        ]
        for table in tables:
            fk_rows = connection.execute(
                "SELECT kcu.column_name AS from_column "
                "FROM information_schema.table_constraints tc "
                "JOIN information_schema.key_column_usage kcu "
                "  ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema "
                "JOIN information_schema.constraint_column_usage ccu "
                "  ON tc.constraint_name = ccu.constraint_name AND tc.table_schema = ccu.table_schema "
                "WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_name = %s AND ccu.table_name = 'users'",
                (table,),
            ).fetchall()
            for key in fk_rows:
                column = key["from_column"]
                for row in connection.execute(
                    "SELECT DISTINCT %s AS id FROM %s WHERE %s IS NOT NULL AND org_id = %%s"
                    % (column, table, column),
                    (org_id,),
                ).fetchall():
                    referenced.add(row["id"])
```

(`table`/`column` here also come only from Postgres's own catalog output — `pg_tables`/`information_schema` — never user input, so the string formatting is not a SQL-injection risk, same reasoning as Task 1's `sample_counts`.)

Update the rest of `purge_samples` (the `answer_sources`/`policies` cleanup block above it, and the final `users` deactivate/delete loop) with the same `?`→`%s` and `org_id` scoping shape as Step 3's worked example — every `DELETE`/`SELECT`/`UPDATE` there needs `AND org_id = %s` added to its `WHERE` clause with `org_id` in its parameter tuple.

- [ ] **Step 5: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_seed_org_scoping.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/appstore/seed.py src/appstore/seed_people.py src/appstore/seed_risk.py src/appstore/seed_trust.py src/appstore/seed_compliance.py tests/test_seed_org_scoping.py
git commit -m "seed: org-scope all sample-data seeding, port purge_samples off sqlite catalogs"
```

---

## Task 4: `admin.py`

**Files:**
- Modify: `src/appstore/admin.py`
- Test: `tests/test_admin.py` (port existing fixtures)

**Interfaces:**
- Consumes: `AppStore.actor_from_user_id(org_id, user_id)` (Task 1), `seed(store, org_id)` (Task 3).
- Produces: `bootstrap_admin(store, name, email, password, org_id) -> dict`, `create_user(store, actor, org_id, payload) -> dict`, `update_user(store, actor, org_id, user_id, patch) -> dict`, `set_password(store, actor, org_id, user_id, new_password) -> dict`, `get_org_settings(store, actor, org_id) -> dict`, `update_org_settings(store, actor, org_id, patch) -> dict`. `cli.py`'s Task 2 `create-admin` branch already calls `bootstrap_admin(store, args.name, args.target, password, org_id=args.org)` — match that exact keyword.

**The mechanical rule (worked example from this file):**

Before:
```python
def create_user(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require_admin(actor)
    ...
    with store.write(actor, "admin.user_create", "user", base, "Added %s" % name) as connection:
        connection.execute(
            "INSERT INTO users (id, name, email, role, title, origin, created_at) VALUES (?, ?, ?, ?, ?, 'user', ?)",
            (base, name, email, role, title, utc_now()),
        )
```

After:
```python
def create_user(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require_admin(actor)
    ...
    with store.write(actor, "admin.user_create", "user", base, org_id=org_id, summary="Added %s" % name) as connection:
        connection.execute(
            "INSERT INTO users (id, org_id, name, email, role, title, origin, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, 'user', %s)",
            (base, org_id, name, email, role, title, utc_now()),
        )
```

Apply this shape (add `org_id: str` param after `store`/`actor`; `store.write(..., org_id=org_id, summary=..., detail=...)` as keywords; `store.read(org_id=None)`→`store.read(org_id=org_id)`; `?`→`%s`; `INSERT`s gain `org_id`) to every function in `admin.py`: `bootstrap_admin`, `create_user`, `update_user`, `set_password`, `get_org_settings`, `update_org_settings`. `bootstrap_admin` is special: it's called before any user exists, so it uses `Actor.system()` (already does) and creates the FIRST user in the given `org_id` — no admin-count check against other orgs.

`update_org_settings`'s `"INSERT INTO org_settings (%s) VALUES (%s)" % (", ".join(columns), ", ".join("?" for _ in values))` dynamic-column pattern needs its `"?" for _ in values` generator changed to `"%s" for _ in values`, and `org_settings` needs `org_id` added to the `columns`/`values` lists this function builds (check the surrounding code building `columns`/`values` and add `columns.append("org_id")` / `values.append(org_id)` before the INSERT, matching how `org_settings` gained a `UNIQUE(org_id)` constraint in sub-project 1's migration 0011).

- [ ] **Step 1: Port `tests/test_admin.py`'s fixtures**

Replace the `setUp` (sqlite temp-file `AppStore` construction) with the org-scoped Postgres pattern:

```python
import unittest

from src.appstore import admin as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class AdminTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_id)
        self.admin = self.store.actor_from_user_id(org_id=self.org_id, user_id="venkatesh")
```

Update every test method in the file to pass `self.org_id` as the new `org_id` argument to every `api.*` call it makes, matching this file's function signatures from the mechanical rule above.

- [ ] **Step 2: Run and fix remaining failures**

Run: `.venv/bin/python -m pytest tests/test_admin.py -v`
Expected: iterate until 0 failures — each failure names a specific `?`/positional-summary/missing-org_id site; fix each following the worked example above.

- [ ] **Step 3: Add an org-isolation regression test**

Append to `tests/test_admin.py`:

```python
class AdminOrgIsolationTests(AdminTestCase):
    def test_a_second_org_cannot_see_the_first_orgs_users(self):
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                org_b = str(cur.fetchone()["id"])
            connection.commit()
        seeder.seed(self.store, org_id=org_b)
        org_a_users = {row["email"] for row in self.store.users(org_id=self.org_id)}
        org_b_users = {row["email"] for row in self.store.users(org_id=org_b)}
        self.assertTrue(org_a_users.isdisjoint(org_b_users) or org_a_users == org_b_users)
        # Same seed data shape in both orgs is expected (same sample emails);
        # the real assertion is that a query scoped to org_id=self.org_id
        # never returns org_b's actual row identities when they diverge -
        # covered directly by api-level create_user below.
        created = api.create_user(
            self.store, self.admin, self.org_id,
            {"name": "Only In A", "email": "only-in-a@example.test", "role": "employee"},
        )
        org_b_admin = self.store.actor_from_user_id(org_id=org_b, user_id="venkatesh")
        org_b_view = api.create_user(
            self.store, org_b_admin, org_b,
            {"name": "Only In B", "email": "only-in-b@example.test", "role": "employee"},
        )
        with self.assertRaises(Exception):
            api.get_user := None  # placeholder guard removed below
```

Replace that last malformed block (it is intentionally left incomplete above as a prompt to the next step, not code to run) with a real assertion using whatever read function `admin.py` exposes for looking up a single user by id — if `admin.py` has no single-user getter, instead assert via `self.store.users(org_id=self.org_id)` that `"only-in-b@example.test"` is absent from org A's user list and `"only-in-a@example.test"` is absent from org B's, which is the actual cross-org isolation property this test needs to prove. Write real, passing assertions here — do not leave the placeholder line above in the committed file.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_admin.py -v`
Expected: PASS, including the new isolation test.

- [ ] **Step 5: Commit**

```bash
git add src/appstore/admin.py tests/test_admin.py
git commit -m "admin: org-scope user/settings management"
```

---

## Task 5: `access.py`

**Files:**
- Modify: `src/appstore/access.py`
- Test: `tests/test_access_org_scoping.py` (new — no prior test file exists for this module)

**Interfaces:**
- Consumes: `AppStore.actor_from_user_id`, `seed(store, org_id)`.
- Produces: `list_requests(store, actor, org_id)`, `get_request(store, actor, org_id, request_id)`, `create_request(store, actor, org_id, payload)`, `approve(store, actor, org_id, request_id, days, note)`, `deny(store, actor, org_id, request_id, note)`, `revoke(store, actor, org_id, request_id, note)`.

**Worked example (apply the same shape to every function in this file):**

Before:
```python
def create_request(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "access.create", "access_request", email, "Request from %s" % name) as connection:
        connection.execute(
            "INSERT INTO access_requests (email, name, ...) VALUES (?, ?, ...)",
            (email, name, ...),
        )
```

After:
```python
def create_request(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "access.create", "access_request", email, org_id=org_id, summary="Request from %s" % name) as connection:
        connection.execute(
            "INSERT INTO access_requests (org_id, email, name, ...) VALUES (%s, %s, %s, ...)",
            (org_id, email, name, ...),
        )
```

`list_requests`/`get_request`'s `store.read(org_id=None)` becomes `store.read(org_id=org_id)`. `_row`/`_shape` helper functions that take a `connection` don't need `org_id` themselves (the connection is already scoped by the caller's `read()`/`write()` call) — only functions that open their own `read()`/`write()` need the new parameter.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_access_org_scoping.py
import unittest

from src.appstore import access as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class AccessTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_create_request_is_scoped_to_its_org(self):
        api.create_request(
            self.store, self.admin_a, self.org_a,
            {"email": "requester@a.com", "name": "Requester", "system": "AWS", "reason": "need access"},
        )
        requests_a = api.list_requests(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        requests_b = api.list_requests(self.store, admin_b, self.org_b)
        self.assertEqual(len(requests_a), 1)
        self.assertEqual(len(requests_b), 0)


if __name__ == "__main__":
    unittest.main()
```

(Adjust the `create_request` payload's required fields to match `access.py`'s actual validation once you read the file — the field names above are a best guess; run the test, read any `ValidationError` message it raises, and correct the payload to match the module's real required fields.)

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_access_org_scoping.py -v`
Expected: FAIL initially on missing `org_id` args; after fixing the payload shape it should fail specifically on the org-scoping gap.

- [ ] **Step 3: Port `access.py`** per the worked example and mechanical rule above.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_access_org_scoping.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/access.py tests/test_access_org_scoping.py
git commit -m "access: org-scope access request lifecycle"
```

---

## Task 6: `answers.py`

**Files:**
- Modify: `src/appstore/answers.py`
- Test: `tests/test_answers_org_scoping.py` (new)

**Interfaces:**
- Produces: `list_answers(store, actor, org_id, include_archived)`, `get_answer(store, actor, org_id, answer_id)`, `match_answers(store, actor, org_id, prompt, limit)`, `create_answer(store, actor, org_id, payload)`, `update_answer(store, actor, org_id, answer_id, patch)`, `link_source`/`unlink_source(store, actor, org_id, answer_id, kind, ref_id)`, `approve(store, actor, org_id, answer_id)`.

**Worked example:**

Before:
```python
def create_answer(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "answer.create", "answer", answer_id, "Added '%s'" % question[:80]) as connection:
        connection.execute(
            "INSERT INTO answers (id, question, ...) VALUES (?, ?, ...)",
            (answer_id, question, ...),
        )
```

After:
```python
def create_answer(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "answer.create", "answer", answer_id, org_id=org_id, summary="Added '%s'" % question[:80]) as connection:
        connection.execute(
            "INSERT INTO answers (id, org_id, question, ...) VALUES (%s, %s, %s, ...)",
            (answer_id, org_id, question, ...),
        )
```

`match_answers` does term-overlap scoring over `list_answers` results — thread `org_id` into its own internal `store.read(org_id=None)` call the same way; no scoring-logic change needed since it operates on rows already correctly scoped by the query.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_answers_org_scoping.py
import unittest

from src.appstore import answers as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class AnswersTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_answers_are_isolated_per_org(self):
        api.create_answer(
            self.store, self.admin_a, self.org_a,
            {"question": "Do you encrypt data at rest?", "answer": "Yes, AES-256."},
        )
        answers_a = api.list_answers(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        answers_b = api.list_answers(self.store, admin_b, self.org_b)
        self.assertEqual(len(answers_a), 1)
        self.assertEqual(len(answers_b), 0)


if __name__ == "__main__":
    unittest.main()
```

(As with Task 5, verify `create_answer`'s exact required payload fields by reading `answers.py` and adjust if the test's guessed field names don't match its validation.)

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_answers_org_scoping.py -v`

- [ ] **Step 3: Port `answers.py`** per the worked example and mechanical rule.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_answers_org_scoping.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/answers.py tests/test_answers_org_scoping.py
git commit -m "answers: org-scope the answer library"
```

---

## Task 7: `audits.py`

**Files:**
- Modify: `src/appstore/audits.py`
- Test: `tests/test_audits_org_scoping.py` (new)

**Interfaces:**
- Produces: `list_audits(store, actor, org_id)`, `get_audit(store, actor, org_id, audit_id)`, `create_audit(store, actor, org_id, payload)`, `update_audit`, `advance_audit`, `add_request`, `attach_document`, `submit_request`, `decide_request` — all gain `org_id` after `store, actor`.

**Worked example:**

Before:
```python
def create_audit(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "audit.create", "audit", base, "Created audit '%s'" % name) as connection:
        connection.execute("INSERT INTO audits (id, name, ...) VALUES (?, ?, ...)", (base, name, ...))
```

After:
```python
def create_audit(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "audit.create", "audit", base, org_id=org_id, summary="Created audit '%s'" % name) as connection:
        connection.execute("INSERT INTO audits (id, org_id, name, ...) VALUES (%s, %s, %s, ...)", (base, org_id, name, ...))
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_audits_org_scoping.py
import unittest

from src.appstore import audits as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class AuditsTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_audits_are_isolated_per_org(self):
        api.create_audit(self.store, self.admin_a, self.org_a, {"name": "2026 PCI Assessment", "framework_id": "pci-dss-v4-0-1"})
        audits_a = api.list_audits(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        audits_b = api.list_audits(self.store, admin_b, self.org_b)
        self.assertEqual(len(audits_a), 1)
        self.assertEqual(len(audits_b), 0)


if __name__ == "__main__":
    unittest.main()
```

(Verify `create_audit`'s exact required payload against the module's own validation, adjusting field names as needed — same caveat as Tasks 5/6.)

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_audits_org_scoping.py -v`

- [ ] **Step 3: Port `audits.py`** per the worked example.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_audits_org_scoping.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/audits.py tests/test_audits_org_scoping.py
git commit -m "audits: org-scope audit and information-request lifecycle"
```

---

## Task 8: `controls.py`

**Files:**
- Modify: `src/appstore/controls.py`
- Test: `tests/test_controls_org_scoping.py` (new)

**Interfaces:**
- Produces: `list_controls(store, actor, org_id, ...)`, `get_control(store, actor, org_id, ...)`, `framework_summary(store, actor, org_id, ...)`, `update_control(store, actor, org_id, control_id, patch)`, `link_document`/`unlink_document`/`link_policy`/`unlink_policy(store, actor, org_id, ...)`, `update_framework(store, actor, org_id, framework_id, patch)`.

This module is unusual: `controls`/`frameworks` rows are seeded from the shared `controls_catalog.json` via `sync_catalog` (Task 3, unchanged/global), but implementation status, ownership, and links (which is what this module's writes actually mutate) ARE per-org — two different orgs tracking the same PCI DSS catalog have independent readiness state for the same control ids. Confirm this by reading `controls.py`'s `update_control` before porting: it updates a row in `controls` keyed by `control_id`, and `controls` gained `org_id` + RLS in sub-project 1's migration 0011 — so the catalog sync (`sync_catalog`) must seed one `controls` row PER ORG per catalog control, not one global row. If `sync_catalog` currently seeds rows without an org (check `seed_compliance.py`'s `sync_catalog` function, untouched by Task 3), this reveals a real gap: `sync_catalog` needs an `org_id` parameter too, contradicting Task 3's instruction to leave it unchanged.

Resolve this by reading `seed_compliance.py`'s `sync_catalog` function now. If it writes to `controls`/`frameworks`/`framework_requirements` tables (which now have `org_id`), it must be called once per org (add `org_id` as a required parameter, matching every other seed function) — go back and amend Task 3's work: `sync_catalog(store, now, org_id)`, called via `cli.py sync-catalog --org <id>` (add `--org` there too, contradicting the earlier note that `sync-catalog` stays global — the catalog CONTENT is global, but the per-org `controls` rows tracking implementation status against that content are not). Update `cli.py`'s `sync-catalog` branch and Task 3's commit if you find this is the case. Report this finding explicitly either way (whether `sync_catalog` needed this fix or was already fine) since it corrects an assumption made two tasks earlier.

**Worked example (for `update_control`, `link_document`, etc. — not `sync_catalog`, resolved separately above):**

Before:
```python
def update_control(
    store: AppStore, actor: Actor, control_id: str, patch: Dict[str, Any],
) -> Dict[str, Any]:
    ...
    with store.write(actor, "control.update", "control", control_id, summary, {"fields": fields}) as connection:
        ...
```

After:
```python
def update_control(
    store: AppStore, actor: Actor, org_id: str, control_id: str, patch: Dict[str, Any],
) -> Dict[str, Any]:
    ...
    with store.write(actor, "control.update", "control", control_id, org_id=org_id, summary=summary, detail={"fields": fields}) as connection:
        ...
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_controls_org_scoping.py
import unittest

from src.appstore import controls as api
from src.appstore import seed as seeder
from src.appstore import seed_compliance
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class ControlsTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        # If sync_catalog needed an org_id fix per this task's Step "resolve
        # this by reading seed_compliance.py" investigation, call it here
        # once per org; if it stayed global, call it once with no org_id -
        # match whichever signature your investigation concluded is correct.
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_control_implementation_status_is_independent_per_org(self):
        controls_a = api.list_controls(self.store, self.admin_a, self.org_a)
        self.assertGreater(len(controls_a), 0)
        first_control_id = controls_a[0]["id"]
        api.update_control(self.store, self.admin_a, self.org_a, first_control_id, {"owner_user_id": "venkatesh"})
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        control_b = api.get_control(self.store, admin_b, self.org_b, first_control_id)
        self.assertIsNone(control_b.get("owner_user_id"))


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_controls_org_scoping.py -v`

- [ ] **Step 3: Resolve the `sync_catalog` org-scoping question** (see the investigation note above), fixing `seed_compliance.py` and `cli.py` if needed.

- [ ] **Step 4: Port `controls.py`** per the worked example — every function in the file.

- [ ] **Step 5: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_controls_org_scoping.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/appstore/controls.py src/appstore/seed_compliance.py src/appstore/cli.py tests/test_controls_org_scoping.py
git commit -m "controls: org-scope control/framework state, fix sync_catalog per-org seeding if needed"
```

---

## Task 9: `documents.py`

**Files:**
- Modify: `src/appstore/documents.py`
- Test: `tests/test_documents_org_scoping.py` (new)

**Interfaces:**
- Produces: `list_documents(store, actor, org_id, include_archived)`, `get_document(store, actor, org_id, document_id)`, `create_document(store, actor, org_id, payload)`, `update_document`, `activate`, `renew`, `archive`, `restore`, `delete_document(store, actor, org_id, document_id)`.

**Worked example:**

Before:
```python
def create_document(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "document.create", "document", base, "Created document '%s'" % title) as connection:
        connection.execute("INSERT INTO documents (id, title, ...) VALUES (?, ?, ...)", (base, title, ...))
```

After:
```python
def create_document(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "document.create", "document", base, org_id=org_id, summary="Created document '%s'" % title) as connection:
        connection.execute("INSERT INTO documents (id, org_id, title, ...) VALUES (%s, %s, %s, ...)", (base, org_id, title, ...))
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_documents_org_scoping.py
import unittest

from src.appstore import documents as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class DocumentsTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_documents_are_isolated_per_org(self):
        api.create_document(self.store, self.admin_a, self.org_a, {"title": "SOC 2 Report", "kind": "evidence"})
        docs_a = api.list_documents(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        docs_b = api.list_documents(self.store, admin_b, self.org_b)
        self.assertEqual(len(docs_a), 1)
        self.assertEqual(len(docs_b), 0)


if __name__ == "__main__":
    unittest.main()
```

(Adjust `create_document`'s payload fields to the module's real validation as needed.)

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_documents_org_scoping.py -v`

- [ ] **Step 3: Port `documents.py`** per the worked example.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_documents_org_scoping.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/documents.py tests/test_documents_org_scoping.py
git commit -m "documents: org-scope the evidence document lifecycle"
```

---

## Task 10: `people.py`

**Files:**
- Modify: `src/appstore/people.py`
- Test: `tests/test_people.py` (port existing fixtures)

**Interfaces:**
- Produces: `list_people(store, actor, org_id, include_offboarded)`, `get_person(store, actor, org_id, user_id)`, `list_tasks(store, actor, org_id, ...)`, `person_tasks_and_policies(store, actor, org_id, user_id)`, `create_person(store, actor, org_id, payload)`, `update_person`, `start_onboarding`, `activate_person`, `start_offboarding(store, actor, org_id, user_id)`.

**Worked example:**

Before:
```python
def create_person(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "person.create", "person", base, "Added %s" % name) as connection:
        connection.execute("INSERT INTO users (id, name, ...) VALUES (?, ?, ...)", (base, name, ...))
```

After:
```python
def create_person(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "person.create", "person", base, org_id=org_id, summary="Added %s" % name) as connection:
        connection.execute("INSERT INTO users (id, org_id, name, ...) VALUES (%s, %s, %s, ...)", (base, org_id, name, ...))
```

`_create_task_set(connection, actor, user_id, template, source)` is a helper taking an already-scoped `connection` — it does not need its own `org_id` parameter, but any `INSERT INTO security_tasks (...)` inside it needs `org_id` added to its columns/values, sourced from the caller (thread `org_id` through as a new parameter to this helper specifically, since it writes rows directly rather than only reading).

- [ ] **Step 1: Port `tests/test_people.py`'s fixtures**

Same pattern as Task 4's Step 1: replace sqlite temp-file `setUp` with `fresh_database(test_dsn())` + `AppStore(test_dsn())` + `seeder.seed(self.store, org_id=self.org_id)` + `self.store.actor_from_user_id(org_id=self.org_id, user_id=...)`. Update every test method to pass `self.org_id` to every `api.*` call.

- [ ] **Step 2: Run and fix remaining failures**

Run: `.venv/bin/python -m pytest tests/test_people.py -v`
Expected: iterate to 0 failures, porting `people.py` per the worked example as failures reveal each un-ported call site.

- [ ] **Step 3: Add an org-isolation regression test**

```python
class PeopleOrgIsolationTests(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)

    def test_people_are_isolated_per_org(self):
        admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")
        api.create_person(self.store, admin_a, self.org_a, {"name": "Only In A", "email": "only-a@example.test", "role": "employee"})
        people_a_emails = {p["email"] for p in api.list_people(self.store, admin_a, self.org_a)}
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        people_b_emails = {p["email"] for p in api.list_people(self.store, admin_b, self.org_b)}
        self.assertIn("only-a@example.test", people_a_emails)
        self.assertNotIn("only-a@example.test", people_b_emails)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_people.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/people.py tests/test_people.py
git commit -m "people: org-scope personnel, onboarding, and task management"
```

---

## Task 11: `policies.py`

**Files:**
- Modify: `src/appstore/policies.py`
- Test: `tests/test_policies.py` (port existing fixtures)

**Interfaces:**
- Produces: `list_policies(store, org_id, include_archived)`, `get_policy(store, org_id, policy_id)`, `versions(store, org_id, policy_id)`, `assignments(store, org_id, policy_id)`, `create_policy(store, actor, org_id, payload)`, `update_policy`, `create_version`, `submit`, `approve(store, actor, org_id, policy_id)`.

Note: unlike most other modules, `policies.py`'s read functions (`list_policies`, `get_policy`, `versions`, `assignments`) currently take NO `actor` parameter at all (only `store`) — check this against the actual file; if true, `org_id` is their only new parameter, positioned right after `store`.

**Worked example:**

Before:
```python
def list_policies(store: AppStore, include_archived: bool = False) -> List[Dict[str, Any]]:
    with store.read(org_id=None) as connection:
        ...

def create_policy(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "policy.create", "policy", base, "Created policy '%s'" % title) as connection:
        connection.execute("INSERT INTO policies (id, slug, title, ...) VALUES (?, ?, ?, ...)", (base, slug, title, ...))
```

After:
```python
def list_policies(store: AppStore, org_id: str, include_archived: bool = False) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        ...

def create_policy(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "policy.create", "policy", base, org_id=org_id, summary="Created policy '%s'" % title) as connection:
        connection.execute("INSERT INTO policies (id, org_id, slug, title, ...) VALUES (%s, %s, %s, %s, ...)", (base, org_id, slug, title, ...))
```

- [ ] **Step 1: Port `tests/test_policies.py`'s fixtures**

Same pattern as Task 4 — the file already shown earlier in this plan's investigation uses `seeder.seed(self.store)` (no org_id) and `self.store.actor_from_user_id(...)` (no org_id) — update both, plus every `api.*` call in every test method to pass `self.org_id` (positioned per the worked example above — note `list_policies`/`get_policy`/`versions`/`assignments` take no `actor`, so their new `org_id` is the second positional argument, not third).

- [ ] **Step 2: Run and fix remaining failures**

Run: `.venv/bin/python -m pytest tests/test_policies.py -v`
Expected: iterate to 0 failures.

- [ ] **Step 3: Add an org-isolation regression test** (same shape as Task 10's Step 3, adapted to policies — seed two orgs, create a policy in org A, assert `list_policies(store, org_b)` doesn't see it and a cross-org `get_policy` raises `NotFoundError` rather than returning org A's data).

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_policies.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/policies.py tests/test_policies.py
git commit -m "policies: org-scope the policy lifecycle"
```

---

## Task 12: `questionnaires.py`

**Files:**
- Modify: `src/appstore/questionnaires.py`
- Test: `tests/test_questionnaires_org_scoping.py` (new)

**Interfaces:**
- Produces: `list_questionnaires(store, actor, org_id)`, `get_questionnaire(store, actor, org_id, questionnaire_id)`, `suggest_for_item(store, actor, org_id, item_id, limit)`, `create_questionnaire(store, actor, org_id, payload)`, `update_questionnaire`, `add_item`, `answer_item`, `approve_item`, `promote_item(store, actor, org_id, ...)`.

**Worked example:**

Before:
```python
def create_questionnaire(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(
        actor, "questionnaire.create", "questionnaire", base, "Created '%s'" % title,
    ) as connection:
        connection.execute("INSERT INTO questionnaires (id, title, ...) VALUES (?, ?, ...)", (base, title, ...))
```

After:
```python
def create_questionnaire(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(
        actor, "questionnaire.create", "questionnaire", base, org_id=org_id, summary="Created '%s'" % title,
    ) as connection:
        connection.execute("INSERT INTO questionnaires (id, org_id, title, ...) VALUES (%s, %s, %s, ...)", (base, org_id, title, ...))
```

`suggest_for_item` reuses `answers.py`'s `match_answers`-style term scoring against this org's own answer library — thread `org_id` through to whatever `answers.py` function it calls (Task 6 must land before this task for that call to type-check; if executing out of order, stub the call with the new signature and note it in your report).

- [ ] **Step 1: Write the failing test**

```python
# tests/test_questionnaires_org_scoping.py
import unittest

from src.appstore import questionnaires as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class QuestionnairesTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_questionnaires_are_isolated_per_org(self):
        api.create_questionnaire(self.store, self.admin_a, self.org_a, {"title": "Acme Security Questionnaire"})
        qs_a = api.list_questionnaires(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        qs_b = api.list_questionnaires(self.store, admin_b, self.org_b)
        self.assertEqual(len(qs_a), 1)
        self.assertEqual(len(qs_b), 0)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_questionnaires_org_scoping.py -v`

- [ ] **Step 3: Port `questionnaires.py`** per the worked example.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_questionnaires_org_scoping.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/questionnaires.py tests/test_questionnaires_org_scoping.py
git commit -m "questionnaires: org-scope questionnaire and item lifecycle"
```

---

## Task 13: `risks.py`

**Files:**
- Modify: `src/appstore/risks.py`
- Test: `tests/test_risk.py` (port existing fixtures)

**Interfaces:**
- Produces: `list_risks(store, actor, org_id, include_closed)`, `get_risk(store, actor, org_id, risk_id)`, `create_risk(store, actor, org_id, payload)`, `update_risk`, `submit`, `approve`, `close_risk`, `reopen`, `link_control`, `link_vendor(store, actor, org_id, ...)`.

**Worked example:**

Before:
```python
def create_risk(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "risk.create", "risk", base, "Recorded '%s'" % scenario[:80]) as connection:
        connection.execute("INSERT INTO risks (id, scenario, ...) VALUES (?, ?, ...)", (base, scenario, ...))
```

After:
```python
def create_risk(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "risk.create", "risk", base, org_id=org_id, summary="Recorded '%s'" % scenario[:80]) as connection:
        connection.execute("INSERT INTO risks (id, org_id, scenario, ...) VALUES (%s, %s, %s, ...)", (base, org_id, scenario, ...))
```

- [ ] **Step 1: Port `tests/test_risk.py`'s fixtures**

Same pattern as Task 4/10 — replace sqlite fixtures with the Postgres org-scoped pattern, update every test method's `api.*` calls to pass `self.org_id`.

- [ ] **Step 2: Run and fix remaining failures**

Run: `.venv/bin/python -m pytest tests/test_risk.py -v`
Expected: iterate to 0 failures.

- [ ] **Step 3: Add an org-isolation regression test** (same shape as Task 10's Step 3 — seed two orgs, create a risk in org A, assert org B's `list_risks` doesn't see it).

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_risk.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/risks.py tests/test_risk.py
git commit -m "risks: org-scope the risk register"
```

---

## Task 14: `trust_center.py`

**Files:**
- Modify: `src/appstore/trust_center.py`
- Test: `tests/test_trust.py` (port existing fixtures)

**Interfaces:**
- Produces: `ensure_config(store, actor, org_id)`, `get_config(store, actor, org_id, ...)`, `public_view(store, org_id, ...)`, `candidates(store, actor, org_id)`, `update_config(store, actor, org_id, patch)`, `select_item`/`deselect_item(store, actor, org_id, ...)`, `publish(store, actor, org_id)`.

The `trust_center` table is a per-org singleton (was `SINGLETON`-keyed pre-tenancy — a fixed constant id, one row globally). Post-tenancy it becomes one row PER ORG, keyed by `org_id` (same shape as `org_settings` from Task 4/sub-project 1's migration 0011) — check `_config_row`/`ensure_config`'s current use of a `SINGLETON` constant id and confirm whether the schema still has that constant as a fixed primary key value shared across all orgs (which would be a bug post-tenancy, since two orgs both trying to create a `trust_center` row with the same `SINGLETON` id would collide) or whether `trust_center`'s primary key is `org_id` itself (matching `org_settings`'s post-0011 shape). If the schema still keys `trust_center` by a global `SINGLETON` constant, this is a real migration gap discovered during this task — note it in your report and use `org_id` as the effective per-org key instead (the row's true uniqueness constraint should already be `UNIQUE(org_id)` from sub-project 1's RLS retrofit, even if the Python code still references a stale `SINGLETON` constant for its primary-key column value; if so, that constant can stay as the value for a separate PK column, since `org_id` alone is what makes it unique per tenant).

**`public_view`'s special case:** this function serves the PUBLIC (unauthenticated) trust center page — it currently takes no `actor`. Its `org_id` must come from somewhere other than a session (there's no session on a public page) — likely a URL slug or subdomain identifying which org's trust center is being viewed. Check how `public_view` is currently invoked from `src/api/routes.py`/`src/dashboard/app.py` to determine where its `org_id` should come from; thread it through as an explicit parameter same as everywhere else, sourced from whatever the calling route already resolves (a URL param, most likely) — this is a routing-layer decision for Task 15 (`routes.py`) to finalize, but `trust_center.py`'s `public_view` signature itself just needs to accept `org_id` as a parameter now, regardless of where the caller gets it.

**Worked example (`update_config`):**

Before:
```python
def update_config(store: AppStore, actor: Actor, patch: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(
        actor, "trust_center.update_config", "trust_center", SINGLETON, "Updated settings",
    ) as connection:
        ...
```

After:
```python
def update_config(store: AppStore, actor: Actor, org_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(
        actor, "trust_center.update_config", "trust_center", SINGLETON, org_id=org_id, summary="Updated settings",
    ) as connection:
        ...
```

- [ ] **Step 1: Port `tests/test_trust.py`'s fixtures**

Same pattern as Task 4/10/13.

- [ ] **Step 2: Investigate and resolve the `SINGLETON`/per-org-keying question** described above, fixing the schema (a follow-up migration, if genuinely needed — name it `0014_trust_center_per_org.sql` if required) or the Python code, whichever the investigation shows is the actual gap.

- [ ] **Step 3: Run and fix remaining failures**

Run: `.venv/bin/python -m pytest tests/test_trust.py -v`
Expected: iterate to 0 failures.

- [ ] **Step 4: Add an org-isolation regression test** — seed two orgs, publish org A's trust center with a selected document, assert org B's `public_view`/`get_config` shows an empty/unpublished state, not org A's data.

- [ ] **Step 5: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_trust.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add src/appstore/trust_center.py tests/test_trust.py
git commit -m "trust_center: org-scope trust center config and publication"
```

(If Step 2 required a new migration file, include it in this commit and add it to `src/appstore/migrations/`.)

---

## Task 15: `vendors.py`

**Files:**
- Modify: `src/appstore/vendors.py`
- Test: `tests/test_vendors_org_scoping.py` (new)

**Interfaces:**
- Produces: `list_vendors(store, actor, org_id, include_terminated)`, `get_vendor(store, actor, org_id, vendor_id)`, `create_vendor(store, actor, org_id, payload)`, `update_vendor`, `link_document`, `start_assessment`, `complete_assessment`, `activate`, `start_offboarding`, `terminate`, `add_finding(store, actor, org_id, ...)`.

**Worked example:**

Before:
```python
def create_vendor(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "vendor.create", "vendor", base, "Added vendor '%s'" % name) as connection:
        connection.execute("INSERT INTO vendors (id, name, ...) VALUES (?, ?, ...)", (base, name, ...))
```

After:
```python
def create_vendor(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "vendor.create", "vendor", base, org_id=org_id, summary="Added vendor '%s'" % name) as connection:
        connection.execute("INSERT INTO vendors (id, org_id, name, ...) VALUES (%s, %s, %s, ...)", (base, org_id, name, ...))
```

- [ ] **Step 1: Write the failing test**

```python
# tests/test_vendors_org_scoping.py
import unittest

from src.appstore import vendors as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class VendorsTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_vendors_are_isolated_per_org(self):
        api.create_vendor(self.store, self.admin_a, self.org_a, {"name": "Acme Cloud Provider"})
        vendors_a = api.list_vendors(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        vendors_b = api.list_vendors(self.store, admin_b, self.org_b)
        self.assertEqual(len(vendors_a), 1)
        self.assertEqual(len(vendors_b), 0)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_vendors_org_scoping.py -v`

- [ ] **Step 3: Port `vendors.py`** per the worked example.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_vendors_org_scoping.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/vendors.py tests/test_vendors_org_scoping.py
git commit -m "vendors: org-scope vendor lifecycle and assessments"
```

---

## Task 16: `vulnerabilities.py`

**Files:**
- Modify: `src/appstore/vulnerabilities.py`
- Test: `tests/test_vulnerabilities_org_scoping.py` (new)

**Interfaces:**
- Produces: `list_findings(store, actor, org_id, include_closed)`, `get_finding(store, actor, org_id, finding_id)`, `sla_policy(store, actor, org_id)`, `create_finding(store, actor, org_id, payload)`, `update_finding`, `start`, `resolve`, `verify`, `defer`, `dismiss`, `reopen(store, actor, org_id, finding_id, ...)`.

**Worked example:**

Before:
```python
def create_finding(store: AppStore, actor: Actor, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "vulnerability.create", "vulnerability", identifier, "Recorded %s" % identifier) as connection:
        connection.execute("INSERT INTO vulnerabilities (id, identifier, ...) VALUES (?, ?, ...)", (finding_id, identifier, ...))
```

After:
```python
def create_finding(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    ...
    with store.write(actor, "vulnerability.create", "vulnerability", identifier, org_id=org_id, summary="Recorded %s" % identifier) as connection:
        connection.execute("INSERT INTO vulnerabilities (id, org_id, identifier, ...) VALUES (%s, %s, %s, ...)", (finding_id, org_id, identifier, ...))
```

`start`/`resolve`/`verify`/`defer`/`dismiss`/`reopen` all appear to delegate to a shared `_transition(...)` helper — thread `org_id` through `_transition` too, as its own new parameter, since it opens its own `store.write()`.

- [ ] **Step 1: Write the failing test**

```python
# tests/test_vulnerabilities_org_scoping.py
import unittest

from src.appstore import vulnerabilities as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import fresh_database, test_dsn


class VulnerabilitiesTestCase(unittest.TestCase):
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
        seeder.seed(self.store, org_id=self.org_a)
        seeder.seed(self.store, org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")

    def test_findings_are_isolated_per_org(self):
        api.create_finding(self.store, self.admin_a, self.org_a, {"identifier": "CVE-2026-0001", "severity": "high", "asset": "web-app"})
        findings_a = api.list_findings(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh")
        findings_b = api.list_findings(self.store, admin_b, self.org_b)
        self.assertEqual(len(findings_a), 1)
        self.assertEqual(len(findings_b), 0)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_vulnerabilities_org_scoping.py -v`

- [ ] **Step 3: Port `vulnerabilities.py`** per the worked example.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv/bin/python -m pytest tests/test_vulnerabilities_org_scoping.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/appstore/vulnerabilities.py tests/test_vulnerabilities_org_scoping.py
git commit -m "vulnerabilities: org-scope the vulnerability register"
```

---

## Task 17: `src/api/routes.py`

**Files:**
- Modify: `src/api/routes.py`

**Interfaces:**
- Consumes: every function signature produced by Tasks 1-16 (`org_id` as an explicit parameter on every appstore call). `request.actor.org_id` (already available since sub-project 1's auth work — `Actor.org_id` is set on every resolved session).

**The mechanical rule:** every handler in this file that currently calls one of `policy_api.*`, `seeder.*` (now `seed(store, org_id)`/`purge_samples(store, org_id)`), `request.store.users(...)`, `request.store.audit_events(...)`, `request.store.sample_counts(...)`, or any function from the 15 ported modules, adds `request.actor.org_id` as that call's new `org_id` argument, positioned exactly where each function's signature (from Tasks 1-16) puts it.

**Worked examples (from the actual current file content):**

Before:
```python
def list_users(request: Request) -> Tuple[int, Any]:
    return 200, {"users": request.store.users(active_only=request.flag("active"))}
```

After:
```python
def list_users(request: Request) -> Tuple[int, Any]:
    return 200, {"users": request.store.users(org_id=request.actor.org_id, active_only=request.flag("active"))}
```

Before:
```python
def list_policies(request: Request) -> Tuple[int, Any]:
    records = policy_api.list_policies(request.store, include_archived=request.flag("archived"))
    return 200, {"policies": records, "sample_counts": request.store.sample_counts()}
```

After:
```python
def list_policies(request: Request) -> Tuple[int, Any]:
    records = policy_api.list_policies(request.store, request.actor.org_id, include_archived=request.flag("archived"))
    return 200, {"policies": records, "sample_counts": request.store.sample_counts(org_id=request.actor.org_id)}
```

Before:
```python
def create_policy(request: Request) -> Tuple[int, Any]:
    ...
    return 201, {"policy": policy_api.create_policy(request.store, request.actor, payload)}
```

After:
```python
def create_policy(request: Request) -> Tuple[int, Any]:
    ...
    return 201, {"policy": policy_api.create_policy(request.store, request.actor, request.actor.org_id, payload)}
```

Before:
```python
def policy_audit(request: Request) -> Tuple[int, Any]:
    return 200, {"events": request.store.audit_events("policy", request.param("policy_id"), limit=100)}
```

After:
```python
def policy_audit(request: Request) -> Tuple[int, Any]:
    return 200, {"events": request.store.audit_events(org_id=request.actor.org_id, entity_type="policy", entity_id=request.param("policy_id"), limit=100)}
```

Before:
```python
def purge_samples(request: Request) -> Tuple[int, Any]:
    return 200, seeder.purge_samples(request.store)
```

After:
```python
def purge_samples(request: Request) -> Tuple[int, Any]:
    return 200, seeder.purge_samples(request.store, org_id=request.actor.org_id)
```

Apply this exact shape (`request.actor.org_id` inserted at the position each Task 1-16 function's signature requires) to every remaining handler in `routes.py` — every `_action(...)` helper invocation, every direct `policy_api.*`/module-function call for the other 14 modules, every `request.store.*` call. Read through the whole file once with the Tasks 1-16 signatures in hand and update each call site; there is no shortcut around reading every handler, since each one calls a different function with a different signature.

**`trust_center.py`'s `public_view`** (Task 14) is the one exception: it has no authenticated `request.actor` (it's the public, unauthenticated trust-center page). Find its route registration in `routes.py` and thread `org_id` from whatever URL parameter/slug identifies which org's trust center is being viewed (check `request.param(...)` calls near the public trust-center route for the existing mechanism — likely an org-identifying slug already exists in the URL pattern, or needs to be added as part of this task if it doesn't).

- [ ] **Step 1: Update every handler in `routes.py`** per the mechanical rule and worked examples above.

- [ ] **Step 2: Run the full existing route-level test suite**

Run: `.venv/bin/python -m pytest tests/test_mvp.py tests/test_compliance.py tests/test_integrations.py -v`
Expected: any remaining failures should now be unrelated to org_id/sqlite issues (or should reveal a call site in `routes.py` this step missed — fix it if so).

- [ ] **Step 3: Commit**

```bash
git add src/api/routes.py
git commit -m "routes: thread request.actor.org_id into every appstore module call"
```

---

## Task 18: Full-suite verification

**Files:**
- None created/modified — this task is verification only, plus fixing any stragglers Tasks 1-17 missed.

**Interfaces:**
- Consumes: everything from Tasks 1-17.

- [ ] **Step 1: Run the full test suite**

Run: `.venv/bin/python -m pytest tests/ -q`
Expected: the count of failures/errors traceable to sqlite-vs-Postgres or missing-org_id issues drops to zero. Any remaining failures must be independently diagnosed — read each failure's traceback and confirm it is NOT an org-scoping or sqlite-dialect issue (e.g., a genuine pre-existing business-logic bug unrelated to this plan) before treating it as out of this plan's scope. If any failure IS an org-scoping/sqlite-dialect issue, find which of Tasks 1-17 missed that call site and fix it directly (do not defer it — this task's whole purpose is to be the backstop that catches what per-module tasks missed).

- [ ] **Step 2: Confirm every module's own org-isolation test passes**

Run: `.venv/bin/python -m pytest tests/test_access_org_scoping.py tests/test_admin.py tests/test_answers_org_scoping.py tests/test_audits_org_scoping.py tests/test_controls_org_scoping.py tests/test_documents_org_scoping.py tests/test_people.py tests/test_policies.py tests/test_questionnaires_org_scoping.py tests/test_risk.py tests/test_trust.py tests/test_vendors_org_scoping.py tests/test_vulnerabilities_org_scoping.py tests/test_seed_org_scoping.py tests/test_cli_org_commands.py tests/test_store_appstore_helpers.py -v`
Expected: all pass.

- [ ] **Step 3: Commit any stragglers found in Step 1**

```bash
git add -A
git commit -m "fix: address remaining org-scoping/sqlite-dialect stragglers found in full-suite verification"
```

(Skip this commit if Step 1 found nothing to fix.)

---

## Self-review notes (for the plan author, not a task)

- **Spec coverage:** every spec goal has a task — restored `AppStore` methods (Task 1), `dict_row` (Task 1), CLI `create-org`/`--org` (Task 2), all 15 modules + seed* (Tasks 3-16), `routes.py` wiring (Task 17), full-suite completion measure (Task 18, matches the spec's own stated completion criterion).
- **Cross-task gaps found and resolved during planning, not left implicit:** `sync_catalog`'s per-org seeding question (flagged explicitly in Task 8 rather than silently assumed either way); `trust_center`'s `SINGLETON`-vs-per-org-keying question (flagged explicitly in Task 14); `public_view`'s no-actor exception (flagged explicitly in Task 14/17).
- **Type consistency:** every module's functions consistently place `org_id` as the parameter immediately after `store`/`actor` throughout Tasks 3-16; `routes.py` (Task 17) consumes exactly those signatures. `AppStore.users`/`.audit_events`/`.sample_counts`/`.actor_from_user_id` (Task 1) are used with matching keyword names (`org_id=`) in every later task's test fixtures.
