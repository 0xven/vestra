"""Regression guard for the spec's core promise: even if an app-layer org_id
filter is accidentally dropped from a query, Row-Level Security still
prevents one org's data from leaking into another's read.

The brief's own sample fixture builds `self.store` from `test_dsn()` (the
`nullexpert` superuser). `nullexpert` has `BYPASSRLS` (confirmed in Task 8's report,
and reproduced here first: both assertions below failed under a
superuser-backed store, since RLS never applies to it regardless of policy
correctness). Following `tests/test_auth_tenancy.py`'s established pattern
instead: `test_dsn()` (superuser) is used only to migrate and create the two
orgs, and `self.store` - the store every actual read/write in this test goes
through - is authenticated as the non-superuser `nullexpert_app` role via
`test_app_dsn()`, so this test exercises real RLS enforcement rather than a
superuser bypass that would pass even with a broken policy.
"""

import unittest

import psycopg.errors

from src.appstore.store import Actor, AppStore
from tests import pg_helper


class TestOrgIsolation(unittest.TestCase):
    def setUp(self):
        self.super_dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.super_dsn)
        AppStore(self.super_dsn).migrate()
        self.store = AppStore(pg_helper.test_app_dsn())
        with AppStore(self.super_dsn).read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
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
                rows = [row["id"] for row in cur.fetchall()]
        self.assertEqual(rows, ["p-a"])

    def test_cross_org_write_is_rejected(self):
        actor = Actor(None, "System", "admin", org_id=self.org_a)
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.store.write(actor, "create", "user", "u-cross", org_id=self.org_a) as connection:
                connection.execute(
                    "INSERT INTO users (id, org_id, name, email, role, created_at) "
                    "VALUES ('u-cross', %s, 'Cross', 'cross@b.com', 'admin', '2026-01-01T00:00:00Z')",
                    (self.org_b,),
                )
                connection.commit()


if __name__ == "__main__":
    unittest.main()
