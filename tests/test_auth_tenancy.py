import unittest

import psycopg

from src.appstore import auth as auth_api
from src.appstore.store import AppStore
from tests import pg_helper


class TestAuthTenancy(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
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


class TestAuthTenancyUnderRealRLS(unittest.TestCase):
    """Regression test for KLR-075: login/resolve/revoke must work when the
    app connects as the non-superuser `nullexpert_app` role, which is subject to
    Row-Level Security (unlike the `nullexpert` superuser used by every other
    test in this module). Seeding still uses the superuser DSN; only the
    auth calls under test go through the nullexpert_app-authenticated store.
    """

    def setUp(self):
        self.super_dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.super_dsn)
        AppStore(self.super_dsn).migrate()
        with psycopg.connect(self.super_dsn, autocommit=True) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()[0])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()[0])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, password_hash, created_at) "
                    "VALUES ('u1', %s, 'Alice', 'alice@a.com', 'admin', 1, %s, '2026-01-01T00:00:00Z')",
                    (self.org_a, auth_api.hash_password("correct horse battery")),
                )
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, password_hash, created_at) "
                    "VALUES ('u2', %s, 'Bob', 'bob@b.com', 'admin', 1, %s, '2026-01-01T00:00:00Z')",
                    (self.org_b, auth_api.hash_password("correct horse battery")),
                )
        self.app_store = AppStore(pg_helper.test_app_dsn())

    def test_login_resolve_revoke_work_under_nullexpert_app(self):
        actor, token, org_id = auth_api.login_with_password(
            self.app_store, "alice@a.com", "correct horse battery", "pytest"
        )
        self.assertEqual(org_id, self.org_a)

        resolved = auth_api.resolve_session(self.app_store, token)
        self.assertIsNotNone(resolved)
        _resolved_actor, resolved_org_id = resolved
        self.assertEqual(resolved_org_id, self.org_a)

        auth_api.revoke_session(self.app_store, token)

        # Superuser bypasses RLS, so it can confirm the row is truly gone
        # rather than merely invisible under some org context.
        with psycopg.connect(self.super_dsn, autocommit=True) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT id FROM sessions")
                self.assertEqual(cur.fetchall(), [])

    def test_login_lookup_policy_does_not_leak_other_orgs(self):
        """Once org context IS set (via a later read(org_id=...) call), the
        additive login-lookup policy must not widen visibility beyond the
        original tenant_isolation policy - org B's users stay invisible
        while context is org A.
        """
        with self.app_store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT id FROM users WHERE org_id = %s", (self.org_b,))
                self.assertEqual(cur.fetchall(), [])


if __name__ == "__main__":
    unittest.main()
