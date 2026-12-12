import unittest

from src.appstore.store import Actor, AppStore
from tests.pg_helper import migrated_database, test_dsn


class TestAppStoreHelpers(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                    "VALUES ('u1', %s, 'Alice', 'alice@a.com', 'admin', 1, 'user', '2026-01-01T00:00:00Z')",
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
