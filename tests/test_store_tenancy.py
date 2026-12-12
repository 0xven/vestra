import unittest

from src.appstore.store import Actor, AppStore
from tests import pg_helper


class TestStoreTenancy(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.dsn)
        seed_store = AppStore(self.dsn)
        seed_store.migrate()
        self.store = AppStore(pg_helper.test_app_dsn())
        with seed_store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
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
        self.assertEqual(rows, [{"action": "create", "entity_id": "u1"}])


if __name__ == "__main__":
    unittest.main()
