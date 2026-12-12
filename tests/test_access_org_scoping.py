import unittest

from src.appstore import access as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_dsn


class AccessTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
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
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        with self.store.write(
            self.admin_a, "test.seed_org_b_admin", "user", "admin-b", org_id=self.org_b,
            summary="Test fixture: distinct org B admin",
        ) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES (%s, %s, %s, %s, %s, 1, 'sample', %s)",
                ("admin-b", self.org_b, "Org B Admin", "admin-b@example.test", "admin", now),
            )

    def test_create_request_is_scoped_to_its_org(self):
        before_a = len(api.list_requests(self.store, self.admin_a, self.org_a))
        api.create_request(
            self.store, self.admin_a, self.org_a,
            {"requester_name": "Requester", "email": "requester@a.com", "resource": "AWS console"},
        )
        requests_a = api.list_requests(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="admin-b")
        requests_b = api.list_requests(self.store, admin_b, self.org_b)
        self.assertEqual(len(requests_a), before_a + 1)
        self.assertEqual(len(requests_b), 0)

    def test_get_request_does_not_leak_across_orgs(self):
        created = api.create_request(
            self.store, self.admin_a, self.org_a,
            {"requester_name": "Requester", "email": "requester@a.com", "resource": "AWS console"},
        )
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="admin-b")
        with self.assertRaises(Exception):
            api.get_request(self.store, admin_b, self.org_b, created["id"])

    def test_approve_is_scoped_to_its_org(self):
        created = api.create_request(
            self.store, self.admin_a, self.org_a,
            {"requester_name": "Requester", "email": "requester@a.com", "resource": "AWS console"},
        )
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="admin-b")
        with self.assertRaises(Exception):
            api.approve(self.store, admin_b, self.org_b, created["id"])
        approved = api.approve(self.store, self.admin_a, self.org_a, created["id"])
        self.assertEqual(approved["status"], "approved")


if __name__ == "__main__":
    unittest.main()
