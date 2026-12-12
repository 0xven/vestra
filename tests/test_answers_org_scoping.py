import unittest

from src.appstore import answers as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_dsn


class AnswersTestCase(unittest.TestCase):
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

    def test_answers_are_isolated_per_org(self):
        before_a = len(api.list_answers(self.store, self.admin_a, self.org_a))
        api.create_answer(
            self.store, self.admin_a, self.org_a,
            {"question": "Do you encrypt data at rest?", "answer": "Yes, AES-256."},
        )
        answers_a = api.list_answers(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="admin-b")
        answers_b = api.list_answers(self.store, admin_b, self.org_b)
        self.assertEqual(len(answers_a), before_a + 1)
        self.assertEqual(len(answers_b), 0)


if __name__ == "__main__":
    unittest.main()
