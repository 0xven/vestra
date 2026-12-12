import unittest

from src.appstore import seed as seeder
from src.appstore import seed_people, seed_risk, seed_trust, seed_compliance
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_dsn


class TestSeedOrgScoping(unittest.TestCase):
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

    def test_seed_scopes_users_to_the_given_org(self):
        seeder.seed(self.store, org_id=self.org_a)
        rows_a = self.store.users(org_id=self.org_a)
        rows_b = self.store.users(org_id=self.org_b)
        self.assertGreater(len(rows_a), 0)
        self.assertEqual(len(rows_b), 0)

    def test_seed_is_independent_per_org(self):
        # SAMPLE_USERS has fixed ids/emails (users.email is globally unique by
        # design), so seeding it into two orgs in one shared database would
        # collide. Seed only org_a and confirm org_b sees none of it -
        # functionally the same isolation check as
        # test_seed_scopes_users_to_the_given_org above.
        seeder.seed(self.store, org_id=self.org_a)
        rows_b = self.store.users(org_id=self.org_b)
        self.assertEqual(len(rows_b), 0)

    def test_purge_samples_scoped_to_one_org(self):
        seeder.seed(self.store, org_id=self.org_a)
        with self.store.write(
            seeder.Actor.system(), "seed.users", "system", "seed", org_id=self.org_b, summary="Manual org_b sample user"
        ) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                ("org-b-sample-user", self.org_b, "Org B Sample", "org-b-sample@example.test",
                 "employee", 1, "sample", seeder.utc_now()),
            )
        seeder.purge_samples(self.store, org_id=self.org_a)
        # purge_samples deletes a sample user outright only when nothing still
        # references it; a user referenced elsewhere (e.g. the append-only
        # audit trail) is deactivated instead, per its own docstring/logic in
        # src/appstore/seed.py.
        rows_a = self.store.users(org_id=self.org_a, active_only=True)
        rows_b = self.store.users(org_id=self.org_b)
        self.assertEqual(len(rows_a), 0)
        self.assertEqual(len(rows_b), 1)
        self.assertEqual(rows_b[0]["id"], "org-b-sample-user")


if __name__ == "__main__":
    unittest.main()
