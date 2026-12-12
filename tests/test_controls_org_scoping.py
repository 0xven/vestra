import unittest

from src.appstore import controls as api
from src.appstore import seed_compliance
from src.appstore.errors import NotFoundError
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import migrated_database, test_dsn


class ControlsTestCase(unittest.TestCase):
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
                # seed()'s sample users share a global-PK, literal user id
                # ("venkatesh", ...) across orgs (a pre-existing limitation, not
                # this task's to fix), so a second seed() call in one test would
                # collide -- build each org's admin directly instead, per the
                # pattern established in Tasks 5-7.
                # sync_catalog's frameworks row hardcodes owner_user_id='venkatesh';
                # that FK isn't org-scoped either, so one global row satisfies it.
                now = utc_now()
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at) VALUES "
                    "('venkatesh', %s, 'Venkatesh', 've@example.test', 'admin', 1, %s), "
                    "('venkatesh-a', %s, 'Venkatesh A', 've-a@example.test', 'admin', 1, %s), "
                    "('venkatesh-b', %s, 'Venkatesh B', 've-b@example.test', 'admin', 1, %s)",
                    (self.org_a, now, self.org_a, now, self.org_b, now),
                )
            connection.commit()
        # sync_catalog needs org_id (see task-8 investigation): the catalog
        # content is global but controls/frameworks rows are per-org.
        seed_compliance.sync_catalogs(self.store, utc_now(), self.org_a)
        seed_compliance.sync_catalogs(self.store, utc_now(), self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh-a")
        self.admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="venkatesh-b")

    def test_control_implementation_status_is_independent_per_org(self):
        controls_a = api.list_controls(self.store, self.admin_a, self.org_a)
        controls_b = api.list_controls(self.store, self.admin_b, self.org_b)
        self.assertGreater(len(controls_a), 0)
        self.assertEqual(len(controls_a), len(controls_b))

        # Same catalog control (matched by code), independent row/id per org.
        first_a = controls_a[0]
        first_b = next(item for item in controls_b if item["code"] == first_a["code"])
        self.assertNotEqual(first_a["id"], first_b["id"])

        api.update_control(self.store, self.admin_a, self.org_a, first_a["id"], {"owner_user_id": "venkatesh-a"})

        control_b = api.get_control(self.store, self.admin_b, self.org_b, first_b["id"])
        self.assertIsNone(control_b.get("owner_user_id"))

        control_a = api.get_control(self.store, self.admin_a, self.org_a, first_a["id"])
        self.assertEqual(control_a.get("owner_user_id"), "venkatesh-a")

        # Cross-org access must fail, not leak the other org's row.
        with self.assertRaises(NotFoundError):
            api.get_control(self.store, self.admin_b, self.org_b, first_a["id"])


if __name__ == "__main__":
    unittest.main()
