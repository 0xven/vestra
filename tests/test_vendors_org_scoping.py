import unittest

from src.appstore import vendors as api
from src.appstore.admin import bootstrap_admin
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_dsn

# ponytail: seeder.seed() runs through seed_risk -> vulnerabilities.py, which
# still uses store.write()'s old positional signature (Task 16's territory,
# not yet ported). Every prior module's tests hit this same blocker, so this
# module's fixture builds its own minimal per-org admin via bootstrap_admin
# instead of the full seed pipeline.


class VendorsTestCase(unittest.TestCase):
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
        admin_a = bootstrap_admin(self.store, "Venkatesh A", "venkatesh-a@example.com", "hunter2fooBar!", org_id=self.org_a)
        admin_b = bootstrap_admin(self.store, "Venkatesh B", "venkatesh-b@example.com", "hunter2fooBar!", org_id=self.org_b)
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id=admin_a["id"])
        self.admin_b_id = admin_b["id"]

    def test_vendors_are_isolated_per_org(self):
        api.create_vendor(self.store, self.admin_a, self.org_a, {"name": "Acme Cloud Provider"})
        vendors_a = api.list_vendors(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id=self.admin_b_id)
        vendors_b = api.list_vendors(self.store, admin_b, self.org_b)
        self.assertEqual(len(vendors_a), 1)
        self.assertEqual(len(vendors_b), 0)

    def test_full_lifecycle_and_findings_scoped(self):
        vendor = api.create_vendor(self.store, self.admin_a, self.org_a, {"name": "Acme Cloud", "criticality": "low"})
        api.activate(self.store, self.admin_a, self.org_a, vendor["id"])
        api.start_offboarding(self.store, self.admin_a, self.org_a, vendor["id"])
        result = api.add_finding(self.store, self.admin_a, self.org_a, vendor["id"], {"title": "Open item", "severity": "high"})
        self.assertEqual(result["finding_open"], 1)
        fetched = api.get_vendor(self.store, self.admin_a, self.org_a, vendor["id"])
        finding_id = fetched["findings"][0]["id"]
        api.decide_finding(self.store, self.admin_a, self.org_a, finding_id, "remediated")
        terminated = api.terminate(self.store, self.admin_a, self.org_a, vendor["id"])
        self.assertEqual(terminated["status"], "terminated")


if __name__ == "__main__":
    unittest.main()
