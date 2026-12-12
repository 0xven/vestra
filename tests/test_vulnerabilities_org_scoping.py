import unittest

from src.appstore import vulnerabilities as api
from src.appstore import seed as seeder
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import migrated_database, test_dsn


class VulnerabilitiesTestCase(unittest.TestCase):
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
        # users.id is a global (non-org-scoped) PK, so a second full seeder.seed()
        # call for org B would collide on "venkatesh". Build org B's admin directly.
        with self.store.write(self.admin_a, "test.setup", "user", "org-b-admin", org_id=self.org_b) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
                "VALUES ('org-b-admin', %s, 'Org B Admin', 'org-b-admin@example.com', 'admin', '', 1, 'sample', %s)",
                (self.org_b, utc_now()),
            )

    def test_findings_are_isolated_per_org(self):
        api.create_finding(self.store, self.admin_a, self.org_a, {"title": "Test finding", "identifier": "CVE-2026-0001", "severity": "high", "asset": "web-app"})
        findings_a = api.list_findings(self.store, self.admin_a, self.org_a)
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="org-b-admin")
        findings_b = api.list_findings(self.store, admin_b, self.org_b)
        # seed() sample findings for org A are included; org B never seeded any.
        self.assertIn("CVE-2026-0001", {item["identifier"] for item in findings_a})
        self.assertEqual(len(findings_b), 0)


if __name__ == "__main__":
    unittest.main()
