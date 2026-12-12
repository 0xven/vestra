import unittest

from src.api.routes import build_monitoring_view
from src.api.router import Request
from src.appstore import evidence
from src.appstore.store import Actor, AppStore
from src.checks.base import CheckResult
from tests.pg_helper import migrated_database, test_dsn


class BuildMonitoringViewOrgScopingTests(unittest.TestCase):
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

    def test_the_monitoring_view_only_ever_shows_the_requesting_orgs_evidence(self):
        actor = Actor.system()
        run_a = evidence.start_run(self.store, actor, self.org_a, "manual", 1)
        evidence.record_result(
            self.store, actor, self.org_a,
            run_a, CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z"), 24, 48,
        )

        request = Request(
            "GET", "/api/v1/frameworks", {}, {}, {},
            Actor(None, "System", "admin", org_id=self.org_a), self.store, {},
        )
        view_for_a = build_monitoring_view(request)
        self.assertIn("8.4.2", view_for_a)

        request_b = Request(
            "GET", "/api/v1/frameworks", {}, {}, {},
            Actor(None, "System", "admin", org_id=self.org_b), self.store, {},
        )
        view_for_b = build_monitoring_view(request_b)
        self.assertNotIn("8.4.2", view_for_b)


if __name__ == "__main__":
    unittest.main()
