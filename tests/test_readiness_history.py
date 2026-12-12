import io
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import psycopg

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import controls as control_api
from src.appstore import cli
from src.appstore import readiness_history as api
from src.appstore import seed as seeder
from src.appstore.errors import PermissionError_, ValidationError
from src.appstore.seed_compliance import sync_catalogs
from src.appstore.store import AppStore, utc_now
from src.runner import registered_modules, run_checks
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class ReadinessHistoryTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner = AppStore(test_dsn())
        cls.owner.migrate()
        with cls.owner.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
            cls.other = str(connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.owner, org_id=cls.org)
        # Seeded records are sample data, which proves nothing. Treat the seeded documents as the
        # org's own, in force records so some controls read ready and the history has a figure to keep.
        with cls.owner.read(org_id=None) as connection:
            connection.execute(
                "UPDATE documents SET origin = 'user', expires_at = NULL WHERE org_id = %s AND status = 'current'",
                (cls.org,),
            )
            connection.commit()
        sync_catalogs(cls.owner, utc_now(), org_id=cls.other)
        # Everything under test runs as the runtime role, so RLS is enforced.
        cls.store = AppStore(test_app_dsn())
        # The seed's own implemented marking was refused while its documents were sample data, so
        # mark the controls that now have real proof implemented.
        admin = cls.store.actor_from_user_id(cls.org, "venkatesh")
        with cls.store.read(org_id=cls.org) as connection:
            linked = [row["control_id"] for row in connection.execute(
                "SELECT DISTINCT control_id FROM control_documents WHERE org_id = %s", (cls.org,)).fetchall()]
        for control_id in linked:
            control_api.update_control(cls.store, admin, cls.org, control_id, {"implementation_status": "implemented"})
        cls.router = build_router()

    def setUp(self):
        with self.owner.read(org_id=None) as connection:
            connection.execute("DELETE FROM readiness_snapshots")
            connection.commit()
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")

    def call(self, method, path, actor, query=None):
        handler, params = self.router.resolve(method, path)
        request = Request(
            method, path, params, query or {}, {}, actor, self.store,
            {"registered": registered_modules(), "config": {}},
        )
        return handler(request)

    def live_readiness(self):
        """What the Dashboard and Frameworks pages show: `GET /api/v1/frameworks`."""
        _status, payload = self.call("GET", "/api/v1/frameworks", self.admin)
        return {api.framework_key(item["id"]): item for item in payload["frameworks"]}

    @staticmethod
    def today():
        return datetime.now(timezone.utc).date()

    def test_record_stores_exactly_the_readiness_the_frameworks_route_reports(self):
        # A demo run is deterministic fiction, so it must not move the figure.
        before = self.live_readiness()
        run_checks({"checks": {}}, self.store, self.org, trigger="demo", demo=True)
        live = self.live_readiness()
        self.assertEqual(
            {key: item["readiness_percent"] for key, item in live.items()},
            {key: item["readiness_percent"] for key, item in before.items()},
        )
        rows = {row["framework_id"]: row for row in api.record(self.store, self.org, "scheduled")}

        self.assertEqual(set(rows), set(live))
        self.assertGreater(rows["pci-dss-4"]["passing"], 0, "the seeded org should have ready PCI controls")
        for key, framework in live.items():
            self.assertEqual(rows[key]["percent"], framework["readiness_percent"], key)
            self.assertEqual(rows[key]["passing"], framework["control_ready"], key)
            self.assertEqual(rows[key]["total"], framework["control_applicable"], key)

        _status, payload = self.call(
            "GET", "/api/v1/readiness-history", self.admin, {"framework": ["pci-dss-4"]},
        )
        latest = payload["history"][-1]
        self.assertEqual(latest["date"], self.today().isoformat())
        self.assertEqual(latest["percent"], live["pci-dss-4"]["readiness_percent"])
        self.assertEqual(set(latest), {"date", "percent", "passing", "total", "trigger"})

    def test_recording_the_same_day_again_updates_that_row(self):
        api.record(self.store, self.org, "scheduled")
        derived = api.history(self.store, self.org, "pci-dss-4")[0]
        with self.owner.read(org_id=None) as connection:
            connection.execute(
                "UPDATE readiness_snapshots SET percent = 99, passing = 0, total = 0 "
                "WHERE org_id = %s AND framework_id = 'pci-dss-4'", (self.org,),
            )
            connection.commit()

        api.record(self.store, self.org, "check_run")
        rows = api.history(self.store, self.org, "pci-dss-4")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["trigger"], "check_run")
        self.assertEqual(
            (rows[0]["percent"], rows[0]["passing"], rows[0]["total"]),
            (derived["percent"], derived["passing"], derived["total"]),
        )
        with self.store.read(org_id=self.org) as connection:
            count = connection.execute(
                "SELECT count(*) AS n FROM readiness_snapshots WHERE org_id = %s AND taken_on = %s",
                (self.org, self.today()),
            ).fetchone()["n"]
        self.assertEqual(count, len(self.live_readiness()))

    def test_history_is_oldest_first_and_bounded_by_the_window(self):
        today = self.today()
        for offset in (0, 40, 3, 29, 30):
            api.record(self.store, self.org, "scheduled", today=today - timedelta(days=offset))

        dates = [row["date"] for row in api.history(self.store, self.org, "pci-dss-4")]
        self.assertEqual(dates, [(today - timedelta(days=offset)).isoformat() for offset in (29, 3, 0)])
        self.assertEqual([row["date"] for row in api.history(self.store, self.org, "pci-dss-4", days=1)],
                         [today.isoformat()])
        self.assertEqual(len(api.history(self.store, self.org, "pci-dss-4", days=45)), 5)
        # The org-namespaced row id names the same framework.
        self.assertEqual(api.history(self.store, self.org, "pci-dss-4::%s" % self.org), api.history(self.store, self.org, "pci-dss-4"))
        self.assertEqual(api.history(self.store, self.org, "made-up"), [])

        _status, payload = self.call(
            "GET", "/api/v1/readiness-history", self.admin, {"framework": ["soc2"], "days": ["7"]},
        )
        self.assertEqual([row["date"] for row in payload["history"]],
                         [(today - timedelta(days=offset)).isoformat() for offset in (3, 0)])

    def test_a_check_run_records_a_snapshot_and_says_which_kind(self):
        outcome = run_checks({"checks": {}}, self.store, self.org, trigger="demo", demo=True)
        self.assertFalse(outcome["has_errors"])
        rows = api.history(self.store, self.org, "pci-dss-4")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["trigger"], "demo_check_run")
        self.assertEqual(rows[0]["percent"], self.live_readiness()["pci-dss-4"]["readiness_percent"])

        # A run that is not a demo is recorded as one, over the same day's row.
        run_checks({"checks": {}}, self.store, self.org, trigger="manual")
        rows = api.history(self.store, self.org, "pci-dss-4")
        self.assertEqual([row["trigger"] for row in rows], ["check_run"])

    def test_a_snapshot_that_fails_never_fails_the_run(self):
        stderr = io.StringIO()
        with patch("src.runner.readiness_history.record", side_effect=RuntimeError("history table unavailable")):
            with redirect_stderr(stderr):
                outcome = run_checks({"checks": {}}, self.store, self.org, trigger="demo", demo=True)
        self.assertFalse(outcome["has_errors"])
        self.assertTrue(outcome["results"])
        self.assertIn("readiness snapshot not recorded", stderr.getvalue())
        self.assertEqual(api.history(self.store, self.org, "pci-dss-4"), [])
        with self.store.read(org_id=self.org) as connection:
            status = connection.execute(
                "SELECT status FROM check_runs WHERE org_id = %s AND id = %s", (self.org, outcome["run"]["id"]),
            ).fetchone()["status"]
        self.assertEqual(status, "completed")

    def test_each_org_sees_only_its_own_history(self):
        api.record(self.store, self.org, "scheduled")
        self.assertTrue(api.history(self.store, self.org, "pci-dss-4"))
        self.assertEqual(api.history(self.store, self.other, "pci-dss-4"), [])

        # As the app role, RLS hides the other org's rows even with no WHERE clause.
        with self.store.read(org_id=self.other) as connection:
            self.assertEqual(connection.execute("SELECT count(*) AS n FROM readiness_snapshots").fetchone()["n"], 0)
        with self.store.read(org_id=None) as connection:
            self.assertEqual(connection.execute("SELECT count(*) AS n FROM readiness_snapshots").fetchone()["n"], 0)
        with self.store.read(org_id=self.org) as connection:
            self.assertGreater(connection.execute("SELECT count(*) AS n FROM readiness_snapshots").fetchone()["n"], 0)

        # And it refuses a row written into one org from another org's context.
        with self.store.read(org_id=self.other) as connection:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "INSERT INTO readiness_snapshots "
                    "(org_id, framework_id, taken_on, passing, total, percent, recorded_at, trigger) "
                    "VALUES (%s, 'pci-dss-4', %s, 1, 1, 100, %s, 'scheduled')",
                    (self.org, self.today() - timedelta(days=1), utc_now()),
                )

        # The other org's own snapshot records its own readiness, not this org's.
        rows = {row["framework_id"]: row for row in api.record(self.store, self.other, "scheduled")}
        self.assertEqual(rows["pci-dss-4"]["passing"], 0)
        self.assertNotEqual(
            api.history(self.store, self.other, "pci-dss-4")[0]["passing"],
            api.history(self.store, self.org, "pci-dss-4")[0]["passing"],
        )

    def test_the_route_reads_only_and_needs_framework_access(self):
        api.record(self.store, self.org, "scheduled")
        with self.owner.read(org_id=None) as connection:
            before = connection.execute(
                "SELECT (SELECT count(*) FROM audit_events) AS audit, (SELECT count(*) FROM readiness_snapshots) AS rows"
            ).fetchone()
        self.call("GET", "/api/v1/readiness-history", self.admin, {"framework": ["pci-dss-4"]})
        with self.owner.read(org_id=None) as connection:
            after = connection.execute(
                "SELECT (SELECT count(*) FROM audit_events) AS audit, (SELECT count(*) FROM readiness_snapshots) AS rows"
            ).fetchone()
        self.assertEqual(before, after)

        # Readiness is framework data: an employee, who cannot read frameworks, cannot read its history.
        employee = self.store.actor_from_user_id(self.org, "dana-reed")
        with self.assertRaises(PermissionError_):
            self.call("GET", "/api/v1/readiness-history", employee, {"framework": ["pci-dss-4"]})

        for query in ({}, {"framework": ["pci-dss-4"], "days": ["0"]}, {"framework": ["pci-dss-4"], "days": ["x"]},
                      {"framework": ["pci-dss-4"], "days": ["367"]}):
            with self.assertRaises(ValidationError):
                self.call("GET", "/api/v1/readiness-history", self.admin, query)

    def test_the_cli_records_a_scheduled_snapshot(self):
        with patch("src.appstore.cli.build_store", return_value=self.store), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["snapshot-readiness"]), 2)
            with patch("sys.stdout", new_callable=io.StringIO) as stdout:
                self.assertEqual(cli.main(["snapshot-readiness", "--org", self.org]), 0)
        self.assertIn('"recorded"', stdout.getvalue())
        self.assertEqual([row["trigger"] for row in api.history(self.store, self.org, "pci-dss-4")], ["scheduled"])

    def test_an_unknown_trigger_is_refused(self):
        with self.assertRaises(ValueError):
            api.record(self.store, self.org, "manual")


if __name__ == "__main__":
    unittest.main()
