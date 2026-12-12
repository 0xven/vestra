"""Multi-check evidence foundation (SOC 2 spec D3), over small fixture catalogs.

Nothing here reads the shipped catalogs, so it does not depend on how they map
controls to check modules.
"""

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from src.appstore import controls as control_api
from src.appstore import evidence
from src.appstore.store import AppStore
from src.catalog import aggregate_dashboard, load_catalog
from src.checks.base import CheckResult
from src.runner import build_schedule, run_checks
from tests.pg_helper import migrated_database, test_dsn

MOD_A = "entra_mfa_coverage"
MOD_B = "entra_conditional_access"
DECLARED = "planned_only_module"


def control(control_id, **extra):
    return {"control_id": control_id, "summary": "s", "status": "automatable", "notes": "", **extra}


def catalog(*controls):
    return {"requirement_families": [{"id": "req_F", "title": "F", "phase": "p", "controls": list(controls)}]}


def write_catalog(directory, name, *controls):
    path = Path(directory) / name
    path.write_text(json.dumps(catalog(*controls)), encoding="utf-8")
    return str(path)


def snapshot(status="pass", hours_ago=1, stale_after=48, module=MOD_A):
    checked = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return {
        "check_module": module,
        "status": status,
        "checked_at": checked.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "stale_after_hours": stale_after,
        "summary": "sum",
        "error": None,
        "evidence_sha256": "abc",
    }


class LoaderTests(unittest.TestCase):
    def load(self, *controls):
        with tempfile.TemporaryDirectory() as directory:
            return load_catalog(write_catalog(directory, "c.json", *controls))

    def first(self, payload):
        return payload["requirement_families"][0]["controls"][0]

    def test_check_modules_array_is_kept_and_first_is_check_module(self):
        loaded = self.first(self.load(control("X1", check_modules=[MOD_A, MOD_B])))
        self.assertEqual(loaded["check_modules"], [MOD_A, MOD_B])
        self.assertEqual(loaded["check_module"], MOD_A)

    def test_legacy_single_key_is_normalized_to_a_list(self):
        loaded = self.first(self.load(control("X1", check_module=MOD_A)))
        self.assertEqual(loaded["check_modules"], [MOD_A])
        self.assertEqual(loaded["check_module"], MOD_A)

    def test_legacy_null_means_no_modules(self):
        loaded = self.first(self.load(control("X1", check_module=None)))
        self.assertEqual(loaded["check_modules"], [])
        self.assertIsNone(loaded["check_module"])

    def test_a_control_with_both_keys_is_refused(self):
        with self.assertRaisesRegex(ValueError, "both check_module and check_modules"):
            self.load(control("X1", check_module=MOD_A, check_modules=[MOD_A]))

    def test_duplicate_modules_are_refused(self):
        with self.assertRaises(ValueError):
            self.load(control("X1", check_modules=[MOD_A, MOD_A]))


class CombinedStateTests(unittest.TestCase):
    def state(self, modules, latest, registered=(MOD_A, MOD_B)):
        cat = catalog(control("X1", check_modules=modules))
        data = aggregate_dashboard(cat, {"X1": latest}, registered)
        return data["controls"][0] if "controls" in data else self._find(data)

    def _find(self, data):
        return data["families"][0]["controls"][0]

    def test_worst_state_wins_in_order(self):
        order = [
            ("fail", snapshot("pass"), snapshot("fail", module=MOD_B), "fail"),
            ("check_failed", snapshot("pass"), snapshot("check_failed", module=MOD_B), "check_failed"),
            ("stale", snapshot("pass"), snapshot("pass", hours_ago=100, module=MOD_B), "stale"),
        ]
        for name, a, b, expected in order:
            with self.subTest(name):
                got = self.state([MOD_A, MOD_B], {MOD_A: a, MOD_B: b})
                self.assertEqual(got["state"], expected)
        # fail outranks check_failed and stale
        got = self.state([MOD_A, MOD_B], {MOD_A: snapshot("check_failed"), MOD_B: snapshot("fail", module=MOD_B)})
        self.assertEqual(got["state"], "fail")
        got = self.state([MOD_A, MOD_B], {MOD_A: snapshot("pass", hours_ago=100), MOD_B: snapshot("check_failed", module=MOD_B)})
        self.assertEqual(got["state"], "check_failed")

    def test_a_module_with_no_result_keeps_the_control_from_passing(self):
        got = self.state([MOD_A, MOD_B], {MOD_A: snapshot("pass")})
        self.assertEqual(got["state"], "not_monitored")
        self.assertEqual([c["module"] for c in got["checks"]], [MOD_A, MOD_B])

    def test_all_fresh_passes_is_pass(self):
        got = self.state([MOD_A, MOD_B], {MOD_A: snapshot("pass"), MOD_B: snapshot("pass", module=MOD_B)})
        self.assertEqual(got["state"], "pass")
        self.assertEqual(got["check_module"], MOD_A)
        self.assertEqual(got["check_modules"], [MOD_A, MOD_B])

    def test_declared_only_module_never_affects_state(self):
        got = self.state([MOD_A, DECLARED], {MOD_A: snapshot("pass")})
        self.assertEqual(got["state"], "pass")
        entry = [c for c in got["checks"] if c["module"] == DECLARED][0]
        self.assertFalse(entry["registered"])
        self.assertEqual(entry["state"], "not_monitored")

    def test_only_declared_modules_reads_not_monitored(self):
        self.assertEqual(self.state([DECLARED], {})["state"], "not_monitored")

    def test_demo_result_never_passes(self):
        demo = dict(snapshot("pass"), is_demo=True)
        got = self.state([MOD_A], {MOD_A: demo})
        self.assertEqual(got["state"], "not_monitored")
        self.assertTrue(got["checks"][0]["demo"])

    def test_demo_on_one_module_blocks_pass(self):
        demo = dict(snapshot("pass", module=MOD_B), is_demo=True)
        got = self.state([MOD_A, MOD_B], {MOD_A: snapshot("pass"), MOD_B: demo})
        self.assertNotEqual(got["state"], "pass")

    def test_stored_control_monitoring_state_worst_first_and_checks(self):
        row = {"id": "i", "code": "X1", "check_modules": [MOD_A, MOD_B, DECLARED], "check_module": MOD_A}
        registered = [MOD_A, MOD_B]
        good = {"status": "pass", "is_stale": False, "summary": "ok", "checked_at": "t"}
        bad = {"status": "fail", "is_stale": False}
        self.assertEqual(
            control_api._monitoring_state(row, {"X1": {MOD_A: good, MOD_B: good}}, registered), "passing")
        self.assertEqual(
            control_api._monitoring_state(row, {"X1": {MOD_A: good, MOD_B: bad}}, registered), "failing")
        self.assertEqual(
            control_api._monitoring_state(row, {"X1": {MOD_A: good}}, registered), "awaiting_first_run")
        demo = dict(good, is_demo=True)
        self.assertNotEqual(
            control_api._monitoring_state(row, {"X1": {MOD_A: good, MOD_B: demo}}, registered), "passing")
        checks = control_api.monitoring_checks(row, {"X1": {MOD_A: good}}, registered)
        self.assertEqual([c["module"] for c in checks], [MOD_A, MOD_B, DECLARED])
        self.assertEqual(checks[2]["state"], "declared_only")
        self.assertFalse(checks[2]["registered"])


class ScheduleAndFanOutTests(unittest.TestCase):
    def test_schedule_lists_each_registered_module_once_with_every_target(self):
        cats = [("fx", catalog(
            control("X1", check_modules=[MOD_A]),
            control("X2", check_modules=[MOD_A, MOD_B, DECLARED]),
        ))]
        schedule = build_schedule(cats, registered=[MOD_A, MOD_B])
        self.assertEqual([t.control_id for t in schedule[MOD_A]], ["X1", "X2"])
        self.assertEqual([t.control_id for t in schedule[MOD_B]], ["X2"])
        self.assertNotIn(DECLARED, schedule)


class RunnerFanOutTests(unittest.TestCase):
    def setUp(self):
        migrated_database(test_dsn())
        self.store = AppStore(test_dsn())
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            self.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            connection.commit()

    def run_fixture(self, calls, status="pass", trigger="manual"):
        def fake(_client):
            calls.append(1)
            return CheckResult("HARDCODED", MOD_A, status, "2026-01-01T00:00:00Z",
                               {"k": 1}, error="boom" if status == "check_failed" else None, summary="s")

        with tempfile.TemporaryDirectory() as directory:
            path = write_catalog(
                directory, "fixture.json",
                control("X1", check_modules=[MOD_A]),
                control("X2", check_modules=[MOD_A, DECLARED]),
            )
            with patch("src.runner.CHECK_REGISTRY", {MOD_A: fake}):
                return run_checks({"checks": {}}, self.store, self.org, catalog_paths=[path],
                                  trigger=trigger, client_overrides={"entra": object()},
                                  demo=trigger == "demo")

    def test_one_module_two_controls_runs_once_and_records_two_snapshots(self):
        calls = []
        outcome = self.run_fixture(calls)
        self.assertEqual(len(calls), 1)
        self.assertEqual(sorted(r["control_id"] for r in outcome["results"]), ["X1", "X2"])
        self.assertEqual(evidence.evidence_count(self.store, self.org), 2)
        view = evidence.monitoring_view(self.store, self.org)
        self.assertEqual(set(view), {"X1", "X2"})
        self.assertEqual(view["X2"][MOD_A]["check_module"], MOD_A)
        self.assertNotIn("HARDCODED", view)

    def test_demo_run_is_never_in_the_counted_view(self):
        self.run_fixture([], trigger="demo")
        self.assertEqual(evidence.monitoring_view(self.store, self.org), {})
        shown = evidence.display_view(self.store, self.org)
        self.assertTrue(shown["X1"][MOD_A]["is_demo"])

    def test_failed_module_records_check_failed_for_every_target(self):
        outcome = self.run_fixture([], status="check_failed")
        self.assertTrue(outcome["has_errors"])
        self.assertEqual(len(outcome["results"]), 2)


if __name__ == "__main__":
    unittest.main()
