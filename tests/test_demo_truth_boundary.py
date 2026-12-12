"""A demo run is deterministic fiction, so it can never be proof.

AGENTS.md's truth boundary: before a check counts for anything (a control
implemented, passing, ready, monitored), it must come from a non-demo run
(`check_runs.trigger != 'demo'`). Demo results may still be shown, labeled.
"""

import unittest

from src.appstore import controls as control_api
from src.appstore import evidence, readiness_history
from src.appstore.admin import bootstrap_admin
from src.appstore.errors import ConflictError
from src.appstore.seed_compliance import sync_catalogs
from src.appstore.store import Actor, AppStore, utc_now
from src.catalog import aggregate_dashboard, load_catalogs
from src.checks.base import CheckResult
from src.dashboard.app import DashboardState
from src.runner import registered_modules, run_checks
from tests.pg_helper import migrated_database, test_dsn

REGISTERED = registered_modules()


class TruthBoundaryCase(unittest.TestCase):
    def setUp(self):
        migrated_database(test_dsn())
        self.store = AppStore(test_dsn())
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            self.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            connection.commit()
        bootstrap_admin(self.store, "Test Admin", "admin@example.test", "a-long-test-password", self.org)
        sync_catalogs(self.store, utc_now(), org_id=self.org)
        self.admin = self.store.actor_from_user_id(self.org, "test-admin")
        self.config = {"checks": {}}

    # ------------------------------------------------------------------ helpers

    def demo_run(self):
        return run_checks(self.config, self.store, self.org, trigger="demo", demo=True)

    def passing_demo_control(self):
        """A control whose demo result is a pass, and the check module behind it."""
        outcome = self.demo_run()
        pci_codes = {
            str(control["control_id"])
            for family in load_catalogs()["pci-dss-4"]["requirement_families"]
            for control in family["controls"]
        }
        passing = [
            item for item in outcome["results"] if item["status"] == "pass" and item["control_id"] in pci_codes
        ]
        self.assertTrue(passing, "the demo clients are expected to pass at least one registered check")
        return passing[0]["control_id"], passing[0]["check_module"]

    def real_result(self, control_code, module, status="pass", trigger="manual"):
        run = evidence.start_run(self.store, Actor.system(), self.org, trigger, 1)
        evidence.record_result(
            self.store, Actor.system(), self.org, run,
            CheckResult(control_code, module, status, utc_now(), {}, summary="recorded by a test"), 24, 48,
        )
        evidence.finish_run(self.store, Actor.system(), self.org, run["id"], 1)

    def real_result_for_all_modules(self, control_code, status="pass", trigger="manual", framework="pci-dss-4"):
        for module in self.control(control_code, framework)["check_modules"]:
            if module in REGISTERED:
                self.real_result(control_code, module, status, trigger=trigger)

    def control(self, code, framework="pci-dss-4"):
        view = evidence.monitoring_view(self.store, self.org)
        for item in control_api.list_controls(self.store, self.admin, self.org, None, view, REGISTERED):
            if item["code"] == code and item["framework_id"].startswith(framework):
                return item
        self.fail("no control %s" % code)

    def update_status(self, control, status="implemented"):
        return control_api.update_control(
            self.store, self.admin, self.org, control["id"], {"implementation_status": status},
            evidence.monitoring_view(self.store, self.org), REGISTERED,
        )


class DemoRunsAreNotProofTests(TruthBoundaryCase):
    def test_a_passing_demo_run_does_not_make_a_control_implemented(self):
        code, _module = self.passing_demo_control()
        control = self.control(code)
        self.assertEqual(control["monitoring_state"], "awaiting_first_run")
        self.assertEqual(control["readiness"], "gap")
        self.assertFalse(control["can"]["mark_implemented"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            self.update_status(control)
        self.assertEqual(caught.exception.detail["monitoring_state"], "awaiting_first_run")
        self.assertEqual(self.control(code)["implementation_status"], "not_started")

    def test_a_real_passing_run_does(self):
        code = "8.4.2"
        self.demo_run()
        self.assertEqual(self.control(code)["monitoring_state"], "awaiting_first_run")
        self.real_result_for_all_modules(code, "pass")
        control = self.control(code)
        self.assertEqual(control["monitoring_state"], "passing")
        self.assertTrue(control["can"]["mark_implemented"]["allowed"])
        updated = self.update_status(control)
        self.assertEqual(updated["implementation_status"], "implemented")
        self.assertEqual(updated["readiness"], "ready")

    def test_demo_evidence_for_a_soc2_criterion_is_not_proof_either(self):
        """One demo execution records evidence for PCI 8.4.2 and SOC 2 CC6.1; neither counts."""
        self.demo_run()
        for code, framework in (("8.4.2", "pci-dss-4"), ("CC6.1", "soc2")):
            control = self.control(code, framework)
            self.assertEqual(control["monitoring_state"], "awaiting_first_run", code)
            self.assertFalse(control["can"]["mark_implemented"]["allowed"], code)
            self.assertTrue(control["checks"], code)
            self.assertFalse(any(check["demo"] for check in control["checks"]), code)
        # Real passing evidence for every registered module mapped to CC6.1 is what makes it pass.
        for module in self.control("CC6.1", "soc2")["check_modules"]:
            if module in REGISTERED:
                self.real_result("CC6.1", module, "pass")
        self.assertEqual(self.control("CC6.1", "soc2")["monitoring_state"], "passing")
        self.assertEqual(self.control("8.4.2", "pci-dss-4")["monitoring_state"], "awaiting_first_run")

    def test_a_demo_run_after_a_real_one_changes_nothing(self):
        # Real fail, then a demo pass: still failing. Real pass, then a demo fail: still passing.
        self.real_result("8.4.2", "entra_mfa_coverage", "fail")
        self.demo_run()
        self.assertEqual(self.control("8.4.2")["monitoring_state"], "failing")
        self.real_result_for_all_modules("8.4.2", "pass")
        self.assertEqual(self.control("8.4.2")["monitoring_state"], "passing")
        self.real_result("8.4.2", "entra_mfa_coverage", "fail", trigger="demo")
        self.assertEqual(self.control("8.4.2")["monitoring_state"], "passing")

    def test_a_scheduled_run_counts_like_a_manual_one(self):
        self.real_result_for_all_modules("8.4.2", "pass", trigger="scheduled")
        self.assertEqual(self.control("8.4.2")["monitoring_state"], "passing")

    def test_an_implemented_control_stays_unproven_when_only_demo_evidence_backs_it(self):
        code, _module = self.passing_demo_control()
        control = self.control(code)
        # Mark it implemented the way a pre-fix database could have it: by hand.
        with self.store.write(Actor.system(), "test.setup", "control", control["id"], org_id=self.org) as connection:
            connection.execute(
                "UPDATE controls SET implementation_status = 'implemented' WHERE id = %s AND org_id = %s",
                (control["id"], self.org),
            )
        shown = self.control(code)
        self.assertEqual(shown["readiness"], "unproven")
        self.assertNotEqual(shown["readiness"], "ready")

    def test_framework_figures_ignore_demo_runs(self):
        view = evidence.monitoring_view(self.store, self.org)
        before = {f["id"]: f for f in control_api.framework_summary(self.store, self.admin, self.org, view, REGISTERED)}
        self.demo_run()
        view = evidence.monitoring_view(self.store, self.org)
        after = {f["id"]: f for f in control_api.framework_summary(self.store, self.admin, self.org, view, REGISTERED)}
        for framework_id, framework in after.items():
            for key in ("control_ready", "readiness_percent", "monitored_controls", "failing_controls"):
                self.assertEqual(framework[key], before[framework_id][key], "%s %s" % (framework_id, key))
        self.assertEqual(after["pci-dss-4::%s" % self.org]["monitored_controls"], 0)

    def test_the_recorded_readiness_ignores_demo_runs_too(self):
        before = {row["framework_id"]: row["percent"] for row in readiness_history.record(self.store, self.org, "scheduled")}
        self.demo_run()
        after = {row["framework_id"]: row["percent"] for row in readiness_history.record(self.store, self.org, "scheduled")}
        self.assertEqual(before, after)

    def test_linked_documents_and_policies_still_prove_a_control(self):
        # The other two kinds of proof are untouched by the fix.
        control = self.control("8.4.2")
        with self.store.write(Actor.system(), "test.setup", "document", "d1", org_id=self.org) as connection:
            connection.execute(
                "INSERT INTO documents (id, org_id, title, status, owner_user_id, created_at, updated_at) "
                "VALUES ('d1', %s, 'MFA export', 'current', 'test-admin', %s, %s)", (self.org, utc_now(), utc_now()),
            )
        control_api.link_document(self.store, self.admin, self.org, control["id"], "d1")
        self.assertEqual(self.update_status(self.control("8.4.2"))["implementation_status"], "implemented")


class EvidenceViewTests(TruthBoundaryCase):
    def test_the_monitoring_view_holds_only_real_evidence(self):
        self.demo_run()
        self.assertEqual(evidence.monitoring_view(self.store, self.org), {})
        self.real_result("8.4.2", "entra_mfa_coverage", "pass")
        view = evidence.monitoring_view(self.store, self.org)
        self.assertEqual(set(view), {"8.4.2"})
        self.assertEqual(set(view["8.4.2"]), {"entra_mfa_coverage"})
        record = view["8.4.2"]["entra_mfa_coverage"]
        self.assertFalse(record["is_demo"])
        self.assertEqual(record["run_trigger"], "manual")

    def test_demo_results_are_still_available_and_labeled(self):
        self.demo_run()
        everything = evidence.latest_by_control_module(self.store, self.org)
        self.assertTrue(everything)
        rows = [row for by_module in everything.values() for row in by_module.values()]
        self.assertTrue(all(row["is_demo"] and row["run_trigger"] == "demo" for row in rows))
        self.assertEqual(evidence.latest_demo_by_control_module(self.store, self.org), everything)
        self.assertEqual(evidence.latest_by_control_module(self.store, self.org, include_demo=False), {})
        self.assertTrue(all(row["is_demo"] for row in evidence.recent_snapshots(self.store, self.org)))

    def test_the_latest_real_row_wins_over_a_newer_demo_row(self):
        self.real_result("8.4.2", "entra_mfa_coverage", "fail")
        self.real_result("8.4.2", "entra_mfa_coverage", "fail", trigger="demo")
        self.assertEqual(
            evidence.latest_by_control_module(self.store, self.org)["8.4.2"]["entra_mfa_coverage"]["run_trigger"], "demo",
        )
        self.assertEqual(
            evidence.monitoring_view(self.store, self.org)["8.4.2"]["entra_mfa_coverage"]["run_trigger"], "manual",
        )
        # What the dashboard shows follows the same rule: real beats demo per (control, module).
        shown = evidence.display_view(self.store, self.org)["8.4.2"]["entra_mfa_coverage"]
        self.assertEqual(shown["run_trigger"], "manual")
        self.assertFalse(shown["is_demo"])

    def test_monitoring_state_distrusts_a_demo_row_even_if_one_is_passed_in(self):
        control = {"check_module": "entra_mfa_coverage", "check_modules": ["entra_mfa_coverage"], "code": "8.4.2", "id": "x"}
        demo_view = {"8.4.2": {"entra_mfa_coverage": {"status": "pass", "is_demo": True, "is_stale": False}}}
        self.assertEqual(control_api._monitoring_state(control, demo_view, REGISTERED), "awaiting_first_run")
        real_view = {"8.4.2": {"entra_mfa_coverage": {"status": "pass", "is_demo": False, "is_stale": False}}}
        self.assertEqual(control_api._monitoring_state(control, real_view, REGISTERED), "passing")
        # A control that has not been migrated to `check_modules` still resolves through its single module.
        legacy = {"check_module": "entra_mfa_coverage", "code": "8.4.2", "id": "x"}
        self.assertEqual(control_api._monitoring_state(legacy, real_view, REGISTERED), "passing")


class DashboardPayloadTests(TruthBoundaryCase):
    def payload(self):
        state = DashboardState.__new__(DashboardState)
        state.catalogs = load_catalogs()
        state.app_store = self.store
        return state.payload(self.org)

    def find(self, payload, control_id):
        return next(item for item in payload["controls"] if item["control_id"] == control_id)

    def test_demo_results_are_shown_labeled_and_never_counted_as_passing(self):
        self.demo_run()
        payload = self.payload()
        self.assertEqual(payload["state_counts"]["pass"], 0)
        self.assertEqual(payload["state_counts"]["fail"], 0)
        self.assertEqual(payload["metrics"]["monitor_health_percent"], 0)
        self.assertEqual(payload["alerts"], [])
        control = self.find(payload, "8.4.2")
        self.assertEqual(control["state"], "not_monitored")
        self.assertTrue(control["demo"])
        self.assertTrue(control["latest"]["demo"])
        self.assertIn(control["latest"]["status"], ("pass", "fail", "check_failed"))
        self.assertTrue(all(row["is_demo"] for row in payload["recent_snapshots"]))

    def test_real_results_count_and_are_not_labeled_demo(self):
        self.demo_run()
        self.real_result_for_all_modules("8.4.2", "pass")
        payload = self.payload()
        control = self.find(payload, "8.4.2")
        self.assertEqual(control["state"], "pass")
        self.assertFalse(control["demo"])
        self.assertFalse(control["latest"]["demo"])
        self.assertEqual(payload["state_counts"]["pass"], 1)
        # Every other control still has only demo evidence.
        others = [item for item in payload["controls"] if item["demo"]]
        self.assertTrue(others)

    def test_a_demo_failure_does_not_raise_an_alert(self):
        self.real_result("8.4.2", "entra_mfa_coverage", "fail", trigger="demo")
        payload = self.payload()
        self.assertEqual(payload["alerts"], [])
        self.assertEqual(payload["state_counts"]["fail"], 0)

    def test_aggregate_dashboard_itself_refuses_to_count_a_flagged_demo_snapshot(self):
        catalog = load_catalogs()["pci-dss-4"]
        snapshot = {
            "check_module": "entra_mfa_coverage", "status": "pass", "checked_at": utc_now(), "stale_after_hours": 48,
            "summary": "demo", "error": None, "evidence_sha256": "abc", "is_demo": True,
        }
        latest = {"8.4.2": {"entra_mfa_coverage": snapshot}}
        dashboard = aggregate_dashboard(catalog, latest, ["entra_mfa_coverage"])
        control = next(item for item in dashboard["controls"] if item["control_id"] == "8.4.2")
        self.assertEqual(control["state"], "not_monitored")
        self.assertTrue(control["latest"]["demo"])
        self.assertTrue(control["demo"])
        self.assertEqual(control["checks"][0]["state"], "not_monitored")
        self.assertTrue(control["checks"][0]["demo"])
        self.assertEqual(dashboard["state_counts"]["pass"], 0)
        snapshot["is_demo"] = False
        dashboard = aggregate_dashboard(catalog, latest, ["entra_mfa_coverage"])
        self.assertEqual(next(i for i in dashboard["controls"] if i["control_id"] == "8.4.2")["state"], "pass")


if __name__ == "__main__":
    unittest.main()
