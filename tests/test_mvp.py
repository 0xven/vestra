import json
import os
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.appstore import connectors as connectors_api
from src.appstore import evidence
from src.appstore.store import Actor, AppStore
from src.catalog import aggregate_dashboard, load_catalog, load_catalogs
from src.checks.base import CheckResult
from src.checks.entra_mfa_coverage import run as run_mfa
from src.config import parse_simple_yaml
from src.dashboard.app import DashboardHandler
from src.checks.graph import DemoGraphClient
from src.runner import build_schedule, registered_modules, run_checks
from tests.pg_helper import migrated_database, test_dsn


class BrokenGraphClient:
    def get_all(self, path, params=None):
        raise TimeoutError("Graph request exceeded 30 seconds")


class PassingGraphClient:
    def get_all(self, path, params=None):
        if path == "/users":
            return [
                {
                    "id": "one",
                    "displayName": "Example User",
                    "userPrincipalName": "user@example.test",
                    "accountEnabled": True,
                    "userType": "Member",
                }
            ]
        if path == "/reports/authenticationMethods/userRegistrationDetails":
            return [{"id": "one", "isMfaRegistered": True, "methodsRegistered": ["fido2SecurityKey"]}]
        if path == "/roleManagement/directory/roleAssignments":
            return []
        raise AssertionError(path)


class ConfigTests(unittest.TestCase):
    def test_example_shape_parses_without_external_yaml_package(self):
        parsed = parse_simple_yaml(Path("config/config.example.yaml").read_text(encoding="utf-8"))
        self.assertEqual(parsed["dashboard"]["port"], 5001)
        self.assertEqual(parsed["checks"]["entra_mfa_coverage"]["stale_after_hours"], 48)
        self.assertIn("Directory.Read.All", parsed["entra"]["required_scopes"])


class MfaCheckTests(unittest.TestCase):
    def test_passing_result(self):
        result = run_mfa(PassingGraphClient())
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["coverage_percent"], 100.0)

    def test_privileged_account_without_mfa_is_a_hard_failure(self):
        result = run_mfa(DemoGraphClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual(len(result.evidence["privileged_users_without_mfa"]), 1)

    def test_api_error_becomes_visible_check_failed_result(self):
        result = run_mfa(BrokenGraphClient())
        self.assertEqual(result.status, "check_failed")
        self.assertIn("exceeded", result.error)


class RunChecksTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()

    def scheduled_targets(self):
        """Controls the registered modules are recorded against, across every shipped catalog."""
        return sum(len(targets) for targets in build_schedule(load_catalogs()).values())

    def test_demo_runner_persists_every_registered_vertical_slice(self):
        config = {"checks": {"entra_mfa_coverage": {"interval_hours": 24, "stale_after_hours": 48}}}
        outcome = run_checks(config, self.store, self.org_id, trigger="demo", demo=True)
        # Each registered module runs once and is recorded against every
        # catalog control mapped to it, in every shipped catalog (pci-dss-4 and
        # soc2): one row per (module, control), not one row per module.
        expected = self.scheduled_targets()
        self.assertGreaterEqual(expected, len(registered_modules()))
        self.assertEqual(len(outcome["results"]), expected)
        self.assertEqual(evidence.evidence_count(self.store, self.org_id), expected)
        # Deterministic fixtures must not produce transport failures.
        self.assertFalse(outcome["has_errors"])
        self.assertEqual({result["check_module"] for result in outcome["results"]}, set(registered_modules()))

    def test_unconfigured_provider_becomes_visible_evidence_not_a_crash(self):
        config = {"checks": {}}
        # No overrides and no provider configuration at all.
        outcome = run_checks(config, self.store, self.org_id, trigger="manual")
        self.assertTrue(outcome["has_errors"])
        # One failure per (module, control): a module that cannot run fails every control it maps to.
        expected = self.scheduled_targets()
        self.assertEqual(len(outcome["results"]), expected)
        for result in outcome["results"]:
            self.assertEqual(result["status"], "check_failed")
            self.assertIn("not connected", result["summary"])
            self.assertTrue(result["error"])
        self.assertEqual(evidence.evidence_count(self.store, self.org_id), expected)

    def test_runner_turns_an_uncaught_module_crash_into_evidence(self):
        config = {"checks": {"entra_mfa_coverage": {"interval_hours": 24, "stale_after_hours": 48}}}

        def crash(_graph):
            raise RuntimeError("unexpected module crash")

        with patch("src.runner.CHECK_REGISTRY", {"entra_mfa_coverage": crash}):
            outcome = run_checks(config, self.store, self.org_id, trigger="demo", demo=True)
        self.assertTrue(outcome["has_errors"])
        self.assertEqual(outcome["results"][0]["status"], "check_failed")
        # The module crashed once, and the crash is recorded against every
        # control mapped to it (PCI 8.4.2 and SOC 2 CC6.1 at least).
        mapped = build_schedule(load_catalogs(), ["entra_mfa_coverage"])["entra_mfa_coverage"]
        self.assertGreaterEqual(len(mapped), 2)
        self.assertEqual(evidence.evidence_count(self.store, self.org_id), len(mapped))
        self.assertEqual({r["control_id"] for r in outcome["results"]}, {t.control_id for t in mapped})

    def test_run_checks_schedules_controls_from_every_shipped_catalog_by_default(self):
        outcome = run_checks({"checks": {}}, self.store, self.org_id, trigger="demo", demo=True)
        modules_seen = {result["check_module"] for result in outcome["results"]}
        self.assertEqual(modules_seen, set(registered_modules()))
        # Both catalogs map entra_mfa_coverage (PCI 8.4.2 and SOC 2 CC6.1). The
        # module runs once and its result is recorded against each control, so
        # CC6.1 receives evidence instead of every row landing on the module's
        # own hard-coded "8.4.2".
        mfa_results = [r for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"]
        self.assertGreaterEqual(len(mfa_results), 2)
        self.assertLessEqual({"8.4.2", "CC6.1"}, {r["control_id"] for r in mfa_results})
        self.assertEqual(len({r["control_id"] for r in mfa_results}), len(mfa_results))

    def test_run_checks_merges_scheduled_controls_across_multiple_catalogs(self):
        catalog_a = {"requirement_families": [{"controls": [{"control_id": "FAKE-A-1", "check_module": "entra_mfa_coverage"}]}]}
        catalog_b = {"requirement_families": [{"controls": [{"control_id": "FAKE-B-1", "check_module": "entra_mfa_coverage"}]}]}
        with tempfile.TemporaryDirectory() as catalog_dir:
            path_a = str(Path(catalog_dir) / "a.json")
            path_b = str(Path(catalog_dir) / "b.json")
            Path(path_a).write_text(json.dumps(catalog_a))
            Path(path_b).write_text(json.dumps(catalog_b))
            outcome = run_checks({"checks": {}}, self.store, self.org_id, catalog_paths=[path_a, path_b], trigger="manual")
        control_ids = {r["control_id"] for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"}
        self.assertEqual(control_ids, {"FAKE-A-1", "FAKE-B-1"})

    def test_run_checks_accepts_an_explicit_single_catalog_for_backward_compatibility(self):
        outcome = run_checks(
            {"checks": {}}, self.store, self.org_id, catalog_paths=["catalogs/pci_dss.json"], trigger="demo", demo=True,
        )
        control_ids = {r["control_id"] for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"}
        self.assertEqual(control_ids, {"8.4.2"})


class CatalogTests(unittest.TestCase):
    def test_coverage_denominator_includes_every_current_catalog_control(self):
        catalog = load_catalog()
        dashboard = aggregate_dashboard(catalog, {}, ["entra_mfa_coverage"])
        expected_total = sum(len(family["controls"]) for family in catalog["requirement_families"])
        declared = [
            control
            for family in catalog["requirement_families"]
            for control in family["controls"]
            if control.get("check_module")
        ]
        self.assertEqual(dashboard["metrics"]["total_controls"], expected_total)
        self.assertEqual(dashboard["metrics"]["monitored_controls"], 1)
        # With no evidence yet, every catalog control that declares a check module is
        # visibly unmonitored, including registered modules with no completed run.
        self.assertEqual(dashboard["state_counts"]["not_monitored"], len(declared))

    def test_old_success_is_reported_as_stale_not_passing(self):
        catalog = load_catalog()
        latest = {
            "8.4.2": {
                "entra_mfa_coverage": {
                    "check_module": "entra_mfa_coverage",
                    "status": "pass",
                    "checked_at": "2020-01-01T00:00:00Z",
                    "stale_after_hours": 48,
                    "summary": "Was passing",
                    "error": None,
                    "evidence_sha256": "abc",
                }
            }
        }
        dashboard = aggregate_dashboard(catalog, latest, ["entra_mfa_coverage"])
        control = next(item for item in dashboard["controls"] if item["control_id"] == "8.4.2")
        self.assertEqual(control["state"], "stale")

    def test_evidence_from_a_remapped_module_no_longer_speaks_for_the_old_control(self):
        """Evidence is append-only, so a remapped check leaves rows behind.

        `entra_stale_accounts` moved from 7.2.5 to 8.2.6. Old passing rows for
        `entra_stale_accounts` under 7.2.5 (or any unmapped control like 7.2.2)
        must never make those controls appear passing.
        """
        catalog = load_catalog()
        stale_row = {
            "entra_stale_accounts": {
                "check_module": "entra_stale_accounts",
                "status": "pass",
                "checked_at": "2026-08-29T09:00:00Z",
                "stale_after_hours": 48,
                "summary": "Left behind by the old mapping",
                "error": None,
                "evidence_sha256": "abc",
            }
        }
        latest = {"7.2.5": stale_row, "7.2.2": stale_row}
        dashboard = aggregate_dashboard(catalog, latest, ["entra_stale_accounts"])
        control_725 = next(item for item in dashboard["controls"] if item["control_id"] == "7.2.5")
        self.assertNotIn("entra_stale_accounts", control_725["check_modules"])
        self.assertIsNone(control_725["latest"])
        self.assertEqual(control_725["state"], "not_monitored")

        control_722 = next(item for item in dashboard["controls"] if item["control_id"] == "7.2.2")
        self.assertIsNone(control_722["check_module"])
        self.assertIsNone(control_722["latest"])
        self.assertEqual(control_722["state"], "manual")

    def test_load_catalogs_returns_every_shipped_framework_keyed_by_id(self):
        from src.catalog import load_catalogs

        catalogs = load_catalogs()
        self.assertIn("pci-dss-4", catalogs)
        self.assertEqual(catalogs["pci-dss-4"]["_meta"]["framework"], "PCI DSS")
        self.assertTrue(catalogs["pci-dss-4"]["requirement_families"])

    def test_aggregate_dashboard_stamps_the_framework_id_when_given(self):
        catalog = load_catalog()
        dashboard = aggregate_dashboard(catalog, {}, ["entra_mfa_coverage"], framework_id="pci-dss-4")
        self.assertEqual(dashboard["meta"]["framework_id"], "pci-dss-4")

    def test_aggregate_dashboard_omits_framework_id_when_not_given(self):
        catalog = load_catalog()
        dashboard = aggregate_dashboard(catalog, {}, ["entra_mfa_coverage"])
        self.assertNotIn("framework_id", dashboard["meta"])

    def test_soc2_catalog_loads_and_covers_every_registered_module(self):
        from src.catalog import load_catalogs

        catalogs = load_catalogs()
        self.assertIn("soc2", catalogs)
        soc2 = catalogs["soc2"]
        control_ids = {
            c["control_id"] for family in soc2["requirement_families"] for c in family["controls"]
        }
        self.assertEqual(len(control_ids), 61)
        mapped_modules = {
            module
            for family in soc2["requirement_families"] for c in family["controls"]
            for module in c.get("check_modules", [])
        }
        # Every registered module evidences at least one SOC 2 criterion.
        self.assertLessEqual(set(registered_modules()), mapped_modules)


class DashboardServingTests(unittest.TestCase):
    def request(self, path, frontend_dist: Path, legacy_static: Path, cookie: str = ""):
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.client_address = ("127.0.0.1", 51234)
        handler.server = SimpleNamespace(state=self.state)
        handler.headers = {"Cookie": cookie} if cookie else {}
        handler.wfile = BytesIO()
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].update({key: value})
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *args, **kwargs: response.update(status=status)

        with (
            patch("src.dashboard.app.FRONTEND_DIST_DIR", frontend_dist),
            patch("src.dashboard.app.NO_BUILD_DIR", legacy_static),
        ):
            handler.do_GET()

        return response["status"], response["headers"], handler.wfile.getvalue()

    def _real_state_and_cookie(self, root: Path):
        from src.appstore.admin import bootstrap_admin
        from src.appstore import auth as auth_api
        from src.dashboard.app import DashboardState

        dsn = test_dsn()
        migrated_database(dsn)
        store = AppStore(dsn)
        store.migrate()
        with store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                org_id = str(cur.fetchone()["id"])
            connection.commit()
        bootstrap_admin(store, "Tester", "tester@example.test", "correct-horse-battery", org_id)
        _actor, token, _org_id = auth_api.login_with_password(store, "tester@example.test", "correct-horse-battery", "test-agent")

        state = DashboardState.__new__(DashboardState)
        state.catalogs = load_catalogs()
        state.app_store = store
        state.config = {}
        return state, "nullexpert_session=%s" % token

    def test_vite_dist_serves_assets_spa_routes_and_preserves_api_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dist = root / "dist"
            assets = dist / "assets"
            legacy = root / "legacy"
            assets.mkdir(parents=True)
            legacy.mkdir()
            (dist / "index.html").write_text("<html>modern shell</html>", encoding="utf-8")
            (assets / "app-deadbeef.js").write_text("window.modern = true", encoding="utf-8")
            (legacy / "index.html").write_text("<html>legacy shell</html>", encoding="utf-8")
            (root / "secret.txt").write_text("not public", encoding="utf-8")

            self.state, cookie = self._real_state_and_cookie(root)

            status, headers, body = self.request("/", dist, legacy)
            self.assertEqual(status, 200)
            self.assertIn(b"modern shell", body)
            self.assertEqual(headers["Cache-Control"], "no-cache")

            status, headers, body = self.request("/assets/app-deadbeef.js", dist, legacy)
            self.assertEqual(status, 200)
            self.assertEqual(body, b"window.modern = true")
            self.assertEqual(headers["Cache-Control"], "public, max-age=31536000, immutable")
            self.assertIn("javascript", headers["Content-Type"])

            status, _, body = self.request("/frameworks/soc-2?tab=controls", dist, legacy)
            self.assertEqual(status, 200)
            self.assertIn(b"modern shell", body)

            status, headers, body = self.request("/api/dashboard", dist, legacy, cookie)
            self.assertEqual(status, 200)
            self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
            self.assertEqual(json.loads(body)["meta"]["framework_id"], "pci-dss-4")

            self.assertEqual(self.request("/api/dashboard", dist, legacy)[0], 401)

            self.assertEqual(self.request("/api/not-real", dist, legacy)[0], 404)
            self.assertEqual(self.request("/api%2Fnot-real", dist, legacy)[0], 404)
            self.assertEqual(self.request("/assets/missing.js", dist, legacy)[0], 404)
            self.assertEqual(self.request("/assets/%2e%2e/secret.txt", dist, legacy)[0], 404)
            self.assertEqual(self.request("/%2e%2e/secret", dist, legacy)[0], 404)

    def test_a_missing_build_serves_one_page_and_nothing_else(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dist = root / "dist"
            no_build = root / "no_build"
            dist.mkdir()
            no_build.mkdir()
            (no_build / "index.html").write_text("<html>build the frontend</html>", encoding="utf-8")
            (no_build / "leftover.js").write_text("window.legacy = true", encoding="utf-8")

            self.state = SimpleNamespace()
            status, _, body = self.request("/", dist, no_build)
            self.assertEqual(status, 200)
            self.assertIn(b"build the frontend", body)

            # There is no second dashboard behind this page, so nothing else is served.
            self.assertEqual(self.request("/static/leftover.js", dist, no_build)[0], 404)
            self.assertEqual(self.request("/frameworks/soc-2", dist, no_build)[0], 404)
            self.assertEqual(self.request("/static/%2e%2e/outside.js", dist, no_build)[0], 404)


class DashboardPayloadTests(unittest.TestCase):
    """What the dashboard API is allowed to say about local evidence."""

    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()
        run = evidence.start_run(self.store, Actor.system(), self.org_id, "demo", 1)
        result = CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-23T09:00:00Z", summary="All accounts covered")
        evidence.record_result(self.store, Actor.system(), self.org_id, run, result, 24, 48)
        evidence.finish_run(self.store, Actor.system(), self.org_id, run["id"], 1)

    def test_the_dashboard_never_reports_where_evidence_sits_on_disk(self):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": load_catalog()}
        state.app_store = self.store
        payload = state.payload(org_id=self.org_id)

        snapshot = payload["recent_snapshots"][0]
        self.assertNotIn("evidence_path", snapshot)
        # The digest still identifies the evidence, so nothing useful is lost.
        serialised = json.dumps(payload, default=str)
        self.assertNotIn("evidence_path", serialised)

    def test_the_payload_reports_available_frameworks_and_honors_the_framework_argument(self):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {
            "pci-dss-4": {"_meta": {"framework": "PCI DSS"}, "requirement_families": []},
            "soc2": {"_meta": {"framework": "SOC 2"}, "requirement_families": []},
        }
        state.app_store = self.store

        payload = state.payload(org_id=self.org_id)
        self.assertEqual(payload["meta"]["framework_id"], "pci-dss-4")
        self.assertEqual(
            payload["available_frameworks"],
            [{"id": "pci-dss-4", "name": "PCI DSS"}, {"id": "soc2", "name": "SOC 2"}],
        )

        soc2_payload = state.payload(self.org_id, "soc2")
        self.assertEqual(soc2_payload["meta"]["framework_id"], "soc2")

    def test_an_unknown_framework_id_raises_a_catchable_not_found_error_instead_of_a_keyerror(self):
        from src.appstore.errors import NotFoundError
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": {"_meta": {"framework": "PCI DSS"}, "requirement_families": []}}
        state.app_store = self.store

        with self.assertRaises(NotFoundError) as ctx:
            state.payload(self.org_id, "nope")
        self.assertEqual(ctx.exception.status, 404)


class CheckRunEndpointTests(unittest.TestCase):
    """The HTTP run path must behave the way the command line path does."""

    def post(self, state, body: bytes, cookie: str):
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = "/api/checks/run"
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = {"Content-Length": str(len(body)), "Cookie": cookie}
        handler.rfile = BytesIO(body)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=state)
        response = {"status": None}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: None
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *args, **kwargs: response.update(status=status)
        handler.do_POST()
        return response["status"], json.loads(handler.wfile.getvalue() or b"{}")

    def state_for(self, root: Path):
        from src.appstore import auth as auth_api
        from src.appstore.admin import bootstrap_admin
        from src.dashboard.app import DashboardState

        dsn = test_dsn()
        migrated_database(dsn)
        store = AppStore(dsn)
        store.migrate()
        with store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                org_id = str(cur.fetchone()["id"])
            connection.commit()
        bootstrap_admin(store, "Tester", "tester@example.test", "correct-horse-battery", org_id)
        _actor, token, _org_id = auth_api.login_with_password(store, "tester@example.test", "correct-horse-battery", "test-agent")

        state = DashboardState.__new__(DashboardState)
        state.catalogs = load_catalogs()
        state.app_store = store
        state.config = {}
        return state, "nullexpert_session=%s" % token

    def test_a_demo_run_over_http_is_deterministic_for_every_registered_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, cookie = self.state_for(Path(temporary))
            status, body = self.post(state, b'{"mode": "demo"}', cookie)
            self.assertEqual(status, 200)
            results = body["outcome"]["results"]
            self.assertEqual({item["check_module"] for item in results}, set(registered_modules()))
            # Every registered provider must get its demo client, not only Entra.
            self.assertFalse(body["outcome"]["has_errors"])
            for item in results:
                self.assertNotEqual(item["status"], "check_failed", item["check_module"])

    def test_a_live_run_over_http_does_not_borrow_the_demo_clients(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, cookie = self.state_for(Path(temporary))
            status, body = self.post(state, b'{"mode": "live"}', cookie)
            self.assertEqual(status, 200)
            self.assertTrue(body["outcome"]["has_errors"])
            for item in body["outcome"]["results"]:
                self.assertEqual(item["status"], "check_failed")

    def test_a_failed_run_returns_a_bounded_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, cookie = self.state_for(Path(temporary))
            leaky = RuntimeError("cannot open /Users/someone/Documents/data/evidence")
            with patch("src.dashboard.app.run_checks", side_effect=leaky):
                status, body = self.post(state, b'{"mode": "demo"}', cookie)
            self.assertEqual(status, 500)
            self.assertNotIn("/Users/someone", json.dumps(body))

    def test_the_run_endpoint_refuses_a_request_with_no_session(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, _cookie = self.state_for(Path(temporary))
            status, _body = self.post(state, b'{"mode": "demo"}', "")
            self.assertEqual(status, 401)


class IntegrationsEndpointTests(unittest.TestCase):
    """A registered check module must not be reported as if it were verified live."""

    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()

    def state_for(self, latest_status=None):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": load_catalog()}
        state.app_store = self.store
        state.config = {}
        if latest_status is not None:
            run = evidence.start_run(self.store, Actor.system(), self.org_id, "manual", 1)
            result = CheckResult("4.2.1", "cloudflare_tls_minimum", latest_status, "2026-08-23T09:00:00Z", error="boom" if latest_status == "check_failed" else None)
            evidence.record_result(self.store, Actor.system(), self.org_id, run, result, 24, 48)
            evidence.finish_run(self.store, Actor.system(), self.org_id, run["id"], 1)
        return state

    def cloudflare_provider(self, latest_status=None, credential=False):
        state = self.state_for(latest_status)
        state.config = {"storage": {"connector_secret_key_env_var": "TEST_CONNECTOR_PASSPHRASE"}}
        with patch.dict(os.environ, {"TEST_CONNECTOR_PASSPHRASE": "test-passphrase"}):
            if credential:
                connectors_api.set_credentials(
                    self.store, Actor(None, "System", "admin", org_id=self.org_id), self.org_id,
                    "cloudflare", {}, "test-passphrase", secret="x",
                )
            providers = {p["id"]: p for p in state.integrations(self.org_id)["providers"]}
        return providers["cloudflare"]

    def test_registered_with_no_credential_is_not_verified(self):
        provider = self.cloudflare_provider()
        self.assertIn("cloudflare_tls_minimum", provider["registered_check_modules"])
        self.assertFalse(provider["configured"])
        self.assertEqual(provider["state"], "registered")

    def test_config_only_row_with_no_secret_is_not_configured(self):
        # A saved (non-secret) config row with no secret ever set must not
        # read as "configured" - that would mask a fallback to a server-wide
        # env var belonging to a different org/deployment.
        state = self.state_for()
        state.config = {"storage": {"connector_secret_key_env_var": "TEST_CONNECTOR_PASSPHRASE"}}
        with patch.dict(os.environ, {"TEST_CONNECTOR_PASSPHRASE": "test-passphrase"}):
            connectors_api.set_credentials(
                self.store, Actor(None, "System", "admin", org_id=self.org_id), self.org_id,
                "cloudflare", {}, "test-passphrase", secret=None,
            )
            providers = {p["id"]: p for p in state.integrations(self.org_id)["providers"]}
        provider = providers["cloudflare"]
        self.assertFalse(provider["configured"])
        self.assertEqual(provider["state"], "registered")

    def test_credential_present_with_no_evidence_is_configured_not_verified(self):
        provider = self.cloudflare_provider(credential=True)
        self.assertTrue(provider["configured"])
        self.assertEqual(provider["state"], "configured")

    def test_a_failed_attempt_is_reported_as_check_failed_not_verified(self):
        provider = self.cloudflare_provider("check_failed", credential=True)
        self.assertEqual(provider["state"], "check_failed")

    def test_real_evidence_is_the_only_way_to_reach_verified(self):
        provider = self.cloudflare_provider("pass", credential=True)
        self.assertEqual(provider["state"], "verified")


class FreshDeploymentTests(unittest.TestCase):
    """A brand new database must never gain sample data just from booting the server."""

    def test_starting_the_dashboard_on_an_empty_database_seeds_nothing(self):
        from src.dashboard.app import DashboardState

        dsn = test_dsn()
        migrated_database(dsn)
        config = {
            "storage": {"postgres_dsn": dsn, "postgres_app_dsn": dsn},
        }
        state = DashboardState(config)
        with state.app_store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                org_id = str(cur.fetchone()["id"])
            connection.commit()
        self.assertEqual(state.app_store.users(org_id), [])


if __name__ == "__main__":
    unittest.main()
