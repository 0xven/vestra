"""Tests for the connector SDK, per-run inventory cache, diagnostics persistence, and v2 routes."""

import io
import json
import os
import threading
import time
import unittest
import urllib.error
from unittest import mock

from src.api.features import connectors_v2
from src.api.router import Request, Router
from src.appstore import connectors as connectors_api
from src.appstore import evidence as evidence_api
from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from src.integrations import http as http_module
from src.integrations.cache import ProviderInventoryCache
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS
from src.integrations.sdk import (
    CONNECTOR_SETUP_SCHEMAS,
    get_connector_setup_schema,
    list_connector_setup_schemas,
    redact_secret,
    test_provider_connection,
)
from tests import pg_helper

PASSPHRASE = "test-connector-passphrase-123456"


class _FakeResponse:
    def __init__(self, payload, status=200, headers=None):
        if isinstance(payload, (dict, list)):
            self._body = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            self._body = payload.encode("utf-8")
        else:
            self._body = bytes(payload)
        self.status = status
        self.headers = headers or {}

    def read(self, _limit=None):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class SetupSchemaTests(unittest.TestCase):
    def test_all_live_providers_have_complete_setup_schemas(self):
        self.assertEqual(set(CONNECTOR_SETUP_SCHEMAS.keys()), set(PROVIDERS.keys()))
        self.assertEqual(
            set(CONNECTOR_SETUP_SCHEMAS.keys()),
            {
                "entra", "github", "cloudflare", "aws", "okta", "gws", "jira", "slack",
                "gcp", "azure", "digitalocean", "vercel", "kubernetes",
                "auth0", "jumpcloud", "onelogin", "gitlab", "bitbucket", "circleci",
                "fastly", "datadog", "sentry", "snyk", "crowdstrike", "sentinelone", "wiz",
                "kandji", "jamf", "bamboohr", "rippling",
                "linear", "pagerduty", "snowflake", "mongodb_atlas", "stripe",
                "mcp",
            },
        )

        required_keys = {
            "provider_id",
            "name",
            "category",
            "auth_kind",
            "summary",
            "docs_url",
            "required_scopes",
            "setup_steps",
            "config_fields",
            "secret_fields",
            "check_modules",
        }
        for schema in list_connector_setup_schemas():
            self.assertTrue(required_keys.issubset(schema.keys()), schema.get("provider_id"))
            self.assertTrue(schema["docs_url"].startswith("https://"))
            self.assertGreaterEqual(len(schema["setup_steps"]), 4)
            self.assertLessEqual(len(schema["setup_steps"]), 5)
            self.assertTrue(schema["required_scopes"])
            self.assertTrue(schema["secret_fields"])
            for field in schema["config_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "required", "help_text"},
                )
            for field in schema["secret_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "help_text"},
                )

    def test_check_modules_derived_from_check_providers(self):
        for provider_id in PROVIDERS:
            expected = sorted(module for module, pid in CHECK_PROVIDERS.items() if pid == provider_id)
            schema = get_connector_setup_schema(provider_id)
            self.assertIsNotNone(schema)
            self.assertEqual(schema["check_modules"], expected)
        self.assertIsNone(get_connector_setup_schema("unknown"))

    def test_required_scopes_match_read_only_runbook_permissions(self):
        self.assertIn("DeviceManagementManagedDevices.Read.All", CONNECTOR_SETUP_SCHEMAS["entra"]["required_scopes"])
        self.assertIn("Directory.Read.All", CONNECTOR_SETUP_SCHEMAS["entra"]["required_scopes"])
        self.assertIn("administration:read", CONNECTOR_SETUP_SCHEMAS["github"]["required_scopes"])
        self.assertIn("organization_administration:read", CONNECTOR_SETUP_SCHEMAS["github"]["required_scopes"])
        self.assertEqual(
            CONNECTOR_SETUP_SCHEMAS["cloudflare"]["required_scopes"],
            ["Zone:Read", "Zone Settings:Read", "Zone WAF:Read"],
        )

    def test_setup_schemas_contain_no_em_dashes(self):
        serialized = json.dumps(list_connector_setup_schemas(), ensure_ascii=False)
        self.assertNotIn("\u2014", serialized)


class ProviderInventoryCacheTests(unittest.TestCase):
    def test_hit_miss_and_namespace_isolation(self):
        cache = ProviderInventoryCache()
        calls = []

        def load_users():
            calls.append("users")
            return [{"id": "u1"}]

        def load_repos():
            calls.append("repos")
            return [{"name": "r1"}]

        first = cache.get_or_fetch("entra", "/users", load_users)
        second = cache.get_or_fetch("entra", "/users", load_users)
        third = cache.get_or_fetch("github", "/repos", load_repos)

        self.assertIs(first, second)
        self.assertEqual(third, [{"name": "r1"}])
        self.assertEqual(calls, ["users", "repos"])
        stats = cache.stats()
        self.assertEqual(stats["hits"], 1)
        self.assertEqual(stats["misses"], 2)
        self.assertEqual(stats["errors"], 0)
        self.assertEqual(stats["size"], 2)
        self.assertEqual(stats["namespaces"], ["entra", "github"])

    def test_concurrent_single_flight_deduplicates_loader(self):
        cache = ProviderInventoryCache()
        load_count = 0
        count_lock = threading.Lock()
        barrier = threading.Barrier(6)

        def slow_loader():
            nonlocal load_count
            with count_lock:
                load_count += 1
            time.sleep(0.05)
            return ["zone-1", "zone-2"]

        results = []
        errors = []

        def worker():
            try:
                barrier.wait(timeout=2)
                results.append(cache.get_or_fetch("cloudflare", "/zones", slow_loader))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)

        self.assertEqual(errors, [])
        self.assertEqual(load_count, 1)
        self.assertEqual(len(results), 6)
        self.assertTrue(all(item == ["zone-1", "zone-2"] for item in results))
        stats = cache.stats()
        self.assertEqual(stats["misses"], 1)
        self.assertEqual(stats["hits"], 5)

    def test_failed_loader_is_not_cached(self):
        cache = ProviderInventoryCache()
        attempts = {"n": 0}

        def flaky():
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise RuntimeError("transient vendor error")
            return {"ok": True}

        with self.assertRaises(RuntimeError):
            cache.get_or_fetch("github", "/repos", flaky)

        self.assertEqual(cache.stats()["errors"], 1)
        self.assertEqual(cache.stats()["size"], 0)
        self.assertEqual(cache.get_or_fetch("github", "/repos", flaky), {"ok": True})
        self.assertEqual(cache.stats()["size"], 1)

    def test_invalidate_and_clear(self):
        cache = ProviderInventoryCache()
        cache.get_or_fetch("entra", "/users", lambda: [1])
        cache.get_or_fetch("entra", "/roles", lambda: [2])
        cache.get_or_fetch("github", "/repos", lambda: [3])

        self.assertEqual(cache.invalidate("entra", "/users"), 1)
        self.assertEqual(cache.stats()["size"], 2)
        self.assertEqual(cache.invalidate("entra"), 1)
        self.assertEqual(cache.stats()["namespaces"], ["github"])
        cache.clear()
        self.assertEqual(cache.stats()["size"], 0)


class ConnectionProbeTests(unittest.TestCase):
    def test_unknown_provider_and_missing_secret(self):
        unknown = test_provider_connection("not-real", {}, "secret")
        self.assertFalse(unknown["ok"])
        self.assertEqual(unknown["details"]["error_kind"], "unknown_provider")

        missing = test_provider_connection("github", {"organization": "acme"}, "")
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["details"]["error_kind"], "provider_not_configured")

    def test_github_probe_success_and_auth_failures(self):
        def ok_open(request, timeout):
            if request.full_url.endswith("/orgs/acme"):
                return _FakeResponse({"login": "acme", "two_factor_requirement_enabled": True})
            if "/orgs/acme/repos" in request.full_url:
                return _FakeResponse([{"name": "payments-api"}, {"name": "core-lib"}])
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        with mock.patch.object(http_module, "open_url", side_effect=ok_open):
            res = test_provider_connection("github", {"organization": "acme"}, "ghp_live_secret_value")
        self.assertTrue(res["ok"])
        self.assertIsNone(res["error"])
        self.assertEqual(res["provider"], "github")
        self.assertEqual(res["details"]["repositories_found"], 2)
        self.assertTrue(res["details"]["org_two_factor_readable"])

        for code in (401, 403):
            def fail_open(request, timeout, status_code=code):
                raise urllib.error.HTTPError(request.full_url, status_code, "Denied", {}, io.BytesIO(b""))

            with mock.patch.object(http_module, "open_url", side_effect=fail_open):
                res = test_provider_connection("github", {"organization": "acme"}, "ghp_secret_401_403")
            self.assertFalse(res["ok"])
            self.assertEqual(res["details"]["error_kind"], "credential_error")
            self.assertNotIn("ghp_secret_401_403", res["message"])
            self.assertNotIn("ghp_secret_401_403", res["error"])

    def test_cloudflare_probe_success_and_403(self):
        def ok_open(request, timeout):
            self.assertIn("/client/v4/zones", request.full_url)
            return _FakeResponse({
                "success": True,
                "errors": [],
                "result": [
                    {"id": "z1", "name": "example.com", "status": "active"},
                    {"id": "z2", "name": "staging.example.com", "status": "pending"},
                ],
                "result_info": {"page": 1, "total_pages": 1, "total_count": 2},
            })

        with mock.patch.object(http_module, "open_url", side_effect=ok_open):
            res = test_provider_connection("cloudflare", {}, "cf_secret_token_xyz")
        self.assertTrue(res["ok"])
        self.assertEqual(res["details"]["zones_found"], 2)
        self.assertEqual(res["details"]["active_zones"], 1)

        def forbidden_open(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(b""))

        with mock.patch.object(http_module, "open_url", side_effect=forbidden_open):
            res = test_provider_connection("cloudflare", {}, "cf_secret_token_xyz")
        self.assertFalse(res["ok"])
        self.assertEqual(res["details"]["error_kind"], "credential_error")
        self.assertNotIn("cf_secret_token_xyz", res["error"])

    def test_entra_probe_success_and_401(self):
        def ok_open(request, timeout):
            if "login.microsoftonline.com" in request.full_url:
                return _FakeResponse({"access_token": "tok_ephemeral_123", "expires_in": 3600})
            if "graph.microsoft.com/v1.0/users" in request.full_url:
                return _FakeResponse({"value": [{"id": "u-1"}]})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        with mock.patch.object(http_module, "open_url", side_effect=ok_open):
            res = test_provider_connection(
                "entra",
                {"tenant_id": "11111111-1111-1111-1111-111111111111", "client_id": "22222222-2222-2222-2222-222222222222"},
                "entra_client_secret_999",
            )
        self.assertTrue(res["ok"])
        self.assertTrue(res["details"]["token_acquired"])
        self.assertTrue(res["details"]["directory_probe_ok"])
        self.assertEqual(res["details"]["sample_users_read"], 1)

        def bad_auth(request, timeout):
            body = json.dumps({"error": {"message": "Invalid client_secret=entra_client_secret_999"}}).encode("utf-8")
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(body))

        with mock.patch.object(http_module, "open_url", side_effect=bad_auth):
            res = test_provider_connection(
                "entra",
                {"tenant_id": "11111111-1111-1111-1111-111111111111", "client_id": "22222222-2222-2222-2222-222222222222"},
                "entra_client_secret_999",
            )
        self.assertFalse(res["ok"])
        self.assertEqual(res["details"]["http_status"], 401)
        self.assertEqual(res["details"]["error_kind"], "credential_error")
        self.assertNotIn("entra_client_secret_999", res["error"])
        self.assertNotIn("entra_client_secret_999", res["message"])
        self.assertIn("[redacted]", res["error"])

    def test_error_redaction_strips_secret_substrings_and_bearer_tokens(self):
        secret = "ghp_TopSecretValue12345"
        leaked = "Upstream rejected Bearer %s with token=%s and %s" % (secret, secret, secret)
        cleaned = redact_secret(leaked, secret)
        self.assertNotIn(secret, cleaned)
        self.assertIn("[redacted]", cleaned)

        def leaking_open(request, timeout):
            raise RuntimeError("Transport crashed while sending secret %s" % secret)

        with mock.patch.object(http_module, "open_url", side_effect=leaking_open):
            res = test_provider_connection("github", {"organization": "acme"}, secret)
        self.assertFalse(res["ok"])
        self.assertNotIn(secret, res["error"])
        self.assertNotIn(secret, res["message"])
        self.assertIn("[redacted]", res["error"])


class ConnectorDiagnosticsAndRoutesRLSTests(unittest.TestCase):
    def setUp(self):
        self.owner_dsn = pg_helper.test_dsn()
        self.app_dsn = pg_helper.test_app_dsn()
        pg_helper.migrated_database(self.owner_dsn)
        owner_store = AppStore(self.owner_dsn)
        owner_store.migrate()

        with owner_store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at, origin, employment_status) "
                    "VALUES ('admin-a', %s, 'Admin A', 'admin@a.test', 'admin', 1, '2026-01-01T00:00:00Z', 'user', 'active')",
                    (self.org_a,),
                )
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at, origin, employment_status) "
                    "VALUES ('emp-a', %s, 'Employee A', 'emp@a.test', 'employee', 1, '2026-01-01T00:00:00Z', 'user', 'active')",
                    (self.org_a,),
                )
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at, origin, employment_status) "
                    "VALUES ('admin-b', %s, 'Admin B', 'admin@b.test', 'admin', 1, '2026-01-01T00:00:00Z', 'user', 'active')",
                    (self.org_b,),
                )
            connection.commit()

        # Runtime non-superuser store to prove real RLS enforcement.
        self.store = AppStore(self.app_dsn)
        self.admin_a = Actor("admin-a", "Admin A", "admin", org_id=self.org_a)
        self.employee_a = Actor("emp-a", "Employee A", "employee", org_id=self.org_a)
        self.admin_b = Actor("admin-b", "Admin B", "admin", org_id=self.org_b)

        os.environ["NULLEXPERT_TEST_SDK_SECRET_KEY"] = PASSPHRASE
        self.addCleanup(lambda: os.environ.pop("NULLEXPERT_TEST_SDK_SECRET_KEY", None))
        self.config = {
            "environment": "development",
            "storage": {"connector_secret_key_env_var": "NULLEXPERT_TEST_SDK_SECRET_KEY"},
        }

        self.router = Router(
            strict=True,
            permissions=connectors_v2.ROUTE_PERMISSIONS,
            public_routes=connectors_v2.PUBLIC_ROUTES,
            authenticated_routes=connectors_v2.AUTHENTICATED_ROUTES,
        )
        connectors_v2.register(self.router)

    def _call(self, actor, method, path, body=None, config=None):
        resolved = self.router.resolve(method, path)
        self.assertIsNotNone(resolved, "Route not found: %s %s" % (method, path))
        handler, params = resolved
        request = Request(
            method,
            path,
            params,
            {},
            body or {},
            actor,
            self.store,
            {"config": self.config if config is None else config},
        )
        return handler(request)

    def test_record_test_result_and_sync_time_under_rls(self):
        connectors_api.set_credentials(
            self.store,
            self.admin_a,
            self.org_a,
            "github",
            {"organization": "acme"},
            PASSPHRASE,
            secret="ghp_saved_1234",
        )

        # Employee cannot record diagnostics.
        with self.assertRaises(PermissionError_):
            connectors_api.record_test_result(self.store, self.employee_a, self.org_a, "github", True)
        with self.assertRaises(PermissionError_):
            connectors_api.record_sync_time(self.store, self.employee_a, self.org_a, "github")

        # Record a failure then a passing test, then a sync time.
        failed_row = connectors_api.record_test_result(
            self.store, self.admin_a, self.org_a, "github", False, error_message="HTTP 403 Forbidden"
        )
        self.assertFalse(failed_row["last_test_ok"])
        self.assertEqual(failed_row["last_test_error"], "HTTP 403 Forbidden")
        self.assertIsNotNone(failed_row["last_tested_at"])
        self.assertEqual(failed_row["key_version"], 1)

        ok_row = connectors_api.record_test_result(self.store, self.admin_a, self.org_a, "github", True)
        self.assertTrue(ok_row["last_test_ok"])
        self.assertIsNone(ok_row["last_test_error"])

        synced_row = connectors_api.record_sync_time(self.store, self.admin_a, self.org_a, "github")
        self.assertIsNotNone(synced_row["last_sync_at"])

        # Audit trail contains connector.tested and connector.synced actions.
        events = self.store.audit_events(
            org_id=self.org_a, entity_type="connector_credentials", entity_id="github", limit=20
        )
        actions = [event["action"] for event in events]
        self.assertIn("connector.tested", actions)
        self.assertIn("connector.synced", actions)

        # Tenant isolation under RLS: Org B cannot see Org A's credentials or diagnostics.
        org_b_rows = connectors_api.get_status(self.store, self.admin_b, self.org_b, PASSPHRASE)
        org_b_github = next(row for row in org_b_rows if row["provider_id"] == "github")
        self.assertFalse(org_b_github["secret_set"])
        self.assertIsNone(org_b_github["last_tested_at"])
        self.assertIsNone(org_b_github["last_test_ok"])
        self.assertIsNone(org_b_github["last_sync_at"])

    def test_catalog_and_test_routes_preserve_secret_and_truth_boundaries(self):
        secret_value = "ghp_live_secret_9876"
        connectors_api.set_credentials(
            self.store,
            self.admin_a,
            self.org_a,
            "github",
            {"organization": "acme"},
            PASSPHRASE,
            secret=secret_value,
        )

        # Employee can read catalog (integrations:read) and never gets secret values or hints.
        status, payload = self._call(self.employee_a, "GET", "/api/v1/connectors/catalog")
        self.assertEqual(status, 200)
        self.assertEqual(payload["total_live_providers"], 36)
        self.assertNotIn(secret_value, json.dumps(payload))
        gh_emp = next(c for c in payload["connectors"] if c["provider_id"] == "github")
        self.assertTrue(gh_emp["configured"])
        self.assertEqual(gh_emp["state"], "configured")
        self.assertIsNone(gh_emp["secret_hint"])

        # Admin sees last-4 hint, still never the full secret.
        status, admin_payload = self._call(self.admin_a, "GET", "/api/v1/connectors/catalog")
        self.assertEqual(status, 200)
        self.assertNotIn(secret_value, json.dumps(admin_payload))
        gh_admin = next(c for c in admin_payload["connectors"] if c["provider_id"] == "github")
        self.assertEqual(gh_admin["secret_hint"], "9876")

        # Override test does NOT persist last_tested_at on saved credentials.
        def ok_open(request, timeout):
            if request.full_url.endswith("/orgs/override-org"):
                return _FakeResponse({"login": "override-org", "two_factor_requirement_enabled": False})
            return _FakeResponse([{"name": "repo-1"}])

        with mock.patch.object(http_module, "open_url", side_effect=ok_open):
            status, override_res = self._call(
                self.admin_a,
                "POST",
                "/api/v1/connectors/github/test",
                body={"config": {"organization": "override-org"}, "secret": "ghp_temp_override"},
            )
        self.assertEqual(status, 200)
        self.assertTrue(override_res["test"]["ok"])
        self.assertFalse(override_res["tested_saved_credentials"])
        gh_after_override = next(
            row for row in connectors_api.get_status(self.store, self.admin_a, self.org_a)
            if row["provider_id"] == "github"
        )
        self.assertIsNone(gh_after_override["last_tested_at"])

        # Testing saved credentials records diagnostics and writes ZERO evidence snapshots.
        def ok_saved(request, timeout):
            if request.full_url.endswith("/orgs/acme"):
                return _FakeResponse({"login": "acme", "two_factor_requirement_enabled": True})
            return _FakeResponse([{"name": "repo-1"}])

        with mock.patch.object(http_module, "open_url", side_effect=ok_saved):
            status, saved_res = self._call(self.admin_a, "POST", "/api/v1/connectors/github/test")
        self.assertEqual(status, 200)
        self.assertTrue(saved_res["test"]["ok"])
        self.assertTrue(saved_res["tested_saved_credentials"])
        self.assertEqual(evidence_api.evidence_count(self.store, self.org_a), 0)

        gh_after_saved = next(
            row for row in connectors_api.get_status(self.store, self.admin_a, self.org_a)
            if row["provider_id"] == "github"
        )
        self.assertTrue(gh_after_saved["last_test_ok"])
        self.assertIsNotNone(gh_after_saved["last_tested_at"])

        # Unknown provider raises NotFoundError.
        with self.assertRaises(NotFoundError):
            self._call(self.admin_a, "POST", "/api/v1/connectors/unknown/test")

    def test_sync_route_scopes_to_provider_and_refuses_demo_in_production(self):
        # Demo sync refused in production.
        prod_config = {**self.config, "environment": "production"}
        with self.assertRaises(PermissionError_):
            self._call(
                self.admin_a,
                "POST",
                "/api/v1/connectors/github/sync",
                body={"mode": "demo"},
                config=prod_config,
            )

        # Invalid mode raises ValidationError.
        with self.assertRaises(ValidationError):
            self._call(
                self.admin_a,
                "POST",
                "/api/v1/connectors/github/sync",
                body={"mode": "bogus"},
            )

        # Demo sync in dev runs ONLY GitHub modules and never marks verified or last_sync_at.
        status, demo_res = self._call(
            self.admin_a,
            "POST",
            "/api/v1/connectors/github/sync",
            body={"mode": "demo"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(demo_res["is_demo"])
        self.assertEqual(
            demo_res["check_modules"],
            [
                "github_branch_protection",
                "github_dependabot_alerts",
                "github_org_two_factor",
                "github_secret_scanning",
            ],
        )
        self.assertGreater(demo_res["snapshots_recorded"], 0)

        # Truth boundary: catalog must NOT mark github as verified after demo run, nor set last_sync_at.
        _st, catalog_after_demo = self._call(self.admin_a, "GET", "/api/v1/connectors/catalog")
        gh_cat = next(c for c in catalog_after_demo["connectors"] if c["provider_id"] == "github")
        self.assertNotEqual(gh_cat["state"], "verified")
        self.assertIsNone(gh_cat["last_sync_at"])
        self.assertEqual(gh_cat["check_counts"]["monitored"], 0)

        # Live sync runs ONLY Cloudflare modules and updates last_sync_at.
        status, live_res = self._call(
            self.admin_a,
            "POST",
            "/api/v1/connectors/cloudflare/sync",
            body={"mode": "live"},
        )
        self.assertEqual(status, 200)
        self.assertFalse(live_res["is_demo"])
        self.assertEqual(
            live_res["check_modules"],
            ["cloudflare_always_use_https", "cloudflare_tls_minimum", "cloudflare_waf_managed_rules"],
        )
        cf_row = next(
            row for row in connectors_api.get_status(self.store, self.admin_a, self.org_a)
            if row["provider_id"] == "cloudflare"
        )
        self.assertIsNotNone(cf_row["last_sync_at"])


if __name__ == "__main__":
    unittest.main()
