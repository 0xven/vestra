"""Tests for the provider integration framework and the two live connectors."""

import io
import json
import unittest
import urllib.error

from src.checks import cloudflare_tls_minimum, github_branch_protection
from src.integrations.auth import BearerTokenAuth
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations import http as http_module
from src.integrations.http import JsonHttpClient, redact
from src.integrations.providers.cloudflare import CloudflareClient, DemoCloudflareClient
from src.integrations.providers.github import DemoGitHubClient, GitHubClient
from src.integrations.registry import CHECK_PROVIDERS, build_client, declared_providers, provider_for_check
from src.runner import CHECK_REGISTRY


class FakeHttp:
    """Stands in for JsonHttpClient so connector logic is testable offline."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, params))
        value = self.routes.get(path)
        if value is None:
            raise IntegrationError("Provider returned HTTP 404", kind="http_error", status=404)
        if isinstance(value, Exception):
            raise value
        return value

    def get_page(self, path, params=None):
        return self.get(path, params), {}


class RedactionTests(unittest.TestCase):
    def test_credential_shaped_lines_are_dropped(self):
        text = "line one\nAuthorization: Bearer ghp_supersecretvalue\nline three"
        cleaned = redact(text)
        self.assertNotIn("ghp_supersecretvalue", cleaned)
        self.assertIn("[redacted]", cleaned)
        self.assertIn("line one", cleaned)

    def test_output_is_bounded(self):
        self.assertLessEqual(len(redact("x" * 5000)), 400)


class AuthTests(unittest.TestCase):
    def test_missing_environment_variable_is_a_configuration_error(self):
        auth = BearerTokenAuth("NULLEXPERT_TEST_TOKEN_ABSENT", "Test provider")
        with self.assertRaises(ProviderNotConfiguredError):
            auth.headers()

    def test_bearer_header_uses_the_environment_value(self):
        import os
        os.environ["NULLEXPERT_TEST_TOKEN_PRESENT"] = "token-value"
        try:
            headers = BearerTokenAuth("NULLEXPERT_TEST_TOKEN_PRESENT", "Test provider").headers()
            self.assertEqual(headers["Authorization"], "Bearer token-value")
        finally:
            del os.environ["NULLEXPERT_TEST_TOKEN_PRESENT"]


class TransportTests(unittest.TestCase):
    def test_non_https_requests_are_refused(self):
        client = JsonHttpClient("http://insecure.test", {})
        with self.assertRaises(IntegrationError) as caught:
            client.get("/thing")
        self.assertEqual(caught.exception.kind, "insecure_transport")

    def test_unauthorized_is_reported_as_a_credential_error_without_retrying(self):
        attempts = []

        def opener(request, timeout=None):
            attempts.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b""))

        client = JsonHttpClient("https://api.test", {}, sleep=lambda _: None)
        original = http_module.open_url
        http_module.open_url = lambda request, timeout: opener(request, timeout=timeout)
        try:
            with self.assertRaises(CredentialError):
                client.get("/thing")
        finally:
            http_module.open_url = original
        self.assertEqual(len(attempts), 1)

    def test_server_errors_are_retried_then_surfaced(self):
        attempts = []

        def opener(request, timeout=None):
            attempts.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, 503, "Unavailable", {}, io.BytesIO(b""))

        client = JsonHttpClient("https://api.test", {}, max_attempts=3, sleep=lambda _: None)
        original = http_module.open_url
        http_module.open_url = lambda request, timeout: opener(request, timeout=timeout)
        try:
            with self.assertRaises(IntegrationError) as caught:
                client.get("/thing")
        finally:
            http_module.open_url = original
        self.assertEqual(len(attempts), 3)
        self.assertEqual(caught.exception.status, 503)


class GitHubConnectorTests(unittest.TestCase):
    def test_unprotected_default_branch_is_a_finding(self):
        http = FakeHttp({
            "/orgs/example-org/repos": [{"name": "svc", "default_branch": "main", "archived": False, "private": True}],
        })
        client = GitHubClient.__new__(GitHubClient)
        client.organization = "example-org"
        client._http = http
        result = github_branch_protection.run(client)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["findings"][0]["reason"], "Default branch has no protection rule")

    def test_review_and_status_checks_together_are_a_pass(self):
        http = FakeHttp({
            "/orgs/example-org/repos": [{"name": "svc", "default_branch": "main", "archived": False, "private": True}],
            "/repos/example-org/svc/branches/main/protection": {
                "required_pull_request_reviews": {"required_approving_review_count": 2},
                "required_status_checks": {"strict": True, "contexts": ["build"]},
                "allow_force_pushes": {"enabled": False},
            },
        })
        client = GitHubClient.__new__(GitHubClient)
        client.organization = "example-org"
        client._http = http
        result = github_branch_protection.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["compliant_repositories"], ["svc"])

    def test_archived_repositories_are_out_of_scope(self):
        client = DemoGitHubClient()
        result = github_branch_protection.run(client)
        self.assertEqual(result.evidence["repositories_checked"], 3)
        names = [finding["repository"] for finding in result.evidence["findings"]]
        self.assertNotIn("legacy-import", names)

    def test_demo_fixtures_flag_the_weak_repositories(self):
        result = github_branch_protection.run(DemoGitHubClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["compliant_repositories"], ["payments-api"])
        reasons = {finding["repository"]: finding["reason"] for finding in result.evidence["findings"]}
        self.assertIn("force pushes are allowed", reasons["ledger-worker"])

    def test_transport_failure_becomes_check_failed_evidence(self):
        http = FakeHttp({"/orgs/example-org/repos": IntegrationError("Provider returned HTTP 500", status=500)})
        client = GitHubClient.__new__(GitHubClient)
        client.organization = "example-org"
        client._http = http
        result = github_branch_protection.run(client)
        self.assertEqual(result.status, "check_failed")
        self.assertTrue(result.error)

    def test_missing_organization_is_rejected_at_construction(self):
        with self.assertRaises(IntegrationError):
            GitHubClient("")


class CloudflareConnectorTests(unittest.TestCase):
    def test_weak_minimum_tls_fails_the_control(self):
        result = cloudflare_tls_minimum.run(DemoCloudflareClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual(len(result.evidence["findings"]), 1)
        finding = result.evidence["findings"][0]
        self.assertEqual(finding["zone"], "legacy.example.test")
        self.assertIn("minimum TLS version is 1.0", finding["reason"])

    def test_all_strong_zones_pass(self):
        class StrongZones(DemoCloudflareClient):
            def list_zones(self, per_page=50):
                return [{"id": "zone-prod", "name": "example-prod.test", "status": "active"}]

        result = cloudflare_tls_minimum.run(StrongZones())
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["zones_checked"], 1)

    def test_unsuccessful_envelope_is_treated_as_a_failure(self):
        http = FakeHttp({"/zones": {"success": False, "errors": [{"message": "Invalid token"}], "result": None}})
        client = CloudflareClient.__new__(CloudflareClient)
        client._http = http
        with self.assertRaises(IntegrationError) as caught:
            client.list_zones()
        self.assertEqual(caught.exception.kind, "provider_error")

    def test_successful_envelope_is_unwrapped(self):
        http = FakeHttp({"/zones/z1/settings/min_tls_version": {"success": True, "errors": [], "result": {"id": "min_tls_version", "value": "1.2"}}})
        client = CloudflareClient.__new__(CloudflareClient)
        client._http = http
        self.assertEqual(client.get_zone_setting("z1", "min_tls_version")["value"], "1.2")

    def test_inactive_zones_are_out_of_scope(self):
        class WithPendingZone(DemoCloudflareClient):
            def list_zones(self, per_page=50):
                return [
                    {"id": "zone-prod", "name": "example-prod.test", "status": "active"},
                    {"id": "zone-legacy", "name": "legacy.example.test", "status": "pending"},
                ]

        result = cloudflare_tls_minimum.run(WithPendingZone())
        self.assertEqual(result.evidence["zones_checked"], 1)
        self.assertEqual(result.status, "pass")


class RegistryTests(unittest.TestCase):
    def test_every_registered_check_maps_to_a_provider(self):
        for module in CHECK_REGISTRY:
            self.assertIsNotNone(provider_for_check(module), module)

    def test_every_mapped_provider_is_declared(self):
        declared = {provider["id"] for provider in declared_providers()}
        for provider_id in CHECK_PROVIDERS.values():
            self.assertIn(provider_id, declared)

    def test_declared_providers_record_docs_and_read_only_scopes(self):
        for provider in declared_providers():
            self.assertTrue(provider["docs_url"].startswith("https://"), provider["id"])
            self.assertTrue(provider["api_root"].startswith("https://"), provider["id"])
            self.assertTrue(provider["required_scopes"], provider["id"])

    def test_demo_clients_are_available_for_the_new_connectors(self):
        self.assertIsInstance(build_client("github", {}, demo=True), DemoGitHubClient)
        self.assertIsInstance(build_client("cloudflare", {}, demo=True), DemoCloudflareClient)

    def test_unknown_provider_is_rejected(self):
        with self.assertRaises(ProviderNotConfiguredError):
            build_client("not-a-provider", {})

    def test_live_client_without_configuration_is_rejected(self):
        with self.assertRaises(ProviderNotConfiguredError):
            build_client("github", {"github": {}})
        with self.assertRaises(ProviderNotConfiguredError):
            build_client("entra", {"entra": {}})

    def test_no_secret_value_appears_in_a_provider_declaration(self):
        blob = json.dumps(declared_providers()).lower()
        for hint in ("secret", "password", "bearer "):
            self.assertNotIn(hint, blob)

    def test_registry_has_36_providers_and_73_checks_with_demo_clients(self):
        providers = declared_providers()
        self.assertEqual(len(providers), 36)
        self.assertEqual(len(CHECK_REGISTRY), 73)
        self.assertEqual(len(CHECK_PROVIDERS), 73)
        for provider in providers:
            client = build_client(provider["id"], {}, demo=True)
            self.assertIsNotNone(client, provider["id"])

    def test_resolve_clients_forwards_inventory_cache_to_builders(self):
        from unittest import mock
        from src.integrations.cache import ProviderInventoryCache
        from src.runner import resolve_clients

        cache = ProviderInventoryCache()
        seen = {}

        def fake_build_client(provider_id, config, demo=False, **kwargs):
            seen["provider_id"] = provider_id
            seen["cache"] = kwargs.get("cache")
            return DemoGitHubClient()

        with mock.patch("src.runner.build_client", side_effect=fake_build_client):
            client_for = resolve_clients({}, demo=True, cache=cache)
            client = client_for("github_branch_protection")
        self.assertIsInstance(client, DemoGitHubClient)
        self.assertEqual(seen["provider_id"], "github")
        self.assertIs(seen["cache"], cache)

    def test_mcp_http_get_returns_405_with_allow_and_protocol_version_headers(self):
        from types import SimpleNamespace
        from src.dashboard.app import DashboardHandler

        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = "/api/v1/mcp"
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = {}
        handler.server = SimpleNamespace(state=SimpleNamespace(config={}, router=None, rate_limiter=None))
        handler.wfile = io.BytesIO()
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].update({key: value})
        handler.end_headers = lambda: None

        handled = handler._dispatch_api("GET")
        self.assertTrue(handled)
        self.assertEqual(response["status"], 405)
        self.assertEqual(response["headers"].get("Allow"), "POST")
        self.assertEqual(response["headers"].get("MCP-Protocol-Version"), "2025-03-26")
        payload = json.loads(handler.wfile.getvalue().decode("utf-8"))
        self.assertEqual(payload["error"], "method_not_allowed")

    def test_mcp_http_post_includes_protocol_version_header(self):
        from types import SimpleNamespace
        from src.dashboard.app import DashboardHandler

        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'

        class _FakeRouter:
            def resolve_route(self, method, path):
                if method == "POST" and path == "/api/v1/mcp":
                    return (lambda _req: (200, {"jsonrpc": "2.0", "id": 1, "result": {}})), {}, 65536
                return None

        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = "/api/v1/mcp"
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = {"Content-Length": str(len(body)), "Content-Type": "application/json"}
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler.server = SimpleNamespace(
            state=SimpleNamespace(config={}, router=_FakeRouter(), app_store=None, rate_limiter=None)
        )
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].update({key: value})
        handler.end_headers = lambda: None

        handled = handler._dispatch_api("POST")
        self.assertTrue(handled)
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["headers"].get("MCP-Protocol-Version"), "2025-03-26")


if __name__ == "__main__":
    unittest.main()
