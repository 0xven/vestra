"""Unit tests for Stage 1 connector and tests-engine foundation helpers.

Covers stdlib HTTP POST/SSE, SSRF host/URL validation, ApiKey/Basic/OAuth2/paired
auth helpers, modular plugin registration and probing in registry/sdk, extended
secret redaction, generic entity extraction, and dynamic CHECK_METADATA sync.
"""

import base64
import io
import json
import os
import types
import unittest
import urllib.error
from unittest import mock

from src.integrations import http as http_module
from src.integrations.auth import (
    ApiKeyHeaderAuth,
    BasicTokenAuth,
    OAuth2ClientCredentialsAuth,
    parse_paired_secret,
)
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.cache import ProviderInventoryCache
from src.integrations.http import (
    JsonHttpClient,
    parse_sse_json_events,
    validate_public_https_host,
    validate_public_https_url,
)
from src.integrations.providers.cloudflare import CloudflareClient
from src.integrations.providers.github import GitHubClient
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS, _Provider, build_client
from src.integrations.sdk import get_connector_setup_schema, redact_secret, test_provider_connection
from src.tests_engine import entities as engine_entities
from src.tests_engine import registry as engine_registry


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


class SsrfValidationTests(unittest.TestCase):
    def test_valid_public_hosts_and_urls(self):
        self.assertEqual(validate_public_https_host("Acme.Example.COM"), "acme.example.com")
        self.assertEqual(
            validate_public_https_url("https://API.Example.com:443/v1/mcp/"),
            "https://api.example.com/v1/mcp",
        )
        self.assertEqual(
            validate_public_https_url("https://k8s.example.com:6443/"),
            "https://k8s.example.com:6443",
        )

    def test_rejects_private_loopback_metadata_and_malformed_hosts(self):
        bad_hosts = [
            "127.0.0.1",
            "169.254.169.254",
            "0x7f.0.0.0x1",
            "127.0.0.0x1",
            "169.254.169.0xfe",
            "0xa9.0xfe.0xa9.0xfe",
            "2130706433",
            "0177.0.0.1",
            "127.1",
            "foo.0xfe",
            "10.0.0.1",
            "192.168.1.10",
            "172.16.0.5",
            "8.8.8.8",
            "::1",
            "[::1]",
            "fe80::1",
            "fc00::1",
            "localhost",
            "api.localhost",
            "service.local",
            "metadata.google.internal",
            "db.internal",
            "host.arpa",
            "intranet",
            "https://acme.example.com",
            "acme.example.com:443",
            "acme.example.com/path",
            "user@acme.example.com",
            "acme.example.com\r\nX-Injected: 1",
        ]
        for host in bad_hosts:
            with self.assertRaises(IntegrationError, msg=host):
                validate_public_https_host(host)

        with self.assertRaises(ProviderNotConfiguredError):
            validate_public_https_host("   ")

    def test_rejects_insecure_and_ssrf_urls(self):
        with self.assertRaises(IntegrationError) as caught:
            validate_public_https_url("http://api.example.com/mcp")
        self.assertEqual(caught.exception.kind, "insecure_transport")

        bad_urls = [
            "https://user:pass@api.example.com/mcp",
            "https://api.example.com/mcp?token=1",
            "https://api.example.com/mcp#frag",
            "https://169.254.169.254/latest/meta-data",
            "https://169.254.169.0xfe/latest/meta-data",
            "https://0xa9.0xfe.0xa9.0xfe/latest/meta-data",
            "https://0x7f.0.0.0x1/mcp",
            "https://127.0.0.0x1/mcp",
            "https://2130706433/mcp",
            "https://0177.0.0.1/mcp",
            "https://127.0.0.1:8443/mcp",
            "https://[::1]/mcp",
            "https://localhost/mcp",
            "https://svc.internal/mcp",
            "https://api.example.com:99999/mcp",
            "https://api.example.com/mcp\nEvil: 1",
        ]
        for url in bad_urls:
            with self.assertRaises(IntegrationError, msg=url):
                validate_public_https_url(url)

        with self.assertRaises(IntegrationError):
            validate_public_https_url("https://api.example.com/path", allow_path=False)
        with self.assertRaises(IntegrationError):
            validate_public_https_url("https://api.example.com:8443", allow_port=False)


class HttpPostAndSseTests(unittest.TestCase):
    def test_parse_sse_json_events(self):
        raw = (
            ": keep-alive comment\n\n"
            "event: message\n"
            'data: {"jsonrpc":"2.0","id":1,\n'
            'data: "result":{"ok":true}}\n\n'
            "data: [DONE]\n\n"
            'data: {"jsonrpc":"2.0","id":2,"result":{"count":3}}\n'
        ).encode("utf-8")
        events = parse_sse_json_events(raw)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["result"]["ok"], True)
        self.assertEqual(events[1]["result"]["count"], 3)

        with self.assertRaises(IntegrationError) as bad_json:
            parse_sse_json_events(b"data: not-json\n\n")
        self.assertEqual(bad_json.exception.kind, "malformed_response")

    def test_post_json_supports_json_sse_empty_202_and_dynamic_auth(self):
        seen_requests = []

        def fake_open(request, timeout):
            seen_requests.append((request.get_method(), request.full_url, dict(request.header_items()), request.data))
            if request.full_url.endswith("/rpc-json"):
                return _FakeResponse({"data": {"ok": True}}, status=200, headers={"Content-Type": "application/json"})
            if request.full_url.endswith("/rpc-sse"):
                return _FakeResponse(
                    'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"tools":[]}}\n\n',
                    status=200,
                    headers={"Content-Type": "text/event-stream; charset=utf-8", "Mcp-Session-Id": "sess-1"},
                )
            if request.full_url.endswith("/rpc-notify"):
                return _FakeResponse(b"", status=202, headers={})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        auth = ApiKeyHeaderAuth("X-Api-Key", None, "Demo", direct_value="key-secret-123")
        client = JsonHttpClient("https://api.example.com", {"Accept": "application/json"}, auth=auth, sleep=lambda _: None)

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            payload, _hdrs = client.post_json("/rpc-json", {"query": "{ viewer { id } }"})
            self.assertEqual(payload, {"data": {"ok": True}})

            sse_payload, sse_hdrs = client.post_json(
                "/rpc-sse",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                extra_headers={"Accept": "application/json, text/event-stream", "Mcp-Session-Id": "sess-0"},
            )
            self.assertEqual(sse_payload["result"]["tools"], [])
            self.assertEqual(sse_hdrs["Mcp-Session-Id"], "sess-1")

            notify_payload, _ = client.post_json("/rpc-notify", {"jsonrpc": "2.0", "method": "notifications/initialized"})
            self.assertIsNone(notify_payload)

        self.assertEqual(seen_requests[0][0], "POST")
        headers_0 = {k.lower(): v for k, v in seen_requests[0][2].items()}
        self.assertEqual(headers_0["x-api-key"], "key-secret-123")
        self.assertEqual(headers_0["content-type"], "application/json")
        headers_1 = {k.lower(): v for k, v in seen_requests[1][2].items()}
        self.assertEqual(headers_1["accept"], "application/json, text/event-stream")
        self.assertEqual(headers_1["mcp-session-id"], "sess-0")

    def test_post_json_refuses_other_hosts_and_maps_401(self):
        client = JsonHttpClient("https://api.example.com", {}, sleep=lambda _: None)
        with self.assertRaises(IntegrationError) as caught:
            client.post_json("https://evil.example.com/steal", {})
        self.assertEqual(caught.exception.kind, "insecure_transport")

        def fail_401(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b""))

        with mock.patch.object(http_module, "open_url", side_effect=fail_401):
            with self.assertRaises(CredentialError):
                client.post_json("/graphql", {"query": "{}"})


class AuthHelpersTests(unittest.TestCase):
    def test_api_key_header_auth_and_crlf_rejection(self):
        os.environ["VESTRA_TEST_API_KEY"] = "k_abc123"
        try:
            auth = ApiKeyHeaderAuth("Authorization", "VESTRA_TEST_API_KEY", "Snyk", prefix="token ")
            self.assertEqual(auth.headers(), {"Authorization": "token k_abc123"})
        finally:
            os.environ.pop("VESTRA_TEST_API_KEY", None)

        bad = ApiKeyHeaderAuth("Fastly-Key", None, "Fastly", direct_value="abc\r\nX-Bad: 1")
        with self.assertRaises(CredentialError):
            bad.headers()

    def test_basic_token_auth(self):
        auth = BasicTokenAuth("bot@example.com", None, "BambooHR", direct_value="secret_key_99")
        expected = base64.b64encode(b"bot@example.com:secret_key_99").decode("ascii")
        self.assertEqual(auth.headers(), {"Authorization": "Basic %s" % expected})

        with self.assertRaises(ProviderNotConfiguredError):
            BasicTokenAuth("", None, "BambooHR", direct_value="x")
        with self.assertRaises(CredentialError):
            BasicTokenAuth("bad:user", None, "BambooHR", direct_value="x")

    def test_parse_paired_secret(self):
        self.assertEqual(parse_paired_secret("dd_api_123:dd_app_456", "API key", "App key"), ("dd_api_123", "dd_app_456"))
        self.assertEqual(parse_paired_secret("dd_api_123\ndd_app_456", "API key", "App key"), ("dd_api_123", "dd_app_456"))
        with self.assertRaises(ProviderNotConfiguredError):
            parse_paired_secret("", "API key", "App key")
        with self.assertRaises(CredentialError):
            parse_paired_secret("only_one_part", "API key", "App key")
        with self.assertRaises(CredentialError):
            parse_paired_secret("a\nb\nc", "API key", "App key")

    def test_oauth2_client_credentials_caches_refreshes_and_supports_json_or_basic(self):
        now = {"t": 1000.0}
        calls = []

        def fake_open(request, timeout):
            calls.append((request.full_url, dict(request.header_items()), request.data))
            return _FakeResponse({"access_token": "tok_%d" % len(calls), "expires_in": 120})

        auth = OAuth2ClientCredentialsAuth(
            "https://auth.example.com/oauth/token",
            "cid-1",
            None,
            "DemoOAuth",
            direct_value="super_secret_oauth_val",
            audience="https://api.example.com/v2/",
            form_encoded=False,
            clock=lambda: now["t"],
        )

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            self.assertEqual(auth.headers(), {"Authorization": "Bearer tok_1"})
            # Cached within expiry window (expires_in=120 -> 60s cached).
            now["t"] = 1030.0
            self.assertEqual(auth.headers(), {"Authorization": "Bearer tok_1"})
            self.assertEqual(len(calls), 1)
            # Expired after 60s skew -> refreshes.
            now["t"] = 1070.0
            self.assertEqual(auth.headers(), {"Authorization": "Bearer tok_2"})
            self.assertEqual(len(calls), 2)

        body_json = json.loads(calls[0][2].decode("utf-8"))
        self.assertEqual(body_json["grant_type"], "client_credentials")
        self.assertEqual(body_json["audience"], "https://api.example.com/v2/")

        # Basic-auth form-encoded variant.
        basic_calls = []

        def fake_basic_open(request, timeout):
            basic_calls.append((dict(request.header_items()), request.data.decode("utf-8")))
            return _FakeResponse({"access_token": "tok_basic", "expires_in": 3600})

        basic_auth = OAuth2ClientCredentialsAuth(
            "https://auth.example.com/oauth2/v2/token",
            "cid-2",
            None,
            "OneLogin",
            direct_value="sec-2",
            use_basic_auth=True,
        )
        with mock.patch.object(http_module, "open_url", side_effect=fake_basic_open):
            self.assertEqual(basic_auth.token(), "tok_basic")
        hdrs = {k.lower(): v for k, v in basic_calls[0][0].items()}
        self.assertTrue(hdrs["authorization"].startswith("Basic "))
        self.assertNotIn("client_secret", basic_calls[0][1])

        # 401 maps to CredentialError without leaking secret.
        def fail_401(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b""))

        auth.invalidate()
        with mock.patch.object(http_module, "open_url", side_effect=fail_401):
            with self.assertRaises(CredentialError) as exc_ctx:
                auth.token()
        self.assertNotIn("super_secret_oauth_val", str(exc_ctx.exception))


class PluginRegistryAndSdkTests(unittest.TestCase):
    def test_plugin_setup_schema_probe_and_cache_injection(self):
        plugin_spec = ProviderSpec(
            id="demo_plugin",
            name="Demo Plugin",
            vendor="Demo Vendor",
            docs_url="https://docs.example.com/api",
            auth="api_key_header",
            api_root="https://api.example.com",
            required_scopes=["read:inventory"],
            capabilities=["inventory check"],
            required_env=["NULLEXPERT_DEMO_PLUGIN_KEY"],
            required_config=["org_slug"],
        )
        plugin_schema = {
            "category": "Cloud Infrastructure",
            "summary": "Reads Demo Plugin inventory.",
            "setup_steps": ["Step 1.", "Step 2.", "Step 3.", "Step 4."],
            "config_fields": [
                {
                    "name": "org_slug",
                    "label": "Organization slug",
                    "placeholder": "acme",
                    "required": True,
                    "help_text": "Target organization identifier.",
                }
            ],
            "secret_fields": [
                {
                    "name": "api_key",
                    "label": "API key",
                    "placeholder": "Paste API key",
                    "help_text": "Write-only API key stored encrypted.",
                }
            ],
        }

        class _PluginClient:
            def __init__(self, settings):
                self.org_slug = settings.get("org_slug")
                self.secret = settings.get("_secret_value")
                self.attached_cache = None

            def attach_cache(self, cache):
                self.attached_cache = cache

        class _DemoClient:
            pass

        def _probe(client):
            return "Connected to Demo Plugin '%s'." % client.org_slug, {"org_slug": client.org_slug, "ok_flag": True}

        provider_entry = _Provider(
            plugin_spec,
            lambda settings: _PluginClient(settings),
            _DemoClient,
            plugin_schema,
            _probe,
        )

        with mock.patch.dict(PROVIDERS, {"demo_plugin": provider_entry}), mock.patch.dict(
            CHECK_PROVIDERS, {"demo_plugin_check": "demo_plugin"}
        ):
            schema = get_connector_setup_schema("demo_plugin")
            self.assertIsNotNone(schema)
            self.assertEqual(schema["provider_id"], "demo_plugin")
            self.assertEqual(schema["name"], "Demo Plugin")
            self.assertEqual(schema["auth_kind"], "api_key_header")
            self.assertEqual(schema["required_scopes"], ["read:inventory"])
            self.assertEqual(schema["check_modules"], ["demo_plugin_check"])

            probe = test_provider_connection("demo_plugin", {"org_slug": "acme"}, "tok_demo_999")
            self.assertTrue(probe["ok"])
            self.assertEqual(probe["message"], "Connected to Demo Plugin 'acme'.")
            self.assertEqual(probe["details"], {"org_slug": "acme", "ok_flag": True})

            cache = ProviderInventoryCache()
            built = build_client("demo_plugin", {"demo_plugin": {"org_slug": "acme"}}, cache=cache)
            self.assertIs(built.attached_cache, cache)

    def test_redact_secret_scrubs_new_header_schemes_and_paired_secrets(self):
        raw = (
            "Failed with ApiToken s1_secret_abc and Token token=pd_tok_xyz "
            "DD-API-KEY: dd_api_secret_111\nDD-APPLICATION-KEY: dd_app_secret_222\n"
            "Fastly-Key: fk_secret_333\nCircle-Token: ct_secret_444\n"
            "x-api-key: jc_secret_555\nPRIVATE-TOKEN: gl_secret_666"
        )
        cleaned = redact_secret(raw, "dd_api_secret_111:dd_app_secret_222")
        for leaked in (
            "s1_secret_abc",
            "pd_tok_xyz",
            "dd_api_secret_111",
            "dd_app_secret_222",
            "fk_secret_333",
            "ct_secret_444",
            "jc_secret_555",
            "gl_secret_666",
        ):
            self.assertNotIn(leaked, cleaned)
        self.assertIn("[redacted]", cleaned)

    def test_http_redact_scrubs_basic_and_aws_sigv4_credentials(self):
        b64 = base64.b64encode(b"user@example.test:super_secret_val").decode("ascii")
        raw = (
            "safe line one\n"
            "Upstream rejected Basic %s\n"
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261212/us-east-1/iam/aws4_request, Signature=deadbeef1234\n"
            "safe line two" % b64
        )
        cleaned = http_module.redact(raw)
        self.assertNotIn(b64, cleaned)
        self.assertNotIn("deadbeef1234", cleaned)
        self.assertNotIn("AWS4-HMAC-SHA256", cleaned)
        self.assertIn("[redacted]", cleaned)
        self.assertIn("safe line one", cleaned)
        self.assertIn("safe line two", cleaned)

    def test_github_and_cloudflare_user_agents_rebranded_to_vestra(self):
        gh = GitHubClient("acme", token_value="ghp" + "_test_token")
        cf = CloudflareClient(token_value="cf_test_token")
        self.assertEqual(gh._http._headers["User-Agent"], "Vestra-Compliance/0.3")
        self.assertEqual(cf._http._headers["User-Agent"], "Vestra-Compliance/0.3")


class TestsEngineFoundationTests(unittest.TestCase):
    def test_generic_entity_extraction_fallback_for_modular_checks(self):
        payload = {
            "evidence": {
                "total": 3,
                "passing_count": 2,
                "failing_count": 1,
                "entities": [
                    {
                        "id": "bucket-ok",
                        "name": "prod-logs",
                        "resource_type": "gcs_bucket",
                        "status": "passing",
                        "reason": "",
                        "location": "US",
                    },
                    {
                        "id": "bucket-bad",
                        "name": "public-assets",
                        "resource_type": "gcs_bucket",
                        "status": "failing",
                        "reason": "Public access prevention is inherited instead of enforced",
                    },
                ],
            }
        }
        extracted = engine_entities.extract_vendor_entities("gcp_gcs_public_access", payload)
        self.assertEqual(extracted["passing_count"], 2)
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["total_count"], 3)
        # Failing entity is sorted first.
        self.assertEqual(extracted["entities"][0]["resource_key"], "gcs_bucket:bucket-bad")
        self.assertEqual(extracted["entities"][0]["status"], "failing")
        self.assertEqual(extracted["entities"][1]["resource_key"], "gcs_bucket:bucket-ok")
        self.assertEqual(extracted["entities"][1]["status"], "passing")

        # Unknown module without an entities list still yields empty counts.
        empty = engine_entities.extract_vendor_entities("unknown_module", {"evidence": {"foo": "bar"}})
        self.assertEqual(empty, {"entities": [], "passing_count": 0, "failing_count": 0, "total_count": 0})

    def test_dynamic_check_metadata_sync_and_clean_vestra_copy(self):
        for module, meta in engine_registry.TEST_METADATA.items():
            blob = json.dumps(meta, ensure_ascii=False)
            self.assertNotIn("NullExpert", blob, module)
            self.assertNotIn("\u2014", blob, module)

        fake_mod = types.ModuleType("src.checks._fake_foundation_check")
        fake_mod.CHECK_METADATA = {
            "title": "Fake modular check",
            "description": "Verifies dynamic CHECK_METADATA registration.",
            "category": "Cloud Infrastructure",
            "provider": "gcp",
            "sla_hours": 24,
            "remediation_steps": ["Step 1", "Step 2", "Step 3"],
        }

        def fake_run(_client):
            return None

        fake_run.__module__ = fake_mod.__name__
        with mock.patch.dict("sys.modules", {fake_mod.__name__: fake_mod}), mock.patch.dict(
            engine_registry.TEST_METADATA, {}, clear=False
        ):
            engine_registry.sync_check_metadata({"fake_foundation_check": fake_run})
            self.assertIn("fake_foundation_check", engine_registry.TEST_METADATA)
            self.assertEqual(engine_registry.TEST_METADATA["fake_foundation_check"]["provider"], "gcp")
            self.assertEqual(engine_registry.TEST_METADATA["fake_foundation_check"]["sla_hours"], 24)
            engine_registry.TEST_METADATA.pop("fake_foundation_check", None)


if __name__ == "__main__":
    unittest.main()
