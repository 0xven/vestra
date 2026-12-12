"""Unit tests for Wave 2B CSPM, MDM, and People/HRIS connectors and checks.

Covers:
  Providers: wiz, kandji, jamf, bamboohr, rippling
  Checks: wiz_critical_issues, wiz_cloud_account_scanning,
          kandji_device_encryption, kandji_os_compliance,
          jamf_filevault_encryption, jamf_endpoint_compliance,
          bamboohr_workforce_offboarding, rippling_employee_lifecycle

Verifies every mandatory contract:
  - ProviderSpec id/name adjacency, forbidden words, docs/api_root/scopes
  - SETUP_SCHEMA shape and Connector SDK composition
  - SSRF host/URL/slug validation refusal
  - User-Agent header (`Vestra-Compliance/0.3`)
  - Auth headers (OAuth 2.0 client_credentials, Bearer, Basic api_key:x)
  - Nested config, env-var resolution, and `provider_configured()`
  - Pagination, pagination limits, inventory cache deduplication, error mapping
  - probe_connection & DemoClient
  - Check pass / fail / empty (check_failed) / error (check_failed) / capping
  - CHECK_METADATA and canonical entity extraction via `_extract_standard_entities`
  - Zero em dashes and zero NullExpert brand leakage
"""

import base64
import json
import os
import re
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from src.checks import (
    bamboohr_workforce_offboarding,
    jamf_endpoint_compliance,
    jamf_filevault_encryption,
    kandji_device_encryption,
    kandji_os_compliance,
    rippling_employee_lifecycle,
    wiz_cloud_account_scanning,
    wiz_critical_issues,
)
from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.cache import ProviderInventoryCache
from src.integrations.providers import bamboohr, jamf, kandji, rippling, wiz
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS, _Provider, provider_configured
from src.integrations.sdk import _compose_setup_schema, test_provider_connection
from src.tests_engine import entities as engine_entities
from src.tests_engine import registry as engine_registry

REPO_ROOT = Path(__file__).resolve().parent.parent
PROVIDER_MODULES = [wiz, kandji, jamf, bamboohr, rippling]
CHECK_MODULES = [
    (wiz_critical_issues, "wiz", "11.3.1"),
    (wiz_cloud_account_scanning, "wiz", "12.5.1"),
    (kandji_device_encryption, "kandji", "3.5.1"),
    (kandji_os_compliance, "kandji", "2.2.1"),
    (jamf_filevault_encryption, "jamf", "3.5.1"),
    (jamf_endpoint_compliance, "jamf", "2.2.1"),
    (bamboohr_workforce_offboarding, "bamboohr", "8.2.5"),
    (rippling_employee_lifecycle, "rippling", "8.2.5"),
]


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


def _utc_iso_hours_ago(hours: int) -> str:
    when = datetime.now(timezone.utc) - timedelta(hours=hours)
    return when.isoformat(timespec="seconds").replace("+00:00", "Z")


def _utc_date_offset(days: int) -> str:
    return (datetime.now(timezone.utc).date() + timedelta(days=days)).isoformat()


class ProviderAndCheckContractTests(unittest.TestCase):
    def test_provider_specs_match_static_parser_and_forbidden_word_contracts(self):
        id_name_re = re.compile(r'\bid="(\w+)",\s*name="([^"]+)"')
        expected = {
            "wiz": ("Wiz", "oauth2_client_credentials", ["api_endpoint", "client_id"]),
            "kandji": ("Kandji", "bearer_token", ["subdomain"]),
            "jamf": ("Jamf Pro", "oauth2_client_credentials", ["domain", "client_id"]),
            "bamboohr": ("BambooHR", "basic_token", ["company_domain"]),
            "rippling": ("Rippling", "bearer_token", []),
        }
        for mod in PROVIDER_MODULES:
            spec = mod.SPEC
            exp_name, exp_auth, exp_cfg = expected[spec.id]
            self.assertEqual(spec.name, exp_name)
            self.assertEqual(spec.auth, exp_auth)
            self.assertEqual(spec.required_config, exp_cfg)
            self.assertTrue(spec.docs_url.startswith("https://"), spec.id)
            self.assertTrue(spec.api_root.startswith("https://"), spec.id)
            self.assertTrue(spec.required_scopes, spec.id)
            self.assertTrue(spec.required_env, spec.id)
            self.assertRegex(spec.id, r"^[a-z0-9_]+$")

            # Verify adjacent id="..." and name="..." in source (required by site/test/repo.ts).
            src_path = REPO_ROOT / "src" / "integrations" / "providers" / ("%s.py" % spec.id)
            src_text = src_path.read_text(encoding="utf-8")
            matches = dict(id_name_re.findall(src_text))
            self.assertEqual(matches.get(spec.id), spec.name, spec.id)

            # Verify SPEC.as_dict() and required_env contain zero forbidden words.
            spec_blob = json.dumps(spec.as_dict(), ensure_ascii=False).lower()
            env_blob = json.dumps(spec.required_env, ensure_ascii=False).lower()
            for forbidden in ("secret", "password", "bearer "):
                self.assertNotIn(forbidden, spec_blob, "%s spec contained %s" % (spec.id, forbidden))
                self.assertNotIn(forbidden, env_blob, "%s required_env contained %s" % (spec.id, forbidden))
            self.assertNotIn("nullexpert", spec_blob, spec.id)
            self.assertNotIn("\u2014", src_text, spec.id)

    def test_setup_schemas_match_connector_sdk_contract(self):
        expected_categories = {
            "wiz": "Cloud Security Posture",
            "kandji": "Device Management (MDM)",
            "jamf": "Device Management (MDM)",
            "bamboohr": "People & HRIS",
            "rippling": "People & HRIS",
        }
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
        for mod in PROVIDER_MODULES:
            composed = _compose_setup_schema(mod.SPEC.id, mod.SPEC, mod.SETUP_SCHEMA)
            self.assertTrue(required_keys.issubset(composed.keys()), mod.SPEC.id)
            self.assertEqual(composed["category"], expected_categories[mod.SPEC.id])
            self.assertGreaterEqual(len(composed["setup_steps"]), 4, mod.SPEC.id)
            self.assertLessEqual(len(composed["setup_steps"]), 5, mod.SPEC.id)
            self.assertTrue(composed["secret_fields"], mod.SPEC.id)
            for field in composed["config_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "required", "help_text"},
                    mod.SPEC.id,
                )
            for field in composed["secret_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "help_text"},
                    mod.SPEC.id,
                )
            serialized = json.dumps(composed, ensure_ascii=False)
            self.assertNotIn("\u2014", serialized, mod.SPEC.id)
            self.assertNotIn("NullExpert", serialized, mod.SPEC.id)

    def test_check_metadata_and_source_copy_contracts(self):
        required_meta_keys = {"title", "description", "category", "provider", "sla_hours", "remediation_steps"}
        for mod, expected_provider, expected_control in CHECK_MODULES:
            self.assertEqual(mod.CONTROL_ID, expected_control)
            self.assertEqual(mod.CHECK_MODULE, mod.__name__.rsplit(".", 1)[-1])
            meta = mod.CHECK_METADATA
            self.assertTrue(required_meta_keys.issubset(meta.keys()), mod.CHECK_MODULE)
            self.assertEqual(meta["provider"], expected_provider)
            self.assertGreaterEqual(len(meta["remediation_steps"]), 3)
            self.assertLessEqual(len(meta["remediation_steps"]), 4)
            self.assertTrue(
                any("Vestra" in step for step in meta["remediation_steps"]),
                "%s remediation_steps must mention Vestra" % mod.CHECK_MODULE,
            )

            meta_blob = json.dumps(meta, ensure_ascii=False)
            self.assertNotIn("\u2014", meta_blob, mod.CHECK_MODULE)
            self.assertNotIn("NullExpert", meta_blob, mod.CHECK_MODULE)

            src_path = REPO_ROOT / "src" / "checks" / ("%s.py" % mod.CHECK_MODULE)
            src_text = src_path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", src_text, mod.CHECK_MODULE)
            self.assertNotIn("NullExpert", src_text, mod.CHECK_MODULE)

            extracted_meta = engine_registry._extract_module_metadata(mod.CHECK_MODULE, mod.run)
            self.assertIsNotNone(extracted_meta)
            self.assertEqual(extracted_meta["provider"], expected_provider)

    def test_live_clients_use_vestra_user_agent_and_nested_config(self):
        clients = [
            wiz.build_client({"wiz": {"api_endpoint": "https://api.us1.app.wiz.io/graphql", "client_id": "cid"}}, "cred"),
            kandji.build_client({"kandji": {"subdomain": "acme"}}, "tok"),
            jamf.build_client({"jamf": {"domain": "acme.jamfcloud.com", "client_id": "cid"}}, "cred"),
            bamboohr.build_client({"bamboohr": {"company_domain": "acme"}}, "key"),
            rippling.build_client({"rippling": {}}, "tok"),
        ]
        for client in clients:
            self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

    def test_provider_configured_reflects_env_vars_without_network_calls(self):
        plugin_entries = {
            mod.SPEC.id: _Provider(mod.SPEC, mod.build_client, mod.DemoClient, mod.SETUP_SCHEMA, mod.probe_connection)
            for mod in PROVIDER_MODULES
        }
        configs = {
            "wiz": {"wiz": {"api_endpoint": "https://api.us1.app.wiz.io/graphql", "client_id": "cid"}},
            "kandji": {"kandji": {"subdomain": "acme"}},
            "jamf": {"jamf": {"domain": "acme.jamfcloud.com", "client_id": "cid"}},
            "bamboohr": {"bamboohr": {"company_domain": "acme"}},
            "rippling": {"rippling": {}},
        }
        env_vars = {
            "wiz": wiz.DEFAULT_CREDENTIAL_ENV_VAR,
            "kandji": kandji.DEFAULT_TOKEN_ENV_VAR,
            "jamf": jamf.DEFAULT_CREDENTIAL_ENV_VAR,
            "bamboohr": bamboohr.DEFAULT_API_KEY_ENV_VAR,
            "rippling": rippling.DEFAULT_TOKEN_ENV_VAR,
        }
        with mock.patch.dict(PROVIDERS, plugin_entries):
            for pid, cfg in configs.items():
                env_name = env_vars[pid]
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop(env_name, None)
                    self.assertFalse(provider_configured(pid, cfg), pid)
                with mock.patch.dict(os.environ, {env_name: "env-cred-val"}, clear=False):
                    self.assertTrue(provider_configured(pid, cfg), pid)


class SsrfAndConfigValidationTests(unittest.TestCase):
    def test_wiz_ssrf_and_missing_config_refusal(self):
        with self.assertRaises(ProviderNotConfiguredError):
            wiz.build_client({"api_endpoint": "", "client_id": "cid"}, "cred")
        with self.assertRaises(ProviderNotConfiguredError):
            wiz.build_client({"api_endpoint": "https://api.us1.app.wiz.io/graphql", "client_id": ""}, "cred")
        with self.assertRaises(ProviderNotConfiguredError):
            wiz.build_client({"api_endpoint": "https://api.us1.app.wiz.io/graphql", "client_id": "cid"}, "   ")

        bad_urls = [
            "http://api.us1.app.wiz.io/graphql",
            "https://169.254.169.254/latest/meta-data",
            "https://127.0.0.1/graphql",
            "https://[::1]/graphql",
            "https://localhost/graphql",
            "https://wiz.internal/graphql",
            "https://user:pass@api.us1.app.wiz.io/graphql",
            "https://api.us1.app.wiz.io/graphql?debug=1",
        ]
        for bad in bad_urls:
            with self.assertRaises(IntegrationError, msg=bad):
                wiz.build_client({"api_endpoint": bad, "client_id": "cid"}, "cred")
            with self.assertRaises(IntegrationError, msg="auth_url=" + bad):
                wiz.build_client(
                    {"api_endpoint": "https://api.us1.app.wiz.io/graphql", "client_id": "cid", "auth_url": bad},
                    "cred",
                )

    def test_kandji_ssrf_and_slug_refusal(self):
        with self.assertRaises(ProviderNotConfiguredError):
            kandji.build_client({}, "tok")
        with self.assertRaises(ProviderNotConfiguredError):
            kandji.build_client({"subdomain": "acme"}, "   ")

        bad_slugs = [
            "169.254.169.254",
            "acme.evil.com",
            "https://acme.api.kandji.io",
            "acme/../../etc",
            "acme@evil",
            "acme:8443",
            "-leading",
            "trailing-",
            "acme\r\nX-Test: 1",
        ]
        for bad in bad_slugs:
            with self.assertRaises(IntegrationError, msg=bad):
                kandji.build_client({"subdomain": bad}, "tok")

    def test_jamf_ssrf_and_domain_refusal(self):
        with self.assertRaises(ProviderNotConfiguredError):
            jamf.build_client({"domain": "", "client_id": "cid"}, "cred")
        with self.assertRaises(ProviderNotConfiguredError):
            jamf.build_client({"domain": "acme.jamfcloud.com", "client_id": ""}, "cred")

        bad_domains = [
            "https://acme.jamfcloud.com",
            "http://acme.jamfcloud.com",
            "169.254.169.254",
            "127.0.0.1",
            "10.0.0.5",
            "::1",
            "localhost",
            "jamf.local",
            "jamf.internal",
            "acme.jamfcloud.com/api",
            "acme.jamfcloud.com:8443",
            "user@acme.jamfcloud.com",
        ]
        for bad in bad_domains:
            with self.assertRaises(IntegrationError, msg=bad):
                jamf.build_client({"domain": bad, "client_id": "cid"}, "cred")

    def test_bamboohr_ssrf_and_slug_refusal(self):
        with self.assertRaises(ProviderNotConfiguredError):
            bamboohr.build_client({}, "key")
        with self.assertRaises(ProviderNotConfiguredError):
            bamboohr.build_client({"company_domain": "acme"}, "")

        bad_domains = [
            "../evil",
            "acme.bamboohr.com",
            "https://api.bamboohr.com",
            "169.254.169.254",
            "acme?foo=bar",
            "acme#frag",
            "acme/v1",
            "-bad",
            "bad-",
        ]
        for bad in bad_domains:
            with self.assertRaises(IntegrationError, msg=bad):
                bamboohr.build_client({"company_domain": bad}, "key")

    def test_rippling_ssrf_and_missing_token_refusal(self):
        with self.assertRaises(ProviderNotConfiguredError):
            rippling.build_client({}, "   ")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(rippling.DEFAULT_TOKEN_ENV_VAR, None)
            with self.assertRaises(ProviderNotConfiguredError):
                rippling.build_client({})

        bad_roots = [
            "http://api.rippling.com",
            "https://169.254.169.254",
            "https://127.0.0.1",
            "https://localhost",
            "https://rippling.internal",
            "https://api.rippling.com/extra/path",
        ]
        for bad in bad_roots:
            with self.assertRaises(IntegrationError, msg=bad):
                rippling.build_client({"api_root": bad}, "tok")


class WizConnectorAndCheckTests(unittest.TestCase):
    def test_live_oauth_probe_pagination_cache_and_graphql_errors(self):
        requests_seen = []

        def fake_open(request, timeout):
            requests_seen.append((request.get_method(), request.full_url, dict(request.header_items()), request.data))
            if request.full_url == wiz.DEFAULT_AUTH_URL:
                return _FakeResponse({"access_token": "wiz_tok_abc", "expires_in": 3600})
            body = json.loads(request.data.decode("utf-8"))
            query = body["query"]
            variables = body.get("variables") or {}
            if "VestraProbeCloudAccounts" in query:
                return _FakeResponse({
                    "data": {
                        "cloudAccounts": {
                            "totalCount": 2,
                            "nodes": [{"id": "a1", "name": "prod-aws", "cloudProvider": "AWS", "status": "CONNECTED"}],
                        }
                    }
                })
            if "VestraListCloudAccounts" in query:
                if not variables.get("after"):
                    return _FakeResponse({
                        "data": {
                            "cloudAccounts": {
                                "totalCount": 2,
                                "nodes": [{
                                    "id": "a1", "name": "prod-aws", "externalId": "111", "cloudProvider": "AWS",
                                    "status": "CONNECTED", "enabled": True, "lastScannedAt": _utc_iso_hours_ago(2),
                                }],
                                "pageInfo": {"hasNextPage": True, "endCursor": "cur-1"},
                            }
                        }
                    })
                return _FakeResponse({
                    "data": {
                        "cloudAccounts": {
                            "totalCount": 2,
                            "nodes": [{
                                "id": "a2", "name": "prod-gcp", "externalId": "222", "cloudProvider": "GCP",
                                "status": "CONNECTED", "enabled": True, "lastScannedAt": _utc_iso_hours_ago(4),
                            }],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        }
                    }
                })
            if "VestraListOpenIssues" in query:
                return _FakeResponse({
                    "data": {
                        "issues": {
                            "totalCount": 0,
                            "nodes": [],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        }
                    }
                })
            raise AssertionError("Unexpected GraphQL query: %s" % query)

        cache = ProviderInventoryCache()
        client = wiz.build_client(
            {"api_endpoint": "https://api.us1.app.wiz.io", "client_id": "wiz-cid", "_cache": cache},
            secret_value="wiz-super-cred",
        )
        self.assertEqual(client.api_endpoint, "https://api.us1.app.wiz.io/graphql")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = wiz.probe_connection(client)
            self.assertIn("2 cloud account(s)", msg)
            self.assertEqual(details["cloud_accounts_total"], 2)

            scan_result = wiz_cloud_account_scanning.run(client)
            issue_result = wiz_critical_issues.run(client)

        self.assertEqual(scan_result.status, "pass")
        self.assertEqual(scan_result.evidence["total"], 2)
        self.assertEqual(issue_result.status, "pass")
        self.assertEqual(issue_result.evidence["cloud_accounts_scanned"], 2)
        self.assertEqual(issue_result.evidence["passing_count"], 2)
        self.assertEqual(cache.stats()["hits"], 1)
        token_calls = [r for r in requests_seen if r[1] == wiz.DEFAULT_AUTH_URL]
        self.assertEqual(len(token_calls), 1)
        self.assertIn(b"audience=wiz-api", token_calls[0][3])

        # GraphQL unauthorized error -> CredentialError; generic error -> provider_error.
        def fake_graphql_err(request, timeout):
            return _FakeResponse({"errors": [{"message": "Unauthorized access", "extensions": {"code": "UNAUTHORIZED"}}]})

        with mock.patch.object(http_module, "open_url", side_effect=fake_graphql_err):
            with self.assertRaises(CredentialError):
                client.probe_cloud_accounts()

        def fake_graphql_generic(request, timeout):
            return _FakeResponse({"errors": [{"message": "Field not found"}]})

        with mock.patch.object(http_module, "open_url", side_effect=fake_graphql_generic):
            with self.assertRaises(IntegrationError) as caught:
                client.probe_cloud_accounts()
        self.assertEqual(caught.exception.kind, "provider_error")

        # Pagination limit guard refuses partial inventory.
        counter = {"n": 0}

        def fake_infinite_pages(request, timeout):
            counter["n"] += 1
            return _FakeResponse({
                "data": {
                    "cloudAccounts": {
                        "totalCount": 999,
                        "nodes": [{"id": "a-%d" % counter["n"]}],
                        "pageInfo": {"hasNextPage": True, "endCursor": "cur-%d" % counter["n"]},
                    }
                }
            })

        uncached = wiz.build_client({"api_endpoint": "https://api.us1.app.wiz.io/graphql", "client_id": "wiz-cid"}, "c")
        uncached._auth._cached_token = "tok"
        uncached._auth._expires_at = float("inf")
        with mock.patch.object(wiz, "MAX_PAGES", 2), mock.patch.object(http_module, "open_url", side_effect=fake_infinite_pages):
            with self.assertRaises(IntegrationError) as limit_exc:
                uncached.list_cloud_accounts()
        self.assertEqual(limit_exc.exception.kind, "pagination_limit")

    def test_wiz_critical_issues_cases_and_entity_extraction(self):
        demo_client = wiz.DemoClient()
        demo_msg, demo_details = wiz.probe_connection(demo_client)
        self.assertIn("3 cloud account(s)", demo_msg)
        self.assertEqual(demo_details["cloud_accounts_total"], 3)

        res = wiz_critical_issues.run(demo_client)
        self.assertEqual(res.status, "fail")
        self.assertEqual(res.control_id, "11.3.1")
        self.assertEqual(res.evidence["critical_count"], 1)
        self.assertEqual(res.evidence["high_count"], 1)
        self.assertEqual(res.evidence["failing_count"], 2)
        self.assertEqual(res.evidence["passing_count"], 1)
        self.assertEqual(res.evidence["total"], 3)

        extracted = engine_entities._extract_standard_entities(res.evidence)
        self.assertEqual(extracted["failing_count"], 2)
        self.assertEqual(extracted["passing_count"], 1)
        self.assertEqual(extracted["total_count"], 3)
        self.assertEqual(extracted["entities"][0]["status"], "failing")

        class _OnlyMedium(wiz.DemoClient):
            def list_open_issues(self, page_size=100):
                return [{
                    "id": "iss-med",
                    "severity": "MEDIUM",
                    "status": "OPEN",
                    "sourceRule": {"name": "Low priority drift"},
                    "entitySnapshot": {"id": "e1", "name": "vol-1", "cloudPlatform": "AWS"},
                }]

        res_med = wiz_critical_issues.run(_OnlyMedium())
        self.assertEqual(res_med.status, "pass")
        self.assertEqual(res_med.evidence["passing_count"], 1)
        self.assertEqual(res_med.evidence["failing_count"], 0)

        class _EmptyWiz:
            def list_cloud_accounts(self):
                return []

            def list_open_issues(self):
                return []

        res_empty = wiz_critical_issues.run(_EmptyWiz())
        self.assertEqual(res_empty.status, "check_failed")
        self.assertTrue(res_empty.error)

        class _BrokenWiz:
            def list_cloud_accounts(self):
                raise CredentialError("Wiz token rejected")

            def list_open_issues(self):
                return []

        res_err = wiz_critical_issues.run(_BrokenWiz())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "credential_error")

    def test_wiz_cloud_account_scanning_cases_and_entity_extraction(self):
        res = wiz_cloud_account_scanning.run(wiz.DemoClient())
        self.assertEqual(res.status, "fail")
        self.assertEqual(res.control_id, "12.5.1")
        self.assertEqual(res.evidence["total"], 3)
        self.assertEqual(res.evidence["passing_count"], 2)
        self.assertEqual(res.evidence["failing_count"], 1)

        extracted = engine_entities.extract_vendor_entities(wiz_cloud_account_scanning.CHECK_MODULE, {"evidence": res.evidence})
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["passing_count"], 2)
        self.assertEqual(extracted["entities"][0]["resource_key"], "wiz_cloud_account:wiz-acct-003")

        class _DisabledAndUnscanned:
            def list_cloud_accounts(self):
                return [{
                    "id": "a-bad",
                    "name": "disabled-aws",
                    "cloudProvider": "AWS",
                    "status": "CONNECTED",
                    "enabled": False,
                    "lastScannedAt": None,
                }]

        bad_res = wiz_cloud_account_scanning.run(_DisabledAndUnscanned())
        self.assertEqual(bad_res.status, "fail")
        self.assertIn("disabled", bad_res.evidence["entities"][0]["reason"])
        self.assertIn("no completed scan timestamp", bad_res.evidence["entities"][0]["reason"])

        class _HealthyWiz:
            def list_cloud_accounts(self):
                return [{
                    "id": "a1",
                    "name": "prod-aws",
                    "cloudProvider": "AWS",
                    "status": "CONNECTED",
                    "enabled": True,
                    "lastScannedAt": _utc_iso_hours_ago(2),
                }]

        self.assertEqual(wiz_cloud_account_scanning.run(_HealthyWiz()).status, "pass")

        class _EmptyWiz:
            def list_cloud_accounts(self):
                return []

        self.assertEqual(wiz_cloud_account_scanning.run(_EmptyWiz()).status, "check_failed")

        class _ErrorWiz:
            def list_cloud_accounts(self):
                raise IntegrationError("Wiz timeout", kind="timeout")

        err_res = wiz_cloud_account_scanning.run(_ErrorWiz())
        self.assertEqual(err_res.status, "check_failed")
        self.assertEqual(err_res.evidence["error_kind"], "timeout")


class KandjiConnectorAndCheckTests(unittest.TestCase):
    def test_live_probe_pagination_cache_and_auth_error(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if "limit=1" in request.full_url and "offset=" not in request.full_url:
                return _FakeResponse([{"device_id": "d1", "device_name": "mac-1"}])
            if "offset=0" in request.full_url:
                return _FakeResponse([
                    {"device_id": "d1", "device_name": "mac-1", "platform": "Mac", "os_version": "15.2", "mdm_enabled": True, "last_check_in": _utc_iso_hours_ago(2)},
                    {"device_id": "d2", "device_name": "mac-2", "platform": "Mac", "os_version": "14.7", "mdm_enabled": True, "last_check_in": _utc_iso_hours_ago(3)},
                ])
            if "offset=2" in request.full_url:
                return _FakeResponse([
                    {"device_id": "d3", "device_name": "ipad-1", "platform": "iPad", "os_version": "18.1", "mdm_enabled": True, "last_check_in": _utc_iso_hours_ago(1)},
                ])
            if request.full_url.endswith("/devices/d1/details"):
                return _FakeResponse({"filevault": {"filevault_enabled": True, "filevault_prk_escrowed": True}})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        cache = ProviderInventoryCache()
        client = kandji.build_client({"subdomain": "Acme-Prod", "_cache": cache}, secret_value="kdj_tok_123")
        self.assertEqual(client.api_root, "https://acme-prod.api.kandji.io")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = kandji.probe_connection(client)
            self.assertIn("acme-prod", msg)
            self.assertEqual(details["sample_devices_read"], 1)

            devices = client.list_devices(limit=2)
            self.assertEqual(len(devices), 3)
            self.assertEqual(len(client.list_devices(limit=2)), 3)
            self.assertEqual(cache.stats()["hits"], 1)
            self.assertTrue(client.get_device_details("d1")["filevault"]["filevault_enabled"])

            hdrs = {k.lower(): v for k, v in seen[0][1].items()}
            self.assertEqual(hdrs["authorization"], "Bearer kdj_tok_123")
            self.assertEqual(hdrs["user-agent"], "Vestra-Compliance/0.3")

        def fail_401(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

        with mock.patch.object(http_module, "open_url", side_effect=fail_401):
            with self.assertRaises(CredentialError):
                client.probe_devices()

    def test_kandji_device_encryption_and_os_compliance_checks(self):
        demo = kandji.DemoClient()
        msg, details = kandji.probe_connection(demo)
        self.assertIn("demo-vestra", msg)
        self.assertEqual(details["sample_devices_read"], 1)

        enc_res = kandji_device_encryption.run(demo)
        self.assertEqual(enc_res.status, "fail")
        self.assertEqual(enc_res.control_id, "3.5.1")
        self.assertEqual(enc_res.evidence["total"], 3)
        self.assertEqual(enc_res.evidence["passing_count"], 2)
        self.assertEqual(enc_res.evidence["failing_count"], 1)
        ext_enc = engine_entities._extract_standard_entities(enc_res.evidence)
        self.assertEqual(ext_enc["failing_count"], 1)
        self.assertEqual(ext_enc["entities"][0]["resource_key"], "kandji_device:kdj-dev-003")

        os_res = kandji_os_compliance.run(demo)
        self.assertEqual(os_res.status, "fail")
        self.assertEqual(os_res.control_id, "2.2.1")
        self.assertEqual(os_res.evidence["failing_count"], 1)
        self.assertIn("below minimum baseline", os_res.evidence["entities"][0]["reason"])
        self.assertIn("last check-in", os_res.evidence["entities"][0]["reason"])
        ext_os = engine_entities._extract_standard_entities(os_res.evidence)
        self.assertEqual(ext_os["total_count"], 3)

        class _HealthyKandji:
            subdomain = "healthy"

            def list_devices(self):
                return [
                    {"device_id": "d1", "device_name": "mbp-1", "platform": "Mac", "os_version": "15.1", "mdm_enabled": True, "is_missing": False, "is_removed": False, "last_check_in": _utc_iso_hours_ago(4)},
                    {"device_id": "d2", "device_name": "iphone-1", "platform": "iPhone", "os_version": "18.0", "mdm_enabled": True, "is_missing": False, "is_removed": False, "last_check_in": _utc_iso_hours_ago(2)},
                    {"device_id": "d-old", "device_name": "retired-mac", "platform": "Mac", "os_version": "11.0", "is_removed": True, "last_check_in": _utc_iso_hours_ago(900)},
                ]

            def get_device_details(self, device_id):
                if device_id == "d1":
                    return {"filevault": {"filevault_enabled": True, "filevault_prk_escrowed": True}}
                return {"security_information": {"passcode_present": True}}

        self.assertEqual(kandji_device_encryption.run(_HealthyKandji()).status, "pass")
        self.assertEqual(kandji_device_encryption.run(_HealthyKandji()).evidence["total"], 2)
        self.assertEqual(kandji_os_compliance.run(_HealthyKandji()).status, "pass")

        class _MissingAndDisabledKandji:
            subdomain = "edge"

            def list_devices(self):
                return [
                    {"device_id": "d1", "device_name": "lost-ipad", "platform": "iPad", "os_version": "", "mdm_enabled": False, "is_missing": True, "last_check_in": None},
                ]

            def get_device_details(self, device_id):
                return {}

        enc_edge = kandji_device_encryption.run(_MissingAndDisabledKandji())
        self.assertEqual(enc_edge.status, "fail")
        os_edge = kandji_os_compliance.run(_MissingAndDisabledKandji())
        self.assertEqual(os_edge.status, "fail")
        self.assertIn("MDM management is disabled", os_edge.evidence["entities"][0]["reason"])
        self.assertIn("marked missing", os_edge.evidence["entities"][0]["reason"])

        class _EmptyKandji:
            subdomain = "empty"

            def list_devices(self):
                return [{"device_id": "d-old", "is_removed": True}]

        self.assertEqual(kandji_device_encryption.run(_EmptyKandji()).status, "check_failed")
        self.assertEqual(kandji_os_compliance.run(_EmptyKandji()).status, "check_failed")

        class _BrokenKandji:
            subdomain = "broken"

            def list_devices(self):
                raise IntegrationError("HTTP 503", kind="http_error", status=503)

        self.assertEqual(kandji_device_encryption.run(_BrokenKandji()).status, "check_failed")
        self.assertEqual(kandji_os_compliance.run(_BrokenKandji()).status, "check_failed")


class JamfConnectorAndCheckTests(unittest.TestCase):
    def test_live_oauth_probe_pagination_total_mismatch_and_cache(self):
        def fake_open(request, timeout):
            if request.full_url == "https://acme.jamfcloud.com/api/oauth/token":
                return _FakeResponse({"access_token": "jamf_tok_999", "expires_in": 1800})
            if request.full_url.endswith("/api/v1/jamf-pro-version"):
                return _FakeResponse({"version": "11.12.0"})
            if "page=0&" in request.full_url:
                return _FakeResponse({
                    "totalCount": 2,
                    "results": [{
                        "id": "1",
                        "general": {"name": "mac-1", "lastContactTime": _utc_iso_hours_ago(3), "remoteManagement": {"managed": True}, "mdmCapable": {"capable": True}},
                        "diskEncryption": {"fileVault2Enabled": True, "bootPartitionEncryptionDetails": {"partitionFileVault2State": "ENCRYPTED"}},
                        "operatingSystem": {"version": "15.1"},
                        "security": {"sipStatus": "ENABLED", "gatekeeperStatus": "APP_STORE"},
                    }],
                })
            if "page=1&" in request.full_url:
                return _FakeResponse({
                    "totalCount": 2,
                    "results": [{
                        "id": "2",
                        "general": {"name": "mac-2", "lastContactTime": _utc_iso_hours_ago(5), "remoteManagement": {"managed": True}, "mdmCapable": {"capable": True}},
                        "diskEncryption": {"fileVault2Enabled": True, "bootPartitionEncryptionDetails": {"partitionFileVault2State": "ENCRYPTED"}},
                        "operatingSystem": {"version": "14.6"},
                        "security": {"sipStatus": "ENABLED", "gatekeeperStatus": "APP_STORE_AND_IDENTIFIED_DEVELOPERS"},
                    }],
                })
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        cache = ProviderInventoryCache()
        client = jamf.build_client(
            {"domain": "acme.jamfcloud.com", "client_id": "jamf-cid", "_cache": cache},
            secret_value="jamf-cred-secret-val",
        )

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = jamf.probe_connection(client)
            self.assertIn("11.12.0", msg)
            self.assertEqual(details["domain"], "acme.jamfcloud.com")

            comps = client.list_computers(page_size=1)
            self.assertEqual(len(comps), 2)
            self.assertEqual(len(client.list_computers(page_size=1)), 2)
            self.assertEqual(cache.stats()["hits"], 1)

        # Truncated inventory where totalCount > returned raises malformed_response.
        def fake_short(request, timeout):
            return _FakeResponse({"totalCount": 5, "results": [{"id": "1"}]})

        client2 = jamf.build_client({"domain": "acme.jamfcloud.com", "client_id": "jamf-cid"}, "cred")
        client2._auth._cached_token = "tok"
        client2._auth._expires_at = float("inf")
        with mock.patch.object(http_module, "open_url", side_effect=fake_short):
            with self.assertRaises(IntegrationError) as exc_ctx:
                client2.list_computers(page_size=10)
        self.assertEqual(exc_ctx.exception.kind, "malformed_response")

    def test_jamf_filevault_and_endpoint_compliance_checks(self):
        demo = jamf.DemoClient()
        msg, details = jamf.probe_connection(demo)
        self.assertIn("11.11.0-demo", msg)
        self.assertEqual(details["version"], "11.11.0-demo")

        fv_res = jamf_filevault_encryption.run(demo)
        self.assertEqual(fv_res.status, "fail")
        self.assertEqual(fv_res.control_id, "3.5.1")
        self.assertEqual(fv_res.evidence["total"], 3)
        self.assertEqual(fv_res.evidence["passing_count"], 2)
        self.assertEqual(fv_res.evidence["failing_count"], 1)
        ext_fv = engine_entities._extract_standard_entities(fv_res.evidence)
        self.assertEqual(ext_fv["entities"][0]["resource_key"], "jamf_computer:103")

        ep_res = jamf_endpoint_compliance.run(demo)
        self.assertEqual(ep_res.status, "fail")
        self.assertEqual(ep_res.control_id, "2.2.1")
        self.assertEqual(ep_res.evidence["failing_count"], 1)
        reason = ep_res.evidence["entities"][0]["reason"]
        self.assertIn("SIP", reason)
        self.assertIn("Gatekeeper", reason)
        self.assertIn("below minimum baseline", reason)
        ext_ep = engine_entities._extract_standard_entities(ep_res.evidence)
        self.assertEqual(ext_ep["failing_count"], 1)

        class _EdgeJamf:
            domain = "edge.jamfcloud.test"

            def list_computers(self):
                return [
                    {
                        "id": "51",
                        "general": {"name": "partition-only", "reportDate": _utc_iso_hours_ago(1), "remoteManagement": {"managed": True}, "mdmCapable": {"capable": True}},
                        "diskEncryption": {"bootPartitionEncryptionDetails": {"partitionFileVault2State": "ENCRYPTED"}},
                        "operatingSystem": {"version": "15.2"},
                        "security": {"sipStatus": "ENABLED", "gatekeeperStatus": "APP_STORE"},
                    },
                    {
                        "id": "52",
                        "general": {"name": "contradictory-fv", "reportDate": None, "remoteManagement": {"managed": False}, "mdmCapable": {"capable": False}},
                        "diskEncryption": {"fileVault2Enabled": True, "bootPartitionEncryptionDetails": {"partitionFileVault2State": "UNENCRYPTED"}},
                        "operatingSystem": {"version": "bad-ver"},
                        "security": {},
                    },
                ]

        edge_fv = jamf_filevault_encryption.run(_EdgeJamf())
        self.assertEqual(edge_fv.status, "fail")
        self.assertEqual(edge_fv.evidence["passing_count"], 1)
        self.assertEqual(edge_fv.evidence["failing_count"], 1)
        edge_ep = jamf_endpoint_compliance.run(_EdgeJamf())
        self.assertEqual(edge_ep.status, "fail")
        self.assertIn("not Jamf-managed", edge_ep.evidence["entities"][0]["reason"])

        class _HealthyJamf:
            domain = "ok.jamfcloud.test"

            def list_computers(self):
                return [{
                    "id": "50",
                    "general": {"name": "sec-mac", "reportDate": _utc_iso_hours_ago(1), "remoteManagement": {"managed": True}, "mdmCapable": {"capable": True}},
                    "diskEncryption": {"fileVault2Enabled": True, "bootPartitionEncryptionDetails": {"partitionFileVault2State": "ENCRYPTED"}},
                    "operatingSystem": {"version": "15.2"},
                    "security": {"sipStatus": "ENABLED", "gatekeeperStatus": "APP_STORE_AND_IDENTIFIED_DEVELOPERS"},
                }]

        self.assertEqual(jamf_filevault_encryption.run(_HealthyJamf()).status, "pass")
        self.assertEqual(jamf_endpoint_compliance.run(_HealthyJamf()).status, "pass")

        class _EmptyJamf:
            domain = "empty.jamfcloud.test"

            def list_computers(self):
                return []

        self.assertEqual(jamf_filevault_encryption.run(_EmptyJamf()).status, "check_failed")
        self.assertEqual(jamf_endpoint_compliance.run(_EmptyJamf()).status, "check_failed")

        class _BrokenJamf:
            domain = "broken.jamfcloud.test"

            def list_computers(self):
                raise CredentialError("Invalid Jamf client credentials")

        err_fv = jamf_filevault_encryption.run(_BrokenJamf())
        self.assertEqual(err_fv.status, "check_failed")
        self.assertEqual(err_fv.evidence["error_kind"], "credential_error")
        self.assertEqual(jamf_endpoint_compliance.run(_BrokenJamf()).status, "check_failed")


class BambooHRConnectorAndCheckTests(unittest.TestCase):
    def test_live_basic_auth_probe_and_custom_report(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request.get_method(), request.full_url, dict(request.header_items())))
            if request.full_url.endswith("/v1/employees/directory"):
                return _FakeResponse({"employees": [{"id": "1", "displayName": "Ada"}]})
            if "/v1/reports/custom" in request.full_url:
                return _FakeResponse({
                    "employees": [
                        {"id": "1", "displayName": "Ada", "workEmail": "ada@example.test", "status": "Active", "terminationDate": "0000-00-00", "employmentHistoryStatus": "Full-Time"},
                        {"id": "2", "displayName": "Bob", "workEmail": "bob@example.test", "status": "Inactive", "terminationDate": _utc_date_offset(-10), "employmentHistoryStatus": "Terminated"},
                    ]
                })
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        client = bamboohr.build_client({"company_domain": "Acme-HR"}, secret_value="bhr_key_777")
        self.assertEqual(client.api_root, "https://api.bamboohr.com/api/gateway.php/acme-hr")

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = bamboohr.probe_connection(client)
            self.assertIn("acme-hr", msg)
            self.assertEqual(details["employees_in_directory"], 1)

            res = bamboohr_workforce_offboarding.run(client)
            self.assertEqual(res.status, "pass")
            self.assertEqual(res.evidence["total"], 2)

        expected_basic = base64.b64encode(b"bhr_key_777:x").decode("ascii")
        hdrs = {k.lower(): v for k, v in seen[0][2].items()}
        self.assertEqual(hdrs["authorization"], "Basic %s" % expected_basic)
        self.assertEqual(hdrs["user-agent"], "Vestra-Compliance/0.3")

    def test_bamboohr_workforce_offboarding_cases_and_entity_extraction(self):
        demo = bamboohr.DemoClient()
        msg, details = bamboohr.probe_connection(demo)
        self.assertIn("demo-vestra", msg)
        self.assertEqual(details["employees_in_directory"], 3)

        res = bamboohr_workforce_offboarding.run(demo)
        self.assertEqual(res.status, "fail")
        self.assertEqual(res.control_id, "8.2.5")
        self.assertEqual(res.evidence["total"], 4)
        self.assertEqual(res.evidence["passing_count"], 3)
        self.assertEqual(res.evidence["failing_count"], 1)
        extracted = engine_entities._extract_standard_entities(res.evidence)
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["entities"][0]["resource_key"], "bamboohr_employee:104")

        class _MixedBamboo:
            company_domain = "mixed"

            def list_employees(self):
                return [
                    {"id": "1", "displayName": "Future Leave", "status": "Active", "terminationDate": _utc_date_offset(10), "employmentHistoryStatus": "Full-Time"},
                    {"id": "2", "displayName": "Missing Date", "status": "Inactive", "terminationDate": "0000-00-00", "employmentHistoryStatus": "Terminated"},
                    {"id": "3", "displayName": "Resigned Active", "status": "Active", "terminationDate": "", "employmentHistoryStatus": "Resigned"},
                ]

        mixed_res = bamboohr_workforce_offboarding.run(_MixedBamboo())
        self.assertEqual(mixed_res.status, "fail")
        self.assertEqual(mixed_res.evidence["passing_count"], 1)
        self.assertEqual(mixed_res.evidence["failing_count"], 2)

        class _EmptyBamboo:
            company_domain = "empty"

            def list_employees(self):
                return []

        self.assertEqual(bamboohr_workforce_offboarding.run(_EmptyBamboo()).status, "check_failed")

        class _BrokenBamboo:
            company_domain = "broken"

            def list_employees(self):
                raise IntegrationError("Network down", kind="network_error")

        err_res = bamboohr_workforce_offboarding.run(_BrokenBamboo())
        self.assertEqual(err_res.status, "check_failed")
        self.assertEqual(err_res.evidence["error_kind"], "network_error")


class RipplingConnectorAndCheckTests(unittest.TestCase):
    def test_live_probe_list_and_envelope_pagination_and_duplicate_link_refusal(self):
        def fake_open(request, timeout):
            if request.full_url.endswith("/platform/api/companies/current"):
                return _FakeResponse([{"id": "c-1", "name": "Acme Corp"}])
            if request.full_url.endswith("/platform/api/employees/include_terminated"):
                return _FakeResponse(
                    {
                        "results": [{"id": "e1", "firstName": "Alice", "lastName": "Ng", "roleState": "ACTIVE", "endDate": None}],
                        "next_link": "https://api.rippling.com/platform/api/employees/include_terminated?cursor=p2",
                    }
                )
            if "cursor=p2" in request.full_url:
                return _FakeResponse(
                    {
                        "results": [
                            {"id": "e2", "name": "Bob", "roleState": "TERMINATED", "endDate": _utc_date_offset(-5), "isDeprovisioned": True, "activeAppCount": 0}
                        ],
                        "next_link": None,
                    }
                )
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        client = rippling.build_client({}, secret_value="rip_tok_456")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = rippling.probe_connection(client)
            self.assertIn("Acme Corp", msg)
            self.assertEqual(details["company_id"], "c-1")

            res = rippling_employee_lifecycle.run(client)
            self.assertEqual(res.status, "pass")
            self.assertEqual(res.evidence["total"], 2)
            self.assertEqual(res.evidence["entities"][0]["name"], "Alice Ng")

        def fake_dup(request, timeout):
            return _FakeResponse(
                {"results": [{"id": "e1"}], "next_link": "https://api.rippling.com/platform/api/employees/include_terminated?cursor=loop"}
            )

        with mock.patch.object(http_module, "open_url", side_effect=fake_dup):
            with self.assertRaises(IntegrationError) as caught:
                client.list_employees()
        self.assertEqual(caught.exception.kind, "malformed_response")

    def test_rippling_employee_lifecycle_cases_capping_and_entity_extraction(self):
        demo = rippling.DemoClient()
        msg, details = rippling.probe_connection(demo)
        self.assertIn("Vestra Demo Corp", msg)
        self.assertEqual(details["company_id"], "comp-demo-001")

        res = rippling_employee_lifecycle.run(demo)
        self.assertEqual(res.status, "fail")
        self.assertEqual(res.control_id, "8.2.5")
        self.assertEqual(res.evidence["total"], 4)
        self.assertEqual(res.evidence["passing_count"], 3)
        self.assertEqual(res.evidence["failing_count"], 1)
        extracted = engine_entities._extract_standard_entities(res.evidence)
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["entities"][0]["resource_key"], "rippling_employee:rip-emp-004")

        class _LargeRippling:
            def list_employees(self):
                rows = [
                    {"id": "emp-%03d" % i, "name": "Active %03d" % i, "roleState": "ACTIVE", "endDate": None}
                    for i in range(110)
                ]
                rows.append({
                    "id": "emp-fail",
                    "name": "Past End Active",
                    "roleState": "ACTIVE",
                    "endDate": _utc_date_offset(-3),
                })
                return rows

        large_res = rippling_employee_lifecycle.run(_LargeRippling())
        self.assertEqual(large_res.status, "fail")
        self.assertEqual(large_res.evidence["total"], 111)
        self.assertEqual(len(large_res.evidence["entities"]), 100)
        self.assertTrue(large_res.evidence["lists_truncated"])
        self.assertEqual(large_res.evidence["entities"][0]["id"], "emp-fail")

        class _TermMissingDate:
            def list_employees(self):
                return [{"id": "t1", "name": "No End Date", "roleState": "TERMINATED", "endDate": None, "isDeprovisioned": True}]

        term_res = rippling_employee_lifecycle.run(_TermMissingDate())
        self.assertEqual(term_res.status, "fail")
        self.assertIn("missing an end date", term_res.evidence["entities"][0]["reason"])

        class _EmptyRippling:
            def list_employees(self):
                return []

        self.assertEqual(rippling_employee_lifecycle.run(_EmptyRippling()).status, "check_failed")

        class _BrokenRippling:
            def list_employees(self):
                raise CredentialError("Rippling bearer token invalid")

        err_res = rippling_employee_lifecycle.run(_BrokenRippling())
        self.assertEqual(err_res.status, "check_failed")
        self.assertEqual(err_res.evidence["error_kind"], "credential_error")


class SdkProbeIntegrationTests(unittest.TestCase):
    def test_sdk_test_provider_connection_delegates_all_five_and_redacts_secrets(self):
        plugin_entries = {
            mod.SPEC.id: _Provider(mod.SPEC, mod.build_client, mod.DemoClient, mod.SETUP_SCHEMA, mod.probe_connection)
            for mod in PROVIDER_MODULES
        }
        secret_leak = "super_sensitive_token_xyz987"

        def fake_network_leak(request, timeout):
            raise urllib.error.URLError("Dial failed with %s" % secret_leak)

        def fake_all_probes(request, timeout):
            url = request.full_url
            if url == wiz.DEFAULT_AUTH_URL or url.endswith("/api/oauth/token"):
                return _FakeResponse({"access_token": "oauth_tok_ok", "expires_in": 3600})
            if url.endswith("/graphql"):
                return _FakeResponse({"data": {"cloudAccounts": {"totalCount": 4, "nodes": [{"id": "a1"}]}}})
            if "/api/v1/devices" in url:
                return _FakeResponse([{"device_id": "d1"}])
            if url.endswith("/api/v1/jamf-pro-version"):
                return _FakeResponse({"version": "11.12.1"})
            if url.endswith("/v1/employees/directory"):
                return _FakeResponse({"employees": [{"id": "1"}, {"id": "2"}]})
            if url.endswith("/platform/api/companies/current"):
                return _FakeResponse({"id": "c-99", "name": "Vestra Live Co"})
            raise AssertionError("Unexpected probe URL: %s" % url)

        orig_http_cls = http_module.JsonHttpClient

        def _fast_http(*args, **kwargs):
            kwargs.setdefault("sleep", lambda _: None)
            return orig_http_cls(*args, **kwargs)

        with mock.patch.dict(PROVIDERS, plugin_entries), mock.patch.dict(
            CHECK_PROVIDERS, {mod.CHECK_MODULE: prov for mod, prov, _ in CHECK_MODULES}
        ), mock.patch.object(kandji, "JsonHttpClient", side_effect=_fast_http):
            with mock.patch.object(http_module, "open_url", side_effect=fake_network_leak):
                out = test_provider_connection("kandji", {"subdomain": "acme"}, secret_leak)
            self.assertFalse(out["ok"])
            self.assertNotIn(secret_leak, out["error"])
            self.assertNotIn(secret_leak, out["message"])

            probe_cases = [
                ("wiz", {"api_endpoint": "https://api.us1.app.wiz.io/graphql", "client_id": "cid"}, "wiz_cred"),
                ("kandji", {"subdomain": "acme"}, "kdj_tok"),
                ("jamf", {"domain": "acme.jamfcloud.com", "client_id": "cid"}, "jamf_cred"),
                ("bamboohr", {"company_domain": "acme"}, "bhr_key"),
                ("rippling", {}, "rip_tok"),
            ]
            with mock.patch.object(http_module, "open_url", side_effect=fake_all_probes):
                for pid, cfg, sec in probe_cases:
                    res = test_provider_connection(pid, cfg, sec)
                    self.assertTrue(res["ok"], "%s failed: %s" % (pid, res))
                    self.assertIsNone(res["error"])
                    self.assertTrue(res["message"])


if __name__ == "__main__":
    unittest.main()
