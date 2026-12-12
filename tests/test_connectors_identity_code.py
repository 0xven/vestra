"""Unit tests for Wave 2B Identity and Source-Control/CI connectors and checks.

Covers 6 provider connectors (Auth0, JumpCloud, OneLogin, GitLab, Bitbucket,
CircleCI) and 11 automated compliance checks:
  - auth0_mfa_policy, auth0_attack_protection
  - jumpcloud_user_mfa, jumpcloud_device_encryption
  - onelogin_mfa_users, onelogin_inactive_users
  - gitlab_branch_protection, gitlab_group_two_factor
  - bitbucket_branch_restrictions, bitbucket_workspace_access
  - circleci_context_restrictions

Tests run completely offline using mocked stdlib HTTP seams and fakes.
"""

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import inspect
import json
import os
from pathlib import Path
import re
import unittest
import urllib.error
from unittest import mock

from src.checks import (
    auth0_attack_protection,
    auth0_mfa_policy,
    bitbucket_branch_restrictions,
    bitbucket_workspace_access,
    circleci_context_restrictions,
    gitlab_branch_protection,
    gitlab_group_two_factor,
    jumpcloud_device_encryption,
    jumpcloud_user_mfa,
    onelogin_inactive_users,
    onelogin_mfa_users,
)
from src.checks.support import LIST_LIMIT
from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.cache import ProviderInventoryCache
from src.integrations.providers import auth0, bitbucket, circleci, gitlab, jumpcloud, onelogin
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS, _Provider
from src.integrations.sdk import get_connector_setup_schema, test_provider_connection
from src.tests_engine import entities as engine_entities

REPO_ROOT = Path(__file__).resolve().parent.parent

PROVIDER_MODULES = {
    "auth0": (auth0, "Auth0", "Identity & Access", "oauth2_client_credentials", ["domain", "client_id"]),
    "jumpcloud": (jumpcloud, "JumpCloud", "Identity & Access", "api_key_header", []),
    "onelogin": (onelogin, "OneLogin", "Identity & Access", "oauth2_client_credentials", ["region", "client_id"]),
    "gitlab": (gitlab, "GitLab", "Source Control & CI/CD", "api_key_header", ["base_url", "group_path"]),
    "bitbucket": (bitbucket, "Bitbucket", "Source Control & CI/CD", "bearer_token", ["workspace"]),
    "circleci": (circleci, "CircleCI", "Source Control & CI/CD", "api_key_header", ["org_slug"]),
}

CHECK_MODULES = {
    "auth0_mfa_policy": (auth0_mfa_policy, "8.4.2", "auth0", auth0.DemoClient, "pass"),
    "auth0_attack_protection": (auth0_attack_protection, "8.3.4", "auth0", auth0.DemoClient, "fail"),
    "jumpcloud_user_mfa": (jumpcloud_user_mfa, "8.4.2", "jumpcloud", jumpcloud.DemoClient, "fail"),
    "jumpcloud_device_encryption": (jumpcloud_device_encryption, "3.5.1", "jumpcloud", jumpcloud.DemoClient, "pass"),
    "onelogin_mfa_users": (onelogin_mfa_users, "8.4.2", "onelogin", onelogin.DemoClient, "pass"),
    "onelogin_inactive_users": (onelogin_inactive_users, "8.2.6", "onelogin", onelogin.DemoClient, "fail"),
    "gitlab_branch_protection": (gitlab_branch_protection, "6.2.1", "gitlab", gitlab.DemoClient, "fail"),
    "gitlab_group_two_factor": (gitlab_group_two_factor, "CC6.1", "gitlab", gitlab.DemoClient, "pass"),
    "bitbucket_branch_restrictions": (bitbucket_branch_restrictions, "6.2.1", "bitbucket", bitbucket.DemoClient, "fail"),
    "bitbucket_workspace_access": (bitbucket_workspace_access, "CC6.1", "bitbucket", bitbucket.DemoClient, "pass"),
    "circleci_context_restrictions": (circleci_context_restrictions, "7.2.5", "circleci", circleci.DemoClient, "fail"),
}

PERMISSION_ERROR = CredentialError("Provider rejected the credential with HTTP 403. Check the token and its scopes.")
OUTAGE_ERROR = IntegrationError("Provider returned HTTP 503", kind="http_error", status=503)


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


class _FakeHttp:
    """Offline JsonHttpClient stand-in supporting exact paths, params, and page headers."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, path, params=None):
        return self.get_page(path, params)[0]

    def get_page(self, path, params=None):
        self.calls.append((path, params))
        key = (path, tuple(sorted((params or {}).items())))
        if key in self.routes:
            value = self.routes[key]
        elif path in self.routes:
            value = self.routes[path]
        else:
            raise IntegrationError("Provider returned HTTP 404", kind="http_error", status=404)
        if callable(value):
            value = value(path, params)
        if isinstance(value, Exception):
            raise value
        if isinstance(value, tuple) and len(value) == 2 and isinstance(value[1], dict):
            return value
        return value, {}


def _assert_canonical_evidence(case: unittest.TestCase, result, check_module: str):
    ev = result.evidence
    for key in ("entities", "total", "passing_count", "failing_count", "lists_truncated", "scope", "endpoints"):
        case.assertIn(key, ev, "%s missing evidence key %s" % (check_module, key))
    case.assertIsInstance(ev["entities"], list)
    case.assertIsInstance(ev["endpoints"], list)
    case.assertTrue(ev["endpoints"], check_module)
    case.assertIsInstance(ev["lists_truncated"], bool)
    for entity in ev["entities"]:
        for field in ("id", "name", "resource_type", "status", "reason"):
            case.assertIn(field, entity, "%s entity missing %s" % (check_module, field))
        case.assertIn(entity["status"], ("passing", "failing"))

    # Verify generic entity extractor works seamlessly on every check payload.
    extracted = engine_entities.extract_vendor_entities(check_module, result.as_dict())
    case.assertEqual(extracted["passing_count"], ev["passing_count"], check_module)
    case.assertEqual(extracted["failing_count"], ev["failing_count"], check_module)
    case.assertEqual(extracted["total_count"], ev["total"], check_module)
    if ev["failing_count"] > 0 and extracted["entities"]:
        case.assertEqual(extracted["entities"][0]["status"], "failing", check_module)


class ProviderAndCheckContractTests(unittest.TestCase):
    def test_provider_specs_match_forbidden_words_scopes_and_adjacent_id_name(self):
        repo_regex = re.compile(r'\bid="(\w+)",\s*name="([^"]+)"')
        for pid, (mod, expected_name, _cat, expected_auth, expected_cfg) in PROVIDER_MODULES.items():
            spec = mod.SPEC
            self.assertEqual(spec.id, pid)
            self.assertEqual(spec.name, expected_name)
            self.assertEqual(spec.auth, expected_auth)
            self.assertEqual(spec.required_config, expected_cfg)
            self.assertTrue(spec.docs_url.startswith("https://"), pid)
            self.assertTrue(spec.api_root.startswith("https://"), pid)
            self.assertTrue(spec.required_scopes, pid)
            self.assertTrue(spec.required_env, pid)

            # Forbidden words MUST NOT appear in SPEC.as_dict() OR full asdict(SPEC) including required_env.
            for blob_label, blob in (
                ("as_dict", json.dumps(spec.as_dict()).lower()),
                ("full_asdict", json.dumps(asdict(spec)).lower()),
            ):
                for forbidden in ("secret", "password", "bearer "):
                    self.assertNotIn(forbidden, blob, "%s %s contains %r" % (pid, blob_label, forbidden))

            # Every declared scope must satisfy the repo's strict read-only scope contract.
            for scope in spec.required_scopes:
                lowered = scope.lower()
                self.assertNotIn("write", lowered, scope)
                self.assertNotIn("delete", lowered, scope)
                self.assertNotIn("put", lowered, scope)
                action = lowered.split(":", 1)[1] if ":" in lowered else ""
                is_read = (
                    lowered.endswith(":read")
                    or lowered.endswith(".read.all")
                    or lowered.endswith(".read")
                    or lowered.endswith(".readonly")
                    or lowered.startswith("read:")
                    or action.startswith(("get", "list", "describe"))
                )
                self.assertTrue(is_read, "%s scope %r failed read-only contract" % (pid, scope))

            # Verify site/test/repo.ts regex matches adjacent id="..." and name="...".
            src_text = Path(inspect.getfile(mod)).read_text(encoding="utf-8")
            matches = dict(repo_regex.findall(src_text))
            self.assertEqual(matches.get(pid), expected_name, "%s missing adjacent id/name in source" % pid)

            # Required exports present.
            for export_name in ("SPEC", "SETUP_SCHEMA", "build_client", "DemoClient", "probe_connection"):
                self.assertTrue(hasattr(mod, export_name), "%s missing %s" % (pid, export_name))

    def test_provider_setup_schemas_and_sdk_composition(self):
        for pid, (mod, expected_name, expected_cat, expected_auth, _cfg) in PROVIDER_MODULES.items():
            schema = mod.SETUP_SCHEMA
            self.assertEqual(schema["category"], expected_cat, pid)
            self.assertTrue(schema["summary"].strip(), pid)
            self.assertGreaterEqual(len(schema["setup_steps"]), 4, pid)
            self.assertLessEqual(len(schema["setup_steps"]), 5, pid)
            self.assertTrue(schema["secret_fields"], pid)
            for field in schema["config_fields"]:
                self.assertEqual(set(field.keys()), {"name", "label", "placeholder", "required", "help_text"}, pid)
            for field in schema["secret_fields"]:
                self.assertEqual(set(field.keys()), {"name", "label", "placeholder", "help_text"}, pid)

            blob = json.dumps(schema, ensure_ascii=False)
            self.assertNotIn("\u2014", blob, pid)
            self.assertNotIn("NullExpert", blob, pid)

            # Compose through src.integrations.sdk with temporary registry patch.
            entry = _Provider(mod.SPEC, mod.build_client, mod.DemoClient, mod.SETUP_SCHEMA, mod.probe_connection)
            check_map = {name: prov for name, (_m, _c, prov, _d, _s) in CHECK_MODULES.items() if prov == pid}
            with mock.patch.dict(PROVIDERS, {pid: entry}), mock.patch.dict(CHECK_PROVIDERS, check_map):
                composed = get_connector_setup_schema(pid)
                self.assertIsNotNone(composed)
                self.assertEqual(composed["provider_id"], pid)
                self.assertEqual(composed["name"], expected_name)
                self.assertEqual(composed["auth_kind"], expected_auth)
                self.assertEqual(composed["check_modules"], sorted(check_map.keys()))

        # JumpCloud optional org_id check.
        jc_fields = {f["name"]: f for f in jumpcloud.SETUP_SCHEMA["config_fields"]}
        self.assertIn("org_id", jc_fields)
        self.assertIs(jc_fields["org_id"]["required"], False)

    def test_check_metadata_and_zero_em_dashes_across_all_owned_files(self):
        for name, (mod, expected_control, expected_provider, _demo_cls, _status) in CHECK_MODULES.items():
            self.assertEqual(mod.CONTROL_ID, expected_control, name)
            self.assertEqual(mod.CHECK_MODULE, name)
            meta = mod.CHECK_METADATA
            for key in ("title", "description", "category", "provider", "sla_hours", "remediation_steps"):
                self.assertIn(key, meta, "%s missing CHECK_METADATA.%s" % (name, key))
            self.assertEqual(meta["provider"], expected_provider, name)
            self.assertGreaterEqual(len(meta["remediation_steps"]), 3, name)
            self.assertLessEqual(len(meta["remediation_steps"]), 4, name)
            self.assertTrue(
                any("Vestra" in step for step in meta["remediation_steps"]),
                "%s remediation_steps should name Vestra" % name,
            )
            blob = json.dumps(meta, ensure_ascii=False)
            self.assertNotIn("\u2014", blob, name)
            self.assertNotIn("NullExpert", blob, name)

        # Scan every created provider, check, and test source file for stray em dashes.
        owned_modules = [item[0] for item in PROVIDER_MODULES.values()] + [item[0] for item in CHECK_MODULES.values()]
        for mod in owned_modules:
            src_path = Path(inspect.getfile(mod))
            content = src_path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", content, "Em dash found in %s" % src_path)
        self.assertNotIn("\u2014", Path(__file__).read_text(encoding="utf-8"), "Em dash found in test file")

    def test_live_clients_set_vestra_user_agent_and_refuse_missing_config(self):
        live_samples = [
            (auth0, {"domain": "acme.us.auth0.com", "client_id": "cid-1"}, "tok-auth0"),
            (jumpcloud, {}, "tok-jc"),
            (onelogin, {"region": "eu", "client_id": "cid-2"}, "tok-ol"),
            (gitlab, {"base_url": "https://gitlab.example.com", "group_path": "acme/core"}, "tok-gl"),
            (bitbucket, {"workspace": "acme-ws"}, "tok-bb"),
            (circleci, {"org_slug": "gh/acme-corp"}, "tok-cci"),
        ]
        for mod, settings, secret in live_samples:
            client = mod.build_client(settings, secret_value=secret)
            self.assertEqual(client._http._headers["User-Agent"], "Vestra-Compliance/0.3", mod.SPEC.id)

        # Missing required config or secret raises ProviderNotConfiguredError.
        with mock.patch.dict(os.environ, {}, clear=False):
            for env_key in (
                auth0.DEFAULT_CREDENTIAL_ENV_VAR,
                jumpcloud.DEFAULT_API_KEY_ENV_VAR,
                onelogin.DEFAULT_CREDENTIAL_ENV_VAR,
                gitlab.DEFAULT_TOKEN_ENV_VAR,
                bitbucket.DEFAULT_TOKEN_ENV_VAR,
                circleci.DEFAULT_TOKEN_ENV_VAR,
            ):
                os.environ.pop(env_key, None)

            with self.assertRaises(ProviderNotConfiguredError):
                auth0.build_client({})
            with self.assertRaises(ProviderNotConfiguredError):
                auth0.build_client({"domain": "acme.us.auth0.com", "client_id": "cid-1"})
            with self.assertRaises(ProviderNotConfiguredError):
                jumpcloud.build_client({})
            with self.assertRaises(ProviderNotConfiguredError):
                onelogin.build_client({"region": "us"})
            with self.assertRaises(ProviderNotConfiguredError):
                onelogin.build_client({"region": "us", "client_id": "cid-2"})
            with self.assertRaises(ProviderNotConfiguredError):
                gitlab.build_client({"base_url": "https://gitlab.com"})
            with self.assertRaises(ProviderNotConfiguredError):
                bitbucket.build_client({})
            with self.assertRaises(ProviderNotConfiguredError):
                circleci.build_client({})


class SsrfAndInputValidationTests(unittest.TestCase):
    def test_auth0_domain_ssrf_guards(self):
        bad_domains = [
            "http://acme.auth0.com",
            "https://acme.auth0.com",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.5",
            "::1",
            "localhost",
            "tenant.local",
            "metadata.google.internal",
            "acme.auth0.com/evil",
            "user@acme.auth0.com",
            "acme.auth0.com:8443",
        ]
        for bad in bad_domains:
            with self.assertRaises(IntegrationError, msg=bad):
                auth0.build_client({"domain": bad, "client_id": "cid"}, secret_value="cred")

    def test_jumpcloud_org_id_validation(self):
        client = jumpcloud.build_client({"org_id": "org_123-abc"}, secret_value="jc-key-1")
        self.assertEqual(client._http._headers["x-org-id"], "org_123-abc")
        self.assertEqual(client._http._headers["x-api-key"], "jc-key-1")

        for bad_org in ("bad\r\nX-Injected: 1", "org with space", "org/../../etc"):
            with self.assertRaises(IntegrationError, msg=bad_org):
                jumpcloud.build_client({"org_id": bad_org}, secret_value="jc-key-1")

    def test_onelogin_region_allowlist(self):
        us_client = onelogin.build_client({"region": "US", "client_id": "cid"}, secret_value="cred")
        eu_client = onelogin.build_client({"region": "eu", "client_id": "cid"}, secret_value="cred")
        self.assertEqual(us_client.api_root, "https://api.us.onelogin.com")
        self.assertEqual(eu_client.api_root, "https://api.eu.onelogin.com")

        for bad_region in ("ap", "us.evil.com", "127.0.0.1", "us@evil.com", "../us", "localhost"):
            with self.assertRaises(IntegrationError, msg=bad_region):
                onelogin.build_client({"region": bad_region, "client_id": "cid"}, secret_value="cred")

    def test_gitlab_base_url_ssrf_and_group_path_validation(self):
        gl = gitlab.build_client(
            {"base_url": "https://git.example.com/api/v4/", "group_path": "/acme/platform/"},
            secret_value="glpat-123",
        )
        self.assertEqual(gl.base_url, "https://git.example.com")
        self.assertEqual(gl.group_path, "acme/platform")
        self.assertEqual(gl._http._headers["PRIVATE-TOKEN"], "glpat-123")

        bad_urls = [
            "http://gitlab.example.com",
            "https://169.254.169.254",
            "https://127.0.0.1:8443",
            "https://[::1]",
            "https://localhost",
            "https://gitlab.internal",
            "https://user:pass@gitlab.example.com",
            "https://gitlab.example.com?token=1",
        ]
        for bad_url in bad_urls:
            with self.assertRaises(IntegrationError, msg=bad_url):
                gitlab.build_client({"base_url": bad_url, "group_path": "acme"}, secret_value="glpat-123")

        for bad_group in ("../admin", "acme?foo=bar", "acme#frag", "acme group"):
            with self.assertRaises(IntegrationError, msg=bad_group):
                gitlab.build_client({"base_url": "https://gitlab.com", "group_path": bad_group}, secret_value="glpat-123")

    def test_bitbucket_workspace_and_circleci_org_slug_validation(self):
        for bad_ws in ("../other", "acme/evil", "acme ws", "acme?x=1"):
            with self.assertRaises(IntegrationError, msg=bad_ws):
                bitbucket.build_client({"workspace": bad_ws}, secret_value="bb-tok")

        for bad_slug in ("acme-only", "http/acme", "gh/../admin", "gh/acme?x=1", "gh/acme corp"):
            with self.assertRaises(IntegrationError, msg=bad_slug):
                circleci.build_client({"org_slug": bad_slug}, secret_value="cci-tok")


class ProviderTransportAndProbeTests(unittest.TestCase):
    def test_auth0_oauth_probe_and_cache(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request.get_method(), request.full_url, dict(request.header_items())))
            if request.full_url == "https://acme.us.auth0.com/oauth/token":
                return _FakeResponse({"access_token": "auth0_tok_1", "expires_in": 3600})
            if request.full_url == "https://acme.us.auth0.com/api/v2/tenants/settings":
                return _FakeResponse({"friendly_name": "Acme Prod", "session_lifetime": 24})
            if request.full_url == "https://acme.us.auth0.com/api/v2/guardian/factors":
                return _FakeResponse([{"name": "otp", "enabled": True}])
            raise AssertionError("Unexpected URL %s" % request.full_url)

        cache = ProviderInventoryCache()
        client = auth0.build_client(
            {"domain": "acme.us.auth0.com", "client_id": "cid-1", "_cache": cache},
            secret_value="cred-1",
        )
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = auth0.probe_connection(client)
            self.assertIn("Acme Prod", msg)
            self.assertEqual(details["domain"], "acme.us.auth0.com")
            self.assertEqual(len(client.get_guardian_factors()), 1)
            self.assertEqual(len(client.get_guardian_factors()), 1)  # served from cache

        self.assertEqual(len(seen), 3)  # token + settings + 1 cached factors fetch
        auth_headers = {k.lower(): v for k, v in seen[1][2].items()}
        self.assertEqual(auth_headers["authorization"], "Bearer auth0_tok_1")
        self.assertEqual(auth_headers["user-agent"], "Vestra-Compliance/0.3")

    def test_jumpcloud_probe_and_pagination(self):
        http = _FakeHttp(
            {
                ("/api/systemusers", (("limit", 1),)): {"totalCount": 2, "results": [{"id": "u1"}]},
                ("/api/systemusers", (("limit", 1), ("skip", 0))): {"totalCount": 2, "results": [{"id": "u1"}]},
                ("/api/systemusers", (("limit", 1), ("skip", 1))): {"totalCount": 2, "results": [{"id": "u2"}]},
            }
        )
        client = jumpcloud.JumpCloudClient(org_id="org-1", http=http)
        msg, details = jumpcloud.probe_connection(client)
        self.assertIn("2 directory user(s)", msg)
        self.assertEqual(details["users_total"], 2)
        users = client.list_system_users(limit=1)
        self.assertEqual([u["id"] for u in users], ["u1", "u2"])

    def test_onelogin_oauth_basic_probe_and_cursor_pagination(self):
        seen = []

        def fake_open(request, timeout):
            seen.append((request.get_method(), request.full_url, dict(request.header_items())))
            if request.full_url == "https://api.eu.onelogin.com/auth/oauth2/v2/token":
                return _FakeResponse({"access_token": "ol_tok_1", "expires_in": 3600})
            if request.full_url == "https://api.eu.onelogin.com/api/2/users?limit=1":
                return _FakeResponse([{"id": 10, "email": "a@example.test"}])
            if request.full_url == "https://api.eu.onelogin.com/api/2/users?limit=2":
                return _FakeResponse([{"id": 10}, {"id": 11}], headers={"After-Cursor": "cur-2"})
            if request.full_url == "https://api.eu.onelogin.com/api/2/users?limit=2&cursor=cur-2":
                return _FakeResponse([{"id": 12}], headers={})
            raise AssertionError("Unexpected URL %s" % request.full_url)

        client = onelogin.build_client({"region": "eu", "client_id": "ol-cid"}, secret_value="ol-cred")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = onelogin.probe_connection(client)
            self.assertIn("eu region", msg)
            self.assertEqual(details["users_sampled"], 1)
            users = client.list_users(limit=2)
            self.assertEqual([u["id"] for u in users], [10, 11, 12])

        token_hdrs = {k.lower(): v for k, v in seen[0][2].items()}
        self.assertTrue(token_hdrs["authorization"].startswith("Basic "))

    def test_gitlab_probe_pagination_and_404_vs_403(self):
        http = _FakeHttp(
            {
                "/api/v4/groups/acme%2Fcore": {
                    "id": 9,
                    "name": "Core",
                    "full_path": "acme/core",
                    "require_two_factor_authentication": True,
                },
                (
                    "/api/v4/groups/acme%2Fcore/projects",
                    (("archived", "false"), ("include_subgroups", "true"), ("page", 1), ("per_page", 100)),
                ): ([{"id": 1, "name": "p1"}], {"X-Next-Page": "2"}),
                (
                    "/api/v4/groups/acme%2Fcore/projects",
                    (("archived", "false"), ("include_subgroups", "true"), ("page", "2"), ("per_page", 100)),
                ): ([{"id": 2, "name": "p2"}], {}),
                "/api/v4/projects/1/protected_branches/main": IntegrationError("Not found", kind="http_error", status=404),
                "/api/v4/projects/2/protected_branches/main": PERMISSION_ERROR,
            }
        )
        client = gitlab.GitLabClient("https://gitlab.example.com", "acme/core", http=http)
        msg, details = gitlab.probe_connection(client)
        self.assertIn("acme/core", msg)
        self.assertTrue(details["two_factor_readable"])
        self.assertEqual(len(client.list_group_projects()), 2)
        self.assertIsNone(client.get_protected_branch(1, "main"))
        with self.assertRaises(CredentialError):
            client.get_protected_branch(2, "main")

    def test_bitbucket_probe_and_next_url_pagination(self):
        http = _FakeHttp(
            {
                "/workspaces/acme-ws": {"slug": "acme-ws", "name": "Acme", "is_private": True},
                ("/repositories/acme-ws", (("pagelen", 100),)): {
                    "values": [{"slug": "r1"}],
                    "next": "https://api.bitbucket.org/2.0/repositories/acme-ws?page=2",
                },
                "https://api.bitbucket.org/2.0/repositories/acme-ws?page=2": {
                    "values": [{"slug": "r2"}],
                },
            }
        )
        client = bitbucket.BitbucketClient("acme-ws", http=http)
        msg, details = bitbucket.probe_connection(client)
        self.assertIn("acme-ws", msg)
        self.assertIs(details["is_private"], True)
        self.assertEqual([r["slug"] for r in client.list_repositories()], ["r1", "r2"])

    def test_circleci_probe_and_page_token_pagination(self):
        http = _FakeHttp(
            {
                "/me": {"id": "u-1", "login": "bot-1", "name": "Bot One"},
                ("/context", (("owner-slug", "gh/acme"),)): {
                    "items": [{"id": "c1", "name": "ctx-1"}],
                    "next_page_token": "tok-2",
                },
                ("/context", (("owner-slug", "gh/acme"), ("page-token", "tok-2"))): {
                    "items": [{"id": "c2", "name": "ctx-2"}],
                    "next_page_token": None,
                },
            }
        )
        client = circleci.CircleCIClient("gh/acme", http=http)
        msg, details = circleci.probe_connection(client)
        self.assertIn("bot-1", msg)
        self.assertEqual(details["org_slug"], "gh/acme")
        self.assertEqual([c["id"] for c in client.list_contexts()], ["c1", "c2"])

    def test_sdk_test_provider_connection_redacts_secrets_on_failure(self):
        entry = _Provider(
            circleci.SPEC,
            circleci.build_client,
            circleci.DemoClient,
            circleci.SETUP_SCHEMA,
            circleci.probe_connection,
        )

        def fail_401(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized Circle-Token: secret-cci-xyz", {}, None)

        with mock.patch.dict(PROVIDERS, {"circleci": entry}), mock.patch.object(http_module, "open_url", side_effect=fail_401):
            probe = test_provider_connection("circleci", {"org_slug": "gh/acme"}, "secret-cci-xyz")
        self.assertFalse(probe["ok"])
        self.assertNotIn("secret-cci-xyz", json.dumps(probe))
        self.assertEqual(probe["details"]["error_kind"], "credential_error")

    def test_pagination_loops_and_ceilings_fail_visibly(self):
        # OneLogin duplicate cursor fails rather than looping or truncating.
        ol_http = _FakeHttp(
            {
                ("/api/2/users", (("limit", 100),)): ([{"id": 1}], {"After-Cursor": "dup"}),
                ("/api/2/users", (("cursor", "dup"), ("limit", 100))): ([{"id": 2}], {"After-Cursor": "dup"}),
            }
        )
        ol_client = onelogin.OneLoginClient("us", "cid", http=ol_http)
        with self.assertRaises(IntegrationError) as caught_ol:
            ol_client.list_users()
        self.assertEqual(caught_ol.exception.kind, "malformed_response")

        # CircleCI duplicate page token fails visibly.
        cci_http = _FakeHttp(
            {
                ("/context", (("owner-slug", "gh/acme"),)): {"items": [{"id": "c1"}], "next_page_token": "loop"},
                ("/context", (("owner-slug", "gh/acme"), ("page-token", "loop"))): {
                    "items": [{"id": "c2"}],
                    "next_page_token": "loop",
                },
            }
        )
        cci_client = circleci.CircleCIClient("gh/acme", http=cci_http)
        with self.assertRaises(IntegrationError) as caught_cci:
            cci_client.list_contexts()
        self.assertEqual(caught_cci.exception.kind, "malformed_response")

        # Bitbucket duplicate next link fails visibly.
        bb_http = _FakeHttp(
            {
                ("/repositories/acme-ws", (("pagelen", 100),)): {
                    "values": [{"slug": "r1"}],
                    "next": "https://api.bitbucket.org/2.0/repositories/acme-ws?page=2",
                },
                "https://api.bitbucket.org/2.0/repositories/acme-ws?page=2": {
                    "values": [{"slug": "r2"}],
                    "next": "https://api.bitbucket.org/2.0/repositories/acme-ws?page=2",
                },
            }
        )
        bb_client = bitbucket.BitbucketClient("acme-ws", http=bb_http)
        with self.assertRaises(IntegrationError) as caught_bb:
            bb_client.list_repositories()
        self.assertEqual(caught_bb.exception.kind, "malformed_response")


class DemoClientsAndEntityExtractionTests(unittest.TestCase):
    def test_every_check_runs_deterministically_against_demo_client_and_extracts_entities(self):
        for name, (mod, expected_control, _pid, demo_cls, expected_status) in CHECK_MODULES.items():
            demo = demo_cls()
            first = mod.run(demo)
            second = mod.run(demo)
            self.assertEqual(first.control_id, expected_control, name)
            self.assertEqual(first.check_module, name)
            self.assertEqual(first.status, expected_status, name)
            self.assertEqual(first.status, second.status, name)
            self.assertEqual(first.summary, second.summary, name)
            self.assertIsNone(first.error, name)
            _assert_canonical_evidence(self, first, name)

            # Custom control_id override (for multi-framework mapping).
            overridden = mod.run(demo, control_id="CUSTOM-1")
            self.assertEqual(overridden.control_id, "CUSTOM-1", name)

            # Demo probe_connection works cleanly for every provider.
            prov_mod = PROVIDER_MODULES[_pid][0]
            msg, details = prov_mod.probe_connection(demo)
            self.assertTrue(msg.strip(), _pid)
            self.assertIsInstance(details, dict)


class Auth0ChecksTests(unittest.TestCase):
    def test_auth0_mfa_policy_pass_fail_empty_error(self):
        # Pass via DemoClient.
        res_pass = auth0_mfa_policy.run(auth0.DemoClient())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["active_users"], 3)
        self.assertEqual(res_pass.evidence["blocked_users_excluded"], 1)

        # Fail: policy missing all-applications, only recovery-code enabled, and 1 user lacks MFA.
        class WeakAuth0(auth0.DemoClient):
            def get_guardian_factors(self):
                return [{"name": "recovery-code", "enabled": True}, {"name": "otp", "enabled": False}]

            def get_guardian_policies(self):
                return ["confidence-score"]

            def list_users(self, per_page=100):
                return [{"user_id": "u1", "email": "a@example.test", "name": "A", "blocked": False, "multifactor": []}]

        res_fail = auth0_mfa_policy.run(WeakAuth0())
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 3)
        _assert_canonical_evidence(self, res_fail, "auth0_mfa_policy")

        # Empty factors -> check_failed.
        class EmptyFactors(auth0.DemoClient):
            def get_guardian_factors(self):
                return []

        res_empty_f = auth0_mfa_policy.run(EmptyFactors())
        self.assertEqual(res_empty_f.status, "check_failed")
        self.assertTrue(res_empty_f.error)

        # Empty active users -> check_failed.
        class EmptyUsers(auth0.DemoClient):
            def list_users(self, per_page=100):
                return [{"user_id": "b1", "blocked": True, "multifactor": []}]

        res_empty_u = auth0_mfa_policy.run(EmptyUsers())
        self.assertEqual(res_empty_u.status, "check_failed")

        # API error -> check_failed with error_kind.
        class BrokenAuth0(auth0.DemoClient):
            def get_guardian_factors(self):
                raise PERMISSION_ERROR

        res_err = auth0_mfa_policy.run(BrokenAuth0())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "credential_error")

    def test_auth0_attack_protection_pass_fail_empty_error(self):
        # DemoClient fails because breached_credentials is disabled.
        res_demo = auth0_attack_protection.run(auth0.DemoClient())
        self.assertEqual(res_demo.status, "fail")
        self.assertEqual(res_demo.evidence["passing_count"], 2)
        self.assertEqual(res_demo.evidence["failing_count"], 1)

        # All 3 enabled and hardened -> pass.
        class StrongAttackProtection(auth0.DemoClient):
            def get_attack_protection(self):
                return {
                    "brute_force": {"enabled": True, "max_attempts": 5, "shields": ["block"]},
                    "suspicious_ip_throttling": {"enabled": True, "shields": ["block"]},
                    "breached_credentials": {"enabled": True, "shields": ["block", "admin_notification"]},
                }

        res_pass = auth0_attack_protection.run(StrongAttackProtection())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["passing_count"], 3)
        _assert_canonical_evidence(self, res_pass, "auth0_attack_protection")

        # High brute-force max_attempts > 10 fails.
        class WeakAttempts(StrongAttackProtection):
            def get_attack_protection(self):
                data = super().get_attack_protection()
                data["brute_force"]["max_attempts"] = 25
                return data

        res_attempts = auth0_attack_protection.run(WeakAttempts())
        self.assertEqual(res_attempts.status, "fail")
        self.assertIn("25", res_attempts.evidence["entities"][0]["reason"])

        # Missing section -> check_failed.
        class Incomplete(auth0.DemoClient):
            def get_attack_protection(self):
                return {"brute_force": {"enabled": True}}

        self.assertEqual(auth0_attack_protection.run(Incomplete()).status, "check_failed")

        # Outage -> check_failed.
        class Broken(auth0.DemoClient):
            def get_attack_protection(self):
                raise OUTAGE_ERROR

        res_err = auth0_attack_protection.run(Broken())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "http_error")


class JumpCloudChecksTests(unittest.TestCase):
    def test_jumpcloud_user_mfa_pass_fail_empty_error_and_cap(self):
        # DemoClient fails (1 of 3 active users lacks MFA; 1 suspended excluded).
        res_demo = jumpcloud_user_mfa.run(jumpcloud.DemoClient())
        self.assertEqual(res_demo.status, "fail")
        self.assertEqual(res_demo.evidence["total"], 3)
        self.assertEqual(res_demo.evidence["passing_count"], 2)
        self.assertEqual(res_demo.evidence["failing_count"], 1)

        # Pass + capping test (> LIST_LIMIT users).
        class LargePassingJumpCloud(jumpcloud.DemoClient):
            def list_system_users(self, limit=100):
                return [
                    {
                        "id": "u-%03d" % idx,
                        "username": "user%03d" % idx,
                        "email": "user%03d@example.test" % idx,
                        "activated": True,
                        "suspended": False,
                        "mfa": {"configured": True, "exclusion": False},
                    }
                    for idx in range(LIST_LIMIT + 15)
                ]

        res_large = jumpcloud_user_mfa.run(LargePassingJumpCloud())
        self.assertEqual(res_large.status, "pass")
        self.assertTrue(res_large.evidence["lists_truncated"])
        self.assertEqual(len(res_large.evidence["entities"]), LIST_LIMIT)
        self.assertEqual(res_large.evidence["total"], LIST_LIMIT + 15)
        _assert_canonical_evidence(self, res_large, "jumpcloud_user_mfa")

        # MFA exclusion fails even if configured is True.
        class ExcludedMfa(jumpcloud.DemoClient):
            def list_system_users(self, limit=100):
                return [
                    {
                        "id": "u-exc",
                        "username": "vip",
                        "activated": True,
                        "suspended": False,
                        "mfa": {"configured": True, "exclusion": True},
                    }
                ]

        res_exc = jumpcloud_user_mfa.run(ExcludedMfa())
        self.assertEqual(res_exc.status, "fail")
        self.assertIn("exclusion", res_exc.evidence["entities"][0]["reason"].lower())

        # Empty active users -> check_failed.
        class EmptyJC(jumpcloud.DemoClient):
            def list_system_users(self, limit=100):
                return []

        self.assertEqual(jumpcloud_user_mfa.run(EmptyJC()).status, "check_failed")

        # Error -> check_failed.
        class BrokenJC(jumpcloud.DemoClient):
            def list_system_users(self, limit=100):
                raise PERMISSION_ERROR

        self.assertEqual(jumpcloud_user_mfa.run(BrokenJC()).status, "check_failed")

    def test_jumpcloud_device_encryption_pass_fail_empty_error(self):
        # DemoClient passes (3 active encrypted, 1 inactive excluded).
        res_pass = jumpcloud_device_encryption.run(jumpcloud.DemoClient())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["total"], 3)
        self.assertEqual(res_pass.evidence["inactive_devices_excluded"], 1)

        # Fail: one unencrypted, one missing fde telemetry.
        class UnencryptedJC(jumpcloud.DemoClient):
            def list_systems(self, limit=100):
                return [
                    {"id": "d1", "displayName": "mac-1", "os": "Mac OS X", "active": True, "fde": {"active": False}},
                    {"id": "d2", "displayName": "win-2", "os": "Windows", "active": True},
                ]

        res_fail = jumpcloud_device_encryption.run(UnencryptedJC())
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 2)
        _assert_canonical_evidence(self, res_fail, "jumpcloud_device_encryption")

        # Empty active devices -> check_failed.
        class EmptyDevices(jumpcloud.DemoClient):
            def list_systems(self, limit=100):
                return [{"id": "old", "active": False}]

        self.assertEqual(jumpcloud_device_encryption.run(EmptyDevices()).status, "check_failed")

        # Error -> check_failed.
        class BrokenDevices(jumpcloud.DemoClient):
            def list_systems(self, limit=100):
                raise OUTAGE_ERROR

        self.assertEqual(jumpcloud_device_encryption.run(BrokenDevices()).status, "check_failed")


class OneLoginChecksTests(unittest.TestCase):
    def test_onelogin_mfa_users_pass_fail_empty_error(self):
        # DemoClient passes (4 active with MFA, 1 suspended excluded).
        res_pass = onelogin_mfa_users.run(onelogin.DemoClient())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["total"], 4)
        self.assertEqual(res_pass.evidence["excluded_users"], 1)

        # Fail: pending-only or empty devices.
        class WeakOneLogin(onelogin.DemoClient):
            def list_user_mfa_devices(self, user_id):
                if str(user_id) == "1002":
                    return [{"device_id": "d-p", "status": "pending", "active": True}]
                if str(user_id) == "1003":
                    return []
                return super().list_user_mfa_devices(user_id)

        res_fail = onelogin_mfa_users.run(WeakOneLogin())
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 2)
        self.assertEqual(res_fail.evidence["passing_count"], 2)
        _assert_canonical_evidence(self, res_fail, "onelogin_mfa_users")

        # Empty -> check_failed.
        class EmptyOL(onelogin.DemoClient):
            def list_users(self, limit=100):
                return []

        self.assertEqual(onelogin_mfa_users.run(EmptyOL()).status, "check_failed")

        # Error -> check_failed.
        class BrokenOL(onelogin.DemoClient):
            def list_users(self, limit=100):
                raise PERMISSION_ERROR

        self.assertEqual(onelogin_mfa_users.run(BrokenOL()).status, "check_failed")

    def test_onelogin_inactive_users_pass_fail_empty_error(self):
        # DemoClient fails (1 of 4 active users inactive 115 days).
        res_demo = onelogin_inactive_users.run(onelogin.DemoClient())
        self.assertEqual(res_demo.status, "fail")
        self.assertEqual(res_demo.evidence["failing_count"], 1)
        self.assertEqual(res_demo.evidence["passing_count"], 3)

        fixed_now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        recent = (fixed_now - timedelta(days=10)).isoformat().replace("+00:00", "Z")

        class FreshOL(onelogin.DemoClient):
            def list_users(self, limit=100):
                return [{"id": 1, "email": "a@example.test", "status": 1, "last_login": recent}]

        res_pass = onelogin_inactive_users.run(FreshOL(), now=fixed_now)
        self.assertEqual(res_pass.status, "pass")
        _assert_canonical_evidence(self, res_pass, "onelogin_inactive_users")

        # Never signed in fails.
        class NeverSignedInOL(onelogin.DemoClient):
            def list_users(self, limit=100):
                return [{"id": 2, "email": "ghost@example.test", "status": 1, "last_login": None}]

        res_never = onelogin_inactive_users.run(NeverSignedInOL(), now=fixed_now)
        self.assertEqual(res_never.status, "fail")
        self.assertIn("never signed in", res_never.evidence["entities"][0]["reason"].lower())

        # Empty -> check_failed.
        class EmptyOL(onelogin.DemoClient):
            def list_users(self, limit=100):
                return [{"id": 9, "status": 2}]

        self.assertEqual(onelogin_inactive_users.run(EmptyOL(), now=fixed_now).status, "check_failed")

        # Error -> check_failed.
        class BrokenOL(onelogin.DemoClient):
            def list_users(self, limit=100):
                raise OUTAGE_ERROR

        self.assertEqual(onelogin_inactive_users.run(BrokenOL()).status, "check_failed")


class GitLabChecksTests(unittest.TestCase):
    def test_gitlab_branch_protection_pass_fail_empty_error(self):
        # DemoClient fails (2 of 3 active projects weak; archived excluded).
        res_demo = gitlab_branch_protection.run(gitlab.DemoClient())
        self.assertEqual(res_demo.status, "fail")
        self.assertEqual(res_demo.evidence["total"], 3)
        self.assertEqual(res_demo.evidence["passing_count"], 1)
        self.assertEqual(res_demo.evidence["failing_count"], 2)
        self.assertEqual(res_demo.evidence["archived_projects_excluded"], 1)

        # Pass when all active projects protect default branch properly.
        class StrongGitLab(gitlab.DemoClient):
            def list_group_projects(self, per_page=100):
                return [
                    {
                        "id": 5001,
                        "name": "payments-service",
                        "path_with_namespace": "acme-platform/payments-service",
                        "default_branch": "main",
                        "archived": False,
                    }
                ]

        res_pass = gitlab_branch_protection.run(StrongGitLab())
        self.assertEqual(res_pass.status, "pass")
        _assert_canonical_evidence(self, res_pass, "gitlab_branch_protection")

        # Empty active projects -> check_failed.
        class EmptyGitLab(gitlab.DemoClient):
            def list_group_projects(self, per_page=100):
                return [{"id": 1, "name": "old", "archived": True}]

        self.assertEqual(gitlab_branch_protection.run(EmptyGitLab()).status, "check_failed")

        # Error -> check_failed.
        class BrokenGitLab(gitlab.DemoClient):
            def list_group_projects(self, per_page=100):
                raise PERMISSION_ERROR

        self.assertEqual(gitlab_branch_protection.run(BrokenGitLab()).status, "check_failed")

    def test_gitlab_group_two_factor_pass_fail_unreadable_error(self):
        res_pass = gitlab_group_two_factor.run(gitlab.DemoClient())
        self.assertEqual(res_pass.status, "pass")

        class DisabledTwoFactor(gitlab.DemoClient):
            def get_group(self):
                return {"id": 4201, "name": "Acme", "full_path": "acme", "require_two_factor_authentication": False}

        res_fail = gitlab_group_two_factor.run(DisabledTwoFactor())
        self.assertEqual(res_fail.status, "fail")
        _assert_canonical_evidence(self, res_fail, "gitlab_group_two_factor")

        # Missing boolean (insufficient token role) -> check_failed, never pass.
        class UnreadableTwoFactor(gitlab.DemoClient):
            def get_group(self):
                return {"id": 4201, "name": "Acme", "full_path": "acme"}

        self.assertEqual(gitlab_group_two_factor.run(UnreadableTwoFactor()).status, "check_failed")

        class BrokenGitLab(gitlab.DemoClient):
            def get_group(self):
                raise OUTAGE_ERROR

        self.assertEqual(gitlab_group_two_factor.run(BrokenGitLab()).status, "check_failed")


class BitbucketChecksTests(unittest.TestCase):
    def test_bitbucket_branch_restrictions_pass_fail_empty_error(self):
        # DemoClient fails (1 passing, 2 failing).
        res_demo = bitbucket_branch_restrictions.run(bitbucket.DemoClient())
        self.assertEqual(res_demo.status, "fail")
        self.assertEqual(res_demo.evidence["passing_count"], 1)
        self.assertEqual(res_demo.evidence["failing_count"], 2)

        # Pass with branching_model or explicit glob match.
        class StrongBB(bitbucket.DemoClient):
            def list_repositories(self, pagelen=100):
                return [
                    {"slug": "core-api", "full_name": "acme/core-api", "mainbranch": {"name": "main"}},
                    {"slug": "model-api", "full_name": "acme/model-api", "mainbranch": {"name": "release"}},
                ]

            def list_branch_restrictions(self, repo_slug, pagelen=100):
                if repo_slug == "model-api":
                    return [
                        {"kind": "require_approvals_to_merge", "branch_match_kind": "branching_model", "branch_type": "production", "value": 1},
                        {"kind": "force", "branch_match_kind": "branching_model", "branch_type": "production"},
                        {"kind": "push", "branch_match_kind": "branching_model", "branch_type": "production"},
                    ]
                return super().list_branch_restrictions(repo_slug, pagelen=pagelen)

        res_pass = bitbucket_branch_restrictions.run(StrongBB())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["passing_count"], 2)
        _assert_canonical_evidence(self, res_pass, "bitbucket_branch_restrictions")

        # Empty repos -> check_failed.
        class EmptyBB(bitbucket.DemoClient):
            def list_repositories(self, pagelen=100):
                return []

        self.assertEqual(bitbucket_branch_restrictions.run(EmptyBB()).status, "check_failed")

        # Error -> check_failed.
        class BrokenBB(bitbucket.DemoClient):
            def list_repositories(self, pagelen=100):
                raise PERMISSION_ERROR

        self.assertEqual(bitbucket_branch_restrictions.run(BrokenBB()).status, "check_failed")

    def test_bitbucket_workspace_access_pass_fail_empty_error(self):
        # DemoClient passes (private + 2 owners).
        res_pass = bitbucket_workspace_access.run(bitbucket.DemoClient())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["owner_count"], 2)

        # Fail: public workspace + 6 owners exceeding MAX_OWNERS (5).
        class ExcessiveOwnersAndPublicBB(bitbucket.DemoClient):
            def get_workspace(self):
                return {"slug": "acme-workspace", "name": "Acme", "is_private": False}

            def list_workspace_permissions(self, pagelen=100):
                return [
                    {"permission": "owner", "user": {"account_id": "acc-%d" % i, "display_name": "Owner %d" % i}}
                    for i in range(6)
                ]

        res_fail = bitbucket_workspace_access.run(ExcessiveOwnersAndPublicBB())
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 7)  # workspace + 6 owners
        _assert_canonical_evidence(self, res_fail, "bitbucket_workspace_access")

        # Empty permissions -> check_failed.
        class EmptyPermsBB(bitbucket.DemoClient):
            def list_workspace_permissions(self, pagelen=100):
                return []

        self.assertEqual(bitbucket_workspace_access.run(EmptyPermsBB()).status, "check_failed")

        # Missing is_private -> check_failed.
        class MissingPrivacyBB(bitbucket.DemoClient):
            def get_workspace(self):
                return {"slug": "acme-workspace", "name": "Acme"}

        self.assertEqual(bitbucket_workspace_access.run(MissingPrivacyBB()).status, "check_failed")

        # Error -> check_failed.
        class BrokenBB(bitbucket.DemoClient):
            def get_workspace(self):
                raise OUTAGE_ERROR

        self.assertEqual(bitbucket_workspace_access.run(BrokenBB()).status, "check_failed")


class CircleCIChecksTests(unittest.TestCase):
    def test_circleci_context_restrictions_pass_fail_empty_error(self):
        # DemoClient fails (2 passing, 1 failing).
        res_demo = circleci_context_restrictions.run(circleci.DemoClient())
        self.assertEqual(res_demo.status, "fail")
        self.assertEqual(res_demo.evidence["passing_count"], 2)
        self.assertEqual(res_demo.evidence["failing_count"], 1)

        # Pass when all contexts have scoped restrictions.
        class StrongCCI(circleci.DemoClient):
            def list_contexts(self):
                return [{"id": "ctx-prod-deploy-001", "name": "prod-deploy"}]

        res_pass = circleci_context_restrictions.run(StrongCCI())
        self.assertEqual(res_pass.status, "pass")
        _assert_canonical_evidence(self, res_pass, "circleci_context_restrictions")

        # "All members" / "all" restriction does NOT satisfy least privilege.
        class BroadAllMembersCCI(circleci.DemoClient):
            def list_contexts(self):
                return [{"id": "ctx-1", "name": "shared-all"}]

            def list_context_restrictions(self, context_id):
                return [
                    {"id": "r1", "name": "All members", "restriction_type": "group", "restriction_value": "grp-all"},
                    {"id": "r2", "name": "Any", "restriction_type": "project", "restriction_value": "all"},
                ]

        res_broad = circleci_context_restrictions.run(BroadAllMembersCCI())
        self.assertEqual(res_broad.status, "fail")
        self.assertEqual(res_broad.evidence["failing_count"], 1)

        # Empty contexts -> check_failed.
        class EmptyCCI(circleci.DemoClient):
            def list_contexts(self):
                return []

        self.assertEqual(circleci_context_restrictions.run(EmptyCCI()).status, "check_failed")

        # Error -> check_failed.
        class BrokenCCI(circleci.DemoClient):
            def list_contexts(self):
                raise PERMISSION_ERROR

        res_err = circleci_context_restrictions.run(BrokenCCI())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "credential_error")


if __name__ == "__main__":
    unittest.main()
