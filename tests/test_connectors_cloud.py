"""Unit tests for the 5 Cloud Infrastructure connectors and 10 automated checks (Wave 2B).

Covers:
  - ProviderSpec forbidden-word rules (including required_env), adjacent id/name regex,
    SETUP_SCHEMA contracts, User-Agent, zero em dashes, and Vestra brand copy
  - SSRF and path-traversal refusal across all user-supplied URLs and identifiers
  - Live HTTP client pagination, error mapping, secret redaction, cache reuse, and probe_connection
  - DemoClient deterministic execution and SDK test_provider_connection integration
  - All 10 compliance checks across pass, fail, empty-inventory, malformed/error check_failed,
    list truncation, CHECK_METADATA sync, and _extract_standard_entities extraction
"""

from dataclasses import asdict
import io
import json
import os
from pathlib import Path
import re
import unittest
import urllib.error
from unittest import mock

from src.checks import (
    azure_activity_log_alerts,
    azure_storage_security,
    digitalocean_database_security,
    digitalocean_firewalls,
    gcp_audit_logging,
    gcp_gcs_public_access,
    kubernetes_pod_security,
    kubernetes_rbac_cluster_admins,
    vercel_project_deployment_protection,
    vercel_team_sso_access,
)
from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.cache import ProviderInventoryCache
from src.integrations.providers import azure, digitalocean, gcp, kubernetes, vercel
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS, _Provider
from src.integrations.sdk import _compose_setup_schema, test_provider_connection
from src.tests_engine import entities as engine_entities
from src.tests_engine import registry as engine_registry

REPO_ROOT = Path(__file__).resolve().parent.parent

CLOUD_PROVIDERS = [
    ("gcp", "Google Cloud Platform", "oauth2_bearer", ["project_id"], gcp),
    ("azure", "Microsoft Azure", "oauth2_client_credentials", ["tenant_id", "client_id", "subscription_id"], azure),
    ("digitalocean", "DigitalOcean", "bearer_token", [], digitalocean),
    ("vercel", "Vercel", "bearer_token", ["team_id"], vercel),
    ("kubernetes", "Kubernetes", "bearer_token", ["api_server_url"], kubernetes),
]

CLOUD_CHECKS = [
    ("gcp_gcs_public_access", "7.3.1", "gcp", gcp_gcs_public_access, gcp.DemoClient),
    ("gcp_audit_logging", "10.2.1", "gcp", gcp_audit_logging, gcp.DemoClient),
    ("azure_storage_security", "4.2.1", "azure", azure_storage_security, azure.DemoClient),
    ("azure_activity_log_alerts", "10.2.1", "azure", azure_activity_log_alerts, azure.DemoClient),
    ("digitalocean_firewalls", "1.3.1", "digitalocean", digitalocean_firewalls, digitalocean.DemoClient),
    ("digitalocean_database_security", "3.5.1", "digitalocean", digitalocean_database_security, digitalocean.DemoClient),
    ("vercel_team_sso_access", "7.2.4", "vercel", vercel_team_sso_access, vercel.DemoClient),
    ("vercel_project_deployment_protection", "6.4.2", "vercel", vercel_project_deployment_protection, vercel.DemoClient),
    ("kubernetes_rbac_cluster_admins", "7.2.4", "kubernetes", kubernetes_rbac_cluster_admins, kubernetes.DemoClient),
    ("kubernetes_pod_security", "2.2.4", "kubernetes", kubernetes_pod_security, kubernetes.DemoClient),
]

AZURE_TENANT = "00000000-1111-2222-3333-444444444444"
AZURE_CLIENT = "11111111-2222-3333-4444-555555555555"
AZURE_SUB = "22222222-3333-4444-5555-666666666666"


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


class CloudContractsTests(unittest.TestCase):
    """Static and runtime contracts required across all 5 Cloud providers and 10 checks."""

    def test_provider_specs_forbidden_words_adjacent_id_name_and_source_hygiene(self):
        repo_pattern = re.compile(r'\bid="(\w+)",\s*name="([^"]+)"')
        for pid, expected_name, expected_auth, expected_cfg, mod in CLOUD_PROVIDERS:
            spec = mod.SPEC
            self.assertEqual(spec.id, pid)
            self.assertEqual(spec.name, expected_name)
            self.assertEqual(spec.auth, expected_auth)
            self.assertEqual(spec.required_config, expected_cfg)
            self.assertTrue(spec.docs_url.startswith("https://"), pid)
            self.assertTrue(spec.api_root.startswith("https://"), pid)
            self.assertTrue(spec.required_scopes, pid)
            self.assertTrue(spec.required_env, pid)

            # Forbidden words MUST NOT appear in SPEC.as_dict() OR full asdict(SPEC) (including required_env).
            as_dict_blob = json.dumps(spec.as_dict()).lower()
            full_spec_blob = json.dumps(asdict(spec)).lower()
            for forbidden in ("secret", "password", "bearer "):
                self.assertNotIn(forbidden, as_dict_blob, "%s SPEC.as_dict() leaked %r" % (pid, forbidden))
                self.assertNotIn(forbidden, full_spec_blob, "%s full SPEC leaked %r" % (pid, forbidden))

            # site/test/repo.ts regex must find adjacent id="..." and name="...".
            src_path = REPO_ROOT / "src" / "integrations" / "providers" / ("%s.py" % pid)
            source = src_path.read_text(encoding="utf-8")
            matches = repo_pattern.findall(source)
            self.assertIn((pid, expected_name), matches, "%s missing adjacent id/name match" % pid)
            self.assertNotIn("\u2014", source, "%s provider file contains em dash" % pid)
            self.assertNotIn("NullExpert", json.dumps(spec.as_dict()), pid)

    def test_provider_setup_schemas_meet_sdk_contract(self):
        for pid, expected_name, expected_auth, expected_cfg, mod in CLOUD_PROVIDERS:
            raw = mod.SETUP_SCHEMA
            self.assertEqual(raw["category"], "Cloud Infrastructure", pid)
            self.assertTrue(raw["summary"], pid)
            self.assertGreaterEqual(len(raw["setup_steps"]), 4, pid)
            self.assertLessEqual(len(raw["setup_steps"]), 5, pid)
            self.assertTrue(raw["secret_fields"], pid)

            for field in raw["config_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "required", "help_text"},
                    pid,
                )
            self.assertEqual(
                [field["name"] for field in raw["config_fields"] if field["required"]],
                expected_cfg,
                pid,
            )
            for field in raw["secret_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "help_text"},
                    pid,
                )

            composed = _compose_setup_schema(pid, mod.SPEC, raw)
            self.assertEqual(composed["provider_id"], pid)
            self.assertEqual(composed["name"], expected_name)
            self.assertEqual(composed["auth_kind"], expected_auth)
            serialized = json.dumps(composed, ensure_ascii=False)
            self.assertNotIn("\u2014", serialized, pid)
            self.assertNotIn("NullExpert", serialized, pid)

    def test_check_metadata_and_source_hygiene_and_sync(self):
        for module_name, expected_control, expected_provider, check_mod, _demo_cls in CLOUD_CHECKS:
            self.assertEqual(check_mod.CONTROL_ID, expected_control, module_name)
            self.assertEqual(check_mod.CHECK_MODULE, module_name)
            meta = check_mod.CHECK_METADATA
            self.assertEqual(meta["category"], "Cloud Infrastructure", module_name)
            self.assertEqual(meta["provider"], expected_provider, module_name)
            self.assertIsInstance(meta["sla_hours"], int, module_name)
            self.assertGreaterEqual(len(meta["remediation_steps"]), 3, module_name)
            self.assertLessEqual(len(meta["remediation_steps"]), 4, module_name)
            self.assertTrue(
                any("Vestra" in step for step in meta["remediation_steps"]),
                "%s remediation_steps should reference Vestra" % module_name,
            )

            blob = json.dumps(meta, ensure_ascii=False)
            self.assertNotIn("\u2014", blob, module_name)
            self.assertNotIn("NullExpert", blob, module_name)

            src_path = REPO_ROOT / "src" / "checks" / ("%s.py" % module_name)
            source = src_path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", source, "%s source contains em dash" % module_name)
            self.assertNotIn("NullExpert", source, "%s source mentions NullExpert" % module_name)

            # Verify Stage 1 dynamic CHECK_METADATA sync picks up this module cleanly.
            with mock.patch.dict(engine_registry.TEST_METADATA, {}, clear=False):
                engine_registry.sync_check_metadata({module_name: check_mod.run})
                self.assertIn(module_name, engine_registry.TEST_METADATA)
                self.assertEqual(engine_registry.TEST_METADATA[module_name]["provider"], expected_provider)
                engine_registry.TEST_METADATA.pop(module_name, None)

    def test_user_agent_header_is_vestra_03_across_all_providers(self):
        gcp_client = gcp.build_client({"project_id": "acme-prod-001"}, secret_value="tok_gcp")
        self.assertEqual(gcp_client._crm_http._headers["User-Agent"], "Vestra-Compliance/0.3")
        self.assertEqual(gcp_client._storage_http._headers["User-Agent"], "Vestra-Compliance/0.3")
        self.assertEqual(gcp_client._logging_http._headers["User-Agent"], "Vestra-Compliance/0.3")

        azure_client = azure.build_client(
            {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB},
            secret_value="cred_azure",
        )
        self.assertEqual(azure_client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        do_client = digitalocean.build_client({}, secret_value="dop_v1_test")
        self.assertEqual(do_client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        vercel_client = vercel.build_client({"team_id": "team_acme123"}, secret_value="vc_tok")
        self.assertEqual(vercel_client._http._headers["User-Agent"], "Vestra-Compliance/0.3")

        k8s_client = kubernetes.build_client(
            {"api_server_url": "https://k8s.example.com:6443"},
            secret_value="k8s_sa_tok",
        )
        self.assertEqual(k8s_client._http._headers["User-Agent"], "Vestra-Compliance/0.3")


class CloudSsrfAndConfigValidationTests(unittest.TestCase):
    """SSRF, traversal, and missing-config guards for every Cloud provider."""

    def test_kubernetes_ssrf_url_refusal(self):
        bad_urls = [
            "http://k8s.example.com:6443",
            "https://127.0.0.1:6443",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5:6443",
            "https://192.168.1.10:6443",
            "https://[::1]:6443",
            "https://localhost:6443",
            "https://kubernetes.default.svc.local",
            "https://metadata.google.internal",
            "https://user:pass@k8s.example.com:6443",
            "https://k8s.example.com:6443?token=abc",
            "https://k8s.example.com:6443#frag",
            "https://k8s.example.com:6443\r\nX-Injected: 1",
        ]
        for bad in bad_urls:
            with self.assertRaises(IntegrationError, msg=bad):
                kubernetes.build_client({"api_server_url": bad}, secret_value="tok_k8s")

        valid = kubernetes.build_client({"api_server_url": "https://K8S.Example.COM:6443/"}, secret_value="tok_k8s")
        self.assertEqual(valid.api_server_url, "https://k8s.example.com:6443")

    def test_gcp_azure_vercel_digitalocean_identifier_and_config_validation(self):
        for bad_proj in ("../other", "https://evil.com", "123-starts-digit", "UPPER_CASE", "short", "bad-end-", "proj?x=1"):
            with self.assertRaises(IntegrationError, msg=bad_proj):
                gcp.build_client({"project_id": bad_proj}, secret_value="tok")
        gcp_ok = gcp.build_client({"project_id": "acme-prod-001"}, secret_value="tok")
        with self.assertRaises(IntegrationError):
            gcp_ok.get_bucket_iam_policy("../escape")
        with self.assertRaises(IntegrationError):
            gcp_ok.get_bucket_iam_policy("bucket/slash")

        for bad_uuid in ("../evil", "https://169.254.169.254", "not-a-uuid", "12345"):
            with self.assertRaises(IntegrationError, msg=bad_uuid):
                azure.build_client(
                    {"tenant_id": bad_uuid, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB},
                    secret_value="cred",
                )
            with self.assertRaises(IntegrationError, msg=bad_uuid):
                azure.build_client(
                    {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": bad_uuid},
                    secret_value="cred",
                )

        for bad_team in ("../other", "team/evil", "team?x=1", "https://evil.com", "a", "team space"):
            with self.assertRaises(IntegrationError, msg=bad_team):
                vercel.build_client({"team_id": bad_team}, secret_value="tok")

        do_client = digitalocean.build_client({}, secret_value="tok")
        for bad_db in ("", "../evil", "db/123", "db?x=1"):
            with self.assertRaises(IntegrationError, msg=bad_db):
                do_client.list_database_firewall_rules(bad_db)

    def test_missing_config_or_credentials_raise_provider_not_configured(self):
        with self.assertRaises(ProviderNotConfiguredError):
            gcp.build_client({}, secret_value="tok")
        with self.assertRaises(ProviderNotConfiguredError):
            gcp.build_client({"project_id": "acme-prod-001"}, secret_value="")
        with self.assertRaises(ProviderNotConfiguredError):
            azure.build_client({"tenant_id": AZURE_TENANT}, secret_value="cred")
        with self.assertRaises(ProviderNotConfiguredError):
            azure.build_client(
                {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB},
                secret_value="",
            )
        with self.assertRaises(ProviderNotConfiguredError):
            digitalocean.build_client({}, secret_value="")
        with self.assertRaises(ProviderNotConfiguredError):
            vercel.build_client({}, secret_value="tok")
        with self.assertRaises(ProviderNotConfiguredError):
            kubernetes.build_client({}, secret_value="tok")

        # Unset env vars fail cleanly at construction without network calls.
        with mock.patch.dict(os.environ, {}, clear=False):
            for env_var in (
                gcp.DEFAULT_TOKEN_ENV_VAR,
                azure.DEFAULT_CREDENTIAL_ENV_VAR,
                digitalocean.DEFAULT_TOKEN_ENV_VAR,
                vercel.DEFAULT_TOKEN_ENV_VAR,
                kubernetes.DEFAULT_TOKEN_ENV_VAR,
            ):
                os.environ.pop(env_var, None)
            with self.assertRaises(ProviderNotConfiguredError):
                gcp.build_client({"gcp": {"project_id": "acme-prod-001"}})
            with self.assertRaises(ProviderNotConfiguredError):
                azure.build_client({"azure": {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB}})
            with self.assertRaises(ProviderNotConfiguredError):
                digitalocean.build_client({})
            with self.assertRaises(ProviderNotConfiguredError):
                vercel.build_client({"vercel": {"team_id": "team_acme01"}})
            with self.assertRaises(ProviderNotConfiguredError):
                kubernetes.build_client({"kubernetes": {"api_server_url": "https://k8s.example.com"}})


class CloudLiveClientAndProbeTests(unittest.TestCase):
    """Tests live HTTP clients via open_url seam, pagination, cache reuse, probes, and SDK hooks."""

    def test_gcp_live_client_probe_pagination_and_cache(self):
        calls = []

        def fake_open(request, timeout):
            calls.append((request.get_method(), request.full_url))
            url = request.full_url
            if url == "https://cloudresourcemanager.googleapis.com/v1/projects/acme-prod-001":
                return _FakeResponse({"projectId": "acme-prod-001", "projectNumber": "123", "name": "Acme Prod", "lifecycleState": "ACTIVE"})
            if url.endswith(":getIamPolicy"):
                return _FakeResponse({
                    "etag": "etag-1",
                    "bindings": [{"role": "roles/viewer", "members": ["user:a@example.test"]}],
                    "auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "ADMIN_READ"}, {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}],
                })
            if "storage.googleapis.com/storage/v1/b?" in url and "pageToken=p2" not in url:
                return _FakeResponse({"items": [{"id": "bucket-01", "name": "bucket-01"}], "nextPageToken": "p2"})
            if "storage.googleapis.com/storage/v1/b?" in url and "pageToken=p2" in url:
                return _FakeResponse({"items": [{"id": "bucket-02", "name": "bucket-02"}]})
            if url == "https://storage.googleapis.com/storage/v1/b/bucket-01/iam":
                return _FakeResponse({"bindings": []})
            if "logging.googleapis.com/v2/projects/acme-prod-001/sinks" in url:
                return _FakeResponse({"sinks": [{"name": "audit-sink", "destination": "storage.googleapis.com/bucket-01", "disabled": False}]})
            raise AssertionError("Unexpected GCP URL: %s" % url)

        client = gcp.build_client({"project_id": "acme-prod-001"}, secret_value="gcp_secret_tok")
        cache = ProviderInventoryCache()
        client.attach_cache(cache)

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = gcp.probe_connection(client)
            self.assertIn("acme-prod-001", msg)
            self.assertEqual(details["lifecycle_state"], "ACTIVE")

            buckets = client.list_storage_buckets()
            self.assertEqual([b["name"] for b in buckets], ["bucket-01", "bucket-02"])
            # Second call hits cache without extra HTTP calls.
            self.assertEqual(len(client.list_storage_buckets()), 2)
            self.assertEqual(client.get_bucket_iam_policy("bucket-01"), {"bindings": []})
            self.assertIn("auditConfigs", client.get_project_iam_policy())
            self.assertEqual(len(client.list_log_sinks()), 1)

        self.assertEqual(cache.stats()["hits"], 1)
        bucket_list_calls = [u for _m, u in calls if "storage.googleapis.com/storage/v1/b?" in u]
        self.assertEqual(len(bucket_list_calls), 2)

    def test_azure_live_client_oauth_probe_pagination_and_403_redaction(self):
        token_calls = []

        def fake_open(request, timeout):
            url = request.full_url
            if "login.microsoftonline.com" in url:
                token_calls.append(url)
                return _FakeResponse({"access_token": "az_ephemeral_token", "expires_in": 3600})
            if url == "https://management.azure.com/subscriptions/%s?api-version=2022-12-01" % AZURE_SUB:
                return _FakeResponse({"subscriptionId": AZURE_SUB, "displayName": "Prod Sub", "state": "Enabled", "tenantId": AZURE_TENANT})
            if "storageAccounts" in url and "page=2" not in url:
                return _FakeResponse({
                    "value": [{"id": "sa-1", "name": "sa1", "properties": {}}],
                    "nextLink": "https://management.azure.com/subscriptions/%s/providers/Microsoft.Storage/storageAccounts?page=2" % AZURE_SUB,
                })
            if "storageAccounts" in url and "page=2" in url:
                return _FakeResponse({"value": [{"id": "sa-2", "name": "sa2", "properties": {}}]})
            if "activityLogAlerts" in url:
                return _FakeResponse({"value": [{"id": "al-1", "name": "al1", "properties": {"enabled": True}}]})
            raise AssertionError("Unexpected Azure URL: %s" % url)

        client = azure.build_client(
            {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB},
            secret_value="az_super_secret_cred",
        )
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = azure.probe_connection(client)
            self.assertIn("Prod Sub", msg)
            self.assertEqual(details["state"], "Enabled")
            self.assertEqual(len(client.list_storage_accounts()), 2)
            self.assertEqual(len(client.list_activity_log_alerts()), 1)
        # OAuth token was cached across all 4 ARM requests.
        self.assertEqual(len(token_calls), 1)

        # SDK test_provider_connection delegates to azure.probe_connection and redacts secret on 401.
        def fail_401(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b""))

        provider_entry = _Provider(azure.SPEC, azure.build_client, azure.DemoClient, azure.SETUP_SCHEMA, azure.probe_connection)
        with mock.patch.dict(PROVIDERS, {"azure": provider_entry}), mock.patch.dict(
            CHECK_PROVIDERS, {"azure_storage_security": "azure"}
        ), mock.patch.object(http_module, "open_url", side_effect=fail_401):
            probe = test_provider_connection(
                "azure",
                {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB},
                "az_super_secret_cred",
            )
        self.assertFalse(probe["ok"])
        self.assertEqual(probe["details"]["error_kind"], "credential_error")
        self.assertNotIn("az_super_secret_cred", probe["error"])

    def test_digitalocean_live_client_probe_and_pagination(self):
        def fake_open(request, timeout):
            url = request.full_url
            if url == "https://api.digitalocean.com/v2/account":
                return _FakeResponse({"account": {"uuid": "acct-1", "status": "active", "email_verified": True, "droplet_limit": 20}})
            if url == "https://api.digitalocean.com/v2/droplets?per_page=200":
                return _FakeResponse({
                    "droplets": [{"id": 1, "name": "d1"}],
                    "links": {"pages": {"next": "https://api.digitalocean.com/v2/droplets?page=2"}},
                })
            if url == "https://api.digitalocean.com/v2/droplets?page=2":
                return _FakeResponse({"droplets": [{"id": 2, "name": "d2"}], "links": {}})
            if url.startswith("https://api.digitalocean.com/v2/firewalls"):
                return _FakeResponse({"firewalls": [{"id": "fw-1", "name": "fw1"}], "links": {}})
            if url == "https://api.digitalocean.com/v2/databases":
                return _FakeResponse({"databases": [{"id": "db-1", "name": "db1"}]})
            if url == "https://api.digitalocean.com/v2/databases/db-1/firewall":
                return _FakeResponse({"rules": [{"type": "tag", "value": "prod"}]})
            raise AssertionError("Unexpected DO URL: %s" % url)

        client = digitalocean.build_client({}, secret_value="dop_v1_tok")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = digitalocean.probe_connection(client)
            self.assertIn("active", msg)
            self.assertEqual(details["account_uuid"], "acct-1")
            self.assertEqual(len(client.list_droplets()), 2)
            self.assertEqual(len(client.list_firewalls()), 1)
            self.assertEqual(len(client.list_databases()), 1)
            self.assertEqual(len(client.list_database_firewall_rules("db-1")), 1)

    def test_vercel_live_client_probe_and_cursor_pagination(self):
        def fake_open(request, timeout):
            url = request.full_url
            if url == "https://api.vercel.com/v2/teams/team_acme01":
                return _FakeResponse({"id": "team_acme01", "slug": "acme", "name": "Acme", "saml": {"enforced": True, "connection": {"state": "active"}}})
            if "/v2/teams/team_acme01/members" in url and "until=" not in url:
                return _FakeResponse({"members": [{"uid": "u1", "role": "OWNER"}], "pagination": {"next": 1700000001}})
            if "/v2/teams/team_acme01/members" in url and "until=1700000001" in url:
                return _FakeResponse({"members": [{"uid": "u2", "role": "MEMBER"}], "pagination": {"next": None}})
            if "/v9/projects" in url:
                return _FakeResponse({"projects": [{"id": "p1", "name": "web"}], "pagination": {"next": None}})
            raise AssertionError("Unexpected Vercel URL: %s" % url)

        client = vercel.build_client({"team_id": "team_acme01"}, secret_value="vc_secret")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = vercel.probe_connection(client)
            self.assertIn("Acme", msg)
            self.assertTrue(details["saml_enforced"])
            self.assertEqual(len(client.list_team_members()), 2)
            self.assertEqual(len(client.list_projects()), 1)

    def test_kubernetes_live_client_probe_and_continue_pagination(self):
        def fake_open(request, timeout):
            url = request.full_url
            if url == "https://k8s.example.com:6443/version":
                return _FakeResponse({"gitVersion": "v1.31.2", "platform": "linux/amd64"})
            if url == "https://k8s.example.com:6443/api/v1/namespaces?limit=1":
                return _FakeResponse({"items": [{"metadata": {"name": "default"}}]})
            if "/api/v1/namespaces?" in url and "continue=c2" not in url:
                return _FakeResponse({"metadata": {"continue": "c2"}, "items": [{"metadata": {"name": "prod"}}]})
            if "/api/v1/namespaces?" in url and "continue=c2" in url:
                return _FakeResponse({"metadata": {}, "items": [{"metadata": {"name": "staging"}}]})
            if "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" in url:
                return _FakeResponse({"metadata": {}, "items": [{"metadata": {"name": "crb-1"}}]})
            if "/api/v1/pods" in url:
                return _FakeResponse({"metadata": {}, "items": [{"metadata": {"name": "pod-1", "namespace": "prod"}}]})
            raise AssertionError("Unexpected K8s URL: %s" % url)

        client = kubernetes.build_client({"api_server_url": "https://k8s.example.com:6443"}, secret_value="sa_tok")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = kubernetes.probe_connection(client)
            self.assertIn("v1.31.2", msg)
            self.assertEqual(details["namespaces_sampled"], 1)
            self.assertEqual(len(client.list_namespaces()), 2)
            self.assertEqual(len(client.list_cluster_role_bindings()), 1)
            self.assertEqual(len(client.list_pods()), 1)

    def test_all_demo_clients_support_probe_connection(self):
        for pid, _name, _auth, _cfg, mod in CLOUD_PROVIDERS:
            msg, details = mod.probe_connection(mod.DemoClient())
            self.assertIsInstance(msg, str, pid)
            self.assertTrue(msg.startswith("Connected to "), pid)
            self.assertIsInstance(details, dict, pid)
            self.assertTrue(details, pid)

    def test_sdk_probe_integration_for_all_five_cloud_providers(self):
        cases = [
            (
                "gcp",
                gcp,
                {"project_id": "acme-prod-001"},
                "gcp_tok_999",
                lambda req, _t: _FakeResponse({"projectId": "acme-prod-001", "projectNumber": "7", "name": "Acme", "lifecycleState": "ACTIVE"}),
            ),
            (
                "azure",
                azure,
                {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB},
                "az_cred_999",
                lambda req, _t: _FakeResponse({"access_token": "tok", "expires_in": 3600})
                if "login.microsoftonline.com" in req.full_url
                else _FakeResponse({"subscriptionId": AZURE_SUB, "displayName": "Prod", "state": "Enabled", "tenantId": AZURE_TENANT}),
            ),
            (
                "digitalocean",
                digitalocean,
                {},
                "dop_v1_999",
                lambda req, _t: _FakeResponse({"account": {"uuid": "acct-9", "status": "active", "email_verified": True, "droplet_limit": 10}}),
            ),
            (
                "vercel",
                vercel,
                {"team_id": "team_acme01"},
                "vc_tok_999",
                lambda req, _t: _FakeResponse({"id": "team_acme01", "slug": "acme", "name": "Acme", "saml": {"enforced": True, "connection": {"state": "active"}}}),
            ),
            (
                "kubernetes",
                kubernetes,
                {"api_server_url": "https://k8s.example.com:6443"},
                "k8s_tok_999",
                lambda req, _t: _FakeResponse({"gitVersion": "v1.31.2", "platform": "linux/amd64"})
                if req.full_url.endswith("/version")
                else _FakeResponse({"items": [{"metadata": {"name": "default"}}]}),
            ),
        ]
        for pid, mod, cfg, secret, handler in cases:
            entry = _Provider(mod.SPEC, mod.build_client, mod.DemoClient, mod.SETUP_SCHEMA, mod.probe_connection)
            with mock.patch.dict(PROVIDERS, {pid: entry}), mock.patch.object(http_module, "open_url", side_effect=handler):
                res = test_provider_connection(pid, cfg, secret)
            self.assertTrue(res["ok"], "%s probe failed: %s" % (pid, res))
            self.assertEqual(res["provider"], pid)
            self.assertIsNone(res["error"])
            self.assertNotIn(secret, json.dumps(res))

    def test_cross_host_pagination_ssrf_and_duplicate_cursor_are_refused(self):
        # Azure nextLink pointing off-host is refused by JsonHttpClient.
        def evil_azure_open(request, timeout):
            if "login.microsoftonline.com" in request.full_url:
                return _FakeResponse({"access_token": "tok", "expires_in": 3600})
            return _FakeResponse({"value": [], "nextLink": "https://evil.example.com/steal-token"})

        az = azure.build_client(
            {"tenant_id": AZURE_TENANT, "client_id": AZURE_CLIENT, "subscription_id": AZURE_SUB},
            secret_value="az_cred",
        )
        with mock.patch.object(http_module, "open_url", side_effect=evil_azure_open):
            with self.assertRaises(IntegrationError) as caught:
                az.list_storage_accounts()
        self.assertEqual(caught.exception.kind, "insecure_transport")

        # Duplicate pagination cursor raises malformed_response instead of looping.
        def dup_k8s_open(request, timeout):
            return _FakeResponse({"metadata": {"continue": "same-token"}, "items": []})

        k8s = kubernetes.build_client({"api_server_url": "https://k8s.example.com"}, secret_value="tok")
        with mock.patch.object(http_module, "open_url", side_effect=dup_k8s_open):
            with self.assertRaises(IntegrationError) as caught_k8s:
                k8s.list_namespaces()
        self.assertEqual(caught_k8s.exception.kind, "malformed_response")


class CloudChecksTests(unittest.TestCase):
    """Comprehensive pass / fail / empty / error / entity-extraction tests for all 10 checks."""

    def _assert_canonical_evidence(self, module_name, result):
        ev = result.evidence
        for key in ("scope", "endpoints", "total", "passing_count", "failing_count", "entities", "lists_truncated"):
            self.assertIn(key, ev, "%s missing evidence key %s" % (module_name, key))
        self.assertIsInstance(ev["entities"], list)
        self.assertIsInstance(ev["endpoints"], list)
        self.assertTrue(ev["endpoints"])

        extracted = engine_entities._extract_standard_entities(ev)
        via_dispatch = engine_entities.extract_vendor_entities(module_name, {"evidence": ev})
        self.assertEqual(extracted, via_dispatch, module_name)
        self.assertEqual(extracted["passing_count"], ev["passing_count"], module_name)
        self.assertEqual(extracted["failing_count"], ev["failing_count"], module_name)
        self.assertEqual(extracted["total_count"], ev["total"], module_name)
        if result.status == "pass":
            self.assertEqual(ev["failing_count"], 0, module_name)
            self.assertGreater(ev["passing_count"], 0, module_name)
        if result.status == "fail":
            self.assertGreater(ev["failing_count"], 0, module_name)
            self.assertEqual(extracted["entities"][0]["status"], "failing", module_name)

    def test_all_demo_checks_run_deterministically_and_extract_entities(self):
        expected_demo_status = {
            "gcp_gcs_public_access": "fail",
            "gcp_audit_logging": "pass",
            "azure_storage_security": "fail",
            "azure_activity_log_alerts": "pass",
            "digitalocean_firewalls": "fail",
            "digitalocean_database_security": "fail",
            "vercel_team_sso_access": "pass",
            "vercel_project_deployment_protection": "fail",
            "kubernetes_rbac_cluster_admins": "fail",
            "kubernetes_pod_security": "fail",
        }
        for module_name, expected_control, _provider, check_mod, demo_cls in CLOUD_CHECKS:
            res = check_mod.run(demo_cls())
            self.assertEqual(res.control_id, expected_control, module_name)
            self.assertEqual(res.check_module, module_name)
            self.assertEqual(res.status, expected_demo_status[module_name], module_name)
            self._assert_canonical_evidence(module_name, res)
            # Custom control_id override works for multi-framework catalog mapping.
            override = check_mod.run(demo_cls(), control_id="CC6.6")
            self.assertEqual(override.control_id, "CC6.6", module_name)

    # --- 1. gcp_gcs_public_access ---
    def test_gcp_gcs_public_access_pass_fail_empty_error_and_cap(self):
        class PassGcp(gcp.DemoClient):
            def list_storage_buckets(self):
                return [
                    {
                        "id": "b-%03d" % i,
                        "name": "bucket-%03d" % i,
                        "location": "US",
                        "iamConfiguration": {
                            "publicAccessPrevention": "enforced",
                            "uniformBucketLevelAccess": {"enabled": True},
                        },
                    }
                    for i in range(105)
                ]

            def get_bucket_iam_policy(self, bucket_name):
                return {"bindings": [{"role": "roles/storage.objectViewer", "members": ["serviceAccount:app@proj.iam.gserviceaccount.com"]}]}

        res_pass = gcp_gcs_public_access.run(PassGcp())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["total"], 105)
        self.assertEqual(len(res_pass.evidence["entities"]), 100)
        self.assertTrue(res_pass.evidence["lists_truncated"])
        self._assert_canonical_evidence("gcp_gcs_public_access", res_pass)

        class AllAuthenticatedUsersIamGcp(gcp.DemoClient):
            def list_storage_buckets(self):
                return [
                    {
                        "id": "b-iam-leak",
                        "name": "bucket-iam-leak",
                        "location": "US",
                        "iamConfiguration": {
                            "publicAccessPrevention": "enforced",
                            "uniformBucketLevelAccess": {"enabled": True},
                        },
                    }
                ]

            def get_bucket_iam_policy(self, bucket_name):
                return {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allAuthenticatedUsers"]}]}

        res_iam_fail = gcp_gcs_public_access.run(AllAuthenticatedUsersIamGcp())
        self.assertEqual(res_iam_fail.status, "fail")
        self.assertIn("allAuthenticatedUsers", res_iam_fail.evidence["entities"][0]["reason"])
        self._assert_canonical_evidence("gcp_gcs_public_access", res_iam_fail)

        class EmptyGcp(gcp.DemoClient):
            def list_storage_buckets(self):
                return []

        res_empty = gcp_gcs_public_access.run(EmptyGcp())
        self.assertEqual(res_empty.status, "check_failed")
        self.assertTrue(res_empty.error)

        class ErrGcp:
            def list_storage_buckets(self):
                raise CredentialError("403 forbidden")

        res_err = gcp_gcs_public_access.run(ErrGcp())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "credential_error")

    # --- 2. gcp_audit_logging ---
    def test_gcp_audit_logging_pass_fail_empty_and_error(self):
        class MissingLogTypesAndSinks(gcp.DemoClient):
            def get_project_iam_policy(self):
                return {
                    "etag": "e1",
                    "bindings": [{"role": "roles/viewer", "members": ["user:a@example.test"]}],
                    "auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "ADMIN_READ"}]}],
                }

            def list_log_sinks(self):
                return [{"name": "disabled-sink", "destination": "storage.googleapis.com/x", "disabled": True}]

        res_fail = gcp_audit_logging.run(MissingLogTypesAndSinks())
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 2)
        self._assert_canonical_evidence("gcp_audit_logging", res_fail)

        class NoSinksAtAll(gcp.DemoClient):
            def list_log_sinks(self):
                return []

        res_no_sinks = gcp_audit_logging.run(NoSinksAtAll())
        self.assertEqual(res_no_sinks.status, "fail")
        self._assert_canonical_evidence("gcp_audit_logging", res_no_sinks)

        class EmptyPolicyGcp(gcp.DemoClient):
            def get_project_iam_policy(self):
                return {}

        res_empty = gcp_audit_logging.run(EmptyPolicyGcp())
        self.assertEqual(res_empty.status, "check_failed")

        class BadGcp:
            def get_project_iam_policy(self):
                raise IntegrationError("network failure", kind="network_error")

        res_err = gcp_audit_logging.run(BadGcp())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "network_error")

    # --- 3. azure_storage_security ---
    def test_azure_storage_security_pass_fail_empty_and_error(self):
        class PassAzure(azure.DemoClient):
            def list_storage_accounts(self):
                return [
                    {
                        "id": "/subscriptions/sub/sa1",
                        "name": "stprod01",
                        "location": "eastus",
                        "properties": {
                            "supportsHttpsTrafficOnly": True,
                            "minimumTlsVersion": "TLS1_3",
                            "allowBlobPublicAccess": False,
                        },
                    }
                ]

        res_pass = azure_storage_security.run(PassAzure())
        self.assertEqual(res_pass.status, "pass")
        self._assert_canonical_evidence("azure_storage_security", res_pass)

        class EmptyAzure(azure.DemoClient):
            def list_storage_accounts(self):
                return []

        res_empty = azure_storage_security.run(EmptyAzure())
        self.assertEqual(res_empty.status, "check_failed")

        class ErrAzure:
            def list_storage_accounts(self):
                return "not-a-list"

        res_err = azure_storage_security.run(ErrAzure())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "malformed_response")

    # --- 4. azure_activity_log_alerts ---
    def test_azure_activity_log_alerts_pass_fail_empty_and_error(self):
        class DisabledAlerts(azure.DemoClient):
            def list_activity_log_alerts(self):
                return [
                    {
                        "id": "al-disabled",
                        "name": "disabled-alert",
                        "properties": {
                            "enabled": False,
                            "condition": {"allOf": [{"field": "category", "equals": "Administrative"}]},
                            "actions": {"actionGroups": []},
                        },
                    }
                ]

        res_fail = azure_activity_log_alerts.run(DisabledAlerts())
        self.assertEqual(res_fail.status, "fail")
        self._assert_canonical_evidence("azure_activity_log_alerts", res_fail)

        class EmptyAlerts(azure.DemoClient):
            def list_activity_log_alerts(self):
                return []

        res_empty = azure_activity_log_alerts.run(EmptyAlerts())
        self.assertEqual(res_empty.status, "fail")
        self.assertEqual(res_empty.evidence["failing_count"], 1)
        self._assert_canonical_evidence("azure_activity_log_alerts", res_empty)

        class ErrAlerts:
            def list_activity_log_alerts(self):
                raise CredentialError("Reader role missing")

        res_err = azure_activity_log_alerts.run(ErrAlerts())
        self.assertEqual(res_err.status, "check_failed")

    # --- 5. digitalocean_firewalls ---
    def test_digitalocean_firewalls_pass_fail_uncovered_empty_and_error(self):
        class PassDo(digitalocean.DemoClient):
            def list_droplets(self):
                return [{"id": 10, "name": "app-1", "tags": ["prod"]}]

            def list_firewalls(self):
                return [
                    {
                        "id": "fw-1",
                        "name": "prod-fw",
                        "droplet_ids": [],
                        "tags": ["prod"],
                        "inbound_rules": [
                            {"protocol": "tcp", "ports": "443", "sources": {"addresses": ["0.0.0.0/0"]}},
                            {"protocol": "tcp", "ports": "22", "sources": {"addresses": ["10.0.0.0/8"]}},
                        ],
                    }
                ]

        res_pass = digitalocean_firewalls.run(PassDo())
        self.assertEqual(res_pass.status, "pass")
        self._assert_canonical_evidence("digitalocean_firewalls", res_pass)

        class UncoveredAndRangeFailDo(digitalocean.DemoClient):
            def list_droplets(self):
                return [{"id": 99, "name": "orphan-droplet", "tags": []}]

            def list_firewalls(self):
                return [
                    {
                        "id": "fw-wide",
                        "name": "wide-range-fw",
                        "droplet_ids": [],
                        "tags": ["other"],
                        "inbound_rules": [
                            {"protocol": "tcp", "ports": "5400-5500", "sources": {"addresses": ["::/0"]}},
                            {"protocol": "tcp", "ports": "0", "sources": {"addresses": ["0.0.0.0/0"]}},
                        ],
                    }
                ]

        res_fail = digitalocean_firewalls.run(UncoveredAndRangeFailDo())
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 2)
        self._assert_canonical_evidence("digitalocean_firewalls", res_fail)

        class EmptyDo(digitalocean.DemoClient):
            def list_droplets(self):
                return []

            def list_firewalls(self):
                return []

        res_empty = digitalocean_firewalls.run(EmptyDo())
        self.assertEqual(res_empty.status, "check_failed")

        class ErrDo:
            def list_droplets(self):
                raise RuntimeError("boom")

        res_err = digitalocean_firewalls.run(ErrDo())
        self.assertEqual(res_err.status, "check_failed")

    # --- 6. digitalocean_database_security ---
    def test_digitalocean_database_security_pass_fail_wildcard_empty_and_error(self):
        class PassDb(digitalocean.DemoClient):
            def list_databases(self):
                return [
                    {
                        "id": "db-ok",
                        "name": "prod-db",
                        "engine": "pg",
                        "region": "nyc3",
                        "private_network_uuid": "vpc-1",
                        "connection": {"ssl": True},
                    }
                ]

            def list_database_firewall_rules(self, database_id):
                return [{"type": "tag", "value": "prod"}]

        res_pass = digitalocean_database_security.run(PassDb())
        self.assertEqual(res_pass.status, "pass")
        self._assert_canonical_evidence("digitalocean_database_security", res_pass)

        class WildcardNoSslDb(digitalocean.DemoClient):
            def list_databases(self):
                return [
                    {
                        "id": "db-bad",
                        "name": "bad-db",
                        "engine": "mysql",
                        "region": "sfo3",
                        "private_network_uuid": "",
                        "connection": {"ssl": False},
                    }
                ]

            def list_database_firewall_rules(self, database_id):
                return [{"type": "ip_addr", "value": "0.0.0.0/0"}]

        res_fail = digitalocean_database_security.run(WildcardNoSslDb())
        self.assertEqual(res_fail.status, "fail")
        reason = res_fail.evidence["entities"][0]["reason"]
        self.assertIn("TLS/SSL", reason)
        self.assertIn("private VPC", reason)
        self.assertIn("0.0.0.0/0", reason)
        self._assert_canonical_evidence("digitalocean_database_security", res_fail)

        class EmptyDb(digitalocean.DemoClient):
            def list_databases(self):
                return []

        res_empty = digitalocean_database_security.run(EmptyDb())
        self.assertEqual(res_empty.status, "check_failed")

        class ErrDb:
            def list_databases(self):
                raise IntegrationError("HTTP 500", kind="http_error", status=500)

        res_err = digitalocean_database_security.run(ErrDb())
        self.assertEqual(res_err.status, "check_failed")

    # --- 7. vercel_team_sso_access ---
    def test_vercel_team_sso_access_fail_too_many_owners_no_saml_empty_and_error(self):
        class WeakVercel(vercel.DemoClient):
            def get_team(self):
                return {"id": "team_1", "name": "Weak Team", "saml": {"enforced": False, "connection": {"state": "inactive"}}}

            def list_team_members(self):
                return [
                    {"uid": "u%d" % i, "email": "owner%d@example.test" % i, "role": "OWNER", "confirmed": i != 0}
                    for i in range(6)
                ]

        res_fail = vercel_team_sso_access.run(WeakVercel())
        self.assertEqual(res_fail.status, "fail")
        # SAML failure + owner count policy failure + 1 unconfirmed owner = 3 failing entities.
        self.assertEqual(res_fail.evidence["failing_count"], 3)
        self._assert_canonical_evidence("vercel_team_sso_access", res_fail)

        class EmptyMembersVercel(vercel.DemoClient):
            def list_team_members(self):
                return []

        res_empty = vercel_team_sso_access.run(EmptyMembersVercel())
        self.assertEqual(res_empty.status, "check_failed")

        class ErrVercel:
            def get_team(self):
                raise CredentialError("Invalid Vercel token")

        res_err = vercel_team_sso_access.run(ErrVercel())
        self.assertEqual(res_err.status, "check_failed")

    # --- 8. vercel_project_deployment_protection ---
    def test_vercel_project_deployment_protection_pass_fail_empty_and_error(self):
        class PassProjects(vercel.DemoClient):
            def list_projects(self):
                return [
                    {"id": "p1", "name": "app-sso", "ssoProtection": {"deploymentType": "preview"}},
                    {"id": "p2", "name": "app-ips", "trustedIps": {"deploymentType": "all", "addresses": [{"value": "198.51.100.1"}]}},
                ]

        res_pass = vercel_project_deployment_protection.run(PassProjects())
        self.assertEqual(res_pass.status, "pass")
        self._assert_canonical_evidence("vercel_project_deployment_protection", res_pass)

        class EmptyProjects(vercel.DemoClient):
            def list_projects(self):
                return []

        res_empty = vercel_project_deployment_protection.run(EmptyProjects())
        self.assertEqual(res_empty.status, "check_failed")

        class ErrProjects:
            def list_projects(self):
                raise IntegrationError("timeout", kind="timeout")

        res_err = vercel_project_deployment_protection.run(ErrProjects())
        self.assertEqual(res_err.status, "check_failed")

    # --- 9. kubernetes_rbac_cluster_admins ---
    def test_kubernetes_rbac_cluster_admins_pass_excess_default_sa_empty_and_error(self):
        class PassK8s(kubernetes.DemoClient):
            def list_cluster_role_bindings(self):
                return [
                    {
                        "metadata": {"name": "cluster-admin"},
                        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                        "subjects": [{"kind": "Group", "name": "system:masters"}],
                    },
                    {
                        "metadata": {"name": "sre-admin"},
                        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                        "subjects": [{"kind": "User", "name": "sre@example.test"}],
                    },
                ]

        res_pass = kubernetes_rbac_cluster_admins.run(PassK8s())
        self.assertEqual(res_pass.status, "pass")
        self._assert_canonical_evidence("kubernetes_rbac_cluster_admins", res_pass)

        class NoClusterAdminK8s(kubernetes.DemoClient):
            def list_cluster_role_bindings(self):
                return [
                    {
                        "metadata": {"name": "readonly"},
                        "roleRef": {"kind": "ClusterRole", "name": "view"},
                        "subjects": [{"kind": "User", "name": "auditor@example.test"}],
                    }
                ]

        res_none = kubernetes_rbac_cluster_admins.run(NoClusterAdminK8s())
        self.assertEqual(res_none.status, "pass")
        self._assert_canonical_evidence("kubernetes_rbac_cluster_admins", res_none)

        class TooManyAndDefaultSaK8s(kubernetes.DemoClient):
            def list_cluster_role_bindings(self):
                return [
                    {
                        "metadata": {"name": "default-sa-admin"},
                        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "default"}],
                    },
                    {
                        "metadata": {"name": "many-humans"},
                        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                        "subjects": [{"kind": "User", "name": "u%d@example.test" % i} for i in range(4)],
                    },
                ]

        res_fail = kubernetes_rbac_cluster_admins.run(TooManyAndDefaultSaK8s())
        self.assertEqual(res_fail.status, "fail")
        self.assertEqual(res_fail.evidence["failing_count"], 2)
        self._assert_canonical_evidence("kubernetes_rbac_cluster_admins", res_fail)

        class EmptyK8s(kubernetes.DemoClient):
            def list_cluster_role_bindings(self):
                return []

        res_empty = kubernetes_rbac_cluster_admins.run(EmptyK8s())
        self.assertEqual(res_empty.status, "check_failed")

        class ErrK8s:
            def list_cluster_role_bindings(self):
                raise CredentialError("RBAC forbidden")

        res_err = kubernetes_rbac_cluster_admins.run(ErrK8s())
        self.assertEqual(res_err.status, "check_failed")

    # --- 10. kubernetes_pod_security ---
    def test_kubernetes_pod_security_pass_fail_empty_and_error(self):
        class PassPodSec(kubernetes.DemoClient):
            def list_namespaces(self):
                return [
                    {"metadata": {"name": "kube-system", "labels": {}}},
                    {"metadata": {"name": "prod", "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}},
                ]

            def list_pods(self):
                return [
                    {
                        "metadata": {"name": "api-0", "namespace": "prod"},
                        "status": {"phase": "Running"},
                        "spec": {
                            "securityContext": {"runAsNonRoot": True},
                            "containers": [
                                {
                                    "name": "api",
                                    "securityContext": {"privileged": False, "allowPrivilegeEscalation": False},
                                }
                            ],
                        },
                    },
                    {
                        # Completed job pods are excluded from active workload checks.
                        "metadata": {"name": "migration-job-1", "namespace": "prod"},
                        "status": {"phase": "Succeeded"},
                        "spec": {"containers": [{"name": "job", "securityContext": {"privileged": True}}]},
                    },
                ]

        res_pass = kubernetes_pod_security.run(PassPodSec())
        self.assertEqual(res_pass.status, "pass")
        self.assertEqual(res_pass.evidence["pods_checked"], 1)
        self._assert_canonical_evidence("kubernetes_pod_security", res_pass)

        class InitContainerAndHostNsFailK8s(kubernetes.DemoClient):
            def list_namespaces(self):
                return [{"metadata": {"name": "prod", "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}}]

            def list_pods(self):
                return [
                    {
                        "metadata": {"name": "bad-init-pod", "namespace": "prod"},
                        "status": {"phase": "Running"},
                        "spec": {
                            "hostPID": True,
                            "hostIPC": True,
                            "securityContext": {"runAsNonRoot": True},
                            "initContainers": [
                                {"name": "setup", "securityContext": {"privileged": True, "allowPrivilegeEscalation": True}}
                            ],
                            "containers": [
                                {"name": "app", "securityContext": {"privileged": False, "allowPrivilegeEscalation": False}}
                            ],
                        },
                    }
                ]

        res_init_fail = kubernetes_pod_security.run(InitContainerAndHostNsFailK8s())
        self.assertEqual(res_init_fail.status, "fail")
        init_reason = res_init_fail.evidence["entities"][0]["reason"]
        self.assertIn("hostPID", init_reason)
        self.assertIn("hostIPC", init_reason)
        self.assertIn("setup", init_reason)
        self._assert_canonical_evidence("kubernetes_pod_security", res_init_fail)

        class SystemOnlyEmptyK8s(kubernetes.DemoClient):
            def list_namespaces(self):
                return [{"metadata": {"name": "kube-system", "labels": {}}}]

            def list_pods(self):
                return [{"metadata": {"name": "coredns-0", "namespace": "kube-system"}, "status": {"phase": "Running"}, "spec": {}}]

        res_empty = kubernetes_pod_security.run(SystemOnlyEmptyK8s())
        self.assertEqual(res_empty.status, "check_failed")

        class ErrPodSec:
            def list_namespaces(self):
                raise IntegrationError("cluster unreachable", kind="network_error")

        res_err = kubernetes_pod_security.run(ErrPodSec())
        self.assertEqual(res_err.status, "check_failed")


if __name__ == "__main__":
    unittest.main()
