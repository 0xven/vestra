"""Unit tests for Wave 2B Edge, Observability, and Security/EDR connectors and checks.

Covers all 6 providers (Fastly, Datadog, Sentry, Snyk, CrowdStrike, SentinelOne)
and all 10 automated compliance checks without touching any live network.
"""

import json
import os
import re
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from src.checks import (
    crowdstrike_open_detections,
    crowdstrike_sensor_coverage,
    datadog_log_indexes,
    datadog_security_monitoring,
    fastly_tls_configuration,
    fastly_waf_and_logging,
    sentinelone_agent_health,
    sentry_org_security_controls,
    snyk_critical_vulnerabilities,
    snyk_project_coverage,
)
from src.checks.support import LIST_LIMIT
from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.cache import ProviderInventoryCache
from src.integrations.providers import (
    crowdstrike,
    datadog,
    fastly,
    sentinelone,
    sentry,
    snyk,
)
from src.integrations.registry import PROVIDERS, _Provider
from src.integrations.sdk import _compose_setup_schema, test_provider_connection
from src.tests_engine import entities as engine_entities
from src.tests_engine import registry as engine_registry

REPO_ROOT = Path(__file__).resolve().parent.parent

PROVIDER_MODULES = {
    "fastly": fastly,
    "datadog": datadog,
    "sentry": sentry,
    "snyk": snyk,
    "crowdstrike": crowdstrike,
    "sentinelone": sentinelone,
}

EXPECTED_ENV_VARS = {
    "fastly": ["NULLEXPERT_FASTLY_API_KEY"],
    "datadog": ["NULLEXPERT_DATADOG_KEYS"],
    "sentry": ["NULLEXPERT_SENTRY_TOKEN"],
    "snyk": ["NULLEXPERT_SNYK_TOKEN"],
    "crowdstrike": ["NULLEXPERT_CROWDSTRIKE_CLIENT_CREDENTIAL"],
    "sentinelone": ["NULLEXPERT_SENTINELONE_API_TOKEN"],
}

EXPECTED_CHECKS = {
    "fastly_tls_configuration": (fastly_tls_configuration, "4.2.1", "fastly"),
    "fastly_waf_and_logging": (fastly_waf_and_logging, "6.4.2", "fastly"),
    "datadog_security_monitoring": (datadog_security_monitoring, "10.7.2", "datadog"),
    "datadog_log_indexes": (datadog_log_indexes, "10.5.1", "datadog"),
    "sentry_org_security_controls": (sentry_org_security_controls, "3.4.1", "sentry"),
    "snyk_critical_vulnerabilities": (snyk_critical_vulnerabilities, "6.3.1", "snyk"),
    "snyk_project_coverage": (snyk_project_coverage, "6.3.2", "snyk"),
    "crowdstrike_sensor_coverage": (crowdstrike_sensor_coverage, "5.2.1", "crowdstrike"),
    "crowdstrike_open_detections": (crowdstrike_open_detections, "5.2.2", "crowdstrike"),
    "sentinelone_agent_health": (sentinelone_agent_health, "5.2.1", "sentinelone"),
}

PERMISSION_ERROR = CredentialError("Provider rejected the credential with HTTP 403. Check the token and its scopes.")
OUTAGE_ERROR = IntegrationError("Provider returned HTTP 500", kind="http_error", status=500)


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


def _iso_days_ago(days: int) -> str:
    moment = datetime.now(timezone.utc) - timedelta(days=days)
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _assert_clean_result_payload(case: unittest.TestCase, result) -> None:
    blob = json.dumps(result.as_dict(), ensure_ascii=False)
    case.assertNotIn("\u2014", blob)
    case.assertNotIn("NullExpert", blob)
    lowered = blob.lower()
    for hint in ("secret", "password", "bearer ", "authorization", "api_key"):
        case.assertNotIn(hint, lowered, "Forbidden hint %r leaked in %s" % (hint, result.check_module))


# ------------------------------------------------------- Cross-plugin contracts


class ContractComplianceTests(unittest.TestCase):
    def test_all_six_provider_specs_and_static_repo_regex(self):
        adjacent_re = re.compile(r'\bid="(\w+)",\s*name="([^"]+)"')
        for pid, mod in PROVIDER_MODULES.items():
            # Required exports.
            for attr in ("SPEC", "SETUP_SCHEMA", "build_client", "DemoClient", "probe_connection"):
                self.assertTrue(hasattr(mod, attr), "%s missing %s" % (pid, attr))

            spec = mod.SPEC
            self.assertEqual(spec.id, pid)
            self.assertRegex(spec.id, r"^[a-z0-9_]+$")
            self.assertTrue(spec.docs_url.startswith("https://"), pid)
            self.assertTrue(spec.api_root.startswith("https://"), pid)
            self.assertEqual(spec.required_env, EXPECTED_ENV_VARS[pid], pid)

            # Even required_env must not contain "secret".
            for env_var in spec.required_env:
                self.assertNotIn("secret", env_var.lower(), env_var)

            # SPEC.as_dict() forbidden-word check (mirrors tests/test_integrations.py).
            spec_blob = json.dumps(spec.as_dict(), ensure_ascii=False).lower()
            for forbidden in ("secret", "password", "bearer "):
                self.assertNotIn(forbidden, spec_blob, "%s SPEC contained %r" % (pid, forbidden))

            # Every declared scope is read-only (mirrors tests/test_soc2_vendor_checks.py).
            self.assertTrue(spec.required_scopes, pid)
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
                self.assertTrue(is_read, "%s scope %r is not read-only" % (pid, scope))

            # Static parser check (mirrors site/test/repo.ts).
            source = (REPO_ROOT / "src" / "integrations" / "providers" / ("%s.py" % pid)).read_text(encoding="utf-8")
            match = adjacent_re.search(source)
            self.assertIsNotNone(match, "%s missing adjacent id/name in ProviderSpec" % pid)
            self.assertEqual(match.group(1), spec.id)
            self.assertEqual(match.group(2), spec.name)
            self.assertNotIn("\u2014", source, "%s contains an em dash" % pid)

    def test_all_six_provider_setup_schemas_meet_sdk_contract(self):
        required_schema_keys = {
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
        for pid, mod in PROVIDER_MODULES.items():
            composed = _compose_setup_schema(pid, mod.SPEC, mod.SETUP_SCHEMA)
            self.assertTrue(required_schema_keys.issubset(composed.keys()), pid)
            self.assertGreaterEqual(len(composed["setup_steps"]), 4, pid)
            self.assertLessEqual(len(composed["setup_steps"]), 5, pid)
            self.assertTrue(composed["secret_fields"], pid)
            for field in composed["config_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "required", "help_text"},
                    pid,
                )
            for field in composed["secret_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "help_text"},
                    pid,
                )
            blob = json.dumps(composed, ensure_ascii=False)
            self.assertNotIn("\u2014", blob, pid)
            self.assertNotIn("NullExpert", blob, pid)

    def test_all_ten_checks_export_metadata_zero_em_dashes_and_dynamic_sync(self):
        fake_registry = {}
        for mod_name, (mod, expected_control, expected_provider) in EXPECTED_CHECKS.items():
            self.assertEqual(mod.CONTROL_ID, expected_control, mod_name)
            self.assertEqual(mod.CHECK_MODULE, mod_name, mod_name)
            meta = mod.CHECK_METADATA
            self.assertEqual(
                set(meta.keys()),
                {"title", "description", "category", "provider", "sla_hours", "remediation_steps"},
                mod_name,
            )
            self.assertEqual(meta["provider"], expected_provider, mod_name)
            self.assertGreaterEqual(len(meta["remediation_steps"]), 3, mod_name)
            self.assertLessEqual(len(meta["remediation_steps"]), 4, mod_name)
            self.assertTrue(
                any("Vestra" in step for step in meta["remediation_steps"]),
                "%s remediation_steps must mention Vestra" % mod_name,
            )
            meta_blob = json.dumps(meta, ensure_ascii=False)
            self.assertNotIn("\u2014", meta_blob, mod_name)
            self.assertNotIn("NullExpert", meta_blob, mod_name)

            source = (REPO_ROOT / "src" / "checks" / ("%s.py" % mod_name)).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", source, "%s contains an em dash" % mod_name)
            self.assertNotIn("NullExpert", source, "%s contains NullExpert" % mod_name)

            fake_registry[mod_name] = mod.run

        with mock.patch.dict(engine_registry.TEST_METADATA, {}, clear=False):
            engine_registry.sync_check_metadata(fake_registry)
            for mod_name, (_mod, _ctrl, expected_provider) in EXPECTED_CHECKS.items():
                self.assertIn(mod_name, engine_registry.TEST_METADATA)
                self.assertEqual(engine_registry.TEST_METADATA[mod_name]["provider"], expected_provider)
                engine_registry.TEST_METADATA.pop(mod_name, None)

    def test_all_demo_clients_and_probes_are_deterministic_and_extract_entities(self):
        statuses = {}
        for pid, mod in PROVIDER_MODULES.items():
            demo = mod.DemoClient()
            msg, details = mod.probe_connection(demo)
            self.assertIsInstance(msg, str)
            self.assertTrue(msg)
            self.assertIsInstance(details, dict)
            self.assertNotIn("\u2014", msg)

        for mod_name, (mod, expected_control, pid) in EXPECTED_CHECKS.items():
            demo = PROVIDER_MODULES[pid].DemoClient()
            first = mod.run(demo)
            second = mod.run(demo)
            self.assertEqual(first.control_id, expected_control, mod_name)
            self.assertEqual(first.check_module, mod_name, mod_name)
            self.assertIn(first.status, ("pass", "fail"), "%s returned %s: %s" % (mod_name, first.status, first.error))
            self.assertEqual(first.status, second.status, mod_name)
            self.assertEqual(first.summary, second.summary, mod_name)
            _assert_clean_result_payload(self, first)

            # Verify canonical evidence envelope & _extract_standard_entities.
            ev = first.evidence
            for key in ("entities", "total", "passing_count", "failing_count", "lists_truncated", "scope", "endpoints"):
                self.assertIn(key, ev, "%s missing evidence[%r]" % (mod_name, key))

            extracted = engine_entities.extract_vendor_entities(mod_name, first.as_dict())
            self.assertEqual(extracted["passing_count"], ev["passing_count"], mod_name)
            self.assertEqual(extracted["failing_count"], ev["failing_count"], mod_name)
            self.assertEqual(extracted["total_count"], ev["total"], mod_name)
            self.assertEqual(len(extracted["entities"]), len(ev["entities"]), mod_name)
            statuses[mod_name] = first.status

        # Demo suite demonstrates both pass and fail outcomes.
        self.assertIn("pass", statuses.values())
        self.assertIn("fail", statuses.values())


# ------------------------------------------------------- Fastly provider & checks


class FastlyConnectorTests(unittest.TestCase):
    def test_build_client_auth_probe_and_user_agent(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NULLEXPERT_FASTLY_API_KEY", None)
            with self.assertRaises(ProviderNotConfiguredError):
                fastly.build_client({})

        with self.assertRaises(ProviderNotConfiguredError):
            fastly.build_client({}, secret_value="   ")

        with self.assertRaises(CredentialError):
            fastly.build_client({}, secret_value="bad\r\nheader")

        seen = []

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if request.full_url.endswith("/current_customer"):
                return _FakeResponse({"id": "cust-1", "name": "Acme Edge", "owner_id": "own-1"})
            if "/tls/configurations" in request.full_url:
                if "page=2" in request.full_url:
                    return _FakeResponse({"data": [{"id": "t2", "attributes": {"name": "TLS2", "tls_protocols": ["1.3"]}}]})
                return _FakeResponse({
                    "data": [{"id": "t1", "attributes": {"name": "TLS1", "tls_protocols": ["1.2", "1.3"]}}],
                    "links": {"next": "https://api.fastly.com/tls/configurations?page=2"},
                })
            if request.full_url.endswith("/waf"):
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, None)
            if request.full_url.endswith("/logging"):
                return _FakeResponse([{"name": "s3-logs", "type": "s3"}])
            if "/service?" in request.full_url:
                return _FakeResponse([{"id": "s1", "name": "Edge 1", "versions": [{"number": 4, "active": True}]}])
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        cache = ProviderInventoryCache()
        client = fastly.build_client({"_cache": cache}, secret_value="fk_live_token_abc")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = fastly.probe_connection(client)
            self.assertIn("Acme Edge", msg)
            self.assertEqual(details["customer_id"], "cust-1")

            # Paginated TLS fetch + cache hit on second call.
            tls_first = client.list_tls_configurations()
            tls_second = client.list_tls_configurations()
            self.assertEqual(len(tls_first), 2)
            self.assertEqual(len(tls_second), 2)
            self.assertEqual(cache.stats()["hits"], 1)

            # 404 on WAF -> enabled False (not exception); logging -> list.
            services = client.list_services()
            self.assertEqual(len(services), 1)
            self.assertFalse(client.get_service_waf_status("s1", 4)["enabled"])
            self.assertEqual(len(client.list_service_logging("s1", 4)), 1)

        headers_0 = {k.lower(): v for k, v in seen[0][1].items()}
        self.assertEqual(headers_0["fastly-key"], "fk_live_token_abc")
        self.assertEqual(headers_0["user-agent"], "Vestra-Compliance/0.3")

        # Verify SDK test_provider_connection delegates cleanly to fastly.probe_connection.
        entry = _Provider(fastly.SPEC, fastly.build_client, fastly.DemoClient, fastly.SETUP_SCHEMA, fastly.probe_connection)
        with mock.patch.dict(PROVIDERS, {"fastly": entry}), mock.patch.object(http_module, "open_url", side_effect=fake_open):
            probe = test_provider_connection("fastly", {}, "fk_live_token_abc")
        self.assertTrue(probe["ok"])
        self.assertEqual(probe["details"]["customer_id"], "cust-1")

    def test_fastly_tls_configuration_check_cases(self):
        class _Client:
            def __init__(self, configs=None, error=None):
                self._configs = configs
                self._error = error

            def list_tls_configurations(self):
                if self._error:
                    raise self._error
                return self._configs

        # Pass
        ok = fastly_tls_configuration.run(
            _Client([
                {"id": "c1", "attributes": {"name": "Strict", "tls_protocols": ["1.2", "1.3"]}},
                {"id": "c2", "attributes": {"name": "TLS13", "tls_protocols": ["TLSv1.3"]}},
            ]),
            control_id="CC6.7",
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.control_id, "CC6.7")
        self.assertEqual(ok.evidence["passing_count"], 2)
        self.assertEqual(ok.evidence["failing_count"], 0)
        _assert_clean_result_payload(self, ok)

        # Fail on TLS 1.1 and empty protocols
        bad = fastly_tls_configuration.run(
            _Client([
                {"id": "c1", "attributes": {"name": "Legacy", "tls_protocols": ["1.1", "1.2"]}},
                {"id": "c2", "attributes": {"name": "Empty", "tls_protocols": []}},
            ])
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 2)

        # Empty list -> check_failed
        empty = fastly_tls_configuration.run(_Client([]))
        self.assertEqual(empty.status, "check_failed")

        # Error -> check_failed
        err = fastly_tls_configuration.run(_Client(error=PERMISSION_ERROR))
        self.assertEqual(err.status, "check_failed")
        self.assertEqual(err.evidence["error_kind"], "credential_error")

        # Capped list truncation
        many = [
            {"id": "c-%d" % i, "attributes": {"name": "Cfg %d" % i, "tls_protocols": ["1.0"]}}
            for i in range(LIST_LIMIT + 12)
        ]
        capped_res = fastly_tls_configuration.run(_Client(many))
        self.assertEqual(len(capped_res.evidence["entities"]), LIST_LIMIT)
        self.assertEqual(capped_res.evidence["failing_count"], LIST_LIMIT + 12)
        self.assertTrue(capped_res.evidence["lists_truncated"])

    def test_fastly_waf_and_logging_check_cases(self):
        class _Client:
            def __init__(self, services=None, wafs=None, logs=None, error=None):
                self._services = services
                self._wafs = wafs or {}
                self._logs = logs or {}
                self._error = error

            def list_services(self):
                if self._error:
                    raise self._error
                return self._services

            def get_service_waf_status(self, sid, version):
                val = self._wafs[sid]
                if isinstance(val, Exception):
                    raise val
                return val

            def list_service_logging(self, sid, version):
                return self._logs[sid]

        # Pass (draft/inactive service excluded)
        ok = fastly_waf_and_logging.run(
            _Client(
                services=[
                    {"id": "s1", "name": "Prod", "versions": [{"number": 2, "active": True}]},
                    {"id": "s2", "name": "DraftOnly", "versions": [{"number": 1, "active": False}]},
                ],
                wafs={"s1": {"enabled": True, "active_rules_count": 10}},
                logs={"s1": [{"name": "s3"}]},
            )
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["total"], 1)
        self.assertEqual(ok.evidence["inactive_services_excluded"], 1)

        # Fail when missing WAF or missing logging
        bad = fastly_waf_and_logging.run(
            _Client(
                services=[
                    {"id": "s1", "name": "NoWAF", "active_version": 5},
                    {"id": "s2", "name": "NoLog", "active_version": 3},
                ],
                wafs={"s1": {"enabled": False}, "s2": {"enabled": True}},
                logs={"s1": [{"name": "s3"}], "s2": []},
            )
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 2)

        # Empty or only inactive -> check_failed
        self.assertEqual(fastly_waf_and_logging.run(_Client(services=[])).status, "check_failed")
        self.assertEqual(
            fastly_waf_and_logging.run(_Client(services=[{"id": "d1", "versions": [{"number": 1, "active": False}]}])).status,
            "check_failed",
        )

        # 403 on WAF -> check_failed
        err = fastly_waf_and_logging.run(
            _Client(services=[{"id": "s1", "active_version": 1}], wafs={"s1": PERMISSION_ERROR})
        )
        self.assertEqual(err.status, "check_failed")
        self.assertEqual(err.evidence["error_kind"], "credential_error")


# ------------------------------------------------------ Datadog provider & checks


class DatadogConnectorTests(unittest.TestCase):
    def test_site_allowlist_ssrf_paired_secret_and_probe(self):
        # Allowlist accepts all 6 official sites.
        for site in datadog.ALLOWED_SITES:
            client = datadog.build_client({"site": site}, secret_value="dd_api_123:dd_app_456")
            self.assertEqual(client.api_root, datadog.ALLOWED_SITES[site])

        # Newline paired secret also accepted.
        nl_client = datadog.build_client({"site": "datadoghq.eu"}, secret_value="dd_api_123\ndd_app_456")
        self.assertEqual(nl_client.site, "datadoghq.eu")

        # SSRF / arbitrary host refusal.
        for bad_site in (
            "evil.example.com",
            "169.254.169.254",
            "127.0.0.1",
            "localhost",
            "https://datadoghq.com",
            "datadoghq.com/api",
            "datadoghq.com.evil.test",
        ):
            with self.assertRaises(IntegrationError, msg=bad_site):
                datadog.build_client({"site": bad_site}, secret_value="a:b")

        with self.assertRaises(ProviderNotConfiguredError):
            datadog.build_client({}, secret_value="a:b")

        with self.assertRaises(CredentialError):
            datadog.build_client({"site": "datadoghq.com"}, secret_value="only_one_key")

        seen = []

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if request.full_url.endswith("/api/v1/validate"):
                return _FakeResponse({"valid": True})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        live = datadog.build_client({"site": "us5.datadoghq.com"}, secret_value="dd_api_xyz:dd_app_999")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = datadog.probe_connection(live)
        self.assertIn("us5.datadoghq.com", msg)
        self.assertTrue(details["valid"])
        hdrs = {k.lower(): v for k, v in seen[0][1].items()}
        self.assertEqual(hdrs["dd-api-key"], "dd_api_xyz")
        self.assertEqual(hdrs["dd-application-key"], "dd_app_999")
        self.assertEqual(hdrs["user-agent"], "Vestra-Compliance/0.3")

        # valid=False raises CredentialError.
        with mock.patch.object(http_module, "open_url", return_value=_FakeResponse({"valid": False})):
            with self.assertRaises(CredentialError):
                datadog.probe_connection(live)

    def test_datadog_security_monitoring_check_cases(self):
        class _Client:
            def __init__(self, rules=None, error=None):
                self._rules = rules
                self._error = error

            def list_security_monitoring_rules(self):
                if self._error:
                    raise self._error
                return self._rules

        # Pass: enabled rules with notifications (disabled draft ignored when active rules exist)
        ok = datadog_security_monitoring.run(
            _Client([
                {"id": "r1", "name": "IAM Escalation", "isEnabled": True, "cases": [{"notifications": ["@secops"]}]},
                {"id": "r2", "name": "Draft", "isEnabled": False, "cases": []},
            ])
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["passing_count"], 1)
        self.assertEqual(ok.evidence["disabled_rule_count"], 1)

        # Fail: enabled rule missing notifications
        no_notify = datadog_security_monitoring.run(
            _Client([{"id": "r1", "name": "Silent Rule", "isEnabled": True, "cases": [{"notifications": []}]}])
        )
        self.assertEqual(no_notify.status, "fail")
        self.assertIn("no notification targets", no_notify.evidence["entities"][0]["reason"])

        # Fail: all rules disabled
        all_disabled = datadog_security_monitoring.run(
            _Client([{"id": "r1", "name": "Disabled Rule", "isEnabled": False, "cases": [{"notifications": ["@sec"]}]}])
        )
        self.assertEqual(all_disabled.status, "fail")
        self.assertEqual(all_disabled.evidence["enabled_rule_count"], 0)

        # Empty -> check_failed
        self.assertEqual(datadog_security_monitoring.run(_Client([])).status, "check_failed")

        # Error -> check_failed
        err = datadog_security_monitoring.run(_Client(error=OUTAGE_ERROR))
        self.assertEqual(err.status, "check_failed")
        self.assertEqual(err.evidence["http_status"], 500)

    def test_datadog_log_indexes_check_cases(self):
        class _Client:
            def __init__(self, indexes=None, error=None):
                self._indexes = indexes
                self._error = error

            def list_log_indexes(self):
                if self._error:
                    raise self._error
                return self._indexes

        ok = datadog_log_indexes.run(_Client([{"name": "main", "num_retention_days": 90}, {"name": "audit", "num_retention_days": 365}]))
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["passing_count"], 2)

        bad = datadog_log_indexes.run(_Client([{"name": "main", "num_retention_days": 90}, {"name": "short", "num_retention_days": 15}]))
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 1)
        self.assertEqual(bad.evidence["entities"][0]["id"], "short")

        self.assertEqual(datadog_log_indexes.run(_Client([])).status, "check_failed")
        self.assertEqual(datadog_log_indexes.run(_Client(error=PERMISSION_ERROR)).status, "check_failed")


# ------------------------------------------------------- Sentry provider & checks


class SentryConnectorTests(unittest.TestCase):
    def test_ssrf_validation_pagination_and_probe(self):
        # Default base_url and valid regional base_url.
        c1 = sentry.build_client({"organization_slug": "acme-prod"}, secret_value="sntrys_tok_123")
        self.assertEqual(c1.api_root, "https://sentry.io")

        c2 = sentry.build_client(
            {"organization_slug": "acme-eu", "base_url": "https://de.sentry.io/"},
            secret_value="sntrys_tok_123",
        )
        self.assertEqual(c2.api_root, "https://de.sentry.io")

        # SSRF and bad slug refusal.
        for bad_url in (
            "http://sentry.io",
            "https://169.254.169.254",
            "https://127.0.0.1",
            "https://[::1]",
            "https://localhost",
            "https://sentry.internal",
            "https://user:pass@sentry.io",
            "https://sentry.io/extra/path",
        ):
            with self.assertRaises(IntegrationError, msg=bad_url):
                sentry.build_client({"organization_slug": "acme", "base_url": bad_url}, secret_value="tok")

        for bad_slug in ("../etc", "a/b", "org?x=1", "org#frag"):
            with self.assertRaises(IntegrationError, msg=bad_slug):
                sentry.build_client({"organization_slug": bad_slug}, secret_value="tok")

        with self.assertRaises(ProviderNotConfiguredError):
            sentry.build_client({}, secret_value="tok")

        seen = []

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if request.full_url.endswith("/api/0/organizations/acme-prod/"):
                return _FakeResponse({"id": "77", "slug": "acme-prod", "name": "Acme Prod", "status": {"id": "active"}})
            if "cursor=p2" in request.full_url:
                return _FakeResponse(
                    [{"id": "p2", "slug": "worker"}],
                    headers={"Link": '<https://sentry.io/api/0/organizations/acme-prod/projects/?cursor=p3>; rel="next"; results="false"'},
                )
            if request.full_url.endswith("/projects/"):
                return _FakeResponse(
                    [{"id": "p1", "slug": "web"}],
                    headers={"Link": '<https://sentry.io/api/0/organizations/acme-prod/projects/?cursor=p2>; rel="next"; results="true"'},
                )
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = sentry.probe_connection(c1)
            self.assertIn("Acme Prod", msg)
            self.assertEqual(details["organization_slug"], "acme-prod")
            projects = c1.list_projects()
            self.assertEqual(len(projects), 2)

        hdrs = {k.lower(): v for k, v in seen[0][1].items()}
        self.assertEqual(hdrs["authorization"], "Bearer sntrys_tok_123")
        self.assertEqual(hdrs["user-agent"], "Vestra-Compliance/0.3")

    def test_sentry_org_security_controls_check_cases(self):
        class _Client:
            organization_slug = "acme"

            def __init__(self, org=None, error=None):
                self._org = org
                self._error = error

            def get_organization(self):
                if self._error:
                    raise self._error
                return self._org

        ok = sentry_org_security_controls.run(
            _Client({
                "slug": "acme",
                "require2FA": True,
                "dataScrubber": True,
                "dataScrubberDefaults": True,
                "scrubIPAddresses": True,
            })
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["passing_count"], 4)
        self.assertEqual(ok.evidence["failing_count"], 0)
        _assert_clean_result_payload(self, ok)

        bad = sentry_org_security_controls.run(
            _Client({
                "slug": "acme",
                "require2FA": False,
                "dataScrubber": True,
                "dataScrubberDefaults": False,
                "scrubIPAddresses": True,
            })
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 2)
        self.assertEqual(bad.evidence["passing_count"], 2)

        # Missing all security fields -> check_failed (hides unreadable scope)
        empty = sentry_org_security_controls.run(_Client({"slug": "acme"}))
        self.assertEqual(empty.status, "check_failed")

        # API/credential error -> check_failed
        err = sentry_org_security_controls.run(_Client(error=PERMISSION_ERROR))
        self.assertEqual(err.status, "check_failed")


# --------------------------------------------------------- Snyk provider & checks


class SnykConnectorTests(unittest.TestCase):
    def test_region_allowlist_org_id_validation_and_probe(self):
        client = snyk.build_client({"org_id": "org-1234", "region": "eu"}, secret_value="snyk_tok_abc")
        self.assertEqual(client.api_root, "https://api.eu.snyk.io")

        with self.assertRaises(IntegrationError):
            snyk.build_client({"org_id": "org-1234", "region": "https://169.254.169.254"}, secret_value="tok")
        with self.assertRaises(IntegrationError):
            snyk.build_client({"org_id": "../admin"}, secret_value="tok")
        with self.assertRaises(ProviderNotConfiguredError):
            snyk.build_client({}, secret_value="tok")

        seen = []

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if "/rest/orgs/org-1234?version=2024-10-15" in request.full_url:
                return _FakeResponse({"data": {"id": "org-1234", "attributes": {"name": "Acme Sec", "slug": "acme-sec"}}})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = snyk.probe_connection(client)
        self.assertIn("Acme Sec", msg)
        self.assertEqual(details["org_id"], "org-1234")
        hdrs = {k.lower(): v for k, v in seen[0][1].items()}
        self.assertEqual(hdrs["authorization"], "token snyk_tok_abc")
        self.assertEqual(hdrs["user-agent"], "Vestra-Compliance/0.3")

    def test_snyk_critical_vulnerabilities_check_cases(self):
        class _Client:
            def __init__(self, projects=None, issues=None, error=None):
                self._projects = projects
                self._issues = issues or []
                self._error = error

            def list_projects(self):
                if self._error:
                    raise self._error
                return self._projects

            def list_issues(self):
                return self._issues

        projs = [
            {"id": "p1", "attributes": {"name": "api", "status": "active"}},
            {"id": "p2", "attributes": {"name": "web", "status": "active"}},
        ]

        # Pass when only high or ignored/resolved critical issues exist
        ok = snyk_critical_vulnerabilities.run(
            _Client(
                projects=projs,
                issues=[
                    {"id": "i1", "attributes": {"title": "High bug", "effective_severity_level": "high", "status": "open", "ignored": False}},
                    {"id": "i2", "attributes": {"title": "Ignored crit", "effective_severity_level": "critical", "status": "open", "ignored": True}},
                ],
            )
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["passing_count"], 2)
        self.assertEqual(ok.evidence["open_high_count"], 1)

        # Fail on open non-ignored critical issue
        bad = snyk_critical_vulnerabilities.run(
            _Client(
                projects=projs,
                issues=[
                    {
                        "id": "i-crit",
                        "attributes": {"title": "RCE", "effective_severity_level": "critical", "status": "open", "ignored": False, "key": "SNYK-1"},
                        "relationships": {"scan_item": {"data": {"id": "p1"}}},
                    }
                ],
            )
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 1)
        self.assertEqual(bad.evidence["passing_count"], 1)

        # Empty projects -> check_failed (never pass)
        self.assertEqual(snyk_critical_vulnerabilities.run(_Client(projects=[], issues=[])).status, "check_failed")
        self.assertEqual(snyk_critical_vulnerabilities.run(_Client(error=OUTAGE_ERROR)).status, "check_failed")

    def test_snyk_project_coverage_check_cases(self):
        class _Client:
            def __init__(self, projects=None, error=None):
                self._projects = projects
                self._error = error

            def list_projects(self):
                if self._error:
                    raise self._error
                return self._projects

        ok = snyk_project_coverage.run(
            _Client([
                {"id": "p1", "attributes": {"name": "api", "status": "active", "settings": {"recurring_tests": {"frequency": "daily"}}}},
            ])
        )
        self.assertEqual(ok.status, "pass")

        bad = snyk_project_coverage.run(
            _Client([
                {"id": "p1", "attributes": {"name": "stale-repo", "status": "inactive"}},
                {"id": "p2", "attributes": {"name": "unscheduled", "status": "active", "settings": {"recurring_tests": {"frequency": "never"}}}},
            ])
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 2)

        self.assertEqual(snyk_project_coverage.run(_Client([])).status, "check_failed")
        self.assertEqual(snyk_project_coverage.run(_Client(error=PERMISSION_ERROR)).status, "check_failed")


# -------------------------------------------------- CrowdStrike provider & checks


class CrowdStrikeConnectorTests(unittest.TestCase):
    def test_region_allowlist_no_network_on_build_oauth2_and_probe(self):
        for region in crowdstrike.ALLOWED_CLOUD_REGIONS:
            client = crowdstrike.build_client(
                {"cloud_region": region, "client_id": "cid-1"},
                secret_value="cs_cred_val_123",
            )
            self.assertEqual(client.api_root, crowdstrike.ALLOWED_CLOUD_REGIONS[region])

        # Refuses invalid/SSRF cloud regions and missing config.
        for bad_region in ("evil-1", "169.254.169.254", "https://api.crowdstrike.com", "us-9"):
            with self.assertRaises(IntegrationError, msg=bad_region):
                crowdstrike.build_client({"cloud_region": bad_region, "client_id": "cid"}, secret_value="cred")

        with self.assertRaises(ProviderNotConfiguredError):
            crowdstrike.build_client({"cloud_region": "us-1"}, secret_value="cred")
        with self.assertRaises(ProviderNotConfiguredError):
            crowdstrike.build_client({"cloud_region": "us-1", "client_id": "cid"}, secret_value="")

        # OAuth2 exchange + probe + batch entity lookup.
        seen = []

        def fake_open(request, timeout):
            seen.append((request.get_method(), request.full_url, dict(request.header_items())))
            if request.full_url == "https://api.eu-1.crowdstrike.com/oauth2/token":
                return _FakeResponse({"access_token": "cs_access_tok", "expires_in": 1800})
            if "/devices/queries/devices/v1" in request.full_url:
                return _FakeResponse({"resources": ["aid-1"], "meta": {"pagination": {"total": 1}}, "errors": []})
            if request.full_url.endswith("/devices/entities/devices/v2"):
                return _FakeResponse({"resources": [{"device_id": "aid-1", "hostname": "prod-1"}], "errors": []})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        live = crowdstrike.build_client({"cloud_region": "eu-1", "client_id": "cid-eu"}, secret_value="cs_cred_eu")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = crowdstrike.probe_connection(live)
            self.assertIn("eu-1", msg)
            self.assertEqual(details["total_devices"], 1)
            hosts = live.list_host_details()
            self.assertEqual(len(hosts), 1)

        # Token endpoint called only once (cached across probe + list_host_details).
        token_calls = [c for c in seen if c[1].endswith("/oauth2/token")]
        self.assertEqual(len(token_calls), 1)
        api_hdrs = {k.lower(): v for k, v in seen[1][2].items()}
        self.assertEqual(api_hdrs["authorization"], "Bearer cs_access_tok")
        self.assertEqual(api_hdrs["user-agent"], "Vestra-Compliance/0.3")

    def test_crowdstrike_sensor_coverage_check_cases(self):
        class _Client:
            def __init__(self, hosts=None, error=None):
                self._hosts = hosts
                self._error = error

            def list_host_details(self):
                if self._error:
                    raise self._error
                return self._hosts

        ok = crowdstrike_sensor_coverage.run(
            _Client([
                {"device_id": "d1", "hostname": "api-1", "status": "normal", "reduced_functionality_mode": "no", "last_seen": _iso_days_ago(1)},
            ])
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["passing_count"], 1)

        bad = crowdstrike_sensor_coverage.run(
            _Client([
                {"device_id": "d1", "hostname": "rfm-host", "status": "normal", "reduced_functionality_mode": "yes", "last_seen": _iso_days_ago(0)},
                {"device_id": "d2", "hostname": "stale-host", "status": "normal", "reduced_functionality_mode": "no", "last_seen": _iso_days_ago(30)},
                {"device_id": "d3", "hostname": "contained-host", "status": "contained", "reduced_functionality_mode": "no", "last_seen": _iso_days_ago(0)},
            ])
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 3)

        self.assertEqual(crowdstrike_sensor_coverage.run(_Client([])).status, "check_failed")
        self.assertEqual(crowdstrike_sensor_coverage.run(_Client(error=PERMISSION_ERROR)).status, "check_failed")

    def test_crowdstrike_open_detections_check_cases(self):
        class _Client:
            def __init__(self, hosts=None, alerts=None, error=None):
                self._hosts = hosts
                self._alerts = alerts or []
                self._error = error

            def list_host_details(self):
                if self._error:
                    raise self._error
                return self._hosts

            def list_open_alerts(self):
                return self._alerts

        hosts = [{"device_id": "d1", "hostname": "api-1"}]

        # Pass: no open high/critical alerts (closed & medium alerts ignored)
        ok = crowdstrike_open_detections.run(
            _Client(
                hosts=hosts,
                alerts=[
                    {"composite_id": "a1", "name": "Closed High", "status": "closed", "severity": 80},
                    {"composite_id": "a2", "name": "Low Signal", "status": "new", "severity": 30},
                ],
            )
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["passing_count"], 1)

        # Fail: open high/critical alert
        bad = crowdstrike_open_detections.run(
            _Client(
                hosts=hosts,
                alerts=[
                    {"composite_id": "a-crit", "name": "Ransomware Behavior", "status": "new", "severity": 90, "device": {"hostname": "api-1"}},
                ],
            )
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 1)

        # Empty hosts -> check_failed (cannot prove zero detections without hosts)
        self.assertEqual(crowdstrike_open_detections.run(_Client(hosts=[], alerts=[])).status, "check_failed")
        self.assertEqual(crowdstrike_open_detections.run(_Client(error=OUTAGE_ERROR)).status, "check_failed")


# -------------------------------------------------- SentinelOne provider & check


class SentinelOneConnectorTests(unittest.TestCase):
    def test_console_url_ssrf_pagination_and_probe(self):
        live = sentinelone.build_client(
            {"console_url": "https://usea1-001.sentinelone.net/"},
            secret_value="s1_tok_live_999",
        )
        self.assertEqual(live.api_root, "https://usea1-001.sentinelone.net")

        for bad_url in (
            "http://usea1-001.sentinelone.net",
            "https://169.254.169.254",
            "https://127.0.0.1",
            "https://[::1]",
            "https://localhost",
            "https://console.internal",
            "https://user:pass@usea1.sentinelone.net",
            "https://usea1.sentinelone.net/web/api",
        ):
            with self.assertRaises(IntegrationError, msg=bad_url):
                sentinelone.build_client({"console_url": bad_url}, secret_value="tok")

        with self.assertRaises(ProviderNotConfiguredError):
            sentinelone.build_client({}, secret_value="tok")

        seen = []

        def fake_open(request, timeout):
            seen.append((request.full_url, dict(request.header_items())))
            if request.full_url.endswith("/web/api/v2.1/system/info"):
                return _FakeResponse({"data": {"build": "24.2.1", "patch": "24.2", "latestAgentVersion": "24.1.0"}})
            if "cursor=c2" in request.full_url:
                return _FakeResponse({"data": [{"id": "a2", "computerName": "host-2"}], "pagination": {"nextCursor": None}})
            if "/web/api/v2.1/agents" in request.full_url:
                return _FakeResponse({"data": [{"id": "a1", "computerName": "host-1"}], "pagination": {"nextCursor": "c2"}})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            msg, details = sentinelone.probe_connection(live)
            self.assertIn("24.2.1", msg)
            self.assertEqual(details["build"], "24.2.1")
            agents = live.list_agents()
            self.assertEqual(len(agents), 2)

        hdrs = {k.lower(): v for k, v in seen[0][1].items()}
        self.assertEqual(hdrs["authorization"], "ApiToken s1_tok_live_999")
        self.assertEqual(hdrs["user-agent"], "Vestra-Compliance/0.3")

    def test_sentinelone_agent_health_check_cases(self):
        class _Client:
            def __init__(self, agents=None, error=None):
                self._agents = agents
                self._error = error

            def list_agents(self):
                if self._error:
                    raise self._error
                return self._agents

        ok = sentinelone_agent_health.run(
            _Client([
                {"id": "a1", "computerName": "web-1", "isActive": True, "isUpToDate": True, "infected": False, "activeThreats": 0, "isDecommissioned": False},
                {"id": "a2", "computerName": "retired-1", "isActive": False, "isUpToDate": False, "infected": False, "isDecommissioned": True},
            ])
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.evidence["total"], 1)
        self.assertEqual(ok.evidence["decommissioned_agents_excluded"], 1)

        bad = sentinelone_agent_health.run(
            _Client([
                {"id": "a1", "computerName": "infected-1", "isActive": True, "isUpToDate": True, "infected": True, "activeThreats": 1},
                {"id": "a2", "computerName": "stale-1", "isActive": False, "isUpToDate": False, "infected": False, "activeThreats": 0},
            ])
        )
        self.assertEqual(bad.status, "fail")
        self.assertEqual(bad.evidence["failing_count"], 2)

        # Empty or all-decommissioned -> check_failed
        self.assertEqual(sentinelone_agent_health.run(_Client([])).status, "check_failed")
        self.assertEqual(
            sentinelone_agent_health.run(_Client([{"id": "d1", "isDecommissioned": True}])).status,
            "check_failed",
        )
        self.assertEqual(sentinelone_agent_health.run(_Client(error=PERMISSION_ERROR)).status, "check_failed")

    def test_sentinelone_error_envelope_and_duplicate_cursor_rejected(self):
        live = sentinelone.build_client(
            {"console_url": "https://usea1-001.sentinelone.net"},
            secret_value="s1_tok_live_999",
        )
        with mock.patch.object(
            http_module,
            "open_url",
            return_value=_FakeResponse({"errors": [{"detail": "Token expired"}]}),
        ):
            with self.assertRaises(IntegrationError) as caught:
                live.get_system_info()
        self.assertEqual(caught.exception.kind, "provider_error")

        with mock.patch.object(
            http_module,
            "open_url",
            return_value=_FakeResponse({"data": [{"id": "a1"}], "pagination": {"nextCursor": "loop"}}),
        ):
            with self.assertRaises(IntegrationError) as dup:
                live.list_agents()
        self.assertEqual(dup.exception.kind, "malformed_response")


class ProbeRedactionAndPaginationTests(unittest.TestCase):
    def test_sdk_probe_redacts_secrets_on_auth_failures_for_all_six_providers(self):
        cases = [
            ("fastly", {}, "fk_super_secret_fastly_1"),
            ("datadog", {"site": "datadoghq.com"}, "dd_api_secret_1:dd_app_secret_2"),
            ("sentry", {"organization_slug": "acme"}, "sntrys_super_secret_3"),
            ("snyk", {"org_id": "org-1"}, "snyk_super_secret_4"),
            ("crowdstrike", {"cloud_region": "us-1", "client_id": "cid-1"}, "cs_super_secret_5"),
            ("sentinelone", {"console_url": "https://usea1.sentinelone.net"}, "s1_super_secret_6"),
        ]
        for pid, cfg, secret in cases:
            mod = PROVIDER_MODULES[pid]
            entry = _Provider(mod.SPEC, mod.build_client, mod.DemoClient, mod.SETUP_SCHEMA, mod.probe_connection)

            def fail_401(request, timeout):
                raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

            with mock.patch.dict(PROVIDERS, {pid: entry}), mock.patch.object(
                http_module, "open_url", side_effect=fail_401
            ):
                res = test_provider_connection(pid, cfg, secret)
            self.assertFalse(res["ok"], pid)
            self.assertEqual(res["details"]["error_kind"], "credential_error", pid)
            for part in secret.split(":"):
                self.assertNotIn(part, res["error"], pid)
                self.assertNotIn(part, res["message"], pid)

    def test_datadog_and_snyk_pagination_and_crowdstrike_envelope_errors(self):
        # Datadog paginated security rules + log indexes
        dd = datadog.build_client({"site": "datadoghq.com"}, secret_value="dd_k1:dd_k2")

        def dd_open(request, timeout):
            if "page%5Bnumber%5D=0" in request.full_url:
                return _FakeResponse({"data": [{"id": "r1"}], "meta": {"page": {"total_count": 2}}})
            if "page%5Bnumber%5D=1" in request.full_url:
                return _FakeResponse({"data": [{"id": "r2"}], "meta": {"page": {"total_count": 2}}})
            if request.full_url.endswith("/api/v1/logs/config/indexes"):
                return _FakeResponse({"indexes": [{"name": "main", "num_retention_days": 90}]})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        with mock.patch.object(http_module, "open_url", side_effect=dd_open):
            self.assertEqual(len(dd.list_security_monitoring_rules(page_size=1)), 2)
            self.assertEqual(len(dd.list_log_indexes()), 1)

        # Snyk JSON:API next-link pagination
        sk = snyk.build_client({"org_id": "org-1"}, secret_value="snyk_tok_1")

        def snyk_open(request, timeout):
            if "starting_after=p2" in request.full_url:
                return _FakeResponse({"data": [{"id": "p2", "attributes": {"name": "b", "status": "active"}}]})
            if "/projects?" in request.full_url:
                return _FakeResponse({
                    "data": [{"id": "p1", "attributes": {"name": "a", "status": "active"}}],
                    "links": {"next": "/rest/orgs/org-1/projects?version=2024-10-15&starting_after=p2"},
                })
            if "/issues?" in request.full_url:
                return _FakeResponse({"data": []})
            raise AssertionError("Unexpected URL: %s" % request.full_url)

        with mock.patch.object(http_module, "open_url", side_effect=snyk_open):
            self.assertEqual(len(sk.list_projects()), 2)
            self.assertEqual(sk.list_issues(), [])

        # CrowdStrike provider_error envelope
        cs = crowdstrike.build_client({"cloud_region": "us-1", "client_id": "cid"}, secret_value="cs_cred")

        def cs_open(request, timeout):
            if request.full_url.endswith("/oauth2/token"):
                return _FakeResponse({"access_token": "tok_cs", "expires_in": 1800})
            return _FakeResponse({"resources": [], "errors": [{"code": 403, "message": "Missing scope"}]})

        with mock.patch.object(http_module, "open_url", side_effect=cs_open):
            with self.assertRaises(IntegrationError) as err:
                cs.probe_devices()
        self.assertEqual(err.exception.kind, "provider_error")

    def test_malformed_payloads_become_check_failed_across_checks(self):
        class _BadClient:
            organization_slug = "acme"

            def __getattr__(self, _name):
                return lambda *args, **kwargs: "not-a-valid-structure"

        for mod_name, (mod, _ctrl, _pid) in EXPECTED_CHECKS.items():
            res = mod.run(_BadClient())
            self.assertEqual(res.status, "check_failed", mod_name)
            self.assertEqual(res.evidence.get("error_kind"), "malformed_response", mod_name)


if __name__ == "__main__":
    unittest.main()
