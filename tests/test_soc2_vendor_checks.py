"""The five vendor checks added for SOC 2 (spec D2, workstream B2).

github_org_two_factor, github_dependabot_alerts, cloudflare_waf_managed_rules,
cloudflare_always_use_https, intune_device_compliance. Every check is exercised
for pass, fail, empty or absent data, an API error, a permission error, and the
demo client, with fakes only: nothing here touches a network.
"""

import json
import re
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from src.appstore import evidence
from src.appstore.store import AppStore
from src.checks import (
    cloudflare_always_use_https,
    cloudflare_waf_managed_rules,
    github_dependabot_alerts,
    github_org_two_factor,
    intune_device_compliance,
)
from src.checks.graph import DemoGraphClient, GraphError
from src.checks.support import LIST_LIMIT
from src.integrations.base import CredentialError, IntegrationError
from src.integrations.http import JsonHttpClient
from src.integrations.providers.cloudflare import CloudflareClient, DemoCloudflareClient
from src.integrations.providers.github import DemoGitHubClient, GitHubClient
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS, build_client, declared_providers, provider_for_check
from src.runner import CHECK_REGISTRY, run_checks
from tests.pg_helper import migrated_database, test_dsn

NEW_CHECKS = {
    "github_org_two_factor": (github_org_two_factor, "CC6.1", "github"),
    "github_dependabot_alerts": (github_dependabot_alerts, "CC7.1", "github"),
    "cloudflare_waf_managed_rules": (cloudflare_waf_managed_rules, "CC6.6", "cloudflare"),
    "cloudflare_always_use_https": (cloudflare_always_use_https, "CC6.7", "cloudflare"),
    "intune_device_compliance": (intune_device_compliance, "CC6.8", "entra"),
}

PERMISSION_ERROR = CredentialError("Provider rejected the credential with HTTP 403. Check the token and its scopes.")
OUTAGE = IntegrationError("Provider returned HTTP 500", kind="http_error", status=500)


def assert_serializable(case, result):
    """Evidence must be plain JSON and must never carry a credential."""
    blob = json.dumps(result.as_dict()).lower()
    for hint in ("secret", "password", "bearer ", "authorization", "api_key"):
        case.assertNotIn(hint, blob)


# ------------------------------------------------------------------ transport


class FakeResponse:
    def __init__(self, status, body=b""):
        self.status = status
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *_args):
        return self._body


def http_error(status):
    return urllib.error.HTTPError("https://api.test/thing", status, "status", {}, None)


class GetStatusTransportTests(unittest.TestCase):
    def client(self, **kwargs):
        return JsonHttpClient("https://api.test", {}, sleep=lambda _: None, **kwargs)

    def test_a_204_with_no_body_is_returned_as_204(self):
        with patch("src.integrations.http.open_url", return_value=FakeResponse(204)):
            self.assertEqual(self.client().get_status("/thing"), 204)

    def test_a_404_is_returned_not_raised(self):
        with patch("src.integrations.http.open_url", side_effect=http_error(404)):
            self.assertEqual(self.client().get_status("/thing"), 404)

    def test_a_rejected_credential_is_still_a_credential_error_and_never_a_404(self):
        for status in (401, 403):
            with patch("src.integrations.http.open_url", side_effect=http_error(status)) as opener:
                with self.assertRaises(CredentialError):
                    self.client().get_status("/thing")
            self.assertEqual(opener.call_count, 1)

    def test_server_errors_are_retried_then_raised(self):
        with patch("src.integrations.http.open_url", side_effect=http_error(503)) as opener:
            with self.assertRaises(IntegrationError) as caught:
                self.client(max_attempts=3).get_status("/thing")
        self.assertEqual(opener.call_count, 3)
        self.assertEqual(caught.exception.status, 503)

    def test_other_client_errors_are_still_failures(self):
        with patch("src.integrations.http.open_url", side_effect=http_error(422)):
            with self.assertRaises(IntegrationError) as caught:
                self.client().get_status("/thing")
        self.assertEqual(caught.exception.status, 422)

    def test_non_https_is_still_refused(self):
        with self.assertRaises(IntegrationError) as caught:
            JsonHttpClient("http://insecure.test", {}).get_status("/thing")
        self.assertEqual(caught.exception.kind, "insecure_transport")

    def test_get_still_reports_404_as_a_failure_and_204_as_malformed(self):
        with patch("src.integrations.http.open_url", side_effect=http_error(404)):
            with self.assertRaises(IntegrationError) as caught:
                self.client().get("/thing")
        self.assertEqual(caught.exception.status, 404)
        with patch("src.integrations.http.open_url", return_value=FakeResponse(204)):
            with self.assertRaises(IntegrationError) as caught:
                self.client().get("/thing")
        self.assertEqual(caught.exception.kind, "malformed_response")

    def test_get_still_parses_json(self):
        with patch("src.integrations.http.open_url", return_value=FakeResponse(200, b'{"ok": true}')):
            self.assertEqual(self.client().get("/thing"), {"ok": True})


# --------------------------------------------------------------- GitHub clients


class FakeHttp:
    """Stands in for JsonHttpClient. A value that is an Exception is raised."""

    def __init__(self, routes=None, statuses=None):
        self.routes = routes or {}
        self.statuses = statuses or {}
        self.calls = []

    def get(self, path, params=None):
        self.calls.append(path)
        value = self.routes.get(path)
        if value is None:
            raise IntegrationError("Provider returned HTTP 404", kind="http_error", status=404)
        if isinstance(value, Exception):
            raise value
        return value

    def get_page(self, path, params=None):
        return self.get(path, params), {}

    def get_status(self, path, params=None):
        self.calls.append(path)
        value = self.statuses[path]
        if isinstance(value, Exception):
            raise value
        return value


def github_client(http):
    client = GitHubClient.__new__(GitHubClient)
    client.organization = "example-org"
    client._http = http
    return client


def cloudflare_client(http):
    client = CloudflareClient.__new__(CloudflareClient)
    client._http = http
    return client


class GitHubClientReadMethodTests(unittest.TestCase):
    def test_204_means_alerts_are_enabled_and_404_means_they_are_not(self):
        http = FakeHttp(statuses={
            "/repos/example-org/on/vulnerability-alerts": 204,
            "/repos/example-org/off/vulnerability-alerts": 404,
        })
        client = github_client(http)
        self.assertTrue(client.get_vulnerability_alerts_enabled("on"))
        self.assertFalse(client.get_vulnerability_alerts_enabled("off"))

    def test_any_other_status_is_an_error_not_an_answer(self):
        client = github_client(FakeHttp(statuses={"/repos/example-org/odd/vulnerability-alerts": 200}))
        with self.assertRaises(IntegrationError):
            client.get_vulnerability_alerts_enabled("odd")

    def test_a_credential_error_is_not_turned_into_not_enabled(self):
        client = github_client(FakeHttp(statuses={"/repos/example-org/r/vulnerability-alerts": PERMISSION_ERROR}))
        with self.assertRaises(CredentialError):
            client.get_vulnerability_alerts_enabled("r")

    def test_get_organization_returns_the_object(self):
        client = github_client(FakeHttp({"/orgs/example-org": {"login": "example-org", "two_factor_requirement_enabled": True}}))
        self.assertTrue(client.get_organization()["two_factor_requirement_enabled"])

    def test_get_organization_rejects_a_non_object(self):
        client = github_client(FakeHttp({"/orgs/example-org": ["not", "an", "object"]}))
        with self.assertRaises(IntegrationError):
            client.get_organization()


# ------------------------------------------------------- github_org_two_factor


class OrgClient:
    organization = "example-org"

    def __init__(self, payload=None, error=None):
        self._payload = payload
        self._error = error

    def get_organization(self):
        if self._error:
            raise self._error
        return self._payload


class OrgTwoFactorTests(unittest.TestCase):
    def test_a_required_setting_passes(self):
        result = github_org_two_factor.run(OrgClient({"login": "example-org", "two_factor_requirement_enabled": True}))
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "CC6.1")
        self.assertIs(result.evidence["two_factor_requirement_enabled"], True)
        assert_serializable(self, result)

    def test_a_setting_that_is_off_fails(self):
        result = github_org_two_factor.run(OrgClient({"login": "example-org", "two_factor_requirement_enabled": False}))
        self.assertEqual(result.status, "fail")
        self.assertIs(result.evidence["two_factor_requirement_enabled"], False)

    def test_an_absent_field_is_check_failed_and_says_the_token_cannot_read_it(self):
        result = github_org_two_factor.run(OrgClient({"login": "example-org", "plan": {"name": "team"}}))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("cannot evidence it", result.error)
        self.assertIn("organization owners", result.error)
        self.assertIs(result.evidence["setting_returned"], False)

    def test_a_null_field_is_check_failed_not_fail(self):
        result = github_org_two_factor.run(OrgClient({"login": "example-org", "two_factor_requirement_enabled": None}))
        self.assertEqual(result.status, "check_failed")

    def test_a_non_boolean_value_is_check_failed(self):
        result = github_org_two_factor.run(OrgClient({"two_factor_requirement_enabled": "true"}))
        self.assertEqual(result.status, "check_failed")

    def test_an_api_error_becomes_check_failed(self):
        result = github_org_two_factor.run(OrgClient(error=OUTAGE))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["http_status"], 500)

    def test_a_permission_error_becomes_check_failed_with_its_kind(self):
        result = github_org_two_factor.run(OrgClient(error=PERMISSION_ERROR))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["error_kind"], "credential_error")
        self.assertIn("rejected the credential", result.error)

    def test_the_demo_client_passes(self):
        result = github_org_two_factor.run(DemoGitHubClient())
        self.assertEqual(result.status, "pass")
        assert_serializable(self, result)


# ----------------------------------------------------- github_dependabot_alerts


class AlertsClient:
    organization = "example-org"

    def __init__(self, repositories, enabled=(), error=None, alerts_error=None):
        self._repositories = repositories
        self._enabled = set(enabled)
        self._error = error
        self._alerts_error = alerts_error
        self.queried = []

    def list_repositories(self, per_page=100):
        if self._error:
            raise self._error
        return self._repositories

    def get_vulnerability_alerts_enabled(self, repository):
        self.queried.append(repository)
        if self._alerts_error:
            raise self._alerts_error
        return repository in self._enabled


def repo(name, archived=False, private=True):
    return {"name": name, "default_branch": "main", "archived": archived, "private": private}


class DependabotAlertsTests(unittest.TestCase):
    def test_every_active_repository_enabled_passes(self):
        result = github_dependabot_alerts.run(AlertsClient([repo("a"), repo("b")], enabled=["a", "b"]))
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "CC7.1")
        self.assertEqual(result.evidence["repositories_checked"], 2)
        self.assertEqual(result.evidence["repositories_with_alerts"], ["a", "b"])
        self.assertEqual(result.evidence["repositories_without_alerts"], [])
        assert_serializable(self, result)

    def test_a_repository_without_alerts_fails_and_is_listed(self):
        result = github_dependabot_alerts.run(AlertsClient([repo("a"), repo("b", private=False)], enabled=["a"]))
        self.assertEqual(result.status, "fail")
        self.assertEqual([item["repository"] for item in result.evidence["repositories_without_alerts"]], ["b"])
        self.assertIs(result.evidence["repositories_without_alerts"][0]["private"], False)
        self.assertIn("1 of 2", result.summary)

    def test_archived_repositories_are_excluded_and_never_queried(self):
        client = AlertsClient([repo("a"), repo("old", archived=True)], enabled=["a"])
        result = github_dependabot_alerts.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["repositories_checked"], 1)
        self.assertEqual(result.evidence["archived_repositories_excluded"], 1)
        self.assertEqual(client.queried, ["a"])
        self.assertIn("archived repositories are excluded", result.evidence["scope"])

    def test_no_repositories_is_check_failed_not_an_empty_pass(self):
        result = github_dependabot_alerts.run(AlertsClient([]))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("nothing to evaluate", result.summary.lower())
        self.assertIn("token scope", result.summary)

    def test_only_archived_repositories_is_check_failed_not_an_empty_pass(self):
        result = github_dependabot_alerts.run(AlertsClient([repo("old", archived=True)]))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["repositories_checked"], 0)
        self.assertEqual(result.evidence["archived_repositories_excluded"], 1)

    def test_an_api_error_listing_repositories_becomes_check_failed(self):
        result = github_dependabot_alerts.run(AlertsClient([], error=OUTAGE))
        self.assertEqual(result.status, "check_failed")
        self.assertTrue(result.error)

    def test_a_permission_error_on_the_alerts_call_becomes_check_failed_not_not_enabled(self):
        result = github_dependabot_alerts.run(AlertsClient([repo("a")], alerts_error=PERMISSION_ERROR))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["error_kind"], "credential_error")

    def test_the_real_client_maps_204_and_404_end_to_end(self):
        http = FakeHttp(
            routes={"/orgs/example-org/repos": [repo("a"), repo("b")]},
            statuses={"/repos/example-org/a/vulnerability-alerts": 204, "/repos/example-org/b/vulnerability-alerts": 404},
        )
        result = github_dependabot_alerts.run(github_client(http))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["repositories_with_alerts"], ["a"])
        self.assertEqual([item["repository"] for item in result.evidence["repositories_without_alerts"]], ["b"])

    def test_the_demo_client_fails_on_the_repository_without_alerts(self):
        result = github_dependabot_alerts.run(DemoGitHubClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["repositories_with_alerts"], ["payments-api", "ledger-worker"])
        self.assertEqual([item["repository"] for item in result.evidence["repositories_without_alerts"]], ["marketing-site"])
        self.assertEqual(result.evidence["archived_repositories_excluded"], 1)
        assert_serializable(self, result)


# ------------------------------------------------- cloudflare_waf_managed_rules


class ZoneClient:
    """Cloudflare stub. `entrypoints` maps zone id to an entry point, or None for 404."""

    def __init__(self, zones, entrypoints=None, settings=None, error=None, zone_error=None):
        self._zones = zones
        self._entrypoints = entrypoints or {}
        self._settings = settings or {}
        self._error = error
        self._zone_error = zone_error

    def list_zones(self, per_page=50):
        if self._error:
            raise self._error
        return self._zones

    def get_waf_managed_entrypoint(self, zone_id):
        if self._zone_error:
            raise self._zone_error
        return self._entrypoints[zone_id]

    def get_zone_setting(self, zone_id, setting_id):
        if self._zone_error:
            raise self._zone_error
        return self._settings[(zone_id, setting_id)]


def zone(zone_id, name=None, status="active"):
    return {"id": zone_id, "name": name or zone_id + ".test", "status": status}


def execute_rule(rule_id="r1", enabled=True, action="execute"):
    return {"id": rule_id, "action": action, "enabled": enabled, "description": "Execute managed", "action_parameters": {"id": "rs-" + rule_id}}


class WafManagedRulesTests(unittest.TestCase):
    def test_every_zone_with_an_enabled_execute_rule_passes(self):
        client = ZoneClient([zone("z1"), zone("z2")], {"z1": {"rules": [execute_rule("a")]}, "z2": {"rules": [execute_rule("b"), execute_rule("c")]}})
        result = cloudflare_waf_managed_rules.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "CC6.6")
        self.assertEqual(result.evidence["zones_checked"], 2)
        deployed = result.evidence["compliant_zones"][1]["managed_rulesets_deployed"]
        self.assertEqual([item["ruleset_id"] for item in deployed], ["rs-b", "rs-c"])
        assert_serializable(self, result)

    def test_a_zone_with_no_entry_point_fails(self):
        result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1"), zone("z2")], {"z1": {"rules": [execute_rule()]}, "z2": None}))
        self.assertEqual(result.status, "fail")
        self.assertEqual([item["zone_id"] for item in result.evidence["findings"]], ["z2"])
        self.assertIn("1 of 2", result.summary)

    def test_a_disabled_execute_rule_does_not_count(self):
        result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1")], {"z1": {"rules": [execute_rule(enabled=False)]}}))
        self.assertEqual(result.status, "fail")

    def test_a_rule_whose_action_is_not_execute_does_not_count(self):
        result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1")], {"z1": {"rules": [execute_rule(action="block")]}}))
        self.assertEqual(result.status, "fail")

    def test_a_rule_with_no_explicit_enabled_flag_does_not_count(self):
        rule = execute_rule()
        del rule["enabled"]
        result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1")], {"z1": {"rules": [rule]}}))
        self.assertEqual(result.status, "fail")

    def test_an_entry_point_with_no_rules_fails(self):
        for entrypoint in ({"rules": []}, {}):
            result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1")], {"z1": entrypoint}))
            self.assertEqual(result.status, "fail")

    def test_inactive_zones_are_out_of_scope(self):
        client = ZoneClient([zone("z1"), zone("z2", status="pending")], {"z1": {"rules": [execute_rule()]}})
        result = cloudflare_waf_managed_rules.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["zones_checked"], 1)

    def test_no_zones_is_check_failed_not_an_empty_pass(self):
        result = cloudflare_waf_managed_rules.run(ZoneClient([]))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("token scope", result.summary)

    def test_a_malformed_rule_list_is_check_failed(self):
        for rules in ("nope", ["not-an-object"]):
            result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1")], {"z1": {"rules": rules}}))
            self.assertEqual(result.status, "check_failed")
            self.assertEqual(result.evidence["error_kind"], "malformed_response")

    def test_an_api_error_becomes_check_failed(self):
        result = cloudflare_waf_managed_rules.run(ZoneClient([], error=OUTAGE))
        self.assertEqual(result.status, "check_failed")
        result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1")], zone_error=OUTAGE))
        self.assertEqual(result.status, "check_failed")

    def test_a_permission_error_becomes_check_failed_not_nothing_deployed(self):
        result = cloudflare_waf_managed_rules.run(ZoneClient([zone("z1")], zone_error=PERMISSION_ERROR))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["error_kind"], "credential_error")

    def test_the_real_client_reads_404_as_none_and_a_403_as_an_error(self):
        path = "/zones/z1/rulesets/phases/http_request_firewall_managed/entrypoint"
        # FakeHttp answers 404 for an unrouted path, the way the transport does.
        self.assertIsNone(cloudflare_client(FakeHttp()).get_waf_managed_entrypoint("z1"))
        ruleset = {"success": True, "errors": [], "result": {"id": "e1", "rules": [execute_rule()]}}
        self.assertEqual(cloudflare_client(FakeHttp({path: ruleset})).get_waf_managed_entrypoint("z1")["id"], "e1")
        with self.assertRaises(CredentialError):
            cloudflare_client(FakeHttp({path: PERMISSION_ERROR})).get_waf_managed_entrypoint("z1")
        with self.assertRaises(IntegrationError) as caught:
            cloudflare_client(FakeHttp({path: {"success": False, "errors": [{"message": "Bad"}], "result": None}})).get_waf_managed_entrypoint("z1")
        self.assertEqual(caught.exception.kind, "provider_error")
        with self.assertRaises(IntegrationError):
            cloudflare_client(FakeHttp({path: {"success": True, "result": ["not", "an", "object"]}})).get_waf_managed_entrypoint("z1")

    def test_the_demo_client_fails_on_the_legacy_zone_only(self):
        result = cloudflare_waf_managed_rules.run(DemoCloudflareClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual([item["zone"] for item in result.evidence["findings"]], ["legacy.example.test"])
        self.assertEqual(len(result.evidence["compliant_zones"]), 2)
        assert_serializable(self, result)


# -------------------------------------------------- cloudflare_always_use_https


def https_settings(**values):
    return {(zone_id, "always_use_https"): {"id": "always_use_https", "value": value} for zone_id, value in values.items()}


class AlwaysUseHttpsTests(unittest.TestCase):
    def test_every_active_zone_on_passes(self):
        result = cloudflare_always_use_https.run(ZoneClient([zone("z1"), zone("z2")], settings=https_settings(z1="on", z2="on")))
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "CC6.7")
        self.assertEqual(result.evidence["zones_checked"], 2)
        assert_serializable(self, result)

    def test_a_zone_that_is_off_fails_and_is_listed(self):
        result = cloudflare_always_use_https.run(ZoneClient([zone("z1"), zone("z2")], settings=https_settings(z1="on", z2="off")))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["findings"][0]["zone_id"], "z2")
        self.assertEqual(result.evidence["findings"][0]["always_use_https"], "off")
        self.assertIn("1 of 2", result.summary)

    def test_the_value_is_compared_case_insensitively(self):
        result = cloudflare_always_use_https.run(ZoneClient([zone("z1")], settings=https_settings(z1="ON")))
        self.assertEqual(result.status, "pass")

    def test_inactive_zones_are_out_of_scope(self):
        client = ZoneClient([zone("z1"), zone("z2", status="pending")], settings=https_settings(z1="on"))
        result = cloudflare_always_use_https.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["zones_checked"], 1)

    def test_no_zones_is_check_failed_not_an_empty_pass(self):
        result = cloudflare_always_use_https.run(ZoneClient([]))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("token scope", result.summary)

    def test_a_missing_value_is_check_failed_never_a_pass(self):
        for setting in ({"id": "always_use_https"}, {"id": "always_use_https", "value": None}, {"value": ""}):
            result = cloudflare_always_use_https.run(ZoneClient([zone("z1")], settings={("z1", "always_use_https"): setting}))
            self.assertEqual(result.status, "check_failed")

    def test_an_api_error_becomes_check_failed(self):
        self.assertEqual(cloudflare_always_use_https.run(ZoneClient([], error=OUTAGE)).status, "check_failed")
        self.assertEqual(cloudflare_always_use_https.run(ZoneClient([zone("z1")], zone_error=OUTAGE)).status, "check_failed")

    def test_a_permission_error_becomes_check_failed(self):
        result = cloudflare_always_use_https.run(ZoneClient([zone("z1")], zone_error=PERMISSION_ERROR))
        self.assertEqual(result.status, "check_failed")
        self.assertEqual(result.evidence["error_kind"], "credential_error")

    def test_the_demo_client_fails_on_the_legacy_zone(self):
        result = cloudflare_always_use_https.run(DemoCloudflareClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual([item["zone"] for item in result.evidence["findings"]], ["legacy.example.test"])
        self.assertEqual(len(result.evidence["compliant_zones"]), 2)
        assert_serializable(self, result)


# ------------------------------------------------- intune_device_compliance


class DeviceClient:
    def __init__(self, devices=None, error=None):
        self._devices = devices
        self._error = error
        self.calls = []

    def get_all(self, path, params=None):
        self.calls.append((path, params))
        if self._error:
            raise self._error
        return self._devices


def device(device_id, state, name=None, system="Windows"):
    return {
        "id": device_id, "deviceName": name or "DEV-" + device_id, "operatingSystem": system,
        "complianceState": state, "lastSyncDateTime": "2026-10-24T08:00:00Z",
    }


class IntuneDeviceComplianceTests(unittest.TestCase):
    def test_all_compliant_devices_pass(self):
        client = DeviceClient([device("1", "compliant"), device("2", "compliant")])
        result = intune_device_compliance.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "CC6.8")
        self.assertEqual(result.evidence["devices_evaluated"], 2)
        self.assertEqual(result.evidence["devices_by_state"], {"compliant": 2})
        assert_serializable(self, result)

    def test_it_asks_graph_for_the_documented_path_and_the_selected_fields_only(self):
        client = DeviceClient([device("1", "compliant")])
        intune_device_compliance.run(client)
        path, params = client.calls[0]
        self.assertEqual(path, "/deviceManagement/managedDevices")
        self.assertEqual(params, {"$select": "id,deviceName,operatingSystem,complianceState,lastSyncDateTime"})

    def test_a_non_compliant_device_fails_and_is_listed(self):
        result = intune_device_compliance.run(DeviceClient([device("1", "compliant"), device("2", "noncompliant", name="LT-OLD")]))
        self.assertEqual(result.status, "fail")
        listed = result.evidence["non_compliant_devices"]
        self.assertEqual([item["device_name"] for item in listed], ["LT-OLD"])
        self.assertEqual(listed[0]["compliance_state"], "noncompliant")
        self.assertEqual(result.evidence["in_grace_period_devices"], [])
        self.assertIn("1 of 2", result.summary)

    def test_a_device_in_its_grace_period_is_not_compliant_but_is_listed_separately(self):
        result = intune_device_compliance.run(DeviceClient([device("1", "compliant"), device("2", "inGracePeriod")]))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["non_compliant_devices"], [])
        self.assertEqual([item["id"] for item in result.evidence["in_grace_period_devices"]], ["2"])
        self.assertEqual(result.evidence["in_grace_period_device_count"], 1)

    def test_any_state_other_than_compliant_counts_against_the_fleet(self):
        for state in ("noncompliant", "unknown", "conflict", "error", "configManager", None, ""):
            result = intune_device_compliance.run(DeviceClient([device("1", state)]))
            self.assertEqual(result.status, "fail", state)
            self.assertEqual(result.evidence["non_compliant_device_count"], 1, state)

    def test_zero_devices_is_check_failed_and_says_there_is_nothing_to_evaluate(self):
        result = intune_device_compliance.run(DeviceClient([]))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("Nothing to evaluate", result.summary)
        self.assertEqual(result.evidence["devices_evaluated"], 0)

    def test_lists_are_bounded_but_the_counts_are_not(self):
        devices = [device(str(index), "noncompliant") for index in range(LIST_LIMIT + 25)]
        result = intune_device_compliance.run(DeviceClient(devices))
        self.assertEqual(len(result.evidence["non_compliant_devices"]), LIST_LIMIT)
        self.assertEqual(result.evidence["non_compliant_device_count"], LIST_LIMIT + 25)
        self.assertIs(result.evidence["lists_truncated"], True)

    def test_the_scope_states_the_anti_malware_caveat(self):
        result = intune_device_compliance.run(DeviceClient([device("1", "compliant")]))
        self.assertIn("only when the tenant's compliance policy requires anti-malware", result.evidence["scope"])
        self.assertIn("anti-malware", intune_device_compliance.__doc__)

    def test_an_api_error_becomes_check_failed(self):
        result = intune_device_compliance.run(DeviceClient(error=TimeoutError("Graph request exceeded 30 seconds")))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("exceeded", result.error)

    def test_a_permission_error_becomes_check_failed(self):
        error = GraphError("Microsoft Graph request failed: Insufficient privileges to complete the operation.")
        result = intune_device_compliance.run(DeviceClient(error=error))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("Insufficient privileges", result.error)
        self.assertEqual(result.evidence["exception_type"], "GraphError")

    def test_a_malformed_payload_becomes_check_failed(self):
        result = intune_device_compliance.run(DeviceClient(["not-an-object"]))
        self.assertEqual(result.status, "check_failed")

    def test_the_demo_client_fails_and_shows_both_buckets(self):
        result = intune_device_compliance.run(DemoGraphClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["devices_evaluated"], 6)
        self.assertEqual(result.evidence["compliant_devices"], 4)
        self.assertEqual([item["device_name"] for item in result.evidence["non_compliant_devices"]], ["LT-OLD-06"])
        self.assertEqual([item["device_name"] for item in result.evidence["in_grace_period_devices"]], ["LT-RAE-05"])
        assert_serializable(self, result)


# ---------------------------------------------------------------- registry


class RegistrationTests(unittest.TestCase):
    def test_each_new_module_is_registered_and_runs_its_own_module(self):
        for name, (module, _control, _provider) in NEW_CHECKS.items():
            self.assertIn(name, CHECK_REGISTRY)
            self.assertIs(CHECK_REGISTRY[name], module.run, name)
            self.assertEqual(module.CHECK_MODULE, name)

    def test_each_module_maps_to_its_provider(self):
        for name, (_module, _control, provider) in NEW_CHECKS.items():
            self.assertEqual(provider_for_check(name), provider, name)
            self.assertEqual(CHECK_PROVIDERS[name], provider, name)
            self.assertIn(provider, PROVIDERS)

    def test_each_module_carries_its_soc2_control_id(self):
        for name, (module, control, _provider) in NEW_CHECKS.items():
            self.assertEqual(module.CONTROL_ID, control, name)

    def test_every_registered_module_still_maps_to_a_provider(self):
        for name in CHECK_REGISTRY:
            self.assertIsNotNone(provider_for_check(name), name)

    def test_the_entra_provider_declares_the_intune_application_permission(self):
        scopes = {provider["id"]: provider["required_scopes"] for provider in declared_providers()}
        self.assertIn("DeviceManagementManagedDevices.Read.All", scopes["entra"])
        self.assertIn("Zone WAF:Read", scopes["cloudflare"])
        self.assertIn("organization_administration:read", scopes["github"])

    def test_every_declared_scope_is_read_only(self):
        for provider in declared_providers():
            for scope in provider["required_scopes"]:
                lowered = scope.lower()
                self.assertIsNone(
                    re.search(r"(?:^|[:./_\-\s])(write|delete|put)", lowered),
                    scope,
                )
                action = lowered.split(":", 1)[1] if ":" in lowered else ""
                is_read = (
                    lowered == "read"
                    or lowered == "https://management.azure.com/.default"
                    or lowered.endswith(":read")
                    or lowered.endswith(".read.all")
                    or lowered.endswith(".read")
                    or lowered.endswith(".readonly")
                    or lowered.endswith(".read-only")
                    or lowered.endswith("/read")
                    or lowered.endswith("_read")
                    or lowered.endswith(" read")
                    or lowered.endswith(" read only")
                    or lowered.endswith((":list", ":read_only"))
                    or lowered.startswith("read:")
                    or lowered.startswith("read ")
                    or lowered.startswith(("get ", "list ", "show ", "monitor "))
                    or (lowered.startswith("device ") and lowered.endswith(("list", "details", "parameters")))
                    or action.startswith(("get", "list", "describe", "initialize"))
                )
                self.assertTrue(is_read, "%s is not a read scope" % scope)

    def test_each_demo_client_serves_its_checks_without_a_transport_failure(self):
        outcomes = {}
        for name, (module, _control, provider) in NEW_CHECKS.items():
            result = CHECK_REGISTRY[name](build_client(provider, {}, demo=True))
            self.assertNotEqual(result.status, "check_failed", "%s: %s" % (name, result.error))
            self.assertEqual(result.check_module, name)
            outcomes[name] = result.status
        # The demo must show both outcomes.
        self.assertIn("pass", outcomes.values())
        self.assertIn("fail", outcomes.values())

    def test_every_registered_check_runs_cleanly_and_deterministically_in_demo_mode(self):
        self.assertEqual(len(CHECK_REGISTRY), 73)
        self.assertEqual(len(PROVIDERS), 36)
        for name, runner_fn in CHECK_REGISTRY.items():
            provider = provider_for_check(name)
            self.assertIsNotNone(provider, name)
            first = runner_fn(build_client(provider, {}, demo=True))
            second = runner_fn(build_client(provider, {}, demo=True))
            self.assertIn(first.status, ("pass", "fail"), "%s: %s" % (name, first.error))
            self.assertEqual(first.check_module, name)
            self.assertEqual(first.status, second.status, name)

    def test_demo_results_are_deterministic_apart_from_the_timestamp(self):
        for name, (_module, _control, provider) in NEW_CHECKS.items():
            first = CHECK_REGISTRY[name](build_client(provider, {}, demo=True))
            second = CHECK_REGISTRY[name](build_client(provider, {}, demo=True))
            self.assertEqual(first.status, second.status, name)
            self.assertEqual(first.summary, second.summary, name)


# ------------------------------------------------------ through the runner


class RunnerIntegrationTests(unittest.TestCase):
    """Drives the five modules through run_checks against a throwaway catalog.

    The shipped catalogs map modules to controls in workstream A, so this test
    brings its own one-control-per-module catalog. That keeps it independent of
    the catalog contents while still proving registration, provider routing,
    demo clients, and evidence persistence work together.
    """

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
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        controls = [
            {"control_id": control, "summary": name, "status": "automatable", "check_module": name}
            for name, (_module, control, _provider) in NEW_CHECKS.items()
        ]
        self.catalog = Path(self.directory.name) / "catalog.json"
        self.catalog.write_text(json.dumps({"requirement_families": [{"id": "t", "title": "T", "controls": controls}]}))

    def test_a_demo_run_persists_one_result_per_new_module_and_shows_both_outcomes(self):
        outcome = run_checks({"checks": {}}, self.store, self.org_id, [str(self.catalog)], trigger="demo", demo=True)
        self.assertFalse(outcome["has_errors"])
        self.assertEqual({item["check_module"] for item in outcome["results"]}, set(NEW_CHECKS))
        self.assertEqual(len(outcome["results"]), len(NEW_CHECKS))
        self.assertEqual(evidence.evidence_count(self.store, self.org_id), len(NEW_CHECKS))
        statuses = {item["check_module"]: item["status"] for item in outcome["results"]}
        self.assertEqual(statuses["github_org_two_factor"], "pass")
        self.assertEqual(statuses["github_dependabot_alerts"], "fail")
        self.assertEqual(statuses["cloudflare_waf_managed_rules"], "fail")
        self.assertEqual(statuses["cloudflare_always_use_https"], "fail")
        self.assertEqual(statuses["intune_device_compliance"], "fail")

    def test_an_unconnected_provider_is_visible_check_failed_for_every_new_module(self):
        outcome = run_checks({"checks": {}}, self.store, self.org_id, [str(self.catalog)], trigger="manual")
        self.assertTrue(outcome["has_errors"])
        self.assertEqual(len(outcome["results"]), len(NEW_CHECKS))
        for item in outcome["results"]:
            self.assertEqual(item["status"], "check_failed", item["check_module"])
            self.assertIn("not connected", item["summary"])
            self.assertTrue(item["error"])

    def test_an_injected_client_that_lacks_a_permission_is_recorded_not_passed(self):
        class Denied:
            organization = "example-org"

            def __getattr__(self, name):
                def refuse(*args, **kwargs):
                    raise PERMISSION_ERROR
                return refuse

        outcome = run_checks(
            {"checks": {}}, self.store, self.org_id, [str(self.catalog)], trigger="manual",
            client_overrides={"github": Denied(), "cloudflare": Denied(), "entra": Denied()},
        )
        self.assertEqual({item["status"] for item in outcome["results"]}, {"check_failed"})
        for item in outcome["results"]:
            self.assertEqual(item["evidence"]["error_kind"], "credential_error", item["check_module"])


if __name__ == "__main__":
    unittest.main()
