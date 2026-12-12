"""Tests for entra_password_policy and github_secret_scanning checks and client methods.

Exercises GraphClient/DemoGraphClient domain and policy helpers, GitHubClient/
DemoGitHubClient security_and_analysis helpers, and both new check modules for
pass, fail, empty scope, unreadable metadata, API errors, payload capping, and
deterministic demo runs. Nothing here touches a network.
"""

import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from src.checks import entra_password_policy, github_secret_scanning
from src.checks.graph import DemoGraphClient, GraphClient, GraphError
from src.checks.support import LIST_LIMIT
from src.integrations.base import CredentialError, IntegrationError
from src.integrations.providers.github import DemoGitHubClient, GitHubClient
from src.integrations.registry import declared_providers


class _FakeHttpResponse:
    def __init__(self, body):
        self._body = json.dumps(body).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._body


class _FakeGitHubHttp:
    def __init__(self, routes=None):
        self.routes = routes or {}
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


def _make_github_client(http):
    client = GitHubClient.__new__(GitHubClient)
    client.organization = "example-org"
    client._http = http
    return client


def _make_graph_client():
    client = GraphClient("tenant-123", "client-456", client_secret_value="test-val", sleep=lambda _: None)
    client._access_token = "tok-valid"
    client._token_expires_at = 9999999999.0
    return client


class _StubGraphPolicyClient:
    def __init__(self, domains=None, policy=None, domains_error=None, policy_error=None):
        self._domains = domains
        self._policy = policy
        self._domains_error = domains_error
        self._policy_error = policy_error

    def list_domains(self):
        if self._domains_error is not None:
            raise self._domains_error
        return self._domains

    def get_authentication_methods_policy(self):
        if self._policy_error is not None:
            raise self._policy_error
        return self._policy


class _StubGitHubSecretClient:
    organization = "example-org"

    def __init__(self, repos=None, analyses=None, list_error=None, analysis_error=None):
        self._repos = repos
        self._analyses = analyses or {}
        self._list_error = list_error
        self._analysis_error = analysis_error
        self.seen_full_names = []

    def list_repositories(self, per_page=100):
        if self._list_error is not None:
            raise self._list_error
        return self._repos

    def get_repo_security_analysis(self, repo_full_name):
        self.seen_full_names.append(repo_full_name)
        if self._analysis_error is not None:
            raise self._analysis_error
        value = self._analyses.get(repo_full_name, {})
        if isinstance(value, Exception):
            raise value
        return value


COMPLIANT_DOMAINS = [
    {
        "id": "example.test",
        "isVerified": True,
        "authenticationType": "Managed",
        "passwordValidityPeriodInDays": 90,
        "passwordNotificationWindowInDays": 14,
    },
    {
        "id": "pending.example.test",
        "isVerified": False,
        "authenticationType": "Managed",
        "passwordValidityPeriodInDays": None,
        "passwordNotificationWindowInDays": None,
    },
]

COMPLIANT_POLICY = {
    "id": "authenticationMethodsPolicy",
    "policyMigrationState": "migrationComplete",
    "passwordRuleSettings": {
        "minPasswordLength": 12,
        "enableBannedPasswordCheck": True,
        "bannedPasswordCheckOnPremisesMode": "Enforce",
        "lockoutThreshold": 10,
        "lockoutDurationInSeconds": 60,
    },
}


class GraphClientExtensionTests(unittest.TestCase):
    def test_list_domains_reads_v1_domains_endpoint(self):
        client = _make_graph_client()
        seen = []

        def fake_open(request, timeout):
            seen.append(request.full_url)
            return _FakeHttpResponse({"value": COMPLIANT_DOMAINS})

        with patch("src.checks.graph._http.open_url", side_effect=fake_open):
            domains = client.list_domains()

        self.assertEqual(seen, ["https://graph.microsoft.com/v1.0/domains"])
        self.assertEqual(len(domains), 2)
        self.assertEqual(domains[0]["id"], "example.test")

    def test_get_authentication_methods_policy_merges_password_rule_settings(self):
        client = _make_graph_client()
        routes = {
            "https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy": {
                "id": "authenticationMethodsPolicy",
                "policyMigrationState": "migrationComplete",
            },
            "https://graph.microsoft.com/v1.0/settings": {
                "value": [
                    {
                        "displayName": "Password Rule Settings",
                        "templateId": "5cf42378-d67d-4f36-ba46-e8b86229381d",
                        "values": [
                            {"name": "LockoutThreshold", "value": "8"},
                            {"name": "LockoutDurationInSeconds", "value": "120"},
                            {"name": "EnableBannedPasswordCheck", "value": "True"},
                            {"name": "BannedPasswordCheckOnPremisesMode", "value": "Enforce"},
                            {"name": "MinPasswordLength", "value": "14"},
                        ],
                    }
                ]
            },
        }

        def fake_open(request, timeout):
            return _FakeHttpResponse(routes[request.full_url])

        with patch("src.checks.graph._http.open_url", side_effect=fake_open):
            policy = client.get_authentication_methods_policy()

        rules = policy["passwordRuleSettings"]
        self.assertEqual(rules["lockoutThreshold"], 8)
        self.assertEqual(rules["lockoutDurationInSeconds"], 120)
        self.assertIs(rules["enableBannedPasswordCheck"], True)
        self.assertEqual(rules["bannedPasswordCheckOnPremisesMode"], "Enforce")
        self.assertEqual(rules["minPasswordLength"], 14)

    def test_get_authentication_methods_policy_tolerates_absent_settings_endpoint(self):
        client = _make_graph_client()

        def fake_open(request, timeout):
            if request.full_url.endswith("/settings"):
                raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, io.BytesIO(b"{}"))
            return _FakeHttpResponse({"id": "authenticationMethodsPolicy", "policyMigrationState": "preMigration"})

        with patch("src.checks.graph._http.open_url", side_effect=fake_open):
            policy = client.get_authentication_methods_policy()

        self.assertEqual(policy["id"], "authenticationMethodsPolicy")
        self.assertNotIn("passwordRuleSettings", policy)

    def test_get_object_rejects_non_object_payload(self):
        client = _make_graph_client()
        with patch("src.checks.graph._http.open_url", return_value=_FakeHttpResponse(["not", "a", "dict"])):
            with self.assertRaises(GraphError):
                client.get_object("/policies/authenticationMethodsPolicy")

    def test_demo_graph_client_exposes_domains_and_policy_fixtures(self):
        demo = DemoGraphClient()
        domains = demo.list_domains()
        self.assertEqual(domains, demo.get_all("/domains"))
        self.assertGreaterEqual(len(domains), 2)
        self.assertTrue(any(d["isVerified"] for d in domains))
        policy = demo.get_authentication_methods_policy()
        self.assertIn("passwordRuleSettings", policy)
        self.assertEqual(len(demo.get_all("/settings")), 1)


class EntraPasswordPolicyCheckTests(unittest.TestCase):
    def test_compliant_verified_domains_and_policy_pass(self):
        client = _StubGraphPolicyClient(domains=COMPLIANT_DOMAINS, policy=COMPLIANT_POLICY)
        result = entra_password_policy.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "8.3.6")
        self.assertEqual(result.check_module, "entra_password_policy")
        self.assertEqual(result.evidence["domains_checked"], 1)
        self.assertEqual(result.evidence["unverified_domains_excluded"], 1)
        self.assertEqual(result.evidence["compliant_domains"], ["example.test"])
        self.assertEqual(result.evidence["non_compliant_domains"], [])
        self.assertEqual(result.evidence["policy_findings"], [])
        json.dumps(result.as_dict())

    def test_custom_control_id_override_is_respected(self):
        client = _StubGraphPolicyClient(domains=COMPLIANT_DOMAINS, policy=COMPLIANT_POLICY)
        result = entra_password_policy.run(client, control_id="CC6.1")
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "CC6.1")

    def test_cloud_only_policy_without_min_length_passes_when_lockout_and_banned_check_enabled(self):
        policy = {
            "id": "authenticationMethodsPolicy",
            "passwordRuleSettings": {
                "enableBannedPasswordCheck": True,
                "lockoutThreshold": 10,
                "lockoutDurationInSeconds": 60,
            },
        }
        domains = [
            {
                "id": "cloud.example.test",
                "isVerified": True,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": 2147483647,
                "passwordNotificationWindowInDays": 14,
            }
        ]
        result = entra_password_policy.run(_StubGraphPolicyClient(domains=domains, policy=policy))
        self.assertEqual(result.status, "pass")
        self.assertIsNone(result.evidence["policy_summary"]["min_password_length"])

    def test_short_minimum_password_length_fails(self):
        weak_policy = {
            "passwordRuleSettings": {
                "minPasswordLength": 8,
                "enableBannedPasswordCheck": True,
                "lockoutThreshold": 10,
                "lockoutDurationInSeconds": 60,
            }
        }
        result = entra_password_policy.run(_StubGraphPolicyClient(domains=COMPLIANT_DOMAINS, policy=weak_policy))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["non_compliant_domain_count"], 1)
        self.assertTrue(any("at least 12" in reason for reason in result.evidence["policy_findings"]))

    def test_disabled_banned_password_and_weak_lockout_fail(self):
        weak_policy = {
            "passwordRuleSettings": {
                "minPasswordLength": 14,
                "enableBannedPasswordCheck": False,
                "lockoutThreshold": 25,
                "lockoutDurationInSeconds": 15,
            }
        }
        result = entra_password_policy.run(_StubGraphPolicyClient(domains=COMPLIANT_DOMAINS, policy=weak_policy))
        self.assertEqual(result.status, "fail")
        self.assertEqual(len(result.evidence["policy_findings"]), 3)
        self.assertEqual(result.evidence["non_compliant_domains"][0]["domain"], "example.test")

    def test_unconfigured_empty_policy_fails(self):
        result = entra_password_policy.run(_StubGraphPolicyClient(domains=COMPLIANT_DOMAINS, policy={}))
        self.assertEqual(result.status, "fail")
        self.assertGreaterEqual(result.evidence["policy_finding_count"], 3)

    def test_domain_with_invalid_validity_or_notification_window_fails(self):
        bad_domains = [
            {
                "id": "good.example.test",
                "isVerified": True,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": 90,
                "passwordNotificationWindowInDays": 14,
            },
            {
                "id": "bad.example.test",
                "isVerified": True,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": 30,
                "passwordNotificationWindowInDays": 30,
            },
            {
                "id": "zero.example.test",
                "isVerified": True,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": 0,
                "passwordNotificationWindowInDays": 14,
            },
        ]
        result = entra_password_policy.run(_StubGraphPolicyClient(domains=bad_domains, policy=COMPLIANT_POLICY))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["domains_checked"], 3)
        self.assertEqual(result.evidence["compliant_domains"], ["good.example.test"])
        bad_names = [entry["domain"] for entry in result.evidence["non_compliant_domains"]]
        self.assertEqual(bad_names, ["bad.example.test", "zero.example.test"])

    def test_empty_or_unverified_domains_return_check_failed(self):
        empty = entra_password_policy.run(_StubGraphPolicyClient(domains=[], policy=COMPLIANT_POLICY))
        self.assertEqual(empty.status, "check_failed")
        self.assertIn("Nothing to evaluate", empty.summary)

        unverified_only = entra_password_policy.run(
            _StubGraphPolicyClient(domains=[{"id": "x.test", "isVerified": False}], policy=COMPLIANT_POLICY)
        )
        self.assertEqual(unverified_only.status, "check_failed")
        self.assertEqual(unverified_only.evidence["domains_checked"], 0)
        self.assertEqual(unverified_only.evidence["unverified_domains_excluded"], 1)

    def test_api_errors_and_malformed_payloads_return_check_failed(self):
        err_domains = entra_password_policy.run(
            _StubGraphPolicyClient(domains_error=GraphError("Insufficient privileges"))
        )
        self.assertEqual(err_domains.status, "check_failed")
        self.assertIn("Insufficient privileges", err_domains.error)
        self.assertEqual(err_domains.evidence["exception_type"], "GraphError")

        err_policy = entra_password_policy.run(
            _StubGraphPolicyClient(domains=COMPLIANT_DOMAINS, policy_error=TimeoutError("Graph timed out"))
        )
        self.assertEqual(err_policy.status, "check_failed")
        self.assertEqual(err_policy.evidence["exception_type"], "TimeoutError")

        bad_payload = entra_password_policy.run(_StubGraphPolicyClient(domains=["not-a-dict"], policy=COMPLIANT_POLICY))
        self.assertEqual(bad_payload.status, "check_failed")

    def test_large_domain_list_is_capped_with_exact_total_count(self):
        many_domains = [
            {
                "id": "d%03d.example.test" % idx,
                "isVerified": True,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": 90,
                "passwordNotificationWindowInDays": 14,
            }
            for idx in range(LIST_LIMIT + 15)
        ]
        result = entra_password_policy.run(_StubGraphPolicyClient(domains=many_domains, policy=COMPLIANT_POLICY))
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["domains_checked"], LIST_LIMIT + 15)
        self.assertEqual(result.evidence["compliant_domain_count"], LIST_LIMIT + 15)
        self.assertEqual(len(result.evidence["compliant_domains"]), LIST_LIMIT)
        self.assertIs(result.evidence["lists_truncated"], True)

    def test_demo_graph_client_passes_deterministically(self):
        first = entra_password_policy.run(DemoGraphClient())
        second = entra_password_policy.run(DemoGraphClient())
        self.assertEqual(first.status, "pass")
        self.assertEqual(first.status, second.status)
        self.assertEqual(first.summary, second.summary)
        self.assertEqual(first.evidence["domains_checked"], 2)
        self.assertEqual(first.evidence["unverified_domains_excluded"], 1)
        self.assertEqual(first.evidence["non_compliant_domains"], [])


class GitHubClientSecurityAnalysisTests(unittest.TestCase):
    def test_reads_security_and_analysis_for_full_name_and_short_name(self):
        http = _FakeGitHubHttp({
            "/repos/example-org/payments-api": {
                "full_name": "example-org/payments-api",
                "security_and_analysis": {
                    "secret_scanning": {"status": "enabled"},
                    "secret_scanning_push_protection": {"status": "enabled"},
                },
            },
            "/repos/other-owner/shared-lib": {
                "full_name": "other-owner/shared-lib",
                "security_and_analysis": {
                    "secret_scanning": {"status": "disabled"},
                    "secret_scanning_push_protection": {"status": "disabled"},
                },
            },
        })
        client = _make_github_client(http)
        first = client.get_repo_security_analysis("payments-api")
        second = client.get_repo_security_analysis("other-owner/shared-lib")
        self.assertEqual(first["secret_scanning"]["status"], "enabled")
        self.assertEqual(second["secret_scanning"]["status"], "disabled")

    def test_omitted_or_null_security_and_analysis_returns_empty_dict(self):
        http = _FakeGitHubHttp({
            "/repos/example-org/r1": {"full_name": "example-org/r1"},
            "/repos/example-org/r2": {"full_name": "example-org/r2", "security_and_analysis": None},
        })
        client = _make_github_client(http)
        self.assertEqual(client.get_repo_security_analysis("example-org/r1"), {})
        self.assertEqual(client.get_repo_security_analysis("example-org/r2"), {})

    def test_credential_error_and_malformed_response_raise(self):
        http = _FakeGitHubHttp({
            "/repos/example-org/denied": CredentialError("HTTP 403 Forbidden"),
            "/repos/example-org/bad": {"security_and_analysis": "not-a-dict"},
        })
        client = _make_github_client(http)
        with self.assertRaises(CredentialError):
            client.get_repo_security_analysis("example-org/denied")
        with self.assertRaises(IntegrationError):
            client.get_repo_security_analysis("example-org/bad")
        with self.assertRaises(IntegrationError):
            client.get_repo_security_analysis("")


class GitHubSecretScanningCheckTests(unittest.TestCase):
    def test_all_active_repos_enabled_passes_and_excludes_archived(self):
        repos = [
            {"name": "payments-api", "full_name": "example-org/payments-api", "archived": False, "private": True},
            {"name": "ledger-worker", "full_name": "example-org/ledger-worker", "archived": False, "private": True},
            {"name": "old-repo", "full_name": "example-org/old-repo", "archived": True, "private": True},
        ]
        analyses = {
            "example-org/payments-api": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
            "example-org/ledger-worker": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            },
        }
        client = _StubGitHubSecretClient(repos=repos, analyses=analyses)
        result = github_secret_scanning.run(client)
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.control_id, "CC6.1")
        self.assertEqual(result.check_module, "github_secret_scanning")
        self.assertEqual(result.evidence["repositories_checked"], 2)
        self.assertEqual(result.evidence["archived_repositories_excluded"], 1)
        self.assertEqual(result.evidence["repositories_with_secret_scanning"], ["payments-api", "ledger-worker"])
        self.assertEqual(result.evidence["repositories_without_secret_scanning"], [])
        self.assertEqual(result.evidence["push_protection_enabled_count"], 1)
        self.assertEqual(result.evidence["repositories_without_push_protection_count"], 1)
        self.assertEqual(client.seen_full_names, ["example-org/payments-api", "example-org/ledger-worker"])
        json.dumps(result.as_dict())

    def test_missing_secret_scanning_fails_with_failing_repos_listed(self):
        repos = [
            {"name": "payments-api", "archived": False, "private": True},
            {"name": "marketing-site", "archived": False, "private": False},
        ]
        analyses = {
            "example-org/payments-api": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
            "example-org/marketing-site": {
                "secret_scanning": {"status": "disabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            },
        }
        result = github_secret_scanning.run(_StubGitHubSecretClient(repos=repos, analyses=analyses))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["repositories_without_secret_scanning_count"], 1)
        failing = result.evidence["repositories_without_secret_scanning"][0]
        self.assertEqual(failing["repository"], "marketing-site")
        self.assertEqual(failing["secret_scanning_status"], "disabled")
        self.assertEqual(failing["push_protection_status"], "disabled")

    def test_omitted_security_and_analysis_returns_check_failed(self):
        repos = [{"name": "payments-api", "archived": False, "private": True}]
        result = github_secret_scanning.run(_StubGitHubSecretClient(repos=repos, analyses={"example-org/payments-api": {}}))
        self.assertEqual(result.status, "check_failed")
        self.assertIn("security_and_analysis", result.error)
        self.assertEqual(result.evidence["unreadable_repository_count"], 1)
        self.assertEqual(result.evidence["unreadable_repositories"], ["payments-api"])

    def test_empty_or_archived_only_org_returns_check_failed(self):
        empty = github_secret_scanning.run(_StubGitHubSecretClient(repos=[]))
        self.assertEqual(empty.status, "check_failed")
        self.assertIn("Nothing to evaluate", empty.summary)

        archived_only = github_secret_scanning.run(
            _StubGitHubSecretClient(repos=[{"name": "old", "archived": True, "private": True}])
        )
        self.assertEqual(archived_only.status, "check_failed")
        self.assertEqual(archived_only.evidence["archived_repositories_excluded"], 1)

    def test_api_error_and_credential_error_return_check_failed(self):
        outage = github_secret_scanning.run(
            _StubGitHubSecretClient(list_error=IntegrationError("Provider returned HTTP 500", kind="http_error", status=500))
        )
        self.assertEqual(outage.status, "check_failed")
        self.assertEqual(outage.evidence["http_status"], 500)

        denied = github_secret_scanning.run(
            _StubGitHubSecretClient(
                repos=[{"name": "payments-api", "archived": False, "private": True}],
                analysis_error=CredentialError("Provider rejected the credential with HTTP 403."),
            )
        )
        self.assertEqual(denied.status, "check_failed")
        self.assertEqual(denied.evidence["error_kind"], "credential_error")

    def test_large_repo_list_is_capped_with_exact_totals(self):
        repos = [{"name": "repo-%03d" % idx, "archived": False, "private": True} for idx in range(LIST_LIMIT + 12)]
        analyses = {
            "example-org/repo-%03d" % idx: {
                "secret_scanning": {"status": "disabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            }
            for idx in range(LIST_LIMIT + 12)
        }
        result = github_secret_scanning.run(_StubGitHubSecretClient(repos=repos, analyses=analyses))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["repositories_without_secret_scanning_count"], LIST_LIMIT + 12)
        self.assertEqual(len(result.evidence["repositories_without_secret_scanning"]), LIST_LIMIT)
        self.assertIs(result.evidence["lists_truncated"], True)

    def test_demo_github_client_fails_deterministically_on_marketing_site(self):
        first = github_secret_scanning.run(DemoGitHubClient())
        second = github_secret_scanning.run(DemoGitHubClient())
        self.assertEqual(first.status, "fail")
        self.assertEqual(first.status, second.status)
        self.assertEqual(first.summary, second.summary)
        self.assertEqual(first.evidence["repositories_checked"], 3)
        self.assertEqual(first.evidence["archived_repositories_excluded"], 1)
        self.assertEqual(first.evidence["repositories_with_secret_scanning"], ["payments-api", "ledger-worker"])
        self.assertEqual(
            [item["repository"] for item in first.evidence["repositories_without_secret_scanning"]],
            ["marketing-site"],
        )
        self.assertEqual(first.evidence["push_protection_enabled_count"], 1)

    def test_github_provider_spec_contains_no_secret_keywords(self):
        blob = json.dumps(declared_providers()).lower()
        for hint in ("secret", "password", "bearer "):
            self.assertNotIn(hint, blob)


if __name__ == "__main__":
    unittest.main()
