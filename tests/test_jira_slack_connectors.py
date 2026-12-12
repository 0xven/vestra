"""Tests for Jira Cloud and Slack connectors, checks, and outbound dispatchers."""

import base64
import io
import json
import re
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from src.appstore import connectors as connectors_module
from src.checks import jira_change_tracking, slack_workspace_security
from src.integrations import http as http_module
from src.integrations import outbound
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.http import RateLimitError
from src.integrations.providers import jira as jira_module
from src.integrations.providers import slack as slack_module
from src.integrations.providers.jira import DemoJiraClient, JIRA_SPEC, JiraClient, build_jira_client
from src.integrations.providers.slack import DemoSlackClient, SLACK_SPEC, SlackClient, build_slack_client

REPO_ROOT = Path(__file__).resolve().parent.parent


class _FakeHttp:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, params))
        handler = self.responses.get(path)
        if handler is None:
            raise IntegrationError("Provider returned HTTP 404", kind="http_error", status=404)
        if callable(handler):
            return handler(params)
        if isinstance(handler, Exception):
            raise handler
        return handler


class _FakeUrlResponse:
    def __init__(self, payload_bytes, status=200, headers=None):
        self._payload = payload_bytes
        self.status = status
        self.headers = headers or {}

    def read(self, size=-1):
        if size is None or size < 0:
            return self._payload
        return self._payload[:size]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class ProviderSpecContractTests(unittest.TestCase):
    def test_repo_ts_regex_matches_jira_and_slack_specs(self):
        pattern = re.compile(r'\bid="(\w+)",\s*name="([^"]+)"')
        jira_src = (REPO_ROOT / "src/integrations/providers/jira.py").read_text(encoding="utf-8")
        slack_src = (REPO_ROOT / "src/integrations/providers/slack.py").read_text(encoding="utf-8")

        jira_matches = dict(pattern.findall(jira_src))
        slack_matches = dict(pattern.findall(slack_src))

        self.assertEqual(jira_matches.get("jira"), "Jira")
        self.assertEqual(slack_matches.get("slack"), "Slack")

    def test_specs_declare_read_only_scopes_and_required_config(self):
        self.assertEqual(tuple(JIRA_SPEC.required_scopes), ("read:jira-work", "read:jira-user"))
        self.assertEqual(tuple(JIRA_SPEC.required_config), ("site_url", "email", "project_key"))
        self.assertEqual(tuple(SLACK_SPEC.required_scopes), ("team:read", "users:read"))
        self.assertEqual(tuple(SLACK_SPEC.required_config), ("channel_id",))
        for spec in (JIRA_SPEC, SLACK_SPEC):
            self.assertTrue(spec.docs_url.startswith("https://"))
            self.assertTrue(spec.api_root.startswith("https://"))
            for scope in spec.required_scopes:
                self.assertNotIn("write", scope.lower())

    def test_no_secret_keywords_appear_in_provider_spec_dicts(self):
        blob = json.dumps([JIRA_SPEC.as_dict(), SLACK_SPEC.as_dict()]).lower()
        for forbidden in ("secret", "password", "bearer "):
            self.assertNotIn(forbidden, blob)

    def test_new_modules_contain_no_em_dashes_or_legacy_brand_in_copy(self):
        files = [
            "src/integrations/providers/jira.py",
            "src/integrations/providers/slack.py",
            "src/checks/jira_change_tracking.py",
            "src/checks/slack_workspace_security.py",
            "src/integrations/outbound.py",
        ]
        for rel in files:
            content = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", content, "Em dash found in %s" % rel)
            self.assertNotIn("NullExpert", content, "Legacy display brand found in %s" % rel)


class JiraClientTests(unittest.TestCase):
    def test_non_https_site_url_is_refused(self):
        with self.assertRaises(IntegrationError) as caught:
            JiraClient("http://acme.atlassian.net", "sec@acme.test", "CHG", token_value="tok-123")
        self.assertEqual(caught.exception.kind, "insecure_transport")

    def test_embedded_credentials_in_site_url_are_refused(self):
        with self.assertRaises(IntegrationError):
            JiraClient("https://user:pass@acme.atlassian.net", "sec@acme.test", "CHG", token_value="tok-123")

    def test_invalid_project_key_is_rejected(self):
        with self.assertRaises(IntegrationError):
            JiraClient("https://acme.atlassian.net", "sec@acme.test", "CHG/../../etc", token_value="tok-123")

    def test_probe_and_search_with_jql_and_legacy_fallback(self):
        fake_http = _FakeHttp({
            "/rest/api/3/project/CHG": {"id": "10001", "key": "CHG", "name": "Changes"},
            "/rest/api/3/search/jql": {
                "issues": [{"id": "1", "key": "CHG-1", "fields": {"summary": "Deploy", "status": {"name": "Approved"}}}]
            },
        })
        client = JiraClient(
            "https://acme.atlassian.net/",
            "sec@acme.test",
            "CHG",
            token_value="jira-secret-tok",
            http=fake_http,
        )
        expected_auth = "Basic " + base64.b64encode(b"sec@acme.test:jira-secret-tok").decode("ascii")
        self.assertEqual(client._headers["Authorization"], expected_auth)
        self.assertEqual(client.probe_project()["key"], "CHG")
        issues = client.list_recent_change_issues(max_results=25)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["key"], "CHG-1")

        # Fallback to /rest/api/3/search when /rest/api/3/search/jql returns 404.
        fallback_http = _FakeHttp({
            "/rest/api/3/search": {"issues": [{"id": "2", "key": "CHG-2", "fields": {}}]},
        })
        fallback_client = JiraClient(
            "https://acme.atlassian.net",
            "sec@acme.test",
            "CHG",
            token_value="jira-secret-tok",
            http=fallback_http,
        )
        self.assertEqual(fallback_client.list_recent_change_issues()[0]["key"], "CHG-2")

    def test_create_issue_posts_adf_and_returns_issue_metadata(self):
        captured = {}

        def fake_open(request, timeout):
            captured["url"] = request.full_url
            captured["method"] = request.get_method()
            captured["auth"] = request.get_header("Authorization")
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeUrlResponse(json.dumps({"id": "5501", "key": "CHG-42"}).encode("utf-8"), status=201)

        client = JiraClient("https://acme.atlassian.net", "sec@acme.test", "CHG", token_value="tok-secret-99")
        with mock.patch.object(jira_module, "open_url", side_effect=fake_open):
            created = client.create_issue(
                "Remediate Slack 2FA gap",
                "Line 1\nLine 2",
                issue_type="Task",
                labels=["vestra", "soc2"],
            )

        self.assertEqual(captured["url"], "https://acme.atlassian.net/rest/api/3/issue")
        self.assertEqual(captured["method"], "POST")
        self.assertTrue(captured["auth"].startswith("Basic "))
        self.assertEqual(captured["body"]["fields"]["project"]["key"], "CHG")
        self.assertEqual(captured["body"]["fields"]["description"]["type"], "doc")
        self.assertEqual(captured["body"]["fields"]["labels"], ["vestra", "soc2"])
        self.assertEqual(created["key"], "CHG-42")
        self.assertEqual(created["id"], "5501")
        self.assertEqual(created["url"], "https://acme.atlassian.net/browse/CHG-42")
        self.assertFalse(created["is_demo"])

    def test_jira_post_error_redacts_api_token_and_basic_auth(self):
        secret = "ATATT" + "3xSuperSensitiveJiraToken999"
        encoded = base64.b64encode(("sec@acme.test:" + secret).encode("utf-8")).decode("ascii")

        def failing_open(request, timeout):
            raise urllib.error.HTTPError(
                request.full_url,
                500,
                "Internal Server Error",
                {},
                io.BytesIO(("Upstream failed with Basic %s and %s" % (encoded, secret)).encode("utf-8")),
            )

        client = JiraClient("https://acme.atlassian.net", "sec@acme.test", "CHG", token_value=secret)
        with mock.patch.object(jira_module, "open_url", side_effect=failing_open):
            with self.assertRaises(IntegrationError) as caught:
                client.create_issue("Test issue", "Details")

        message = str(caught.exception)
        self.assertNotIn(secret, message)
        self.assertNotIn(encoded, message)
        self.assertIn("[redacted]", message)

    def test_jira_401_becomes_credential_error_and_429_becomes_rate_limit(self):
        client = JiraClient("https://acme.atlassian.net", "sec@acme.test", "CHG", token_value="tok-123")

        def err_401(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b""))

        def err_429(request, timeout):
            raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, io.BytesIO(b""))

        with mock.patch.object(jira_module, "open_url", side_effect=err_401):
            with self.assertRaises(CredentialError):
                client.create_issue("Summary", "Body")

        with mock.patch.object(jira_module, "open_url", side_effect=err_429):
            with self.assertRaises(RateLimitError):
                client.create_issue("Summary", "Body")

        def oversized(request, timeout):
            return _FakeUrlResponse(b"x" * (http_module.MAX_RESPONSE_BYTES + 1), status=200)

        with mock.patch.object(jira_module, "open_url", side_effect=oversized):
            with self.assertRaises(IntegrationError) as caught:
                client.create_issue("Summary", "Body")
        self.assertEqual(caught.exception.kind, "response_too_large")

    def test_redirect_handler_refuses_3xx(self):
        handler = http_module._RefuseRedirects()
        req = urllib.request.Request("https://acme.atlassian.net/rest/api/3/issue", method="POST")
        with self.assertRaises(IntegrationError) as caught:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.test/")
        self.assertEqual(caught.exception.kind, "redirect_refused")

    def test_build_jira_client_validates_and_supports_site_domain(self):
        with self.assertRaises(ProviderNotConfiguredError):
            build_jira_client({"site_url": "https://acme.atlassian.net"})

        client = build_jira_client(
            {"jira": {"site_domain": "acme.atlassian.net", "email": "sec@acme.test", "project_key": "SEC"}},
            secret_value="tok-abc",
        )
        self.assertEqual(client.site_url, "https://acme.atlassian.net")
        self.assertEqual(client.project_key, "SEC")

    def test_demo_jira_client_flags_simulated_creation(self):
        demo = DemoJiraClient()
        self.assertEqual(demo.probe_project()["key"], "CHG")
        created = demo.create_issue("Fix control", "Steps")
        self.assertTrue(created["is_demo"])
        self.assertEqual(created["key"], "CHG-999")


class SlackClientTests(unittest.TestCase):
    def test_non_https_api_root_is_refused(self):
        with self.assertRaises(IntegrationError) as caught:
            SlackClient(channel_id="C123", token_value="xox" + "b-test", api_root="http://slack.com/api")
        self.assertEqual(caught.exception.kind, "insecure_transport")

    def test_probe_auth_and_paginated_members_and_envelope_errors(self):
        def users_page(params):
            if params and params.get("cursor") == "page-2":
                return {
                    "ok": True,
                    "members": [{"id": "U2", "name": "bob", "has_2fa": True}],
                    "response_metadata": {"next_cursor": ""},
                }
            return {
                "ok": True,
                "members": [{"id": "U1", "name": "alice", "has_2fa": True}],
                "response_metadata": {"next_cursor": "page-2"},
            }

        fake_http = _FakeHttp({
            "/auth.test": {"ok": True, "team": "Acme", "team_id": "T1", "user": "vestra"},
            "/users.list": users_page,
        })
        client = SlackClient(channel_id="C123", token_value="xox" + "b-111-222-secret", http=fake_http)
        self.assertEqual(client.probe_auth()["team"], "Acme")
        members = client.list_workspace_members()
        self.assertEqual([m["id"] for m in members], ["U1", "U2"])

        bad_auth_client = SlackClient(
            channel_id="C123",
            token_value="xox" + "b-111-222-secret",
            http=_FakeHttp({"/auth.test": {"ok": False, "error": "invalid_auth"}}),
        )
        with self.assertRaises(CredentialError):
            bad_auth_client.probe_auth()

        rate_limited_client = SlackClient(
            channel_id="C123",
            token_value="xox" + "b-111-222-secret",
            http=_FakeHttp({"/auth.test": {"ok": False, "error": "ratelimited"}}),
        )
        with self.assertRaises(RateLimitError):
            rate_limited_client.probe_auth()

    def test_post_message_and_secret_redaction(self):
        captured = {}
        secret = "xox" + "b-999888777-VerySecretSlackToken"

        def fake_open(request, timeout):
            captured["url"] = request.full_url
            captured["auth"] = request.get_header("Authorization")
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeUrlResponse(
                json.dumps({"ok": True, "channel": "C999", "ts": "1710000.0002"}).encode("utf-8"),
                status=200,
            )

        client = SlackClient(channel_id="C999", token_value=secret)
        with mock.patch.object(slack_module, "open_url", side_effect=fake_open):
            res = client.post_message("C999", "Vestra alert", blocks=[{"type": "section"}])

        self.assertEqual(captured["url"], "https://slack.com/api/chat.postMessage")
        self.assertEqual(captured["auth"], "Bearer %s" % secret)
        self.assertEqual(captured["body"]["channel"], "C999")
        self.assertEqual(res["ts"], "1710000.0002")
        self.assertFalse(res["is_demo"])

        def network_fail(request, timeout):
            raise urllib.error.URLError("Failed sending Authorization: Bearer %s" % secret)

        with mock.patch.object(slack_module, "open_url", side_effect=network_fail):
            with self.assertRaises(IntegrationError) as caught:
                client.post_message("C999", "Vestra alert")
        self.assertNotIn(secret, str(caught.exception))
        self.assertIn("[redacted]", str(caught.exception))

    def test_build_slack_client_and_demo_client(self):
        with self.assertRaises(ProviderNotConfiguredError):
            build_slack_client({}, secret_value="xox" + "b-test")

        client = build_slack_client({"slack": {"channel_id": "C42"}}, secret_value="xox" + "b-test")
        self.assertEqual(client.channel_id, "C42")

        demo = DemoSlackClient()
        res = demo.post_message("C0VESTRADEMO", "Drift detected")
        self.assertTrue(res["is_demo"])
        self.assertTrue(res["ok"])


class JiraChangeTrackingCheckTests(unittest.TestCase):
    def test_demo_client_fails_with_one_unapproved_change_ticket(self):
        result = jira_change_tracking.run(DemoJiraClient())
        self.assertEqual(result.control_id, "6.5.1")
        self.assertEqual(result.check_module, "jira_change_tracking")
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["total"], 4)
        self.assertEqual(result.evidence["compliant_count"], 3)
        self.assertEqual(result.evidence["finding_count"], 1)
        self.assertEqual(result.evidence["findings"][0]["key"], "CHG-104")

    def test_custom_control_id_and_all_compliant_pass(self):
        class PassingJira:
            project_key = "REL"

            def list_recent_change_issues(self):
                return [
                    {
                        "key": "REL-1",
                        "fields": {
                            "summary": "Release v2.1",
                            "assignee": {"displayName": "Priya Nair"},
                            "status": {"name": "Approved"},
                        },
                    },
                    {
                        "key": "REL-2",
                        "fields": {
                            "summary": "Release v2.2",
                            "assignee": {"accountId": "acc-2"},
                            "status": {"name": "In Progress"},
                            "approvals": {"completedCycles": [{"finalDecision": "approved"}]},
                        },
                    },
                ]

        result = jira_change_tracking.run(PassingJira(), control_id="CC8.1")
        self.assertEqual(result.control_id, "CC8.1")
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["compliant_count"], 2)

    def test_unassigned_and_empty_scope_fail_and_api_error_check_failed(self):
        class UnassignedJira:
            project_key = "CHG"

            def list_recent_change_issues(self):
                return [
                    {
                        "key": "CHG-9",
                        "fields": {
                            "summary": "No owner",
                            "assignee": None,
                            "status": {"name": "Approved"},
                        },
                    }
                ]

        res_unassigned = jira_change_tracking.run(UnassignedJira())
        self.assertEqual(res_unassigned.status, "fail")
        self.assertIn("no assignee recorded", res_unassigned.evidence["findings"][0]["reason"])

        class EmptyJira:
            project_key = "CHG"

            def list_recent_change_issues(self):
                return []

        res_empty = jira_change_tracking.run(EmptyJira())
        self.assertEqual(res_empty.status, "fail")
        self.assertEqual(res_empty.evidence["total"], 0)

        class FailingJira:
            project_key = "CHG"

            def list_recent_change_issues(self):
                raise CredentialError("Jira rejected the credential")

        res_err = jira_change_tracking.run(FailingJira())
        self.assertEqual(res_err.status, "check_failed")
        self.assertEqual(res_err.evidence["error_kind"], "credential_error")

    def test_findings_list_is_capped_at_100_with_total_count(self):
        class LargeJira:
            project_key = "CHG"

            def list_recent_change_issues(self):
                return [
                    {
                        "key": "CHG-%d" % idx,
                        "fields": {"summary": "Issue %d" % idx, "assignee": None, "status": {"name": "Open"}},
                    }
                    for idx in range(125)
                ]

        res = jira_change_tracking.run(LargeJira())
        self.assertEqual(res.status, "fail")
        self.assertEqual(res.evidence["total"], 125)
        self.assertEqual(res.evidence["finding_count"], 125)
        self.assertEqual(len(res.evidence["findings"]), 100)
        self.assertTrue(res.evidence["lists_truncated"])


class SlackWorkspaceSecurityCheckTests(unittest.TestCase):
    def test_demo_client_fails_for_single_human_member_without_2fa(self):
        result = slack_workspace_security.run(DemoSlackClient())
        self.assertEqual(result.control_id, "CC6.1")
        self.assertEqual(result.check_module, "slack_workspace_security")
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["total"], 4)
        self.assertEqual(result.evidence["with_2fa_count"], 3)
        self.assertEqual(result.evidence["without_2fa_count"], 1)
        self.assertEqual(result.evidence["excluded_accounts"], 3)
        self.assertEqual(result.evidence["findings"][0]["name"], "alex.mercer")

    def test_all_active_humans_with_2fa_pass_ignoring_bots_and_deleted(self):
        class CompliantSlack:
            def list_workspace_members(self):
                return [
                    {"id": "U1", "name": "alice", "deleted": False, "is_bot": False, "has_2fa": True},
                    {"id": "U2", "name": "bot", "deleted": False, "is_bot": True, "has_2fa": False},
                    {"id": "U3", "name": "old", "deleted": True, "is_bot": False, "has_2fa": False},
                    {"id": "USLACKBOT", "name": "slackbot", "deleted": False, "is_bot": False},
                ]

        result = slack_workspace_security.run(CompliantSlack())
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["total"], 1)
        self.assertEqual(result.evidence["excluded_accounts"], 3)

    def test_missing_has_2fa_field_or_empty_workspace_returns_check_failed(self):
        class UnreadableSlack:
            def list_workspace_members(self):
                return [{"id": "U1", "name": "alice", "deleted": False, "is_bot": False}]

        res_unreadable = slack_workspace_security.run(UnreadableSlack())
        self.assertEqual(res_unreadable.status, "check_failed")
        self.assertIn("has_2fa", res_unreadable.error)

        class EmptySlack:
            def list_workspace_members(self):
                return [{"id": "U2", "name": "bot", "deleted": False, "is_bot": True}]

        res_empty = slack_workspace_security.run(EmptySlack())
        self.assertEqual(res_empty.status, "check_failed")

    def test_findings_are_capped_at_100_with_total_preserved(self):
        class LargeSlack:
            def list_workspace_members(self):
                return [
                    {"id": "U%d" % i, "name": "user%d" % i, "deleted": False, "is_bot": False, "has_2fa": False}
                    for i in range(130)
                ]

        res = slack_workspace_security.run(LargeSlack())
        self.assertEqual(res.status, "fail")
        self.assertEqual(res.evidence["total"], 130)
        self.assertEqual(res.evidence["without_2fa_count"], 130)
        self.assertEqual(len(res.evidence["findings"]), 100)
        self.assertTrue(res.evidence["lists_truncated"])


class OutboundDispatchTests(unittest.TestCase):
    def test_unconfigured_slack_and_jira_return_honest_results_without_crashing(self):
        dummy_store = object()
        with mock.patch.object(connectors_module, "get_credentials_for_check", return_value=None):
            slack_res = outbound.dispatch_slack_alert(
                dummy_store, "org-1", {}, title="Drift", summary="MFA failed"
            )
            jira_res = outbound.dispatch_jira_ticket(
                dummy_store, "org-1", {}, summary="Fix MFA", description="Enable MFA"
            )

        self.assertEqual(slack_res, {"delivered": False, "reason": "Slack connector is not configured"})
        self.assertEqual(jira_res, {"created": False, "reason": "Jira connector is not configured"})

    def test_dispatch_slack_alert_posts_vestra_branded_message(self):
        dummy_store = object()
        captured = {}

        def fake_open(request, timeout):
            captured["url"] = request.full_url
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeUrlResponse(
                json.dumps({"ok": True, "channel": "C0SECOPS", "ts": "1711111.0001"}).encode("utf-8"),
                status=200,
            )

        slack_secret = "xox" + "b-live-secret-token"
        stored_creds = {"channel_id": "C0SECOPS", "_secret_value": slack_secret}
        config = {"dashboard": {"public_url": "https://app.vestra.example"}}
        with mock.patch.object(connectors_module, "get_credentials_for_check", return_value=stored_creds):
            with mock.patch.object(slack_module, "open_url", side_effect=fake_open):
                res = outbound.dispatch_slack_alert(
                    dummy_store,
                    "org-1",
                    config,
                    title="Branch protection drift",
                    summary="Repository payments-api allows force pushes.",
                    severity="critical",
                    link_path="/monitoring?test=github_branch_protection",
                )

        self.assertTrue(res["delivered"])
        self.assertEqual(res["channel_id"], "C0SECOPS")
        self.assertEqual(res["ts"], "1711111.0001")
        self.assertEqual(res["link_url"], "https://app.vestra.example/monitoring?test=github_branch_protection")
        serialized = json.dumps(captured["body"])
        self.assertIn("Vestra", serialized)
        self.assertNotIn("NullExpert", serialized)
        self.assertNotIn("\u2014", serialized)
        self.assertNotIn(slack_secret, serialized)

    def test_dispatch_jira_ticket_creates_vestra_ticket_and_redacts_errors(self):
        dummy_store = object()
        captured = {}
        jira_secret = "ATATT" + "3xJiraOutboundSecret777"

        def fake_open(request, timeout):
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeUrlResponse(
                json.dumps({"id": "77001", "key": "SEC-88"}).encode("utf-8"),
                status=201,
            )

        stored_creds = {
            "site_url": "https://acme.atlassian.net",
            "email": "sec@acme.test",
            "project_key": "SEC",
            "_secret_value": jira_secret,
        }
        with mock.patch.object(connectors_module, "get_credentials_for_check", return_value=stored_creds):
            with mock.patch.object(jira_module, "open_url", side_effect=fake_open):
                res = outbound.dispatch_jira_ticket(
                    dummy_store,
                    "org-1",
                    {},
                    summary="Enable 2FA for alex.mercer",
                    description="Detected by slack_workspace_security check.",
                )

        self.assertTrue(res["created"])
        self.assertEqual(res["external_key"], "SEC-88")
        self.assertEqual(res["external_url"], "https://acme.atlassian.net/browse/SEC-88")
        serialized = json.dumps(captured["body"])
        self.assertIn("Vestra", serialized)
        self.assertNotIn("NullExpert", serialized)
        self.assertNotIn("\u2014", serialized)

        # Verify outbound error redacts the secret cleanly without raising.
        def failing_open(request, timeout):
            raise urllib.error.URLError("Connection failed using %s" % jira_secret)

        with mock.patch.object(connectors_module, "get_credentials_for_check", return_value=stored_creds):
            with mock.patch.object(jira_module, "open_url", side_effect=failing_open):
                err_res = outbound.dispatch_jira_ticket(
                    dummy_store,
                    "org-1",
                    {},
                    summary="Enable 2FA",
                    description="Details",
                )

        self.assertFalse(err_res["created"])
        self.assertNotIn(jira_secret, err_res["reason"])
        self.assertIn("[redacted]", err_res["reason"])


if __name__ == "__main__":
    unittest.main()
