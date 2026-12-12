"""Tests for the Google Workspace connector and its two automated checks."""

import json
import os
import re
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.checks import gws_super_admins, gws_two_step_verification
from src.checks.support import LIST_LIMIT
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.providers import gws
from src.integrations.providers.gws import (
    GWS_SPEC,
    DemoGoogleWorkspaceClient,
    GoogleWorkspaceClient,
    build_gws_client,
)

PERMISSION_ERROR = CredentialError(
    "Provider rejected the credential with HTTP 403. Check the token and its scopes."
)
OUTAGE_ERROR = IntegrationError("Provider returned HTTP 503", kind="http_error", status=503)


def assert_serializable_no_secrets(case: unittest.TestCase, result: Any) -> None:
    blob = json.dumps(result.as_dict()).lower()
    for hint in ("secret", "password", "bearer ", "authorization", "api_key"):
        case.assertNotIn(hint, blob)


class FakeGwsHttp:
    """Offline stand-in for JsonHttpClient supporting pageToken routing."""

    def __init__(self, responses: Any) -> None:
        self.responses = responses
        self.calls: List[Any] = []

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        self.calls.append((path, dict(params or {})))
        if isinstance(self.responses, Exception):
            raise self.responses
        if callable(self.responses):
            return self.responses(path, params or {})
        if isinstance(self.responses, list):
            if not self.responses:
                raise IntegrationError("No more fake responses", kind="malformed_response")
            item = self.responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return self.responses


class StaticUsersClient:
    """Minimal fake client returning a fixed active user list or raising."""

    customer_id = "my_customer"

    def __init__(self, users: Any, max_super_admins: int = 5) -> None:
        self._users = users
        self.max_super_admins = max_super_admins

    def list_active_users(self) -> Any:
        if isinstance(self._users, Exception):
            raise self._users
        return self._users


def _user(
    email: str,
    *,
    enrolled: bool = True,
    enforced: bool = True,
    is_admin: bool = False,
    is_delegated_admin: bool = False,
    suspended: bool = False,
    archived: bool = False,
    last_login: str = "2026-11-28T10:00:00.000Z",
) -> Dict[str, Any]:
    return {
        "id": "id-%s" % email,
        "primaryEmail": email,
        "isEnrolledIn2Sv": enrolled,
        "isEnforcedIn2Sv": enforced,
        "isAdmin": is_admin,
        "isDelegatedAdmin": is_delegated_admin,
        "suspended": suspended,
        "archived": archived,
        "lastLoginTime": last_login,
    }


class GwsSpecAndContractTests(unittest.TestCase):
    def test_provider_spec_matches_repo_ts_regex_and_truth_rules(self) -> None:
        self.assertEqual(GWS_SPEC.id, "gws")
        self.assertEqual(GWS_SPEC.name, "Google Workspace")
        self.assertIs(gws.SPEC, GWS_SPEC)
        self.assertEqual(
            tuple(GWS_SPEC.required_scopes),
            (
                "https://www.googleapis.com/auth/admin.directory.user.readonly",
                "https://www.googleapis.com/auth/admin.directory.domain.readonly",
            ),
        )
        self.assertEqual(tuple(GWS_SPEC.required_config), ("customer_id",))
        self.assertTrue(GWS_SPEC.docs_url.startswith("https://"))
        self.assertTrue(GWS_SPEC.api_root.startswith("https://"))

        # Exact regex used by site/test/repo.ts
        source = Path("src/integrations/providers/gws.py").read_text(encoding="utf-8")
        matches = re.findall(r'\bid="(\w+)",\s*name="([^"]+)"', source)
        self.assertEqual(matches, [("gws", "Google Workspace")])

        # Zero secret-hint leakage in provider declaration JSON
        blob = json.dumps(GWS_SPEC.as_dict()).lower()
        for hint in ("secret", "password", "bearer "):
            self.assertNotIn(hint, blob)

        # Read-only scopes only
        for scope in GWS_SPEC.required_scopes:
            self.assertNotIn("write", scope.lower())
            self.assertTrue(scope.lower().endswith(".readonly"))

    def test_zero_em_dashes_across_gws_files(self) -> None:
        files = [
            "src/integrations/providers/gws.py",
            "src/checks/gws_two_step_verification.py",
            "src/checks/gws_super_admins.py",
            "tests/test_gws_connector.py",
        ]
        for rel_path in files:
            content = Path(rel_path).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", content, rel_path)


class GwsClientTests(unittest.TestCase):
    def test_probe_directory_queries_max_results_one(self) -> None:
        http = FakeGwsHttp({
            "kind": "admin#directory#users",
            "users": [
                {
                    "id": "1",
                    "primaryEmail": "admin@example.test",
                    "name": {"fullName": "Admin User"},
                    "isEnrolledIn2Sv": True,
                    "isEnforcedIn2Sv": True,
                    "isAdmin": True,
                    "isDelegatedAdmin": False,
                    "lastLoginTime": "2026-11-28T12:00:00.000Z",
                }
            ],
        })
        client = GoogleWorkspaceClient("my_customer", http=http)
        probed = client.probe_directory()
        self.assertEqual(probed["customer_id"], "my_customer")
        self.assertEqual(probed["users_sampled"], 1)
        self.assertEqual(probed["users"][0]["primaryEmail"], "admin@example.test")
        self.assertEqual(
            http.calls,
            [("/admin/directory/v1/users", {"customer": "my_customer", "maxResults": 1})],
        )

    def test_list_active_users_paginates_and_filters_suspended_and_archived(self) -> None:
        http = FakeGwsHttp([
            {
                "users": [
                    _user("alice@example.test", is_admin=True),
                    _user("suspended@example.test", suspended=True, enrolled=False, enforced=False),
                ],
                "nextPageToken": "page-2-token",
            },
            {
                "users": [
                    _user("bob@example.test", enrolled=True, enforced=False),
                    _user("archived@example.test", archived=True, enrolled=False, enforced=False),
                ],
            },
        ])
        client = GoogleWorkspaceClient("C01234abc", http=http)
        active = client.list_active_users(max_results=200)
        self.assertEqual([u["primaryEmail"] for u in active], ["alice@example.test", "bob@example.test"])
        self.assertEqual(len(http.calls), 2)
        self.assertNotIn("pageToken", http.calls[0][1])
        self.assertEqual(http.calls[1][1]["pageToken"], "page-2-token")
        self.assertEqual(http.calls[0][1]["customer"], "C01234abc")

    def test_non_boolean_flags_never_coerce_to_true(self) -> None:
        http = FakeGwsHttp({
            "users": [
                {
                    "id": "u1",
                    "primaryEmail": "stringy@example.test",
                    "isEnrolledIn2Sv": "false",
                    "isEnforcedIn2Sv": "true",
                    "isAdmin": 1,
                }
            ]
        })
        client = GoogleWorkspaceClient("my_customer", http=http)
        users = client.list_active_users()
        self.assertFalse(users[0]["isEnrolledIn2Sv"])
        self.assertFalse(users[0]["isEnforcedIn2Sv"])
        self.assertFalse(users[0]["isAdmin"])

    def test_repeated_next_page_token_raises_malformed_response(self) -> None:
        http = FakeGwsHttp(lambda _path, _params: {"users": [_user("a@example.test")], "nextPageToken": "loop"})
        client = GoogleWorkspaceClient("my_customer", http=http)
        with self.assertRaises(IntegrationError) as caught:
            client.list_active_users()
        self.assertEqual(caught.exception.kind, "malformed_response")

    def test_exceeding_max_pages_raises_pagination_limit(self) -> None:
        counter = {"n": 0}

        def next_page(_path: str, _params: Dict[str, Any]) -> Dict[str, Any]:
            counter["n"] += 1
            return {"users": [], "nextPageToken": "tok-%d" % counter["n"]}

        client = GoogleWorkspaceClient("my_customer", http=FakeGwsHttp(next_page))
        with self.assertRaises(IntegrationError) as caught:
            client.list_active_users()
        self.assertEqual(caught.exception.kind, "pagination_limit")

    def test_build_gws_client_requires_customer_id_and_credential(self) -> None:
        with self.assertRaises(ProviderNotConfiguredError):
            build_gws_client({}, secret_value="tok")

        previous = os.environ.pop("NULLEXPERT_GWS_ACCESS_TOKEN", None)
        try:
            with self.assertRaises(ProviderNotConfiguredError):
                build_gws_client({"customer_id": "my_customer"})
        finally:
            if previous is not None:
                os.environ["NULLEXPERT_GWS_ACCESS_TOKEN"] = previous

        client = build_gws_client({"customer_id": "my_customer"}, secret_value="direct-token")
        self.assertIsInstance(client, GoogleWorkspaceClient)
        self.assertEqual(client.customer_id, "my_customer")

        nested = build_gws_client({"gws": {"customer_id": "C0999", "_secret_value": "stored-token", "max_super_admins": 3}})
        self.assertEqual(nested.customer_id, "C0999")
        self.assertEqual(nested.max_super_admins, 3)

    def test_demo_client_is_deterministic_and_filters_suspended(self) -> None:
        demo = DemoGoogleWorkspaceClient()
        probe = demo.probe_directory()
        self.assertEqual(probe["users_sampled"], 1)
        active = demo.list_active_users()
        self.assertEqual(len(active), 5)
        self.assertTrue(all(not u["suspended"] for u in active))
        self.assertEqual(active, demo.list_active_users())


class GwsTwoStepVerificationTests(unittest.TestCase):
    def test_all_active_users_enrolled_and_enforced_passes(self) -> None:
        client = StaticUsersClient([
            _user("alice@example.test", enrolled=True, enforced=True, is_admin=True),
            _user("bob@example.test", enrolled=True, enforced=True),
        ])
        result = gws_two_step_verification.run(client)
        self.assertEqual(result.control_id, "8.4.2")
        self.assertEqual(result.check_module, "gws_two_step_verification")
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["active_users"], 2)
        self.assertEqual(result.evidence["compliant_users"], 2)
        self.assertEqual(result.evidence["findings"], [])
        assert_serializable_no_secrets(self, result)

    def test_user_missing_enrollment_or_enforcement_fails(self) -> None:
        client = StaticUsersClient([
            _user("alice@example.test", enrolled=True, enforced=True),
            _user("not-enforced@example.test", enrolled=True, enforced=False),
            _user("not-enrolled@example.test", enrolled=False, enforced=True),
            _user("neither@example.test", enrolled=False, enforced=False),
        ])
        result = gws_two_step_verification.run(client, control_id="CC6.1")
        self.assertEqual(result.control_id, "CC6.1")
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["non_compliant_count"], 3)
        by_email = {item["primary_email"]: item["reason"] for item in result.evidence["findings"]}
        self.assertIn("not enforced", by_email["not-enforced@example.test"])
        self.assertIn("not enrolled", by_email["not-enrolled@example.test"])
        self.assertIn("not enrolled", by_email["neither@example.test"])
        self.assertIn("not enforced", by_email["neither@example.test"])
        assert_serializable_no_secrets(self, result)

    def test_empty_user_list_returns_check_failed(self) -> None:
        result = gws_two_step_verification.run(StaticUsersClient([]))
        self.assertEqual(result.status, "check_failed")
        self.assertTrue(result.error)
        self.assertEqual(result.evidence["active_users"], 0)

    def test_api_errors_return_check_failed(self) -> None:
        for err in (PERMISSION_ERROR, OUTAGE_ERROR):
            result = gws_two_step_verification.run(StaticUsersClient(err))
            self.assertEqual(result.status, "check_failed")
            self.assertEqual(result.evidence["error_kind"], err.kind)
            assert_serializable_no_secrets(self, result)

    def test_large_finding_list_is_capped_with_total_preserved(self) -> None:
        many = [_user("user-%d@example.test" % i, enrolled=False, enforced=False) for i in range(LIST_LIMIT + 15)]
        result = gws_two_step_verification.run(StaticUsersClient(many))
        self.assertEqual(result.status, "fail")
        self.assertEqual(len(result.evidence["findings"]), LIST_LIMIT)
        self.assertEqual(result.evidence["non_compliant_count"], LIST_LIMIT + 15)
        self.assertTrue(result.evidence["lists_truncated"])

    def test_demo_client_reports_expected_failure(self) -> None:
        result = gws_two_step_verification.run(DemoGoogleWorkspaceClient())
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["active_users"], 5)
        self.assertEqual(result.evidence["compliant_users"], 3)
        self.assertEqual(result.evidence["non_compliant_count"], 2)
        assert_serializable_no_secrets(self, result)


class GwsSuperAdminsTests(unittest.TestCase):
    def test_bounded_super_admins_with_2sv_pass(self) -> None:
        client = StaticUsersClient([
            _user("admin1@example.test", is_admin=True, enrolled=True, enforced=True),
            _user("admin2@example.test", is_admin=True, enrolled=True, enforced=False),
            _user("member@example.test", is_admin=False, enrolled=False, enforced=False),
        ])
        result = gws_super_admins.run(client)
        self.assertEqual(result.control_id, "7.2.4")
        self.assertEqual(result.check_module, "gws_super_admins")
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["super_admin_count"], 2)
        self.assertEqual(result.evidence["super_admins_without_2sv_count"], 0)
        assert_serializable_no_secrets(self, result)

    def test_zero_super_admins_fails(self) -> None:
        client = StaticUsersClient([
            _user("member1@example.test", is_admin=False),
            _user("member2@example.test", is_admin=False),
        ])
        result = gws_super_admins.run(client)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["super_admin_count"], 0)
        self.assertIn("0 active Super Administrators", result.summary)

    def test_more_than_five_super_admins_fails(self) -> None:
        admins = [_user("admin-%d@example.test" % i, is_admin=True, enrolled=True) for i in range(6)]
        result = gws_super_admins.run(StaticUsersClient(admins), control_id="CC6.3")
        self.assertEqual(result.control_id, "CC6.3")
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["super_admin_count"], 6)
        self.assertIn("exceed maximum of 5", result.summary)
        assert_serializable_no_secrets(self, result)

    def test_super_admin_without_2sv_fails(self) -> None:
        client = StaticUsersClient([
            _user("admin1@example.test", is_admin=True, enrolled=True),
            _user("admin2@example.test", is_admin=True, enrolled=False),
        ])
        result = gws_super_admins.run(client)
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["super_admin_count"], 2)
        self.assertEqual(result.evidence["super_admins_without_2sv_count"], 1)
        self.assertEqual(result.evidence["super_admins_without_2sv"][0]["primary_email"], "admin2@example.test")
        assert_serializable_no_secrets(self, result)

    def test_empty_user_list_returns_check_failed(self) -> None:
        result = gws_super_admins.run(StaticUsersClient([]))
        self.assertEqual(result.status, "check_failed")
        self.assertTrue(result.error)
        self.assertEqual(result.evidence["active_users"], 0)

    def test_api_errors_return_check_failed(self) -> None:
        for err in (PERMISSION_ERROR, OUTAGE_ERROR):
            result = gws_super_admins.run(StaticUsersClient(err))
            self.assertEqual(result.status, "check_failed")
            self.assertEqual(result.evidence["error_kind"], err.kind)
            assert_serializable_no_secrets(self, result)

    def test_large_super_admin_list_is_capped_with_total_preserved(self) -> None:
        many_admins = [_user("sa-%d@example.test" % i, is_admin=True, enrolled=False) for i in range(LIST_LIMIT + 10)]
        result = gws_super_admins.run(StaticUsersClient(many_admins))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["super_admin_count"], LIST_LIMIT + 10)
        self.assertEqual(len(result.evidence["super_admins"]), LIST_LIMIT)
        self.assertEqual(len(result.evidence["super_admins_without_2sv"]), LIST_LIMIT)
        self.assertEqual(len(result.evidence["findings"]), LIST_LIMIT)
        self.assertTrue(result.evidence["lists_truncated"])

    def test_demo_client_passes(self) -> None:
        result = gws_super_admins.run(DemoGoogleWorkspaceClient())
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["super_admin_count"], 2)
        self.assertEqual(result.evidence["super_admins_without_2sv_count"], 0)
        assert_serializable_no_secrets(self, result)


if __name__ == "__main__":
    unittest.main()
