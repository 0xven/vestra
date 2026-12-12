"""entra_conditional_access, entra_privileged_roles, entra_stale_accounts.

Mirrors the PassingGraphClient/BrokenGraphClient stub idiom already used for
entra_mfa_coverage in tests/test_mvp.py, plus one exercise of each new check
against the shared DemoGraphClient fixtures.
"""

import unittest
from datetime import datetime, timedelta, timezone

from src.checks.entra_conditional_access import run as run_conditional_access
from src.checks.entra_privileged_roles import run as run_privileged_roles
from src.checks.entra_stale_accounts import STALE_AFTER_DAYS
from src.checks.entra_stale_accounts import run as run_stale_accounts
from src.checks.graph import DemoGraphClient


class BrokenGraphClient:
    def get_all(self, path, params=None):
        raise TimeoutError("Graph request exceeded 30 seconds")


class ConditionalAccessGraphClient:
    def __init__(self, policies):
        self._policies = policies

    def get_all(self, path, params=None):
        if path == "/identity/conditionalAccess/policies":
            return self._policies
        raise AssertionError(path)


class PrivilegedRolesGraphClient:
    def __init__(self, users, assignments):
        self._users = users
        self._assignments = assignments

    def get_all(self, path, params=None):
        if path == "/users":
            return self._users
        if path == "/roleManagement/directory/roleAssignments":
            return self._assignments
        raise AssertionError(path)


class StaleAccountsGraphClient:
    def __init__(self, users):
        self._users = users

    def get_all(self, path, params=None):
        if path == "/users":
            return self._users
        raise AssertionError(path)


class ConditionalAccessTests(unittest.TestCase):
    def test_an_enabled_all_user_all_app_mfa_policy_passes(self):
        result = run_conditional_access(ConditionalAccessGraphClient([{
            "id": "ca-1", "displayName": "Require MFA", "state": "enabled",
            "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}},
            "grantControls": {"builtInControls": ["mfa"]},
        }]))
        self.assertEqual(result.status, "pass")
        self.assertEqual(len(result.evidence["qualifying_policies"]), 1)

    def test_a_report_only_policy_does_not_count(self):
        result = run_conditional_access(ConditionalAccessGraphClient([{
            "id": "ca-1", "displayName": "Pilot", "state": "enabledForReportingButNotEnforced",
            "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}},
            "grantControls": {"builtInControls": ["mfa"]},
        }]))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["qualifying_policies"], [])

    def test_a_policy_scoped_to_one_group_does_not_count(self):
        result = run_conditional_access(ConditionalAccessGraphClient([{
            "id": "ca-1", "displayName": "Finance only", "state": "enabled",
            "conditions": {"users": {"includeUsers": ["grp-finance"]}, "applications": {"includeApplications": ["All"]}},
            "grantControls": {"builtInControls": ["mfa"]},
        }]))
        self.assertEqual(result.status, "fail")

    def test_no_policies_at_all_is_a_failure_not_an_empty_pass(self):
        result = run_conditional_access(ConditionalAccessGraphClient([]))
        self.assertEqual(result.status, "fail")

    def test_api_error_becomes_visible_check_failed_result(self):
        result = run_conditional_access(BrokenGraphClient())
        self.assertEqual(result.status, "check_failed")
        self.assertIn("exceeded", result.error)

    def test_demo_client_has_one_qualifying_policy(self):
        result = run_conditional_access(DemoGraphClient())
        self.assertEqual(result.status, "pass")
        self.assertEqual(len(result.evidence["qualifying_policies"]), 1)
        self.assertEqual(result.evidence["policy_count"], 2)


class PrivilegedRolesTests(unittest.TestCase):
    ACTIVE_ADMIN = {"id": "u1", "displayName": "Active Admin", "userPrincipalName": "a@x.test", "accountEnabled": True}
    DISABLED_ADMIN = {"id": "u2", "displayName": "Ex Admin", "userPrincipalName": "b@x.test", "accountEnabled": False}

    def test_a_disabled_account_with_a_privileged_role_fails(self):
        result = run_privileged_roles(PrivilegedRolesGraphClient(
            users=[self.ACTIVE_ADMIN, self.DISABLED_ADMIN],
            assignments=[
                {"principalId": "u1", "roleDefinition": {"displayName": "Global Administrator"}},
                {"principalId": "u2", "roleDefinition": {"displayName": "Security Administrator"}},
            ],
        ))
        self.assertEqual(result.status, "fail")
        self.assertEqual(len(result.evidence["disabled_accounts_with_privileged_role"]), 1)
        self.assertEqual(result.evidence["disabled_accounts_with_privileged_role"][0]["id"], "u2")

    def test_only_active_privileged_accounts_passes(self):
        result = run_privileged_roles(PrivilegedRolesGraphClient(
            users=[self.ACTIVE_ADMIN],
            assignments=[{"principalId": "u1", "roleDefinition": {"displayName": "Global Administrator"}}],
        ))
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["privileged_assignment_count"], 1)

    def test_a_non_privileged_role_is_not_counted(self):
        result = run_privileged_roles(PrivilegedRolesGraphClient(
            users=[self.ACTIVE_ADMIN],
            assignments=[{"principalId": "u1", "roleDefinition": {"displayName": "Reports Reader"}}],
        ))
        self.assertEqual(result.status, "pass")
        self.assertEqual(result.evidence["privileged_assignment_count"], 0)

    def test_api_error_becomes_visible_check_failed_result(self):
        result = run_privileged_roles(BrokenGraphClient())
        self.assertEqual(result.status, "check_failed")

    def test_demo_client_surfaces_the_disabled_former_admin(self):
        result = run_privileged_roles(DemoGraphClient())
        self.assertEqual(result.status, "fail")
        offenders = {entry["id"] for entry in result.evidence["disabled_accounts_with_privileged_role"]}
        self.assertIn("usr-006", offenders)


class StaleAccountsTests(unittest.TestCase):
    def test_a_recent_sign_in_passes(self):
        yesterday = datetime.now(timezone.utc) - timedelta(days=1)
        result = run_stale_accounts(StaleAccountsGraphClient([{
            "id": "u1", "displayName": "Fresh", "userPrincipalName": "f@x.test",
            "accountEnabled": True, "userType": "Member",
            "signInActivity": {"lastSignInDateTime": yesterday.strftime("%Y-%m-%dT%H:%M:%SZ")},
        }]))
        self.assertEqual(result.status, "pass")

    def test_no_sign_in_ever_recorded_is_stale(self):
        result = run_stale_accounts(StaleAccountsGraphClient([{
            "id": "u1", "displayName": "Never signed in", "userPrincipalName": "n@x.test",
            "accountEnabled": True, "userType": "Member", "signInActivity": {},
        }]))
        self.assertEqual(result.status, "fail")
        self.assertEqual(result.evidence["stale_accounts"][0]["last_sign_in"], None)

    def test_disabled_accounts_are_excluded_from_scope(self):
        result = run_stale_accounts(StaleAccountsGraphClient([{
            "id": "u1", "displayName": "Offboarded", "userPrincipalName": "o@x.test",
            "accountEnabled": False, "userType": "Member", "signInActivity": {},
        }]))
        self.assertEqual(result.evidence["active_users"], 0)
        self.assertEqual(result.status, "fail")  # empty scope reports fail, matching entra_mfa_coverage's convention

    def test_evidence_discloses_the_threshold_used(self):
        result = run_stale_accounts(StaleAccountsGraphClient([]))
        self.assertEqual(result.evidence["stale_after_days"], STALE_AFTER_DAYS)

    def test_api_error_becomes_visible_check_failed_result(self):
        result = run_stale_accounts(BrokenGraphClient())
        self.assertEqual(result.status, "check_failed")

    def test_demo_client_flags_the_dormant_account(self):
        result = run_stale_accounts(DemoGraphClient())
        self.assertEqual(result.status, "fail")
        stale_ids = {entry["id"] for entry in result.evidence["stale_accounts"]}
        self.assertIn("usr-004", stale_ids)
        self.assertNotIn("usr-001", stale_ids)


if __name__ == "__main__":
    unittest.main()
