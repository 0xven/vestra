"""PCI 7.2.4: privileged directory role assignments.

"Periodic review" of access privileges cannot itself be automated, so this
check automates the part that can be: it inventories every current privileged
role assignment (the input a human review needs) and treats one specific
condition as an objective, automatable failure: a disabled account that still
holds an active privileged role. A role assignment is not automatically
removed when an account is disabled, so this catches the case where
offboarding revoked sign-in but never revoked the privileged role itself.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.graph import PRIVILEGED_ROLE_NAMES

CONTROL_ID = "7.2.4"
CHECK_MODULE = "entra_privileged_roles"


def run(graph: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        users = graph.get_all(
            "/users",
            {"$select": "id,displayName,userPrincipalName,accountEnabled,userType"},
        )
        assignments = graph.get_all(
            "/roleManagement/directory/roleAssignments",
            {"$expand": "principal,roleDefinition"},
        )

        user_by_id = {str(user.get("id")): user for user in users if user.get("id")}
        privileged: List[Dict[str, Any]] = []
        for assignment in assignments:
            role_name = str((assignment.get("roleDefinition") or {}).get("displayName", ""))
            principal_id = str(assignment.get("principalId") or (assignment.get("principal") or {}).get("id", ""))
            if role_name not in PRIVILEGED_ROLE_NAMES or not principal_id:
                continue
            user = user_by_id.get(principal_id, {})
            privileged.append({
                "id": principal_id,
                "display_name": user.get("displayName"),
                "user_principal_name": user.get("userPrincipalName"),
                "role": role_name,
                "account_enabled": user.get("accountEnabled"),
            })

        disabled_with_role = [entry for entry in privileged if entry["account_enabled"] is False]
        status = "fail" if disabled_with_role else "pass"
        evidence = {
            "scope": "Directory role assignments matching a fixed privileged-role list; "
                     "confirm the list against the organization's own privileged-access definition",
            "privileged_role_names": sorted(PRIVILEGED_ROLE_NAMES),
            "privileged_assignment_count": len(privileged),
            "privileged_assignments": privileged,
            "disabled_accounts_with_privileged_role": disabled_with_role,
        }
        summary = (
            "%d disabled account(s) still hold a privileged role" % len(disabled_with_role)
            if disabled_with_role
            else "%d current privileged role assignment(s), none on a disabled account" % len(privileged)
        )
        return CheckResult(CONTROL_ID, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return CheckResult(
            CONTROL_ID,
            CHECK_MODULE,
            "check_failed",
            checked_at,
            {"scope": "Privileged role assignments", "exception_type": type(exc).__name__},
            error=str(exc) or type(exc).__name__,
            summary="Privileged role assignments could not be checked",
        )
