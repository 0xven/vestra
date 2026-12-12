"""PCI 8.4.2: Entra MFA registration coverage.

This initial check treats all active Entra member accounts as in scope until a CDE
scope definition exists. That is intentionally conservative and clearly exposed in
the stored evidence.
"""

from typing import Any, Dict, List, Set

from src.checks.base import CheckResult, utc_now
from src.checks.graph import PRIVILEGED_ROLE_NAMES

CONTROL_ID = "8.4.2"
CHECK_MODULE = "entra_mfa_coverage"


def run(graph: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        users = graph.get_all(
            "/users",
            {"$select": "id,displayName,userPrincipalName,accountEnabled,userType"},
        )
        registrations = graph.get_all(
            "/reports/authenticationMethods/userRegistrationDetails",
            {"$select": "id,userPrincipalName,isMfaRegistered,methodsRegistered"},
        )
        assignments = graph.get_all(
            "/roleManagement/directory/roleAssignments",
            {"$expand": "principal,roleDefinition"},
        )

        active_users = [
            user for user in users
            if user.get("accountEnabled") is True and user.get("userType", "Member") == "Member"
        ]
        registration_by_id = {str(item.get("id")): item for item in registrations if item.get("id")}
        privileged_ids: Set[str] = set()
        privileged_roles: Dict[str, List[str]] = {}
        for assignment in assignments:
            role_name = str((assignment.get("roleDefinition") or {}).get("displayName", ""))
            principal_id = str(assignment.get("principalId") or (assignment.get("principal") or {}).get("id", ""))
            if role_name in PRIVILEGED_ROLE_NAMES and principal_id:
                privileged_ids.add(principal_id)
                privileged_roles.setdefault(principal_id, []).append(role_name)

        missing: List[Dict[str, Any]] = []
        registered_count = 0
        for user in active_users:
            user_id = str(user.get("id", ""))
            registration = registration_by_id.get(user_id, {})
            is_registered = registration.get("isMfaRegistered") is True
            if is_registered:
                registered_count += 1
            else:
                missing.append(
                    {
                        "id": user_id,
                        "display_name": user.get("displayName"),
                        "user_principal_name": user.get("userPrincipalName"),
                        "is_privileged": user_id in privileged_ids,
                        "privileged_roles": privileged_roles.get(user_id, []),
                    }
                )

        total = len(active_users)
        coverage = round((registered_count / total * 100), 1) if total else 0.0
        privileged_without_mfa = [user for user in missing if user["is_privileged"]]
        status = "pass" if total > 0 and not missing and not privileged_without_mfa else "fail"
        evidence = {
            "scope": "All active Entra member accounts; refine after CDE identity scope is approved",
            "active_users": total,
            "mfa_registered_users": registered_count,
            "coverage_percent": coverage,
            "users_without_mfa": missing,
            "privileged_users_without_mfa": privileged_without_mfa,
            "source_counts": {
                "users": len(users),
                "registration_records": len(registrations),
                "role_assignments": len(assignments),
            },
        }
        if status == "pass":
            summary = "All %d active member accounts have MFA registered" % total
        elif privileged_without_mfa:
            summary = "%d privileged account(s) do not have MFA registered" % len(privileged_without_mfa)
        else:
            summary = "%d of %d active member accounts do not have MFA registered" % (len(missing), total)
        return CheckResult(CONTROL_ID, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return CheckResult(
            CONTROL_ID,
            CHECK_MODULE,
            "check_failed",
            checked_at,
            {"scope": "MFA coverage", "exception_type": type(exc).__name__},
            error=str(exc) or type(exc).__name__,
            summary="MFA coverage could not be checked",
        )
