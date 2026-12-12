"""PCI 8.4.3: MFA enforced for remote/all network access via Conditional Access.

8.4.2 (entra_mfa_coverage) proves individual accounts have MFA *registered*.
This check proves something different: that an *enforced policy* actually
requires MFA, rather than relying on every account having registered a method
voluntarily. A policy only counts if it is enabled (not report-only), applies
to all users and all cloud apps, and grants access only when MFA is
satisfied. Anything narrower is disclosed in evidence rather than silently
treated as sufficient.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now

CONTROL_ID = "8.4.3"
CHECK_MODULE = "entra_conditional_access"


def _covers_all(policy: Dict[str, Any]) -> bool:
    conditions = policy.get("conditions") or {}
    users = (conditions.get("users") or {}).get("includeUsers") or []
    apps = (conditions.get("applications") or {}).get("includeApplications") or []
    return "All" in users and "All" in apps


def _requires_mfa(policy: Dict[str, Any]) -> bool:
    grant = policy.get("grantControls") or {}
    return "mfa" in (grant.get("builtInControls") or [])


def run(graph: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        policies = graph.get_all("/identity/conditionalAccess/policies")

        shaped: List[Dict[str, Any]] = []
        qualifying: List[Dict[str, Any]] = []
        for policy in policies:
            entry = {
                "id": policy.get("id"),
                "display_name": policy.get("displayName"),
                "state": policy.get("state"),
                "covers_all_users_and_apps": _covers_all(policy),
                "requires_mfa": _requires_mfa(policy),
            }
            shaped.append(entry)
            if entry["state"] == "enabled" and entry["covers_all_users_and_apps"] and entry["requires_mfa"]:
                qualifying.append(entry)

        status = "pass" if qualifying else "fail"
        evidence = {
            "scope": "Conditional Access policies. A policy only satisfies this control if it is "
                     "'enabled' (not report-only or disabled), scoped to all users and all cloud "
                     "apps, and its grant control requires MFA.",
            "policy_count": len(policies),
            "policies": shaped,
            "qualifying_policies": qualifying,
        }
        summary = (
            "%d enabled polic(y/ies) enforce MFA for all users and apps" % len(qualifying)
            if qualifying
            else "No enabled Conditional Access policy enforces MFA for all users and apps"
        )
        return CheckResult(CONTROL_ID, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return CheckResult(
            CONTROL_ID,
            CHECK_MODULE,
            "check_failed",
            checked_at,
            {"scope": "Conditional Access policy review", "exception_type": type(exc).__name__},
            error=str(exc) or type(exc).__name__,
            summary="Conditional Access policies could not be checked",
        )
