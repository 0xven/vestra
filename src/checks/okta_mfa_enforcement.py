"""PCI 8.4.2 / SOC 2 CC6.1: Okta MFA policy and active user factor enrollment.

Verifies two conditions together:
1. At least one active Okta MFA enrollment or sign-on policy exists.
2. Every active Okta user has at least one active MFA factor enrolled.

An empty active-user list returns `check_failed` rather than a false pass so
missing directory scope or an empty tenant cannot read as compliant.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "8.4.2"
CHECK_MODULE = "okta_mfa_enforcement"
SCOPE = "Active Okta MFA enrollment/sign-on policies and MFA factor enrollment for every active user"
POLICY_TYPES = frozenset({"MFA_ENROLL", "OKTA_SIGN_ON", "ACCESS_POLICY"})
ENDPOINTS = [
    "GET /api/v1/policies?type=MFA_ENROLL",
    "GET /api/v1/policies?type=OKTA_SIGN_ON",
    'GET /api/v1/users?filter=status eq "ACTIVE"',
    "GET /api/v1/users/{id}/factors",
]


def _display_name(profile: Dict[str, Any]) -> str:
    first = str(profile.get("firstName") or "").strip()
    last = str(profile.get("lastName") or "").strip()
    full = ("%s %s" % (first, last)).strip()
    if full:
        return full
    return str(profile.get("displayName") or profile.get("login") or profile.get("email") or "unknown")


def _active_mfa_factors(factors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    active: List[Dict[str, Any]] = []
    for factor in factors:
        if not isinstance(factor, dict):
            raise ValueError("Expected factor object from Okta")
        status = str(factor.get("status") or "").upper()
        factor_type = str(factor.get("factorType") or "").lower()
        # Exclude recovery security questions as a standalone MFA factor.
        if status == "ACTIVE" and factor_type != "question":
            active.append(factor)
    return active


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        policies = client.list_mfa_policies()
        users = client.list_active_users()
        if not isinstance(policies, list) or not isinstance(users, list):
            raise ValueError("Okta client returned non-list payload for policies or users")

        active_policies: List[Dict[str, Any]] = []
        for policy in policies:
            if not isinstance(policy, dict):
                raise ValueError("Expected policy object from Okta")
            policy_status = str(policy.get("status") or "").upper()
            policy_type = str(policy.get("type") or "").upper()
            if policy_status == "ACTIVE" and policy_type in POLICY_TYPES:
                active_policies.append(
                    {
                        "id": str(policy.get("id") or ""),
                        "name": str(policy.get("name") or ""),
                        "type": policy_type,
                        "status": policy_status,
                    }
                )

        active_users: List[Dict[str, Any]] = []
        for user in users:
            if not isinstance(user, dict):
                raise ValueError("Expected user object from Okta")
            if str(user.get("status") or "ACTIVE").upper() == "ACTIVE":
                active_users.append(user)

        total_users = len(active_users)
        listed_policies, policies_truncated = capped(active_policies)
        has_active_mfa_policy = len(active_policies) > 0

        if total_users == 0:
            evidence = {
                "scope": SCOPE,
                "domain": getattr(client, "domain", "unknown"),
                "total": 0,
                "active_users": 0,
                "mfa_enrolled_users": 0,
                "coverage_percent": 0.0,
                "users_without_mfa_count": 0,
                "users_without_mfa": [],
                "policies_evaluated": len(policies),
                "active_policy_count": len(active_policies),
                "active_policies": listed_policies,
                "has_active_mfa_policy": has_active_mfa_policy,
                "lists_truncated": policies_truncated,
                "endpoints": list(ENDPOINTS),
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No active Okta users were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the token scope",
            )

        users_without_mfa: List[Dict[str, Any]] = []
        enrolled_count = 0
        for user in active_users:
            user_id = str(user.get("id") or "")
            profile = user.get("profile") if isinstance(user.get("profile"), dict) else {}
            factors = client.list_user_factors(user_id)
            if not isinstance(factors, list):
                raise ValueError("Okta client returned non-list factor payload")
            active_factors = _active_mfa_factors(factors)
            if active_factors:
                enrolled_count += 1
            else:
                users_without_mfa.append(
                    {
                        "id": user_id,
                        "login": str(profile.get("login") or ""),
                        "email": str(profile.get("email") or ""),
                        "display_name": _display_name(profile),
                        "active_factor_count": 0,
                    }
                )

        listed_missing, missing_truncated = capped(users_without_mfa)
        coverage = round((enrolled_count / total_users) * 100, 1)
        status = "pass" if has_active_mfa_policy and not users_without_mfa else "fail"
        evidence = {
            "scope": SCOPE,
            "domain": getattr(client, "domain", "unknown"),
            "total": total_users,
            "active_users": total_users,
            "mfa_enrolled_users": enrolled_count,
            "coverage_percent": coverage,
            "users_without_mfa_count": len(users_without_mfa),
            "users_without_mfa": listed_missing,
            "policies_evaluated": len(policies),
            "active_policy_count": len(active_policies),
            "active_policies": listed_policies,
            "has_active_mfa_policy": has_active_mfa_policy,
            "lists_truncated": missing_truncated or policies_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if status == "pass":
            summary = "Active MFA policy enforced and all %d active Okta user(s) have MFA enrolled" % total_users
        elif not has_active_mfa_policy and users_without_mfa:
            summary = (
                "No active Okta MFA policy found and %d of %d active user(s) lack an active MFA factor"
                % (len(users_without_mfa), total_users)
            )
        elif not has_active_mfa_policy:
            summary = "No active Okta MFA enrollment or sign-on policy was found"
        else:
            summary = (
                "%d of %d active Okta user(s) do not have an active MFA factor enrolled"
                % (len(users_without_mfa), total_users)
            )

        return CheckResult(control_id, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Okta MFA enforcement could not be checked",
        )
