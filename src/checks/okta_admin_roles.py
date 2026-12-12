"""PCI 7.2.4 / SOC 2 CC6.3: Okta Super Admin least-privilege count and MFA check.

Verifies that the Okta tenant maintains a bounded number of Super Administrators
(at least 1 and at most 5 by default) and that every Super Admin account is
active and has at least one active MFA factor enrolled.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "7.2.4"
CHECK_MODULE = "okta_admin_roles"
MIN_SUPER_ADMINS = 1
MAX_SUPER_ADMINS = 5
SCOPE = (
    "Okta Super Admin role assignments against least-privilege count bounds "
    "(%d to %d) and active MFA factor enrollment" % (MIN_SUPER_ADMINS, MAX_SUPER_ADMINS)
)
ENDPOINTS = [
    'GET /api/v1/users?filter=status eq "ACTIVE"',
    "GET /api/v1/users/{id}/roles",
    "GET /api/v1/users/{id}/factors",
]


def _display_name(profile: Dict[str, Any]) -> str:
    first = str(profile.get("firstName") or "").strip()
    last = str(profile.get("lastName") or "").strip()
    full = ("%s %s" % (first, last)).strip()
    if full:
        return full
    return str(profile.get("displayName") or profile.get("login") or profile.get("email") or "unknown")


def _active_mfa_types(factors: List[Dict[str, Any]]) -> List[str]:
    types: List[str] = []
    for factor in factors:
        if not isinstance(factor, dict):
            raise ValueError("Expected factor object from Okta")
        status = str(factor.get("status") or "").upper()
        factor_type = str(factor.get("factorType") or "").lower()
        if status == "ACTIVE" and factor_type != "question":
            types.append(factor_type or "unknown")
    return sorted(set(types))


def run(
    client: Any,
    control_id: str = CONTROL_ID,
    *,
    min_super_admins: int = MIN_SUPER_ADMINS,
    max_super_admins: int = MAX_SUPER_ADMINS,
) -> CheckResult:
    checked_at = utc_now()
    try:
        super_admins = client.list_super_admins()
        if not isinstance(super_admins, list):
            raise ValueError("Okta client returned non-list payload for super admins")

        admin_records: List[Dict[str, Any]] = []
        admins_without_mfa: List[Dict[str, Any]] = []
        inactive_admins: List[Dict[str, Any]] = []

        for admin in super_admins:
            if not isinstance(admin, dict):
                raise ValueError("Expected user object in Okta super admin list")
            admin_id = str(admin.get("id") or "")
            profile = admin.get("profile") if isinstance(admin.get("profile"), dict) else {}
            user_status = str(admin.get("status") or "ACTIVE").upper()

            factors = client.list_user_factors(admin_id)
            if not isinstance(factors, list):
                raise ValueError("Okta client returned non-list factor payload")
            active_types = _active_mfa_types(factors)
            has_mfa = len(active_types) > 0

            entry = {
                "id": admin_id,
                "login": str(profile.get("login") or ""),
                "email": str(profile.get("email") or ""),
                "display_name": _display_name(profile),
                "status": user_status,
                "mfa_enrolled": has_mfa,
                "active_factor_types": active_types,
            }
            admin_records.append(entry)
            if not has_mfa:
                admins_without_mfa.append(entry)
            if user_status != "ACTIVE":
                inactive_admins.append(entry)

        total = len(admin_records)
        reasons: List[str] = []
        if total < min_super_admins:
            reasons.append("fewer than %d Super Admin account(s) found (%d)" % (min_super_admins, total))
        if total > max_super_admins:
            reasons.append(
                "%d Super Admin account(s) exceed the least-privilege threshold of %d"
                % (total, max_super_admins)
            )
        if admins_without_mfa:
            reasons.append(
                "%d Super Admin account(s) do not have an active MFA factor enrolled" % len(admins_without_mfa)
            )
        if inactive_admins:
            reasons.append(
                "%d inactive or suspended account(s) still hold a Super Admin role" % len(inactive_admins)
            )

        listed_admins, admins_truncated = capped(admin_records)
        listed_without_mfa, missing_truncated = capped(admins_without_mfa)
        listed_inactive, inactive_truncated = capped(inactive_admins)

        status = "fail" if reasons else "pass"
        evidence = {
            "scope": SCOPE,
            "domain": getattr(client, "domain", "unknown"),
            "total": total,
            "super_admin_count": total,
            "min_super_admins": min_super_admins,
            "max_super_admins": max_super_admins,
            "super_admins": listed_admins,
            "super_admins_without_mfa_count": len(admins_without_mfa),
            "super_admins_without_mfa": listed_without_mfa,
            "inactive_super_admin_count": len(inactive_admins),
            "inactive_super_admins": listed_inactive,
            "failure_reasons": reasons,
            "lists_truncated": admins_truncated or missing_truncated or inactive_truncated,
            "endpoints": list(ENDPOINTS),
        }
        summary = (
            "%d Okta Super Admin account(s) within least-privilege threshold (%d to %d), all with MFA enrolled"
            % (total, min_super_admins, max_super_admins)
            if status == "pass"
            else "; ".join(reasons)
        )
        return CheckResult(control_id, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Okta Super Admin roles could not be checked",
        )
