"""PCI DSS 7.2.4 and SOC 2 CC6.3: Google Workspace Super Administrator governance.

Inventories active Google Workspace Super Administrators (`isAdmin=True`) and
verifies two objective requirements:
  1. The active Super Administrator count is bounded (`1 <= count <= max_super_admins`,
     default maximum 5) so privileged access follows least privilege while keeping
     at least one active administrator visible.
  2. Every active Super Administrator is enrolled in two-step verification
     (`isEnrolledIn2Sv=True`).

An empty active user inventory returns `check_failed` so a misconfigured
`customer_id` or insufficient scope never reads as a pass.

Vendor documentation:
https://developers.google.com/admin-sdk/directory/reference/rest/v1/users/list
"""

from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "7.2.4"
CHECK_MODULE = "gws_super_admins"
MIN_SUPER_ADMINS = 1
DEFAULT_MAX_SUPER_ADMINS = 5
SCOPE = (
    "Active Google Workspace Super Administrators (isAdmin=true): count between 1 and the "
    "configured maximum, with 2SV enrolled on every Super Administrator"
)
ENDPOINTS = ["GET /admin/directory/v1/users"]


def _admin_entry(user: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "primary_email": str(user.get("primaryEmail") or "unknown"),
        "is_enrolled_in_2sv": user.get("isEnrolledIn2Sv") is True,
        "is_enforced_in_2sv": user.get("isEnforcedIn2Sv") is True,
        "is_delegated_admin": user.get("isDelegatedAdmin") is True,
        "last_login_time": user.get("lastLoginTime"),
    }


def run(
    client: Any,
    control_id: str = CONTROL_ID,
    max_super_admins: Optional[int] = None,
) -> CheckResult:
    checked_at = utc_now()
    try:
        resolved_max = (
            int(max_super_admins)
            if max_super_admins is not None
            else int(getattr(client, "max_super_admins", DEFAULT_MAX_SUPER_ADMINS))
        )
        if resolved_max < MIN_SUPER_ADMINS:
            raise IntegrationError(
                "max_super_admins must be at least %d" % MIN_SUPER_ADMINS,
                kind="configuration_error",
            )

        users = client.list_active_users()
        if not isinstance(users, list) or not all(isinstance(user, dict) for user in users):
            raise IntegrationError(
                "Expected a list of active user objects from Google Workspace",
                kind="malformed_response",
            )

        total_users = len(users)
        super_admins = [_admin_entry(user) for user in users if user.get("isAdmin") is True]
        without_2sv = [admin for admin in super_admins if not admin["is_enrolled_in_2sv"]]
        admin_count = len(super_admins)

        findings: List[Dict[str, Any]] = []
        if total_users > 0:
            if admin_count < MIN_SUPER_ADMINS:
                findings.append({
                    "primary_email": None,
                    "reason": "No active Super Administrator was found (minimum required is %d)" % MIN_SUPER_ADMINS,
                })
            elif admin_count > resolved_max:
                findings.append({
                    "primary_email": None,
                    "reason": "%d active Super Administrators exceed the allowed maximum of %d"
                    % (admin_count, resolved_max),
                })
            for admin in without_2sv:
                findings.append({
                    "primary_email": admin["primary_email"],
                    "reason": "Super Administrator is not enrolled in 2SV",
                })

        listed_admins, admins_truncated = capped(super_admins)
        listed_without_2sv, without_2sv_truncated = capped(without_2sv)
        listed_findings, findings_truncated = capped(findings)

        evidence = {
            "scope": SCOPE,
            "customer_id": getattr(client, "customer_id", "unknown"),
            "total": total_users,
            "active_users": total_users,
            "min_super_admins": MIN_SUPER_ADMINS,
            "max_super_admins": resolved_max,
            "super_admin_count": admin_count,
            "super_admins": listed_admins,
            "super_admins_without_2sv_count": len(without_2sv),
            "super_admins_without_2sv": listed_without_2sv,
            "finding_count": len(findings),
            "findings": listed_findings,
            "lists_truncated": admins_truncated or without_2sv_truncated or findings_truncated,
            "endpoints": ENDPOINTS,
        }

        if total_users == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No active Google Workspace users were returned, so there is nothing to evaluate; check the customer_id and token scope",
                summary="Nothing to evaluate; check the customer_id and token scope",
            )

        if findings:
            reasons: List[str] = []
            if admin_count < MIN_SUPER_ADMINS:
                reasons.append("0 active Super Administrators found")
            elif admin_count > resolved_max:
                reasons.append("%d active Super Administrators exceed maximum of %d" % (admin_count, resolved_max))
            if without_2sv:
                reasons.append("%d Super Administrator(s) lack 2SV enrollment" % len(without_2sv))
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="; ".join(reasons),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="%d active Super Administrator(s) within limit (%d to %d) and all enrolled in 2SV"
            % (admin_count, MIN_SUPER_ADMINS, resolved_max),
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Google Workspace Super Administrators could not be checked",
        )
