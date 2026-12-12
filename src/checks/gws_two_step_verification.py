"""PCI DSS 8.4.2 and SOC 2 CC6.1: Google Workspace two-step verification (2SV).

Lists every active, non-suspended Google Workspace user and passes only when at
least one active user is returned and every active user has both
`isEnrolledIn2Sv` and `isEnforcedIn2Sv` set to true. An empty user list returns
`check_failed` because an empty directory proves nothing and usually indicates
a misconfigured customer_id or missing read scope.

Vendor documentation:
https://developers.google.com/admin-sdk/directory/reference/rest/v1/users/list
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.4.2"
CHECK_MODULE = "gws_two_step_verification"
SCOPE = "Two-step verification enrollment and enforcement for every active Google Workspace user"
ENDPOINTS = ["GET /admin/directory/v1/users"]


def _failure_reason(enrolled: bool, enforced: bool) -> str:
    if not enrolled and not enforced:
        return "User is not enrolled in 2SV and 2SV is not enforced"
    if not enrolled:
        return "User is not enrolled in 2SV"
    return "2SV is not enforced for user"


def _finding(user: Dict[str, Any], enrolled: bool, enforced: bool) -> Dict[str, Any]:
    return {
        "primary_email": str(user.get("primaryEmail") or "unknown"),
        "is_enrolled_in_2sv": enrolled,
        "is_enforced_in_2sv": enforced,
        "is_admin": user.get("isAdmin") is True,
        "is_delegated_admin": user.get("isDelegatedAdmin") is True,
        "last_login_time": user.get("lastLoginTime"),
        "reason": _failure_reason(enrolled, enforced),
    }


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        users = client.list_active_users()
        if not isinstance(users, list) or not all(isinstance(user, dict) for user in users):
            raise IntegrationError(
                "Expected a list of active user objects from Google Workspace",
                kind="malformed_response",
            )

        enrolled_count = 0
        enforced_count = 0
        compliant_count = 0
        findings: List[Dict[str, Any]] = []

        for user in users:
            enrolled = user.get("isEnrolledIn2Sv") is True
            enforced = user.get("isEnforcedIn2Sv") is True
            if enrolled:
                enrolled_count += 1
            if enforced:
                enforced_count += 1
            if enrolled and enforced:
                compliant_count += 1
            else:
                findings.append(_finding(user, enrolled, enforced))

        total = len(users)
        listed_findings, truncated = capped(findings)
        coverage = round((compliant_count / total * 100), 1) if total else 0.0
        evidence = {
            "scope": SCOPE,
            "customer_id": getattr(client, "customer_id", "unknown"),
            "total": total,
            "active_users": total,
            "enrolled_users": enrolled_count,
            "enforced_users": enforced_count,
            "compliant_users": compliant_count,
            "coverage_percent": coverage,
            "non_compliant_count": len(findings),
            "findings": listed_findings,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if total == 0:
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
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d active Google Workspace users do not have 2SV enrolled and enforced"
                % (len(findings), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d active Google Workspace users have 2SV enrolled and enforced" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Google Workspace two-step verification could not be checked",
        )
