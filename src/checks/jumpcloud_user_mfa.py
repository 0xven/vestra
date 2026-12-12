"""PCI DSS 8.4.2 / SOC 2 CC6.1: JumpCloud active directory users enforce MFA.

Lists every JumpCloud system user, excludes suspended or unactivated accounts,
and verifies that every remaining active user has MFA configured without an
active MFA exclusion. An empty active-user list returns `check_failed` rather
than silently passing.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.4.2"
CHECK_MODULE = "jumpcloud_user_mfa"
SCOPE = "MFA enrollment and exclusion status for every active JumpCloud directory user"
ENDPOINTS = ["GET /api/systemusers"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "JumpCloud active users have MFA configured",
    "description": (
        "Verifies that every active, non-suspended JumpCloud directory user has "
        "multi-factor authentication configured with no active MFA exclusion."
    ),
    "category": "Identity & Access",
    "provider": "jumpcloud",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the JumpCloud Admin Portal and navigate to User Management > Users.",
        "Inspect each listed user without MFA or with an active MFA exclusion.",
        "Enable MFA requirement for the user (or enforce MFA via User Groups) and remove unnecessary exclusions.",
        "Re-run the JumpCloud checks in Vestra to confirm 100% active user MFA coverage.",
    ],
}


def _is_active_user(user: Dict[str, Any]) -> bool:
    if user.get("suspended") is True:
        return False
    state = str(user.get("state") or "").strip().upper()
    if state in ("SUSPENDED", "STAGED", "INACTIVE"):
        return False
    if user.get("activated") is False:
        return False
    return True


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        users = client.list_system_users()
        if not isinstance(users, list) or not all(isinstance(u, dict) for u in users):
            raise IntegrationError("JumpCloud client returned an invalid user list", kind="malformed_response")

        active_users = [user for user in users if _is_active_user(user)]
        excluded_users = len(users) - len(active_users)
        org_id = str(getattr(client, "org_id", "") or "")

        if not active_users:
            evidence = {
                "scope": SCOPE,
                "org_id": org_id,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "excluded_users": excluded_users,
                "entities": [],
                "lists_truncated": False,
                "endpoints": list(ENDPOINTS),
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No active JumpCloud directory users were returned, so MFA coverage cannot be evidenced; check API key permissions",
                summary="Nothing to evaluate; no active JumpCloud users returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for user in active_users:
            uid = str(user.get("id") or user.get("_id") or user.get("username") or "unknown")
            username = str(user.get("username") or "")
            email = str(user.get("email") or "")
            display_name = str(user.get("displayname") or email or username or uid)
            mfa = user.get("mfa") if isinstance(user.get("mfa"), dict) else {}
            mfa_excluded = mfa.get("exclusion") is True
            mfa_configured = mfa.get("configured") is True or user.get("totp_enabled") is True

            if mfa_excluded:
                failing_entities.append(
                    {
                        "id": uid,
                        "name": display_name,
                        "username": username or None,
                        "email": email or None,
                        "resource_type": "jumpcloud_user",
                        "status": "failing",
                        "mfa_configured": mfa_configured,
                        "mfa_exclusion": True,
                        "reason": "JumpCloud user has an active MFA exclusion",
                    }
                )
            elif not mfa_configured:
                failing_entities.append(
                    {
                        "id": uid,
                        "name": display_name,
                        "username": username or None,
                        "email": email or None,
                        "resource_type": "jumpcloud_user",
                        "status": "failing",
                        "mfa_configured": False,
                        "mfa_exclusion": False,
                        "reason": "Active JumpCloud user does not have MFA configured",
                    }
                )
            else:
                passing_entities.append(
                    {
                        "id": uid,
                        "name": display_name,
                        "username": username or None,
                        "email": email or None,
                        "resource_type": "jumpcloud_user",
                        "status": "passing",
                        "mfa_configured": True,
                        "mfa_exclusion": False,
                        "reason": "",
                    }
                )

        total = len(active_users)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "org_id": org_id,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "excluded_users": excluded_users,
            "coverage_percent": round((len(passing_entities) / total) * 100, 1),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": list(ENDPOINTS),
        }

        if not failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "pass",
                checked_at,
                evidence,
                summary="All %d active JumpCloud user(s) have MFA configured" % total,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d active JumpCloud user(s) lack configured MFA or carry an MFA exclusion"
            % (len(failing_entities), total),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "JumpCloud user MFA posture could not be checked",
        )
