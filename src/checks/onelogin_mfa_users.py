"""PCI DSS 8.4.2 / SOC 2 CC6.1: OneLogin active users have MFA enrolled.

Lists OneLogin directory users, filters to active accounts (status 1 / ACTIVE),
and checks enrolled MFA devices for every active user. An empty active-user
list returns `check_failed` rather than silently passing.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.4.2"
CHECK_MODULE = "onelogin_mfa_users"
SCOPE = "Active MFA device enrollment across every active OneLogin user"
ENDPOINTS = [
    "GET /api/2/users",
    "GET /api/2/mfa/users/{user_id}/devices",
]
INACTIVE_DEVICE_STATES = frozenset({"pending", "disabled", "inactive", "revoked"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "OneLogin active users have MFA devices enrolled",
    "description": (
        "Verifies that every active OneLogin directory user has at least one "
        "active multi-factor authentication device enrolled."
    ),
    "category": "Identity & Access",
    "provider": "onelogin",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the OneLogin Admin Portal and navigate to Security > Policies > User Policies.",
        "Require OTP or WebAuthn multi-factor authentication for all active user policies.",
        "Follow up with each listed active user to enroll an approved MFA device in OneLogin.",
        "Re-run the OneLogin checks in Vestra to confirm 100% active user MFA enrollment.",
    ],
}


def _is_active_user(user: Dict[str, Any]) -> bool:
    status = user.get("status")
    if status is None:
        return True
    if isinstance(status, int) and not isinstance(status, bool):
        return status == 1
    return str(status).strip().lower() in ("1", "active")


def _display_name(user: Dict[str, Any]) -> str:
    first = str(user.get("firstname") or "").strip()
    last = str(user.get("lastname") or "").strip()
    full = ("%s %s" % (first, last)).strip()
    if full:
        return full
    return str(user.get("email") or user.get("username") or user.get("id") or "unknown")


def _active_devices(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    active: List[Dict[str, Any]] = []
    for device in devices:
        if not isinstance(device, dict):
            raise IntegrationError("Expected an MFA device object from OneLogin", kind="malformed_response")
        if device.get("active") is False:
            continue
        state = str(device.get("status") or "active").strip().lower()
        if state in INACTIVE_DEVICE_STATES:
            continue
        active.append(device)
    return active


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        users = client.list_users()
        if not isinstance(users, list) or not all(isinstance(u, dict) for u in users):
            raise IntegrationError("OneLogin client returned an invalid user list", kind="malformed_response")

        active_users = [user for user in users if _is_active_user(user)]
        excluded_users = len(users) - len(active_users)
        region = str(getattr(client, "region", "unknown"))

        if not active_users:
            evidence = {
                "scope": SCOPE,
                "region": region,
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
                error="No active OneLogin users were returned, so MFA coverage cannot be evidenced; check API credential permissions",
                summary="Nothing to evaluate; no active OneLogin users returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for user in active_users:
            uid = str(user.get("id") or user.get("email") or "unknown")
            email = str(user.get("email") or "")
            label = _display_name(user)
            devices = client.list_user_mfa_devices(uid)
            if not isinstance(devices, list):
                raise IntegrationError("OneLogin client returned a non-list MFA device payload", kind="malformed_response")
            enrolled = _active_devices(devices)
            if enrolled:
                passing_entities.append(
                    {
                        "id": uid,
                        "name": label,
                        "email": email or None,
                        "resource_type": "onelogin_user",
                        "status": "passing",
                        "mfa_device_count": len(enrolled),
                        "reason": "",
                    }
                )
            else:
                failing_entities.append(
                    {
                        "id": uid,
                        "name": label,
                        "email": email or None,
                        "resource_type": "onelogin_user",
                        "status": "failing",
                        "mfa_device_count": 0,
                        "reason": "Active OneLogin user has no active MFA device enrolled",
                    }
                )

        total = len(active_users)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "region": region,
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
                summary="All %d active OneLogin user(s) have an active MFA device enrolled" % total,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d active OneLogin user(s) do not have an active MFA device enrolled"
            % (len(failing_entities), total),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "OneLogin MFA user coverage could not be checked",
        )
