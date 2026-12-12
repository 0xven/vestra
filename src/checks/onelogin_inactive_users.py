"""PCI DSS 8.2.6 / SOC 2 CC6.2: OneLogin inactive accounts disabled within 90 days.

Evaluates every active OneLogin user's `last_login` timestamp against the
90-day inactivity threshold. An active user with no recorded `last_login` or
a `last_login` older than 90 days fails. An empty active-user list returns
`check_failed` rather than silently passing.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.2.6"
CHECK_MODULE = "onelogin_inactive_users"
STALE_AFTER_DAYS = 90
SCOPE = (
    "Active OneLogin user accounts with no recorded sign-in or no sign-in "
    "within the last %d day(s)" % STALE_AFTER_DAYS
)
ENDPOINTS = ["GET /api/2/users"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "OneLogin inactive accounts within 90 day window",
    "description": (
        "Detects active OneLogin user accounts with no recorded sign-in activity "
        "within the last 90 days or accounts that have never signed in."
    ),
    "category": "Identity & Access",
    "provider": "onelogin",
    "sla_hours": 72,
    "remediation_steps": [
        "Review each flagged OneLogin account with its manager or HR to confirm current employment.",
        "Suspend or deactivate dormant accounts for departed staff and unused identities in OneLogin.",
        "For accounts on approved leave, record a time-bound exception with an expiry date in Vestra.",
        "Re-run the OneLogin checks in Vestra after deactivating stale accounts.",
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


def _parse_timestamp(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def run(
    client: Any,
    control_id: str = CONTROL_ID,
    *,
    stale_after_days: int = STALE_AFTER_DAYS,
    now: Optional[datetime] = None,
) -> CheckResult:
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
                "stale_after_days": stale_after_days,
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
                error="No active OneLogin users were returned, so inactivity cannot be evaluated; check API credential permissions",
                summary="Nothing to evaluate; no active OneLogin users returned",
            )

        reference_now = (
            now.astimezone(timezone.utc)
            if now is not None and now.tzinfo is not None
            else (now.replace(tzinfo=timezone.utc) if now is not None else datetime.now(timezone.utc))
        )
        cutoff = reference_now - timedelta(days=stale_after_days)

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for user in active_users:
            uid = str(user.get("id") or user.get("email") or "unknown")
            email = str(user.get("email") or "")
            label = _display_name(user)
            last_seen = _parse_timestamp(user.get("last_login"))
            last_iso = last_seen.isoformat(timespec="seconds").replace("+00:00", "Z") if last_seen else None
            days_inactive = max(0, (reference_now - last_seen).days) if last_seen is not None else None

            if last_seen is not None and last_seen >= cutoff:
                passing_entities.append(
                    {
                        "id": uid,
                        "name": label,
                        "email": email or None,
                        "resource_type": "onelogin_user",
                        "status": "passing",
                        "last_login": last_iso,
                        "days_since_login": days_inactive,
                        "reason": "",
                    }
                )
            else:
                reason = (
                    "Active user has never signed in"
                    if last_seen is None
                    else "No sign-in for %d day(s) (threshold %d days)" % (days_inactive, stale_after_days)
                )
                failing_entities.append(
                    {
                        "id": uid,
                        "name": label,
                        "email": email or None,
                        "resource_type": "onelogin_user",
                        "status": "failing",
                        "last_login": last_iso,
                        "days_since_login": days_inactive,
                        "reason": reason,
                    }
                )

        total = len(active_users)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "region": region,
            "stale_after_days": stale_after_days,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "excluded_users": excluded_users,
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
                summary="All %d active OneLogin user(s) signed in within %d days" % (total, stale_after_days),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d active OneLogin user(s) have not signed in within %d days"
            % (len(failing_entities), total, stale_after_days),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "OneLogin inactive user detection could not run",
        )
