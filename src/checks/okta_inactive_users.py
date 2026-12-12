"""PCI 8.2.6 / SOC 2 CC6.2: inactive Okta user accounts removed or disabled within 90 days.

Evaluates every active Okta user's `lastLogin` timestamp against the 90-day
inactivity window specified by PCI DSS v4.0.1 requirement 8.2.6. An active user
with no recorded `lastLogin` or a `lastLogin` older than 90 days fails the check.
An empty active-user list returns `check_failed` rather than a false pass.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "8.2.6"
CHECK_MODULE = "okta_inactive_users"
# The inactivity window named by PCI DSS v4.0.1 requirement 8.2.6.
STALE_AFTER_DAYS = 90
SCOPE = (
    "Active Okta user accounts with no recorded lastLogin or no sign-in in the last %d day(s)"
    % STALE_AFTER_DAYS
)
ENDPOINTS = [
    'GET /api/v1/users?filter=status eq "ACTIVE"',
]


def _display_name(profile: Dict[str, Any]) -> str:
    first = str(profile.get("firstName") or "").strip()
    last = str(profile.get("lastName") or "").strip()
    full = ("%s %s" % (first, last)).strip()
    if full:
        return full
    return str(profile.get("displayName") or profile.get("login") or profile.get("email") or "unknown")


def _parse_last_login(raw: Any) -> Optional[datetime]:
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
        users = client.list_active_users()
        if not isinstance(users, list):
            raise ValueError("Okta client returned non-list payload for users")

        active_users: List[Dict[str, Any]] = []
        for user in users:
            if not isinstance(user, dict):
                raise ValueError("Expected user object from Okta")
            if str(user.get("status") or "ACTIVE").upper() == "ACTIVE":
                active_users.append(user)

        total = len(active_users)
        if total == 0:
            evidence = {
                "scope": SCOPE,
                "domain": getattr(client, "domain", "unknown"),
                "stale_after_days": stale_after_days,
                "total": 0,
                "active_users": 0,
                "stale_user_count": 0,
                "stale_users": [],
                "lists_truncated": False,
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

        reference_now = (
            now.astimezone(timezone.utc) if now is not None and now.tzinfo is not None
            else (now.replace(tzinfo=timezone.utc) if now is not None else datetime.now(timezone.utc))
        )
        cutoff = reference_now - timedelta(days=stale_after_days)

        stale: List[Dict[str, Any]] = []
        for user in active_users:
            last_seen = _parse_last_login(user.get("lastLogin"))
            if last_seen is not None and last_seen >= cutoff:
                continue
            profile = user.get("profile") if isinstance(user.get("profile"), dict) else {}
            days_inactive = (reference_now - last_seen).days if last_seen is not None else None
            stale.append(
                {
                    "id": str(user.get("id") or ""),
                    "login": str(profile.get("login") or ""),
                    "email": str(profile.get("email") or ""),
                    "display_name": _display_name(profile),
                    "last_login": last_seen.isoformat(timespec="seconds").replace("+00:00", "Z") if last_seen else None,
                    "days_since_login": days_inactive,
                    "reason": "Never signed in" if last_seen is None else "No sign-in for %d day(s)" % days_inactive,
                }
            )

        listed_stale, stale_truncated = capped(stale)
        status = "pass" if not stale else "fail"
        evidence = {
            "scope": SCOPE,
            "domain": getattr(client, "domain", "unknown"),
            "stale_after_days": stale_after_days,
            "total": total,
            "active_users": total,
            "stale_user_count": len(stale),
            "stale_users": listed_stale,
            "lists_truncated": stale_truncated,
            "endpoints": list(ENDPOINTS),
        }
        summary = (
            "All %d active Okta user(s) signed in within %d days" % (total, stale_after_days)
            if status == "pass"
            else "%d of %d active Okta user(s) have not signed in within %d days"
            % (len(stale), total, stale_after_days)
        )
        return CheckResult(control_id, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Okta inactive user detection could not run",
        )
