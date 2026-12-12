"""PCI 8.2.6: inactive user accounts removed or disabled within 90 days.

Entra has no concept of "terminated" on its own; that is an HR/personnel fact,
not a directory fact, and correlating it would mean this check reaching into
the separate NullExpert application database, which the evidence pipeline
deliberately never does (KLR-019). What Entra *can* answer honestly is
dormancy: an enabled account with no recent sign-in is the automatable signal
real IdPs expose, and 8.2.6 is the requirement that names it directly.

This check used to be filed under 7.2.5, which is about *application and
system* accounts, not dormant user accounts. `STALE_AFTER_DAYS` is the 90 day
window 8.2.6 states, so a failure here is a requirement failure rather than a
house threshold; the evidence discloses exactly which threshold produced the
result.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now

CONTROL_ID = "8.2.6"
CHECK_MODULE = "entra_stale_accounts"
# The window named by PCI DSS v4.0.1 requirement 8.2.6. Tightening it would
# report failures that are not requirement failures.
STALE_AFTER_DAYS = 90


def _last_sign_in(user: Dict[str, Any]) -> Optional[datetime]:
    raw = (user.get("signInActivity") or {}).get("lastSignInDateTime")
    if not raw:
        return None
    try:
        return datetime.strptime(str(raw)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def run(graph: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        users = graph.get_all(
            "/users",
            {"$select": "id,displayName,userPrincipalName,accountEnabled,userType,signInActivity"},
        )
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=STALE_AFTER_DAYS)

        active_users = [
            user for user in users
            if user.get("accountEnabled") is True and user.get("userType", "Member") == "Member"
        ]
        stale: List[Dict[str, Any]] = []
        for user in active_users:
            last_seen = _last_sign_in(user)
            if last_seen is not None and last_seen >= cutoff:
                continue
            stale.append({
                "id": str(user.get("id", "")),
                "display_name": user.get("displayName"),
                "user_principal_name": user.get("userPrincipalName"),
                "last_sign_in": last_seen.isoformat().replace("+00:00", "Z") if last_seen else None,
                "days_since_sign_in": (now - last_seen).days if last_seen else None,
            })

        status = "pass" if active_users and not stale else "fail"
        evidence = {
            "scope": "Enabled Entra member accounts with no sign-in in the last %d day(s). Entra has no "
                     "'terminated' signal of its own; this is a dormancy proxy, not HR termination data." % STALE_AFTER_DAYS,
            "stale_after_days": STALE_AFTER_DAYS,
            "active_users": len(active_users),
            "stale_account_count": len(stale),
            "stale_accounts": stale,
        }
        summary = (
            "All %d active member account(s) signed in within %d days" % (len(active_users), STALE_AFTER_DAYS)
            if not stale and active_users
            else "%d of %d active member account(s) have not signed in within %d days"
                 % (len(stale), len(active_users), STALE_AFTER_DAYS)
        )
        return CheckResult(CONTROL_ID, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return CheckResult(
            CONTROL_ID,
            CHECK_MODULE,
            "check_failed",
            checked_at,
            {"scope": "Stale account detection", "exception_type": type(exc).__name__},
            error=str(exc) or type(exc).__name__,
            summary="Stale account detection could not run",
        )
