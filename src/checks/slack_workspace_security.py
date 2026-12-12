"""SOC 2 CC6.1: active human Slack workspace members have two-factor authentication enabled.

Lists every user in the Slack workspace, excludes deactivated accounts, bot
users, app users, and Slackbot, and verifies that every remaining active human
member has `has_2fa=True`.

Truth boundary: Slack includes `has_2fa` on `users.list` only on paid workspaces
and when the token is permitted to view 2FA status. If `has_2fa` is omitted,
this check returns `check_failed` rather than silently passing or misreporting
2FA as disabled.

Vendor documentation:
https://api.slack.com/methods/users.list
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "CC6.1"
CHECK_MODULE = "slack_workspace_security"
SCOPE = "Two-factor authentication status for every active non-bot human member in the Slack workspace"
ENDPOINTS = ["GET https://slack.com/api/users.list"]


def _is_active_human(member: Dict[str, Any]) -> bool:
    if bool(member.get("deleted", False)):
        return False
    if bool(member.get("is_bot", False)):
        return False
    if bool(member.get("is_app_user", False)):
        return False
    if str(member.get("id") or "").strip().upper() == "USLACKBOT":
        return False
    return True


def _finding(member: Dict[str, Any]) -> Dict[str, Any]:
    profile = member.get("profile") if isinstance(member.get("profile"), dict) else {}
    return {
        "id": str(member.get("id") or "unknown"),
        "name": str(member.get("name") or ""),
        "real_name": str(member.get("real_name") or profile.get("real_name") or ""),
        "email": str(profile.get("email") or ""),
        "is_admin": bool(member.get("is_admin", False)),
        "has_2fa": False,
        "reason": "Two-factor authentication is not enabled",
    }


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        members = client.list_workspace_members()
        if not isinstance(members, list):
            raise ValueError("Slack client returned a non-list workspace members payload")

        active_humans: List[Dict[str, Any]] = []
        excluded_accounts = 0
        for member in members:
            if not isinstance(member, dict):
                raise ValueError("Slack workspace member entry must be an object")
            if _is_active_human(member):
                active_humans.append(member)
            else:
                excluded_accounts += 1

        with_2fa = 0
        findings: List[Dict[str, Any]] = []
        unreadable: List[str] = []

        for member in active_humans:
            has_2fa = member.get("has_2fa")
            if has_2fa is None:
                unreadable.append(str(member.get("id") or member.get("name") or "unknown"))
                continue
            if not isinstance(has_2fa, bool):
                raise ValueError("Slack returned a non-boolean has_2fa value")
            if has_2fa:
                with_2fa += 1
            else:
                findings.append(_finding(member))

        total = len(active_humans)
        listed_findings, findings_truncated = capped(findings)
        listed_unreadable, unreadable_truncated = capped(unreadable)
        evidence = {
            "scope": SCOPE,
            "total": total,
            "members_evaluated": total,
            "with_2fa_count": with_2fa,
            "without_2fa_count": len(findings),
            "unreadable_2fa_count": len(unreadable),
            "unreadable_members": listed_unreadable,
            "excluded_accounts": excluded_accounts,
            "findings": listed_findings,
            "lists_truncated": findings_truncated or unreadable_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No active human Slack members were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the Slack token scope",
            )

        if findings:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d active human Slack members do not have two-factor authentication enabled"
                % (len(findings), total),
            )

        if unreadable:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "Slack did not return has_2fa for %d of %d active human members. "
                    "A paid Slack workspace and authorized token scope are required to evidence 2FA."
                    % (len(unreadable), total)
                ),
                summary="Slack two-factor authentication status could not be read for all active members",
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d active human Slack members have two-factor authentication enabled" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Slack workspace two-factor authentication could not be checked",
        )
