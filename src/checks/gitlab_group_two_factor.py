"""SOC 2 CC6.1: GitLab group requires two-factor authentication for all members.

Reads `require_two_factor_authentication` on the configured GitLab group.
When the field is omitted or null (such as when the token does not belong to a
Group Owner or Maintainer), the check returns `check_failed` rather than
guessing or silently passing.
"""

from typing import Any, Dict

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "CC6.1"
CHECK_MODULE = "gitlab_group_two_factor"
SCOPE = "Group-wide two-factor authentication enforcement setting on the configured GitLab group"
ENDPOINTS = ["GET /api/v4/groups/{group_path}"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "GitLab group requires two-factor authentication",
    "description": (
        "Verifies that the configured GitLab group enforces two-factor "
        "authentication for every group member."
    ),
    "category": "Code & SDLC",
    "provider": "gitlab",
    "sla_hours": 24,
    "remediation_steps": [
        "Open your GitLab group as an Owner and navigate to Settings > General > Permissions and group features.",
        "Enable Require all users in this group to set up two-factor authentication.",
        "Configure an appropriate grace period and save the group settings.",
        "Re-run the GitLab checks in Vestra using an Owner or Maintainer read_api token to verify enforcement.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        group = client.get_group()
        if not isinstance(group, dict):
            raise IntegrationError("GitLab client returned an invalid group object", kind="malformed_response")

        group_path = str(group.get("full_path") or getattr(client, "group_path", "unknown"))
        group_id = str(group.get("id") or group_path)
        group_name = str(group.get("name") or group_path)
        setting = group.get("require_two_factor_authentication")

        if setting is None:
            evidence = {
                "scope": SCOPE,
                "group_path": group_path,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "require_two_factor_authentication": None,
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
                error="GitLab omitted require_two_factor_authentication on the group response; verify the token belongs to a Group Owner or Maintainer",
                summary="GitLab group two-factor setting is not readable with this token",
            )

        if not isinstance(setting, bool):
            raise IntegrationError(
                "GitLab returned a non-boolean require_two_factor_authentication value",
                kind="malformed_response",
            )

        entity = {
            "id": group_id,
            "name": group_name,
            "full_path": group_path,
            "resource_type": "gitlab_group",
            "status": "passing" if setting else "failing",
            "require_two_factor_authentication": setting,
            "two_factor_grace_period": group.get("two_factor_grace_period"),
            "reason": "" if setting else "GitLab group does not require two-factor authentication for all members",
        }
        listed_entities, truncated = capped([entity])

        evidence = {
            "scope": SCOPE,
            "group_path": group_path,
            "total": 1,
            "passing_count": 1 if setting else 0,
            "failing_count": 0 if setting else 1,
            "require_two_factor_authentication": setting,
            "two_factor_grace_period": group.get("two_factor_grace_period"),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": list(ENDPOINTS),
        }

        if setting:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "pass",
                checked_at,
                evidence,
                summary="GitLab group '%s' requires two-factor authentication for all members" % group_path,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="GitLab group '%s' does not enforce two-factor authentication" % group_path,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "GitLab group two-factor enforcement could not be checked",
        )
