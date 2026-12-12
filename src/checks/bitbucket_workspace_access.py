"""SOC 2 CC6.1, CC6.3: Bitbucket workspace privacy and least-privilege owners.

Evaluates the configured Bitbucket Cloud workspace and its member permissions:
1. The workspace itself is private (`is_private == True`).
2. Workspace owner assignments stay within least-privilege bounds (1 to 5).

An empty workspace permission list or unreadable workspace privacy field
returns `check_failed` rather than silently passing.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "CC6.1"
CHECK_MODULE = "bitbucket_workspace_access"
MAX_OWNERS = 5
SCOPE = "Bitbucket workspace privacy setting and workspace owner least-privilege governance"
ENDPOINTS = [
    "GET /2.0/workspaces/{workspace}",
    "GET /2.0/workspaces/{workspace}/permissions",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Bitbucket workspace is private and limits workspace owners",
    "description": (
        "Verifies that the Bitbucket Cloud workspace is private and keeps "
        "workspace owner assignments within least-privilege bounds (1 to 5 owners)."
    ),
    "category": "Code & SDLC",
    "provider": "bitbucket",
    "sla_hours": 24,
    "remediation_steps": [
        "Open your Bitbucket Cloud workspace and go to Settings > Workspace settings to confirm the workspace is private.",
        "Navigate to Settings > User directory and User groups to review every account holding Workspace Administrator / Owner rights.",
        "Downgrade excess workspace owners to scoped repository or project roles so at most 5 owners remain.",
        "Re-run the Bitbucket checks in Vestra to confirm workspace access governance passes.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        workspace = client.get_workspace()
        permissions = client.list_workspace_permissions()

        if not isinstance(workspace, dict):
            raise IntegrationError("Bitbucket client returned an invalid workspace object", kind="malformed_response")
        if not isinstance(permissions, list) or not all(isinstance(p, dict) for p in permissions):
            raise IntegrationError("Bitbucket client returned an invalid workspace permissions list", kind="malformed_response")

        slug = str(workspace.get("slug") or getattr(client, "workspace", "unknown"))
        ws_name = str(workspace.get("name") or slug)
        is_private = workspace.get("is_private")

        if is_private is None or not permissions:
            error_msg = (
                "Bitbucket workspace privacy setting was not returned; verify workspace:read scope"
                if is_private is None
                else "No Bitbucket workspace member permissions were returned; verify membership:read scope"
            )
            evidence = {
                "scope": SCOPE,
                "workspace": slug,
                "workspace_private": is_private,
                "owner_count": 0,
                "max_owners": MAX_OWNERS,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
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
                error=error_msg,
                summary="Nothing to evaluate; incomplete Bitbucket workspace access data",
            )

        if not isinstance(is_private, bool):
            raise IntegrationError("Bitbucket returned a non-boolean is_private flag", kind="malformed_response")

        owners = [
            entry
            for entry in permissions
            if str(entry.get("permission") or "").strip().lower() == "owner"
        ]
        owner_count = len(owners)
        excess_owners = owner_count > MAX_OWNERS

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        ws_entity = {
            "id": "workspace:%s" % slug,
            "name": ws_name,
            "resource_type": "bitbucket_workspace",
            "status": "passing" if is_private else "failing",
            "is_private": is_private,
            "reason": "" if is_private else "Bitbucket workspace is publicly visible instead of private",
        }
        (passing_entities if is_private else failing_entities).append(ws_entity)

        if owner_count == 0:
            failing_entities.append(
                {
                    "id": "owners:%s" % slug,
                    "name": "Bitbucket Workspace Owners (%s)" % slug,
                    "resource_type": "bitbucket_workspace_policy",
                    "status": "failing",
                    "owner_count": 0,
                    "max_owners": MAX_OWNERS,
                    "reason": "No Bitbucket workspace owner was reported; verify membership permissions",
                }
            )

        for entry in permissions:
            perm = str(entry.get("permission") or "member").strip().lower()
            user = entry.get("user") if isinstance(entry.get("user"), dict) else {}
            uid = str(user.get("account_id") or user.get("uuid") or user.get("nickname") or "unknown")
            label = str(user.get("display_name") or user.get("nickname") or uid)
            if perm == "owner" and excess_owners:
                failing_entities.append(
                    {
                        "id": uid,
                        "name": label,
                        "resource_type": "bitbucket_member",
                        "status": "failing",
                        "permission": perm,
                        "reason": (
                            "Workspace has %d owners, exceeding the least-privilege limit of %d"
                            % (owner_count, MAX_OWNERS)
                        ),
                    }
                )
            else:
                passing_entities.append(
                    {
                        "id": uid,
                        "name": label,
                        "resource_type": "bitbucket_member",
                        "status": "passing",
                        "permission": perm,
                        "reason": "",
                    }
                )

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "workspace": slug,
            "workspace_private": is_private,
            "member_count": len(permissions),
            "owner_count": owner_count,
            "max_owners": MAX_OWNERS,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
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
                summary="Bitbucket workspace '%s' is private with %d owner(s) across %d member(s)"
                % (slug, owner_count, len(permissions)),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="Bitbucket workspace '%s' failed access governance (%d failing item(s))"
            % (slug, len(failing_entities)),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Bitbucket workspace access posture could not be checked",
        )
