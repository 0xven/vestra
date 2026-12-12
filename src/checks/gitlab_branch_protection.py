"""PCI DSS 6.2.1 / SOC 2 CC8.1: GitLab default branches enforce protection rules.

Lists every non-archived project under the configured GitLab group and verifies
that its default branch has a protection rule that disables force pushes,
blocks direct pushes (requiring merge requests), and restricts who can merge.
An empty active-project inventory returns `check_failed` rather than a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "6.2.1"
CHECK_MODULE = "gitlab_branch_protection"
SCOPE = "Default branch protection rules across every active non-archived GitLab project in the group"
ENDPOINTS = [
    "GET /api/v4/groups/{group_path}/projects",
    "GET /api/v4/projects/{project_id}/protected_branches/{branch}",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "GitLab default branches enforce merge request protection",
    "description": (
        "Verifies that every active non-archived GitLab project protects its default branch "
        "by blocking force pushes, blocking direct pushes, and restricting merge permissions."
    ),
    "category": "Code & SDLC",
    "provider": "gitlab",
    "sla_hours": 48,
    "remediation_steps": [
        "Open each flagged project in GitLab and navigate to Settings > Repository > Protected branches.",
        "Protect the default branch with Allowed to push and merge set to No one so changes require merge requests.",
        "Set Allowed to merge to Maintainers (or authorized reviewers) and disable Allowed to force push.",
        "Archive unmaintained projects that no longer receive commits, then re-run GitLab checks in Vestra.",
    ],
}


def _access_level_value(entry: Any) -> int:
    if not isinstance(entry, dict):
        return -1
    raw = entry.get("access_level")
    if isinstance(raw, bool) or raw is None:
        return -1
    try:
        return int(raw)
    except (TypeError, ValueError):
        return -1


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        projects = client.list_group_projects()
        if not isinstance(projects, list) or not all(isinstance(p, dict) for p in projects):
            raise IntegrationError("GitLab client returned an invalid project list", kind="malformed_response")

        active_projects = [project for project in projects if project.get("archived") is not True]
        archived_excluded = len(projects) - len(active_projects)
        group_path = str(getattr(client, "group_path", "unknown"))

        if not active_projects:
            evidence = {
                "scope": SCOPE,
                "group_path": group_path,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "archived_projects_excluded": archived_excluded,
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
                error="No active GitLab projects were returned in this group; verify group_path and read_api scope",
                summary="Nothing to evaluate; no active GitLab projects returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for project in active_projects:
            pid = str(project.get("id") or project.get("path_with_namespace") or "unknown")
            name = str(project.get("path_with_namespace") or project.get("name") or pid)
            default_branch = str(project.get("default_branch") or "main")
            protection = client.get_protected_branch(pid, default_branch)

            if protection is None:
                failing_entities.append(
                    {
                        "id": pid,
                        "name": name,
                        "default_branch": default_branch,
                        "resource_type": "gitlab_project",
                        "status": "failing",
                        "protected": False,
                        "reason": "Default branch '%s' has no protection rule" % default_branch,
                    }
                )
                continue

            if not isinstance(protection, dict):
                raise IntegrationError("GitLab client returned an invalid protected branch payload", kind="malformed_response")

            reasons: List[str] = []
            allow_force_push = protection.get("allow_force_push") is True
            if allow_force_push:
                reasons.append("force pushes are allowed on default branch")

            push_levels = protection.get("push_access_levels")
            if not isinstance(push_levels, list):
                reasons.append("push access levels are missing")
            else:
                direct_push_levels = [_access_level_value(lvl) for lvl in push_levels if _access_level_value(lvl) > 0]
                if direct_push_levels:
                    reasons.append("direct pushes to default branch are permitted")

            merge_levels = protection.get("merge_access_levels")
            if not isinstance(merge_levels, list) or not any(_access_level_value(lvl) >= 30 for lvl in merge_levels):
                reasons.append("merge permissions are not configured for protected branch")

            if reasons:
                failing_entities.append(
                    {
                        "id": pid,
                        "name": name,
                        "default_branch": default_branch,
                        "resource_type": "gitlab_project",
                        "status": "failing",
                        "protected": True,
                        "allow_force_push": allow_force_push,
                        "reason": "; ".join(reasons),
                    }
                )
            else:
                passing_entities.append(
                    {
                        "id": pid,
                        "name": name,
                        "default_branch": default_branch,
                        "resource_type": "gitlab_project",
                        "status": "passing",
                        "protected": True,
                        "allow_force_push": False,
                        "reason": "",
                    }
                )

        total = len(active_projects)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "group_path": group_path,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "archived_projects_excluded": archived_excluded,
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
                summary="All %d active GitLab project(s) protect their default branch against direct and force pushes" % total,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d active GitLab project(s) lack required default branch protection"
            % (len(failing_entities), total),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "GitLab branch protection could not be checked",
        )
