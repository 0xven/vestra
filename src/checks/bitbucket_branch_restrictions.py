"""PCI DSS 6.2.1 / SOC 2 CC8.1: Bitbucket default branches enforce restrictions.

Lists every repository in the configured Bitbucket Cloud workspace and verifies
that branch restriction rules on the repository's default branch require at
least one pull request approval (`require_approvals_to_merge >= 1`), block
force pushes (`force`), and restrict direct pushes (`push`).

An empty repository list returns `check_failed` so missing workspace scopes
never read as compliant.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "6.2.1"
CHECK_MODULE = "bitbucket_branch_restrictions"
MINIMUM_APPROVALS = 1
SCOPE = "Default branch restriction rules across every Bitbucket repository in the workspace"
ENDPOINTS = [
    "GET /2.0/repositories/{workspace}",
    "GET /2.0/repositories/{workspace}/{repo_slug}/branch-restrictions",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Bitbucket default branches enforce pull request restrictions",
    "description": (
        "Verifies that every Bitbucket repository protects its default branch with "
        "pull request approval requirements, blocked force pushes, and restricted direct pushes."
    ),
    "category": "Code & SDLC",
    "provider": "bitbucket",
    "sla_hours": 48,
    "remediation_steps": [
        "Open each flagged Bitbucket repository and navigate to Repository settings > Branch restrictions.",
        "Add a branch restriction matching the default branch that requires at least 1 pull request approval before merge.",
        "Disable force pushes (Prevent rewriting branch history) and restrict direct write access so changes flow through pull requests.",
        "Re-run the Bitbucket checks in Vestra to confirm branch restriction compliance.",
    ],
}


def _matches_default_branch(rule: Dict[str, Any], default_branch: str) -> bool:
    match_kind = str(rule.get("branch_match_kind") or "glob").strip().lower()
    if match_kind == "branching_model":
        branch_type = str(rule.get("branch_type") or "").strip().lower()
        return branch_type in ("production", "development")
    pattern = str(rule.get("pattern") or "").strip()
    return pattern in (default_branch, "*", "**")


def _safe_int(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        repos = client.list_repositories()
        if not isinstance(repos, list) or not all(isinstance(r, dict) for r in repos):
            raise IntegrationError("Bitbucket client returned an invalid repository list", kind="malformed_response")

        workspace = str(getattr(client, "workspace", "unknown"))

        if not repos:
            evidence = {
                "scope": SCOPE,
                "workspace": workspace,
                "minimum_approvals": MINIMUM_APPROVALS,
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
                error="No Bitbucket repositories were returned in this workspace; verify workspace slug and repository:read scope",
                summary="Nothing to evaluate; no Bitbucket repositories returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for repo in repos:
            slug = str(repo.get("slug") or repo.get("name") or "unknown")
            full_name = str(repo.get("full_name") or "%s/%s" % (workspace, slug))
            mainbranch = repo.get("mainbranch") if isinstance(repo.get("mainbranch"), dict) else {}
            default_branch = str(mainbranch.get("name") or "main")

            rules = client.list_branch_restrictions(slug)
            if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
                raise IntegrationError("Bitbucket client returned an invalid branch restrictions list", kind="malformed_response")

            matching = [rule for rule in rules if _matches_default_branch(rule, default_branch)]
            max_approvals = 0
            blocks_force_push = False
            restricts_direct_push = False

            for rule in matching:
                kind = str(rule.get("kind") or "").strip().lower()
                if kind == "require_approvals_to_merge":
                    max_approvals = max(max_approvals, _safe_int(rule.get("value")))
                elif kind == "force":
                    blocks_force_push = True
                elif kind == "push":
                    restricts_direct_push = True

            reasons: List[str] = []
            if not matching:
                reasons.append("Default branch '%s' has no branch restriction rules" % default_branch)
            else:
                if max_approvals < MINIMUM_APPROVALS:
                    reasons.append("requires %d pull request approval(s) (minimum %d)" % (max_approvals, MINIMUM_APPROVALS))
                if not blocks_force_push:
                    reasons.append("force pushes are not restricted")
                if not restricts_direct_push:
                    reasons.append("direct pushes to default branch are not restricted")

            if reasons:
                failing_entities.append(
                    {
                        "id": slug,
                        "name": full_name,
                        "default_branch": default_branch,
                        "resource_type": "bitbucket_repository",
                        "status": "failing",
                        "required_approvals": max_approvals,
                        "blocks_force_push": blocks_force_push,
                        "restricts_direct_push": restricts_direct_push,
                        "reason": "; ".join(reasons),
                    }
                )
            else:
                passing_entities.append(
                    {
                        "id": slug,
                        "name": full_name,
                        "default_branch": default_branch,
                        "resource_type": "bitbucket_repository",
                        "status": "passing",
                        "required_approvals": max_approvals,
                        "blocks_force_push": True,
                        "restricts_direct_push": True,
                        "reason": "",
                    }
                )

        total = len(repos)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "workspace": workspace,
            "minimum_approvals": MINIMUM_APPROVALS,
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
                summary="All %d Bitbucket repository(s) enforce default branch approvals and push restrictions" % total,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d Bitbucket repository(s) lack required default branch restrictions"
            % (len(failing_entities), total),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Bitbucket branch restrictions could not be checked",
        )
