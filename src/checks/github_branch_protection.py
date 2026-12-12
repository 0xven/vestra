"""Control 6.2.1: production code reaches the default branch through review.

Reads branch protection on the default branch of every active repository in the
organization and fails when a repository allows unreviewed changes. Archived
repositories are excluded because they accept no new commits.

Vendor documentation:
https://docs.github.com/en/rest/branches/branch-protection
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now

CONTROL_ID = "6.2.1"
CHECK_MODULE = "github_branch_protection"
MINIMUM_REVIEWERS = 1


def _finding(repository: Dict[str, Any], reason: str) -> Dict[str, Any]:
    return {
        "repository": str(repository.get("name", "unknown")),
        "default_branch": str(repository.get("default_branch", "unknown")),
        "private": bool(repository.get("private", False)),
        "reason": reason,
    }


def run(client: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        repositories = [repo for repo in client.list_repositories() if not repo.get("archived", False)]
        findings: List[Dict[str, Any]] = []
        compliant: List[str] = []

        for repository in repositories:
            name = str(repository.get("name", ""))
            branch = str(repository.get("default_branch") or "main")
            protection = client.get_branch_protection(name, branch)

            if not protection:
                findings.append(_finding(repository, "Default branch has no protection rule"))
                continue

            reviews = protection.get("required_pull_request_reviews") or {}
            approvals = int(reviews.get("required_approving_review_count") or 0)
            status_checks = protection.get("required_status_checks") or {}
            contexts = list(status_checks.get("contexts") or status_checks.get("checks") or [])
            force_pushes = bool((protection.get("allow_force_pushes") or {}).get("enabled", False))

            reasons = []
            if approvals < MINIMUM_REVIEWERS:
                reasons.append("requires %d approving review(s)" % approvals)
            if not contexts:
                reasons.append("no required status checks")
            if force_pushes:
                reasons.append("force pushes are allowed")

            if reasons:
                findings.append(_finding(repository, "; ".join(reasons)))
            else:
                compliant.append(name)

        total = len(repositories)
        status = "pass" if total > 0 and not findings else "fail"
        evidence = {
            "scope": "Default branch of every non-archived repository in the organization",
            "organization": getattr(client, "organization", "unknown"),
            "minimum_required_reviewers": MINIMUM_REVIEWERS,
            "repositories_checked": total,
            "compliant_repositories": compliant,
            "findings": findings,
            "endpoints": [
                "GET /orgs/{org}/repos",
                "GET /repos/{owner}/{repo}/branches/{branch}/protection",
            ],
        }
        if total == 0:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "fail", checked_at, evidence,
                summary="No repositories were returned, so review enforcement could not be evidenced",
            )
        summary = (
            "All %d active repositories require review before merge" % total
            if status == "pass"
            else "%d of %d active repositories allow unreviewed changes" % (len(findings), total)
        )
        return CheckResult(CONTROL_ID, CHECK_MODULE, status, checked_at, evidence, summary=summary)
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return CheckResult(
            CONTROL_ID,
            CHECK_MODULE,
            "check_failed",
            checked_at,
            {"scope": "Branch protection", "exception_type": type(exc).__name__},
            error=str(exc) or type(exc).__name__,
            summary="Branch protection could not be checked",
        )
