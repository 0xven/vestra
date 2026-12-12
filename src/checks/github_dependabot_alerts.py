"""SOC 2 CC7.1: known vulnerabilities in dependencies are detected.

Reads whether Dependabot alerts are enabled for every non-archived repository
in the organization, the same repository scope `github_branch_protection` uses.
Archived repositories are excluded because they accept no new commits and
receive no new alerts; the evidence says how many were left out.

GitHub answers 204 (no body) when alerts are enabled and 404 when they are not.
404 is also what GitHub sends when the token lacks admin read access to a
repository it can still list, so use a token with repository Administration
read; a rejected credential (403) is reported as `check_failed`, never as
"not enabled". When every repository answers 404, or the repository list shows
the token lacks admin on a repository, the result is `check_failed` with a
permission summary, since the 404 cannot then be trusted. An empty population is
also `check_failed`. This evidences that alerting is switched on, not that the
alerts raised are triaged or fixed.

Vendor documentation:
https://docs.github.com/en/rest/repos/repos#check-if-vulnerability-alerts-are-enabled-for-a-repository
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import check_failed

CONTROL_ID = "CC7.1"
CHECK_MODULE = "github_dependabot_alerts"
SCOPE = "Dependabot alerts on every non-archived repository in the organization (archived repositories are excluded)"
ENDPOINTS = ["GET /orgs/{org}/repos", "GET /repos/{owner}/{repo}/vulnerability-alerts"]
NOTE = (
    "GitHub answers 404 when alerts are not enabled, and also when the token lacks admin read access to a "
    "repository it can list. A rejected credential (403) is reported as check_failed."
)


def run(client: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        every_repository = client.list_repositories()
        repositories = [repo for repo in every_repository if not repo.get("archived", False)]
        archived_excluded = len(every_repository) - len(repositories)

        with_alerts: List[str] = []
        without_alerts: List[Dict[str, Any]] = []
        unreadable: List[str] = []
        for repository in repositories:
            name = str(repository.get("name", ""))
            if client.get_vulnerability_alerts_enabled(name):
                with_alerts.append(name)
            else:
                permissions = repository.get("permissions")
                if isinstance(permissions, dict) and permissions.get("admin") is False:
                    unreadable.append(name)
                without_alerts.append({
                    "repository": name,
                    "private": bool(repository.get("private", False)),
                    "reason": "Dependabot alerts are not enabled",
                })

        total = len(repositories)
        evidence = {
            "scope": SCOPE,
            "organization": getattr(client, "organization", "unknown"),
            "repositories_checked": total,
            "repositories_listed_total": len(every_repository),
            "archived_repositories_excluded": archived_excluded,
            "repositories_with_alerts": with_alerts,
            "repositories_without_alerts": without_alerts,
            "endpoints": ENDPOINTS,
            "note": NOTE,
        }
        if total == 0:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "check_failed", checked_at, evidence,
                error="No active repositories were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the token scope",
            )
        if unreadable or len(without_alerts) == total:
            # GitHub answers 404 both for "alerts off" and for "token lacks admin read".
            # When the token is known to lack admin, or every repository answered 404,
            # the answer is not trustworthy as a finding.
            evidence["repositories_token_lacks_admin"] = unreadable
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "check_failed", checked_at, evidence,
                error=(
                    "Every repository answered 'not enabled' or the token lacks admin on %d repositories; GitHub gives "
                    "the same 404 when the token lacks repository Administration read, so the alert setting cannot be "
                    "trusted. Use a token with repository Administration read." % len(unreadable or without_alerts)
                ),
                summary="Dependabot alert settings could not be read with this token's permissions",
            )
        if without_alerts:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "fail", checked_at, evidence,
                summary="%d of %d active repositories do not have Dependabot alerts enabled" % (len(without_alerts), total),
            )
        return CheckResult(
            CONTROL_ID, CHECK_MODULE, "pass", checked_at, evidence,
            summary="Dependabot alerts are enabled on all %d active repositories" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            CONTROL_ID, CHECK_MODULE, checked_at, SCOPE, exc,
            "Dependabot alert settings could not be checked",
        )
