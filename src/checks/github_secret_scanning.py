"""SOC 2 CC6.1: GitHub secret scanning is enabled across active repositories.

Inspects `security_and_analysis` on every non-archived repository in the GitHub
organization and verifies `secret_scanning.status == "enabled"`. Also records
`secret_scanning_push_protection.status` in evidence so reviewers can see push
protection adoption alongside secret scanning coverage.

Archived repositories are excluded because they accept no new commits; the
evidence records how many were excluded. When GitHub omits
`security_and_analysis` for a repository (which happens when the token lacks
repository Administration read or advanced security metadata is not visible),
the check returns `check_failed` rather than reporting an unreadable setting as
disabled or passing. An empty active repository set also returns `check_failed`.

Vendor documentation:
https://docs.github.com/en/rest/repos/repos#get-a-repository
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "CC6.1"
CHECK_MODULE = "github_secret_scanning"
SCOPE = (
    "Secret scanning and push protection status on every non-archived repository "
    "in the GitHub organization (archived repositories are excluded)"
)
ENDPOINTS = ["GET /orgs/{org}/repos", "GET /repos/{owner}/{repo}"]
NOTE = (
    "GitHub returns security_and_analysis only when the token has repository "
    "Administration read permissions and secret scanning metadata is available. "
    "Missing metadata is reported as check_failed rather than disabled."
)


def _status_value(analysis: Dict[str, Any], key: str) -> str:
    section = analysis.get(key)
    if isinstance(section, dict):
        raw = section.get("status")
        if isinstance(raw, str):
            return raw.strip().lower()
    return ""


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        every_repository = client.list_repositories()
        if not isinstance(every_repository, list):
            raise ValueError("Expected a repository list from GitHub")
        for item in every_repository:
            if not isinstance(item, dict):
                raise ValueError("Expected each repository entry to be a JSON object")

        repositories = [repo for repo in every_repository if not repo.get("archived", False)]
        archived_excluded = len(every_repository) - len(repositories)
        organization = getattr(client, "organization", "unknown")
        total = len(repositories)

        if total == 0:
            evidence = {
                "scope": SCOPE,
                "organization": organization,
                "repositories_checked": 0,
                "repositories_listed_total": len(every_repository),
                "archived_repositories_excluded": archived_excluded,
                "repositories_with_secret_scanning_count": 0,
                "repositories_with_secret_scanning": [],
                "repositories_without_secret_scanning_count": 0,
                "repositories_without_secret_scanning": [],
                "push_protection_enabled_count": 0,
                "repositories_without_push_protection_count": 0,
                "repositories_without_push_protection": [],
                "lists_truncated": False,
                "endpoints": ENDPOINTS,
                "note": NOTE,
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No active repositories were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the token scope",
            )

        with_scanning: List[str] = []
        without_scanning: List[Dict[str, Any]] = []
        without_push_protection: List[Dict[str, Any]] = []
        unreadable: List[str] = []
        push_protection_enabled = 0

        for repository in repositories:
            name = str(repository.get("name", ""))
            full_name = str(
                repository.get("full_name")
                or ("%s/%s" % (organization, name) if organization and organization != "unknown" else name)
            )
            analysis = client.get_repo_security_analysis(full_name)
            if not isinstance(analysis, dict):
                raise ValueError("Expected security_and_analysis to be a JSON object")

            scanning_status = _status_value(analysis, "secret_scanning")
            push_status = _status_value(analysis, "secret_scanning_push_protection") or "unknown"

            if scanning_status not in ("enabled", "disabled"):
                unreadable.append(name or full_name)
                continue

            if push_status == "enabled":
                push_protection_enabled += 1
            else:
                without_push_protection.append({
                    "repository": name,
                    "full_name": full_name,
                    "private": bool(repository.get("private", False)),
                    "push_protection_status": push_status,
                })

            if scanning_status == "enabled":
                with_scanning.append(name)
            else:
                without_scanning.append({
                    "repository": name,
                    "full_name": full_name,
                    "private": bool(repository.get("private", False)),
                    "secret_scanning_status": scanning_status,
                    "push_protection_status": push_status,
                    "reason": "Secret scanning is not enabled",
                })

        listed_with, with_truncated = capped(with_scanning)
        listed_without, without_truncated = capped(without_scanning)
        listed_no_push, no_push_truncated = capped(without_push_protection)
        listed_unreadable, unreadable_truncated = capped(unreadable)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "organization": organization,
            "repositories_checked": total,
            "repositories_listed_total": len(every_repository),
            "archived_repositories_excluded": archived_excluded,
            "repositories_with_secret_scanning_count": len(with_scanning),
            "repositories_with_secret_scanning": listed_with,
            "repositories_without_secret_scanning_count": len(without_scanning),
            "repositories_without_secret_scanning": listed_without,
            "push_protection_enabled_count": push_protection_enabled,
            "repositories_without_push_protection_count": len(without_push_protection),
            "repositories_without_push_protection": listed_no_push,
            "lists_truncated": with_truncated or without_truncated or no_push_truncated or unreadable_truncated,
            "endpoints": ENDPOINTS,
            "note": NOTE,
        }

        if unreadable:
            evidence["unreadable_repository_count"] = len(unreadable)
            evidence["unreadable_repositories"] = listed_unreadable
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "GitHub omitted security_and_analysis metadata for %d of %d active repositories; "
                    "verify the token has repository Administration read permissions and GitHub Advanced "
                    "Security visibility" % (len(unreadable), total)
                ),
                summary="GitHub secret scanning metadata could not be read with this token's permissions",
            )

        if without_scanning:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d active repositories do not have secret scanning enabled"
                % (len(without_scanning), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="Secret scanning is enabled on all %d active repositories (%d with push protection)"
            % (total, push_protection_enabled),
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "GitHub secret scanning could not be checked",
        )
