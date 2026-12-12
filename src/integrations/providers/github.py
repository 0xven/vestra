"""GitHub REST connector.

Written against the GitHub REST API documentation for branch protection:
https://docs.github.com/en/rest/branches/branch-protection

Endpoints used, all read-only:
  GET /orgs/{org}
  GET /orgs/{org}/repos
  GET /repos/{owner}/{repo}
  GET /repos/{owner}/{repo}/branches/{branch}/protection
  GET /repos/{owner}/{repo}/vulnerability-alerts

Required token permissions: repository administration read and metadata read.
Branch protection and the Dependabot alerts setting are only readable by an
admin of the repository, which is why a 403 is reported as a credential
problem rather than as a passing check. The organization's two-factor
requirement (`two_factor_requirement_enabled` on GET /orgs/{org}) is returned
only to organization owners; a classic token needs the admin:org scope to read
it. NullExpert only ever sends GET, whatever the scope allows.
"""

import urllib.parse
from typing import Any, Dict, List, Optional

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderSpec
from src.integrations.http import JsonHttpClient, next_link

API_VERSION = "2022-11-28"
#  Hard ceiling on repository pages (100 each). Hitting it is a failure, never a partial list.
MAX_PAGES = 50


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")

SPEC = ProviderSpec(
    id="github",
    name="GitHub",
    vendor="GitHub, Inc.",
    docs_url="https://docs.github.com/en/rest/branches/branch-protection",
    auth="bearer_token",
    api_root="https://api.github.com",
    required_scopes=["repo:read", "administration:read", "metadata:read", "organization_administration:read"],
    capabilities=[
        "repository inventory", "branch protection state",
        "organization two-factor requirement", "Dependabot alert enablement",
        "exposed-credential scanning",
    ],
    required_env=["NULLEXPERT_GITHUB_TOKEN"],
    required_config=["organization"],
)


class GitHubClient:
    def __init__(
        self,
        organization: str,
        token_env_var: str = "NULLEXPERT_GITHUB_TOKEN",
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        if not organization:
            raise IntegrationError("GitHub organization is not configured", kind="credential_error")
        self.organization = organization
        auth = BearerTokenAuth(None if token_value else token_env_var, SPEC.name, direct_value=token_value)
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "Vestra-Compliance/0.3",
        }
        headers.update(auth.headers())
        self._http = http or JsonHttpClient(SPEC.api_root, headers)

    def get_organization(self) -> Dict[str, Any]:
        """The organization object. `two_factor_requirement_enabled` is present only
        when the token belongs to an organization owner, so callers must treat an
        absent or null value as "not readable", never as "off"."""
        payload = self._http.get("/orgs/%s" % _q(self.organization))
        if not isinstance(payload, dict):
            raise IntegrationError("Expected an organization object from GitHub", kind="malformed_response")
        return payload

    def list_repositories(self, per_page: int = 100) -> List[Dict[str, Any]]:
        """Every repository of the organization, following Link rel="next" pages.

        More than `MAX_PAGES` pages raises instead of returning a partial list,
        because a partial inventory must never read as a pass.
        """
        repositories: List[Dict[str, Any]] = []
        path = "/orgs/%s/repos" % _q(self.organization)
        params: Optional[Dict[str, Any]] = {"per_page": per_page, "type": "all"}
        for _page in range(MAX_PAGES):
            payload, headers = self._http.get_page(path, params)
            if not isinstance(payload, list):
                raise IntegrationError("Expected a repository list from GitHub", kind="malformed_response")
            repositories.extend(payload)
            following = next_link(headers)
            if not following:
                return repositories
            path, params = following, None
        raise IntegrationError(
            "GitHub repository list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def get_branch_protection(self, repository: str, branch: str) -> Optional[Dict[str, Any]]:
        """Returns the protection object, or None when the branch is unprotected.

        GitHub answers 404 for a branch with no protection configured. That is a
        meaningful compliance answer, not a transport failure.
        """
        try:
            payload = self._http.get("/repos/%s/%s/branches/%s/protection" % (_q(self.organization), _q(repository), urllib.parse.quote(str(branch), safe="/")))
        except IntegrationError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a protection object from GitHub", kind="malformed_response")
        return payload

    def get_vulnerability_alerts_enabled(self, repository: str) -> bool:
        """True when Dependabot alerts are enabled for the repository.

        GitHub answers 204 (no body) when enabled and 404 when not. A token that
        lacks admin read on the repository is answered 403, which the transport
        raises as a credential error, so it never reads as "not enabled".
        """
        status = self._http.get_status("/repos/%s/%s/vulnerability-alerts" % (_q(self.organization), _q(repository)))
        if status == 204:
            return True
        if status == 404:
            return False
        raise IntegrationError(
            "Unexpected HTTP %d from the vulnerability alerts endpoint" % status,
            kind="malformed_response", status=status,
        )

    def get_repo_security_analysis(self, repo_full_name: str) -> Dict[str, Any]:
        """Returns the `security_and_analysis` object from repository metadata.

        Accepts either `"owner/repo"` or a bare repository name within
        `self.organization`. GitHub omits `security_and_analysis` (or returns
        null) when the token lacks repository Administration read or advanced
        security metadata is unavailable; an empty dict is returned so callers
        can treat it as unreadable rather than silently passing.
        """
        text = str(repo_full_name or "").strip()
        if "/" in text:
            owner, repo = text.split("/", 1)
        else:
            owner, repo = self.organization, text
        if not owner or not repo:
            raise IntegrationError("Invalid GitHub repository identifier", kind="malformed_response")
        payload = self._http.get("/repos/%s/%s" % (_q(owner), _q(repo)))
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a repository object from GitHub", kind="malformed_response")
        analysis = payload.get("security_and_analysis")
        if analysis is None:
            return {}
        if not isinstance(analysis, dict):
            raise IntegrationError("Expected security_and_analysis to be an object", kind="malformed_response")
        return analysis


class DemoGitHubClient:
    """Deterministic fixtures. Only used behind an explicit demo trigger."""

    organization = "example-org"

    def get_organization(self) -> Dict[str, Any]:
        return {"login": self.organization, "two_factor_requirement_enabled": True}

    def get_vulnerability_alerts_enabled(self, repository: str) -> bool:
        # marketing-site never had alerts switched on. legacy-import is also off,
        # but it is archived and so outside the check's scope.
        return repository in ("payments-api", "ledger-worker")

    def list_repositories(self, per_page: int = 100) -> List[Dict[str, Any]]:
        return [
            {"name": "payments-api", "default_branch": "main", "archived": False, "private": True},
            {"name": "ledger-worker", "default_branch": "main", "archived": False, "private": True},
            {"name": "marketing-site", "default_branch": "main", "archived": False, "private": False},
            {"name": "legacy-import", "default_branch": "master", "archived": True, "private": True},
        ]

    def get_branch_protection(self, repository: str, branch: str) -> Optional[Dict[str, Any]]:
        if repository == "payments-api":
            return {
                "enabled": True,
                "required_pull_request_reviews": {"required_approving_review_count": 2, "dismiss_stale_reviews": True, "require_code_owner_reviews": True},
                "required_status_checks": {"strict": True, "contexts": ["build", "test"]},
                "enforce_admins": {"enabled": True},
                "allow_force_pushes": {"enabled": False},
            }
        if repository == "ledger-worker":
            return {
                "enabled": True,
                "required_pull_request_reviews": {"required_approving_review_count": 1, "dismiss_stale_reviews": False, "require_code_owner_reviews": False},
                "required_status_checks": {"strict": False, "contexts": []},
                "enforce_admins": {"enabled": False},
                "allow_force_pushes": {"enabled": True},
            }
        return None

    def get_repo_security_analysis(self, repo_full_name: str) -> Dict[str, Any]:
        repo = str(repo_full_name or "").split("/", 1)[-1]
        if repo == "payments-api":
            return {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            }
        if repo == "ledger-worker":
            return {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            }
        return {
            "secret_scanning": {"status": "disabled"},
            "secret_scanning_push_protection": {"status": "disabled"},
        }
