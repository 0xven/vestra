"""GitLab REST API v4 connector.

Written against the GitLab REST API documentation:
https://docs.gitlab.com/ee/api/rest/

Endpoints used, all read-only:
  GET /api/v4/groups/{group_path}
  GET /api/v4/groups/{group_path}/projects
  GET /api/v4/projects/{project_id}/protected_branches/{branch}

Authentication uses a read-only GitLab Group or Personal Access Token sent via
the `PRIVATE-TOKEN` HTTP header. Self-managed HTTPS base URLs are validated
against SSRF guards before any request is issued.
"""

import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, next_link, validate_public_https_url

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_GITLAB_TOKEN"
MAX_PAGES = 50
DEFAULT_PER_PAGE = 100
USER_AGENT = "Vestra-Compliance/0.3"


def _q(value: Any) -> str:
    return urllib.parse.quote(str(value), safe="")


def _header(headers: Any, name: str) -> Optional[str]:
    if headers is None:
        return None
    try:
        for key in headers.keys():
            if str(key).lower() == name.lower():
                val = str(headers[key]).strip()
                return val or None
    except AttributeError:
        return None
    return None


def normalize_base_url(base_url: str) -> str:
    """Validate and normalize a GitLab HTTPS base URL (stripping any /api/v4 suffix)."""
    validated = validate_public_https_url(base_url, label="GitLab base_url")
    if validated.lower().endswith("/api/v4"):
        validated = validated[:-7]
    return validated.rstrip("/")


def validate_group_path(group_path: str) -> str:
    """Validate a GitLab group path or nested subgroup path."""
    if not isinstance(group_path, str):
        raise IntegrationError("GitLab group_path must be a string", kind="invalid_config")
    cleaned = group_path.strip().strip("/")
    if not cleaned:
        raise ProviderNotConfiguredError("GitLab group_path is not configured.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise IntegrationError("GitLab group_path contains invalid whitespace or control characters", kind="invalid_config")
    if ".." in cleaned or "?" in cleaned or "#" in cleaned or "\\" in cleaned:
        raise IntegrationError("GitLab group_path contains disallowed characters", kind="invalid_config")
    return cleaned


SPEC = ProviderSpec(
    id="gitlab",
    name="GitLab",
    vendor="GitLab Inc.",
    docs_url="https://docs.gitlab.com/ee/api/rest/",
    auth="api_key_header",
    api_root="https://gitlab.com/api/v4",
    required_scopes=[
        "read:api",
        "read:repository",
    ],
    capabilities=[
        "group two-factor authentication posture",
        "project inventory",
        "default branch protection review",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["base_url", "group_path"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Source Control & CI/CD",
    "summary": (
        "Reads GitLab group two-factor authentication enforcement, active projects, "
        "and default branch protection settings."
    ),
    "setup_steps": [
        "Sign in to GitLab (gitlab.com or your self-managed HTTPS instance) as a Group Owner or Maintainer.",
        "Create a Group Access Token or Personal Access Token granted only the read_api scope.",
        "Identify your GitLab HTTPS base URL (such as https://gitlab.com) and exact group path.",
        "Enter the base URL, group path, and token below, then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "base_url",
            "label": "GitLab base URL",
            "placeholder": "https://gitlab.com",
            "required": True,
            "help_text": "HTTPS base URL for GitLab.com or your self-managed GitLab server.",
        },
        {
            "name": "group_path",
            "label": "Group path",
            "placeholder": "acme-org",
            "required": True,
            "help_text": "Exact GitLab group path or subgroup path (for example acme-org or acme-org/platform).",
        },
    ],
    "secret_fields": [
        {
            "name": "access_token",
            "label": "GitLab access token",
            "placeholder": "glpat-...",
            "help_text": "Write-only GitLab read_api token sent via PRIVATE-TOKEN and stored encrypted with pgcrypto.",
        },
    ],
}


class GitLabClient:
    """Read-only HTTPS client for the GitLab REST API v4."""

    def __init__(
        self,
        base_url: str,
        group_path: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.base_url = normalize_base_url(base_url)
        self.group_path = validate_group_path(group_path)
        self.api_root = self.base_url
        self._cache: Optional[Any] = None

        if http is not None and token_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "PRIVATE-TOKEN",
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        headers.update(auth.headers())
        self._http = http or JsonHttpClient(self.api_root, headers, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        if self._cache is not None:
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def get_group(self) -> Dict[str, Any]:
        """Read the configured GitLab group via GET /api/v4/groups/{group_path}."""
        def _load() -> Dict[str, Any]:
            payload = self._http.get("/api/v4/groups/%s" % _q(self.group_path))
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a group object from GitLab", kind="malformed_response")
            return payload

        return self._cached("group", _load)

    def list_group_projects(self, per_page: int = DEFAULT_PER_PAGE) -> List[Dict[str, Any]]:
        """List projects under the configured GitLab group across pages."""
        def _load() -> List[Dict[str, Any]]:
            bounded = max(1, min(int(per_page), 100))
            projects: List[Dict[str, Any]] = []
            path = "/api/v4/groups/%s/projects" % _q(self.group_path)
            params: Optional[Dict[str, Any]] = {
                "include_subgroups": "true",
                "archived": "false",
                "per_page": bounded,
                "page": 1,
            }
            seen_pages = set()
            for _step in range(MAX_PAGES):
                payload, headers = self._http.get_page(path, params)
                if not isinstance(payload, list) or not all(isinstance(row, dict) for row in payload):
                    raise IntegrationError("Expected a project list from GitLab", kind="malformed_response")
                projects.extend(payload)
                next_page = _header(headers, "x-next-page")
                if next_page:
                    if next_page in seen_pages:
                        raise IntegrationError("GitLab pagination returned a duplicate x-next-page", kind="malformed_response")
                    seen_pages.add(next_page)
                    path = "/api/v4/groups/%s/projects" % _q(self.group_path)
                    params = {
                        "include_subgroups": "true",
                        "archived": "false",
                        "per_page": bounded,
                        "page": next_page,
                    }
                    continue
                following = next_link(headers)
                if following:
                    if following in seen_pages:
                        raise IntegrationError("GitLab pagination returned a duplicate next link", kind="malformed_response")
                    seen_pages.add(following)
                    path = following
                    params = None
                    continue
                return projects
            raise IntegrationError(
                "GitLab project list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("group_projects", _load)

    def get_protected_branch(self, project_id: Any, branch: str) -> Optional[Dict[str, Any]]:
        """Read protection rules for a branch, returning None when HTTP 404 (unprotected)."""
        pid = str(project_id or "").strip()
        branch_name = str(branch or "").strip()
        if not pid or not branch_name:
            raise IntegrationError("GitLab project_id and branch are required", kind="invalid_request")
        try:
            payload = self._http.get(
                "/api/v4/projects/%s/protected_branches/%s" % (_q(pid), _q(branch_name))
            )
        except IntegrationError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a protected branch object from GitLab", kind="malformed_response")
        return payload


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only GitLab group probe."""
    group = client.get_group()
    if not isinstance(group, dict):
        raise IntegrationError("Expected a group object from GitLab", kind="malformed_response")
    full_path = str(group.get("full_path") or getattr(client, "group_path", ""))
    details: Dict[str, Any] = {
        "base_url": str(getattr(client, "base_url", "")),
        "group_id": group.get("id"),
        "group_path": full_path,
        "group_name": str(group.get("name") or full_path),
        "two_factor_readable": group.get("require_two_factor_authentication") is not None,
    }
    return "Connected to GitLab group '%s'." % full_path, details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> GitLabClient:
    """Build a live GitLabClient from provider settings and an optional secret value."""
    cfg: Mapping[str, Any] = settings or {}
    if "base_url" not in cfg and "group_path" not in cfg and isinstance(cfg.get("gitlab"), Mapping):
        cfg = cfg["gitlab"]

    base_url = str(cfg.get("base_url") or "").strip()
    group_path = str(cfg.get("group_path") or "").strip()
    if not base_url or not group_path:
        raise ProviderNotConfiguredError("GitLab requires base_url and group_path.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        client = GitLabClient(base_url, group_path, token_value=str(resolved_secret))
    else:
        env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
        client = GitLabClient(base_url, group_path, token_env_var=env_var)

    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


class DemoClient:
    """Deterministic fixtures for GitLab. Only used behind an explicit demo trigger."""

    base_url = "https://gitlab.example.test"
    group_path = "acme-platform"

    def get_group(self) -> Dict[str, Any]:
        return {
            "id": 4201,
            "name": "Acme Platform",
            "full_path": self.group_path,
            "visibility": "private",
            "require_two_factor_authentication": True,
            "two_factor_grace_period": 24,
        }

    def list_group_projects(self, per_page: int = DEFAULT_PER_PAGE) -> List[Dict[str, Any]]:
        return [
            {
                "id": 5001,
                "name": "payments-service",
                "path_with_namespace": "acme-platform/payments-service",
                "default_branch": "main",
                "archived": False,
                "visibility": "private",
            },
            {
                "id": 5002,
                "name": "ledger-api",
                "path_with_namespace": "acme-platform/ledger-api",
                "default_branch": "main",
                "archived": False,
                "visibility": "private",
            },
            {
                "id": 5003,
                "name": "internal-tools",
                "path_with_namespace": "acme-platform/internal-tools",
                "default_branch": "main",
                "archived": False,
                "visibility": "private",
            },
            {
                "id": 5004,
                "name": "legacy-batch",
                "path_with_namespace": "acme-platform/legacy-batch",
                "default_branch": "master",
                "archived": True,
                "visibility": "private",
            },
        ]

    def get_protected_branch(self, project_id: Any, branch: str) -> Optional[Dict[str, Any]]:
        pid = str(project_id)
        if pid == "5001":
            return {
                "name": branch,
                "allow_force_push": False,
                "code_owner_approval_required": True,
                "push_access_levels": [{"access_level": 0, "access_level_description": "No one"}],
                "merge_access_levels": [{"access_level": 40, "access_level_description": "Maintainers"}],
            }
        if pid == "5002":
            return {
                "name": branch,
                "allow_force_push": True,
                "code_owner_approval_required": False,
                "push_access_levels": [{"access_level": 30, "access_level_description": "Developers + Maintainers"}],
                "merge_access_levels": [{"access_level": 40, "access_level_description": "Maintainers"}],
            }
        return None
