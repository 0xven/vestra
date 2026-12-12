"""Bitbucket Cloud REST API 2.0 connector.

Written against the Bitbucket Cloud REST API 2.0 documentation:
https://developer.atlassian.com/cloud/bitbucket/rest/intro/

Endpoints used, all read-only:
  GET /2.0/workspaces/{workspace}
  GET /2.0/workspaces/{workspace}/permissions
  GET /2.0/repositories/{workspace}
  GET /2.0/repositories/{workspace}/{repo_slug}/branch-restrictions

Authentication uses an HTTPS-only Bitbucket Workspace Access Token or OAuth
token sent via `Authorization: Bearer <token>`.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_BITBUCKET_TOKEN"
MAX_PAGES = 50
DEFAULT_PAGELEN = 100
USER_AGENT = "Vestra-Compliance/0.3"
_WORKSPACE_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _q(value: Any) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_workspace(workspace: str) -> str:
    """Validate a Bitbucket Cloud workspace slug against path injection."""
    if not isinstance(workspace, str):
        raise IntegrationError("Bitbucket workspace must be a string", kind="invalid_config")
    cleaned = workspace.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Bitbucket workspace is not configured.")
    if ".." in cleaned or not _WORKSPACE_PATTERN.match(cleaned):
        raise IntegrationError(
            "Bitbucket workspace contains invalid characters",
            kind="invalid_config",
        )
    return cleaned


SPEC = ProviderSpec(
    id="bitbucket",
    name="Bitbucket",
    vendor="Atlassian",
    docs_url="https://developer.atlassian.com/cloud/bitbucket/rest/intro/",
    auth="bearer_token",
    api_root="https://api.bitbucket.org/2.0",
    required_scopes=[
        "workspace:read",
        "repository:read",
        "repository_admin:read",
        "membership:read",
    ],
    capabilities=[
        "workspace visibility and role review",
        "repository inventory",
        "branch restriction policy verification",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["workspace"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Source Control & CI/CD",
    "summary": (
        "Reads Bitbucket Cloud workspace settings, workspace member permissions, "
        "active repositories, and default branch restriction rules."
    ),
    "setup_steps": [
        "Open your Bitbucket Cloud workspace and navigate to Settings > Access management > Access tokens.",
        "Create a read-only Workspace Access Token with Repository:Read, Repository Admin:Read, and Workspace Membership:Read scopes.",
        "Copy your exact workspace slug from https://bitbucket.org/<workspace>.",
        "Enter the workspace slug and paste the access token below, then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "workspace",
            "label": "Bitbucket workspace",
            "placeholder": "acme-corp",
            "required": True,
            "help_text": "Exact Bitbucket Cloud workspace slug from https://bitbucket.org/<workspace>.",
        },
    ],
    "secret_fields": [
        {
            "name": "access_token",
            "label": "Workspace access token",
            "placeholder": "Paste Bitbucket Cloud read-only access token",
            "help_text": "Write-only Bitbucket Cloud bearer token stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


class BitbucketClient:
    """Read-only HTTPS client for the Bitbucket Cloud REST API 2.0."""

    def __init__(
        self,
        workspace: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.workspace = validate_workspace(workspace)
        self.api_root = SPEC.api_root
        self._cache: Optional[Any] = None

        if http is not None and token_value is None:
            self._http = http
            return

        auth = BearerTokenAuth(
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

    def _get_paginated(self, path: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        current_path = path
        current_params = params
        seen_urls = set()
        for _page in range(MAX_PAGES):
            payload = self._http.get(current_path, current_params)
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a paginated object from Bitbucket", kind="malformed_response")
            values = payload.get("values")
            if not isinstance(values, list) or not all(isinstance(row, dict) for row in values):
                raise IntegrationError("Expected a values list in Bitbucket response", kind="malformed_response")
            items.extend(values)
            following = payload.get("next")
            if not following:
                return items
            if not isinstance(following, str) or following in seen_urls:
                raise IntegrationError("Bitbucket pagination returned an invalid or duplicate next URL", kind="malformed_response")
            seen_urls.add(following)
            current_path, current_params = following, None
        raise IntegrationError(
            "Bitbucket list response exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def get_workspace(self) -> Dict[str, Any]:
        """Read workspace metadata via GET /2.0/workspaces/{workspace}."""
        def _load() -> Dict[str, Any]:
            payload = self._http.get("/workspaces/%s" % _q(self.workspace))
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a workspace object from Bitbucket", kind="malformed_response")
            return payload

        return self._cached("workspace", _load)

    def list_repositories(self, pagelen: int = DEFAULT_PAGELEN) -> List[Dict[str, Any]]:
        """List repositories in the workspace across pages."""
        return self._cached(
            "repositories",
            lambda: self._get_paginated(
                "/repositories/%s" % _q(self.workspace),
                {"pagelen": max(1, min(int(pagelen), 100))},
            ),
        )

    def list_branch_restrictions(self, repo_slug: str, pagelen: int = DEFAULT_PAGELEN) -> List[Dict[str, Any]]:
        """List branch restriction rules for a single repository."""
        slug = str(repo_slug or "").strip()
        if not slug:
            raise IntegrationError("Bitbucket repo_slug is required to list branch restrictions", kind="invalid_request")
        return self._get_paginated(
            "/repositories/%s/%s/branch-restrictions" % (_q(self.workspace), _q(slug)),
            {"pagelen": max(1, min(int(pagelen), 100))},
        )

    def list_workspace_permissions(self, pagelen: int = DEFAULT_PAGELEN) -> List[Dict[str, Any]]:
        """List workspace member role assignments via GET /2.0/workspaces/{workspace}/permissions."""
        return self._cached(
            "workspace_permissions",
            lambda: self._get_paginated(
                "/workspaces/%s/permissions" % _q(self.workspace),
                {"pagelen": max(1, min(int(pagelen), 100))},
            ),
        )


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Bitbucket workspace probe."""
    ws = client.get_workspace()
    if not isinstance(ws, dict):
        raise IntegrationError("Expected a workspace object from Bitbucket", kind="malformed_response")
    slug = str(ws.get("slug") or getattr(client, "workspace", ""))
    name = str(ws.get("name") or slug)
    details: Dict[str, Any] = {
        "workspace": slug,
        "name": name,
        "is_private": ws.get("is_private"),
    }
    return "Connected to Bitbucket workspace '%s' (%s)." % (name, slug), details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> BitbucketClient:
    """Build a live BitbucketClient from provider settings and an optional secret value."""
    cfg: Mapping[str, Any] = settings or {}
    if "workspace" not in cfg and isinstance(cfg.get("bitbucket"), Mapping):
        cfg = cfg["bitbucket"]

    workspace = str(cfg.get("workspace") or "").strip()
    if not workspace:
        raise ProviderNotConfiguredError("Bitbucket requires a workspace.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        client = BitbucketClient(workspace, token_value=str(resolved_secret))
    else:
        env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
        client = BitbucketClient(workspace, token_env_var=env_var)

    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


class DemoClient:
    """Deterministic fixtures for Bitbucket. Only used behind an explicit demo trigger."""

    workspace = "acme-workspace"

    def get_workspace(self) -> Dict[str, Any]:
        return {
            "uuid": "{demo-ws-uuid-001}",
            "slug": self.workspace,
            "name": "Acme Engineering Workspace",
            "is_private": True,
        }

    def list_repositories(self, pagelen: int = DEFAULT_PAGELEN) -> List[Dict[str, Any]]:
        return [
            {
                "slug": "core-api",
                "name": "core-api",
                "full_name": "acme-workspace/core-api",
                "is_private": True,
                "mainbranch": {"name": "main", "type": "branch"},
            },
            {
                "slug": "billing-worker",
                "name": "billing-worker",
                "full_name": "acme-workspace/billing-worker",
                "is_private": True,
                "mainbranch": {"name": "main", "type": "branch"},
            },
            {
                "slug": "docs-portal",
                "name": "docs-portal",
                "full_name": "acme-workspace/docs-portal",
                "is_private": True,
                "mainbranch": {"name": "main", "type": "branch"},
            },
        ]

    def list_branch_restrictions(self, repo_slug: str, pagelen: int = DEFAULT_PAGELEN) -> List[Dict[str, Any]]:
        if repo_slug == "core-api":
            return [
                {"id": 101, "kind": "require_approvals_to_merge", "pattern": "main", "value": 2},
                {"id": 102, "kind": "force", "pattern": "main"},
                {"id": 103, "kind": "push", "pattern": "main"},
            ]
        if repo_slug == "billing-worker":
            return [
                {"id": 201, "kind": "require_approvals_to_merge", "pattern": "main", "value": 1},
                {"id": 202, "kind": "push", "pattern": "main"},
            ]
        return []

    def list_workspace_permissions(self, pagelen: int = DEFAULT_PAGELEN) -> List[Dict[str, Any]]:
        return [
            {
                "permission": "owner",
                "user": {"uuid": "{u-001}", "display_name": "Elena Vance", "account_id": "acc-001"},
            },
            {
                "permission": "owner",
                "user": {"uuid": "{u-002}", "display_name": "Marcus Reed", "account_id": "acc-002"},
            },
            {
                "permission": "collaborator",
                "user": {"uuid": "{u-003}", "display_name": "Priya Nair", "account_id": "acc-003"},
            },
            {
                "permission": "member",
                "user": {"uuid": "{u-004}", "display_name": "Jordan Hale", "account_id": "acc-004"},
            },
        ]
