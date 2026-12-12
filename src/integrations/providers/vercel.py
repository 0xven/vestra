"""Vercel REST API read-only connector.

Written against the Vercel REST API documentation:
  https://vercel.com/docs/rest-api

Endpoints used, all read-only:
  GET /v2/teams/{team_id}
  GET /v2/teams/{team_id}/members?limit=100
  GET /v9/projects?teamId={team_id}&limit=100

Authentication uses a Vercel access token sent as a Bearer credential. All
requests run over HTTPS via JsonHttpClient with redirect refusal, bounded
response size, and credential redaction.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_VERCEL_TOKEN"
API_ROOT = "https://api.vercel.com"
MAX_PAGES = 50

_TEAM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,128}$")

SPEC = ProviderSpec(
    id="vercel",
    name="Vercel",
    vendor="Vercel Inc.",
    docs_url="https://vercel.com/docs/rest-api",
    auth="bearer_token",
    api_root=API_ROOT,
    required_scopes=[
        "team:read",
        "members:read",
        "projects:read",
    ],
    capabilities=[
        "team SAML SSO enforcement verification",
        "team owner least-privilege review",
        "project deployment protection audit",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["team_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Cloud Infrastructure",
    "summary": (
        "Reads Vercel team SAML SSO enforcement, Owner role assignments, "
        "and project deployment protection settings across preview and production environments."
    ),
    "setup_steps": [
        "Open the Vercel dashboard and switch to the target team, then copy the Team ID from Team Settings > General.",
        "Navigate to Account Settings > Tokens and create an access token scoped specifically to that Vercel team.",
        "Set an appropriate expiration window and store the generated token securely.",
        "Enter the Vercel team ID and paste the access token below, then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "team_id",
            "label": "Vercel team ID",
            "placeholder": "team_abc123xyz",
            "required": True,
            "help_text": "Vercel team identifier from Team Settings > General (for example team_abc123xyz).",
        },
    ],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "Vercel access token",
            "placeholder": "Paste Vercel team-scoped access token",
            "help_text": (
                "Write-only Vercel access token stored encrypted with pgcrypto. "
                "Never returned after save."
            ),
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_team_id(team_id: str) -> str:
    """Validate a Vercel team ID to prevent path traversal or URL injection."""
    if not isinstance(team_id, str):
        raise IntegrationError("Vercel team_id must be a string", kind="invalid_config")
    cleaned = team_id.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Vercel requires a team_id.")
    if not _TEAM_ID_RE.match(cleaned):
        raise IntegrationError(
            "Vercel team_id may contain only letters, digits, hyphens, and underscores",
            kind="invalid_config",
        )
    return cleaned


class VercelClient:
    """Read-only HTTPS client for the Vercel REST API."""

    def __init__(
        self,
        team_id: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        self.team_id = validate_team_id(team_id)
        self._inventory_cache: Optional[Any] = None
        if http is not None:
            self._http = http
            return

        auth = BearerTokenAuth(
            None if token_value else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        auth.headers()
        headers = {
            "Accept": "application/json",
            "User-Agent": "Vestra-Compliance/0.3",
        }
        self._http = JsonHttpClient(API_ROOT, headers, auth=auth)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        cache = self._inventory_cache
        if cache is None:
            return loader()
        return cache.get_or_fetch(SPEC.id, "%s:%s" % (self.team_id, key), loader)

    def get_team(self) -> Dict[str, Any]:
        """Read team metadata and SAML configuration via GET /v2/teams/{team_id}."""

        def _load() -> Dict[str, Any]:
            payload = self._http.get("/v2/teams/%s" % _q(self.team_id))
            if not isinstance(payload, dict) or not payload.get("id"):
                raise IntegrationError("Expected a team object from Vercel", kind="malformed_response")
            return payload

        return dict(self._cached("team", _load))

    def _list_cursor_paginated(
        self,
        path: str,
        collection_key: str,
        base_params: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        until: Optional[Any] = None
        seen_cursors: Set[str] = set()

        for _page in range(MAX_PAGES):
            params = dict(base_params)
            if until is not None:
                params["until"] = until
            payload = self._http.get(path, params)
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a JSON object from Vercel %s" % collection_key, kind="malformed_response")
            batch = payload.get(collection_key)
            if batch is None:
                batch = []
            if not isinstance(batch, list) or not all(isinstance(item, dict) for item in batch):
                raise IntegrationError("Expected object items in Vercel %s" % collection_key, kind="malformed_response")
            items.extend(batch)

            pagination = payload.get("pagination")
            next_cursor = pagination.get("next") if isinstance(pagination, dict) else None
            if not next_cursor:
                return items
            cursor_str = str(next_cursor)
            if cursor_str in seen_cursors:
                raise IntegrationError("Vercel returned a duplicate pagination cursor", kind="malformed_response")
            seen_cursors.add(cursor_str)
            until = next_cursor

        raise IntegrationError(
            "Vercel %s exceeded %d pages; refusing to evaluate a partial inventory" % (collection_key, MAX_PAGES),
            kind="pagination_limit",
        )

    def list_team_members(self) -> List[Dict[str, Any]]:
        """List all members of the configured Vercel team."""
        return list(
            self._cached(
                "members",
                lambda: self._list_cursor_paginated(
                    "/v2/teams/%s/members" % _q(self.team_id),
                    "members",
                    {"limit": 100},
                ),
            )
        )

    def list_projects(self) -> List[Dict[str, Any]]:
        """List all projects belonging to the configured Vercel team."""
        return list(
            self._cached(
                "projects",
                lambda: self._list_cursor_paginated(
                    "/v9/projects",
                    "projects",
                    {"teamId": self.team_id, "limit": 100},
                ),
            )
        )


class DemoClient:
    """Deterministic Vercel fixtures for demo runs. Never used as live audit proof."""

    team_id = "team_vestra_demo"

    def get_team(self) -> Dict[str, Any]:
        return {
            "id": self.team_id,
            "slug": "vestra-demo",
            "name": "Vestra Demo Team",
            "saml": {
                "enforced": True,
                "connection": {"state": "active", "type": "okta"},
            },
        }

    def list_team_members(self) -> List[Dict[str, Any]]:
        return [
            {
                "uid": "usr_001",
                "username": "elena-vance",
                "email": "elena.vance@example.test",
                "role": "OWNER",
                "confirmed": True,
            },
            {
                "uid": "usr_002",
                "username": "marcus-reed",
                "email": "marcus.reed@example.test",
                "role": "OWNER",
                "confirmed": True,
            },
            {
                "uid": "usr_003",
                "username": "priya-nair",
                "email": "priya.nair@example.test",
                "role": "MEMBER",
                "confirmed": True,
            },
        ]

    def list_projects(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "prj_web_app_001",
                "name": "vestra-web-app",
                "framework": "nextjs",
                "ssoProtection": {"deploymentType": "standard_protection"},
                "passwordProtection": None,
                "trustedIps": None,
            },
            {
                "id": "prj_docs_002",
                "name": "vestra-docs",
                "framework": "astro",
                "ssoProtection": {"deploymentType": "all_except_custom_domains"},
                "passwordProtection": None,
                "trustedIps": None,
            },
            {
                "id": "prj_sandbox_003",
                "name": "preview-sandbox",
                "framework": "vite",
                "ssoProtection": None,
                "passwordProtection": None,
                "trustedIps": None,
            },
        ]


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> VercelClient:
    """Build a live VercelClient from provider settings and an optional token."""
    raw = dict(settings or {})
    cfg = raw.get("vercel") if isinstance(raw.get("vercel"), Mapping) and "team_id" not in raw else raw

    team_id = str(cfg.get("team_id") or "").strip()
    if not team_id:
        raise ProviderNotConfiguredError("Vercel requires a team_id.")

    resolved_secret = secret_value if secret_value is not None else raw.get("_secret_value", cfg.get("_secret_value"))
    if resolved_secret is not None:
        cleaned_secret = str(resolved_secret).strip()
        if not cleaned_secret:
            raise ProviderNotConfiguredError("Vercel access token is empty.")
        return VercelClient(team_id, token_value=cleaned_secret)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return VercelClient(team_id, token_env_var=token_env_var)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Vercel team probe."""
    team = client.get_team()
    team_id = str(team.get("id") or getattr(client, "team_id", ""))
    slug = str(team.get("slug") or "")
    name = str(team.get("name") or slug or team_id)
    saml = team.get("saml") if isinstance(team.get("saml"), dict) else {}
    connection = saml.get("connection") if isinstance(saml.get("connection"), dict) else {}
    saml_enforced = saml.get("enforced") is True and str(connection.get("state") or "").lower() == "active"
    details = {
        "team_id": team_id,
        "slug": slug,
        "name": name,
        "saml_enforced": saml_enforced,
    }
    message = "Connected to Vercel team '%s' (%s)." % (name, team_id)
    return message, details
