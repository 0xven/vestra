"""CircleCI API v2 connector.

Written against the CircleCI REST API v2 documentation:
https://circleci.com/docs/api/v2/index.html

Endpoints used, all read-only:
  GET /api/v2/me
  GET /api/v2/context?owner-slug={org_slug}
  GET /api/v2/context/{context_id}/restrictions

Authentication uses a read-only CircleCI Personal API Token sent via the
`Circle-Token` HTTP header.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_CIRCLECI_TOKEN"
MAX_PAGES = 50
USER_AGENT = "Vestra-Compliance/0.3"
_ORG_SLUG_PATTERN = re.compile(r"^(?:gh|bb|github|bitbucket|circleci)/[A-Za-z0-9._-]{1,128}$")


def _q(value: Any) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_org_slug(org_slug: str) -> str:
    """Validate a CircleCI organization slug (for example gh/acme-corp)."""
    if not isinstance(org_slug, str):
        raise IntegrationError("CircleCI org_slug must be a string", kind="invalid_config")
    cleaned = org_slug.strip().strip("/")
    if not cleaned:
        raise ProviderNotConfiguredError("CircleCI org_slug is not configured.")
    if ".." in cleaned or not _ORG_SLUG_PATTERN.match(cleaned):
        raise IntegrationError(
            "CircleCI org_slug must use '<vcs>/<org>' format such as 'gh/acme-corp'",
            kind="invalid_config",
        )
    return cleaned


SPEC = ProviderSpec(
    id="circleci",
    name="CircleCI",
    vendor="Circle Internet Services, Inc.",
    docs_url="https://circleci.com/docs/api/v2/index.html",
    auth="api_key_header",
    api_root="https://circleci.com/api/v2",
    required_scopes=[
        "me:read",
        "context:read",
        "organization:read",
    ],
    capabilities=[
        "CI/CD context inventory",
        "context access restriction review",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["org_slug"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Source Control & CI/CD",
    "summary": (
        "Reads CircleCI organization contexts and project or security group "
        "restrictions to verify least-privilege CI/CD environment access."
    ),
    "setup_steps": [
        "Open CircleCI User Settings > Personal API Tokens and generate a token for compliance reads.",
        "Locate your CircleCI organization slug under Organization Settings (for example gh/acme-corp or bb/acme-corp).",
        "Confirm the token account has permission to list organization contexts and view context restrictions.",
        "Enter your organization slug and paste the CircleCI token below, then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "org_slug",
            "label": "Organization slug",
            "placeholder": "gh/acme-corp",
            "required": True,
            "help_text": "CircleCI organization slug in vcs/organization format (for example gh/acme-corp).",
        },
    ],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "Personal API token",
            "placeholder": "Paste CircleCI personal API token",
            "help_text": "Write-only CircleCI token sent via Circle-Token and stored encrypted with pgcrypto.",
        },
    ],
}


class CircleCIClient:
    """Read-only HTTPS client for the CircleCI API v2."""

    def __init__(
        self,
        org_slug: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.org_slug = validate_org_slug(org_slug)
        self.api_root = SPEC.api_root
        self._cache: Optional[Any] = None

        if http is not None and token_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "Circle-Token",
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

    def get_me(self) -> Dict[str, Any]:
        """Verify token identity via GET /api/v2/me."""
        payload = self._http.get("/me")
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a user object from CircleCI /me", kind="malformed_response")
        return payload

    def list_contexts(self) -> List[Dict[str, Any]]:
        """List all contexts owned by the configured CircleCI organization."""
        def _load() -> List[Dict[str, Any]]:
            items: List[Dict[str, Any]] = []
            page_token: Optional[str] = None
            seen_tokens = set()
            for _page in range(MAX_PAGES):
                params: Dict[str, Any] = {"owner-slug": self.org_slug}
                if page_token:
                    params["page-token"] = page_token
                payload = self._http.get("/context", params)
                if not isinstance(payload, dict):
                    raise IntegrationError("Expected a context list envelope from CircleCI", kind="malformed_response")
                batch = payload.get("items")
                if not isinstance(batch, list) or not all(isinstance(row, dict) for row in batch):
                    raise IntegrationError("Expected context objects in CircleCI response", kind="malformed_response")
                items.extend(batch)
                next_token = payload.get("next_page_token")
                if not next_token:
                    return items
                next_str = str(next_token)
                if next_str in seen_tokens:
                    raise IntegrationError("CircleCI pagination returned a duplicate page token", kind="malformed_response")
                seen_tokens.add(next_str)
                page_token = next_str
            raise IntegrationError(
                "CircleCI context list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("contexts", _load)

    def list_context_restrictions(self, context_id: str) -> List[Dict[str, Any]]:
        """List security restrictions configured on a CircleCI context."""
        cid = str(context_id or "").strip()
        if not cid:
            raise IntegrationError("CircleCI context_id is required to list restrictions", kind="invalid_request")
        payload = self._http.get("/context/%s/restrictions" % _q(cid))
        if isinstance(payload, dict):
            items = payload.get("items")
        elif isinstance(payload, list):
            items = payload
        else:
            raise IntegrationError("Expected a restrictions list from CircleCI", kind="malformed_response")
        if not isinstance(items, list) or not all(isinstance(row, dict) for row in items):
            raise IntegrationError("Expected restriction objects from CircleCI", kind="malformed_response")
        return list(items)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only CircleCI /api/v2/me probe."""
    me = client.get_me()
    if not isinstance(me, dict):
        raise IntegrationError("Expected a user object from CircleCI", kind="malformed_response")
    login = str(me.get("login") or me.get("name") or "unknown")
    org_slug = str(getattr(client, "org_slug", ""))
    details: Dict[str, Any] = {
        "user_id": str(me.get("id") or ""),
        "login": login,
        "name": str(me.get("name") or login),
        "org_slug": org_slug,
    }
    return "Connected to CircleCI as '%s' (organization %s)." % (login, org_slug or "configured"), details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> CircleCIClient:
    """Build a live CircleCIClient from provider settings and an optional secret value."""
    cfg: Mapping[str, Any] = settings or {}
    if "org_slug" not in cfg and isinstance(cfg.get("circleci"), Mapping):
        cfg = cfg["circleci"]

    org_slug = str(cfg.get("org_slug") or "").strip()
    if not org_slug:
        raise ProviderNotConfiguredError("CircleCI requires an org_slug.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        client = CircleCIClient(org_slug, token_value=str(resolved_secret))
    else:
        env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
        client = CircleCIClient(org_slug, token_env_var=env_var)

    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


class DemoClient:
    """Deterministic fixtures for CircleCI. Only used behind an explicit demo trigger."""

    org_slug = "gh/acme-corp"

    def get_me(self) -> Dict[str, Any]:
        return {
            "id": "cci-user-demo-001",
            "login": "vestra-compliance-bot",
            "name": "Vestra Compliance Bot",
        }

    def list_contexts(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "ctx-prod-deploy-001",
                "name": "prod-deploy",
                "created_at": "2026-06-01T12:00:00Z",
            },
            {
                "id": "ctx-staging-aws-002",
                "name": "staging-aws",
                "created_at": "2026-07-15T12:00:00Z",
            },
            {
                "id": "ctx-shared-npm-003",
                "name": "shared-npm",
                "created_at": "2026-08-20T12:00:00Z",
            },
        ]

    def list_context_restrictions(self, context_id: str) -> List[Dict[str, Any]]:
        if context_id == "ctx-prod-deploy-001":
            return [
                {
                    "id": "rst-001",
                    "project_id": "proj-payments-api",
                    "name": "payments-api",
                    "restriction_type": "project",
                    "restriction_value": "proj-payments-api",
                }
            ]
        if context_id == "ctx-staging-aws-002":
            return [
                {
                    "id": "rst-002",
                    "name": "platform-engineering",
                    "restriction_type": "group",
                    "restriction_value": "grp-platform-eng",
                }
            ]
        return []
