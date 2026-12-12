"""Sentry API connector.

Written against the Sentry REST API documentation:
https://docs.sentry.io/api/

Read-only endpoints used:
  GET /api/0/organizations/{organization_slug}/
  GET /api/0/organizations/{organization_slug}/projects/

Authentication uses a read-only Sentry auth token (`org:read`, `project:read`)
via `BearerTokenAuth`. Optional self-hosted or regional `base_url` is validated
through `validate_public_https_url` to prevent SSRF.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_url

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_SENTRY_TOKEN"
DEFAULT_BASE_URL = "https://sentry.io"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SENTRY_LINK_NEXT_RE = re.compile(
    r'<([^>]*)>\s*;[^,]*\brel="?next"?[^,]*\bresults="?(true|false)"?',
    re.IGNORECASE,
)

SPEC = ProviderSpec(
    id="sentry",
    name="Sentry",
    vendor="Functional Software, Inc.",
    docs_url="https://docs.sentry.io/api/",
    auth="bearer_token",
    api_root=DEFAULT_BASE_URL,
    required_scopes=["org:read", "project:read"],
    capabilities=[
        "organization security settings inspection",
        "two-factor authentication and data scrubbing posture",
        "project inventory discovery",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["organization_slug"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Observability & Logging",
    "summary": (
        "Reads Sentry organization security settings including member two-factor "
        "authentication enforcement, sensitive data scrubbing, and IP anonymization."
    ),
    "setup_steps": [
        "Open Sentry Settings > Developer Settings > Internal Integrations (or Auth Tokens) and create a read-only token for Vestra.",
        "Grant only Organization: Read (org:read) and Project: Read (project:read) permissions.",
        "Enter your Sentry organization slug and, if using regional or self-hosted Sentry, your HTTPS base URL.",
        "Paste the auth token below and run Test connection to confirm read-only organization access.",
    ],
    "config_fields": [
        {
            "name": "organization_slug",
            "label": "Organization slug",
            "placeholder": "acme-corp",
            "required": True,
            "help_text": "Exact Sentry organization slug from your Sentry URL.",
        },
        {
            "name": "base_url",
            "label": "Sentry base URL (optional)",
            "placeholder": "https://sentry.io",
            "required": False,
            "help_text": "Optional public HTTPS base URL for regional or self-hosted Sentry (defaults to https://sentry.io).",
        },
    ],
    "secret_fields": [
        {
            "name": "auth_token",
            "label": "Sentry auth token",
            "placeholder": "sntrys_...",
            "help_text": "Write-only Sentry auth token with org:read and project:read scopes. Stored encrypted with pgcrypto.",
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_organization_slug(slug: str) -> str:
    if not isinstance(slug, str):
        raise IntegrationError("Sentry organization_slug must be a string", kind="invalid_config")
    cleaned = slug.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Sentry organization_slug is not configured.")
    if not _SLUG_RE.match(cleaned) or ".." in cleaned:
        raise IntegrationError(
            "Sentry organization_slug contains unsupported characters",
            kind="invalid_config",
        )
    return cleaned


def _sentry_next_link(headers: Any) -> Optional[str]:
    """Return the next-page URL only when Sentry reports results="true"."""
    if headers is None:
        return None
    link_value = None
    try:
        for key in headers.keys():
            if str(key).lower() == "link":
                link_value = str(headers[key])
                break
    except AttributeError:
        return None
    if not link_value:
        return None
    match = _SENTRY_LINK_NEXT_RE.search(link_value)
    if match and match.group(2).lower() == "true":
        return match.group(1)
    return None


class SentryClient:
    """Read-only HTTPS client for the Sentry REST API."""

    def __init__(
        self,
        organization_slug: str,
        *,
        base_url: Optional[str] = None,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.organization_slug = validate_organization_slug(organization_slug)
        resolved_base = (base_url or "").strip() or DEFAULT_BASE_URL
        self.base_url = validate_public_https_url(
            resolved_base,
            label="Sentry base URL",
            allow_path=False,
        )
        self.api_root = self.base_url
        self._inventory_cache = cache

        if http is not None and token_value is None:
            self._http = http
            return

        auth = BearerTokenAuth(
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        auth.headers()
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        if self._inventory_cache is not None and hasattr(self._inventory_cache, "get_or_fetch"):
            return self._inventory_cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def get_organization(self) -> Dict[str, Any]:
        """Read-only fetch of GET /api/0/organizations/{organization_slug}/."""

        def _load() -> Dict[str, Any]:
            path = "/api/0/organizations/%s/" % _q(self.organization_slug)
            payload = self._http.get(path)
            if not isinstance(payload, dict):
                raise IntegrationError("Expected an organization object from Sentry", kind="malformed_response")
            return payload

        return dict(self._cached("/organizations/%s" % self.organization_slug, _load))

    def list_projects(self) -> List[Dict[str, Any]]:
        """Return every Sentry project in the organization across cursor pages."""

        def _load() -> List[Dict[str, Any]]:
            projects: List[Dict[str, Any]] = []
            current_path: Optional[str] = "/api/0/organizations/%s/projects/" % _q(self.organization_slug)
            seen_urls = set()

            for _page in range(MAX_PAGES):
                payload, headers = self._http.get_page(current_path or "/")
                if not isinstance(payload, list):
                    raise IntegrationError("Expected a project list from Sentry", kind="malformed_response")
                for item in payload:
                    if not isinstance(item, dict):
                        raise IntegrationError("Expected project objects from Sentry", kind="malformed_response")
                projects.extend(payload)
                next_url = _sentry_next_link(headers)
                if not next_url:
                    return projects
                if next_url in seen_urls:
                    raise IntegrationError("Sentry pagination returned a duplicate next link", kind="malformed_response")
                seen_urls.add(next_url)
                current_path = next_url

            raise IntegrationError(
                "Sentry project list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return list(self._cached("/organizations/%s/projects" % self.organization_slug, _load))


class DemoClient:
    """Deterministic Sentry fixtures. Used only behind an explicit demo trigger."""

    organization_slug = "vestra-demo"
    base_url = DEFAULT_BASE_URL

    def get_organization(self) -> Dict[str, Any]:
        return {
            "id": "4500001",
            "slug": self.organization_slug,
            "name": "Vestra Demo Org",
            "status": {"id": "active", "name": "active"},
            "require2FA": True,
            "dataScrubber": True,
            "dataScrubberDefaults": True,
            "scrubIPAddresses": False,
            "safeFields": ["environment", "release"],
        }

    def list_projects(self) -> List[Dict[str, Any]]:
        return [
            {"id": "101", "slug": "checkout-web", "name": "Checkout Web", "platform": "javascript"},
            {"id": "102", "slug": "payments-api", "name": "Payments API", "platform": "python"},
        ]


DemoSentryClient = DemoClient


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> SentryClient:
    """Build a live SentryClient from provider settings and optional auth token."""
    cfg: Mapping[str, Any] = settings or {}
    if isinstance(cfg.get("sentry"), Mapping) and "organization_slug" not in cfg:
        cfg = cfg["sentry"]

    slug = str(cfg.get("organization_slug") or "").strip()
    if not slug:
        raise ProviderNotConfiguredError("Sentry requires a configured organization_slug.")
    base_url = str(cfg.get("base_url") or "").strip() or None

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    cache = cfg.get("_cache")
    if resolved_secret is not None:
        cleaned = str(resolved_secret).strip()
        if not cleaned:
            raise ProviderNotConfiguredError("Sentry auth token is empty.")
        return SentryClient(slug, base_url=base_url, token_value=cleaned, cache=cache)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return SentryClient(slug, base_url=base_url, token_env_var=token_env_var, cache=cache)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Read-only probe against Sentry GET /api/0/organizations/{organization_slug}/."""
    org = client.get_organization()
    slug = str(org.get("slug") or getattr(client, "organization_slug", ""))
    name = str(org.get("name") or slug or "Sentry organization")
    raw_status = org.get("status")
    status_label = str(raw_status.get("id") if isinstance(raw_status, dict) else (raw_status or "active"))
    details = {
        "organization_slug": slug,
        "name": name,
        "id": str(org.get("id") or ""),
        "status": status_label,
    }
    message = "Connected to Sentry organization '%s' (%s)." % (name, slug)
    return message, details
