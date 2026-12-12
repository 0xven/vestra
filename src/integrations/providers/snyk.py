"""Snyk REST API connector.

Written against the Snyk REST API documentation:
https://apidocs.snyk.io/

Read-only endpoints used:
  GET /rest/orgs/{org_id}?version=2024-10-15
  GET /rest/orgs/{org_id}/projects?version=2024-10-15
  GET /rest/orgs/{org_id}/issues?version=2024-10-15

Authentication sends `Authorization: token <api_token>` via `ApiKeyHeaderAuth`.
Regional endpoints are strictly allowlisted to official Snyk API hosts.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_SNYK_TOKEN"
API_VERSION = "2024-10-15"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 100
_ORG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")

ALLOWED_REGIONS: Dict[str, str] = {
    "us": "https://api.snyk.io",
    "us-02": "https://api.us.snyk.io",
    "eu": "https://api.eu.snyk.io",
    "au": "https://api.au.snyk.io",
}

SPEC = ProviderSpec(
    id="snyk",
    name="Snyk",
    vendor="Snyk Ltd.",
    docs_url="https://apidocs.snyk.io/",
    auth="api_key_header",
    api_root="https://api.snyk.io",
    required_scopes=["org.read", "org.project.read", "org.issue.read"],
    capabilities=[
        "organization metadata probe",
        "open critical and high vulnerability findings",
        "monitored project scanning coverage",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["org_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Security & Vulnerability",
    "summary": (
        "Reads Snyk monitored projects and open critical vulnerability findings "
        "across application dependencies, containers, and infrastructure code."
    ),
    "setup_steps": [
        "Open Snyk Organization Settings > General and copy your Organization ID (UUID).",
        "Under Organization Settings > Service Accounts, create a read-only service account token with Org Collaborator or View-Only role (org.read, org.project.read, org.issue.read).",
        "Enter the Organization ID and optional regional cluster below.",
        "Paste the Snyk API token and run Test connection to verify read-only organization access.",
    ],
    "config_fields": [
        {
            "name": "org_id",
            "label": "Organization ID",
            "placeholder": "00000000-0000-0000-0000-000000000000",
            "required": True,
            "help_text": "Snyk Organization UUID from Organization Settings > General.",
        },
        {
            "name": "region",
            "label": "Snyk API region (optional)",
            "placeholder": "us",
            "required": False,
            "help_text": "Optional official Snyk API cluster (us, us-02, eu, or au; defaults to us).",
        },
    ],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "Snyk API token",
            "placeholder": "Paste Snyk read-only API token",
            "help_text": "Write-only Snyk API token sent via Authorization: token header. Stored encrypted with pgcrypto.",
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_org_id(org_id: str) -> str:
    if not isinstance(org_id, str):
        raise IntegrationError("Snyk org_id must be a string", kind="invalid_config")
    cleaned = org_id.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Snyk org_id is not configured.")
    if not _ORG_ID_RE.match(cleaned):
        raise IntegrationError("Snyk org_id contains unsupported characters", kind="invalid_config")
    return cleaned


def validate_region(region: Optional[str]) -> str:
    cleaned = str(region or "us").strip().lower() or "us"
    if cleaned not in ALLOWED_REGIONS:
        raise IntegrationError(
            "Unsupported Snyk region '%s'; expected one of: %s"
            % (cleaned[:40], ", ".join(sorted(ALLOWED_REGIONS))),
            kind="invalid_config",
        )
    return cleaned


class SnykClient:
    """Read-only HTTPS client for the Snyk REST API."""

    def __init__(
        self,
        org_id: str,
        *,
        region: Optional[str] = None,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.org_id = validate_org_id(org_id)
        self.region = validate_region(region)
        self.api_root = ALLOWED_REGIONS[self.region]
        self._inventory_cache = cache

        if http is not None and token_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "Authorization",
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
            prefix="token ",
        )
        auth.headers()
        headers = {
            "Accept": "application/vnd.api+json",
            "User-Agent": USER_AGENT,
        }
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        if self._inventory_cache is not None and hasattr(self._inventory_cache, "get_or_fetch"):
            return self._inventory_cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def _get_jsonapi_list(self, path: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        current_path: Optional[str] = path
        current_params: Optional[Dict[str, Any]] = dict(params)
        seen_urls = set()

        for _page in range(MAX_PAGES):
            payload = self._http.get(current_path or path, current_params)
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise IntegrationError("Expected a JSON:API list payload from Snyk", kind="malformed_response")
            for entry in payload["data"]:
                if not isinstance(entry, dict):
                    raise IntegrationError("Expected JSON:API objects from Snyk", kind="malformed_response")
            items.extend(payload["data"])

            links = payload.get("links")
            raw_next = links.get("next") if isinstance(links, dict) else None
            next_href = raw_next.get("href") if isinstance(raw_next, dict) else raw_next
            if not next_href:
                return items
            if not isinstance(next_href, str) or next_href in seen_urls:
                raise IntegrationError("Snyk pagination returned an invalid or duplicate next link", kind="malformed_response")
            seen_urls.add(next_href)
            current_path = next_href
            current_params = None

        raise IntegrationError(
            "Snyk response exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def get_organization(self) -> Dict[str, Any]:
        """Read-only probe against GET /rest/orgs/{org_id}?version=2024-10-15."""
        payload = self._http.get("/rest/orgs/%s" % _q(self.org_id), {"version": API_VERSION})
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise IntegrationError("Expected an organization JSON:API object from Snyk", kind="malformed_response")
        return payload

    def list_projects(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Return every Snyk project in the organization."""

        def _load() -> List[Dict[str, Any]]:
            return self._get_jsonapi_list(
                "/rest/orgs/%s/projects" % _q(self.org_id),
                {"version": API_VERSION, "limit": limit},
            )

        return list(self._cached("/rest/orgs/%s/projects" % self.org_id, _load))

    def list_issues(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Return open high and critical vulnerability issues in the organization."""

        def _load() -> List[Dict[str, Any]]:
            return self._get_jsonapi_list(
                "/rest/orgs/%s/issues" % _q(self.org_id),
                {
                    "version": API_VERSION,
                    "status": "open",
                    "effective_severity_level": "critical,high",
                    "limit": limit,
                },
            )

        return list(self._cached("/rest/orgs/%s/issues" % self.org_id, _load))


class DemoClient:
    """Deterministic Snyk fixtures. Used only behind an explicit demo trigger."""

    org_id = "11111111-2222-3333-4444-555555555555"
    region = "us"

    def get_organization(self) -> Dict[str, Any]:
        return {
            "data": {
                "id": self.org_id,
                "type": "org",
                "attributes": {
                    "name": "Vestra Security Demo",
                    "slug": "vestra-security-demo",
                },
            }
        }

    def list_projects(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "id": "proj-payments-01",
                "type": "project",
                "attributes": {
                    "name": "acme/payments-api:package.json",
                    "type": "npm",
                    "status": "active",
                    "settings": {"recurring_tests": {"frequency": "daily"}},
                },
            },
            {
                "id": "proj-ledger-02",
                "type": "project",
                "attributes": {
                    "name": "acme/ledger-worker:requirements.txt",
                    "type": "pip",
                    "status": "active",
                    "settings": {"recurring_tests": {"frequency": "daily"}},
                },
            },
            {
                "id": "proj-edge-03",
                "type": "project",
                "attributes": {
                    "name": "acme/edge-proxy:Dockerfile",
                    "type": "dockerfile",
                    "status": "active",
                    "settings": {"recurring_tests": {"frequency": "weekly"}},
                },
            },
        ]

    def list_issues(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "id": "iss-crit-001",
                "type": "issue",
                "attributes": {
                    "title": "Remote Code Execution in template engine",
                    "effective_severity_level": "critical",
                    "status": "open",
                    "ignored": False,
                    "key": "SNYK-JS-DEMO-001",
                },
                "relationships": {
                    "scan_item": {"data": {"id": "proj-payments-01", "type": "project"}},
                },
            },
            {
                "id": "iss-high-002",
                "type": "issue",
                "attributes": {
                    "title": "Denial of Service in HTTP parser",
                    "effective_severity_level": "high",
                    "status": "open",
                    "ignored": False,
                    "key": "SNYK-PYTHON-DEMO-002",
                },
                "relationships": {
                    "scan_item": {"data": {"id": "proj-ledger-02", "type": "project"}},
                },
            },
        ]


DemoSnykClient = DemoClient


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> SnykClient:
    """Build a live SnykClient from provider settings and optional API token."""
    cfg: Mapping[str, Any] = settings or {}
    if isinstance(cfg.get("snyk"), Mapping) and "org_id" not in cfg:
        cfg = cfg["snyk"]

    org_id = str(cfg.get("org_id") or "").strip()
    if not org_id:
        raise ProviderNotConfiguredError("Snyk requires a configured org_id.")
    region = str(cfg.get("region") or "").strip() or None

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    cache = cfg.get("_cache")
    if resolved_secret is not None:
        cleaned = str(resolved_secret).strip()
        if not cleaned:
            raise ProviderNotConfiguredError("Snyk API token is empty.")
        return SnykClient(org_id, region=region, token_value=cleaned, cache=cache)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return SnykClient(org_id, region=region, token_env_var=token_env_var, cache=cache)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Read-only probe against Snyk GET /rest/orgs/{org_id}?version=2024-10-15."""
    payload = client.get_organization()
    data = payload.get("data") if isinstance(payload, dict) else {}
    attrs = data.get("attributes") if isinstance(data, dict) else {}
    org_id = str((data or {}).get("id") or getattr(client, "org_id", ""))
    name = str((attrs or {}).get("name") or org_id or "Snyk organization")
    slug = str((attrs or {}).get("slug") or "")
    details = {
        "org_id": org_id,
        "name": name,
        "slug": slug,
        "region": str(getattr(client, "region", "us")),
    }
    message = "Connected to Snyk organization '%s'." % name
    return message, details
