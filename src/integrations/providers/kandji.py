"""Kandji MDM REST API connector.

Written against the Kandji API documentation:
https://api-docs.kandji.io/

Endpoints used, all strictly read-only:
  GET /api/v1/devices?limit=1 (connection probe)
  GET /api/v1/devices?limit={limit}&offset={offset} (paginated device inventory)
  GET /api/v1/devices/{device_id}/details (device FileVault and security details)

Authentication uses a read-only Kandji bearer API token over HTTPS. The tenant
subdomain is restricted to an alphanumeric/hyphen slug and validated via
`validate_public_https_host` to prevent SSRF.
"""

import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_host

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_KANDJI_TOKEN"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 300
_SUBDOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

SPEC = ProviderSpec(
    id="kandji",
    name="Kandji",
    vendor="Kandji, Inc.",
    docs_url="https://api-docs.kandji.io/",
    auth="bearer_token",
    api_root="https://{subdomain}.api.kandji.io",
    required_scopes=["Device list", "Device details", "Device parameters"],
    capabilities=[
        "managed Apple device inventory",
        "FileVault disk encryption posture",
        "OS version and MDM compliance posture",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["subdomain"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Device Management (MDM)",
    "summary": (
        "Reads Kandji managed Apple device inventory, FileVault disk encryption status, "
        "and operating system compliance posture."
    ),
    "setup_steps": [
        "Sign in to your Kandji tenant as an administrator and open Settings > Access > API Token.",
        "Create a read-only API token with Device list, Device details, and Device parameters permissions enabled.",
        "Copy your Kandji tenant subdomain from https://<subdomain>.kandji.io (alphanumeric letters, digits, and hyphens only).",
        "Enter your subdomain and API token below, then run Test connection in Vestra to verify read-only device access.",
    ],
    "config_fields": [
        {
            "name": "subdomain",
            "label": "Kandji subdomain",
            "placeholder": "acme",
            "required": True,
            "help_text": "Tenant subdomain slug used to build https://<subdomain>.api.kandji.io.",
        },
    ],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "API token",
            "placeholder": "Paste Kandji read-only API token",
            "help_text": "Write-only Kandji API token stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_kandji_subdomain(subdomain: str) -> Tuple[str, str]:
    """Validate a strict alphanumeric/hyphen Kandji tenant slug and resulting host."""
    if not isinstance(subdomain, str):
        raise IntegrationError("Kandji subdomain must be a string", kind="invalid_config")
    slug = subdomain.strip().lower()
    if not slug:
        raise ProviderNotConfiguredError("Kandji subdomain is not configured.")
    if not _SUBDOMAIN_RE.match(slug):
        raise IntegrationError(
            "Kandji subdomain must be an alphanumeric or hyphen slug without dots, schemes, or paths",
            kind="invalid_config",
        )
    host = validate_public_https_host("%s.api.kandji.io" % slug, label="Kandji API host")
    return slug, host


class KandjiClient:
    """Read-only HTTPS client for the Kandji MDM API."""

    def __init__(
        self,
        subdomain: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        slug, host = validate_kandji_subdomain(subdomain)
        self.subdomain = slug
        self.host = host
        self.api_root = "https://%s" % host
        self._inventory_cache: Optional[Any] = None

        if http is not None and token_value is None:
            self._http = http
            return

        if token_value is not None and not str(token_value).strip():
            raise ProviderNotConfiguredError("Kandji API token is empty.")

        auth = BearerTokenAuth(
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        headers.update(auth.headers())
        self._http = http or JsonHttpClient(self.api_root, headers, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Any) -> Any:
        if self._inventory_cache is not None:
            return self._inventory_cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def probe_devices(self) -> Dict[str, Any]:
        """Read-only connection probe against GET /api/v1/devices?limit=1."""
        payload = self._http.get("/api/v1/devices", {"limit": 1})
        if not isinstance(payload, list):
            raise IntegrationError("Expected a device list from Kandji", kind="malformed_response")
        for item in payload:
            if not isinstance(item, dict):
                raise IntegrationError("Expected device objects from Kandji", kind="malformed_response")
        return {
            "subdomain": self.subdomain,
            "api_host": self.host,
            "sample_devices_read": len(payload),
        }

    def list_devices(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """List all Kandji managed devices using offset pagination."""
        bounded_limit = max(1, min(int(limit), 300))

        def _fetch() -> List[Dict[str, Any]]:
            devices: List[Dict[str, Any]] = []
            offset = 0
            for _page in range(MAX_PAGES):
                batch = self._http.get("/api/v1/devices", {"limit": bounded_limit, "offset": offset})
                if not isinstance(batch, list):
                    raise IntegrationError("Expected a device list from Kandji", kind="malformed_response")
                for item in batch:
                    if not isinstance(item, dict):
                        raise IntegrationError("Expected device objects from Kandji", kind="malformed_response")
                devices.extend(batch)
                if len(batch) < bounded_limit:
                    return devices
                offset += len(batch)
            raise IntegrationError(
                "Kandji device list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("devices:%d" % bounded_limit, _fetch)

    def get_device_details(self, device_id: str) -> Dict[str, Any]:
        """Fetch read-only details (including FileVault status) for one Kandji device."""
        clean_id = str(device_id or "").strip()
        if not clean_id:
            raise IntegrationError("Kandji device_id is required to fetch details", kind="invalid_request")

        def _fetch() -> Dict[str, Any]:
            payload = self._http.get("/api/v1/devices/%s/details" % _q(clean_id))
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a device details object from Kandji", kind="malformed_response")
            return payload

        return self._cached("device_details:%s" % clean_id, _fetch)


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> KandjiClient:
    """Build a live KandjiClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "subdomain" not in cfg and isinstance(cfg.get("kandji"), Mapping):
        cfg = cfg["kandji"]

    subdomain = str(cfg.get("subdomain") or "").strip()
    if not subdomain:
        raise ProviderNotConfiguredError("Kandji requires a configured subdomain.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    client = KandjiClient(
        subdomain,
        token_env_var=env_var,
        token_value=str(resolved_secret) if resolved_secret is not None else None,
    )
    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Kandji connection probe (`GET /api/v1/devices?limit=1`)."""
    details = client.probe_devices()
    if not isinstance(details, dict):
        raise IntegrationError("Kandji connection probe returned an unexpected payload", kind="malformed_response")
    sample_count = int(details.get("sample_devices_read") or 0)
    message = "Connected to Kandji tenant '%s' (%d device(s) sampled)." % (
        details.get("subdomain") or getattr(client, "subdomain", "unknown"),
        sample_count,
    )
    return message, details


class DemoClient:
    """Deterministic fixtures for Kandji. Only used behind an explicit demo trigger."""

    subdomain = "demo-vestra"
    host = "demo-vestra.api.kandji.io"

    @staticmethod
    def _days_ago(days: int) -> str:
        when = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=days)
        return when.isoformat(timespec="seconds").replace("+00:00", "Z")

    def probe_devices(self) -> Dict[str, Any]:
        return {
            "subdomain": self.subdomain,
            "api_host": self.host,
            "sample_devices_read": 1,
        }

    def list_devices(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "device_id": "kdj-dev-001",
                "device_name": "elena-mbp-16",
                "platform": "Mac",
                "os_version": "15.2",
                "mdm_enabled": True,
                "is_missing": False,
                "is_removed": False,
                "last_check_in": self._days_ago(1),
            },
            {
                "device_id": "kdj-dev-002",
                "device_name": "marcus-mba-15",
                "platform": "Mac",
                "os_version": "14.7.1",
                "mdm_enabled": True,
                "is_missing": False,
                "is_removed": False,
                "last_check_in": self._days_ago(2),
            },
            {
                "device_id": "kdj-dev-003",
                "device_name": "qa-mini-legacy",
                "platform": "Mac",
                "os_version": "12.7.6",
                "mdm_enabled": True,
                "is_missing": False,
                "is_removed": False,
                "last_check_in": self._days_ago(45),
            },
        ]

    def get_device_details(self, device_id: str) -> Dict[str, Any]:
        fixtures: Dict[str, Dict[str, Any]] = {
            "kdj-dev-001": {
                "general": {"device_id": "kdj-dev-001", "device_name": "elena-mbp-16", "platform": "Mac", "os_version": "15.2"},
                "filevault": {"filevault_enabled": True, "filevault_prk_escrowed": True},
            },
            "kdj-dev-002": {
                "general": {"device_id": "kdj-dev-002", "device_name": "marcus-mba-15", "platform": "Mac", "os_version": "14.7.1"},
                "filevault": {"filevault_enabled": True, "filevault_prk_escrowed": True},
            },
            "kdj-dev-003": {
                "general": {"device_id": "kdj-dev-003", "device_name": "qa-mini-legacy", "platform": "Mac", "os_version": "12.7.6"},
                "filevault": {"filevault_enabled": False, "filevault_prk_escrowed": False},
            },
        }
        return dict(fixtures.get(device_id, {"general": {"device_id": device_id}, "filevault": {}}))


DemoKandjiClient = DemoClient
