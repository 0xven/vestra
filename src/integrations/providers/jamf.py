"""Jamf Pro API connector.

Written against the Jamf Pro API documentation:
https://developer.jamf.com/jamf-pro/reference/classic-api

Endpoints used, all strictly read-only:
  POST /api/oauth/token (OAuth 2.0 client_credentials token exchange)
  GET /api/v1/jamf-pro-version (connection probe)
  GET /api/v1/computers-inventory (paginated computer inventory with GENERAL,
      DISK_ENCRYPTION, OPERATING_SYSTEM, and SECURITY sections)

The Jamf Pro domain is validated as a bare public FQDN via
`validate_public_https_host` to prevent SSRF. All requests run over HTTPS with
redirects refused.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import OAuth2ClientCredentialsAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_host

DEFAULT_CREDENTIAL_ENV_VAR = "NULLEXPERT_JAMF_CLIENT_CREDENTIAL"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PAGE_SIZE = 100

SPEC = ProviderSpec(
    id="jamf",
    name="Jamf Pro",
    vendor="Jamf Software, LLC",
    docs_url="https://developer.jamf.com/jamf-pro/reference/classic-api",
    auth="oauth2_client_credentials",
    api_root="https://{domain}/api/v1",
    required_scopes=[
        "Read Computers",
        "Read Jamf Pro Server Objects",
    ],
    capabilities=[
        "managed computer inventory",
        "FileVault 2 disk encryption status",
        "OS and endpoint security compliance",
    ],
    required_env=[DEFAULT_CREDENTIAL_ENV_VAR],
    required_config=["domain", "client_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Device Management (MDM)",
    "summary": (
        "Reads Jamf Pro managed computer inventory, FileVault 2 disk encryption posture, "
        "and endpoint operating system compliance."
    ),
    "setup_steps": [
        "Sign in to Jamf Pro and navigate to Settings > System > API Roles and Clients.",
        "Create a read-only API Role with Read Computers and Read Jamf Pro Server Objects privileges.",
        "Create an API Client assigned to that role, enable it, and generate an OAuth 2.0 client credential.",
        "Enter your bare Jamf Pro domain (for example acme.jamfcloud.com), Client ID, and client credential below.",
        "Run Test connection in Vestra to verify OAuth 2.0 authentication and Jamf Pro API reachability.",
    ],
    "config_fields": [
        {
            "name": "domain",
            "label": "Jamf Pro domain",
            "placeholder": "acme.jamfcloud.com",
            "required": True,
            "help_text": "Bare Jamf Pro hostname without https:// or trailing path.",
        },
        {
            "name": "client_id",
            "label": "API Client ID",
            "placeholder": "00000000-0000-0000-0000-000000000000",
            "required": True,
            "help_text": "OAuth 2.0 Client ID from Jamf Pro API Roles and Clients.",
        },
    ],
    "secret_fields": [
        {
            "name": "client_credential",
            "label": "API Client credential",
            "placeholder": "Paste Jamf Pro OAuth 2.0 client credential",
            "help_text": "Write-only Jamf Pro OAuth 2.0 client credential stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


class JamfClient:
    """Read-only HTTPS client for the Jamf Pro API."""

    def __init__(
        self,
        domain: str,
        client_id: str,
        *,
        credential_env_var: str = DEFAULT_CREDENTIAL_ENV_VAR,
        credential_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.domain = validate_public_https_host(domain, label="Jamf Pro domain")
        clean_client_id = str(client_id or "").strip()
        if not clean_client_id:
            raise ProviderNotConfiguredError("Jamf Pro requires a configured client_id.")
        if credential_value is not None and not str(credential_value).strip():
            raise ProviderNotConfiguredError("Jamf Pro client credential is empty.")

        self.client_id = clean_client_id
        self.api_root = "https://%s" % self.domain
        self.token_url = "https://%s/api/oauth/token" % self.domain
        self.client_secret_env_var: Optional[str] = None if credential_value is not None else credential_env_var
        self._inventory_cache: Optional[Any] = None

        auth = OAuth2ClientCredentialsAuth(
            token_url=self.token_url,
            client_id=self.client_id,
            env_var=self.client_secret_env_var,
            provider=SPEC.name,
            direct_value=credential_value,
            form_encoded=True,
            timeout=timeout,
        )
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        self._auth = auth
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Any) -> Any:
        if self._inventory_cache is not None:
            return self._inventory_cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def get_version(self) -> Dict[str, Any]:
        """Read-only probe against GET /api/v1/jamf-pro-version."""
        payload = self._http.get("/api/v1/jamf-pro-version")
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a version object from Jamf Pro", kind="malformed_response")
        return payload

    def list_computers(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        """List all managed Jamf Pro computers with security and encryption sections."""
        bounded_size = max(1, min(int(page_size), 500))

        def _fetch() -> List[Dict[str, Any]]:
            computers: List[Dict[str, Any]] = []
            for page in range(MAX_PAGES):
                path = (
                    "/api/v1/computers-inventory?"
                    "section=GENERAL&section=DISK_ENCRYPTION&section=OPERATING_SYSTEM&section=SECURITY"
                    "&page=%d&page-size=%d" % (page, bounded_size)
                )
                payload = self._http.get(path)
                if not isinstance(payload, dict):
                    raise IntegrationError("Expected a computer inventory object from Jamf Pro", kind="malformed_response")
                results = payload.get("results")
                if not isinstance(results, list):
                    raise IntegrationError("Expected a results list from Jamf Pro", kind="malformed_response")
                for item in results:
                    if not isinstance(item, dict):
                        raise IntegrationError("Expected computer objects from Jamf Pro", kind="malformed_response")
                computers.extend(results)

                total_raw = payload.get("totalCount")
                if isinstance(total_raw, int) and len(computers) >= total_raw:
                    return computers
                if len(results) < bounded_size:
                    if isinstance(total_raw, int) and total_raw > len(computers):
                        raise IntegrationError(
                            "Jamf Pro reported %d computers but returned %d" % (total_raw, len(computers)),
                            kind="malformed_response",
                        )
                    return computers
            raise IntegrationError(
                "Jamf Pro computer inventory exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("computers:%d" % bounded_size, _fetch)


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> JamfClient:
    """Build a live JamfClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "domain" not in cfg and isinstance(cfg.get("jamf"), Mapping):
        cfg = cfg["jamf"]

    domain = str(cfg.get("domain") or "").strip()
    client_id = str(cfg.get("client_id") or "").strip()
    if not domain or not client_id:
        raise ProviderNotConfiguredError("Jamf Pro requires domain and client_id.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    env_var = str(cfg.get("credential_env_var") or DEFAULT_CREDENTIAL_ENV_VAR)
    client = JamfClient(
        domain,
        client_id,
        credential_env_var=env_var,
        credential_value=str(resolved_secret) if resolved_secret is not None else None,
    )
    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Jamf Pro probe (`GET /api/v1/jamf-pro-version`)."""
    payload = client.get_version()
    if not isinstance(payload, dict):
        raise IntegrationError("Jamf Pro connection probe returned an unexpected payload", kind="malformed_response")
    version = str(payload.get("version") or "unknown")
    domain = str(getattr(client, "domain", "unknown"))
    details = {
        "domain": domain,
        "version": version,
    }
    message = "Connected to Jamf Pro '%s' (version %s)." % (domain, version)
    return message, details


class DemoClient:
    """Deterministic fixtures for Jamf Pro. Only used behind an explicit demo trigger."""

    domain = "demo-vestra.jamfcloud.test"
    client_id = "demo-jamf-client"

    @staticmethod
    def _days_ago(days: int) -> str:
        when = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=days)
        return when.isoformat(timespec="seconds").replace("+00:00", "Z")

    def get_version(self) -> Dict[str, Any]:
        return {"version": "11.11.0-demo"}

    def list_computers(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        return [
            {
                "id": "101",
                "general": {
                    "name": "priya-mbp-m3",
                    "reportDate": self._days_ago(1),
                    "lastContactTime": self._days_ago(1),
                    "remoteManagement": {"managed": True},
                    "mdmCapable": {"capable": True},
                },
                "diskEncryption": {
                    "fileVault2Enabled": True,
                    "individualRecoveryKeyValidityStatus": "VALID",
                    "bootPartitionEncryptionDetails": {
                        "partitionFileVault2State": "ENCRYPTED",
                    },
                },
                "operatingSystem": {
                    "name": "macOS",
                    "version": "15.2",
                },
                "security": {
                    "sipStatus": "ENABLED",
                    "gatekeeperStatus": "APP_STORE_AND_IDENTIFIED_DEVELOPERS",
                },
            },
            {
                "id": "102",
                "general": {
                    "name": "alex-mbp-m2",
                    "reportDate": self._days_ago(3),
                    "lastContactTime": self._days_ago(3),
                    "remoteManagement": {"managed": True},
                    "mdmCapable": {"capable": True},
                },
                "diskEncryption": {
                    "fileVault2Enabled": True,
                    "individualRecoveryKeyValidityStatus": "VALID",
                    "bootPartitionEncryptionDetails": {
                        "partitionFileVault2State": "ENCRYPTED",
                    },
                },
                "operatingSystem": {
                    "name": "macOS",
                    "version": "14.7.2",
                },
                "security": {
                    "sipStatus": "ENABLED",
                    "gatekeeperStatus": "APP_STORE_AND_IDENTIFIED_DEVELOPERS",
                },
            },
            {
                "id": "103",
                "general": {
                    "name": "build-mac-legacy",
                    "reportDate": self._days_ago(42),
                    "lastContactTime": self._days_ago(42),
                    "remoteManagement": {"managed": True},
                    "mdmCapable": {"capable": True},
                },
                "diskEncryption": {
                    "fileVault2Enabled": False,
                    "individualRecoveryKeyValidityStatus": "NOT_APPLICABLE",
                    "bootPartitionEncryptionDetails": {
                        "partitionFileVault2State": "UNENCRYPTED",
                    },
                },
                "operatingSystem": {
                    "name": "macOS",
                    "version": "12.6.8",
                },
                "security": {
                    "sipStatus": "DISABLED",
                    "gatekeeperStatus": "DISABLED",
                },
            },
        ]


DemoJamfClient = DemoClient
