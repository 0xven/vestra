"""OneLogin API v2 connector.

Written against the OneLogin REST API v2 documentation:
https://developers.onelogin.com/api-docs/2/getting-started/dev-overview

Endpoints used, all read-only:
  GET /api/2/users
  GET /api/2/mfa/users/{user_id}/devices

Authentication uses OAuth 2.0 client credentials via HTTP Basic auth against
`https://api.{region}.onelogin.com/auth/oauth2/v2/token` where `region` is
strictly allowlisted to `us` or `eu`.
"""

from datetime import datetime, timedelta, timezone
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import OAuth2ClientCredentialsAuth, read_secret
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, next_link

DEFAULT_CREDENTIAL_ENV_VAR = "NULLEXPERT_ONELOGIN_CLIENT_CREDENTIAL"
ALLOWED_REGIONS = frozenset({"us", "eu"})
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 100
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


def validate_region(region: str) -> str:
    """Validate OneLogin shard region against the strict us/eu allowlist."""
    if not isinstance(region, str):
        raise IntegrationError("OneLogin region must be 'us' or 'eu'", kind="invalid_config")
    cleaned = region.strip().lower()
    if not cleaned:
        raise ProviderNotConfiguredError("OneLogin region is not configured.")
    if cleaned not in ALLOWED_REGIONS:
        raise IntegrationError(
            "OneLogin region must be 'us' or 'eu' (got '%s')" % cleaned[:32],
            kind="invalid_config",
        )
    return cleaned


SPEC = ProviderSpec(
    id="onelogin",
    name="OneLogin",
    vendor="One Identity (OneLogin)",
    docs_url="https://developers.onelogin.com/api-docs/2/getting-started/dev-overview",
    auth="oauth2_client_credentials",
    api_root="https://api.{region}.onelogin.com",
    required_scopes=[
        "read:users",
        "read:mfa_devices",
    ],
    capabilities=[
        "directory user inventory",
        "MFA factor enrollment coverage",
        "inactive account detection",
    ],
    required_env=[DEFAULT_CREDENTIAL_ENV_VAR],
    required_config=["region", "client_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Identity & Access",
    "summary": (
        "Reads OneLogin active users, enrolled MFA devices, and sign-in timestamps "
        "to verify MFA coverage and 90-day inactivity compliance."
    ),
    "setup_steps": [
        "Open the OneLogin Admin Portal and navigate to Developers > API Credentials.",
        "Create a new API credential pair with Read users (or Read all) permissions only.",
        "Confirm your OneLogin shard region (us or eu) and copy the Client ID and Client Secret.",
        "Enter your region, Client ID, and client secret below, then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "region",
            "label": "OneLogin region",
            "placeholder": "us",
            "required": True,
            "help_text": "OneLogin API shard region: us or eu.",
        },
        {
            "name": "client_id",
            "label": "Client ID",
            "placeholder": "0123456789abcdef0123456789abcdef",
            "required": True,
            "help_text": "Read-only API credential Client ID from OneLogin Developers > API Credentials.",
        },
    ],
    "secret_fields": [
        {
            "name": "client_secret",
            "label": "Client secret",
            "placeholder": "Paste OneLogin API client secret",
            "help_text": "Write-only OneLogin OAuth2 client secret stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


class OneLoginClient:
    """Read-only HTTPS client for the OneLogin REST API v2."""

    def __init__(
        self,
        region: str,
        client_id: str,
        credential_env_var: str = DEFAULT_CREDENTIAL_ENV_VAR,
        credential_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.region = validate_region(region)
        clean_client_id = str(client_id or "").strip()
        if not clean_client_id:
            raise ProviderNotConfiguredError("OneLogin requires a client_id.")
        self.client_id = clean_client_id
        self.api_root = "https://api.%s.onelogin.com" % self.region
        self.token_url = "%s/auth/oauth2/v2/token" % self.api_root
        self._cache: Optional[Any] = None

        if http is not None and credential_value is None:
            self._auth = None
            self._http = http
            return

        direct_val: Optional[str] = None
        if credential_value is not None:
            direct_val = str(credential_value).strip()
            if not direct_val:
                raise ProviderNotConfiguredError("OneLogin client credential is empty.")
        else:
            read_secret(credential_env_var, SPEC.name)
            self.client_secret_env_var = credential_env_var

        self._auth = OAuth2ClientCredentialsAuth(
            self.token_url,
            self.client_id,
            None if direct_val is not None else credential_env_var,
            SPEC.name,
            direct_value=direct_val,
            form_encoded=False,
            use_basic_auth=True,
            timeout=timeout,
        )
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        self._http = http or JsonHttpClient(self.api_root, headers, auth=self._auth, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        if self._cache is not None:
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def probe_users(self) -> List[Dict[str, Any]]:
        """Minimal read-only probe against GET /api/2/users?limit=1."""
        payload = self._http.get("/api/2/users", {"limit": 1})
        if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
            raise IntegrationError("Expected a user list from OneLogin", kind="malformed_response")
        return list(payload)

    def list_users(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """List all OneLogin users across cursor/Link pages."""
        def _load() -> List[Dict[str, Any]]:
            bounded = max(1, min(int(limit), 1000))
            users: List[Dict[str, Any]] = []
            path: str = "/api/2/users"
            params: Optional[Dict[str, Any]] = {"limit": bounded}
            seen_cursors = set()
            for _page in range(MAX_PAGES):
                payload, headers = self._http.get_page(path, params)
                if not isinstance(payload, list) or not all(isinstance(row, dict) for row in payload):
                    raise IntegrationError("Expected a list of user objects from OneLogin", kind="malformed_response")
                users.extend(payload)
                cursor = _header(headers, "after-cursor")
                if cursor:
                    if cursor in seen_cursors:
                        raise IntegrationError("OneLogin pagination returned a duplicate cursor", kind="malformed_response")
                    seen_cursors.add(cursor)
                    path = "/api/2/users"
                    params = {"limit": bounded, "cursor": cursor}
                    continue
                following = next_link(headers)
                if following:
                    if following in seen_cursors:
                        raise IntegrationError("OneLogin pagination returned a duplicate next link", kind="malformed_response")
                    seen_cursors.add(following)
                    path = following
                    params = None
                    continue
                return users
            raise IntegrationError(
                "OneLogin user list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("users", _load)

    def list_user_mfa_devices(self, user_id: Any) -> List[Dict[str, Any]]:
        """List enrolled MFA devices for one user via GET /api/2/mfa/users/{user_id}/devices."""
        uid = str(user_id or "").strip()
        if not uid:
            raise IntegrationError("OneLogin user_id is required to list MFA devices", kind="invalid_request")
        payload = self._http.get("/api/2/mfa/users/%s/devices" % _q(uid))
        if isinstance(payload, dict) and isinstance(payload.get("data"), list):
            devices = payload["data"]
        elif isinstance(payload, list):
            devices = payload
        else:
            raise IntegrationError("Expected an MFA device list from OneLogin", kind="malformed_response")
        if not all(isinstance(item, dict) for item in devices):
            raise IntegrationError("Expected MFA device objects from OneLogin", kind="malformed_response")
        return list(devices)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only OneLogin connection probe."""
    users = client.probe_users()
    if not isinstance(users, list):
        raise IntegrationError("Expected a user list from OneLogin", kind="malformed_response")
    region = str(getattr(client, "region", "us"))
    details: Dict[str, Any] = {
        "region": region,
        "users_sampled": len(users),
    }
    return "Connected to OneLogin (%s region, %d user(s) sampled)." % (region, len(users)), details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> OneLoginClient:
    """Build a live OneLoginClient from provider settings and an optional secret value."""
    cfg: Mapping[str, Any] = settings or {}
    if "region" not in cfg and "client_id" not in cfg and isinstance(cfg.get("onelogin"), Mapping):
        cfg = cfg["onelogin"]

    region = str(cfg.get("region") or "").strip()
    client_id = str(cfg.get("client_id") or "").strip()
    if not region or not client_id:
        raise ProviderNotConfiguredError("OneLogin requires region and client_id.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        client = OneLoginClient(region, client_id, credential_value=str(resolved_secret))
    else:
        env_var = str(cfg.get("credential_env_var") or DEFAULT_CREDENTIAL_ENV_VAR)
        client = OneLoginClient(region, client_id, credential_env_var=env_var)

    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


class DemoClient:
    """Deterministic fixtures for OneLogin. Only used behind an explicit demo trigger."""

    region = "us"
    client_id = "demo-onelogin-client-id"

    @staticmethod
    def _days_ago(days: int) -> str:
        when = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=days)
        return when.isoformat(timespec="seconds").replace("+00:00", "Z")

    def probe_users(self) -> List[Dict[str, Any]]:
        return [self.list_users()[0]]

    def list_users(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "id": 1001,
                "email": "elena.vance@example.test",
                "username": "elena.vance",
                "firstname": "Elena",
                "lastname": "Vance",
                "status": 1,
                "last_login": self._days_ago(2),
            },
            {
                "id": 1002,
                "email": "marcus.reed@example.test",
                "username": "marcus.reed",
                "firstname": "Marcus",
                "lastname": "Reed",
                "status": 1,
                "last_login": self._days_ago(7),
            },
            {
                "id": 1003,
                "email": "priya.nair@example.test",
                "username": "priya.nair",
                "firstname": "Priya",
                "lastname": "Nair",
                "status": 1,
                "last_login": self._days_ago(1),
            },
            {
                "id": 1004,
                "email": "jordan.hale@example.test",
                "username": "jordan.hale",
                "firstname": "Jordan",
                "lastname": "Hale",
                "status": 1,
                "last_login": self._days_ago(115),
            },
            {
                "id": 1005,
                "email": "departed.user@example.test",
                "username": "departed.user",
                "firstname": "Departed",
                "lastname": "User",
                "status": 2,
                "last_login": self._days_ago(200),
            },
        ]

    def list_user_mfa_devices(self, user_id: Any) -> List[Dict[str, Any]]:
        uid = str(user_id)
        fixtures: Dict[str, List[Dict[str, Any]]] = {
            "1001": [{"device_id": "ol-dev-1", "type_display_name": "WebAuthn", "default": True, "active": True}],
            "1002": [{"device_id": "ol-dev-2", "type_display_name": "OneLogin Protect", "default": True, "active": True}],
            "1003": [{"device_id": "ol-dev-3", "type_display_name": "Authenticator", "default": True, "active": True}],
            "1004": [{"device_id": "ol-dev-4", "type_display_name": "OneLogin Protect", "default": True, "active": True}],
        }
        return list(fixtures.get(uid, []))
