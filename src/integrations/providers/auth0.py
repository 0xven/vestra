"""Auth0 Management API v2 connector.

Written against the Auth0 Management API v2 reference:
https://auth0.com/docs/api/management/v2

Endpoints used, all read-only:
  GET /api/v2/tenants/settings
  GET /api/v2/guardian/factors
  GET /api/v2/guardian/policies
  GET /api/v2/users
  GET /api/v2/attack-protection/brute-force-protection
  GET /api/v2/attack-protection/suspicious-ip-throttling
  GET /api/v2/attack-protection/breached-password-detection

Authentication uses OAuth 2.0 client credentials against
`https://{domain}/oauth/token` with audience `https://{domain}/api/v2/`.
Every host is validated against SSRF guards and every request is HTTPS-only
with redirects refused.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import OAuth2ClientCredentialsAuth, read_secret
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_host

DEFAULT_CREDENTIAL_ENV_VAR = "NULLEXPERT_AUTH0_CLIENT_CREDENTIAL"
MAX_PAGES = 50
DEFAULT_PER_PAGE = 100
USER_AGENT = "Vestra-Compliance/0.3"

SPEC = ProviderSpec(
    id="auth0",
    name="Auth0",
    vendor="Okta (Auth0)",
    docs_url="https://auth0.com/docs/api/management/v2",
    auth="oauth2_client_credentials",
    api_root="https://{domain}/api/v2",
    required_scopes=[
        "read:tenant_settings",
        "read:guardian_factors",
        "read:guardian_enrollments",
        "read:attack_protection",
        "read:users",
    ],
    capabilities=[
        "tenant settings inspection",
        "MFA guardian factor and policy inventory",
        "user MFA enrollment coverage",
        "brute-force, suspicious-IP, and credential-stuffing attack protection",
    ],
    required_env=[DEFAULT_CREDENTIAL_ENV_VAR],
    required_config=["domain", "client_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Identity & Access",
    "summary": (
        "Reads Auth0 tenant settings, Guardian MFA factors and enforcement policies, "
        "active user MFA enrollment coverage, and attack protection rules."
    ),
    "setup_steps": [
        "Open the Auth0 Dashboard and create a dedicated Machine-to-Machine application under Applications > Applications.",
        "Authorize the application for the Auth0 Management API with only read:tenant_settings, read:guardian_factors, read:guardian_enrollments, read:attack_protection, and read:users.",
        "Copy your bare Auth0 tenant domain (such as acme.us.auth0.com), Client ID, and Client Secret from the application settings.",
        "Enter the domain, Client ID, and client secret below, then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "domain",
            "label": "Auth0 tenant domain",
            "placeholder": "acme.us.auth0.com",
            "required": True,
            "help_text": "Bare Auth0 tenant hostname without https:// or trailing path.",
        },
        {
            "name": "client_id",
            "label": "Client ID",
            "placeholder": "a1b2c3d4e5f6g7h8i9j0",
            "required": True,
            "help_text": "Machine-to-Machine application Client ID authorized for the Management API.",
        },
    ],
    "secret_fields": [
        {
            "name": "client_secret",
            "label": "Client secret",
            "placeholder": "Paste Auth0 Machine-to-Machine client secret",
            "help_text": "Write-only OAuth2 client secret stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


class Auth0Client:
    """Read-only HTTPS client for the Auth0 Management API v2."""

    def __init__(
        self,
        domain: str,
        client_id: str,
        credential_env_var: str = DEFAULT_CREDENTIAL_ENV_VAR,
        credential_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.domain = validate_public_https_host(domain, label="Auth0 domain")
        clean_client_id = str(client_id or "").strip()
        if not clean_client_id:
            raise ProviderNotConfiguredError("Auth0 requires a client_id.")
        self.client_id = clean_client_id
        self.api_root = "https://%s" % self.domain
        self.token_url = "%s/oauth/token" % self.api_root
        self.audience = "%s/api/v2/" % self.api_root
        self._cache: Optional[Any] = None

        if http is not None and credential_value is None:
            self._auth = None
            self._http = http
            return

        direct_val: Optional[str] = None
        if credential_value is not None:
            direct_val = str(credential_value).strip()
            if not direct_val:
                raise ProviderNotConfiguredError("Auth0 client credential is empty.")
        else:
            # Verify environment variable exists eagerly without issuing a network call.
            read_secret(credential_env_var, SPEC.name)
            self.client_secret_env_var = credential_env_var

        self._auth = OAuth2ClientCredentialsAuth(
            self.token_url,
            self.client_id,
            None if direct_val is not None else credential_env_var,
            SPEC.name,
            direct_value=direct_val,
            audience=self.audience,
            form_encoded=False,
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

    def get_tenant_settings(self) -> Dict[str, Any]:
        """Read-only probe and settings lookup via GET /api/v2/tenants/settings."""
        payload = self._http.get("/api/v2/tenants/settings")
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a tenant settings object from Auth0", kind="malformed_response")
        return payload

    def get_guardian_factors(self) -> List[Dict[str, Any]]:
        """List configured Guardian MFA factors via GET /api/v2/guardian/factors."""
        def _load() -> List[Dict[str, Any]]:
            payload = self._http.get("/api/v2/guardian/factors")
            if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
                raise IntegrationError("Expected a Guardian factor list from Auth0", kind="malformed_response")
            return list(payload)

        return self._cached("guardian_factors", _load)

    def get_guardian_policies(self) -> List[str]:
        """List active Guardian MFA enforcement policies via GET /api/v2/guardian/policies."""
        def _load() -> List[str]:
            payload = self._http.get("/api/v2/guardian/policies")
            if not isinstance(payload, list):
                raise IntegrationError("Expected a Guardian policy list from Auth0", kind="malformed_response")
            return [str(item) for item in payload if item is not None]

        return self._cached("guardian_policies", _load)

    def list_users(self, per_page: int = DEFAULT_PER_PAGE) -> List[Dict[str, Any]]:
        """List tenant users across pages via GET /api/v2/users."""
        def _load() -> List[Dict[str, Any]]:
            users: List[Dict[str, Any]] = []
            bounded = max(1, min(int(per_page), 100))
            for page in range(MAX_PAGES):
                payload = self._http.get(
                    "/api/v2/users",
                    {
                        "page": page,
                        "per_page": bounded,
                        "include_totals": "true",
                        "fields": "user_id,email,name,blocked,multifactor",
                        "include_fields": "true",
                    },
                )
                if isinstance(payload, dict):
                    batch = payload.get("users")
                    total = payload.get("total")
                elif isinstance(payload, list):
                    batch = payload
                    total = None
                else:
                    raise IntegrationError("Expected a user list payload from Auth0", kind="malformed_response")
                if not isinstance(batch, list) or not all(isinstance(item, dict) for item in batch):
                    raise IntegrationError("Expected user objects in Auth0 user list", kind="malformed_response")
                users.extend(batch)
                if isinstance(total, int):
                    if len(users) >= total or not batch:
                        return users
                elif len(batch) < bounded:
                    return users
            raise IntegrationError(
                "Auth0 user list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("users", _load)

    def get_attack_protection(self) -> Dict[str, Dict[str, Any]]:
        """Read Auth0 brute-force, suspicious IP throttling, and breached credential settings."""
        def _load() -> Dict[str, Dict[str, Any]]:
            endpoints = (
                ("brute_force", "/api/v2/attack-protection/brute-force-protection"),
                ("suspicious_ip_throttling", "/api/v2/attack-protection/suspicious-ip-throttling"),
                ("breached_credentials", "/api/v2/attack-protection/breached-password-detection"),
            )
            results: Dict[str, Dict[str, Any]] = {}
            for key, path in endpoints:
                payload = self._http.get(path)
                if not isinstance(payload, dict):
                    raise IntegrationError(
                        "Expected an attack protection configuration object from Auth0 for %s" % key,
                        kind="malformed_response",
                    )
                results[key] = payload
            return results

        return self._cached("attack_protection", _load)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Auth0 tenant settings probe."""
    settings = client.get_tenant_settings()
    if not isinstance(settings, dict):
        raise IntegrationError("Expected a tenant settings object from Auth0", kind="malformed_response")
    domain = str(getattr(client, "domain", ""))
    friendly_name = str(settings.get("friendly_name") or domain or "Auth0 tenant")
    details: Dict[str, Any] = {
        "domain": domain,
        "friendly_name": friendly_name,
        "session_lifetime_hours": settings.get("session_lifetime"),
        "idle_session_lifetime_hours": settings.get("idle_session_lifetime"),
    }
    return "Connected to Auth0 tenant '%s' (%s)." % (friendly_name, domain or "configured"), details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> Auth0Client:
    """Build a live Auth0Client from provider settings and an optional secret value."""
    cfg: Mapping[str, Any] = settings or {}
    if "domain" not in cfg and isinstance(cfg.get("auth0"), Mapping):
        cfg = cfg["auth0"]

    domain = str(cfg.get("domain") or "").strip()
    client_id = str(cfg.get("client_id") or "").strip()
    if not domain or not client_id:
        raise ProviderNotConfiguredError("Auth0 requires domain and client_id.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        client = Auth0Client(domain, client_id, credential_value=str(resolved_secret))
    else:
        env_var = str(cfg.get("credential_env_var") or DEFAULT_CREDENTIAL_ENV_VAR)
        client = Auth0Client(domain, client_id, credential_env_var=env_var)

    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


class DemoClient:
    """Deterministic fixtures for Auth0. Only used behind an explicit demo trigger."""

    domain = "vestra-demo.us.auth0.test"
    client_id = "demo-auth0-client-id"

    def get_tenant_settings(self) -> Dict[str, Any]:
        return {
            "friendly_name": "Vestra Demo Auth0 Tenant",
            "session_lifetime": 24,
            "idle_session_lifetime": 12,
            "flags": {"enable_sso": True},
        }

    def get_guardian_factors(self) -> List[Dict[str, Any]]:
        return [
            {"name": "webauthn-roaming", "enabled": True, "trial_expired": False},
            {"name": "otp", "enabled": True, "trial_expired": False},
            {"name": "push-notification", "enabled": True, "trial_expired": False},
            {"name": "sms", "enabled": False, "trial_expired": False},
        ]

    def get_guardian_policies(self) -> List[str]:
        return ["all-applications"]

    def list_users(self, per_page: int = DEFAULT_PER_PAGE) -> List[Dict[str, Any]]:
        return [
            {
                "user_id": "auth0|demo-001",
                "email": "elena.vance@example.test",
                "name": "Elena Vance",
                "blocked": False,
                "multifactor": ["guardian"],
            },
            {
                "user_id": "auth0|demo-002",
                "email": "marcus.reed@example.test",
                "name": "Marcus Reed",
                "blocked": False,
                "multifactor": ["guardian"],
            },
            {
                "user_id": "auth0|demo-003",
                "email": "priya.nair@example.test",
                "name": "Priya Nair",
                "blocked": False,
                "multifactor": ["guardian"],
            },
            {
                "user_id": "auth0|demo-004",
                "email": "former.contractor@example.test",
                "name": "Former Contractor",
                "blocked": True,
                "multifactor": [],
            },
        ]

    def get_attack_protection(self) -> Dict[str, Dict[str, Any]]:
        return {
            "brute_force": {
                "enabled": True,
                "max_attempts": 10,
                "mode": "count_per_identifier_and_ip",
                "shields": ["block", "user_notification"],
            },
            "suspicious_ip_throttling": {
                "enabled": True,
                "shields": ["block", "admin_notification"],
            },
            "breached_credentials": {
                "enabled": False,
                "shields": [],
                "method": "standard",
            },
        }
