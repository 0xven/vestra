"""Okta Management API connector.

Written against the Okta Management REST API documentation:
https://developer.okta.com/docs/reference/

Endpoints used, all read-only:
  GET /api/v1/org
  GET /api/v1/users?filter=status eq "ACTIVE"
  GET /api/v1/users/{id}/factors
  GET /api/v1/users/{id}/roles
  GET /api/v1/policies?type=MFA_ENROLL
  GET /api/v1/policies?type=OKTA_SIGN_ON

Required token scopes (read-only):
  okta.users.read, okta.roles.read, okta.policies.read, okta.factors.read

Authentication uses an Okta API token via `Authorization: SSWS <token>` by
default, or `Authorization: Bearer <token>` when an OAuth 2.0 scoped access
token is provided (either prefixed with `Bearer ` or with `auth_scheme="bearer"`).
Vestra only ever sends HTTPS GET requests and refuses redirects.
"""

from datetime import datetime, timedelta, timezone
import ipaddress
import re
import urllib.parse
from typing import Any, Dict, List, Optional

from src.integrations.auth import read_secret
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, next_link

# Hard ceiling on paginated list responses. Hitting it raises instead of
# returning a partial inventory that could read as a false pass.
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 200
DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_OKTA_API_TOKEN"

_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DISALLOWED_TLDS = frozenset({"localhost", "local", "internal", "arpa"})
_LINK_NEXT_RE = re.compile(r'<([^>]*)>\s*;[^,]*\brel="?next"?', re.IGNORECASE)


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_okta_domain(domain: str) -> str:
    """Validate and normalize an Okta organization domain as a bare FQDN.

    Rejects schemes (http://, https://, etc.), paths, query strings, fragments,
    ports, userinfo, whitespace/control characters, IP addresses, and loopback
    or local hostnames so the connector only ever builds HTTPS requests to the
    intended Okta tenant host.
    """
    if not isinstance(domain, str):
        raise IntegrationError("Okta domain must be a hostname string", kind="invalid_config")
    cleaned = domain.strip().lower()
    if not cleaned:
        raise ProviderNotConfiguredError("Okta domain is not configured.")
    if len(cleaned) > 253:
        raise IntegrationError("Okta domain exceeds maximum hostname length", kind="invalid_config")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise IntegrationError("Okta domain contains invalid whitespace or control characters", kind="invalid_config")
    if "://" in cleaned or "/" in cleaned or "?" in cleaned or "#" in cleaned or "@" in cleaned or ":" in cleaned or "\\" in cleaned:
        raise IntegrationError(
            "Okta domain must be a bare hostname such as acme.okta.com without scheme, port, or path",
            kind="invalid_config",
        )
    if cleaned.startswith(".") or cleaned.endswith(".") or ".." in cleaned:
        raise IntegrationError("Okta domain is not a valid hostname", kind="invalid_config")

    # Refuse IPv4/IPv6 literals.
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise IntegrationError("Okta domain must be a hostname, not an IP address", kind="invalid_config")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise IntegrationError("Okta domain must be a fully qualified domain name", kind="invalid_config")
    if any(not _FQDN_LABEL_RE.match(label) for label in labels):
        raise IntegrationError("Okta domain contains invalid hostname labels", kind="invalid_config")
    tld = labels[-1]
    if tld in _DISALLOWED_TLDS or not any(ch.isalpha() for ch in tld):
        raise IntegrationError("Okta domain uses a disallowed or non-public top-level domain", kind="invalid_config")
    return cleaned


def _okta_next_link(headers: Any) -> Optional[str]:
    """Extract the rel="next" URL across one or more Okta Link headers.

    Okta returns separate Link headers for rel="self" and rel="next". Using
    `get_all` when available inspects every Link header rather than only the
    first one.
    """
    if headers is None:
        return None
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        link_values = get_all("link") or get_all("Link") or []
        for value in link_values:
            match = _LINK_NEXT_RE.search(str(value))
            if match:
                return match.group(1)
        return None
    return next_link(headers)


def _build_authorization_header(raw_token: str, auth_scheme: Optional[str] = None) -> str:
    token = raw_token.strip()
    if not token:
        raise ProviderNotConfiguredError("Okta API token is empty.")
    if "\r" in token or "\n" in token:
        raise CredentialError("Okta credential contains invalid newline characters.")

    lowered = token.lower()
    if lowered.startswith("bearer "):
        value = token[7:].strip()
        if not value:
            raise CredentialError("Okta credential has an empty token value.")
        return "Bearer %s" % value
    if lowered.startswith("ssws "):
        value = token[5:].strip()
        if not value:
            raise CredentialError("Okta credential has an empty token value.")
        return "SSWS %s" % value

    scheme = (auth_scheme or "ssws").strip().lower()
    if scheme == "ssws":
        return "SSWS %s" % token
    if scheme == "bearer":
        return "Bearer %s" % token
    raise IntegrationError("Unsupported Okta auth_scheme; expected 'ssws' or 'bearer'", kind="invalid_config")


OKTA_SPEC = ProviderSpec(
    id="okta",
    name="Okta",
    vendor="Okta, Inc.",
    docs_url="https://developer.okta.com/docs/reference/",
    auth="ssws_or_bearer",
    api_root="https://{domain}/api/v1",
    required_scopes=[
        "okta.users.read",
        "okta.roles.read",
        "okta.policies.read",
        "okta.factors.read",
    ],
    capabilities=[
        "user inventory",
        "MFA enrollment and sign-on policies",
        "administrator role assignments",
        "inactive account detection",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["domain"],
)

# Alias matching the module-level convention used by other provider modules.
SPEC = OKTA_SPEC


class OktaClient:
    """Read-only HTTPS client for the Okta Management API."""

    def __init__(
        self,
        domain: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        auth_scheme: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        self.domain = validate_okta_domain(domain)
        self.api_root = "https://%s" % self.domain

        if http is not None and token_value is None:
            self._http = http
            return

        raw_token = token_value if token_value is not None else read_secret(token_env_var, OKTA_SPEC.name)
        headers = {
            "Accept": "application/json",
            "User-Agent": "Vestra-Compliance/1.0",
            "Authorization": _build_authorization_header(str(raw_token), auth_scheme=auth_scheme),
        }
        self._http = http or JsonHttpClient(self.api_root, headers)

    def _get_paginated(self, path: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        current_path = path
        current_params = params
        seen_urls = set()
        for _page in range(MAX_PAGES):
            payload, headers = self._http.get_page(current_path, current_params)
            if not isinstance(payload, list):
                raise IntegrationError("Expected a list response from Okta", kind="malformed_response")
            for entry in payload:
                if not isinstance(entry, dict):
                    raise IntegrationError("Expected JSON objects in Okta list response", kind="malformed_response")
            items.extend(payload)
            following = _okta_next_link(headers)
            if not following:
                return items
            if following in seen_urls:
                raise IntegrationError("Okta pagination returned a duplicate next link", kind="malformed_response")
            seen_urls.add(following)
            current_path, current_params = following, None
        raise IntegrationError(
            "Okta list response exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def probe_org(self) -> Dict[str, Any]:
        """Read-only connection probe against GET /api/v1/org."""
        payload = self._http.get("/api/v1/org")
        if not isinstance(payload, dict):
            raise IntegrationError("Expected an organization object from Okta", kind="malformed_response")
        return payload

    def list_active_users(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Return every ACTIVE user in the Okta directory across all pages."""
        return self._get_paginated(
            "/api/v1/users",
            {"filter": 'status eq "ACTIVE"', "limit": limit},
        )

    def list_user_factors(self, user_id: str) -> List[Dict[str, Any]]:
        """Return enrolled MFA factors for a single Okta user."""
        if not user_id or not str(user_id).strip():
            raise IntegrationError("Okta user_id is required to list factors", kind="invalid_request")
        payload = self._http.get("/api/v1/users/%s/factors" % _q(user_id))
        if not isinstance(payload, list):
            raise IntegrationError("Expected a factor list from Okta", kind="malformed_response")
        for entry in payload:
            if not isinstance(entry, dict):
                raise IntegrationError("Expected factor objects from Okta", kind="malformed_response")
        return payload

    def list_user_roles(self, user_id: str) -> List[Dict[str, Any]]:
        """Return assigned administrator roles for a single Okta user."""
        if not user_id or not str(user_id).strip():
            raise IntegrationError("Okta user_id is required to list roles", kind="invalid_request")
        payload = self._http.get("/api/v1/users/%s/roles" % _q(user_id))
        if not isinstance(payload, list):
            raise IntegrationError("Expected a role list from Okta", kind="malformed_response")
        for entry in payload:
            if not isinstance(entry, dict):
                raise IntegrationError("Expected role objects from Okta", kind="malformed_response")
        return payload

    def list_mfa_policies(self) -> List[Dict[str, Any]]:
        """Return MFA_ENROLL and OKTA_SIGN_ON policies from Okta."""
        policies: List[Dict[str, Any]] = []
        seen_ids = set()
        for policy_type in ("MFA_ENROLL", "OKTA_SIGN_ON"):
            batch = self._get_paginated("/api/v1/policies", {"type": policy_type})
            for policy in batch:
                policy_id = policy.get("id")
                if policy_id is not None and policy_id in seen_ids:
                    continue
                if policy_id is not None:
                    seen_ids.add(policy_id)
                policies.append(policy)
        return policies

    def list_super_admins(self) -> List[Dict[str, Any]]:
        """Return active users holding an active SUPER_ADMIN role."""
        super_admins: List[Dict[str, Any]] = []
        for user in self.list_active_users():
            user_id = str(user.get("id") or "")
            if not user_id:
                continue
            roles = self.list_user_roles(user_id)
            active_super_roles = [
                role
                for role in roles
                if str(role.get("type") or "").upper() == "SUPER_ADMIN"
                and str(role.get("status") or "ACTIVE").upper() == "ACTIVE"
            ]
            if active_super_roles:
                record = dict(user)
                record["roles"] = active_super_roles
                super_admins.append(record)
        return super_admins


def build_okta_client(config: Dict[str, Any], secret_value: Optional[str] = None) -> OktaClient:
    """Build a live OktaClient from provider config and an optional secret value."""
    settings: Dict[str, Any] = config or {}
    if "domain" not in settings and isinstance(settings.get("okta"), dict):
        settings = settings["okta"]

    domain = str(settings.get("domain", "") or "").strip()
    if not domain:
        raise ProviderNotConfiguredError("Okta needs a domain.")

    resolved_secret = secret_value if secret_value is not None else settings.get("_secret_value")
    auth_scheme = settings.get("auth_scheme")
    if resolved_secret is not None:
        return OktaClient(
            domain,
            token_value=str(resolved_secret),
            auth_scheme=str(auth_scheme) if auth_scheme else None,
        )
    return OktaClient(
        domain,
        token_env_var=str(settings.get("token_env_var", DEFAULT_TOKEN_ENV_VAR)),
        auth_scheme=str(auth_scheme) if auth_scheme else None,
    )


class DemoOktaClient:
    """Deterministic fixtures for Okta. Only used behind an explicit demo trigger."""

    domain = "example-demo.okta.test"

    @staticmethod
    def _days_ago(days: int) -> str:
        # Anchor at 12:00:00Z so repeated demo calls within the same day produce
        # identical timestamps for deterministic verification tests.
        when = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=days)
        return when.isoformat(timespec="seconds").replace("+00:00", "Z")

    def probe_org(self) -> Dict[str, Any]:
        return {
            "id": "00o1demo0000000001",
            "companyName": "Vestra Demo Organization",
            "subdomain": "example-demo",
            "status": "ACTIVE",
        }

    def list_active_users(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "id": "00u1demo0000000001",
                "status": "ACTIVE",
                "lastLogin": self._days_ago(2),
                "profile": {
                    "firstName": "Elena",
                    "lastName": "Vance",
                    "email": "elena.vance@example.test",
                    "login": "elena.vance@example.test",
                },
            },
            {
                "id": "00u1demo0000000002",
                "status": "ACTIVE",
                "lastLogin": self._days_ago(5),
                "profile": {
                    "firstName": "Marcus",
                    "lastName": "Reed",
                    "email": "marcus.reed@example.test",
                    "login": "marcus.reed@example.test",
                },
            },
            {
                "id": "00u1demo0000000003",
                "status": "ACTIVE",
                "lastLogin": self._days_ago(1),
                "profile": {
                    "firstName": "Priya",
                    "lastName": "Nair",
                    "email": "priya.nair@example.test",
                    "login": "priya.nair@example.test",
                },
            },
            {
                "id": "00u1demo0000000004",
                "status": "ACTIVE",
                # Stale account: exceeds the 90-day PCI 8.2.6 inactivity window.
                "lastLogin": self._days_ago(120),
                "profile": {
                    "firstName": "Jordan",
                    "lastName": "Hale",
                    "email": "jordan.hale@example.test",
                    "login": "jordan.hale@example.test",
                },
            },
        ]

    def list_user_factors(self, user_id: str) -> List[Dict[str, Any]]:
        fixtures: Dict[str, List[Dict[str, Any]]] = {
            "00u1demo0000000001": [
                {"id": "fct-001", "factorType": "webauthn", "provider": "FIDO", "status": "ACTIVE"},
                {"id": "fct-002", "factorType": "token:software:totp", "provider": "OKTA", "status": "ACTIVE"},
            ],
            "00u1demo0000000002": [
                {"id": "fct-003", "factorType": "push", "provider": "OKTA", "status": "ACTIVE"},
            ],
            "00u1demo0000000003": [
                {"id": "fct-004", "factorType": "token:software:totp", "provider": "OKTA", "status": "ACTIVE"},
            ],
            "00u1demo0000000004": [
                {"id": "fct-005", "factorType": "push", "provider": "OKTA", "status": "ACTIVE"},
            ],
        }
        return list(fixtures.get(user_id, []))

    def list_user_roles(self, user_id: str) -> List[Dict[str, Any]]:
        fixtures: Dict[str, List[Dict[str, Any]]] = {
            "00u1demo0000000001": [
                {"id": "rol-001", "type": "SUPER_ADMIN", "label": "Super Organization Administrator", "status": "ACTIVE"},
            ],
            "00u1demo0000000002": [
                {"id": "rol-002", "type": "SUPER_ADMIN", "label": "Super Organization Administrator", "status": "ACTIVE"},
            ],
            "00u1demo0000000003": [
                {"id": "rol-003", "type": "READ_ONLY_ADMIN", "label": "Read Only Administrator", "status": "ACTIVE"},
            ],
            "00u1demo0000000004": [],
        }
        return list(fixtures.get(user_id, []))

    def list_mfa_policies(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "pol-mfa-001",
                "type": "MFA_ENROLL",
                "status": "ACTIVE",
                "name": "Default MFA Enrollment Policy",
            },
            {
                "id": "pol-signon-001",
                "type": "OKTA_SIGN_ON",
                "status": "ACTIVE",
                "name": "Require MFA on Sign-On",
            },
        ]

    def list_super_admins(self) -> List[Dict[str, Any]]:
        super_admins: List[Dict[str, Any]] = []
        for user in self.list_active_users():
            roles = [
                role
                for role in self.list_user_roles(str(user["id"]))
                if role.get("type") == "SUPER_ADMIN" and role.get("status") == "ACTIVE"
            ]
            if roles:
                entry = dict(user)
                entry["roles"] = roles
                super_admins.append(entry)
        return super_admins
