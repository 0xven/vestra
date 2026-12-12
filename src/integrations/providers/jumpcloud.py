"""JumpCloud Directory and Device Management API connector.

Written against the JumpCloud REST API reference:
https://docs.jumpcloud.com/api/1.0/index.html

Endpoints used, all read-only:
  GET /api/systemusers
  GET /api/systems

Authentication uses a read-only JumpCloud API key sent via the `x-api-key`
HTTP header, with an optional `x-org-id` header for multi-tenant accounts.
"""

import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import IntegrationError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_API_KEY_ENV_VAR = "NULLEXPERT_JUMPCLOUD_API_KEY"
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 100
USER_AGENT = "Vestra-Compliance/0.3"
_ORG_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

SPEC = ProviderSpec(
    id="jumpcloud",
    name="JumpCloud",
    vendor="JumpCloud, Inc.",
    docs_url="https://docs.jumpcloud.com/api/1.0/index.html",
    auth="api_key_header",
    api_root="https://console.jumpcloud.com",
    required_scopes=[
        "systemusers:read",
        "systems:read",
        "systeminsights:read",
    ],
    capabilities=[
        "directory user MFA inventory",
        "managed device inventory",
        "full-disk encryption status review",
    ],
    required_env=[DEFAULT_API_KEY_ENV_VAR],
    required_config=[],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Identity & Access",
    "summary": (
        "Reads JumpCloud directory user MFA enrollment posture and managed "
        "endpoint full-disk encryption status."
    ),
    "setup_steps": [
        "Sign in to the JumpCloud Admin Portal using a dedicated Read-Only Administrator account.",
        "Open your administrator profile menu and choose My API Key to copy the read-only API key.",
        "If you manage multiple organizations through JumpCloud Multi-Tenant Portal, optionally note the target Organization ID.",
        "Paste the API key below (and optional Organization ID if needed), then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "org_id",
            "label": "Organization ID (optional)",
            "placeholder": "5f1234567890abcdef123456",
            "required": False,
            "help_text": "Optional JumpCloud Organization ID sent via x-org-id for multi-tenant accounts.",
        },
    ],
    "secret_fields": [
        {
            "name": "api_key",
            "label": "JumpCloud API key",
            "placeholder": "Paste JumpCloud read-only API key",
            "help_text": "Write-only JumpCloud API key sent in x-api-key and stored encrypted with pgcrypto.",
        },
    ],
}


def validate_org_id(org_id: Optional[str]) -> str:
    """Validate an optional JumpCloud Organization ID against header injection."""
    if org_id is None:
        return ""
    cleaned = str(org_id).strip()
    if not cleaned:
        return ""
    if not _ORG_ID_PATTERN.match(cleaned):
        raise IntegrationError(
            "JumpCloud org_id must contain only letters, digits, underscores, or hyphens",
            kind="invalid_config",
        )
    return cleaned


class JumpCloudClient:
    """Read-only HTTPS client for the JumpCloud REST API."""

    def __init__(
        self,
        org_id: str = "",
        api_key_env_var: str = DEFAULT_API_KEY_ENV_VAR,
        api_key_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        self.org_id = validate_org_id(org_id)
        self.api_root = SPEC.api_root
        self._cache: Optional[Any] = None

        if http is not None and api_key_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "x-api-key",
            None if api_key_value is not None else api_key_env_var,
            SPEC.name,
            direct_value=api_key_value,
        )
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if self.org_id:
            headers["x-org-id"] = self.org_id
        # Resolve eagerly so missing or malformed credentials surface before requests.
        headers.update(auth.headers())
        self._http = http or JsonHttpClient(self.api_root, headers, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        if self._cache is not None:
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def _get_paginated(self, path: str, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        bounded = max(1, min(int(limit), 100))
        items: List[Dict[str, Any]] = []
        skip = 0
        for _page in range(MAX_PAGES):
            payload = self._http.get(path, {"limit": bounded, "skip": skip})
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a paginated object from JumpCloud", kind="malformed_response")
            results = payload.get("results")
            if not isinstance(results, list) or not all(isinstance(row, dict) for row in results):
                raise IntegrationError("Expected a list of records in JumpCloud response", kind="malformed_response")
            items.extend(results)
            total_count = payload.get("totalCount")
            if isinstance(total_count, int):
                if len(items) >= total_count or not results:
                    return items
            elif len(results) < bounded:
                return items
            skip += len(results)
        raise IntegrationError(
            "JumpCloud response exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def probe_system_users(self) -> Dict[str, Any]:
        """Minimal read-only probe against GET /api/systemusers?limit=1."""
        payload = self._http.get("/api/systemusers", {"limit": 1})
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise IntegrationError("Expected a systemusers envelope from JumpCloud", kind="malformed_response")
        return payload

    def list_system_users(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """List every JumpCloud directory user across pages."""
        return self._cached("systemusers", lambda: self._get_paginated("/api/systemusers", limit=limit))

    def list_systems(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """List every JumpCloud managed system across pages."""
        return self._cached("systems", lambda: self._get_paginated("/api/systems", limit=limit))


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only JumpCloud connection probe."""
    payload = client.probe_system_users()
    if not isinstance(payload, dict):
        raise IntegrationError("Expected a systemusers object from JumpCloud", kind="malformed_response")
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    total_count = payload.get("totalCount")
    total = int(total_count) if isinstance(total_count, int) else len(results)
    org_id = str(getattr(client, "org_id", "") or "")
    details: Dict[str, Any] = {
        "users_total": total,
        "users_sampled": len(results),
        "org_id": org_id,
    }
    return "Connected to JumpCloud (%d directory user(s) visible)." % total, details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> JumpCloudClient:
    """Build a live JumpCloudClient from provider settings and an optional secret value."""
    cfg: Mapping[str, Any] = settings or {}
    if "org_id" not in cfg and "_secret_value" not in cfg and isinstance(cfg.get("jumpcloud"), Mapping):
        cfg = cfg["jumpcloud"]

    org_id = str(cfg.get("org_id") or "").strip()
    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        client = JumpCloudClient(org_id=org_id, api_key_value=str(resolved_secret))
    else:
        env_var = str(cfg.get("api_key_env_var") or DEFAULT_API_KEY_ENV_VAR)
        client = JumpCloudClient(org_id=org_id, api_key_env_var=env_var)

    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


class DemoClient:
    """Deterministic fixtures for JumpCloud. Only used behind an explicit demo trigger."""

    org_id = "demo-jc-org-001"

    def probe_system_users(self) -> Dict[str, Any]:
        return {
            "totalCount": 4,
            "results": [
                {
                    "id": "jc-u-001",
                    "username": "elena.vance",
                    "email": "elena.vance@example.test",
                }
            ],
        }

    def list_system_users(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "id": "jc-u-001",
                "username": "elena.vance",
                "email": "elena.vance@example.test",
                "displayname": "Elena Vance",
                "activated": True,
                "suspended": False,
                "state": "ACTIVATED",
                "totp_enabled": True,
                "mfa": {"configured": True, "exclusion": False},
            },
            {
                "id": "jc-u-002",
                "username": "marcus.reed",
                "email": "marcus.reed@example.test",
                "displayname": "Marcus Reed",
                "activated": True,
                "suspended": False,
                "state": "ACTIVATED",
                "totp_enabled": True,
                "mfa": {"configured": True, "exclusion": False},
            },
            {
                "id": "jc-u-003",
                "username": "devon.brooks",
                "email": "devon.brooks@example.test",
                "displayname": "Devon Brooks",
                "activated": True,
                "suspended": False,
                "state": "ACTIVATED",
                "totp_enabled": False,
                "mfa": {"configured": False, "exclusion": False},
            },
            {
                "id": "jc-u-004",
                "username": "former.staff",
                "email": "former.staff@example.test",
                "displayname": "Former Staff",
                "activated": True,
                "suspended": True,
                "state": "SUSPENDED",
                "totp_enabled": False,
                "mfa": {"configured": False, "exclusion": False},
            },
        ]

    def list_systems(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "id": "jc-sys-001",
                "displayName": "elena-macbook-pro",
                "hostname": "elena-macbook-pro.local",
                "os": "Mac OS X",
                "version": "15.2",
                "active": True,
                "fde": {"active": True, "keyPresent": True},
            },
            {
                "id": "jc-sys-002",
                "displayName": "marcus-thinkpad",
                "hostname": "marcus-thinkpad",
                "os": "Windows",
                "version": "11",
                "active": True,
                "fde": {"active": True, "keyPresent": True},
            },
            {
                "id": "jc-sys-003",
                "displayName": "priya-workstation",
                "hostname": "priya-workstation",
                "os": "Ubuntu",
                "version": "24.04",
                "active": True,
                "fde": {"active": True, "keyPresent": True},
            },
            {
                "id": "jc-sys-004",
                "displayName": "retired-laptop",
                "hostname": "retired-laptop",
                "os": "Mac OS X",
                "version": "13.0",
                "active": False,
                "fde": {"active": False, "keyPresent": False},
            },
        ]
