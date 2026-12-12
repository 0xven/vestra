"""DigitalOcean API v2 read-only connector.

Written against the DigitalOcean API v2 reference documentation:
  https://docs.digitalocean.com/reference/api/api-reference/

Endpoints used, all read-only:
  GET /v2/account
  GET /v2/droplets?per_page=200
  GET /v2/firewalls?per_page=200
  GET /v2/databases
  GET /v2/databases/{database_uuid}/firewall

Authentication uses a read-only DigitalOcean Personal Access Token sent as a
Bearer credential. All requests run over HTTPS via JsonHttpClient with redirect
refusal, bounded response size, and credential redaction.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_DIGITALOCEAN_TOKEN"
API_ROOT = "https://api.digitalocean.com"
MAX_PAGES = 50

_DB_UUID_RE = re.compile(r"^[A-Za-z0-9_-]{4,128}$")

SPEC = ProviderSpec(
    id="digitalocean",
    name="DigitalOcean",
    vendor="DigitalOcean, LLC",
    docs_url="https://docs.digitalocean.com/reference/api/api-reference/",
    auth="bearer_token",
    api_root=API_ROOT,
    required_scopes=[
        "account:read",
        "droplet:read",
        "firewall:read",
        "database:read",
    ],
    capabilities=[
        "account metadata verification",
        "Droplet and Cloud Firewall ingress review",
        "Managed Database TLS and trusted-source review",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=[],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Cloud Infrastructure",
    "summary": (
        "Reads DigitalOcean account metadata, Droplet and Cloud Firewall ingress policies, "
        "and Managed Database TLS, VPC networking, and trusted-source rules."
    ),
    "setup_steps": [
        "Open the DigitalOcean Control Panel and navigate to API > Tokens.",
        "Generate a custom Personal Access Token with read-only scopes: account:read, droplet:read, firewall:read, and database:read.",
        "Copy the generated token value (starts with dop_v1_).",
        "Paste the token below and run Test connection in Vestra to verify DigitalOcean API reachability.",
    ],
    "config_fields": [],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "Personal access token",
            "placeholder": "dop_v1_...",
            "help_text": (
                "Write-only DigitalOcean read-only personal access token stored encrypted "
                "with pgcrypto. Never returned after save."
            ),
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def _validate_database_id(database_id: str) -> str:
    cleaned = str(database_id or "").strip()
    if not cleaned or not _DB_UUID_RE.match(cleaned):
        raise IntegrationError("DigitalOcean database cluster ID is invalid", kind="invalid_request")
    return cleaned


class DigitalOceanClient:
    """Read-only HTTPS client for the DigitalOcean API v2."""

    def __init__(
        self,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        self._inventory_cache: Optional[Any] = None
        if http is not None:
            self._http = http
            return

        auth = BearerTokenAuth(
            None if token_value else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        # Validate credential availability at construction without network calls.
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
        return cache.get_or_fetch(SPEC.id, key, loader)

    def _get_paginated(self, path: str, collection_key: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        current_path = path
        current_params = params
        seen_links: Set[str] = set()

        for _page in range(MAX_PAGES):
            payload = self._http.get(current_path, current_params)
            if not isinstance(payload, dict):
                raise IntegrationError(
                    "Expected a JSON object for DigitalOcean %s" % collection_key,
                    kind="malformed_response",
                )
            batch = payload.get(collection_key)
            if batch is None:
                batch = []
            if not isinstance(batch, list) or not all(isinstance(entry, dict) for entry in batch):
                raise IntegrationError(
                    "Expected a list of objects for DigitalOcean %s" % collection_key,
                    kind="malformed_response",
                )
            items.extend(batch)

            links = payload.get("links")
            pages = links.get("pages") if isinstance(links, dict) else None
            next_url = pages.get("next") if isinstance(pages, dict) else None
            if not next_url:
                return items
            if not isinstance(next_url, str) or next_url in seen_links:
                raise IntegrationError(
                    "DigitalOcean returned an invalid or duplicate pagination link for %s" % collection_key,
                    kind="malformed_response",
                )
            seen_links.add(next_url)
            current_path, current_params = next_url, None

        raise IntegrationError(
            "DigitalOcean %s exceeded %d pages; refusing to evaluate a partial inventory" % (collection_key, MAX_PAGES),
            kind="pagination_limit",
        )

    def get_account(self) -> Dict[str, Any]:
        """Read-only account probe via GET /v2/account."""
        payload = self._http.get("/v2/account")
        if not isinstance(payload, dict) or not isinstance(payload.get("account"), dict):
            raise IntegrationError("Expected an account envelope from DigitalOcean", kind="malformed_response")
        return dict(payload["account"])

    def list_droplets(self) -> List[Dict[str, Any]]:
        """List all Droplets in the account across all pages."""
        return list(
            self._cached(
                "droplets",
                lambda: self._get_paginated("/v2/droplets", "droplets", {"per_page": 200}),
            )
        )

    def list_firewalls(self) -> List[Dict[str, Any]]:
        """List all Cloud Firewalls in the account across all pages."""
        return list(
            self._cached(
                "firewalls",
                lambda: self._get_paginated("/v2/firewalls", "firewalls", {"per_page": 200}),
            )
        )

    def list_databases(self) -> List[Dict[str, Any]]:
        """List all Managed Database clusters in the account."""
        return list(
            self._cached(
                "databases",
                lambda: self._get_paginated("/v2/databases", "databases"),
            )
        )

    def list_database_firewall_rules(self, database_id: str) -> List[Dict[str, Any]]:
        """Read trusted-source firewall rules for a single Managed Database cluster."""
        clean_id = _validate_database_id(database_id)
        payload = self._http.get("/v2/databases/%s/firewall" % _q(clean_id))
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a firewall envelope for DigitalOcean database", kind="malformed_response")
        rules = payload.get("rules")
        if rules is None:
            return []
        if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
            raise IntegrationError("Expected firewall rule objects for DigitalOcean database", kind="malformed_response")
        return list(rules)


class DemoClient:
    """Deterministic DigitalOcean fixtures for demo runs. Never used as live audit proof."""

    def get_account(self) -> Dict[str, Any]:
        return {
            "uuid": "do-acct-demo-001",
            "status": "active",
            "email_verified": True,
            "droplet_limit": 25,
            "team": {"uuid": "do-team-demo-001", "name": "Vestra Demo Cloud"},
        }

    def list_droplets(self) -> List[Dict[str, Any]]:
        return [
            {"id": 1001, "name": "prod-api-01", "status": "active", "tags": ["prod", "web"]},
            {"id": 1002, "name": "prod-worker-01", "status": "active", "tags": ["prod"]},
            {"id": 1003, "name": "staging-bastion-01", "status": "active", "tags": ["staging"]},
        ]

    def list_firewalls(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "fw-prod-web",
                "name": "prod-web-firewall",
                "status": "succeeded",
                "droplet_ids": [],
                "tags": ["prod"],
                "inbound_rules": [
                    {"protocol": "tcp", "ports": "443", "sources": {"addresses": ["0.0.0.0/0", "::/0"]}},
                    {"protocol": "tcp", "ports": "22", "sources": {"addresses": ["10.10.0.0/16"]}},
                ],
                "outbound_rules": [
                    {"protocol": "tcp", "ports": "0", "destinations": {"addresses": ["0.0.0.0/0", "::/0"]}},
                ],
            },
            {
                "id": "fw-staging-open",
                "name": "staging-bastion-firewall",
                "status": "succeeded",
                "droplet_ids": [1003],
                "tags": [],
                "inbound_rules": [
                    {"protocol": "tcp", "ports": "22", "sources": {"addresses": ["0.0.0.0/0"]}},
                ],
                "outbound_rules": [
                    {"protocol": "tcp", "ports": "0", "destinations": {"addresses": ["0.0.0.0/0"]}},
                ],
            },
        ]

    def list_databases(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "db-prod-pg-001",
                "name": "prod-ledger-pg",
                "engine": "pg",
                "version": "16",
                "region": "nyc3",
                "status": "online",
                "private_network_uuid": "vpc-prod-nyc3-001",
                "connection": {"ssl": True, "port": 25060},
            },
            {
                "id": "db-analytics-pg-002",
                "name": "analytics-staging-pg",
                "engine": "pg",
                "version": "16",
                "region": "nyc3",
                "status": "online",
                "private_network_uuid": "",
                "connection": {"ssl": True, "port": 25060},
            },
        ]

    def list_database_firewall_rules(self, database_id: str) -> List[Dict[str, Any]]:
        if database_id == "db-prod-pg-001":
            return [
                {"uuid": "rule-1", "type": "tag", "value": "prod"},
            ]
        return []


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> DigitalOceanClient:
    """Build a live DigitalOceanClient from provider settings and an optional token."""
    raw = dict(settings or {})
    cfg = raw.get("digitalocean") if isinstance(raw.get("digitalocean"), Mapping) else raw

    resolved_secret = secret_value if secret_value is not None else raw.get("_secret_value", cfg.get("_secret_value"))
    if resolved_secret is not None:
        cleaned_secret = str(resolved_secret).strip()
        if not cleaned_secret:
            raise ProviderNotConfiguredError("DigitalOcean access token is empty.")
        return DigitalOceanClient(token_value=cleaned_secret)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return DigitalOceanClient(token_env_var=token_env_var)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only DigitalOcean account probe."""
    account = client.get_account()
    account_uuid = str(account.get("uuid") or "")
    status = str(account.get("status") or "unknown")
    droplet_limit = int(account.get("droplet_limit") or 0)
    team = account.get("team") if isinstance(account.get("team"), dict) else {}
    team_name = str(team.get("name") or "")
    details = {
        "account_uuid": account_uuid,
        "status": status,
        "email_verified": account.get("email_verified") is True,
        "droplet_limit": droplet_limit,
        "team_name": team_name,
    }
    label = team_name or account_uuid or "DigitalOcean account"
    message = "Connected to DigitalOcean (%s, status %s)." % (label, status)
    return message, details
