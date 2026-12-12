"""Stripe REST API connector.

Written against the Stripe API documentation:
https://docs.stripe.com/api

Endpoints used, strictly read-only:
  GET /v1/account
  GET /v1/webhook_endpoints

Authentication uses a read-only restricted Stripe API key sent via
`BearerTokenAuth`. Vestra only sends HTTPS GET requests and refuses redirects.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, TypeVar

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_url

T = TypeVar("T")

API_ROOT = "https://api.stripe.com"
USER_AGENT = "Vestra-Compliance/0.3"
DEFAULT_API_KEY_ENV_VAR = "NULLEXPERT_STRIPE_API_KEY"
MAX_PAGES = 25
PAGE_LIMIT = 100

SPEC = ProviderSpec(
    id="stripe",
    name="Stripe",
    vendor="Stripe, Inc.",
    docs_url="https://docs.stripe.com/api",
    auth="bearer_token",
    api_root=API_ROOT,
    required_scopes=[
        "rak_account_read",
        "rak_webhook_endpoint_read",
    ],
    capabilities=[
        "account identity verification",
        "webhook endpoint TLS and destination hygiene",
    ],
    required_env=[DEFAULT_API_KEY_ENV_VAR],
    required_config=[],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Payments & Billing",
    "summary": (
        "Reads Stripe account metadata and configured webhook endpoints to verify HTTPS "
        "transport security, public destination hygiene, and API version posture."
    ),
    "setup_steps": [
        "Open the Stripe Dashboard and navigate to Developers > API keys.",
        "Select Create restricted key and grant Read access only to Account Settings and Webhook Endpoints (keep all write and payment scopes set to None).",
        "Copy the newly generated restricted read-only key before leaving the confirmation screen.",
        "Paste the restricted key below and run Test connection in Vestra to verify GET /v1/account reachability.",
    ],
    "config_fields": [],
    "secret_fields": [
        {
            "name": "api_key",
            "label": "Restricted read-only API key",
            "placeholder": "Paste Stripe restricted read-only key",
            "help_text": "Write-only Stripe restricted API key with Read permissions for Account and Webhook Endpoints. Stored encrypted with pgcrypto.",
        },
    ],
}


class StripeClient:
    """Strictly read-only HTTPS REST client for Stripe."""

    def __init__(
        self,
        api_key_env_var: str = DEFAULT_API_KEY_ENV_VAR,
        api_key_value: Optional[str] = None,
        *,
        api_root: str = API_ROOT,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.api_root = validate_public_https_url(api_root, label="Stripe API URL")
        self._cache = cache

        if http is not None and api_key_value is None:
            self._http = http
            return

        auth = BearerTokenAuth(
            None if api_key_value is not None else api_key_env_var,
            SPEC.name,
            direct_value=api_key_value,
        )
        # Validate credential presence and header safety eagerly without network calls.
        auth.headers()
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth)

    def attach_cache(self, cache: Optional[Any]) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], T]) -> T:
        if self._cache is not None and hasattr(self._cache, "get_or_fetch"):
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def _get_paginated(self, path: str, base_params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        collected: List[Dict[str, Any]] = []
        starting_after: Optional[str] = None
        seen_cursors = set()
        for _page in range(MAX_PAGES):
            params: Dict[str, Any] = dict(base_params or {})
            params["limit"] = PAGE_LIMIT
            if starting_after:
                params["starting_after"] = starting_after
            payload = self._http.get(path, params)
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise IntegrationError("Expected a Stripe list response with a data array", kind="malformed_response")
            batch = payload["data"]
            for entry in batch:
                if not isinstance(entry, dict):
                    raise IntegrationError("Expected JSON objects in Stripe list data", kind="malformed_response")
                collected.append(entry)
            if not payload.get("has_more"):
                return collected
            if not batch:
                return collected
            last_id = str(batch[-1].get("id") or "").strip()
            if not last_id or last_id in seen_cursors:
                raise IntegrationError("Stripe pagination returned a missing or duplicate cursor", kind="malformed_response")
            seen_cursors.add(last_id)
            starting_after = last_id
        raise IntegrationError(
            "Stripe list response exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def get_account(self) -> Dict[str, Any]:
        """Return account metadata via GET /v1/account."""
        def _load() -> Dict[str, Any]:
            payload = self._http.get("/v1/account")
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a Stripe account object", kind="malformed_response")
            return payload

        return self._cached("account", _load)

    def list_webhook_endpoints(self) -> List[Dict[str, Any]]:
        """Return all configured webhook endpoints via GET /v1/webhook_endpoints."""
        return self._cached(
            "webhook_endpoints",
            lambda: self._get_paginated("/v1/webhook_endpoints"),
        )


class DemoClient:
    """Deterministic Stripe fixtures for demo runs. Never used as live proof."""

    def get_account(self) -> Dict[str, Any]:
        return {
            "id": "acct_1DemoVestra0001",
            "country": "US",
            "charges_enabled": True,
            "business_profile": {"name": "Vestra Demo Payments"},
            "settings": {"dashboard": {"display_name": "Vestra Demo Payments"}},
        }

    def list_webhook_endpoints(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "we_1DemoProd0001",
                "url": "https://webhooks.example-prod.test/stripe/events",
                "status": "enabled",
                "api_version": "2024-06-20",
                "enabled_events": ["payment_intent.succeeded", "charge.dispute.created"],
            },
            {
                "id": "we_1DemoBilling0002",
                "url": "https://billing.example-prod.test/hooks/stripe",
                "status": "enabled",
                "api_version": None,
                "enabled_events": ["invoice.paid", "customer.subscription.updated"],
            },
            {
                "id": "we_1DemoLegacy0003",
                "url": "http://legacy-hooks.example-prod.test/stripe",
                "status": "enabled",
                "api_version": "2024-06-20",
                "enabled_events": ["charge.succeeded"],
            },
        ]


DemoStripeClient = DemoClient


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Minimal read-only connection probe using GET /v1/account."""
    account = client.get_account()
    account_id = str(account.get("id") or "")
    country = str(account.get("country") or "")
    business_profile = account.get("business_profile") if isinstance(account.get("business_profile"), dict) else {}
    settings_block = account.get("settings") if isinstance(account.get("settings"), dict) else {}
    dashboard = settings_block.get("dashboard") if isinstance(settings_block.get("dashboard"), dict) else {}
    business_name = str(business_profile.get("name") or dashboard.get("display_name") or "")
    charges_enabled = bool(account.get("charges_enabled", False))
    details = {
        "account_id": account_id,
        "business_name": business_name,
        "country": country,
        "charges_enabled": charges_enabled,
    }
    message = "Connected to Stripe account '%s' (%s)." % (
        business_name or account_id or "unknown",
        account_id or country or "verified",
    )
    return message, details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> StripeClient:
    """Build a live StripeClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "_secret_value" not in cfg and "api_key_env_var" not in cfg and isinstance(cfg.get("stripe"), Mapping):
        cfg = cfg["stripe"]

    api_root = str(cfg.get("api_root") or API_ROOT).strip()
    cache = cfg.get("_cache")
    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        return StripeClient(
            api_key_value=str(resolved_secret),
            api_root=api_root,
            cache=cache,
        )
    env_var = str(cfg.get("api_key_env_var") or DEFAULT_API_KEY_ENV_VAR)
    return StripeClient(
        api_key_env_var=env_var,
        api_root=api_root,
        cache=cache,
    )
