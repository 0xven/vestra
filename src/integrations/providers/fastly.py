"""Fastly Edge API connector.

Written against the Fastly REST API documentation:
https://www.fastly.com/documentation/reference/api/

Read-only endpoints used:
  GET /current_customer
  GET /tls/configurations
  GET /service
  GET /service/{service_id}/version/{version}/waf
  GET /service/{service_id}/version/{version}/logging

Authentication uses a read-only Fastly API token (`global:read`) sent via the
`Fastly-Key` request header. All requests execute over HTTPS through
`JsonHttpClient` with redirect refusal and bounded pagination.
"""

import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_FASTLY_API_KEY"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PER_PAGE = 100

SPEC = ProviderSpec(
    id="fastly",
    name="Fastly",
    vendor="Fastly, Inc.",
    docs_url="https://www.fastly.com/documentation/reference/api/",
    auth="api_key_header",
    api_root="https://api.fastly.com",
    required_scopes=["global:read"],
    capabilities=[
        "customer metadata probe",
        "TLS configuration inventory",
        "edge service WAF and real-time logging posture",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=[],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Edge Security & DNS",
    "summary": (
        "Reads Fastly TLS configurations, active edge services, WAF protection posture, "
        "and real-time logging endpoints."
    ),
    "setup_steps": [
        "Open the Fastly web interface and navigate to Account > Personal Profile > API Tokens (or Automation Tokens).",
        "Create a new token scoped strictly to global:read so Vestra can inspect services, TLS configurations, WAF status, and logging sinks without write access.",
        "Restrict the token scope to all production services in audit scope and set a rotation reminder.",
        "Paste the Fastly API token below and run Test connection to verify read-only customer reachability.",
    ],
    "config_fields": [],
    "secret_fields": [
        {
            "name": "api_key",
            "label": "Fastly API token",
            "placeholder": "Paste Fastly read-only API token",
            "help_text": "Write-only Fastly API token with global:read scope sent in Fastly-Key. Stored encrypted with pgcrypto.",
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


class FastlyClient:
    """Read-only HTTPS client for the Fastly Edge API."""

    def __init__(
        self,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.api_root = SPEC.api_root
        self._inventory_cache = cache

        if http is not None and token_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "Fastly-Key",
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        # Validate credential presence and header safety eagerly with zero network calls.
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

    def get_current_customer(self) -> Dict[str, Any]:
        """Read-only connection probe against GET /current_customer."""
        payload = self._http.get("/current_customer")
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a Fastly customer object", kind="malformed_response")
        return payload

    def list_tls_configurations(self) -> List[Dict[str, Any]]:
        """Return every Fastly TLS configuration across paginated JSON:API pages."""

        def _load() -> List[Dict[str, Any]]:
            configs: List[Dict[str, Any]] = []
            current_path: Optional[str] = "/tls/configurations"
            params: Optional[Dict[str, Any]] = {"page[size]": DEFAULT_PER_PAGE}
            seen_urls = set()

            for _page in range(MAX_PAGES):
                payload = self._http.get(current_path or "/tls/configurations", params)
                if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                    raise IntegrationError(
                        "Expected a JSON:API data list from Fastly TLS configurations",
                        kind="malformed_response",
                    )
                for item in payload["data"]:
                    if not isinstance(item, dict):
                        raise IntegrationError(
                            "Expected TLS configuration objects from Fastly",
                            kind="malformed_response",
                        )
                    configs.append(item)

                links = payload.get("links")
                next_url = links.get("next") if isinstance(links, dict) else None
                if not next_url:
                    return configs
                if not isinstance(next_url, str) or next_url in seen_urls:
                    raise IntegrationError(
                        "Fastly TLS pagination returned an invalid or duplicate next link",
                        kind="malformed_response",
                    )
                seen_urls.add(next_url)
                current_path = next_url
                params = None

            raise IntegrationError(
                "Fastly TLS configuration list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return list(self._cached("/tls/configurations", _load))

    def list_services(self, per_page: int = DEFAULT_PER_PAGE) -> List[Dict[str, Any]]:
        """Return every Fastly service across numbered pages."""

        def _load() -> List[Dict[str, Any]]:
            services: List[Dict[str, Any]] = []
            for page in range(1, MAX_PAGES + 1):
                payload = self._http.get("/service", {"page": page, "per_page": per_page})
                if not isinstance(payload, list):
                    raise IntegrationError("Expected a service list from Fastly", kind="malformed_response")
                for item in payload:
                    if not isinstance(item, dict):
                        raise IntegrationError("Expected service objects from Fastly", kind="malformed_response")
                services.extend(payload)
                if len(payload) < per_page:
                    return services
            raise IntegrationError(
                "Fastly service list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return list(self._cached("/service", _load))

    def get_service_waf_status(self, service_id: str, version: int) -> Dict[str, Any]:
        """Inspect WAF protection attached to a Fastly service version.

        Fastly returns HTTP 404 when no WAF object exists on the service version.
        401/403 always propagates as CredentialError and never reads as absent.
        """
        path = "/service/%s/version/%d/waf" % (_q(service_id), int(version))
        try:
            payload = self._http.get(path)
        except IntegrationError as exc:
            if exc.status == 404:
                return {"enabled": False, "active_rules_count": 0, "waf_ids": []}
            raise

        if isinstance(payload, list):
            active_wafs = [w for w in payload if isinstance(w, dict) and not w.get("disabled", False)]
            waf_ids = [str(w.get("id") or "") for w in active_wafs if w.get("id")]
            rules_count = sum(int(w.get("active_rules_count") or w.get("prefetch_condition_count") or 1) for w in active_wafs)
            return {"enabled": len(active_wafs) > 0, "active_rules_count": rules_count, "waf_ids": waf_ids}

        if isinstance(payload, dict):
            if isinstance(payload.get("data"), list):
                items = [w for w in payload["data"] if isinstance(w, dict)]
                active_wafs = [
                    w for w in items
                    if not (w.get("attributes") or {}).get("disabled", False)
                ]
                waf_ids = [str(w.get("id") or "") for w in active_wafs if w.get("id")]
                return {"enabled": len(active_wafs) > 0, "active_rules_count": len(active_wafs), "waf_ids": waf_ids}
            enabled = payload.get("enabled")
            if isinstance(enabled, bool):
                return {
                    "enabled": enabled,
                    "active_rules_count": int(payload.get("active_rules_count") or (1 if enabled else 0)),
                    "waf_ids": [str(payload.get("id"))] if payload.get("id") else [],
                }
            if payload.get("id") and not payload.get("disabled", False):
                return {
                    "enabled": True,
                    "active_rules_count": int(payload.get("active_rules_count") or 1),
                    "waf_ids": [str(payload["id"])],
                }
            return {"enabled": False, "active_rules_count": 0, "waf_ids": []}

        raise IntegrationError("Expected a WAF status response from Fastly", kind="malformed_response")

    def list_service_logging(self, service_id: str, version: int) -> List[Dict[str, Any]]:
        """Return configured real-time logging endpoints for a Fastly service version."""
        path = "/service/%s/version/%d/logging" % (_q(service_id), int(version))
        try:
            payload = self._http.get(path)
        except IntegrationError as exc:
            if exc.status == 404:
                return []
            raise

        if isinstance(payload, list):
            if not all(isinstance(entry, dict) for entry in payload):
                raise IntegrationError("Expected logging endpoint objects from Fastly", kind="malformed_response")
            return list(payload)
        if isinstance(payload, dict):
            endpoints: List[Dict[str, Any]] = []
            for sink_type, items in payload.items():
                if isinstance(items, list):
                    for entry in items:
                        if isinstance(entry, dict):
                            enriched = dict(entry)
                            enriched.setdefault("type", str(sink_type))
                            endpoints.append(enriched)
            return endpoints
        raise IntegrationError("Expected a logging configuration response from Fastly", kind="malformed_response")


class DemoClient:
    """Deterministic Fastly fixtures. Used only behind an explicit demo trigger."""

    def get_current_customer(self) -> Dict[str, Any]:
        return {
            "id": "cust-demo-fastly-01",
            "name": "Vestra Edge Demo",
            "owner_id": "user-demo-owner",
        }

    def list_tls_configurations(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "tls-cfg-prod",
                "type": "tls_configuration",
                "attributes": {
                    "name": "Production TLS 1.2+ Strict",
                    "default": True,
                    "http_protocols": ["http/1.1", "http/2"],
                    "tls_protocols": ["1.2", "1.3"],
                },
            },
            {
                "id": "tls-cfg-api",
                "type": "tls_configuration",
                "attributes": {
                    "name": "API Edge TLS 1.3 Only",
                    "default": False,
                    "http_protocols": ["http/2", "http/3"],
                    "tls_protocols": ["1.3"],
                },
            },
            {
                "id": "tls-cfg-legacy",
                "type": "tls_configuration",
                "attributes": {
                    "name": "Legacy Storefront Compatibility",
                    "default": False,
                    "http_protocols": ["http/1.1"],
                    "tls_protocols": ["1.0", "1.1", "1.2"],
                },
            },
        ]

    def list_services(self, per_page: int = DEFAULT_PER_PAGE) -> List[Dict[str, Any]]:
        return [
            {
                "id": "svc-checkout-01",
                "name": "Checkout Edge",
                "versions": [{"number": 12, "active": True}],
            },
            {
                "id": "svc-api-02",
                "name": "Public API Edge",
                "versions": [{"number": 7, "active": True}],
            },
            {
                "id": "svc-marketing-03",
                "name": "Legacy Marketing Edge",
                "versions": [{"number": 3, "active": True}],
            },
        ]

    def get_service_waf_status(self, service_id: str, version: int) -> Dict[str, Any]:
        fixtures = {
            "svc-checkout-01": {"enabled": True, "active_rules_count": 42, "waf_ids": ["waf-checkout-1"]},
            "svc-api-02": {"enabled": True, "active_rules_count": 24, "waf_ids": ["waf-api-1"]},
            "svc-marketing-03": {"enabled": False, "active_rules_count": 0, "waf_ids": []},
        }
        if service_id not in fixtures:
            raise IntegrationError("No Fastly WAF fixture for %s" % service_id, kind="malformed_response")
        return dict(fixtures[service_id])

    def list_service_logging(self, service_id: str, version: int) -> List[Dict[str, Any]]:
        fixtures = {
            "svc-checkout-01": [{"name": "s3-audit-archive", "type": "s3"}],
            "svc-api-02": [{"name": "datadog-edge-telemetry", "type": "datadog"}],
            "svc-marketing-03": [],
        }
        if service_id not in fixtures:
            raise IntegrationError("No Fastly logging fixture for %s" % service_id, kind="malformed_response")
        return list(fixtures[service_id])


DemoFastlyClient = DemoClient


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> FastlyClient:
    """Build a live FastlyClient from provider settings and optional credential."""
    cfg: Mapping[str, Any] = settings or {}
    if isinstance(cfg.get("fastly"), Mapping) and "_secret_value" not in cfg:
        cfg = cfg["fastly"]

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    cache = cfg.get("_cache")
    if resolved_secret is not None:
        cleaned = str(resolved_secret).strip()
        if not cleaned:
            raise ProviderNotConfiguredError("Fastly API token is empty.")
        return FastlyClient(token_value=cleaned, cache=cache)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return FastlyClient(token_env_var=token_env_var, cache=cache)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Read-only probe against Fastly GET /current_customer."""
    customer = client.get_current_customer()
    customer_id = str(customer.get("id") or "")
    customer_name = str(customer.get("name") or customer_id or "Fastly customer")
    owner_id = str(customer.get("owner_id") or "")
    details = {
        "customer_id": customer_id,
        "name": customer_name,
        "owner_id": owner_id,
    }
    message = "Connected to Fastly customer '%s'." % customer_name
    return message, details
