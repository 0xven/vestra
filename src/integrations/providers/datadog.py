"""Datadog API connector.

Written against the Datadog REST API documentation:
https://docs.datadoghq.com/api/latest/

Read-only endpoints used:
  GET /api/v1/validate
  GET /api/v2/security_monitoring/rules
  GET /api/v1/logs/config/indexes

Authentication sends a paired Datadog API key (`DD-API-KEY`) and read-only
Application key (`DD-APPLICATION-KEY`) parsed from a single encrypted credential
via `parse_paired_secret`. The Datadog site is strictly allowlisted to official
Datadog domains to prevent SSRF.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import parse_paired_secret, read_secret
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_KEYS_ENV_VAR = "NULLEXPERT_DATADOG_KEYS"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PAGE_SIZE = 100

ALLOWED_SITES: Dict[str, str] = {
    "datadoghq.com": "https://api.datadoghq.com",
    "us3.datadoghq.com": "https://api.us3.datadoghq.com",
    "us5.datadoghq.com": "https://api.us5.datadoghq.com",
    "datadoghq.eu": "https://api.datadoghq.eu",
    "ap1.datadoghq.com": "https://api.ap1.datadoghq.com",
    "ddog-gov.com": "https://api.ddog-gov.com",
}

SPEC = ProviderSpec(
    id="datadog",
    name="Datadog",
    vendor="Datadog, Inc.",
    docs_url="https://docs.datadoghq.com/api/latest/",
    auth="api_key_header",
    api_root="https://api.datadoghq.com",
    required_scopes=[
        "security_monitoring_rules:read",
        "logs_indexes:read",
    ],
    capabilities=[
        "API key validation probe",
        "Cloud SIEM security monitoring rule posture",
        "log index retention evaluation",
    ],
    required_env=[DEFAULT_KEYS_ENV_VAR],
    required_config=["site"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Observability & Logging",
    "summary": (
        "Reads Datadog Cloud SIEM security monitoring detection rules and log index "
        "retention policies across your official Datadog site."
    ),
    "setup_steps": [
        "Open Organization Settings > API Keys in Datadog and create or copy an API key for Vestra.",
        "Open Organization Settings > Application Keys and create a scoped Application key restricted to security_monitoring_rules_read and logs_read_index_data.",
        "Enter your official Datadog site domain (for example datadoghq.com or datadoghq.eu).",
        "Enter the paired credential below as API_KEY:APP_KEY (or API key on line 1 and Application key on line 2).",
        "Run Test connection to validate read-only Datadog API reachability before syncing.",
    ],
    "config_fields": [
        {
            "name": "site",
            "label": "Datadog site",
            "placeholder": "datadoghq.com",
            "required": True,
            "help_text": "Official Datadog site domain (datadoghq.com, us3.datadoghq.com, us5.datadoghq.com, datadoghq.eu, ap1.datadoghq.com, or ddog-gov.com).",
        },
    ],
    "secret_fields": [
        {
            "name": "api_and_application_keys",
            "label": "API key and Application key",
            "placeholder": "DD_API_KEY:DD_APPLICATION_KEY",
            "help_text": "Write-only Datadog API key and scoped Application key separated by ':' or a newline. Stored encrypted with pgcrypto.",
        },
    ],
}


def validate_datadog_site(site: str) -> str:
    """Validate a Datadog site against the strict official site allowlist."""
    if not isinstance(site, str):
        raise IntegrationError("Datadog site must be a string", kind="invalid_config")
    cleaned = site.strip().lower()
    if not cleaned:
        raise ProviderNotConfiguredError("Datadog site is not configured.")
    if cleaned not in ALLOWED_SITES:
        raise IntegrationError(
            "Unsupported Datadog site '%s'; expected one of: %s"
            % (cleaned[:80], ", ".join(sorted(ALLOWED_SITES))),
            kind="invalid_config",
        )
    return cleaned


class _DatadogPairedAuth:
    """Auth adapter emitting Datadog DD-API-KEY and DD-APPLICATION-KEY headers."""

    kind = "api_key_header"

    def __init__(self, api_key: str, app_key: str) -> None:
        self._api_key = api_key
        self._app_key = app_key

    def headers(self) -> Dict[str, str]:
        return {
            "DD-API-KEY": self._api_key,
            "DD-APPLICATION-KEY": self._app_key,
        }


class DatadogClient:
    """Read-only HTTPS client for the Datadog REST API."""

    def __init__(
        self,
        site: str,
        keys_env_var: str = DEFAULT_KEYS_ENV_VAR,
        paired_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.site = validate_datadog_site(site)
        self.api_root = ALLOWED_SITES[self.site]
        self._inventory_cache = cache

        if http is not None and paired_value is None:
            self._http = http
            return

        raw_secret = (
            str(paired_value)
            if paired_value is not None
            else read_secret(keys_env_var, SPEC.name)
        )
        api_key, app_key = parse_paired_secret(
            raw_secret,
            "API key",
            "Application key",
            provider=SPEC.name,
        )
        auth = _DatadogPairedAuth(api_key, app_key)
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

    def validate_keys(self) -> Dict[str, Any]:
        """Read-only probe against GET /api/v1/validate."""
        payload = self._http.get("/api/v1/validate")
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a validation object from Datadog", kind="malformed_response")
        if payload.get("valid") is not True:
            raise CredentialError("Datadog reported the API key as invalid.")
        return payload

    def list_security_monitoring_rules(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        """Return all Datadog Cloud SIEM security monitoring rules."""

        def _load() -> List[Dict[str, Any]]:
            rules: List[Dict[str, Any]] = []
            for page_number in range(MAX_PAGES):
                payload = self._http.get(
                    "/api/v2/security_monitoring/rules",
                    {"page[size]": page_size, "page[number]": page_number},
                )
                if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                    raise IntegrationError(
                        "Expected a security monitoring rules list from Datadog",
                        kind="malformed_response",
                    )
                batch = payload["data"]
                for rule in batch:
                    if not isinstance(rule, dict):
                        raise IntegrationError(
                            "Expected rule objects from Datadog security monitoring",
                            kind="malformed_response",
                        )
                rules.extend(batch)
                meta = payload.get("meta")
                page_meta = meta.get("page") if isinstance(meta, dict) else None
                total_count = page_meta.get("total_count") if isinstance(page_meta, dict) else None
                if isinstance(total_count, int):
                    if len(rules) >= total_count or not batch:
                        return rules
                elif len(batch) < page_size:
                    return rules
            raise IntegrationError(
                "Datadog security monitoring rules exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return list(self._cached("/api/v2/security_monitoring/rules", _load))

    def list_log_indexes(self) -> List[Dict[str, Any]]:
        """Return configured Datadog log indexes and retention settings."""

        def _load() -> List[Dict[str, Any]]:
            payload = self._http.get("/api/v1/logs/config/indexes")
            if not isinstance(payload, dict) or not isinstance(payload.get("indexes"), list):
                raise IntegrationError(
                    "Expected a log indexes payload from Datadog",
                    kind="malformed_response",
                )
            indexes = payload["indexes"]
            if not all(isinstance(entry, dict) for entry in indexes):
                raise IntegrationError(
                    "Expected log index objects from Datadog",
                    kind="malformed_response",
                )
            return list(indexes)

        return list(self._cached("/api/v1/logs/config/indexes", _load))


class DemoClient:
    """Deterministic Datadog fixtures. Used only behind an explicit demo trigger."""

    site = "datadoghq.com"

    def validate_keys(self) -> Dict[str, Any]:
        return {"valid": True}

    def list_security_monitoring_rules(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        return [
            {
                "id": "dd-rule-001",
                "name": "Production IAM Privilege Escalation Detected",
                "isEnabled": True,
                "type": "log_detection",
                "cases": [
                    {"name": "High severity escalation", "status": "high", "notifications": ["@pagerduty-secops"]},
                ],
            },
            {
                "id": "dd-rule-002",
                "name": "Brute Force Login Spike on Admin Portal",
                "isEnabled": True,
                "type": "log_detection",
                "cases": [
                    {"name": "Credential stuffing alert", "status": "medium", "notifications": ["@slack-security-alerts"]},
                ],
            },
            {
                "id": "dd-rule-003",
                "name": "Audit Pipeline Ingestion Drop",
                "isEnabled": True,
                "type": "log_detection",
                "cases": [
                    {"name": "Critical control failure", "status": "critical", "notifications": ["@pagerduty-secops"]},
                ],
            },
        ]

    def list_log_indexes(self) -> List[Dict[str, Any]]:
        return [
            {"name": "main", "num_retention_days": 90, "is_rate_limited": False, "daily_limit": 5000000},
            {"name": "security-audit", "num_retention_days": 365, "is_rate_limited": False, "daily_limit": None},
            {"name": "staging-app", "num_retention_days": 15, "is_rate_limited": False, "daily_limit": 1000000},
        ]


DemoDatadogClient = DemoClient


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> DatadogClient:
    """Build a live DatadogClient from provider settings and optional paired keys."""
    cfg: Mapping[str, Any] = settings or {}
    if isinstance(cfg.get("datadog"), Mapping) and "site" not in cfg:
        cfg = cfg["datadog"]

    site = str(cfg.get("site") or "").strip()
    if not site:
        raise ProviderNotConfiguredError("Datadog requires a configured site (for example datadoghq.com).")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    cache = cfg.get("_cache")
    if resolved_secret is not None:
        return DatadogClient(site, paired_value=str(resolved_secret), cache=cache)
    keys_env_var = str(cfg.get("keys_env_var") or DEFAULT_KEYS_ENV_VAR)
    return DatadogClient(site, keys_env_var=keys_env_var, cache=cache)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Read-only probe against Datadog GET /api/v1/validate."""
    payload = client.validate_keys()
    site = str(getattr(client, "site", "datadoghq.com"))
    valid = payload.get("valid") is True
    details = {
        "site": site,
        "valid": valid,
    }
    message = "Connected to Datadog site '%s' (credentials validated)." % site
    return message, details
