"""PagerDuty REST API v2 connector.

Written against the PagerDuty REST API v2 documentation:
https://developer.pagerduty.com/api-reference/

Endpoints used, all read-only:
  GET /abilities
  GET /escalation_policies
  GET /oncalls
  GET /services
  GET /incidents

Authentication uses `Authorization: Token token=<api_key>` via `ApiKeyHeaderAuth`.
Vestra only sends HTTPS GET requests and refuses redirects.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, TypeVar

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import IntegrationError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_url

T = TypeVar("T")

API_ROOT = "https://api.pagerduty.com"
USER_AGENT = "Vestra-Compliance/0.3"
DEFAULT_API_KEY_ENV_VAR = "NULLEXPERT_PAGERDUTY_API_KEY"
MAX_PAGES = 25
PAGE_LIMIT = 100

SPEC = ProviderSpec(
    id="pagerduty",
    name="PagerDuty",
    vendor="PagerDuty, Inc.",
    docs_url="https://developer.pagerduty.com/api-reference/",
    auth="api_key_header",
    api_root=API_ROOT,
    required_scopes=[
        "abilities:read",
        "escalation_policies:read",
        "oncalls:read",
        "services:read",
        "incidents:read",
    ],
    capabilities=[
        "account ability verification",
        "escalation policy and on-call schedule coverage",
        "service escalation mapping and incident response tracking",
    ],
    required_env=[DEFAULT_API_KEY_ENV_VAR],
    required_config=[],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Incident Response",
    "summary": (
        "Reads PagerDuty escalation policies, active on-call schedules, services, and recent "
        "high-urgency incidents to verify 24/7 response coverage and incident SLA handling."
    ),
    "setup_steps": [
        "Open PagerDuty and navigate to Integrations > API Access Keys.",
        "Select Create New API Key, enter a description such as Vestra Compliance Read-Only, and check Read-only API Key.",
        "Copy the generated v2 REST API key before closing the creation modal.",
        "Paste the API key below and run Test connection in Vestra to verify abilities and escalation policy read access.",
    ],
    "config_fields": [],
    "secret_fields": [
        {
            "name": "api_key",
            "label": "Read-only API key",
            "placeholder": "Paste PagerDuty v2 read-only API key",
            "help_text": "Write-only PagerDuty v2 read-only REST API key stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


def _iso_utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class PagerDutyClient:
    """Strictly read-only HTTPS REST API v2 client for PagerDuty."""

    def __init__(
        self,
        api_key_env_var: str = DEFAULT_API_KEY_ENV_VAR,
        api_key_value: Optional[str] = None,
        *,
        api_root: str = API_ROOT,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.api_root = validate_public_https_url(api_root, label="PagerDuty API URL")
        self._cache = cache

        if http is not None and api_key_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "Authorization",
            None if api_key_value is not None else api_key_env_var,
            SPEC.name,
            direct_value=api_key_value,
            prefix="Token token=",
        )
        # Validate presence and CRLF safety eagerly without network I/O.
        auth.headers()
        headers = {
            "Accept": "application/vnd.pagerduty+json;version=2",
            "User-Agent": USER_AGENT,
        }
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth)

    def attach_cache(self, cache: Optional[Any]) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], T]) -> T:
        if self._cache is not None and hasattr(self._cache, "get_or_fetch"):
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def _get_paginated(
        self,
        path: str,
        list_key: str,
        base_params: Optional[Dict[str, Any]] = None,
        *,
        max_items: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        collected: List[Dict[str, Any]] = []
        offset = 0
        for _page in range(MAX_PAGES):
            params: Dict[str, Any] = dict(base_params or {})
            page_limit = PAGE_LIMIT
            if max_items is not None:
                remaining = max_items - len(collected)
                if remaining <= 0:
                    return collected[:max_items]
                page_limit = min(PAGE_LIMIT, remaining)
            params["limit"] = page_limit
            params["offset"] = offset
            payload = self._http.get(path, params)
            if not isinstance(payload, dict) or not isinstance(payload.get(list_key), list):
                raise IntegrationError(
                    "Expected a PagerDuty '%s' list response" % list_key,
                    kind="malformed_response",
                )
            batch = payload[list_key]
            for entry in batch:
                if not isinstance(entry, dict):
                    raise IntegrationError(
                        "Expected JSON objects in PagerDuty '%s' list" % list_key,
                        kind="malformed_response",
                    )
                collected.append(entry)
            if max_items is not None and len(collected) >= max_items:
                return collected[:max_items]
            if not payload.get("more"):
                return collected
            if not batch:
                return collected
            offset += len(batch)
        raise IntegrationError(
            "PagerDuty '%s' response exceeded %d pages; refusing to evaluate a partial inventory"
            % (list_key, MAX_PAGES),
            kind="pagination_limit",
        )

    def list_abilities(self) -> List[str]:
        """Return enabled account abilities via GET /abilities."""
        def _load() -> List[str]:
            payload = self._http.get("/abilities")
            if not isinstance(payload, dict) or not isinstance(payload.get("abilities"), list):
                raise IntegrationError("Expected an abilities list from PagerDuty", kind="malformed_response")
            return [str(item) for item in payload["abilities"]]

        return self._cached("abilities", _load)

    def probe_escalation_policies(self) -> List[Dict[str, Any]]:
        """Read a single escalation policy via GET /escalation_policies?limit=1."""
        payload = self._http.get("/escalation_policies", {"limit": 1})
        if not isinstance(payload, dict) or not isinstance(payload.get("escalation_policies"), list):
            raise IntegrationError(
                "Expected an escalation_policies list from PagerDuty",
                kind="malformed_response",
            )
        policies = payload["escalation_policies"]
        for entry in policies:
            if not isinstance(entry, dict):
                raise IntegrationError("Expected escalation policy objects from PagerDuty", kind="malformed_response")
        return list(policies)

    def list_escalation_policies(self) -> List[Dict[str, Any]]:
        """Return all escalation policies across pages."""
        return self._cached(
            "escalation_policies",
            lambda: self._get_paginated("/escalation_policies", "escalation_policies"),
        )

    def list_oncalls(self) -> List[Dict[str, Any]]:
        """Return active on-call entries across pages."""
        return self._cached(
            "oncalls",
            lambda: self._get_paginated("/oncalls", "oncalls"),
        )

    def list_services(self) -> List[Dict[str, Any]]:
        """Return all PagerDuty services across pages."""
        return self._cached(
            "services",
            lambda: self._get_paginated("/services", "services"),
        )

    def list_recent_incidents(self, days: int = 30, max_items: int = 200) -> List[Dict[str, Any]]:
        """Return recent incidents within the trailing window, newest first."""
        bounded_days = max(1, min(int(days), 90))
        bounded_max = max(1, min(int(max_items), 500))

        def _load() -> List[Dict[str, Any]]:
            now = datetime.now(timezone.utc)
            since = now - timedelta(days=bounded_days)
            return self._get_paginated(
                "/incidents",
                "incidents",
                {
                    "since": _iso_utc(since),
                    "until": _iso_utc(now),
                    "sort_by": "created_at:desc",
                },
                max_items=bounded_max,
            )

        return self._cached("incidents:%d:%d" % (bounded_days, bounded_max), _load)


class DemoClient:
    """Deterministic PagerDuty fixtures for demo runs. Never used as live proof."""

    @staticmethod
    def _hours_ago(hours: int) -> str:
        when = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=hours)
        return _iso_utc(when)

    def list_abilities(self) -> List[str]:
        return [
            "sso",
            "advanced_reports",
            "read_only_users",
            "scheduled_actions",
            "teams",
        ]

    def probe_escalation_policies(self) -> List[Dict[str, Any]]:
        return self.list_escalation_policies()[:1]

    def list_escalation_policies(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "PE1001",
                "name": "Primary Production SRE",
                "num_loops": 2,
                "escalation_rules": [
                    {
                        "id": "ER1",
                        "escalation_delay_in_minutes": 15,
                        "targets": [{"id": "PSCHED1", "type": "schedule_reference", "summary": "SRE Primary 24x7"}],
                    },
                    {
                        "id": "ER2",
                        "escalation_delay_in_minutes": 15,
                        "targets": [{"id": "PSCHED2", "type": "schedule_reference", "summary": "SRE Secondary"}],
                    },
                ],
            },
            {
                "id": "PE1002",
                "name": "Security Incident Response",
                "num_loops": 3,
                "escalation_rules": [
                    {
                        "id": "ER3",
                        "escalation_delay_in_minutes": 10,
                        "targets": [{"id": "PSCHED3", "type": "schedule_reference", "summary": "SecOps On-Call"}],
                    },
                ],
            },
            {
                "id": "PE1003",
                "name": "Legacy Batch Reporting",
                "num_loops": 0,
                "escalation_rules": [
                    {
                        "id": "ER4",
                        "escalation_delay_in_minutes": 30,
                        "targets": [{"id": "PSCHED4", "type": "schedule_reference", "summary": "Unstaffed Schedule"}],
                    },
                ],
            },
        ]

    def list_oncalls(self) -> List[Dict[str, Any]]:
        return [
            {
                "escalation_policy": {"id": "PE1001", "summary": "Primary Production SRE"},
                "user": {"id": "PU101", "summary": "Elena Rostova"},
                "escalation_level": 1,
            },
            {
                "escalation_policy": {"id": "PE1001", "summary": "Primary Production SRE"},
                "user": {"id": "PU102", "summary": "Marcus Vance"},
                "escalation_level": 2,
            },
            {
                "escalation_policy": {"id": "PE1002", "summary": "Security Incident Response"},
                "user": {"id": "PU103", "summary": "Priya Nair"},
                "escalation_level": 1,
            },
        ]

    def list_services(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "PSVC101",
                "name": "Checkout API",
                "status": "active",
                "escalation_policy": {"id": "PE1001", "summary": "Primary Production SRE"},
            },
            {
                "id": "PSVC102",
                "name": "Auth & Identity Gateway",
                "status": "active",
                "escalation_policy": {"id": "PE1002", "summary": "Security Incident Response"},
            },
        ]

    def list_recent_incidents(self, days: int = 30, max_items: int = 200) -> List[Dict[str, Any]]:
        return [
            {
                "id": "PINC901",
                "incident_number": 901,
                "title": "Elevated 5xx errors on Checkout API",
                "status": "resolved",
                "urgency": "high",
                "created_at": self._hours_ago(48),
                "assignments": [{"assignee": {"id": "PU101", "summary": "Elena Rostova"}}],
                "service": {"id": "PSVC101", "summary": "Checkout API"},
            },
            {
                "id": "PINC902",
                "incident_number": 902,
                "title": "Suspicious API rate spike detected by WAF",
                "status": "acknowledged",
                "urgency": "high",
                "created_at": self._hours_ago(2),
                "assignments": [{"assignee": {"id": "PU103", "summary": "Priya Nair"}}],
                "service": {"id": "PSVC102", "summary": "Auth & Identity Gateway"},
            },
            {
                "id": "PINC903",
                "incident_number": 903,
                "title": "Database replication lag alert unacknowledged",
                "status": "triggered",
                "urgency": "high",
                "created_at": self._hours_ago(4),
                "assignments": [],
                "service": {"id": "PSVC101", "summary": "Checkout API"},
            },
        ]


DemoPagerDutyClient = DemoClient


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Minimal read-only connection probe using GET /abilities and GET /escalation_policies?limit=1."""
    abilities = client.list_abilities()
    sample_policies = client.probe_escalation_policies()
    details = {
        "abilities_count": len(abilities),
        "escalation_policies_sampled": len(sample_policies),
    }
    message = (
        "Connected to PagerDuty (%d account abilities, %d escalation policy sampled)."
        % (len(abilities), len(sample_policies))
    )
    return message, details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> PagerDutyClient:
    """Build a live PagerDutyClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "_secret_value" not in cfg and "api_key_env_var" not in cfg and isinstance(cfg.get("pagerduty"), Mapping):
        cfg = cfg["pagerduty"]

    api_root = str(cfg.get("api_root") or API_ROOT).strip()
    cache = cfg.get("_cache")
    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        return PagerDutyClient(
            api_key_value=str(resolved_secret),
            api_root=api_root,
            cache=cache,
        )
    env_var = str(cfg.get("api_key_env_var") or DEFAULT_API_KEY_ENV_VAR)
    return PagerDutyClient(
        api_key_env_var=env_var,
        api_root=api_root,
        cache=cache,
    )
