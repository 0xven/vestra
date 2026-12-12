"""CrowdStrike Falcon API connector.

Written against the CrowdStrike Falcon OpenAPI documentation:
https://developer.crowdstrike.com/docs/openapi/

Read-only endpoints used:
  POST /oauth2/token (OAuth 2.0 client_credentials token exchange)
  GET  /devices/queries/devices/v1
  POST /devices/entities/devices/v2 (read-only batch host detail lookup)
  GET  /alerts/queries/alerts/v2
  POST /alerts/entities/alerts/v2 (read-only batch alert detail lookup)

Authentication uses `OAuth2ClientCredentialsAuth` against an allowlisted
official CrowdStrike Falcon cloud region to prevent SSRF.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import OAuth2ClientCredentialsAuth, read_secret
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_CREDENTIAL_ENV_VAR = "NULLEXPERT_CROWDSTRIKE_CLIENT_CREDENTIAL"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 100

ALLOWED_CLOUD_REGIONS: Dict[str, str] = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}

SPEC = ProviderSpec(
    id="crowdstrike",
    name="CrowdStrike",
    vendor="CrowdStrike, Inc.",
    docs_url="https://developer.crowdstrike.com/docs/openapi/",
    auth="oauth2_client_credentials",
    api_root="https://api.crowdstrike.com",
    required_scopes=["hosts:read", "alerts:read", "detections:read"],
    capabilities=[
        "Falcon host sensor inventory and check-in posture",
        "reduced functionality mode detection",
        "open high and critical threat alert monitoring",
    ],
    required_env=[DEFAULT_CREDENTIAL_ENV_VAR],
    required_config=["cloud_region", "client_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Endpoint & Threat Protection",
    "summary": (
        "Reads CrowdStrike Falcon endpoint sensor coverage, check-in freshness, "
        "reduced functionality mode status, and open high or critical threat detections."
    ),
    "setup_steps": [
        "Open the CrowdStrike Falcon Console and navigate to Support and resources > Resources and tools > API clients and keys.",
        "Create a new OAuth 2.0 API client with Read-Only scopes for Hosts (hosts:read), Alerts (alerts:read), and Detections (detections:read).",
        "Select your Falcon cloud region (us-1, us-2, eu-1, or us-gov-1) and copy the Client ID.",
        "Paste the Client ID and client credential below so Vestra can authenticate with OAuth 2.0 client credentials.",
        "Run Test connection to verify read-only Falcon device query reachability.",
    ],
    "config_fields": [
        {
            "name": "cloud_region",
            "label": "Falcon cloud region",
            "placeholder": "us-1",
            "required": True,
            "help_text": "Official CrowdStrike Falcon cloud region (us-1, us-2, eu-1, or us-gov-1).",
        },
        {
            "name": "client_id",
            "label": "API Client ID",
            "placeholder": "00000000000000000000000000000000",
            "required": True,
            "help_text": "OAuth 2.0 Client ID assigned to the read-only Falcon API client.",
        },
    ],
    "secret_fields": [
        {
            "name": "client_credential",
            "label": "API Client credential",
            "placeholder": "Paste CrowdStrike Falcon OAuth client credential",
            "help_text": "Write-only CrowdStrike OAuth 2.0 client credential stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


def validate_cloud_region(region: str) -> str:
    """Validate CrowdStrike Falcon cloud region against the strict allowlist."""
    if not isinstance(region, str):
        raise IntegrationError("CrowdStrike cloud_region must be a string", kind="invalid_config")
    cleaned = region.strip().lower()
    if not cleaned:
        raise ProviderNotConfiguredError("CrowdStrike cloud_region is not configured.")
    if cleaned not in ALLOWED_CLOUD_REGIONS:
        raise IntegrationError(
            "Unsupported CrowdStrike cloud_region '%s'; expected one of: %s"
            % (cleaned[:40], ", ".join(sorted(ALLOWED_CLOUD_REGIONS))),
            kind="invalid_config",
        )
    return cleaned


def _check_envelope_errors(payload: Any, context: str) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise IntegrationError("Expected a CrowdStrike response object for %s" % context, kind="malformed_response")
    errors = payload.get("errors")
    if isinstance(errors, list) and errors:
        first = errors[0] if isinstance(errors[0], dict) else {}
        msg = str(first.get("message") or first.get("code") or "unspecified error")[:160]
        raise IntegrationError("CrowdStrike reported an error for %s: %s" % (context, msg), kind="provider_error")
    return payload


class CrowdStrikeClient:
    """Read-only HTTPS client for the CrowdStrike Falcon API."""

    def __init__(
        self,
        cloud_region: str,
        client_id: str,
        *,
        credential_env_var: str = DEFAULT_CREDENTIAL_ENV_VAR,
        credential_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.cloud_region = validate_cloud_region(cloud_region)
        clean_client_id = str(client_id or "").strip()
        if not clean_client_id:
            raise ProviderNotConfiguredError("CrowdStrike requires a configured client_id.")
        if any(ch in clean_client_id for ch in ("\r", "\n", "\x00")):
            raise CredentialError("CrowdStrike client_id contains invalid control characters.")
        self.client_id = clean_client_id
        self.api_root = ALLOWED_CLOUD_REGIONS[self.cloud_region]
        self._inventory_cache = cache

        if http is not None and credential_value is None:
            self._http = http
            return

        # Verify credential presence locally without issuing any network token call.
        if credential_value is not None:
            resolved = str(credential_value).strip()
            if not resolved:
                raise ProviderNotConfiguredError("CrowdStrike client credential is empty.")
        else:
            resolved = read_secret(credential_env_var, SPEC.name)
        if any(ch in resolved for ch in ("\r", "\n", "\x00")):
            raise CredentialError("CrowdStrike client credential contains invalid control characters.")

        auth = OAuth2ClientCredentialsAuth(
            "%s/oauth2/token" % self.api_root,
            self.client_id,
            None if credential_value is not None else credential_env_var,
            SPEC.name,
            direct_value=resolved if credential_value is not None else None,
            form_encoded=True,
        )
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

    def probe_devices(self) -> Dict[str, Any]:
        """Read-only probe against GET /devices/queries/devices/v1?limit=1."""
        payload = _check_envelope_errors(
            self._http.get("/devices/queries/devices/v1", {"limit": 1}),
            "device probe",
        )
        if not isinstance(payload.get("resources"), list):
            raise IntegrationError("Expected a resources list from CrowdStrike device probe", kind="malformed_response")
        return payload

    def _query_ids(self, path: str, *, limit: int = DEFAULT_PAGE_LIMIT, extra_params: Optional[Dict[str, Any]] = None) -> List[str]:
        ids: List[str] = []
        offset = 0
        for _page in range(MAX_PAGES):
            params: Dict[str, Any] = {"limit": limit, "offset": offset}
            if extra_params:
                params.update(extra_params)
            payload = _check_envelope_errors(self._http.get(path, params), path)
            batch = payload.get("resources")
            if not isinstance(batch, list):
                raise IntegrationError("Expected a resource ID list from CrowdStrike", kind="malformed_response")
            ids.extend(str(item) for item in batch if item)
            meta = payload.get("meta")
            pagination = meta.get("pagination") if isinstance(meta, dict) else None
            total = pagination.get("total") if isinstance(pagination, dict) else None
            if isinstance(total, int):
                if len(ids) >= total or not batch:
                    return ids
            elif len(batch) < limit:
                return ids
            offset += len(batch)
        raise IntegrationError(
            "CrowdStrike query exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def list_host_details(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Return detailed host sensor records across all managed Falcon devices."""

        def _load() -> List[Dict[str, Any]]:
            device_ids = self._query_ids("/devices/queries/devices/v1", limit=limit)
            if not device_ids:
                return []
            hosts: List[Dict[str, Any]] = []
            for start in range(0, len(device_ids), 100):
                batch = device_ids[start : start + 100]
                payload, _hdrs = self._http.post_json("/devices/entities/devices/v2", {"ids": batch})
                checked = _check_envelope_errors(payload, "host details")
                resources = checked.get("resources")
                if not isinstance(resources, list) or not all(isinstance(r, dict) for r in resources):
                    raise IntegrationError("Expected host detail objects from CrowdStrike", kind="malformed_response")
                hosts.extend(resources)
            return hosts

        return list(self._cached("/devices/entities/devices/v2", _load))

    def list_open_alerts(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Return open high and critical Falcon threat alerts."""

        def _load() -> List[Dict[str, Any]]:
            alert_ids = self._query_ids(
                "/alerts/queries/alerts/v2",
                limit=limit,
                extra_params={"filter": "status:!'closed'+status:!'false_positive'+severity:>=60"},
            )
            if not alert_ids:
                return []
            alerts: List[Dict[str, Any]] = []
            for start in range(0, len(alert_ids), 100):
                batch = alert_ids[start : start + 100]
                payload, _hdrs = self._http.post_json("/alerts/entities/alerts/v2", {"composite_ids": batch})
                checked = _check_envelope_errors(payload, "alert details")
                resources = checked.get("resources")
                if not isinstance(resources, list) or not all(isinstance(r, dict) for r in resources):
                    raise IntegrationError("Expected alert detail objects from CrowdStrike", kind="malformed_response")
                alerts.extend(resources)
            return alerts

        return list(self._cached("/alerts/entities/alerts/v2", _load))


class DemoClient:
    """Deterministic CrowdStrike fixtures. Used only behind an explicit demo trigger."""

    cloud_region = "us-1"

    @staticmethod
    def _days_ago(days: int) -> str:
        moment = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=days)
        return moment.isoformat(timespec="seconds").replace("+00:00", "Z")

    def probe_devices(self) -> Dict[str, Any]:
        return {
            "resources": ["aid-demo-001"],
            "meta": {"pagination": {"total": 4}},
            "errors": [],
        }

    def list_host_details(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "device_id": "aid-demo-001",
                "hostname": "prod-api-01",
                "platform_name": "Linux",
                "status": "normal",
                "reduced_functionality_mode": "no",
                "last_seen": self._days_ago(0),
            },
            {
                "device_id": "aid-demo-002",
                "hostname": "prod-worker-02",
                "platform_name": "Linux",
                "status": "normal",
                "reduced_functionality_mode": "no",
                "last_seen": self._days_ago(1),
            },
            {
                "device_id": "aid-demo-003",
                "hostname": "mac-eng-11",
                "platform_name": "Mac",
                "status": "normal",
                "reduced_functionality_mode": "no",
                "last_seen": self._days_ago(2),
            },
            {
                "device_id": "aid-demo-004",
                "hostname": "ws-finance-04",
                "platform_name": "Windows",
                "status": "normal",
                "reduced_functionality_mode": "yes",
                "last_seen": self._days_ago(45),
            },
        ]

    def list_open_alerts(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return []


DemoCrowdStrikeClient = DemoClient


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> CrowdStrikeClient:
    """Build a live CrowdStrikeClient from provider settings and optional credential."""
    cfg: Mapping[str, Any] = settings or {}
    if isinstance(cfg.get("crowdstrike"), Mapping) and "cloud_region" not in cfg:
        cfg = cfg["crowdstrike"]

    cloud_region = str(cfg.get("cloud_region") or "").strip()
    client_id = str(cfg.get("client_id") or "").strip()
    if not cloud_region or not client_id:
        raise ProviderNotConfiguredError("CrowdStrike requires cloud_region and client_id.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    cache = cfg.get("_cache")
    if resolved_secret is not None:
        cleaned = str(resolved_secret).strip()
        if not cleaned:
            raise ProviderNotConfiguredError("CrowdStrike client credential is empty.")
        return CrowdStrikeClient(cloud_region, client_id, credential_value=cleaned, cache=cache)
    cred_env_var = str(cfg.get("credential_env_var") or DEFAULT_CREDENTIAL_ENV_VAR)
    return CrowdStrikeClient(cloud_region, client_id, credential_env_var=cred_env_var, cache=cache)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Read-only probe against CrowdStrike GET /devices/queries/devices/v1?limit=1."""
    payload = client.probe_devices()
    resources = payload.get("resources") if isinstance(payload, dict) else []
    meta = payload.get("meta") if isinstance(payload, dict) else {}
    pagination = meta.get("pagination") if isinstance(meta, dict) else {}
    total_devices = int(pagination.get("total")) if isinstance(pagination, dict) and isinstance(pagination.get("total"), int) else len(resources or [])
    region = str(getattr(client, "cloud_region", "us-1"))
    details = {
        "cloud_region": region,
        "sample_device_count": len(resources or []),
        "total_devices": total_devices,
    }
    message = "Connected to CrowdStrike Falcon (%s) with %d managed host(s) visible." % (region, total_devices)
    return message, details
