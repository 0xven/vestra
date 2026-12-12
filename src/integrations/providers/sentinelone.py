"""SentinelOne Management API v2.1 connector.

Written against the SentinelOne Management REST API documentation:
https://www.sentinelone.com/developers/

Read-only endpoints used:
  GET /web/api/v2.1/system/info
  GET /web/api/v2.1/agents

Authentication sends `Authorization: ApiToken <token>` via `ApiKeyHeaderAuth`.
The tenant `console_url` is validated through `validate_public_https_url` to
prevent SSRF and reject insecure transport.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import ApiKeyHeaderAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_url

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_SENTINELONE_API_TOKEN"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 100

SPEC = ProviderSpec(
    id="sentinelone",
    name="SentinelOne",
    vendor="SentinelOne, Inc.",
    docs_url="https://www.sentinelone.com/developers/",
    auth="api_key_header",
    api_root="https://usea1.sentinelone.net",
    required_scopes=["agents:read", "threats:read", "system:read"],
    capabilities=[
        "management console system info probe",
        "endpoint agent active health and version currency",
        "active infection and threat posture",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["console_url"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Endpoint & Threat Protection",
    "summary": (
        "Reads SentinelOne management console status and endpoint agent health, "
        "active protection currency, and unresolved threat infection state."
    ),
    "setup_steps": [
        "Open your SentinelOne Management Console and create a dedicated read-only Viewer service user for Vestra.",
        "Generate an API token for the Viewer service user scoped strictly to read-only access for system info, agents, and threats.",
        "Enter your SentinelOne HTTPS management console URL (for example https://usea1-001.sentinelone.net) without trailing paths.",
        "Paste the API token below and run Test connection to verify read-only console reachability.",
    ],
    "config_fields": [
        {
            "name": "console_url",
            "label": "Management console URL",
            "placeholder": "https://usea1-001.sentinelone.net",
            "required": True,
            "help_text": "Public HTTPS base URL for your SentinelOne management console without trailing path.",
        },
    ],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "SentinelOne API token",
            "placeholder": "Paste SentinelOne read-only Viewer API token",
            "help_text": "Write-only SentinelOne API token sent via Authorization: ApiToken header. Stored encrypted with pgcrypto.",
        },
    ],
}


def _check_s1_errors(payload: Any, context: str) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise IntegrationError("Expected a SentinelOne response object for %s" % context, kind="malformed_response")
    errors = payload.get("errors")
    if isinstance(errors, list) and errors:
        first = errors[0] if isinstance(errors[0], dict) else {}
        msg = str(first.get("detail") or first.get("title") or "unspecified error")[:160]
        raise IntegrationError("SentinelOne reported an error for %s: %s" % (context, msg), kind="provider_error")
    return payload


class SentinelOneClient:
    """Read-only HTTPS client for the SentinelOne Management API v2.1."""

    def __init__(
        self,
        console_url: str,
        *,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.console_url = validate_public_https_url(
            console_url,
            label="SentinelOne console URL",
            allow_path=False,
        )
        self.api_root = self.console_url
        self._inventory_cache = cache

        if http is not None and token_value is None:
            self._http = http
            return

        auth = ApiKeyHeaderAuth(
            "Authorization",
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
            prefix="ApiToken ",
        )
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

    def get_system_info(self) -> Dict[str, Any]:
        """Read-only probe against GET /web/api/v2.1/system/info."""
        payload = _check_s1_errors(self._http.get("/web/api/v2.1/system/info"), "system info")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise IntegrationError("Expected a system info data object from SentinelOne", kind="malformed_response")
        return data

    def list_agents(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Return every endpoint agent across SentinelOne cursor pages."""

        def _load() -> List[Dict[str, Any]]:
            agents: List[Dict[str, Any]] = []
            cursor: Optional[str] = None
            seen_cursors = set()

            for _page in range(MAX_PAGES):
                params: Dict[str, Any] = {"limit": limit}
                if cursor:
                    params["cursor"] = cursor
                payload = _check_s1_errors(self._http.get("/web/api/v2.1/agents", params), "agents")
                batch = payload.get("data")
                if not isinstance(batch, list):
                    raise IntegrationError("Expected an agents list from SentinelOne", kind="malformed_response")
                for entry in batch:
                    if not isinstance(entry, dict):
                        raise IntegrationError("Expected agent objects from SentinelOne", kind="malformed_response")
                agents.extend(batch)

                pagination = payload.get("pagination")
                next_cursor = pagination.get("nextCursor") if isinstance(pagination, dict) else None
                if not next_cursor:
                    return agents
                cursor_text = str(next_cursor)
                if cursor_text in seen_cursors:
                    raise IntegrationError("SentinelOne pagination returned a duplicate cursor", kind="malformed_response")
                seen_cursors.add(cursor_text)
                cursor = cursor_text

            raise IntegrationError(
                "SentinelOne agent list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return list(self._cached("/web/api/v2.1/agents", _load))


class DemoClient:
    """Deterministic SentinelOne fixtures. Used only behind an explicit demo trigger."""

    console_url = "https://demo-vestra.sentinelone.net"

    def get_system_info(self) -> Dict[str, Any]:
        return {
            "build": "24.2.3.104",
            "patch": "24.2.3",
            "latestAgentVersion": "24.1.4.257",
        }

    def list_agents(self, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        return [
            {
                "id": "s1-agent-001",
                "computerName": "prod-web-01",
                "osType": "linux",
                "agentVersion": "24.1.4.257",
                "isActive": True,
                "isUpToDate": True,
                "infected": False,
                "activeThreats": 0,
                "isDecommissioned": False,
                "isUninstalled": False,
                "networkStatus": "connected",
            },
            {
                "id": "s1-agent-002",
                "computerName": "prod-db-01",
                "osType": "linux",
                "agentVersion": "24.1.4.257",
                "isActive": True,
                "isUpToDate": True,
                "infected": False,
                "activeThreats": 0,
                "isDecommissioned": False,
                "isUninstalled": False,
                "networkStatus": "connected",
            },
            {
                "id": "s1-agent-003",
                "computerName": "mac-eng-14",
                "osType": "macos",
                "agentVersion": "24.1.4.257",
                "isActive": True,
                "isUpToDate": True,
                "infected": False,
                "activeThreats": 0,
                "isDecommissioned": False,
                "isUninstalled": False,
                "networkStatus": "connected",
            },
            {
                "id": "s1-agent-004",
                "computerName": "win-ops-09",
                "osType": "windows",
                "agentVersion": "22.3.1.100",
                "isActive": True,
                "isUpToDate": False,
                "infected": True,
                "activeThreats": 2,
                "isDecommissioned": False,
                "isUninstalled": False,
                "networkStatus": "connected",
            },
        ]


DemoSentinelOneClient = DemoClient


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> SentinelOneClient:
    """Build a live SentinelOneClient from provider settings and optional API token."""
    cfg: Mapping[str, Any] = settings or {}
    if isinstance(cfg.get("sentinelone"), Mapping) and "console_url" not in cfg:
        cfg = cfg["sentinelone"]

    console_url = str(cfg.get("console_url") or "").strip()
    if not console_url:
        raise ProviderNotConfiguredError("SentinelOne requires a configured console_url.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    cache = cfg.get("_cache")
    if resolved_secret is not None:
        cleaned = str(resolved_secret).strip()
        if not cleaned:
            raise ProviderNotConfiguredError("SentinelOne API token is empty.")
        return SentinelOneClient(console_url, token_value=cleaned, cache=cache)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return SentinelOneClient(console_url, token_env_var=token_env_var, cache=cache)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Read-only probe against SentinelOne GET /web/api/v2.1/system/info."""
    info = client.get_system_info()
    console_url = str(getattr(client, "console_url", ""))
    build = str(info.get("build") or "")
    patch = str(info.get("patch") or "")
    latest_agent = str(info.get("latestAgentVersion") or "")
    details = {
        "console_url": console_url,
        "build": build,
        "patch": patch,
        "latest_agent_version": latest_agent,
    }
    version_text = build or patch or "unknown"
    message = "Connected to SentinelOne console '%s' (build %s)." % (console_url, version_text)
    return message, details
