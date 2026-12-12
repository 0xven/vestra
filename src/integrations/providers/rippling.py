"""Rippling Platform REST API connector.

Written against the Rippling REST API documentation:
https://developer.rippling.com/documentation/rest-api/overview

Endpoints used, all strictly read-only:
  GET /platform/api/companies/current (connection probe)
  GET /platform/api/employees/include_terminated (paginated employee lifecycle)

Authentication uses a read-only Rippling bearer API token over HTTPS. Every
request runs through `JsonHttpClient` against the validated HTTPS API root with
redirects refused.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, next_link, validate_public_https_url

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_RIPPLING_TOKEN"
DEFAULT_API_ROOT = "https://api.rippling.com"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50

SPEC = ProviderSpec(
    id="rippling",
    name="Rippling",
    vendor="Rippling People Center Inc.",
    docs_url="https://developer.rippling.com/documentation/rest-api/overview",
    auth="bearer_token",
    api_root=DEFAULT_API_ROOT,
    required_scopes=["companies:read", "employees:read"],
    capabilities=[
        "company metadata",
        "employee lifecycle and offboarding verification",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=[],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "People & HRIS",
    "summary": (
        "Reads Rippling company and employee lifecycle records to verify timely "
        "offboarding and terminated account deprovisioning."
    ),
    "setup_steps": [
        "Sign in to Rippling as a Super Admin and open Tools > API Tokens.",
        "Create a read-only API token with Companies (read) and Employees (read) permissions.",
        "Copy the generated API token without adding an Authorization prefix.",
        "Paste the API token below and run Test connection in Vestra to verify company reachability.",
    ],
    "config_fields": [],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "API token",
            "placeholder": "Paste Rippling read-only API token",
            "help_text": "Write-only Rippling bearer API token stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


class RipplingClient:
    """Read-only HTTPS client for the Rippling Platform REST API."""

    def __init__(
        self,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        api_root: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        resolved_root = validate_public_https_url(
            str(api_root or DEFAULT_API_ROOT).strip() or DEFAULT_API_ROOT,
            label="Rippling API root",
            allow_path=False,
        )
        self.api_root = resolved_root
        self._inventory_cache: Optional[Any] = None

        if http is not None and token_value is None:
            self._http = http
            return

        if token_value is not None and not str(token_value).strip():
            raise ProviderNotConfiguredError("Rippling API token is empty.")

        auth = BearerTokenAuth(
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        headers.update(auth.headers())
        self._http = http or JsonHttpClient(self.api_root, headers, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Any) -> Any:
        if self._inventory_cache is not None:
            return self._inventory_cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def get_current_company(self) -> Dict[str, Any]:
        """Read-only probe against GET /platform/api/companies/current."""
        payload = self._http.get("/platform/api/companies/current")
        if isinstance(payload, dict):
            return payload
        if isinstance(payload, list) and payload and isinstance(payload[0], dict):
            return payload[0]
        raise IntegrationError("Expected a company object from Rippling", kind="malformed_response")

    def list_employees(self) -> List[Dict[str, Any]]:
        """List all current and terminated Rippling employees across all pages."""

        def _fetch() -> List[Dict[str, Any]]:
            employees: List[Dict[str, Any]] = []
            path = "/platform/api/employees/include_terminated"
            seen_urls = set()

            for _page in range(MAX_PAGES):
                payload, headers = self._http.get_page(path)
                following: Optional[str] = None
                if isinstance(payload, list):
                    batch = payload
                    following = next_link(headers)
                elif isinstance(payload, dict) and isinstance(payload.get("results"), list):
                    batch = payload["results"]
                    raw_next = payload.get("next_link") or payload.get("next")
                    following = str(raw_next).strip() if isinstance(raw_next, str) and raw_next.strip() else next_link(headers)
                else:
                    raise IntegrationError(
                        "Expected an employee list or results envelope from Rippling",
                        kind="malformed_response",
                    )

                for item in batch:
                    if not isinstance(item, dict):
                        raise IntegrationError(
                            "Expected employee objects from Rippling",
                            kind="malformed_response",
                        )
                    employees.append(item)

                if not following:
                    return employees
                if following in seen_urls:
                    raise IntegrationError(
                        "Rippling pagination returned a duplicate next link",
                        kind="malformed_response",
                    )
                seen_urls.add(following)
                path = following

            raise IntegrationError(
                "Rippling employee list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return self._cached("employees_include_terminated", _fetch)


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> RipplingClient:
    """Build a live RipplingClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "_secret_value" not in cfg and "token_env_var" not in cfg and isinstance(cfg.get("rippling"), Mapping):
        cfg = cfg["rippling"]

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    api_root = str(cfg.get("api_root") or "").strip() or None
    client = RipplingClient(
        token_env_var=env_var,
        token_value=str(resolved_secret) if resolved_secret is not None else None,
        api_root=api_root,
    )
    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Rippling probe (`GET /platform/api/companies/current`)."""
    company = client.get_current_company()
    if not isinstance(company, dict):
        raise IntegrationError("Rippling connection probe returned an unexpected payload", kind="malformed_response")
    company_id = str(company.get("id") or "")
    company_name = str(company.get("name") or company.get("legalName") or "unknown")
    details = {
        "company_id": company_id,
        "company_name": company_name,
    }
    message = "Connected to Rippling company '%s'." % company_name
    return message, details


class DemoClient:
    """Deterministic fixtures for Rippling. Only used behind an explicit demo trigger."""

    api_root = DEFAULT_API_ROOT

    @staticmethod
    def _date_ago(days: int) -> str:
        return (datetime.now(timezone.utc).date() - timedelta(days=days)).isoformat()

    def get_current_company(self) -> Dict[str, Any]:
        return {
            "id": "comp-demo-001",
            "name": "Vestra Demo Corp",
            "legalName": "Vestra Demo Corporation",
        }

    def list_employees(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "rip-emp-001",
                "name": "Priya Nair",
                "workEmail": "priya.nair@example.test",
                "roleState": "ACTIVE",
                "startDate": self._date_ago(390),
                "endDate": None,
                "isDeprovisioned": False,
                "activeAppCount": 8,
            },
            {
                "id": "rip-emp-002",
                "name": "Alex Chen",
                "workEmail": "alex.chen@example.test",
                "roleState": "ACTIVE",
                "startDate": self._date_ago(200),
                "endDate": None,
                "isDeprovisioned": False,
                "activeAppCount": 6,
            },
            {
                "id": "rip-emp-003",
                "name": "Samira Patel",
                "workEmail": "samira.patel@example.test",
                "roleState": "TERMINATED",
                "startDate": self._date_ago(600),
                "endDate": self._date_ago(30),
                "isDeprovisioned": True,
                "activeAppCount": 0,
            },
            {
                "id": "rip-emp-004",
                "name": "Taylor Brooks",
                "workEmail": "taylor.brooks@example.test",
                "roleState": "TERMINATED",
                "startDate": self._date_ago(450),
                "endDate": self._date_ago(9),
                "isDeprovisioned": False,
                "activeAppCount": 3,
            },
        ]


DemoRipplingClient = DemoClient
