"""BambooHR REST API connector.

Written against the BambooHR REST API documentation:
https://documentation.bamboohr.com/reference/get-employees-directory

Endpoints used, all strictly read-only:
  GET /v1/employees/directory (connection probe and active directory read)
  POST /v1/reports/custom?format=JSON&onlyCurrent=false (read-only custom
      workforce status and termination date report)

Authentication uses HTTPS-only HTTP Basic authentication with the BambooHR
API key as username and a fixed non-empty sentinel value (`x`), per BambooHR
API conventions. The company domain is validated as a strict slug and the
resulting HTTPS URL is validated via `validate_public_https_url`.
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import BasicTokenAuth, read_secret
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_url

DEFAULT_API_KEY_ENV_VAR = "NULLEXPERT_BAMBOOHR_API_KEY"
USER_AGENT = "Vestra-Compliance/0.3"
_COMPANY_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

SPEC = ProviderSpec(
    id="bamboohr",
    name="BambooHR",
    vendor="BambooHR LLC",
    docs_url="https://documentation.bamboohr.com/reference/get-employees-directory",
    auth="basic_token",
    api_root="https://api.bamboohr.com/api/gateway.php/{company_domain}",
    required_scopes=["Employee Directory Read", "Custom Reports Read"],
    capabilities=[
        "employee directory inventory",
        "workforce offboarding and termination posture",
    ],
    required_env=[DEFAULT_API_KEY_ENV_VAR],
    required_config=["company_domain"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "People & HRIS",
    "summary": (
        "Reads BambooHR employee directory and employment status records to verify "
        "timely workforce offboarding hygiene."
    ),
    "setup_steps": [
        "Sign in to BambooHR using a dedicated read-only service user with Employee Directory and employee status access.",
        "Open your user menu in BambooHR, select API Keys, and generate a read-only API key for Vestra.",
        "Copy your BambooHR company subdomain from https://<company_domain>.bamboohr.com (letters, digits, and hyphens only).",
        "Enter your company subdomain and API key below, then run Test connection in Vestra to verify directory access.",
    ],
    "config_fields": [
        {
            "name": "company_domain",
            "label": "Company subdomain",
            "placeholder": "acme",
            "required": True,
            "help_text": "Alphanumeric BambooHR company slug used in https://api.bamboohr.com/api/gateway.php/<company_domain>.",
        },
    ],
    "secret_fields": [
        {
            "name": "api_key",
            "label": "API key",
            "placeholder": "Paste BambooHR read-only API key",
            "help_text": "Write-only BambooHR API key stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


def validate_company_domain(company_domain: str) -> Tuple[str, str]:
    """Validate a strict alphanumeric/hyphen BambooHR company domain slug."""
    if not isinstance(company_domain, str):
        raise IntegrationError("BambooHR company_domain must be a string", kind="invalid_config")
    slug = company_domain.strip().lower()
    if not slug:
        raise ProviderNotConfiguredError("BambooHR company_domain is not configured.")
    if not _COMPANY_DOMAIN_RE.match(slug):
        raise IntegrationError(
            "BambooHR company_domain must be an alphanumeric or hyphen slug without dots, schemes, or paths",
            kind="invalid_config",
        )
    api_root = validate_public_https_url(
        "https://api.bamboohr.com/api/gateway.php/%s" % slug,
        label="BambooHR API URL",
    )
    return slug, api_root


class BambooHRClient:
    """Read-only HTTPS client for the BambooHR REST API."""

    def __init__(
        self,
        company_domain: str,
        api_key_env_var: str = DEFAULT_API_KEY_ENV_VAR,
        api_key_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        slug, api_root = validate_company_domain(company_domain)
        self.company_domain = slug
        self.api_root = api_root
        self._inventory_cache: Optional[Any] = None

        if http is not None and api_key_value is None:
            self._http = http
            return

        if api_key_value is not None:
            raw_key = str(api_key_value).strip()
            if not raw_key:
                raise ProviderNotConfiguredError("BambooHR API key is empty.")
        else:
            raw_key = read_secret(api_key_env_var, SPEC.name)

        # BambooHR HTTP Basic Auth uses the API key as username and a constant sentinel ('x').
        auth = BasicTokenAuth(raw_key, None, SPEC.name, direct_value="x")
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

    def get_directory(self) -> Dict[str, Any]:
        """Read-only directory lookup against GET /v1/employees/directory."""
        payload = self._http.get("/v1/employees/directory")
        if not isinstance(payload, dict) or not isinstance(payload.get("employees"), list):
            raise IntegrationError(
                "Expected a BambooHR directory object with an employees list",
                kind="malformed_response",
            )
        for item in payload["employees"]:
            if not isinstance(item, dict):
                raise IntegrationError(
                    "Expected employee objects in BambooHR directory",
                    kind="malformed_response",
                )
        return payload

    def list_employees(self) -> List[Dict[str, Any]]:
        """Read all current and inactive employee lifecycle records via custom report."""

        def _fetch() -> List[Dict[str, Any]]:
            body = {
                "title": "Vestra Workforce Offboarding",
                "fields": [
                    "id",
                    "displayName",
                    "workEmail",
                    "status",
                    "hireDate",
                    "terminationDate",
                    "employmentHistoryStatus",
                ],
            }
            payload, _headers = self._http.post_json(
                "/v1/reports/custom",
                body,
                params={"format": "JSON", "onlyCurrent": "false"},
            )
            if not isinstance(payload, dict) or not isinstance(payload.get("employees"), list):
                raise IntegrationError(
                    "Expected a BambooHR custom report object with an employees list",
                    kind="malformed_response",
                )
            employees: List[Dict[str, Any]] = []
            for item in payload["employees"]:
                if not isinstance(item, dict):
                    raise IntegrationError(
                        "Expected employee objects in BambooHR custom report",
                        kind="malformed_response",
                    )
                employees.append(item)
            return employees

        return self._cached("employees_report", _fetch)


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> BambooHRClient:
    """Build a live BambooHRClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "company_domain" not in cfg and isinstance(cfg.get("bamboohr"), Mapping):
        cfg = cfg["bamboohr"]

    company_domain = str(cfg.get("company_domain") or "").strip()
    if not company_domain:
        raise ProviderNotConfiguredError("BambooHR requires a configured company_domain.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    env_var = str(cfg.get("api_key_env_var") or DEFAULT_API_KEY_ENV_VAR)
    client = BambooHRClient(
        company_domain,
        api_key_env_var=env_var,
        api_key_value=str(resolved_secret) if resolved_secret is not None else None,
    )
    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only BambooHR probe (`GET /v1/employees/directory`)."""
    directory = client.get_directory()
    if not isinstance(directory, dict) or not isinstance(directory.get("employees"), list):
        raise IntegrationError("BambooHR connection probe returned an unexpected payload", kind="malformed_response")
    count = len(directory["employees"])
    domain = str(getattr(client, "company_domain", "unknown"))
    details = {
        "company_domain": domain,
        "employees_in_directory": count,
    }
    message = "Connected to BambooHR '%s' (%d directory employee(s) readable)." % (domain, count)
    return message, details


class DemoClient:
    """Deterministic fixtures for BambooHR. Only used behind an explicit demo trigger."""

    company_domain = "demo-vestra"

    @staticmethod
    def _date_ago(days: int) -> str:
        return (datetime.now(timezone.utc).date() - timedelta(days=days)).isoformat()

    def get_directory(self) -> Dict[str, Any]:
        return {
            "employees": [
                {
                    "id": "101",
                    "displayName": "Elena Vance",
                    "workEmail": "elena.vance@example.test",
                    "department": "Engineering",
                },
                {
                    "id": "102",
                    "displayName": "Marcus Reed",
                    "workEmail": "marcus.reed@example.test",
                    "department": "Security",
                },
                {
                    "id": "104",
                    "displayName": "Jordan Hale",
                    "workEmail": "jordan.hale@example.test",
                    "department": "Operations",
                },
            ]
        }

    def list_employees(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "101",
                "displayName": "Elena Vance",
                "workEmail": "elena.vance@example.test",
                "status": "Active",
                "hireDate": self._date_ago(420),
                "terminationDate": "0000-00-00",
                "employmentHistoryStatus": "Full-Time",
            },
            {
                "id": "102",
                "displayName": "Marcus Reed",
                "workEmail": "marcus.reed@example.test",
                "status": "Active",
                "hireDate": self._date_ago(310),
                "terminationDate": "0000-00-00",
                "employmentHistoryStatus": "Full-Time",
            },
            {
                "id": "103",
                "displayName": "Devon Brooks",
                "workEmail": "devon.brooks@example.test",
                "status": "Inactive",
                "hireDate": self._date_ago(500),
                "terminationDate": self._date_ago(45),
                "employmentHistoryStatus": "Terminated",
            },
            {
                "id": "104",
                "displayName": "Jordan Hale",
                "workEmail": "jordan.hale@example.test",
                "status": "Active",
                "hireDate": self._date_ago(280),
                "terminationDate": self._date_ago(14),
                "employmentHistoryStatus": "Terminated",
            },
        ]


DemoBambooHRClient = DemoClient
