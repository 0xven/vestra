"""Wiz GraphQL API connector.

Written against the Wiz GraphQL API documentation:
https://docs.wiz.io/wiz-docs/docs/using-the-wiz-api

Endpoints used, all strictly read-only:
  POST {auth_url} (OAuth 2.0 client_credentials token exchange)
  POST {api_endpoint} (read-only GraphQL queries: cloudAccounts, issues)

Required service account scopes (read-only):
  read:issues, read:cloud_accounts

All URLs are validated against SSRF via `validate_public_https_url` and every
HTTP request runs through `JsonHttpClient` / `OAuth2ClientCredentialsAuth`
with redirects refused.
"""

import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from src.integrations.auth import OAuth2ClientCredentialsAuth
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, redact, validate_public_https_url

DEFAULT_CREDENTIAL_ENV_VAR = "NULLEXPERT_WIZ_CLIENT_CREDENTIAL"
DEFAULT_AUTH_URL = "https://auth.app.wiz.io/oauth/token"
USER_AGENT = "Vestra-Compliance/0.3"
MAX_PAGES = 50
DEFAULT_PAGE_SIZE = 100

SPEC = ProviderSpec(
    id="wiz",
    name="Wiz",
    vendor="Wiz, Inc.",
    docs_url="https://docs.wiz.io/wiz-docs/docs/using-the-wiz-api",
    auth="oauth2_client_credentials",
    api_root="https://api.us1.app.wiz.io/graphql",
    required_scopes=["read:issues", "read:cloud_accounts"],
    capabilities=[
        "critical cloud security issue inventory",
        "cloud account scanning coverage",
    ],
    required_env=[DEFAULT_CREDENTIAL_ENV_VAR],
    required_config=["api_endpoint", "client_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Cloud Security Posture",
    "summary": (
        "Reads Wiz open security issues and connected cloud account scanning posture "
        "via read-only GraphQL queries."
    ),
    "setup_steps": [
        "Sign in to the Wiz console and open Settings > Access Management > Service Accounts.",
        "Create a read-only service account for Vestra with the read:issues and read:cloud_accounts scopes.",
        "Copy your tenant GraphQL API endpoint URL (for example https://api.us1.app.wiz.io/graphql) and Client ID.",
        "Paste the service account client credential below; leave Auth Token URL blank to use https://auth.app.wiz.io/oauth/token.",
        "Run Test connection in Vestra to verify OAuth 2.0 authentication and read-only GraphQL access.",
    ],
    "config_fields": [
        {
            "name": "api_endpoint",
            "label": "GraphQL API endpoint",
            "placeholder": "https://api.us1.app.wiz.io/graphql",
            "required": True,
            "help_text": "Regional Wiz GraphQL HTTPS endpoint URL from Settings > Tenant Info.",
        },
        {
            "name": "client_id",
            "label": "Service account Client ID",
            "placeholder": "wiz-service-account-client-id",
            "required": True,
            "help_text": "Client ID assigned to the read-only Wiz service account.",
        },
        {
            "name": "auth_url",
            "label": "Auth token URL (optional)",
            "placeholder": DEFAULT_AUTH_URL,
            "required": False,
            "help_text": "Optional OAuth 2.0 token URL; defaults to https://auth.app.wiz.io/oauth/token.",
        },
    ],
    "secret_fields": [
        {
            "name": "client_credential",
            "label": "Service account client credential",
            "placeholder": "Paste Wiz service account client credential",
            "help_text": "Write-only Wiz OAuth 2.0 client credential stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}

_PROBE_QUERY = (
    "query VestraProbeCloudAccounts { "
    "cloudAccounts(first: 1) { "
    "totalCount "
    "nodes { id name cloudProvider status } "
    "} }"
)

_CLOUD_ACCOUNTS_QUERY = (
    "query VestraListCloudAccounts($first: Int!, $after: String) { "
    "cloudAccounts(first: $first, after: $after) { "
    "totalCount "
    "nodes { id name externalId cloudProvider status enabled lastScannedAt } "
    "pageInfo { hasNextPage endCursor } "
    "} }"
)

_OPEN_ISSUES_QUERY = (
    "query VestraListOpenIssues($first: Int!, $after: String) { "
    "issues(first: $first, after: $after, filterBy: { status: [OPEN, IN_PROGRESS] }) { "
    "totalCount "
    "nodes { "
    "id severity status createdAt dueAt "
    "sourceRule { id name } "
    "entitySnapshot { id name type cloudPlatform } "
    "} "
    "pageInfo { hasNextPage endCursor } "
    "} }"
)


def _split_graphql_endpoint(raw_url: str) -> Tuple[str, str, str]:
    normalized = validate_public_https_url(raw_url, label="Wiz API endpoint")
    parts = urllib.parse.urlsplit(normalized)
    netloc = parts.hostname or ""
    if parts.port is not None and parts.port != 443:
        netloc = "%s:%d" % (netloc, parts.port)
    origin = "https://%s" % netloc
    path = parts.path if parts.path else "/graphql"
    full_endpoint = "%s%s" % (origin, path)
    return origin, path, full_endpoint


class WizClient:
    """Read-only HTTPS GraphQL client for Wiz."""

    def __init__(
        self,
        api_endpoint: str,
        client_id: str,
        *,
        auth_url: Optional[str] = None,
        credential_env_var: str = DEFAULT_CREDENTIAL_ENV_VAR,
        credential_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
    ) -> None:
        origin, graphql_path, full_endpoint = _split_graphql_endpoint(api_endpoint)
        resolved_auth_url = validate_public_https_url(
            str(auth_url or DEFAULT_AUTH_URL).strip() or DEFAULT_AUTH_URL,
            label="Wiz auth URL",
        )
        clean_client_id = str(client_id or "").strip()
        if not clean_client_id:
            raise ProviderNotConfiguredError("Wiz requires a configured client_id.")

        if credential_value is not None and not str(credential_value).strip():
            raise ProviderNotConfiguredError("Wiz client credential is empty.")

        self.api_root = origin
        self.graphql_path = graphql_path
        self.api_endpoint = full_endpoint
        self.auth_url = resolved_auth_url
        self.client_id = clean_client_id
        self.client_secret_env_var: Optional[str] = None if credential_value is not None else credential_env_var
        self._inventory_cache: Optional[Any] = None

        auth = OAuth2ClientCredentialsAuth(
            token_url=self.auth_url,
            client_id=self.client_id,
            env_var=self.client_secret_env_var,
            provider=SPEC.name,
            direct_value=credential_value,
            audience="wiz-api",
            form_encoded=True,
            timeout=timeout,
        )
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        self._auth = auth
        self._http = http or JsonHttpClient(origin, headers, auth=auth, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Any) -> Any:
        if self._inventory_cache is not None:
            return self._inventory_cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def _graphql(self, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"query": query}
        if variables:
            body["variables"] = variables
        payload, _headers = self._http.post_json(self.graphql_path, body)
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a JSON object from Wiz GraphQL API", kind="malformed_response")
        errors = payload.get("errors")
        if isinstance(errors, list) and errors:
            first = errors[0] if isinstance(errors[0], dict) else {"message": str(errors[0])}
            message = redact(str(first.get("message") or "GraphQL error"))
            ext = first.get("extensions") if isinstance(first.get("extensions"), dict) else {}
            code = str(ext.get("code") or "").upper()
            lowered = message.lower()
            if code in ("UNAUTHENTICATED", "UNAUTHORIZED", "FORBIDDEN") or "unauthorized" in lowered or "forbidden" in lowered:
                raise CredentialError("Wiz rejected the GraphQL request: %s" % message)
            raise IntegrationError("Wiz GraphQL error: %s" % message, kind="provider_error")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise IntegrationError("Wiz GraphQL response omitted data object", kind="malformed_response")
        return data

    def _paginate_connection(
        self,
        query: str,
        field_name: str,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> List[Dict[str, Any]]:
        nodes: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        seen_cursors = set()
        bounded_size = max(1, min(int(page_size), 500))

        for _page in range(MAX_PAGES):
            variables: Dict[str, Any] = {"first": bounded_size}
            if cursor is not None:
                variables["after"] = cursor
            data = self._graphql(query, variables)
            connection = data.get(field_name)
            if not isinstance(connection, dict):
                raise IntegrationError(
                    "Wiz GraphQL response omitted %s connection" % field_name,
                    kind="malformed_response",
                )
            page_nodes = connection.get("nodes")
            if not isinstance(page_nodes, list):
                raise IntegrationError(
                    "Wiz GraphQL %s response omitted nodes list" % field_name,
                    kind="malformed_response",
                )
            for item in page_nodes:
                if not isinstance(item, dict):
                    raise IntegrationError(
                        "Expected object items in Wiz %s nodes" % field_name,
                        kind="malformed_response",
                    )
                nodes.append(item)

            page_info = connection.get("pageInfo") if isinstance(connection.get("pageInfo"), dict) else {}
            has_next = bool(page_info.get("hasNextPage"))
            end_cursor = page_info.get("endCursor")
            if not has_next:
                return nodes
            if not isinstance(end_cursor, str) or not end_cursor.strip():
                raise IntegrationError(
                    "Wiz GraphQL %s pagination signaled hasNextPage without endCursor" % field_name,
                    kind="malformed_response",
                )
            if end_cursor in seen_cursors:
                raise IntegrationError(
                    "Wiz GraphQL %s pagination returned a duplicate cursor" % field_name,
                    kind="malformed_response",
                )
            seen_cursors.add(end_cursor)
            cursor = end_cursor

        raise IntegrationError(
            "Wiz %s query exceeded %d pages; refusing to evaluate a partial inventory" % (field_name, MAX_PAGES),
            kind="pagination_limit",
        )

    def probe_cloud_accounts(self) -> Dict[str, Any]:
        """Read-only probe executing `cloudAccounts(first: 1)` over GraphQL."""
        data = self._graphql(_PROBE_QUERY)
        connection = data.get("cloudAccounts")
        if not isinstance(connection, dict):
            raise IntegrationError("Wiz probe response omitted cloudAccounts", kind="malformed_response")
        nodes = connection.get("nodes")
        if not isinstance(nodes, list):
            raise IntegrationError("Wiz probe response omitted cloudAccounts nodes", kind="malformed_response")
        total_raw = connection.get("totalCount")
        total = int(total_raw) if isinstance(total_raw, int) else len(nodes)
        return {
            "api_endpoint": self.api_endpoint,
            "cloud_accounts_total": total,
            "sample_accounts_read": len(nodes),
        }

    def list_cloud_accounts(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        """List all Wiz cloud accounts across all GraphQL cursor pages."""
        return self._cached(
            "cloud_accounts:%d" % int(page_size),
            lambda: self._paginate_connection(_CLOUD_ACCOUNTS_QUERY, "cloudAccounts", page_size=page_size),
        )

    def list_open_issues(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        """List all OPEN and IN_PROGRESS Wiz security issues across all GraphQL pages."""
        return self._cached(
            "open_issues:%d" % int(page_size),
            lambda: self._paginate_connection(_OPEN_ISSUES_QUERY, "issues", page_size=page_size),
        )


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> WizClient:
    """Build a live WizClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "api_endpoint" not in cfg and isinstance(cfg.get("wiz"), Mapping):
        cfg = cfg["wiz"]

    api_endpoint = str(cfg.get("api_endpoint") or "").strip()
    client_id = str(cfg.get("client_id") or "").strip()
    auth_url = str(cfg.get("auth_url") or "").strip() or None
    if not api_endpoint or not client_id:
        raise ProviderNotConfiguredError("Wiz requires api_endpoint and client_id.")

    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    env_var = str(cfg.get("credential_env_var") or DEFAULT_CREDENTIAL_ENV_VAR)
    client = WizClient(
        api_endpoint,
        client_id,
        auth_url=auth_url,
        credential_env_var=env_var,
        credential_value=str(resolved_secret) if resolved_secret is not None else None,
    )
    cache = cfg.get("_cache")
    if cache is not None:
        client.attach_cache(cache)
    return client


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Wiz GraphQL probe (`cloudAccounts(first: 1)`)."""
    details = client.probe_cloud_accounts()
    if not isinstance(details, dict):
        raise IntegrationError("Wiz connection probe returned an unexpected payload", kind="malformed_response")
    total = int(details.get("cloud_accounts_total") or 0)
    message = "Connected to Wiz GraphQL API (%d cloud account(s) visible)." % total
    return message, details


class DemoClient:
    """Deterministic fixtures for Wiz. Only used behind an explicit demo trigger."""

    api_endpoint = "https://api.us1.app.wiz.io/graphql"
    auth_url = DEFAULT_AUTH_URL
    client_id = "demo-wiz-client"

    @staticmethod
    def _hours_ago(hours: int) -> str:
        when = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=hours)
        return when.isoformat(timespec="seconds").replace("+00:00", "Z")

    def probe_cloud_accounts(self) -> Dict[str, Any]:
        accounts = self.list_cloud_accounts()
        return {
            "api_endpoint": self.api_endpoint,
            "cloud_accounts_total": len(accounts),
            "sample_accounts_read": min(1, len(accounts)),
        }

    def list_cloud_accounts(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        return [
            {
                "id": "wiz-acct-001",
                "name": "prod-aws-core",
                "externalId": "111122223333",
                "cloudProvider": "AWS",
                "status": "CONNECTED",
                "enabled": True,
                "lastScannedAt": self._hours_ago(3),
            },
            {
                "id": "wiz-acct-002",
                "name": "prod-gcp-data",
                "externalId": "vestra-prod-data",
                "cloudProvider": "GCP",
                "status": "CONNECTED",
                "enabled": True,
                "lastScannedAt": self._hours_ago(5),
            },
            {
                "id": "wiz-acct-003",
                "name": "staging-aws-legacy",
                "externalId": "444455556666",
                "cloudProvider": "AWS",
                "status": "DISCONNECTED",
                "enabled": True,
                "lastScannedAt": self._hours_ago(240),
            },
        ]

    def list_open_issues(self, page_size: int = DEFAULT_PAGE_SIZE) -> List[Dict[str, Any]]:
        return [
            {
                "id": "wiz-iss-101",
                "severity": "CRITICAL",
                "status": "OPEN",
                "createdAt": self._hours_ago(36),
                "dueAt": None,
                "sourceRule": {"id": "rule-001", "name": "Publicly exposed VM with critical CVE and admin IAM role"},
                "entitySnapshot": {
                    "id": "vm-prod-bastion",
                    "name": "prod-bastion-01",
                    "type": "VIRTUAL_MACHINE",
                    "cloudPlatform": "AWS",
                },
            },
            {
                "id": "wiz-iss-102",
                "severity": "HIGH",
                "status": "IN_PROGRESS",
                "createdAt": self._hours_ago(72),
                "dueAt": None,
                "sourceRule": {"id": "rule-002", "name": "Internet-accessible storage bucket with sensitive data"},
                "entitySnapshot": {
                    "id": "bkt-analytics-export",
                    "name": "analytics-export-raw",
                    "type": "BUCKET",
                    "cloudPlatform": "GCP",
                },
            },
            {
                "id": "wiz-iss-103",
                "severity": "MEDIUM",
                "status": "OPEN",
                "createdAt": self._hours_ago(12),
                "dueAt": None,
                "sourceRule": {"id": "rule-003", "name": "Unattached cloud volume older than 30 days"},
                "entitySnapshot": {
                    "id": "vol-09ab12",
                    "name": "unused-ebs-vol-09",
                    "type": "VOLUME",
                    "cloudPlatform": "AWS",
                },
            },
        ]


DemoWizClient = DemoClient
