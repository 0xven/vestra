"""Snowflake SQL REST API v2 connector.

Written against the Snowflake SQL API v2 documentation:
https://docs.snowflake.com/en/developer-guide/sql-api/index

Endpoints used, strictly read-only SQL statements via POST /api/v2/statements:
  - SELECT CURRENT_ACCOUNT() (connection probe)
  - SHOW USERS
  - SHOW NETWORK POLICIES
  - SHOW PARAMETERS LIKE 'NETWORK_POLICY' IN ACCOUNT
  - SHOW GRANTS OF ROLE ACCOUNTADMIN

Authentication uses a Snowflake OAuth 2.0 or Programmatic Access Token via
`BearerTokenAuth`. Account identifiers are strictly validated and converted
to `https://{account_identifier}.snowflakecomputing.com` after passing
`validate_public_https_host`.
"""

import re
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, TypeVar

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_host

T = TypeVar("T")

USER_AGENT = "Vestra-Compliance/0.3"
DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_SNOWFLAKE_TOKEN"
MAX_PARTITIONS = 20
MAX_POLL_ATTEMPTS = 5

_ACCOUNT_ID_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){0,3}$"
)
_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,127}$")
_ALLOWED_TOKEN_TYPES = frozenset({"OAUTH", "KEYPAIR_JWT", "PROGRAMMATIC_ACCESS_TOKEN"})

SPEC = ProviderSpec(
    id="snowflake",
    name="Snowflake",
    vendor="Snowflake Inc.",
    docs_url="https://docs.snowflake.com/en/developer-guide/sql-api/index",
    auth="bearer_token",
    api_root="https://{account_identifier}.snowflakecomputing.com",
    required_scopes=[
        "SQL_API:READ",
        "MONITOR USAGE",
        "SHOW USERS",
        "SHOW NETWORK POLICIES",
        "SHOW GRANTS",
    ],
    capabilities=[
        "SQL API read-only inspection",
        "user MFA and account network policy review",
        "ACCOUNTADMIN least-privilege verification",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["account_identifier", "warehouse", "role"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Data Platforms",
    "summary": (
        "Executes strictly read-only Snowflake SQL API queries to verify user MFA enrollment, "
        "account network policy enforcement, and ACCOUNTADMIN least-privilege assignments."
    ),
    "setup_steps": [
        "In Snowflake, create a dedicated read-only compliance role granted MONITOR USAGE and access to a small virtual warehouse.",
        "Generate an OAuth 2.0 token or Programmatic Access Token scoped to that compliance role.",
        "Copy your Snowflake account identifier (such as orgname-accountname or xy12345.us-east-1), warehouse name, and role name.",
        "Enter the account identifier, warehouse, role, and access token below.",
        "Run Test connection in Vestra to execute SELECT CURRENT_ACCOUNT() over HTTPS and verify read-only SQL API access.",
    ],
    "config_fields": [
        {
            "name": "account_identifier",
            "label": "Account identifier",
            "placeholder": "acme-prod",
            "required": True,
            "help_text": "Snowflake account identifier used as the subdomain of snowflakecomputing.com (without https://).",
        },
        {
            "name": "warehouse",
            "label": "Warehouse",
            "placeholder": "COMPLIANCE_WH",
            "required": True,
            "help_text": "Snowflake virtual warehouse used for read-only compliance queries.",
        },
        {
            "name": "role",
            "label": "Role",
            "placeholder": "COMPLIANCE_READONLY",
            "required": True,
            "help_text": "Least-privilege Snowflake role authorized to read users, network policies, and ACCOUNTADMIN grants.",
        },
    ],
    "secret_fields": [
        {
            "name": "token",
            "label": "Access token",
            "placeholder": "Paste Snowflake OAuth or programmatic access token",
            "help_text": "Write-only Snowflake SQL API token stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


def validate_account_identifier(account_identifier: str) -> Tuple[str, str]:
    """Validate a Snowflake account identifier and return `(normalized_id, fqdn_host)`.

    Strictly prevents SSRF by rejecting schemes, paths, credentials, whitespace,
    raw IP literals, full domain suffixes, and invalid DNS labels, then validating
    `{account_identifier}.snowflakecomputing.com` through `validate_public_https_host`.
    """
    if not isinstance(account_identifier, str):
        raise IntegrationError("Snowflake account_identifier must be a string", kind="invalid_config")
    cleaned = account_identifier.strip().lower()
    if not cleaned:
        raise ProviderNotConfiguredError("Snowflake requires a configured account_identifier.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise IntegrationError(
            "Snowflake account_identifier contains invalid whitespace or control characters",
            kind="invalid_config",
        )
    if any(tok in cleaned for tok in ("://", "/", "?", "#", "@", ":", "\\", "..")):
        raise IntegrationError(
            "Snowflake account_identifier must be a bare account identifier without scheme, host suffix, port, or path",
            kind="invalid_config",
        )
    if "snowflakecomputing" in cleaned:
        raise IntegrationError(
            "Snowflake account_identifier should omit '.snowflakecomputing.com'",
            kind="invalid_config",
        )
    if not _ACCOUNT_ID_RE.match(cleaned):
        raise IntegrationError(
            "Snowflake account_identifier contains invalid characters or label format",
            kind="invalid_config",
        )
    labels = cleaned.split(".")
    if all(label.isdigit() for label in labels):
        raise IntegrationError(
            "Snowflake account_identifier must not be a numeric IP-like address",
            kind="invalid_config",
        )
    host = validate_public_https_host("%s.snowflakecomputing.com" % cleaned, label="Snowflake host")
    return cleaned, host


def validate_sql_identifier(value: str, field_name: str) -> str:
    """Validate a Snowflake warehouse or role identifier."""
    if not isinstance(value, str):
        raise IntegrationError("Snowflake %s must be a string" % field_name, kind="invalid_config")
    cleaned = value.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Snowflake requires a configured %s." % field_name)
    if not _SQL_IDENT_RE.match(cleaned):
        raise IntegrationError(
            "Snowflake %s contains unsupported characters" % field_name,
            kind="invalid_config",
        )
    return cleaned


def _validate_readonly_statement(statement: str) -> str:
    cleaned = str(statement or "").strip()
    if not cleaned:
        raise IntegrationError("Snowflake SQL statement must not be empty", kind="invalid_request")
    trimmed = cleaned.rstrip(";").strip()
    if ";" in trimmed:
        raise IntegrationError("Snowflake connector refuses multi-statement SQL payloads", kind="invalid_request")
    upper = trimmed.upper()
    if not (upper.startswith("SELECT ") or upper.startswith("SHOW ")):
        raise IntegrationError(
            "Snowflake connector only executes read-only SELECT and SHOW statements",
            kind="invalid_request",
        )
    return trimmed


def _parse_statement_rows(payload: Mapping[str, Any]) -> Tuple[List[str], List[Dict[str, Any]]]:
    meta = payload.get("resultSetMetaData")
    if not isinstance(meta, dict):
        raise IntegrationError("Snowflake SQL API response omitted resultSetMetaData", kind="malformed_response")
    row_type = meta.get("rowType")
    if not isinstance(row_type, list) or not row_type:
        raise IntegrationError("Snowflake SQL API response omitted column metadata", kind="malformed_response")
    columns: List[str] = []
    for col in row_type:
        if not isinstance(col, dict) or not col.get("name"):
            raise IntegrationError("Snowflake column metadata entry is malformed", kind="malformed_response")
        columns.append(str(col["name"]).strip().lower())

    data = payload.get("data")
    if data is None:
        return columns, []
    if not isinstance(data, list):
        raise IntegrationError("Snowflake SQL API response omitted a valid data list", kind="malformed_response")

    rows: List[Dict[str, Any]] = []
    for entry in data:
        if isinstance(entry, dict):
            rows.append({str(k).lower(): v for k, v in entry.items()})
        elif isinstance(entry, list):
            row_dict: Dict[str, Any] = {}
            for idx, col_name in enumerate(columns):
                row_dict[col_name] = entry[idx] if idx < len(entry) else None
            rows.append(row_dict)
        else:
            raise IntegrationError("Snowflake SQL API row entry must be a list or object", kind="malformed_response")
    return columns, rows


def _parse_partition_rows(columns: List[str], payload: Any) -> List[Dict[str, Any]]:
    data = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(data, list):
        raise IntegrationError("Snowflake partition response was not a valid row list", kind="malformed_response")
    rows: List[Dict[str, Any]] = []
    for entry in data:
        if isinstance(entry, dict):
            rows.append({str(k).lower(): v for k, v in entry.items()})
        elif isinstance(entry, list):
            rows.append({col_name: (entry[idx] if idx < len(entry) else None) for idx, col_name in enumerate(columns)})
        else:
            raise IntegrationError("Snowflake partition row entry must be a list or object", kind="malformed_response")
    return rows


class SnowflakeClient:
    """Strictly read-only HTTPS Snowflake SQL API v2 client."""

    def __init__(
        self,
        account_identifier: str,
        warehouse: str,
        role: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        token_type: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.account_identifier, self.host = validate_account_identifier(account_identifier)
        self.warehouse = validate_sql_identifier(warehouse, "warehouse")
        self.role = validate_sql_identifier(role, "role")
        self.api_root = "https://%s" % self.host
        self._cache = cache
        self._sleep = sleep

        clean_token_type: Optional[str] = None
        if token_type is not None and str(token_type).strip():
            upper_type = str(token_type).strip().upper()
            if upper_type not in _ALLOWED_TOKEN_TYPES:
                raise IntegrationError(
                    "Unsupported Snowflake token_type; expected OAUTH, KEYPAIR_JWT, or PROGRAMMATIC_ACCESS_TOKEN",
                    kind="invalid_config",
                )
            clean_token_type = upper_type

        if http is not None and token_value is None:
            self._http = http
            return

        auth = BearerTokenAuth(
            None if token_value is not None else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        # Validate token presence and header safety eagerly without network calls.
        auth.headers()
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        if clean_token_type:
            headers["X-Snowflake-Authorization-Token-Type"] = clean_token_type
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth)

    def attach_cache(self, cache: Optional[Any]) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], T]) -> T:
        if self._cache is not None and hasattr(self._cache, "get_or_fetch"):
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def execute_statement(self, statement: str) -> List[Dict[str, Any]]:
        """Execute a strictly read-only SQL statement via POST /api/v2/statements."""
        safe_sql = _validate_readonly_statement(statement)
        body = {
            "statement": safe_sql,
            "timeout": 30,
            "warehouse": self.warehouse,
            "role": self.role,
            "resultSetMetaData": {"format": "jsonv2"},
        }
        payload, _headers = self._http.post_json("/api/v2/statements", body)
        if not isinstance(payload, dict):
            raise IntegrationError("Expected a JSON object from Snowflake SQL API", kind="malformed_response")

        # Handle asynchronous statement execution (code 333334) with bounded polling.
        poll_count = 0
        while payload.get("code") == "333334" and payload.get("statementHandle") and poll_count < MAX_POLL_ATTEMPTS:
            poll_count += 1
            self._sleep(1.0)
            handle = urllib.parse.quote(str(payload["statementHandle"]), safe="")
            polled = self._http.get("/api/v2/statements/%s" % handle)
            if not isinstance(polled, dict):
                raise IntegrationError("Snowflake statement poll did not return a JSON object", kind="malformed_response")
            payload = polled
        if payload.get("code") == "333334":
            raise IntegrationError("Snowflake SQL statement did not complete within polling limit", kind="timeout")

        columns, rows = _parse_statement_rows(payload)
        meta = payload.get("resultSetMetaData") or {}
        partitions = meta.get("partitionInfo") if isinstance(meta, dict) else None
        if isinstance(partitions, list) and len(partitions) > 1:
            if len(partitions) > MAX_PARTITIONS:
                raise IntegrationError(
                    "Snowflake statement returned %d partitions (exceeding limit %d); refusing partial results"
                    % (len(partitions), MAX_PARTITIONS),
                    kind="pagination_limit",
                )
            handle_raw = payload.get("statementHandle")
            if not handle_raw:
                raise IntegrationError(
                    "Snowflake multi-partition response omitted statementHandle",
                    kind="malformed_response",
                )
            handle = urllib.parse.quote(str(handle_raw), safe="")
            for partition_idx in range(1, len(partitions)):
                part_payload = self._http.get("/api/v2/statements/%s" % handle, {"partition": partition_idx})
                rows.extend(_parse_partition_rows(columns, part_payload))
        return rows

    def probe_account(self) -> Dict[str, Any]:
        """Verify SQL API connectivity via SELECT CURRENT_ACCOUNT()."""
        rows = self.execute_statement("SELECT CURRENT_ACCOUNT()")
        account = ""
        if rows and isinstance(rows[0], dict):
            first_row = rows[0]
            if "current_account()" in first_row:
                account = str(first_row["current_account()"] or "")
            elif first_row:
                account = str(next(iter(first_row.values())) or "")
        if not account:
            raise IntegrationError("Snowflake CURRENT_ACCOUNT() returned an empty result", kind="malformed_response")
        return {
            "account": account,
            "account_identifier": self.account_identifier,
            "warehouse": self.warehouse,
            "role": self.role,
        }

    def list_users(self) -> List[Dict[str, Any]]:
        """Return Snowflake user rows via SHOW USERS."""
        return self._cached("users", lambda: self.execute_statement("SHOW USERS"))

    def list_network_policies(self) -> List[Dict[str, Any]]:
        """Return Snowflake network policies via SHOW NETWORK POLICIES."""
        return self._cached("network_policies", lambda: self.execute_statement("SHOW NETWORK POLICIES"))

    def get_account_network_policy(self) -> Optional[str]:
        """Return the active account-level NETWORK_POLICY parameter value, if set."""
        def _load() -> Optional[str]:
            rows = self.execute_statement("SHOW PARAMETERS LIKE 'NETWORK_POLICY' IN ACCOUNT")
            for row in rows:
                key = str(row.get("key") or "").strip().upper()
                if key == "NETWORK_POLICY" or not key:
                    val = str(row.get("value") or "").strip()
                    return val or None
            return None

        return self._cached("account_network_policy", _load)

    def list_accountadmin_grants(self) -> List[Dict[str, Any]]:
        """Return grants of the ACCOUNTADMIN role via SHOW GRANTS OF ROLE ACCOUNTADMIN."""
        return self._cached(
            "accountadmin_grants",
            lambda: self.execute_statement("SHOW GRANTS OF ROLE ACCOUNTADMIN"),
        )


class DemoClient:
    """Deterministic Snowflake fixtures for demo runs. Never used as live proof."""

    account_identifier = "vestra-demo"
    warehouse = "COMPLIANCE_WH"
    role = "COMPLIANCE_READONLY"

    def probe_account(self) -> Dict[str, Any]:
        return {
            "account": "VESTRA_DEMO",
            "account_identifier": self.account_identifier,
            "warehouse": self.warehouse,
            "role": self.role,
        }

    def list_users(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "ELENA_ROSTOVA",
                "login_name": "elena.rostova@example.test",
                "display_name": "Elena Rostova",
                "type": "PERSON",
                "disabled": "false",
                "ext_authn_duo": "true",
            },
            {
                "name": "MARCUS_VANCE",
                "login_name": "marcus.vance@example.test",
                "display_name": "Marcus Vance",
                "type": "PERSON",
                "disabled": "false",
                "ext_authn_duo": "true",
            },
            {
                "name": "JORDAN_HALE",
                "login_name": "jordan.hale@example.test",
                "display_name": "Jordan Hale",
                "type": "PERSON",
                "disabled": "false",
                "ext_authn_duo": "false",
            },
            {
                "name": "DBT_SYNC_SVC",
                "login_name": "dbt_sync_svc",
                "display_name": "dbt Transform Service",
                "type": "SERVICE",
                "disabled": "false",
                "ext_authn_duo": "false",
            },
        ]

    def list_network_policies(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "CORP_EGRESS_POLICY",
                "entries_in_allowed_ip_list": "4",
                "entries_in_blocked_ip_list": "0",
                "comment": "Corporate VPN and CI egress ranges",
            },
        ]

    def get_account_network_policy(self) -> Optional[str]:
        return "CORP_EGRESS_POLICY"

    def list_accountadmin_grants(self) -> List[Dict[str, Any]]:
        return [
            {"role": "ACCOUNTADMIN", "granted_to": "USER", "grantee_name": "ELENA_ROSTOVA"},
            {"role": "ACCOUNTADMIN", "granted_to": "USER", "grantee_name": "MARCUS_VANCE"},
            {"role": "ACCOUNTADMIN", "granted_to": "USER", "grantee_name": "JORDAN_HALE"},
        ]


DemoSnowflakeClient = DemoClient


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Minimal read-only connection probe for Snowflake."""
    info = client.probe_account()
    account = str(info.get("account") or "")
    account_id = str(info.get("account_identifier") or getattr(client, "account_identifier", "") or "")
    warehouse = str(info.get("warehouse") or getattr(client, "warehouse", "") or "")
    role = str(info.get("role") or getattr(client, "role", "") or "")
    details = {
        "account": account,
        "account_identifier": account_id,
        "warehouse": warehouse,
        "role": role,
    }
    message = "Connected to Snowflake account '%s' (warehouse %s, role %s)." % (
        account or account_id or "unknown",
        warehouse or "default",
        role or "default",
    )
    return message, details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> SnowflakeClient:
    """Build a live SnowflakeClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "account_identifier" not in cfg and isinstance(cfg.get("snowflake"), Mapping):
        cfg = cfg["snowflake"]

    account_identifier = str(cfg.get("account_identifier") or "").strip()
    warehouse = str(cfg.get("warehouse") or "").strip()
    role = str(cfg.get("role") or "").strip()
    if not account_identifier or not warehouse or not role:
        raise ProviderNotConfiguredError("Snowflake requires account_identifier, warehouse, and role.")

    token_type = cfg.get("token_type")
    cache = cfg.get("_cache")
    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        return SnowflakeClient(
            account_identifier,
            warehouse,
            role,
            token_value=str(resolved_secret),
            token_type=str(token_type) if token_type else None,
            cache=cache,
        )
    env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return SnowflakeClient(
        account_identifier,
        warehouse,
        role,
        token_env_var=env_var,
        token_type=str(token_type) if token_type else None,
        cache=cache,
    )
