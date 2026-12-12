"""External Model Context Protocol (MCP) Streamable HTTP connector.

Implements a dependency-free stdlib Streamable HTTP MCP JSON-RPC 2.0 client
targeting MCP revision `2025-03-26` (with `2024-11-05` fallback) so Vestra
can audit external MCP servers for transport and tool-governance posture and
collect read-only compliance evidence from federated MCP tools.

Security and truth-boundary invariants:
- Every outbound endpoint is validated with `validate_public_https_url`
  (HTTPS-only, public DNS host, no IPv4/IPv6 literals, no localhost or
  internal TLDs, no userinfo/query/fragment, redirects refused).
- Outbound calls always send `MCP-Protocol-Version` and
  `X-Vestra-Federation-Hop: 1` so federated Vestra instances refuse loops.
- Strict fail-closed read-only guard: `call_tool` always inspects `tools/list`
  first and refuses any tool unless `annotations` is a dict declaring
  `readOnlyHint is True` and `destructiveHint is not True` (omitted or null
  annotations are rejected per MCP `2025-03-26` defaults).
- Negotiated `protocolVersion` is sanitized to printable ASCII
  (`^[A-Za-z0-9._-]{1,32}$`) before being stored or sent in the
  `MCP-Protocol-Version` header.
- Inbound `X-Vestra-Federation-Hop` is propagated via `CURRENT_FEDERATION_HOP`
  so outbound calls from an inbound hop-1 request emit hop `2` and terminate
  federation loops deterministically.
- Credential material is never returned in tool results, diagnostics, or
  evidence payloads.
"""

import contextlib
import contextvars
import re
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import (
    JsonHttpClient,
    parse_sse_json_events,
    redact,
    validate_public_https_url,
)

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_MCP_SERVER_TOKEN"
MCP_PROTOCOL_VERSION = "2025-03-26"
DEFAULT_PROTOCOL_VERSION = MCP_PROTOCOL_VERSION
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
FEDERATION_HOP_HEADER = "X-Vestra-Federation-Hop"
MCP_PROTOCOL_HEADER = "MCP-Protocol-Version"
MCP_SESSION_HEADER = "Mcp-Session-Id"
MAX_PAGES = 20

_PROTOCOL_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")

# Tracks the inbound X-Vestra-Federation-Hop depth on the active execution context
# so outbound McpConnectorClient calls emit `inbound_hop + 1`.
CURRENT_FEDERATION_HOP: contextvars.ContextVar[int] = contextvars.ContextVar(
    "vestra_mcp_federation_hop",
    default=0,
)


def next_outbound_federation_hop() -> int:
    """Return the outbound federation hop count (`inbound_hop + 1`, minimum 1)."""
    current = CURRENT_FEDERATION_HOP.get()
    try:
        hop = max(0, int(current))
    except (TypeError, ValueError):
        hop = 0
    return hop + 1


@contextlib.contextmanager
def federation_hop_context(inbound_hop: int) -> Iterator[int]:
    """Bind the inbound federation hop depth for nested outbound MCP calls.

    Never lowers an already-elevated hop depth on the active context.
    """
    current = CURRENT_FEDERATION_HOP.get()
    try:
        current_int = max(0, int(current))
    except (TypeError, ValueError):
        current_int = 0
    try:
        requested_int = max(0, int(inbound_hop))
    except (TypeError, ValueError):
        requested_int = 0
    effective = max(current_int, requested_int)
    token = CURRENT_FEDERATION_HOP.set(effective)
    try:
        yield effective
    finally:
        CURRENT_FEDERATION_HOP.reset(token)

CLIENT_INFO: Dict[str, str] = {
    "name": "Vestra",
    "version": "2.0.0",
}

SPEC = ProviderSpec(
    id="mcp",
    name="External MCP Server",
    vendor="Model Context Protocol",
    docs_url="https://modelcontextprotocol.io/specification/2025-03-26",
    auth="bearer_token",
    api_root="https://{server_url}",
    required_scopes=[
        "mcp:initialize",
        "mcp:tools:list",
        "mcp:tools:call:read_only",
        "mcp:resources:list",
    ],
    capabilities=[
        "MCP server handshake and protocol version verification",
        "read-only tool inventory and governance annotation audit",
        "federated read-only compliance evidence collection",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["server_url"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "AI & MCP Federation",
    "summary": (
        "Connects to an external Streamable HTTP Model Context Protocol (MCP) server over "
        "public HTTPS to audit protocol version and read-only tool annotations, and to collect "
        "structured compliance evidence from a read-only MCP tool."
    ),
    "setup_steps": [
        "Confirm the target MCP server exposes a Streamable HTTP JSON-RPC 2.0 endpoint over public HTTPS.",
        "Provision a dedicated read-only API token for Vestra on the external MCP server.",
        "Verify that every tool exposed to this token declares readOnlyHint=true and destructiveHint=false annotations.",
        "Enter the public HTTPS MCP server URL (plus optional compliance tool name and expected protocol version) and paste the API token below.",
        "Run Test connection to verify the initialize handshake, protocol revision, and read-only tool inventory.",
    ],
    "config_fields": [
        {
            "name": "server_url",
            "label": "MCP server URL",
            "placeholder": "https://mcp.example.com/mcp",
            "required": True,
            "help_text": "Public HTTPS Streamable HTTP URL for the external MCP JSON-RPC endpoint.",
        },
        {
            "name": "compliance_tool_name",
            "label": "Compliance tool name (optional)",
            "placeholder": "compliance_posture_check",
            "required": False,
            "help_text": "Optional read-only MCP tool to call for evidence collection. Auto-discovered if left blank.",
        },
        {
            "name": "expected_protocol_version",
            "label": "Expected protocol version (optional)",
            "placeholder": "2025-03-26",
            "required": False,
            "help_text": "Optional MCP protocol revision to enforce during governance checks (for example 2025-03-26).",
        },
    ],
    "secret_fields": [
        {
            "name": "api_token",
            "label": "API token",
            "placeholder": "Paste read-only MCP server API token",
            "help_text": "Write-only token sent in the Authorization header to the external MCP server. Stored encrypted with pgcrypto.",
        },
    ],
}


def _header_value(headers: Any, target: str) -> Optional[str]:
    if headers is None:
        return None
    wanted = target.lower()
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == wanted:
                return str(value)
        return None
    try:
        for key in headers.keys():
            if str(key).lower() == wanted:
                return str(headers[key])
    except AttributeError:
        return None
    return None


def _sanitize_session_id(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None
    if "\r" in cleaned or "\n" in cleaned or "\x00" in cleaned or len(cleaned) > 256:
        raise IntegrationError(
            "External MCP server returned an invalid Mcp-Session-Id header",
            kind="malformed_response",
        )
    return cleaned


def _sanitize_protocol_version(raw: Any) -> str:
    """Sanitize a server-negotiated MCP protocolVersion before storing or sending as a header.

    Requires printable ASCII matching `^[A-Za-z0-9._-]{1,32}$` with zero CR/LF/NUL
    or control characters. Falls back to `MCP_PROTOCOL_VERSION` if malformed.
    """
    if not isinstance(raw, str):
        return MCP_PROTOCOL_VERSION
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return MCP_PROTOCOL_VERSION
    cleaned = raw.strip()
    if not cleaned or not _PROTOCOL_VERSION_RE.match(cleaned):
        return MCP_PROTOCOL_VERSION
    return cleaned


def classify_tool_governance(tool: Mapping[str, Any]) -> Tuple[bool, str]:
    """Evaluate whether a tool descriptor satisfies strict read-only governance annotations.

    Returns `(is_governed_read_only, reason_if_not)`.
    """
    if not isinstance(tool, Mapping):
        return False, "Tool entry is not a valid JSON object"
    if tool.get("destructiveHint") is True:
        return False, "Tool declares destructiveHint=true and must not be exposed to a read-only compliance token"
    annotations = tool.get("annotations")
    if not isinstance(annotations, Mapping) or not annotations:
        return False, "Tool omits MCP governance annotations (readOnlyHint and destructiveHint)"
    if annotations.get("destructiveHint") is True:
        return False, "Tool declares destructiveHint=true and must not be exposed to a read-only compliance token"
    if annotations.get("readOnlyHint") is not True:
        return False, "Tool does not declare readOnlyHint=true in MCP tool annotations"
    return True, ""


def is_tool_callable_read_only(tool: Mapping[str, Any]) -> Tuple[bool, str]:
    """Fail-closed runtime safety guard enforced before every `tools/call`.

    Per MCP 2025-03-26 defaults (where omitted annotations imply
    `readOnlyHint=false` and `destructiveHint=true`), requires `annotations`
    to be a mapping declaring `readOnlyHint is True` and
    `destructiveHint is not True`.
    """
    if not isinstance(tool, Mapping):
        return False, "Tool descriptor is malformed"
    if tool.get("destructiveHint") is True:
        return False, "Tool declares destructiveHint=true"
    if tool.get("readOnlyHint") is False:
        return False, "Tool declares readOnlyHint=false"
    annotations = tool.get("annotations")
    if not isinstance(annotations, Mapping):
        return False, "Tool omits required MCP read-only annotations (readOnlyHint=true)"
    if annotations.get("destructiveHint") is True:
        return False, "Tool declares destructiveHint=true"
    if annotations.get("readOnlyHint") is not True:
        return False, "Tool annotations do not declare readOnlyHint=true"
    return True, ""


def validate_tool_read_only(tool: Mapping[str, Any]) -> None:
    """Raise `IntegrationError(kind='unsafe_tool_refused')` if a tool fails the read-only guard."""
    allowed, reason = is_tool_callable_read_only(tool)
    if not allowed:
        name = str(tool.get("name") or "unknown") if isinstance(tool, Mapping) else "unknown"
        raise IntegrationError(
            "Refusing to execute MCP tool '%s': %s" % (name, reason),
            kind="unsafe_tool_refused",
        )


def _extract_rpc_frame(payload: Any, req_id: int) -> Dict[str, Any]:
    """Normalize a single JSON object, SSE bytes/text, or SSE event list into one JSON-RPC response dict."""
    if isinstance(payload, (bytes, bytearray)):
        events = parse_sse_json_events(bytes(payload))
        payload = events
    elif isinstance(payload, str):
        events = parse_sse_json_events(payload.encode("utf-8"))
        payload = events

    if isinstance(payload, dict):
        return payload
    if isinstance(payload, list):
        matched: Optional[Dict[str, Any]] = None
        fallback: Optional[Dict[str, Any]] = None
        for item in payload:
            if not isinstance(item, dict):
                continue
            if item.get("id") == req_id:
                matched = item
                break
            if "result" in item or "error" in item:
                fallback = item
        if matched is not None:
            return matched
        if fallback is not None:
            return fallback
        raise IntegrationError(
            "External MCP server stream did not contain a JSON-RPC response for request %d" % req_id,
            kind="malformed_response",
        )
    raise IntegrationError(
        "External MCP server returned an unexpected JSON-RPC response shape",
        kind="malformed_response",
    )


class McpConnectorClient:
    """Zero-dependency Streamable HTTP MCP JSON-RPC 2.0 client."""

    def __init__(
        self,
        server_url: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        compliance_tool_name: Optional[str] = None,
        expected_protocol_version: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        timeout: int = 30,
        federation_hop: Optional[int] = None,
    ) -> None:
        self.server_url = validate_public_https_url(server_url, label="External MCP server URL")
        self.compliance_tool_name = (
            str(compliance_tool_name).strip() if compliance_tool_name and str(compliance_tool_name).strip() else None
        )
        self.expected_protocol_version = (
            str(expected_protocol_version).strip()
            if expected_protocol_version and str(expected_protocol_version).strip()
            else None
        )
        self.federation_hop = (
            next_outbound_federation_hop()
            if federation_hop is None
            else max(1, int(federation_hop))
        )
        self.protocol_version = MCP_PROTOCOL_VERSION
        self.session_id: Optional[str] = None
        self._initialized = False
        self._init_summary: Optional[Dict[str, Any]] = None
        self._capabilities: Dict[str, Any] = {}
        self._cached_tools: Optional[List[Dict[str, Any]]] = None
        self._req_counter = 0
        self._inventory_cache: Optional[Any] = None

        base_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "User-Agent": "Vestra-Compliance/2.0",
            MCP_PROTOCOL_HEADER: DEFAULT_PROTOCOL_VERSION,
            FEDERATION_HOP_HEADER: str(self.federation_hop),
        }
        if http is not None and token_value is None:
            self._http = http
            return

        if token_value is not None:
            cleaned_token = str(token_value).strip()
            if not cleaned_token:
                raise ProviderNotConfiguredError("External MCP Server API token is empty.")
            auth = BearerTokenAuth(None, SPEC.name, direct_value=cleaned_token)
        else:
            auth = BearerTokenAuth(token_env_var, SPEC.name)
        self._http = http or JsonHttpClient(self.server_url, base_headers, auth=auth, timeout=timeout)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _rpc_headers(self) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": "application/json, text/event-stream",
            MCP_PROTOCOL_HEADER: self.protocol_version,
            FEDERATION_HOP_HEADER: str(self.federation_hop),
        }
        if self.session_id:
            headers[MCP_SESSION_HEADER] = self.session_id
        return headers

    def _capture_session(self, response_headers: Any) -> None:
        session = _sanitize_session_id(_header_value(response_headers, MCP_SESSION_HEADER))
        if session:
            self.session_id = session

    def _notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        body: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        _payload, resp_headers = self._http.post_json(
            "",
            body,
            extra_headers=self._rpc_headers(),
            allow_statuses=(202, 204),
        )
        self._capture_session(resp_headers)

    def _rpc(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._req_counter += 1
        req_id = self._req_counter
        body: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params if params is not None else {},
        }
        payload, resp_headers = self._http.post_json(
            "",
            body,
            extra_headers=self._rpc_headers(),
        )
        self._capture_session(resp_headers)

        frame = _extract_rpc_frame(payload, req_id)
        if "error" in frame and frame["error"] is not None:
            err = frame["error"]
            if isinstance(err, Mapping):
                code = err.get("code")
                raw_msg = str(err.get("message") or "MCP JSON-RPC error")
            else:
                code = None
                raw_msg = str(err)
            safe_msg = redact(raw_msg)
            if code == -32002 or "unauthorized" in raw_msg.lower():
                raise CredentialError("External MCP server rejected credentials: %s" % safe_msg)
            raise IntegrationError(
                "External MCP server returned JSON-RPC error (%s): %s" % (code, safe_msg),
                kind="mcp_rpc_error",
            )

        result = frame.get("result")
        if not isinstance(result, dict):
            raise IntegrationError(
                "External MCP server JSON-RPC response for '%s' omitted a result object" % method,
                kind="malformed_response",
            )
        return result

    def initialize(self, *, force: bool = False) -> Dict[str, Any]:
        """Run the MCP initialize handshake and send `notifications/initialized`."""
        if self._initialized and not force and self._init_summary is not None:
            return dict(self._init_summary)

        result = self._rpc(
            "initialize",
            {
                "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": dict(CLIENT_INFO),
            },
        )
        self.protocol_version = _sanitize_protocol_version(result.get("protocolVersion"))

        server_info = result.get("serverInfo") if isinstance(result.get("serverInfo"), Mapping) else {}
        capabilities = result.get("capabilities") if isinstance(result.get("capabilities"), Mapping) else {}
        self._capabilities = dict(capabilities)

        # Complete the MCP lifecycle handshake with the initialized notification.
        self._notify("notifications/initialized")

        self._initialized = True
        self._init_summary = {
            "server_url": self.server_url,
            "server_name": str(server_info.get("name") or ""),
            "server_version": str(server_info.get("version") or ""),
            "protocol_version": self.protocol_version,
            "capabilities": dict(self._capabilities),
            "session_id": self.session_id,
        }
        return dict(self._init_summary)

    def _paginated_list(self, method: str, list_key: str) -> List[Dict[str, Any]]:
        self.initialize()
        items: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        seen_cursors = set()
        for _page in range(MAX_PAGES):
            params: Dict[str, Any] = {}
            if cursor is not None:
                params["cursor"] = cursor
            result = self._rpc(method, params)
            batch = result.get(list_key)
            if not isinstance(batch, list) or not all(isinstance(entry, dict) for entry in batch):
                raise IntegrationError(
                    "External MCP server '%s' response did not contain a '%s' list of objects" % (method, list_key),
                    kind="malformed_response",
                )
            items.extend(batch)
            next_cursor = result.get("nextCursor")
            if not next_cursor:
                return items
            next_cursor_str = str(next_cursor)
            if next_cursor_str in seen_cursors:
                raise IntegrationError(
                    "External MCP server '%s' returned a duplicate pagination cursor" % method,
                    kind="malformed_response",
                )
            seen_cursors.add(next_cursor_str)
            cursor = next_cursor_str
        raise IntegrationError(
            "External MCP server '%s' exceeded %d pages; refusing partial inventory" % (method, MAX_PAGES),
            kind="pagination_limit",
        )

    def list_tools(self, *, refresh: bool = False) -> List[Dict[str, Any]]:
        """Return every tool advertised by the external MCP server."""
        if self._cached_tools is not None and not refresh:
            return [dict(item) for item in self._cached_tools]
        tools = self._paginated_list("tools/list", "tools")
        self._cached_tools = [dict(item) for item in tools]
        return [dict(item) for item in self._cached_tools]

    def list_resources(self) -> List[Dict[str, Any]]:
        """Return advertised MCP resources (empty list if resources capability is absent)."""
        self.initialize()
        if "resources" not in self._capabilities:
            return []
        try:
            return self._paginated_list("resources/list", "resources")
        except IntegrationError as exc:
            if exc.kind == "mcp_rpc_error" and "-32601" in str(exc):
                return []
            raise

    def call_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a strictly read-only tool on the external MCP server.

        Always inspects `tools/list` before invoking `tools/call` and fails
        closed unless `annotations` is a dict declaring `readOnlyHint is True`
        and `destructiveHint is not True`.
        """
        clean_name = str(tool_name or "").strip()
        if not clean_name:
            raise IntegrationError("MCP tool_name is required for tools/call", kind="invalid_request")

        tools = self.list_tools()
        matched: Optional[Dict[str, Any]] = None
        for entry in tools:
            if str(entry.get("name") or "") == clean_name:
                matched = entry
                break
        if matched is None:
            raise IntegrationError(
                "MCP tool '%s' was not found in server tools/list inventory" % clean_name,
                kind="tool_not_found",
            )

        validate_tool_read_only(matched)
        return self._rpc(
            "tools/call",
            {
                "name": clean_name,
                "arguments": dict(arguments or {}),
            },
        )


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run read-only MCP initialize -> notifications/initialized -> tools/list probe."""
    init_info = client.initialize()
    tools = client.list_tools()
    read_only_count = sum(1 for tool in tools if classify_tool_governance(tool)[0])

    resource_count = 0
    capabilities = init_info.get("capabilities") if isinstance(init_info, Mapping) else {}
    if isinstance(capabilities, Mapping) and "resources" in capabilities and hasattr(client, "list_resources"):
        resources = client.list_resources()
        resource_count = len(resources) if isinstance(resources, list) else 0

    server_name = str(init_info.get("server_name") or "external-mcp")
    server_version = str(init_info.get("server_version") or "unknown")
    protocol_version = str(init_info.get("protocol_version") or DEFAULT_PROTOCOL_VERSION)

    details = {
        "server_name": server_name,
        "server_version": server_version,
        "protocol_version": protocol_version,
        "tool_count": len(tools),
        "read_only_tool_count": read_only_count,
        "resource_count": resource_count,
    }
    message = (
        "Connected to MCP server '%s' v%s (protocol %s, %d tools, %d read-only, %d resources)."
        % (server_name, server_version, protocol_version, len(tools), read_only_count, resource_count)
    )
    return message, details


def build_client(config: Dict[str, Any], secret_value: Optional[str] = None) -> McpConnectorClient:
    """Build a live `McpConnectorClient` from per-org config and encrypted credential."""
    settings: Dict[str, Any] = config or {}
    if "server_url" not in settings and isinstance(settings.get("mcp"), dict):
        settings = settings["mcp"]

    server_url = str(settings.get("server_url", "") or "").strip()
    if not server_url:
        raise ProviderNotConfiguredError("External MCP Server requires a public HTTPS server_url.")

    resolved_secret = secret_value if secret_value is not None else settings.get("_secret_value")
    compliance_tool_name = settings.get("compliance_tool_name")
    expected_protocol_version = settings.get("expected_protocol_version")
    explicit_hop = settings.get("_federation_hop")
    resolved_hop = int(explicit_hop) if explicit_hop is not None else None

    if resolved_secret is not None:
        client = McpConnectorClient(
            server_url,
            token_value=str(resolved_secret),
            compliance_tool_name=str(compliance_tool_name) if compliance_tool_name else None,
            expected_protocol_version=str(expected_protocol_version) if expected_protocol_version else None,
            federation_hop=resolved_hop,
        )
    else:
        client = McpConnectorClient(
            server_url,
            token_env_var=str(settings.get("token_env_var", DEFAULT_TOKEN_ENV_VAR)),
            compliance_tool_name=str(compliance_tool_name) if compliance_tool_name else None,
            expected_protocol_version=str(expected_protocol_version) if expected_protocol_version else None,
            federation_hop=resolved_hop,
        )
    if settings.get("_cache") is not None:
        client.attach_cache(settings["_cache"])
    return client


class DemoClient:
    """Deterministic mock external MCP server (`acme-security-mcp` v1.4.0).

    Exposes 3 read-only tools plus 1 destructive tool (exercising governance
    failure) and a deterministic `compliance_posture_check` evidence tool.
    Only used behind an explicit demo trigger.
    """

    server_url = "https://mcp.acme-security.example.test/mcp"
    compliance_tool_name = "compliance_posture_check"
    expected_protocol_version = "2025-03-26"
    protocol_version = "2025-03-26"
    session_id = "demo-mcp-session-001"

    def initialize(self, *, force: bool = False) -> Dict[str, Any]:
        del force
        return {
            "server_url": self.server_url,
            "server_name": "acme-security-mcp",
            "server_version": "1.4.0",
            "protocol_version": self.protocol_version,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
            },
            "session_id": self.session_id,
        }

    def list_tools(self, *, refresh: bool = False) -> List[Dict[str, Any]]:
        del refresh
        return [
            {
                "name": "compliance_posture_check",
                "description": "Return structured read-only security posture findings across managed services.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {
                    "title": "Compliance Posture Check",
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "list_security_findings",
                "description": "List open read-only security findings from the external scanner.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {
                    "title": "List Security Findings",
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "get_encryption_inventory",
                "description": "Inspect KMS and storage encryption metadata without modifying keys.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {
                    "title": "Get Encryption Inventory",
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            {
                "name": "purge_audit_logs",
                "description": "Destructive maintenance tool that deletes archived audit logs.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {
                    "title": "Purge Audit Logs",
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
        ]

    def list_resources(self) -> List[Dict[str, Any]]:
        return [
            {
                "uri": "acme://security/posture",
                "name": "Security Posture Summary",
                "mimeType": "application/json",
            },
            {
                "uri": "acme://security/encryption",
                "name": "Encryption Inventory",
                "mimeType": "application/json",
            },
        ]

    def call_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        del arguments
        tools = self.list_tools()
        matched = next((item for item in tools if item.get("name") == tool_name), None)
        if matched is None:
            raise IntegrationError(
                "MCP tool '%s' was not found in server tools/list inventory" % tool_name,
                kind="tool_not_found",
            )
        validate_tool_read_only(matched)

        if tool_name == "compliance_posture_check":
            structured = {
                "server": "acme-security-mcp",
                "findings": [
                    {
                        "id": "svc-payments-api",
                        "name": "payments-api TLS 1.3",
                        "resource_type": "mcp_finding",
                        "status": "passing",
                        "reason": "",
                        "severity": "low",
                    },
                    {
                        "id": "svc-vault-kms",
                        "name": "vault-kms key rotation",
                        "resource_type": "mcp_finding",
                        "status": "passing",
                        "reason": "",
                        "severity": "low",
                    },
                    {
                        "id": "svc-edge-proxy",
                        "name": "edge-proxy dependency scan",
                        "resource_type": "mcp_finding",
                        "status": "passing",
                        "reason": "",
                        "severity": "low",
                    },
                    {
                        "id": "svc-legacy-worker",
                        "name": "legacy-worker image vulnerability",
                        "resource_type": "mcp_finding",
                        "status": "failing",
                        "reason": "Container base image has 1 unpatched high CVE older than 30 days",
                        "severity": "high",
                    },
                ],
            }
            return {
                "isError": False,
                "structuredContent": structured,
                "content": [
                    {
                        "type": "text",
                        "text": "Deterministic compliance posture check completed (3 passing, 1 failing).",
                    }
                ],
            }

        return {
            "isError": False,
            "structuredContent": {
                "findings": [
                    {
                        "id": "demo-check-1",
                        "name": tool_name,
                        "resource_type": "mcp_finding",
                        "status": "passing",
                        "reason": "",
                    }
                ]
            },
            "content": [{"type": "text", "text": "Demo tool output"}],
        }


DemoMcpClient = DemoClient
