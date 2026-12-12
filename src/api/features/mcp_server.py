"""Vestra Model Context Protocol (MCP) Streamable HTTP and management routes.

- `POST /api/v1/mcp` is a public route authenticated strictly via
  `Authorization: Bearer vst_mcp_...` (never via session cookie) and refuses
  federation loops when `X-Vestra-Federation-Hop >= 2`.
- Management routes (`/api/v1/mcp/catalog`, `/tokens`, `/playground`) are
  session-authenticated and gated by existing permission keys.
"""

from typing import Any, Dict, Optional, Tuple, Union

PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = (
    ("POST", "/api/v1/mcp"),
)

AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = ()

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/mcp/catalog"): "integrations:read",
    ("GET", "/api/v1/mcp/tokens"): "connectors:manage",
    ("POST", "/api/v1/mcp/tokens"): "connectors:manage",
    ("POST", "/api/v1/mcp/tokens/{token_id}/revoke"): "connectors:manage",
    ("POST", "/api/v1/mcp/playground"): "connectors:manage",
}

HISTORY_RESOURCE: Dict[str, str] = {
    "mcp_token": "connectors",
}

FEDERATION_HOP_HEADER = "X-Vestra-Federation-Hop"
MAX_FEDERATION_HOP = 1


def _extract_header(headers: Any, name: str) -> Optional[str]:
    if not headers:
        return None
    wanted = name.lower()
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == wanted:
                return str(value)
        return None
    if hasattr(headers, "get"):
        raw = headers.get(name) or headers.get(wanted) or headers.get(name.title())
        if raw is not None:
            return str(raw)
    return None


def _extract_bearer_token(headers: Any) -> Optional[str]:
    auth_value = _extract_header(headers, "authorization")
    if not auth_value:
        return None
    parts = auth_value.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


def _parse_federation_hop(headers: Any) -> Tuple[int, bool]:
    """Return `(hop_count, is_valid)` parsed from `X-Vestra-Federation-Hop`."""
    raw = _extract_header(headers, FEDERATION_HOP_HEADER)
    if raw is None or not raw.strip():
        return 0, True
    cleaned = raw.strip()
    try:
        value = int(cleaned)
    except ValueError:
        return MAX_FEDERATION_HOP + 1, False
    if value < 0:
        return MAX_FEDERATION_HOP + 1, False
    return value, True


def _client_config_templates(endpoint_url: str, org_id: str) -> Dict[str, Any]:
    token_placeholder = "<YOUR_VST_MCP_TOKEN>"
    return {
        "claude_desktop": {
            "label": "Claude Desktop",
            "transport": "stdio",
            "config": {
                "mcpServers": {
                    "vestra": {
                        "command": "python3",
                        "args": ["-m", "src.mcp_server.stdio", "--org", org_id, "--token-env", "VESTRA_MCP_TOKEN"],
                        "env": {"VESTRA_MCP_TOKEN": token_placeholder},
                    }
                }
            },
        },
        "claude_code": {
            "label": "Claude Code",
            "transport": "streamable_http",
            "command": (
                "claude mcp add --transport http vestra '%s' "
                "--header 'Authorization: Bearer %s'"
            ) % (endpoint_url, token_placeholder),
            "config": {
                "mcpServers": {
                    "vestra": {
                        "type": "http",
                        "url": endpoint_url,
                        "headers": {"Authorization": "Bearer %s" % token_placeholder},
                    }
                }
            },
        },
        "cursor": {
            "label": "Cursor",
            "transport": "streamable_http",
            "config": {
                "mcpServers": {
                    "vestra": {
                        "url": endpoint_url,
                        "headers": {"Authorization": "Bearer %s" % token_placeholder},
                    }
                }
            },
        },
        "vscode": {
            "label": "VS Code",
            "transport": "streamable_http",
            "config": {
                "servers": {
                    "vestra": {
                        "type": "http",
                        "url": endpoint_url,
                        "headers": {"Authorization": "Bearer %s" % token_placeholder},
                    }
                }
            },
        },
        "antigravity": {
            "label": "Antigravity",
            "transport": "streamable_http",
            "config": {
                "mcpServers": {
                    "vestra": {
                        "serverUrl": endpoint_url,
                        "headers": {"Authorization": "Bearer %s" % token_placeholder},
                    }
                }
            },
        },
        "http": {
            "label": "Streamable HTTP (curl)",
            "transport": "streamable_http",
            "endpoint_url": endpoint_url,
            "curl": (
                "curl -sS -X POST '%s' "
                "-H 'Content-Type: application/json' "
                "-H 'MCP-Protocol-Version: 2025-03-26' "
                "-H 'Authorization: Bearer %s' "
                "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'"
            ) % (endpoint_url, token_placeholder),
        },
    }


def register(router: Any) -> None:
    """Register Vestra MCP Streamable HTTP and admin management routes."""
    from src.api.routes import _integer
    from src.appstore import mcp_tokens as tokens_api
    from src.appstore.errors import ValidationError
    from src.config import public_base_url
    from src.mcp_server import protocol as mcp_protocol
    from src.mcp_server import tools as mcp_tools

    # --------------------------------------------------------- Streamable HTTP

    def post_mcp(request: Any) -> Tuple[int, Any]:
        headers = request.context.get("headers")
        req_id = request.body.get("id") if isinstance(request.body, dict) else None

        hop, hop_valid = _parse_federation_hop(headers)
        if not hop_valid or hop > MAX_FEDERATION_HOP:
            return 400, mcp_protocol.jsonrpc_error(
                req_id,
                mcp_protocol.FEDERATION_LOOP,
                "Federation loop refused: %s must be at most %d" % (FEDERATION_HOP_HEADER, MAX_FEDERATION_HOP),
                {"header": FEDERATION_HOP_HEADER, "max_hop": MAX_FEDERATION_HOP, "received_hop": hop},
            )

        raw_token = _extract_bearer_token(headers)
        if not raw_token:
            return 401, mcp_protocol.jsonrpc_error(
                req_id,
                mcp_protocol.UNAUTHORIZED,
                "Unauthorized: Authorization Bearer vst_mcp_ token is required",
            )

        auth = tokens_api.authenticate_token(request.store, raw_token)
        if auth is None:
            return 401, mcp_protocol.jsonrpc_error(
                req_id,
                mcp_protocol.UNAUTHORIZED,
                "Unauthorized: invalid, expired, or revoked MCP token",
            )

        config = request.context.get("config") or {}
        raw_body = request.context.get("raw_body")
        if isinstance(raw_body, (bytes, bytearray)):
            response = mcp_protocol.handle_jsonrpc_bytes(
                bytes(raw_body),
                request.store,
                auth["actor"],
                auth["org_id"],
                config,
                auth["scope"],
                transport="http",
                token_id=auth["id"],
                federation_hop=hop,
            )
        else:
            response = mcp_protocol.handle_jsonrpc(
                request.store,
                auth["actor"],
                auth["org_id"],
                config,
                auth["scope"],
                request.body,
                transport="http",
                token_id=auth["id"],
                federation_hop=hop,
            )

        if response is None:
            return 202, {"accepted": True}
        return 200, response

    # --------------------------------------------------------- admin / catalog

    def get_catalog(request: Any) -> Tuple[int, Any]:
        config = request.context.get("config") or {}
        base_url = public_base_url(config).rstrip("/")
        endpoint_url = "%s/api/v1/mcp" % base_url if base_url else "/api/v1/mcp"
        org_id = str(request.actor.org_id or "")
        return 200, {
            "protocol_version": mcp_protocol.PROTOCOL_VERSION,
            "supported_protocol_versions": list(mcp_protocol.SUPPORTED_PROTOCOL_VERSIONS),
            "server_info": dict(mcp_protocol.SERVER_INFO),
            "endpoint_url": endpoint_url,
            "scopes": [
                {
                    "id": "read_only",
                    "label": "Read-only",
                    "description": (
                        "Read compliance readiness, failing tests, controls, common controls, "
                        "connector health and setup guides, monitored resources, evidence, policies, "
                        "audits, and audit package manifests."
                    ),
                },
                {
                    "id": "compliance_ops",
                    "label": "Compliance Ops",
                    "description": (
                        "Includes read-only tools plus testing saved connectors, triggering connector syncs, "
                        "creating time-boxed test exceptions, and creating remediation tickets."
                    ),
                },
            ],
            "tools": mcp_tools.list_tools(include_metadata=True),
            "resources": mcp_tools.list_resources(),
            "resource_templates": mcp_tools.list_resource_templates(),
            "prompts": mcp_tools.list_prompts(),
            "client_configs": _client_config_templates(endpoint_url, org_id),
        }

    def list_tokens(request: Any) -> Tuple[int, Any]:
        tokens = tokens_api.list_tokens(request.store, request.actor, request.actor.org_id)
        return 200, {"tokens": tokens}

    def create_token(request: Any) -> Tuple[int, Any]:
        name = request.require("name")
        scope = request.body.get("scope", "read_only")
        expires_days = _integer(
            request.body.get("expires_days", tokens_api.DEFAULT_EXPIRES_DAYS),
            "expires_days",
        )
        created = tokens_api.create_token(
            request.store,
            request.actor,
            request.actor.org_id,
            name=name,
            scope=scope,
            expires_days=expires_days,
        )
        return 201, created

    def revoke_token(request: Any) -> Tuple[int, Any]:
        revoked = tokens_api.revoke_token(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("token_id"),
        )
        return 200, {"token": revoked}

    def post_playground(request: Any) -> Tuple[int, Any]:
        body = request.body if isinstance(request.body, dict) else {}
        method = body.get("method")
        if not isinstance(method, str) or not method.strip():
            raise ValidationError("Field 'method' is required", detail={"field": "method"})

        rpc_message: Dict[str, Any] = {
            "jsonrpc": str(body.get("jsonrpc") or "2.0"),
            "id": body.get("id", "playground"),
            "method": method,
        }
        if "params" in body:
            rpc_message["params"] = body["params"]

        can_ops = request.actor.can("connectors:manage") and request.actor.can("evidence:write")
        requested_scope = body.get("scope")
        if requested_scope is not None:
            if requested_scope not in tokens_api.VALID_SCOPES:
                raise ValidationError(
                    "Invalid scope '%s'" % str(requested_scope)[:40],
                    detail={"field": "scope", "allowed": list(tokens_api.VALID_SCOPES)},
                )
            if requested_scope == "compliance_ops" and not can_ops:
                scope = "read_only"
            else:
                scope = str(requested_scope)
        else:
            scope = "compliance_ops" if can_ops else "read_only"

        config = request.context.get("config") or {}
        response = mcp_protocol.handle_jsonrpc(
            request.store,
            request.actor,
            request.actor.org_id,
            config,
            scope,
            rpc_message,
            transport="playground",
        )
        if response is None:
            return 202, {"accepted": True}
        return 200, response

    router.add("POST", "/api/v1/mcp", post_mcp, public=True)
    router.add("GET", "/api/v1/mcp/catalog", get_catalog)
    router.add("GET", "/api/v1/mcp/tokens", list_tokens)
    router.add("POST", "/api/v1/mcp/tokens", create_token)
    router.add("POST", "/api/v1/mcp/tokens/{token_id}/revoke", revoke_token)
    router.add("POST", "/api/v1/mcp/playground", post_playground)
