"""JSON-RPC 2.0 dispatcher for the Vestra Model Context Protocol (MCP) server.

Implements MCP Streamable HTTP and stdio JSON-RPC 2.0 dispatch with:
- Protocol version negotiation (`2025-03-26` default, `2024-11-05` fallback)
- Bounded JSON-RPC batching (up to 20 requests per batch, omitting notification
  entries and returning `None` when every batch item is a notification)
- Tool, static resource, resource template (`resources/templates/list`), and
  prompt handlers with org-scoped audit trail propagation.
"""

import json
from typing import Any, Dict, List, Optional, Union

from src.appstore.errors import AppError, ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from src.integrations.providers import mcp as mcp_provider
from src.mcp_server import tools as mcp_tools

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
MAX_BATCH_SIZE = 20

SERVER_INFO: Dict[str, str] = {
    "name": "Vestra",
    "version": "2.0.0",
}

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
FORBIDDEN_SCOPE = -32001
UNAUTHORIZED = -32002
FEDERATION_LOOP = -32003

JsonRpcResponse = Union[Dict[str, Any], List[Dict[str, Any]]]


def jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    error_obj: Dict[str, Any] = {
        "code": int(code),
        "message": str(message),
    }
    if data:
        error_obj["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": error_obj,
    }


def jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def _require_params_dict(params: Any) -> Dict[str, Any]:
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise ValidationError("JSON-RPC 'params' must be an object")
    return params


def _negotiate_protocol_version(params: Dict[str, Any]) -> str:
    requested = params.get("protocolVersion")
    if isinstance(requested, str):
        cleaned = requested.strip()
        if cleaned in SUPPORTED_PROTOCOL_VERSIONS:
            return cleaned
    return PROTOCOL_VERSION


def _handle_single_jsonrpc(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    scope: str,
    message: Any,
    *,
    transport: str = "http",
    token_id: Optional[str] = None,
    federation_hop: int = 0,
) -> Optional[Dict[str, Any]]:
    """Dispatch one JSON-RPC 2.0 MCP message object."""
    if not isinstance(message, dict):
        return jsonrpc_error(None, INVALID_REQUEST, "Invalid Request: JSON-RPC message must be an object")

    req_id = message.get("id")
    is_notification = "id" not in message

    if message.get("jsonrpc") != "2.0":
        return jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'jsonrpc' must be '2.0'")

    method = message.get("method")
    if not isinstance(method, str) or not method.strip():
        return jsonrpc_error(req_id, INVALID_REQUEST, "Invalid Request: 'method' must be a non-empty string")

    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method.startswith("notifications/") and is_notification:
        return None

    params = message.get("params")

    try:
        if method == "initialize":
            param_dict = _require_params_dict(params)
            negotiated_version = _negotiate_protocol_version(param_dict)
            result: Any = {
                "protocolVersion": negotiated_version,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": dict(SERVER_INFO),
                "instructions": (
                    "Vestra compliance MCP server. Only verified non-demo check runs and "
                    "non-sample records count as audit proof."
                ),
            }
            return None if is_notification else jsonrpc_result(req_id, result)

        if method == "ping":
            return None if is_notification else jsonrpc_result(req_id, {})

        if method == "tools/list":
            _require_params_dict(params)
            return None if is_notification else jsonrpc_result(req_id, {"tools": mcp_tools.list_tools()})

        if method == "tools/call":
            param_dict = _require_params_dict(params)
            tool_name = param_dict.get("name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                return jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'name' must be a non-empty string")
            arguments = param_dict.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                return jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'arguments' must be an object")
            try:
                tool_result = mcp_tools.call_tool(
                    store,
                    actor,
                    org_id,
                    config,
                    scope,
                    tool_name.strip(),
                    arguments or {},
                    transport=transport,
                    token_id=token_id,
                    federation_hop=federation_hop,
                )
            except PermissionError_ as exc:
                return jsonrpc_error(req_id, FORBIDDEN_SCOPE, exc.message, exc.detail or None)
            except ValidationError as exc:
                return jsonrpc_error(req_id, INVALID_PARAMS, exc.message, exc.detail or None)
            except (NotFoundError, ConflictError, AppError) as exc:
                error_payload = exc.as_dict()
                tool_error_result = {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(error_payload, ensure_ascii=False, default=str),
                        }
                    ],
                    "structuredContent": error_payload,
                    "isError": True,
                }
                return None if is_notification else jsonrpc_result(req_id, tool_error_result)

            rendered = json.dumps(tool_result, ensure_ascii=False, default=str)
            call_response = {
                "content": [{"type": "text", "text": rendered}],
                "structuredContent": tool_result,
                "isError": False,
            }
            return None if is_notification else jsonrpc_result(req_id, call_response)

        if method == "resources/list":
            _require_params_dict(params)
            return None if is_notification else jsonrpc_result(req_id, {"resources": mcp_tools.list_resources()})

        if method == "resources/templates/list":
            _require_params_dict(params)
            return (
                None
                if is_notification
                else jsonrpc_result(req_id, {"resourceTemplates": mcp_tools.list_resource_templates()})
            )

        if method == "resources/read":
            param_dict = _require_params_dict(params)
            uri = param_dict.get("uri")
            if not isinstance(uri, str) or not uri.strip():
                return jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'uri' must be a non-empty string")
            try:
                data = mcp_tools.read_resource(
                    store,
                    actor,
                    org_id,
                    config,
                    uri.strip(),
                    scope=scope,
                    transport=transport,
                    token_id=token_id,
                )
            except (NotFoundError, ValidationError) as exc:
                return jsonrpc_error(req_id, INVALID_PARAMS, exc.message, exc.detail or None)
            except PermissionError_ as exc:
                return jsonrpc_error(req_id, FORBIDDEN_SCOPE, exc.message, exc.detail or None)
            text = json.dumps(data, ensure_ascii=False, default=str)
            res_result = {
                "contents": [
                    {
                        "uri": uri.strip(),
                        "mimeType": "application/json",
                        "text": text,
                    }
                ]
            }
            return None if is_notification else jsonrpc_result(req_id, res_result)

        if method == "prompts/list":
            _require_params_dict(params)
            return None if is_notification else jsonrpc_result(req_id, {"prompts": mcp_tools.list_prompts()})

        if method == "prompts/get":
            param_dict = _require_params_dict(params)
            prompt_name = param_dict.get("name")
            if not isinstance(prompt_name, str) or not prompt_name.strip():
                return jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'name' must be a non-empty string")
            prompt_args = param_dict.get("arguments")
            if prompt_args is not None and not isinstance(prompt_args, dict):
                return jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'arguments' must be an object")
            try:
                prompt_result = mcp_tools.get_prompt(
                    store,
                    actor,
                    org_id,
                    config,
                    prompt_name.strip(),
                    prompt_args or {},
                    scope=scope,
                    transport=transport,
                    token_id=token_id,
                )
            except ValidationError as exc:
                return jsonrpc_error(req_id, INVALID_PARAMS, exc.message, exc.detail or None)
            except PermissionError_ as exc:
                return jsonrpc_error(req_id, FORBIDDEN_SCOPE, exc.message, exc.detail or None)
            except NotFoundError as exc:
                return jsonrpc_error(req_id, INVALID_PARAMS, exc.message)
            return None if is_notification else jsonrpc_result(req_id, prompt_result)

        if is_notification:
            return None
        return jsonrpc_error(req_id, METHOD_NOT_FOUND, "Method not found: %s" % method[:80])

    except ValidationError as exc:
        return jsonrpc_error(req_id, INVALID_PARAMS, exc.message, exc.detail or None)
    except PermissionError_ as exc:
        return jsonrpc_error(req_id, FORBIDDEN_SCOPE, exc.message, exc.detail or None)
    except Exception:
        return jsonrpc_error(req_id, INTERNAL_ERROR, "Internal server error")


def handle_jsonrpc(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    scope: str,
    message: Any,
    *,
    transport: str = "http",
    token_id: Optional[str] = None,
    federation_hop: int = 0,
) -> Optional[JsonRpcResponse]:
    """Dispatch a single JSON-RPC 2.0 MCP message or bounded batch array.

    Returns `None` for notifications or batches consisting solely of
    notifications so transports emit HTTP 202 (or stay silent on stdio).
    """
    with mcp_provider.federation_hop_context(federation_hop):
        if isinstance(message, list):
            if not message:
                return jsonrpc_error(None, INVALID_REQUEST, "Invalid Request: JSON-RPC batch cannot be empty")
            if len(message) > MAX_BATCH_SIZE:
                return jsonrpc_error(
                    None,
                    INVALID_REQUEST,
                    "Invalid Request: JSON-RPC batch exceeds maximum of %d requests" % MAX_BATCH_SIZE,
                    {"max_batch_size": MAX_BATCH_SIZE, "received": len(message)},
                )
            responses: List[Dict[str, Any]] = []
            for item in message:
                reply = _handle_single_jsonrpc(
                    store,
                    actor,
                    org_id,
                    config,
                    scope,
                    item,
                    transport=transport,
                    token_id=token_id,
                    federation_hop=federation_hop,
                )
                if reply is not None:
                    responses.append(reply)
            if not responses:
                return None
            return responses

        return _handle_single_jsonrpc(
            store,
            actor,
            org_id,
            config,
            scope,
            message,
            transport=transport,
            token_id=token_id,
            federation_hop=federation_hop,
        )


def handle_jsonrpc_bytes(
    raw: bytes,
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    scope: str,
    *,
    transport: str = "http",
    token_id: Optional[str] = None,
    federation_hop: int = 0,
) -> Optional[JsonRpcResponse]:
    """Parse raw UTF-8 JSON bytes and dispatch via `handle_jsonrpc`."""
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return jsonrpc_error(None, PARSE_ERROR, "Parse error: invalid JSON")
    return handle_jsonrpc(
        store,
        actor,
        org_id,
        config,
        scope,
        parsed,
        transport=transport,
        token_id=token_id,
        federation_hop=federation_hop,
    )
