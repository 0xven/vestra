"""Live OpenAPI 3.1.0 specification generator introspected from the strict Router.

Reads registered routes, body limits, access tiers, and required permissions
directly from `Router` and `src/api/route_permissions.py` so the published
schema stays synchronized with the actual HTTP surface without hand-maintained
specs or third-party dependencies.
"""

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from src.api.route_permissions import AUTHENTICATED, PUBLIC, ROUTE_PERMISSIONS
from src.api.router import MAX_BODY_BYTES, Router
from src.brand import PRODUCT_NAME, PRODUCT_TAGLINE
from src.config import public_base_url

OPENAPI_VERSION = "3.1.0"
API_VERSION = "2.0.0"

_SEGMENT_RE = re.compile(r"\{([a-z_]+)\}")
_INTEGER_PARAMS: Set[str] = {
    "file_id",
    "request_id",
    "task_id",
    "snapshot_id",
    "finding_id",
    "assignment_id",
}
_WRITE_METHODS = {"POST", "PUT", "PATCH"}


def _infer_tag(pattern: str) -> str:
    trimmed = pattern.strip("/")
    if trimmed.startswith("api/v1/"):
        trimmed = trimmed[len("api/v1/"):]
    elif trimmed.startswith("api/"):
        trimmed = trimmed[len("api/"):]
    first = trimmed.split("/", 1)[0] if trimmed else "general"
    if "." in first:
        first = first.split(".", 1)[0]
    return first or "general"


def _operation_id(method: str, pattern: str) -> str:
    parts = [method.lower()]
    trimmed = pattern.strip("/")
    if trimmed.startswith("api/v1/"):
        trimmed = trimmed[len("api/v1/"):]
    for segment in trimmed.split("/"):
        if not segment:
            continue
        if segment.startswith("{") and segment.endswith("}"):
            parts.append("by_" + segment[1:-1])
        else:
            cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", segment).strip("_").lower()
            if cleaned:
                parts.append(cleaned)
    return "_".join(parts)


def _path_parameters(pattern: str) -> List[Dict[str, Any]]:
    params: List[Dict[str, Any]] = []
    lower_pattern = pattern.lower()
    for name in _SEGMENT_RE.findall(pattern):
        if name == "request_id" and "/trust-center/access-requests/" in lower_pattern:
            param_type = "string"
        else:
            param_type = "integer" if name in _INTEGER_PARAMS else "string"
        params.append({
            "name": name,
            "in": "path",
            "required": True,
            "schema": {"type": param_type},
        })
    return params


def _normalize_permissions(permission: Any) -> List[str]:
    if permission is None:
        return []
    if isinstance(permission, str):
        return [permission]
    return [str(item) for item in permission]


def _response_content(method: str, pattern: str) -> Dict[str, Any]:
    lower_path = pattern.lower()
    if lower_path.endswith(".ics"):
        return {"text/calendar": {"schema": {"type": "string"}}}
    if (
        lower_path == "/api/v1/audits/{audit_id}/export"
        or lower_path.endswith("/package")
        or lower_path.endswith("/package.zip")
    ):
        return {"application/zip": {"schema": {"type": "string", "format": "binary"}}}
    if method == "GET" and lower_path == "/api/v1/soc2/system-description/export":
        return {"text/markdown": {"schema": {"type": "string"}}}
    if method == "GET" and (
        lower_path.endswith("/files/{file_id}")
        or lower_path.endswith("/download")
    ):
        return {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}
    return {"application/json": {"schema": {"type": "object"}}}


def _operation_security(method: str, pattern: str, access_tier: str) -> List[Dict[str, List[str]]]:
    if pattern == "/api/v1/mcp" and method == "POST":
        return [{"mcpBearerAuth": []}]
    if access_tier == "public":
        return []
    return [{"cookieAuth": []}]


def build_openapi_spec(
    router: Router,
    *,
    config: Optional[Dict[str, Any]] = None,
    public_routes: Optional[Iterable[Tuple[str, str]]] = None,
    authenticated_routes: Optional[Iterable[Tuple[str, str]]] = None,
    route_permissions: Optional[Mapping[Tuple[str, str], Any]] = None,
) -> Dict[str, Any]:
    """Generates an OpenAPI 3.1.0 document from the live `Router` instance."""
    public_set = (
        frozenset(public_routes)
        if public_routes is not None
        else frozenset(router.public_routes) | PUBLIC
    )
    authenticated_set = (
        frozenset(authenticated_routes)
        if authenticated_routes is not None
        else frozenset(router.authenticated_routes) | AUTHENTICATED
    )
    perm_table = route_permissions if route_permissions is not None else ROUTE_PERMISSIONS
    body_limits = router.body_limits()

    paths: Dict[str, Dict[str, Any]] = {}
    tags_seen: Set[str] = set()
    used_operation_ids: Set[str] = set()

    for method, pattern, permission, is_open in router.routes():
        route_key = (method.upper(), pattern)
        resolved_permission = permission if permission is not None else perm_table.get(route_key)
        required_permissions = _normalize_permissions(resolved_permission)

        if route_key in public_set:
            access_tier = "public"
        elif route_key in authenticated_set or (is_open and not required_permissions):
            access_tier = "authenticated"
        else:
            access_tier = "permissioned"

        tag = _infer_tag(pattern)
        tags_seen.add(tag)

        op_id = _operation_id(method, pattern)
        if op_id in used_operation_ids:
            suffix = 2
            while "%s_%d" % (op_id, suffix) in used_operation_ids:
                suffix += 1
            op_id = "%s_%d" % (op_id, suffix)
        used_operation_ids.add(op_id)

        parameters = _path_parameters(pattern)
        responses: Dict[str, Any] = {
            "200": {
                "description": "Successful response",
                "content": _response_content(method, pattern),
            },
        }
        if access_tier != "public":
            responses["401"] = {
                "description": "Authentication required",
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
            }
        if access_tier == "permissioned":
            responses["403"] = {
                "description": "Insufficient permissions",
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
            }
        if parameters:
            responses["404"] = {
                "description": "Resource not found",
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
            }
        if method in _WRITE_METHODS:
            responses["422"] = {
                "description": "Validation error",
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}},
            }

        operation: Dict[str, Any] = {
            "operationId": op_id,
            "summary": "%s %s" % (method, pattern),
            "tags": [tag],
            "security": _operation_security(method, pattern, access_tier),
            "responses": responses,
            "x-access-tier": access_tier,
            "x-permissions": required_permissions,
            "x-required-permissions": required_permissions,
        }
        if parameters:
            operation["parameters"] = parameters
        if method in _WRITE_METHODS:
            operation["requestBody"] = {
                "required": False,
                "content": {
                    "application/json": {
                        "schema": {"type": "object"},
                    },
                },
                "x-max-body-bytes": body_limits.get(route_key, MAX_BODY_BYTES),
            }

        paths.setdefault(pattern, {})[method.lower()] = operation

    sorted_paths = {path: paths[path] for path in sorted(paths.keys())}
    tags = [{"name": tag} for tag in sorted(tags_seen)]

    return {
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": "%s Compliance API" % PRODUCT_NAME,
            "version": API_VERSION,
            "description": PRODUCT_TAGLINE,
        },
        "servers": [
            {"url": public_base_url(config or {})},
        ],
        "tags": tags,
        "paths": sorted_paths,
        "components": {
            "securitySchemes": {
                "cookieAuth": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "nullexpert_session",
                    "description": "Session cookie issued on sign-in or SSO callback.",
                },
                "mcpBearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "vst_mcp_token",
                    "description": "Scoped organization MCP bearer token.",
                },
            },
            "schemas": {
                "ErrorResponse": {
                    "type": "object",
                    "required": ["error", "message"],
                    "properties": {
                        "error": {"type": "string"},
                        "message": {"type": "string"},
                        "detail": {"type": "object"},
                    },
                },
            },
        },
    }
