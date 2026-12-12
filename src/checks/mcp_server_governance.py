"""PCI DSS 2.2.4 / 7.2.5 / SOC 2 CC6.1 / CC6.3: External MCP server governance.

Verifies that a connected external Model Context Protocol (MCP) server:
1. Uses public HTTPS transport (`https://`).
2. Negotiates a supported MCP protocol revision (`2025-03-26` or `2024-11-05`)
   and matches `expected_protocol_version` when configured.
3. Advertises a non-empty tool inventory (an empty list returns `check_failed`
   rather than a false pass).
4. Exposes only tools explicitly annotated as read-only and non-destructive
   (`readOnlyHint=True` and `destructiveHint!=True`) to Vestra's compliance
   credential.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError
from src.integrations.providers.mcp import (
    SUPPORTED_PROTOCOL_VERSIONS,
    classify_tool_governance,
)

CONTROL_ID = "2.2.4"
CHECK_MODULE = "mcp_server_governance"
SCOPE = (
    "External MCP server HTTPS transport, negotiated protocol version, and "
    "read-only tool governance annotations across all advertised tools"
)
ENDPOINTS = [
    "POST / (MCP initialize)",
    "POST / (MCP tools/list)",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "External MCP server transport and read-only tool governance",
    "description": (
        "Verifies that the configured external MCP server uses public HTTPS transport, "
        "negotiates a supported MCP protocol version, and exposes only tools annotated "
        "as read-only and non-destructive to Vestra's compliance credential."
    ),
    "category": "AI & MCP Federation",
    "provider": "mcp",
    "sla_hours": 24,
    "remediation_steps": [
        "Confirm the external MCP server is served exclusively over public HTTPS with a valid TLS certificate.",
        "Ensure the server negotiates MCP protocol version 2025-03-26 (or 2024-11-05) during initialize.",
        "Scope the API token issued to Vestra so destructive or mutating tools are not exposed, and annotate every read-only tool with readOnlyHint=true and destructiveHint=false.",
        "Re-run the External MCP Server checks in Vestra to confirm governance compliance.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        init_info = client.initialize()
        if not isinstance(init_info, dict):
            raise IntegrationError(
                "External MCP server initialize handshake did not return an object",
                kind="malformed_response",
            )
        tools = client.list_tools()
        if not isinstance(tools, list) or not all(isinstance(item, dict) for item in tools):
            raise IntegrationError(
                "External MCP server tools/list did not return a valid tool list",
                kind="malformed_response",
            )

        server_name = str(init_info.get("server_name") or "external-mcp-server")
        server_version = str(init_info.get("server_version") or "")
        server_url = str(init_info.get("server_url") or getattr(client, "server_url", "") or "")
        protocol_version = str(init_info.get("protocol_version") or "").strip()
        expected_version = getattr(client, "expected_protocol_version", None)
        expected_version_str = str(expected_version).strip() if expected_version else None

        https_enforced = server_url.lower().startswith("https://")
        server_reasons: List[str] = []
        if not https_enforced:
            server_reasons.append("MCP server endpoint does not enforce HTTPS transport")
        if protocol_version not in SUPPORTED_PROTOCOL_VERSIONS:
            server_reasons.append(
                "Negotiated MCP protocol version '%s' is not in supported versions (%s)"
                % (protocol_version or "missing", ", ".join(SUPPORTED_PROTOCOL_VERSIONS))
            )
        elif expected_version_str and protocol_version != expected_version_str:
            server_reasons.append(
                "Negotiated MCP protocol version '%s' does not match expected version '%s'"
                % (protocol_version, expected_version_str)
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        server_entity = {
            "id": server_name,
            "name": "%s (%s)" % (server_name, protocol_version or "unknown"),
            "resource_type": "mcp_server",
            "status": "failing" if server_reasons else "passing",
            "reason": "; ".join(server_reasons),
            "server_version": server_version,
            "protocol_version": protocol_version,
            "https_enforced": https_enforced,
        }
        if server_reasons:
            failing_entities.append(server_entity)
        else:
            passing_entities.append(server_entity)

        read_only_tool_count = 0
        unsafe_tool_count = 0
        for idx, tool in enumerate(tools):
            tool_name = str(tool.get("name") or ("tool-%d" % (idx + 1)))
            annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
            is_safe, reason = classify_tool_governance(tool)
            entity = {
                "id": tool_name,
                "name": tool_name,
                "resource_type": "mcp_tool",
                "status": "passing" if is_safe else "failing",
                "reason": reason,
                "read_only_hint": annotations.get("readOnlyHint") if annotations else None,
                "destructive_hint": annotations.get("destructiveHint") if annotations else None,
            }
            if is_safe:
                read_only_tool_count += 1
                passing_entities.append(entity)
            else:
                unsafe_tool_count += 1
                failing_entities.append(entity)

        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)
        total = len(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": ENDPOINTS,
            "server_name": server_name,
            "server_version": server_version,
            "server_url": server_url,
            "protocol_version": protocol_version,
            "expected_protocol_version": expected_version_str,
            "https_enforced": https_enforced,
            "tool_count": len(tools),
            "read_only_tool_count": read_only_tool_count,
            "unsafe_tool_count": unsafe_tool_count,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
        }

        if len(tools) == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="External MCP server returned zero tools; verify API token scopes and server tool registration",
                summary="Nothing to evaluate; external MCP server returned zero tools",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary=(
                    "External MCP server '%s' failed %d of %d governance check(s) "
                    "(%d of %d tool(s) failed read-only annotation requirements)"
                    % (server_name, len(failing_entities), total, unsafe_tool_count, len(tools))
                ),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary=(
                "External MCP server '%s' passed HTTPS, protocol %s, and read-only governance "
                "across all %d tool(s)" % (server_name, protocol_version, len(tools))
            ),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "External MCP server governance posture could not be checked",
        )
