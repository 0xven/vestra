"""SOC 2 CC7.1 / CC7.2: External MCP server read-only compliance tool evidence check.

Discovers or uses the configured read-only compliance tool on an external MCP
server, executes it behind `McpConnectorClient`'s strict read-only guard, and
normalizes returned findings into Vestra's canonical `evidence["entities"]`
envelope.

Truth boundary:
- Never selects or executes any tool that fails `is_tool_callable_read_only`.
- Returns `check_failed` if no read-only compliance tool is available, if the
  tool responds with `isError=True`, or if the tool returns zero findings.
"""

import json
from typing import Any, Dict, List, Mapping, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError
from src.integrations.providers.mcp import is_tool_callable_read_only, validate_tool_read_only

CONTROL_ID = "CC7.1"
CHECK_MODULE = "mcp_tool_evidence_check"
SCOPE = (
    "Structured security and compliance findings collected from the configured "
    "or auto-discovered read-only compliance tool on the external MCP server"
)

CHECK_METADATA: Dict[str, Any] = {
    "title": "External MCP server compliance tool evidence check",
    "description": (
        "Executes the configured or auto-discovered read-only compliance tool on the "
        "connected external MCP server and normalizes structured findings into Vestra "
        "evidence entities."
    ),
    "category": "AI & MCP Federation",
    "provider": "mcp",
    "sla_hours": 24,
    "remediation_steps": [
        "Review each failing finding returned by the external MCP server compliance tool.",
        "Remediate the underlying misconfiguration or open vulnerability in the upstream system.",
        "Confirm the external MCP tool returns structured pass/fail findings and declares readOnlyHint=true.",
        "Re-run the External MCP Server checks in Vestra to capture updated verification evidence.",
    ],
}

_PREFERRED_TOOL_NAMES = (
    "compliance_posture_check",
    "security_posture_check",
    "get_compliance_posture",
    "list_compliance_findings",
    "list_security_findings",
)
_DISCOVERY_KEYWORDS = ("compliance", "posture", "audit", "security", "check", "finding")
_PASSING_STATUSES = frozenset({"pass", "passing", "ok", "compliant", "healthy", "success", "true"})
_SAFE_EXTRA_KEYS = ("severity", "control", "control_id", "category", "source")


def _discover_compliance_tool(client: Any, tools: List[Dict[str, Any]]) -> Optional[str]:
    configured = getattr(client, "compliance_tool_name", None)
    if configured and str(configured).strip():
        return str(configured).strip()

    callable_tools = [
        tool for tool in tools
        if isinstance(tool, Mapping) and tool.get("name") and is_tool_callable_read_only(tool)[0]
    ]
    by_name = {str(tool["name"]): tool for tool in callable_tools}
    for preferred in _PREFERRED_TOOL_NAMES:
        if preferred in by_name:
            return preferred

    for tool in callable_tools:
        name = str(tool["name"])
        lowered = name.lower()
        if any(keyword in lowered for keyword in _DISCOVERY_KEYWORDS):
            return name
    return None


def _extract_payload(call_result: Mapping[str, Any]) -> Any:
    structured = call_result.get("structuredContent")
    if isinstance(structured, (dict, list)):
        return structured

    content = call_result.get("content")
    if isinstance(content, list):
        for block in content:
            if not isinstance(block, Mapping):
                continue
            if block.get("type") == "text" and isinstance(block.get("text"), str):
                text = block["text"].strip()
                if not text:
                    continue
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, (dict, list)):
                    return parsed
    raise IntegrationError(
        "External MCP tool response did not contain structured JSON findings",
        kind="malformed_response",
    )


def _extract_finding_records(payload: Any) -> List[Dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, Mapping):
        for key in ("entities", "findings", "checks", "results", "items"):
            candidate = payload.get(key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
        if "status" in payload or "passed" in payload or "compliant" in payload:
            return [dict(payload)]
    raise IntegrationError(
        "External MCP tool payload did not contain a recognizable findings list",
        kind="malformed_response",
    )


def _is_finding_passing(item: Mapping[str, Any]) -> bool:
    if "status" in item and item.get("status") is not None:
        return str(item.get("status")).strip().lower() in _PASSING_STATUSES
    if isinstance(item.get("passed"), bool):
        return bool(item["passed"])
    if isinstance(item.get("compliant"), bool):
        return bool(item["compliant"])
    return False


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
        protocol_version = str(init_info.get("protocol_version") or "")
        target_tool = _discover_compliance_tool(client, tools)
        if not target_tool:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                {
                    "scope": SCOPE,
                    "endpoints": ["POST / (MCP tools/list)"],
                    "server_name": server_name,
                    "protocol_version": protocol_version,
                    "tool_name": None,
                    "total": 0,
                    "passing_count": 0,
                    "failing_count": 0,
                    "entities": [],
                    "lists_truncated": False,
                },
                error=(
                    "No read-only compliance tool was configured or discovered on external MCP "
                    "server '%s'" % server_name
                ),
                summary="No read-only MCP compliance tool available to evaluate",
            )

        matched_tool = next((item for item in tools if str(item.get("name") or "") == target_tool), None)
        if matched_tool is None:
            raise IntegrationError(
                "Configured MCP tool '%s' was not found in server tools/list inventory" % target_tool,
                kind="tool_not_found",
            )
        validate_tool_read_only(matched_tool)

        call_result = client.call_tool(target_tool, {})
        if not isinstance(call_result, Mapping):
            raise IntegrationError(
                "External MCP tool '%s' did not return a valid result object" % target_tool,
                kind="malformed_response",
            )
        if call_result.get("isError") is True:
            raise IntegrationError(
                "External MCP tool '%s' reported an execution error (isError=true)" % target_tool,
                kind="tool_execution_error",
            )

        payload = _extract_payload(call_result)
        raw_findings = _extract_finding_records(payload)

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        for idx, item in enumerate(raw_findings, start=1):
            eid = str(
                item.get("id")
                or item.get("resource_id")
                or item.get("check")
                or item.get("name")
                or ("finding-%d" % idx)
            ).strip()[:200]
            name = str(item.get("name") or item.get("title") or item.get("resource") or eid).strip()[:240]
            rtype = str(item.get("resource_type") or item.get("type") or "mcp_finding").strip()[:80]
            passed = _is_finding_passing(item)
            reason = str(item.get("reason") or item.get("message") or item.get("detail") or "").strip()[:400]
            if not passed and not reason:
                reason = "External MCP tool '%s' reported a failing status" % target_tool
            if passed:
                reason = ""

            entity: Dict[str, Any] = {
                "id": eid,
                "name": name,
                "resource_type": rtype,
                "status": "passing" if passed else "failing",
                "reason": reason,
            }
            for extra_key in _SAFE_EXTRA_KEYS:
                if extra_key in item and item[extra_key] is not None:
                    entity[extra_key] = item[extra_key]
            if passed:
                passing_entities.append(entity)
            else:
                failing_entities.append(entity)

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)
        endpoints = [
            "POST / (MCP tools/list)",
            "POST / (MCP tools/call:%s)" % target_tool,
        ]
        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": endpoints,
            "server_name": server_name,
            "protocol_version": protocol_version,
            "tool_name": target_tool,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="External MCP tool '%s' returned zero findings to evaluate" % target_tool,
                summary="Nothing to evaluate; external MCP tool returned zero findings",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary=(
                    "External MCP tool '%s' on '%s' reported %d failing finding(s) out of %d"
                    % (target_tool, server_name, len(failing_entities), total)
                ),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary=(
                "External MCP tool '%s' on '%s' reported all %d finding(s) passing"
                % (target_tool, server_name, total)
            ),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "External MCP compliance tool evidence could not be collected",
        )
