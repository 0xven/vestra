"""Vestra Model Context Protocol (MCP) server package."""

from src.mcp_server.protocol import (
    PROTOCOL_VERSION,
    SERVER_INFO,
    handle_jsonrpc,
    handle_jsonrpc_bytes,
)
from src.mcp_server.tools import (
    PROMPTS,
    RESOURCES,
    TOOLS,
    call_tool,
    get_prompt,
    list_prompts,
    list_resources,
    list_tools,
    read_resource,
)

__all__ = [
    "PROMPTS",
    "PROTOCOL_VERSION",
    "RESOURCES",
    "SERVER_INFO",
    "TOOLS",
    "call_tool",
    "get_prompt",
    "handle_jsonrpc",
    "handle_jsonrpc_bytes",
    "list_prompts",
    "list_resources",
    "list_tools",
    "read_resource",
]
