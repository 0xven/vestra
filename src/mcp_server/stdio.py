"""Local stdio transport for the Vestra MCP server.

Usage:
    python3 -m src.mcp_server.stdio --org <org-id> [--scope read_only|compliance_ops]
    python3 -m src.mcp_server.stdio --token-env VESTRA_MCP_TOKEN [--org <org-id>]

Reads newline-delimited JSON-RPC 2.0 messages (single objects or bounded
arrays) from stdin and writes single-line JSON-RPC responses to stdout. All
diagnostics and accidental print output are routed to stderr so stdout stays
strictly valid JSON-RPC framing for MCP 2025-03-26 clients.
"""

import argparse
import contextlib
import json
import os
import sys
from typing import Any, Dict, List, Optional, TextIO

from src.appstore.mcp_tokens import (
    VALID_SCOPES,
    authenticate_token,
    build_scoped_actor,
)
from src.appstore.store import Actor, AppStore
from src.config import DEFAULT_POSTGRES_APP_DSN, load_config
from src.mcp_server.protocol import PARSE_ERROR, handle_jsonrpc, jsonrpc_error


def serve_stdio(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    scope: str,
    *,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    token_id: Optional[str] = None,
) -> int:
    """Process newline-delimited JSON-RPC frames until EOF."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = jsonrpc_error(None, PARSE_ERROR, "Parse error: invalid JSON")
            out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
            out_stream.flush()
            continue

        with contextlib.redirect_stdout(err_stream):
            response = handle_jsonrpc(
                store,
                actor,
                org_id,
                config,
                scope,
                message,
                transport="stdio",
                token_id=token_id,
            )

        if response is not None:
            out_stream.write(json.dumps(response, ensure_ascii=False, default=str) + "\n")
            out_stream.flush()

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m src.mcp_server.stdio",
        description="Run the Vestra Model Context Protocol (MCP) server over stdio.",
    )
    parser.add_argument(
        "--org",
        dest="org_id",
        default="",
        help="Organization UUID to scope all MCP tool calls under Postgres RLS.",
    )
    parser.add_argument(
        "--scope",
        choices=list(VALID_SCOPES),
        default="read_only",
        help="Permission scope when running without --token-env (default: read_only).",
    )
    parser.add_argument(
        "--config",
        dest="config_path",
        default=None,
        help="Optional path to config.yaml.",
    )
    parser.add_argument(
        "--token-env",
        dest="token_env",
        default="",
        help="Optional environment variable name holding a vst_mcp_ Bearer token.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    config = load_config(args.config_path)
    storage = config.get("storage") or {}
    dsn = str(storage.get("postgres_app_dsn") or DEFAULT_POSTGRES_APP_DSN)
    store = AppStore(dsn)

    try:
        token_id: Optional[str] = None
        if args.token_env:
            raw_token = os.environ.get(args.token_env, "")
            auth = authenticate_token(store, raw_token)
            if auth is None:
                print(
                    "[vestra-mcp] Authentication failed for token in env var '%s'." % args.token_env,
                    file=sys.stderr,
                )
                return 1
            if args.org_id and auth["org_id"] != args.org_id:
                print(
                    "[vestra-mcp] Token organization does not match --org.",
                    file=sys.stderr,
                )
                return 1
            org_id = str(auth["org_id"])
            scope = str(auth["scope"])
            actor = auth["actor"]
            token_id = str(auth["id"])
        else:
            org_id = str(args.org_id or "").strip()
            if not org_id:
                print("[vestra-mcp] Either --org or --token-env is required.", file=sys.stderr)
                return 2
            scope = str(args.scope)
            actor = build_scoped_actor(org_id, scope, name="Vestra MCP stdio")

        print(
            "[vestra-mcp] Ready on stdio (org=%s, scope=%s)" % (org_id, scope),
            file=sys.stderr,
        )
        return serve_stdio(
            store,
            actor,
            org_id,
            config,
            scope,
            token_id=token_id,
        )
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
