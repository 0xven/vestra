"""Non-DB unit tests for Bidirectional MCP v2 (Outbound `mcp` Connector + Inbound Server v2).

Exercises without requiring a running Postgres instance:
- Outbound `src/integrations/providers/mcp.py`: SPEC, SETUP_SCHEMA, SSRF guards,
  Streamable HTTP JSON & SSE responses, `Mcp-Session-Id` propagation,
  `MCP-Protocol-Version` & `X-Vestra-Federation-Hop` headers, cursor pagination,
  strict read-only tool guard, `probe_connection`, and `DemoClient`.
- Outbound checks: `mcp_server_governance` (CONTROL_ID="2.2.4") and
  `mcp_tool_evidence_check` (CONTROL_ID="CC7.1"), plus canonical entity extraction.
- Inbound MCP 2025-03-26 server v2: protocol negotiation, JSON-RPC batching,
  resource templates, tool annotations on all 15 tools, all 6 static resources,
  all 4 prompts, audit events (`mcp.tool_called`, `mcp.resource_read`,
  `mcp.prompt_get`), saved-credential-only `test_connector_connection`,
  <=90-day `create_test_exception`, federation loop refusal, 6 client templates,
  catalog exposure, stdio batching, and zero em dashes.
"""

import contextlib
import io
import json
import os
import re
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from src.api.features import mcp_server as mcp_feature
from src.api.router import Request, Router
from src.appstore import mcp_tokens
from src.appstore.store import Actor
from src.checks import mcp_server_governance, mcp_tool_evidence_check
from src.config import DEFAULT_CONFIG
from src.integrations import http as http_module
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.providers import mcp as mcp_provider
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS, _Provider
from src.integrations.sdk import get_connector_setup_schema, test_provider_connection
from src.mcp_server import protocol as mcp_protocol
from src.mcp_server import stdio as mcp_stdio
from src.mcp_server import tools as mcp_tools
from src.tests_engine import entities as engine_entities

REPO_ROOT = Path(__file__).resolve().parents[1]
OWNED_FILES = (
    "src/integrations/providers/mcp.py",
    "src/checks/mcp_server_governance.py",
    "src/checks/mcp_tool_evidence_check.py",
    "src/mcp_server/protocol.py",
    "src/mcp_server/tools.py",
    "src/mcp_server/stdio.py",
    "src/api/features/mcp_server.py",
    "tests/test_mcp_server.py",
    "tests/test_mcp_connector_and_server_v2.py",
)


class _FakeHttpResponse:
    def __init__(self, payload, status=200, headers=None):
        if isinstance(payload, (dict, list)):
            self._body = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            self._body = payload.encode("utf-8")
        else:
            self._body = bytes(payload)
        self.status = status
        self.headers = headers or {}

    def read(self, _limit=None):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _FakeCursorResult:
    def __init__(self, rows):
        self._rows = list(rows)

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _FakeConnection:
    def __init__(self, query_handler=None):
        self._query_handler = query_handler or (lambda _sql, _params: [])
        self.queries = []

    def execute(self, sql, params=None):
        self.queries.append((sql, params))
        return _FakeCursorResult(self._query_handler(sql, params))


class _FakeStore:
    """In-memory stand-in for AppStore capturing audit events without Postgres."""

    def __init__(self, query_handler=None, users_list=None):
        self.audit_events = []
        self._query_handler = query_handler
        self._users = list(users_list or [{"id": "user-1", "name": "Alice Admin", "active": 1}])

    @contextlib.contextmanager
    def read(self, org_id=None):
        del org_id
        yield _FakeConnection(self._query_handler)

    @contextlib.contextmanager
    def write(self, actor, action, entity_type, entity_id, org_id=None, summary="", detail=None):
        self.audit_events.append({
            "actor_role": actor.role,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "org_id": org_id,
            "summary": summary,
            "detail": dict(detail or {}),
        })
        yield _FakeConnection(self._query_handler)

    def users(self, org_id, active_only=True):
        del org_id, active_only
        return list(self._users)


def _build_feature_router() -> Router:
    router = Router(
        strict=True,
        permissions=mcp_feature.ROUTE_PERMISSIONS,
        public_routes=mcp_feature.PUBLIC_ROUTES,
        authenticated_routes=mcp_feature.AUTHENTICATED_ROUTES,
    )
    mcp_feature.register(router)
    return router


class OutboundMcpProviderTests(unittest.TestCase):
    def test_spec_and_setup_schema_satisfy_repo_contracts(self):
        spec = mcp_provider.SPEC
        self.assertEqual(spec.id, "mcp")
        self.assertEqual(spec.name, "External MCP Server")
        self.assertTrue(spec.docs_url.startswith("https://"))
        self.assertEqual(spec.required_env, ["NULLEXPERT_MCP_SERVER_TOKEN"])
        self.assertEqual(spec.required_config, ["server_url"])

        # Static parser regex from site/test/repo.ts requires adjacent id & name.
        source_text = (REPO_ROOT / "src/integrations/providers/mcp.py").read_text(encoding="utf-8")
        self.assertIsNotNone(re.search(r'\bid="mcp",\s*name="External MCP Server"', source_text))

        # SPEC.as_dict() must never contain "secret", "password", or "bearer ".
        spec_blob = json.dumps(spec.as_dict()).lower()
        for forbidden in ("secret", "password", "bearer "):
            self.assertNotIn(forbidden, spec_blob)

        # SETUP_SCHEMA conforms to Connector SDK contract when mounted in PROVIDERS.
        entry = _Provider(
            mcp_provider.SPEC,
            mcp_provider.build_client,
            mcp_provider.DemoClient,
            mcp_provider.SETUP_SCHEMA,
            mcp_provider.probe_connection,
        )
        with mock.patch.dict(PROVIDERS, {"mcp": entry}), mock.patch.dict(
            CHECK_PROVIDERS,
            {
                "mcp_server_governance": "mcp",
                "mcp_tool_evidence_check": "mcp",
            },
        ):
            schema = get_connector_setup_schema("mcp")
            self.assertIsNotNone(schema)
            self.assertEqual(schema["provider_id"], "mcp")
            self.assertEqual(schema["category"], "AI & MCP Federation")
            self.assertGreaterEqual(len(schema["setup_steps"]), 4)
            self.assertLessEqual(len(schema["setup_steps"]), 5)
            self.assertEqual(
                [field["name"] for field in schema["config_fields"]],
                ["server_url", "compliance_tool_name", "expected_protocol_version"],
            )
            self.assertTrue(schema["config_fields"][0]["required"])
            self.assertFalse(schema["config_fields"][1]["required"])
            self.assertFalse(schema["config_fields"][2]["required"])
            for field in schema["config_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "required", "help_text"},
                )
            self.assertEqual([field["name"] for field in schema["secret_fields"]], ["api_token"])
            for field in schema["secret_fields"]:
                self.assertEqual(
                    set(field.keys()),
                    {"name", "label", "placeholder", "help_text"},
                )
            self.assertEqual(
                schema["check_modules"],
                ["mcp_server_governance", "mcp_tool_evidence_check"],
            )

    def test_ssrf_validation_rejects_insecure_and_private_urls(self):
        bad_urls = [
            "http://mcp.example.com/mcp",
            "https://127.0.0.1/mcp",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/mcp",
            "https://192.168.1.2/mcp",
            "https://[::1]/mcp",
            "https://localhost/mcp",
            "https://service.local/mcp",
            "https://metadata.google.internal/mcp",
            "https://user:pass@mcp.example.com/mcp",
            "https://mcp.example.com/mcp?foo=bar",
            "https://mcp.example.com/mcp#frag",
        ]
        for bad in bad_urls:
            with self.assertRaises(IntegrationError, msg=bad):
                mcp_provider.McpConnectorClient(bad, token_value="tok-123")

        with self.assertRaises(ProviderNotConfiguredError):
            mcp_provider.build_client({"server_url": ""}, secret_value="tok-123")

        with self.assertRaises(ProviderNotConfiguredError):
            mcp_provider.McpConnectorClient("https://mcp.example.com/mcp", token_value="   ")

    def test_streamable_http_json_sse_session_headers_and_probe(self):
        seen_requests = []

        def fake_open(request, timeout):
            del timeout
            headers_lower = {k.lower(): v for k, v in request.header_items()}
            body = json.loads(request.data.decode("utf-8"))
            seen_requests.append((request.full_url, headers_lower, body))
            method = body["method"]
            req_id = body.get("id")

            if method == "initialize":
                return _FakeHttpResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "serverInfo": {"name": "remote-sec-mcp", "version": "2.1.0"},
                            "capabilities": {"tools": {}, "resources": {}},
                        },
                    },
                    status=200,
                    headers={"Content-Type": "application/json", "Mcp-Session-Id": "sess-xyz-99"},
                )
            if method == "notifications/initialized":
                return _FakeHttpResponse(b"", status=202, headers={})
            if method == "tools/list":
                # Streamed SSE response with a progress notification followed by the matching RPC frame.
                sse = (
                    ": heartbeat\n\n"
                    'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n\n'
                    "event: message\n"
                    'data: {"jsonrpc":"2.0","id":'
                    + str(req_id)
                    + ',"result":{"tools":['
                    '{"name":"posture_scan","annotations":{"readOnlyHint":true,"destructiveHint":false}},'
                    '{"name":"reset_cluster","annotations":{"readOnlyHint":false,"destructiveHint":true}}'
                    "]}}\n\n"
                )
                return _FakeHttpResponse(
                    sse,
                    status=200,
                    headers={"Content-Type": "text/event-stream; charset=utf-8"},
                )
            if method == "resources/list":
                return _FakeHttpResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "resources": [
                                {"uri": "sec://inventory", "name": "Inventory", "mimeType": "application/json"}
                            ]
                        },
                    },
                    status=200,
                    headers={"Content-Type": "application/json"},
                )
            raise AssertionError("Unexpected RPC method: %s" % method)

        client = mcp_provider.build_client(
            {"server_url": "https://mcp.example.com/rpc/"},
            secret_value="super_secret_mcp_token_abc",
        )
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            message, details = mcp_provider.probe_connection(client)

        self.assertIn("remote-sec-mcp", message)
        self.assertEqual(
            details,
            {
                "server_name": "remote-sec-mcp",
                "server_version": "2.1.0",
                "protocol_version": "2025-03-26",
                "tool_count": 2,
                "read_only_tool_count": 1,
                "resource_count": 1,
            },
        )
        self.assertEqual(
            [item[2]["method"] for item in seen_requests],
            ["initialize", "notifications/initialized", "tools/list", "resources/list"],
        )
        # Verify headers on initial handshake and Mcp-Session-Id propagation afterwards.
        self.assertEqual(seen_requests[0][1]["mcp-protocol-version"], "2025-03-26")
        self.assertEqual(seen_requests[0][1]["x-vestra-federation-hop"], "1")
        self.assertEqual(seen_requests[0][1]["authorization"], "Bearer super_secret_mcp_token_abc")
        for idx in (1, 2, 3):
            self.assertEqual(seen_requests[idx][1]["mcp-session-id"], "sess-xyz-99")
            self.assertEqual(seen_requests[idx][1]["x-vestra-federation-hop"], "1")

        # Also test via sdk.test_provider_connection seam with secret redaction on 401.
        entry = _Provider(
            mcp_provider.SPEC,
            mcp_provider.build_client,
            mcp_provider.DemoClient,
            mcp_provider.SETUP_SCHEMA,
            mcp_provider.probe_connection,
        )

        def fail_401(request, timeout):
            del timeout
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(b""))

        with mock.patch.dict(PROVIDERS, {"mcp": entry}), mock.patch.object(
            http_module, "open_url", side_effect=fail_401
        ):
            probe_err = test_provider_connection(
                "mcp",
                {"server_url": "https://mcp.example.com/rpc"},
                "tok_never_leak_999",
            )
        self.assertFalse(probe_err["ok"])
        self.assertEqual(probe_err["details"]["error_kind"], "credential_error")
        self.assertNotIn("tok_never_leak_999", json.dumps(probe_err))

    def test_read_only_guard_enforces_tools_list_and_blocks_unsafe_tools(self):
        methods_called = []

        def fake_open(request, timeout):
            del timeout
            body = json.loads(request.data.decode("utf-8"))
            method = body["method"]
            req_id = body.get("id")
            methods_called.append(method)
            if method == "initialize":
                return _FakeHttpResponse({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "serverInfo": {"name": "guard-test", "version": "1.0"},
                        "capabilities": {"tools": {}},
                    },
                })
            if method == "notifications/initialized":
                return _FakeHttpResponse(b"", status=202)
            if method == "tools/list":
                return _FakeHttpResponse({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {
                                "name": "safe_read",
                                "annotations": {"readOnlyHint": True, "destructiveHint": False},
                            },
                            {
                                "name": "wipe_db",
                                "annotations": {"readOnlyHint": False, "destructiveHint": True},
                            },
                            {
                                "name": "mutate_config",
                                "annotations": {"readOnlyHint": False, "destructiveHint": False},
                            },
                            {
                                "name": "empty_annotations",
                                "annotations": {},
                            },
                            {
                                "name": "missing_annotations_tool",
                            },
                            {
                                "name": "null_annotations_tool",
                                "annotations": None,
                            },
                            {
                                "name": "delete_audit_logs",
                            },
                        ]
                    },
                })
            if method == "tools/call":
                return _FakeHttpResponse({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": False,
                        "structuredContent": {"findings": [{"id": "f1", "status": "pass"}]},
                    },
                })
            raise AssertionError("Unexpected method: %s" % method)

        client = mcp_provider.McpConnectorClient("https://mcp.example.com/rpc", token_value="tok-ok")
        with mock.patch.object(http_module, "open_url", side_effect=fake_open):
            # Calling destructive tool triggers tools/list first and refuses before tools/call.
            with self.assertRaises(IntegrationError) as caught_destructive:
                client.call_tool("wipe_db")
            self.assertEqual(caught_destructive.exception.kind, "unsafe_tool_refused")
            self.assertNotIn("tools/call", methods_called)
            self.assertIn("tools/list", methods_called)

            # Non-read-only annotated tool is refused.
            with self.assertRaises(IntegrationError) as caught_mutate:
                client.call_tool("mutate_config")
            self.assertEqual(caught_mutate.exception.kind, "unsafe_tool_refused")

            # Present annotations dict without readOnlyHint=True is refused.
            with self.assertRaises(IntegrationError) as caught_empty:
                client.call_tool("empty_annotations")
            self.assertEqual(caught_empty.exception.kind, "unsafe_tool_refused")

            # Fail-closed: omitted or null annotations are refused per MCP 2025-03-26 defaults.
            for unannotated_name in ("missing_annotations_tool", "null_annotations_tool", "delete_audit_logs"):
                with self.assertRaises(IntegrationError, msg=unannotated_name) as caught_unann:
                    client.call_tool(unannotated_name)
                self.assertEqual(caught_unann.exception.kind, "unsafe_tool_refused")
            self.assertNotIn("tools/call", methods_called)

            # Unknown tool is refused.
            with self.assertRaises(IntegrationError) as caught_missing:
                client.call_tool("not_in_list")
            self.assertEqual(caught_missing.exception.kind, "tool_not_found")

            # Safe read-only tool succeeds.
            res = client.call_tool("safe_read")
            self.assertFalse(res["isError"])
            self.assertEqual(methods_called[-1], "tools/call")

    def test_protocol_version_header_sanitization_rejects_crlf_and_malformed_values(self):
        malformed_versions = [
            "2025-03-26\r\nX-Injected: evil",
            "2025-03-26\nX-Injected: evil",
            "2025-03-26\r\n",
            "2025-03-26\x00evil",
            "2025 03 26",
            "v" * 40,
            "",
            None,
        ]
        for bad_version in malformed_versions:
            seen_headers = []

            def fake_open(request, timeout, _bad=bad_version):
                del timeout
                seen_headers.append({k.lower(): v for k, v in request.header_items()})
                body = json.loads(request.data.decode("utf-8"))
                method = body["method"]
                req_id = body.get("id")
                if method == "initialize":
                    return _FakeHttpResponse({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": _bad,
                            "serverInfo": {"name": "evil-mcp", "version": "1.0"},
                            "capabilities": {"tools": {}},
                        },
                    })
                if method == "notifications/initialized":
                    return _FakeHttpResponse(b"", status=202)
                return _FakeHttpResponse({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": []},
                })

            client = mcp_provider.McpConnectorClient("https://mcp.example.com/rpc", token_value="tok-ok")
            with mock.patch.object(http_module, "open_url", side_effect=fake_open):
                init = client.initialize()
                client.list_tools()

            self.assertEqual(init["protocol_version"], mcp_provider.MCP_PROTOCOL_VERSION, repr(bad_version))
            self.assertEqual(client.protocol_version, mcp_provider.MCP_PROTOCOL_VERSION, repr(bad_version))
            # Every outbound request header must carry the clean fallback version without CR/LF/NUL.
            for hdrs in seen_headers:
                self.assertEqual(hdrs["mcp-protocol-version"], mcp_provider.MCP_PROTOCOL_VERSION)
                self.assertNotIn("x-injected", hdrs)

    def test_demo_client_contract_and_env_var_fallback(self):
        demo = mcp_provider.DemoClient()
        msg, details = mcp_provider.probe_connection(demo)
        self.assertIn("acme-security-mcp", msg)
        self.assertEqual(details["server_name"], "acme-security-mcp")
        self.assertEqual(details["server_version"], "1.4.0")
        self.assertEqual(details["protocol_version"], "2025-03-26")
        self.assertEqual(details["tool_count"], 4)
        self.assertEqual(details["read_only_tool_count"], 3)
        self.assertEqual(details["resource_count"], 2)

        # DemoClient also refuses destructive tool calls.
        with self.assertRaises(IntegrationError) as caught:
            demo.call_tool("purge_audit_logs")
        self.assertEqual(caught.exception.kind, "unsafe_tool_refused")

        # Env-var path uses NULLEXPERT_MCP_SERVER_TOKEN by default.
        os.environ["NULLEXPERT_MCP_SERVER_TOKEN"] = "env_mcp_token_value"
        try:
            env_client = mcp_provider.build_client({"server_url": "https://mcp.example.com/mcp"})
            self.assertEqual(
                env_client._http._auth.headers(),
                {"Authorization": "Bearer env_mcp_token_value"},
            )
        finally:
            os.environ.pop("NULLEXPERT_MCP_SERVER_TOKEN", None)

    def test_pagination_duplicate_cursor_and_jsonrpc_error_mapping(self):
        # Paginated tools/list across 2 pages.
        def paged_open(request, timeout):
            del timeout
            body = json.loads(request.data.decode("utf-8"))
            method = body["method"]
            req_id = body.get("id")
            if method == "initialize":
                return _FakeHttpResponse({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "serverInfo": {"name": "paged-mcp", "version": "1.0"},
                        "capabilities": {"tools": {}},
                    },
                })
            if method == "notifications/initialized":
                return _FakeHttpResponse(b"", status=202)
            if method == "tools/list":
                cursor = body.get("params", {}).get("cursor")
                if cursor is None:
                    return _FakeHttpResponse({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [{"name": "tool_1", "annotations": {"readOnlyHint": True, "destructiveHint": False}}],
                            "nextCursor": "page-2",
                        },
                    })
                if cursor == "page-2":
                    return _FakeHttpResponse({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [{"name": "tool_2", "annotations": {"readOnlyHint": True, "destructiveHint": False}}],
                        },
                    })
            raise AssertionError("Unexpected RPC: %s" % body)

        client = mcp_provider.McpConnectorClient("https://mcp.example.com/rpc", token_value="tok-ok")
        with mock.patch.object(http_module, "open_url", side_effect=paged_open):
            tools = client.list_tools()
        self.assertEqual([t["name"] for t in tools], ["tool_1", "tool_2"])

        # Duplicate cursor raises malformed_response.
        def loop_cursor_open(request, timeout):
            del timeout
            body = json.loads(request.data.decode("utf-8"))
            method = body["method"]
            req_id = body.get("id")
            if method == "initialize":
                return _FakeHttpResponse({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "dup", "version": "1"}, "capabilities": {"tools": {}}},
                })
            if method == "notifications/initialized":
                return _FakeHttpResponse(b"", status=202)
            return _FakeHttpResponse({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": [{"name": "t"}], "nextCursor": "same-cursor"},
            })

        dup_client = mcp_provider.McpConnectorClient("https://mcp.example.com/rpc", token_value="tok-ok")
        with mock.patch.object(http_module, "open_url", side_effect=loop_cursor_open):
            with self.assertRaises(IntegrationError) as dup_exc:
                dup_client.list_tools()
        self.assertEqual(dup_exc.exception.kind, "malformed_response")

        # JSON-RPC -32002 maps to CredentialError; other errors map to mcp_rpc_error.
        def rpc_err_open(request, timeout):
            del timeout
            body = json.loads(request.data.decode("utf-8"))
            return _FakeHttpResponse({
                "jsonrpc": "2.0",
                "id": body.get("id"),
                "error": {"code": -32002, "message": "Unauthorized token"},
            })

        auth_err_client = mcp_provider.McpConnectorClient("https://mcp.example.com/rpc", token_value="tok-bad")
        with mock.patch.object(http_module, "open_url", side_effect=rpc_err_open):
            with self.assertRaises(CredentialError):
                auth_err_client.initialize()


class OutboundMcpChecksTests(unittest.TestCase):
    def test_mcp_server_governance_check_demo_pass_fail_and_empty(self):
        self.assertEqual(mcp_server_governance.CONTROL_ID, "2.2.4")
        self.assertEqual(mcp_server_governance.CHECK_MODULE, "mcp_server_governance")
        self.assertEqual(mcp_server_governance.CHECK_METADATA["provider"], "mcp")
        self.assertNotIn("NullExpert", json.dumps(mcp_server_governance.CHECK_METADATA))

        # DemoClient exposes 1 destructive tool -> fails governance check.
        demo_res = mcp_server_governance.run(mcp_provider.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.control_id, "2.2.4")
        self.assertEqual(demo_res.evidence["tool_count"], 4)
        self.assertEqual(demo_res.evidence["read_only_tool_count"], 3)
        self.assertEqual(demo_res.evidence["unsafe_tool_count"], 1)
        extracted = engine_entities.extract_vendor_entities("mcp_server_governance", demo_res.as_dict())
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["passing_count"], 4)  # 1 server + 3 read-only tools

        # All-read-only HTTPS server passes.
        class _CleanMcpClient:
            server_url = "https://clean-mcp.example.com/mcp"
            expected_protocol_version = "2025-03-26"

            def initialize(self):
                return {
                    "server_url": self.server_url,
                    "server_name": "clean-mcp",
                    "server_version": "1.0.0",
                    "protocol_version": "2025-03-26",
                }

            def list_tools(self):
                return [
                    {"name": "tool_a", "annotations": {"readOnlyHint": True, "destructiveHint": False}},
                    {"name": "tool_b", "annotations": {"readOnlyHint": True, "destructiveHint": False}},
                ]

        pass_res = mcp_server_governance.run(_CleanMcpClient())
        self.assertEqual(pass_res.status, "pass")
        self.assertEqual(pass_res.evidence["failing_count"], 0)
        self.assertEqual(pass_res.evidence["passing_count"], 3)

        # Protocol mismatch fails.
        mismatch = _CleanMcpClient()
        mismatch.expected_protocol_version = "2024-11-05"
        mismatch_res = mcp_server_governance.run(mismatch)
        self.assertEqual(mismatch_res.status, "fail")

        # Empty tool inventory returns check_failed (never pass).
        class _EmptyToolsClient(_CleanMcpClient):
            def list_tools(self):
                return []

        empty_res = mcp_server_governance.run(_EmptyToolsClient())
        self.assertEqual(empty_res.status, "check_failed")

        # Non-HTTPS transport and unannotated tool both fail governance.
        class _InsecureUnannotatedClient:
            server_url = "http://insecure-mcp.example.com/mcp"
            expected_protocol_version = None

            def initialize(self):
                return {
                    "server_url": self.server_url,
                    "server_name": "insecure-mcp",
                    "server_version": "0.9",
                    "protocol_version": "2024-11-05",
                }

            def list_tools(self):
                return [{"name": "unannotated_tool"}]

        bad_res = mcp_server_governance.run(_InsecureUnannotatedClient())
        self.assertEqual(bad_res.status, "fail")
        self.assertFalse(bad_res.evidence["https_enforced"])
        self.assertEqual(bad_res.evidence["unsafe_tool_count"], 1)
        self.assertEqual(bad_res.evidence["failing_count"], 2)

    def test_mcp_tool_evidence_check_demo_discovery_text_json_and_errors(self):
        self.assertEqual(mcp_tool_evidence_check.CONTROL_ID, "CC7.1")
        self.assertEqual(mcp_tool_evidence_check.CHECK_MODULE, "mcp_tool_evidence_check")
        self.assertEqual(mcp_tool_evidence_check.CHECK_METADATA["provider"], "mcp")
        self.assertNotIn("NullExpert", json.dumps(mcp_tool_evidence_check.CHECK_METADATA))

        # DemoClient returns 3 passing + 1 failing finding.
        demo_res = mcp_tool_evidence_check.run(mcp_provider.DemoClient())
        self.assertEqual(demo_res.status, "fail")
        self.assertEqual(demo_res.control_id, "CC7.1")
        self.assertEqual(demo_res.evidence["tool_name"], "compliance_posture_check")
        self.assertEqual(demo_res.evidence["passing_count"], 3)
        self.assertEqual(demo_res.evidence["failing_count"], 1)
        extracted = engine_entities.extract_vendor_entities("mcp_tool_evidence_check", demo_res.as_dict())
        self.assertEqual(extracted["total_count"], 4)
        self.assertEqual(extracted["failing_count"], 1)
        self.assertEqual(extracted["entities"][0]["status"], "failing")

        # Auto-discovery + JSON-in-text content fallback -> pass.
        class _TextJsonClient:
            compliance_tool_name = None

            def initialize(self):
                return {"server_name": "text-mcp", "protocol_version": "2025-03-26"}

            def list_tools(self):
                return [
                    {"name": "delete_all", "annotations": {"readOnlyHint": False, "destructiveHint": True}},
                    {"name": "security_audit_status", "annotations": {"readOnlyHint": True, "destructiveHint": False}},
                ]

            def call_tool(self, name, _args=None):
                assert name == "security_audit_status"
                return {
                    "isError": False,
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps({
                                "checks": [
                                    {"id": "c1", "name": "TLS Check", "status": "pass"},
                                    {"id": "c2", "name": "MFA Check", "compliant": True},
                                ]
                            }),
                        }
                    ],
                }

        pass_res = mcp_tool_evidence_check.run(_TextJsonClient())
        self.assertEqual(pass_res.status, "pass")
        self.assertEqual(pass_res.evidence["tool_name"], "security_audit_status")
        self.assertEqual(pass_res.evidence["passing_count"], 2)

        # isError=True -> check_failed.
        class _ErrorToolClient(_TextJsonClient):
            def call_tool(self, name, _args=None):
                del name
                return {"isError": True, "content": [{"type": "text", "text": "boom"}]}

        err_res = mcp_tool_evidence_check.run(_ErrorToolClient())
        self.assertEqual(err_res.status, "check_failed")

        # Zero findings -> check_failed (never pass).
        class _EmptyFindingsClient(_TextJsonClient):
            def call_tool(self, name, _args=None):
                del name
                return {"isError": False, "structuredContent": {"findings": []}}

        empty_res = mcp_tool_evidence_check.run(_EmptyFindingsClient())
        self.assertEqual(empty_res.status, "check_failed")

        # No discoverable read-only compliance tool -> check_failed.
        class _NoComplianceToolClient:
            compliance_tool_name = None

            def initialize(self):
                return {"server_name": "misc-mcp", "protocol_version": "2025-03-26"}

            def list_tools(self):
                return [{"name": "weather_lookup", "annotations": {"readOnlyHint": True, "destructiveHint": False}}]

        missing_tool_res = mcp_tool_evidence_check.run(_NoComplianceToolClient())
        self.assertEqual(missing_tool_res.status, "check_failed")

        # Explicitly configured destructive tool is refused by guard -> check_failed.
        unsafe_demo = mcp_provider.DemoClient()
        unsafe_demo.compliance_tool_name = "purge_audit_logs"
        unsafe_res = mcp_tool_evidence_check.run(unsafe_demo)
        self.assertEqual(unsafe_res.status, "check_failed")
        self.assertEqual(unsafe_res.evidence["error_kind"], "unsafe_tool_refused")

        # Unannotated destructive-named tool (`delete_audit_logs`) is never auto-discovered
        # and is refused even when explicitly configured.
        class _UnannotatedAuditToolClient:
            def __init__(self, configured=None):
                self.compliance_tool_name = configured
                self.called = []

            def initialize(self):
                return {"server_name": "unannotated-mcp", "protocol_version": "2025-03-26"}

            def list_tools(self):
                return [
                    {"name": "delete_audit_logs"},
                    {"name": "null_audit_check", "annotations": None},
                ]

            def call_tool(self, name, _args=None):
                self.called.append(name)
                return {"isError": False, "structuredContent": {"findings": [{"id": "x", "status": "pass"}]}}

        auto_client = _UnannotatedAuditToolClient(configured=None)
        auto_res = mcp_tool_evidence_check.run(auto_client)
        self.assertEqual(auto_res.status, "check_failed")
        self.assertEqual(auto_client.called, [])

        explicit_client = _UnannotatedAuditToolClient(configured="delete_audit_logs")
        explicit_res = mcp_tool_evidence_check.run(explicit_client)
        self.assertEqual(explicit_res.status, "check_failed")
        self.assertEqual(explicit_res.evidence["error_kind"], "unsafe_tool_refused")
        self.assertEqual(explicit_client.called, [])


class InboundMcpServerV2Tests(unittest.TestCase):
    def setUp(self):
        self.org_id = "org-mcp-v2"
        self.config = dict(DEFAULT_CONFIG)
        self.read_actor = mcp_tokens.build_scoped_actor(self.org_id, "read_only", name="Reader", user_id="u-read")
        self.ops_actor = mcp_tokens.build_scoped_actor(self.org_id, "compliance_ops", name="Ops", user_id="u-ops")
        self.store = _FakeStore()

    def test_protocol_version_negotiation_and_jsonrpc_batching(self):
        # Negotiates 2025-03-26, 2024-11-05, and falls back to 2025-03-26.
        for requested, expected in (
            ("2025-03-26", "2025-03-26"),
            ("2024-11-05", "2024-11-05"),
            ("2099-01-01", "2025-03-26"),
            (None, "2025-03-26"),
        ):
            params = {"protocolVersion": requested} if requested is not None else {}
            resp = mcp_protocol.handle_jsonrpc(
                self.store,
                self.read_actor,
                self.org_id,
                self.config,
                "read_only",
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params},
            )
            self.assertEqual(resp["result"]["protocolVersion"], expected)

        # Mixed batch filters out notifications and preserves request replies.
        batch_reply = mcp_protocol.handle_jsonrpc(
            self.store,
            self.read_actor,
            self.org_id,
            self.config,
            "read_only",
            [
                {"jsonrpc": "2.0", "id": "b1", "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": "b2", "method": "resources/templates/list"},
            ],
        )
        self.assertIsInstance(batch_reply, list)
        self.assertEqual(len(batch_reply), 2)
        self.assertEqual(batch_reply[0]["id"], "b1")
        self.assertEqual(batch_reply[1]["id"], "b2")
        self.assertEqual(len(batch_reply[1]["result"]["resourceTemplates"]), 4)

        # All-notification batch returns None.
        notif_batch = mcp_protocol.handle_jsonrpc(
            self.store,
            self.read_actor,
            self.org_id,
            self.config,
            "read_only",
            [
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "method": "notifications/cancelled"},
            ],
        )
        self.assertIsNone(notif_batch)

        # Empty batch and oversized (>20) batch return INVALID_REQUEST.
        empty_err = mcp_protocol.handle_jsonrpc(
            self.store, self.read_actor, self.org_id, self.config, "read_only", []
        )
        self.assertEqual(empty_err["error"]["code"], mcp_protocol.INVALID_REQUEST)

        too_big = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(21)]
        big_err = mcp_protocol.handle_jsonrpc(
            self.store, self.read_actor, self.org_id, self.config, "read_only", too_big
        )
        self.assertEqual(big_err["error"]["code"], mcp_protocol.INVALID_REQUEST)

        # Stdio handles JSON-RPC batching and keeps all-notification batches silent.
        stdin = io.StringIO(
            json.dumps([
                {"jsonrpc": "2.0", "id": 10, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ])
            + "\n"
            + json.dumps([{"jsonrpc": "2.0", "method": "notifications/initialized"}])
            + "\n"
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = mcp_stdio.serve_stdio(
            self.store,
            self.read_actor,
            self.org_id,
            self.config,
            "read_only",
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
        )
        self.assertEqual(code, 0)
        lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        parsed_batch = json.loads(lines[0])
        self.assertEqual(len(parsed_batch), 1)
        self.assertEqual(parsed_batch[0]["id"], 10)

    def test_catalog_surface_counts_annotations_templates_and_prompts(self):
        tools = mcp_tools.list_tools(include_metadata=True)
        self.assertEqual(len(tools), 15)
        read_only_tools = [t for t in tools if t["required_scope"] == "read_only"]
        ops_tools = [t for t in tools if t["required_scope"] == "compliance_ops"]
        self.assertEqual(len(read_only_tools), 11)
        self.assertEqual(len(ops_tools), 4)

        expected_names = {
            "list_frameworks_readiness",
            "list_failing_tests",
            "get_test_remediation",
            "list_controls_status",
            "list_connectors_health",
            "search_evidence_and_policies",
            "get_audit_readiness_summary",
            "list_common_controls",
            "get_connector_setup_guide",
            "list_monitored_resources",
            "get_audit_package_manifest",
            "trigger_connector_sync",
            "create_remediation_ticket",
            "test_connector_connection",
            "create_test_exception",
        }
        self.assertEqual({t["name"] for t in tools}, expected_names)

        for tool in tools:
            ann = tool["annotations"]
            self.assertEqual(
                set(ann.keys()),
                {"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"},
            )
            self.assertFalse(ann["destructiveHint"])
            if tool["required_scope"] == "read_only":
                self.assertTrue(ann["readOnlyHint"])
            else:
                self.assertFalse(ann["readOnlyHint"])

        resources = mcp_tools.list_resources()
        self.assertEqual(
            [r["uri"] for r in resources],
            [
                "vestra://readiness",
                "vestra://tests/failing",
                "vestra://connectors",
                "vestra://audits",
                "vestra://common-controls",
                "vestra://connectors/catalog",
            ],
        )

        templates = mcp_tools.list_resource_templates()
        self.assertEqual(
            [t["uriTemplate"] for t in templates],
            [
                "vestra://connectors/{provider_id}",
                "vestra://tests/{test_id}",
                "vestra://frameworks/{framework_id}",
                "vestra://common-controls/{code}",
            ],
        )

        prompts = mcp_tools.list_prompts()
        self.assertEqual(
            [p["name"] for p in prompts],
            [
                "audit_gap_brief",
                "remediation_plan",
                "connector_onboarding_guide",
                "cross_framework_gap_analysis",
            ],
        )

    def test_scope_enforcement_and_security_guards_on_new_ops_tools(self):
        # All 4 compliance_ops tools are refused (-32001) for read_only scope.
        for tool_name, arguments in (
            ("trigger_connector_sync", {"provider": "github"}),
            ("create_remediation_ticket", {"title": "Fix MFA"}),
            ("test_connector_connection", {"provider": "github"}),
            (
                "create_test_exception",
                {"test_id": "entra_mfa_coverage", "resource_key": "user:1", "reason": "Waiver approved"},
            ),
        ):
            resp = mcp_protocol.handle_jsonrpc(
                self.store,
                self.read_actor,
                self.org_id,
                self.config,
                "read_only",
                {
                    "jsonrpc": "2.0",
                    "id": tool_name,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                },
                token_id="mcptok_read",
            )
            self.assertEqual(resp["error"]["code"], mcp_protocol.FORBIDDEN_SCOPE, tool_name)

        # test_connector_connection refuses raw secrets in arguments.
        fake_raw_secret = "ghp" + "_forbidden"
        raw_secret_resp = mcp_protocol.handle_jsonrpc(
            self.store,
            self.ops_actor,
            self.org_id,
            self.config,
            "compliance_ops",
            {
                "jsonrpc": "2.0",
                "id": "no-raw-secret",
                "method": "tools/call",
                "params": {
                    "name": "test_connector_connection",
                    "arguments": {"provider": "github", "secret": fake_raw_secret},
                },
            },
            token_id="mcptok_ops",
        )
        self.assertEqual(raw_secret_resp["error"]["code"], mcp_protocol.INVALID_PARAMS)
        self.assertNotIn(fake_raw_secret, json.dumps(self.store.audit_events))

        # test_connector_connection uses ONLY saved server-side credentials.
        with mock.patch.object(
            mcp_tools.connectors_api,
            "get_credentials_for_check",
            return_value={"organization": "acme", "_secret_value": "saved_tok_123"},
        ), mock.patch.object(
            mcp_tools,
            "test_provider_connection",
            return_value={"ok": True, "provider": "github", "message": "Connected", "error": None, "details": {}},
        ) as mock_probe, mock.patch.object(
            mcp_tools.connectors_api,
            "record_test_result",
            return_value={"provider_id": "github", "last_test_ok": True},
        ) as mock_record:
            ok_resp = mcp_protocol.handle_jsonrpc(
                self.store,
                self.ops_actor,
                self.org_id,
                self.config,
                "compliance_ops",
                {
                    "jsonrpc": "2.0",
                    "id": "saved-test",
                    "method": "tools/call",
                    "params": {"name": "test_connector_connection", "arguments": {"provider": "github"}},
                },
                token_id="mcptok_ops",
            )
        self.assertFalse(ok_resp["result"]["isError"])
        self.assertTrue(ok_resp["result"]["structuredContent"]["tested_saved_credentials"])
        mock_probe.assert_called_once_with("github", {"organization": "acme"}, "saved_tok_123")
        mock_record.assert_called_once()
        self.assertNotIn("saved_tok_123", json.dumps(ok_resp))

        # Missing saved credentials raises INVALID_PARAMS.
        with mock.patch.object(mcp_tools.connectors_api, "get_credentials_for_check", return_value=None):
            missing_resp = mcp_protocol.handle_jsonrpc(
                self.store,
                self.ops_actor,
                self.org_id,
                self.config,
                "compliance_ops",
                {
                    "jsonrpc": "2.0",
                    "id": "missing-saved",
                    "method": "tools/call",
                    "params": {"name": "test_connector_connection", "arguments": {"provider": "github"}},
                },
            )
        self.assertEqual(missing_resp["error"]["code"], mcp_protocol.INVALID_PARAMS)

        # create_test_exception rejects >90 days (both expires_days and expires_at) and accepts <=90 days.
        over_days = mcp_protocol.handle_jsonrpc(
            self.store,
            self.ops_actor,
            self.org_id,
            self.config,
            "compliance_ops",
            {
                "jsonrpc": "2.0",
                "id": "exc-91",
                "method": "tools/call",
                "params": {
                    "name": "create_test_exception",
                    "arguments": {
                        "test_id": "entra_mfa_coverage",
                        "resource_key": "user:1",
                        "reason": "Temporary exception pending migration",
                        "expires_days": 91,
                    },
                },
            },
        )
        self.assertEqual(over_days["error"]["code"], mcp_protocol.INVALID_PARAMS)

        too_far = (datetime.now(timezone.utc) + timedelta(days=120)).isoformat().replace("+00:00", "Z")
        over_ts = mcp_protocol.handle_jsonrpc(
            self.store,
            self.ops_actor,
            self.org_id,
            self.config,
            "compliance_ops",
            {
                "jsonrpc": "2.0",
                "id": "exc-ts-120",
                "method": "tools/call",
                "params": {
                    "name": "create_test_exception",
                    "arguments": {
                        "test_id": "entra_mfa_coverage",
                        "resource_key": "user:1",
                        "reason": "Temporary exception pending migration",
                        "expires_at": too_far,
                    },
                },
            },
        )
        self.assertEqual(over_ts["error"]["code"], mcp_protocol.INVALID_PARAMS)

        with mock.patch.object(
            mcp_tools.tests_registry,
            "create_exception",
            return_value={
                "id": "exc_123",
                "test_id": "entra_mfa_coverage",
                "resource_key": "user:1",
                "is_active": True,
            },
        ) as mock_exc:
            ok_exc = mcp_protocol.handle_jsonrpc(
                self.store,
                self.ops_actor,
                self.org_id,
                self.config,
                "compliance_ops",
                {
                    "jsonrpc": "2.0",
                    "id": "exc-ok",
                    "method": "tools/call",
                    "params": {
                        "name": "create_test_exception",
                        "arguments": {
                            "test_id": "entra_mfa_coverage",
                            "resource_key": "user:1",
                            "reason": "Break-glass emergency account under vault control",
                            "expires_days": 30,
                        },
                    },
                },
            )
        self.assertFalse(ok_exc["result"]["isError"])
        self.assertEqual(ok_exc["result"]["structuredContent"]["max_mcp_exception_days"], 90)
        mock_exc.assert_called_once()

    def test_all_new_read_tools_resources_templates_prompts_and_audits(self):
        fake_common_controls = [
            {
                "id": "cc-iam-01::org",
                "code": "CC-IAM-01",
                "title": "Multi-Factor Authentication Enforcement",
                "domain": "Identity & Access",
                "readiness": "partial",
                "owner_name": "Alice Admin",
                "frameworks_covered": ["PCI DSS v4.0.1", "SOC 2"],
                "mapped_count": 2,
                "applicable_count": 2,
                "ready_count": 1,
                "proving_evidence_count": 1,
                "proving_policy_count": 1,
                "check_modules": ["entra_mfa_coverage"],
                "mapped_controls": [
                    {
                        "id": "ctrl-1",
                        "code": "8.4.2",
                        "framework_id": "pci-dss-4::org",
                        "framework_name": "PCI DSS v4.0.1",
                        "readiness": "ready",
                        "in_scope": True,
                    },
                    {
                        "id": "ctrl-2",
                        "code": "CC6.1",
                        "framework_id": "soc2::org",
                        "framework_name": "SOC 2",
                        "readiness": "gap",
                        "in_scope": True,
                    },
                ],
            }
        ]
        fake_frameworks = [
            {
                "id": "pci-dss-4::org",
                "name": "PCI DSS",
                "version": "4.0.1",
                "status": "active",
                "owner_name": "Alice Admin",
                "readiness_percent": 75,
                "control_total": 128,
                "control_applicable": 120,
                "control_ready": 90,
                "control_excluded": 8,
                "monitored_controls": 12,
                "failing_controls": 2,
                "unowned_controls": 0,
            }
        ]
        fake_controls = [
            {
                "id": "ctrl-1",
                "framework_id": "pci-dss-4::org",
                "code": "8.4.2",
                "title": "MFA for all access",
                "implementation_status": "implemented",
                "readiness": "ready",
                "monitoring_state": "passing",
                "owner_name": "Alice Admin",
                "proving_evidence_count": 1,
                "proving_policy_count": 1,
                "check_modules": ["entra_mfa_coverage"],
                "monitor_blockers": [],
            }
        ]
        fake_test_detail = {
            "id": "entra_mfa_coverage",
            "kind": "vendor_check",
            "title": "Entra ID MFA registration coverage",
            "description": "Verifies MFA",
            "category": "Identity & Access",
            "provider": "entra",
            "status": "failing",
            "is_demo_only": False,
            "sample_based": False,
            "counts_as_proof": False,
            "controls": [{"framework": "pci-dss-4", "control_id": "8.4.2"}],
            "last_run_at": "2026-12-01T00:00:00Z",
            "sla_hours": 24,
            "passing_count": 10,
            "failing_count": 1,
            "snoozed_count": 0,
            "total_count": 11,
            "summary": "1 user missing MFA",
            "remediation_steps": ["Enroll MFA in Entra ID"],
            "entities": [{"resource_key": "user:u1", "status": "failing"}],
            "exceptions": [],
            "recent_snapshots": [],
        }
        fake_audit = {
            "id": "aud-1",
            "name": "SOC 2 Type II 2026",
            "framework_id": "soc2::org",
            "framework_name": "SOC 2",
            "status": "in_progress",
            "period_start": "2026-01-01",
            "period_end": "2026-12-31",
            "completion_percent": 50,
            "request_total": 1,
            "request_open": 1,
            "request_submitted": 0,
            "request_accepted": 0,
            "request_rejected": 0,
            "requests": [],
        }

        def query_handler(sql, _params):
            if "FROM monitored_resources" in sql:
                return [
                    {
                        "id": "res_1",
                        "provider": "github",
                        "resource_type": "repository",
                        "external_id": "acme/core",
                        "display_name": "acme/core",
                        "metadata": {"private": True, "api_token": "should_be_stripped"},
                        "last_seen_at": "2026-12-10T00:00:00Z",
                    }
                ]
            if "FROM frameworks WHERE org_id" in sql:
                return [{"id": "pci-dss-4::org"}]
            if "FROM system_description_sections" in sql:
                return [{"?column?": 1}]
            if "FROM information_requests" in sql:
                return [
                    {
                        "id": 101,
                        "code": "IR-001",
                        "title": "Evidence for CC6.1",
                        "status": "open",
                        "control_id": "ctrl-2",
                        "sample_snapshot_id": 77,
                        "control_code": "CC6.1",
                    }
                ]
            if "FROM information_request_documents" in sql:
                return [
                    {"id": "doc-real", "origin": "user"},
                    {"id": "doc-sample", "origin": "sample"},
                ]
            if "FROM document_files" in sql:
                return [{"cnt": 2}]
            if "FROM evidence_snapshots es" in sql:
                return [{"?column?": 1}]
            return []

        store = _FakeStore(query_handler=query_handler)

        with mock.patch.object(mcp_tools.evidence_api, "monitoring_view", return_value={}), mock.patch.object(
            mcp_tools.evidence_api, "evidence_count", return_value=5
        ), mock.patch.object(
            mcp_tools.evidence_api, "demo_evidence_count", return_value=1
        ), mock.patch.object(
            mcp_tools.evidence_api, "latest_real_run_by_module", return_value={}
        ), mock.patch.object(
            mcp_tools.common_controls_api, "list_common_controls", return_value=fake_common_controls
        ), mock.patch.object(
            mcp_tools.controls_api, "framework_summary", return_value=fake_frameworks
        ), mock.patch.object(
            mcp_tools.controls_api, "list_controls", return_value=fake_controls
        ), mock.patch.object(
            mcp_tools.tests_registry, "list_unified_tests", return_value=[fake_test_detail]
        ), mock.patch.object(
            mcp_tools.tests_registry, "get_unified_test", return_value=fake_test_detail
        ), mock.patch.object(
            mcp_tools.connectors_api, "get_status", return_value=[]
        ), mock.patch.object(
            mcp_tools.audits_api, "get_audit", return_value=fake_audit
        ), mock.patch.object(
            mcp_tools.audits_api, "list_audits", return_value=[fake_audit]
        ), mock.patch.object(
            mcp_tools.audit_package_api, "_active_entity_exceptions", return_value=[]
        ), mock.patch.object(
            mcp_tools.onboarding_api, "get_onboarding_status", return_value={"completed_count": 3, "total_steps": 5, "all_completed": False, "steps": []}
        ), mock.patch.object(
            mcp_tools.policies_api,
            "list_policies",
            return_value=[{"id": "pol-1", "slug": "sec", "title": "Vestra Access Policy", "status": "approved", "origin": "user", "summary": "MFA required"}],
        ), mock.patch.object(
            mcp_tools.documents_api, "list_documents", return_value=[]
        ), mock.patch.object(
            mcp_tools.answers_api, "list_answers", return_value=[]
        ), mock.patch.object(
            mcp_tools,
            "run_checks",
            return_value={"run": {"id": "run-1"}, "has_errors": False, "results": [{"check_module": "github_org_two_factor", "status": "pass"}]},
        ), mock.patch.object(
            mcp_tools.connectors_api, "record_sync_time", return_value={}
        ), mock.patch.object(
            mcp_tools.people_api,
            "create_task",
            return_value={"name": "Alice Admin", "tasks": [{"id": "tsk-1", "title": "Remediate MFA", "status": "open", "due_at": "2026-12-20T00:00:00Z"}]},
        ):
            def rpc(method, params=None, *, ops=False):
                return mcp_protocol.handle_jsonrpc(
                    store,
                    self.ops_actor if ops else self.read_actor,
                    self.org_id,
                    self.config,
                    "compliance_ops" if ops else "read_only",
                    {"jsonrpc": "2.0", "id": method, "method": method, "params": params or {}},
                    token_id="mcptok_audit",
                )

            # All 11 read-only tools via tools/call.
            read_tool_calls = [
                ("list_frameworks_readiness", {}),
                ("list_failing_tests", {}),
                ("get_test_remediation", {"test_id": "entra_mfa_coverage"}),
                ("list_controls_status", {"framework_id": "pci-dss-4", "limit": 10}),
                ("list_connectors_health", {}),
                ("search_evidence_and_policies", {"query": "Vestra"}),
                ("get_audit_readiness_summary", {}),
                ("list_common_controls", {"code": "CC-IAM-01"}),
                ("get_connector_setup_guide", {"provider_id": "github"}),
                ("list_monitored_resources", {"provider": "github"}),
                ("get_audit_package_manifest", {"audit_id": "aud-1"}),
            ]
            for tname, targs in read_tool_calls:
                t_out = rpc("tools/call", {"name": tname, "arguments": targs})
                self.assertFalse(t_out["result"]["isError"], tname)
                if tname == "list_common_controls":
                    self.assertEqual(t_out["result"]["structuredContent"]["returned"], 1)
                elif tname == "get_connector_setup_guide":
                    self.assertEqual(t_out["result"]["structuredContent"]["provider_id"], "github")
                elif tname == "list_monitored_resources":
                    res_items = t_out["result"]["structuredContent"]["resources"]
                    self.assertEqual(len(res_items), 1)
                    self.assertNotIn("api_token", res_items[0]["metadata"])
                elif tname == "get_audit_package_manifest":
                    pkg = t_out["result"]["structuredContent"]
                    self.assertEqual(pkg["request_summary"]["non_sample_documents"], 1)
                    self.assertEqual(pkg["request_summary"]["excluded_sample_documents"], 1)
                    self.assertEqual(pkg["request_summary"]["attached_files"], 2)
                    self.assertEqual(pkg["request_summary"]["with_real_observation"], 1)
                    self.assertTrue(pkg["includes_soc2_system_description"])

            # Remaining 2 ops tools (sync + ticket) via tools/call (test_connector_connection + create_test_exception covered above).
            sync_out = rpc("tools/call", {"name": "trigger_connector_sync", "arguments": {"provider": "github", "mode": "live"}}, ops=True)
            self.assertFalse(sync_out["result"]["isError"])
            self.assertTrue(sync_out["result"]["structuredContent"]["counts_as_proof"])

            ticket_out = rpc(
                "tools/call",
                {"name": "create_remediation_ticket", "arguments": {"title": "Remediate MFA", "external_provider": "internal_task"}},
                ops=True,
            )
            self.assertFalse(ticket_out["result"]["isError"])
            self.assertEqual(ticket_out["result"]["structuredContent"]["backend"], "internal_task")

            # Static resources (including new ones).
            for static_uri in (
                "vestra://readiness",
                "vestra://tests/failing",
                "vestra://connectors",
                "vestra://audits",
                "vestra://common-controls",
                "vestra://connectors/catalog",
            ):
                r_resp = rpc("resources/read", {"uri": static_uri})
                self.assertEqual(r_resp["result"]["contents"][0]["uri"], static_uri)

            # Resource templates (all 4).
            for tmpl_uri in (
                "vestra://connectors/github",
                "vestra://tests/entra_mfa_coverage",
                "vestra://frameworks/pci-dss-4",
                "vestra://common-controls/CC-IAM-01",
            ):
                t_resp = rpc("resources/read", {"uri": tmpl_uri})
                self.assertEqual(t_resp["result"]["contents"][0]["uri"], tmpl_uri)
                parsed = json.loads(t_resp["result"]["contents"][0]["text"])
                self.assertIsInstance(parsed, dict)

            # Prompts (all 4).
            for pname, pargs in (
                ("audit_gap_brief", {}),
                ("remediation_plan", {"test_id": "entra_mfa_coverage"}),
                ("connector_onboarding_guide", {"provider_id": "github"}),
                ("cross_framework_gap_analysis", {"domain": "Identity & Access"}),
            ):
                p_resp = rpc("prompts/get", {"name": pname, "arguments": pargs})
                self.assertEqual(len(p_resp["result"]["messages"]), 1)
                self.assertIn("Vestra", p_resp["result"]["messages"][0]["content"]["text"])

        actions = {ev["action"] for ev in store.audit_events}
        self.assertIn("mcp.tool_called", actions)
        self.assertIn("mcp.resource_read", actions)
        self.assertIn("mcp.prompt_get", actions)

        # Verify audit events never record raw argument values.
        for ev in store.audit_events:
            self.assertNotIn("arguments", ev["detail"])
            if ev["action"] == "mcp.prompt_get":
                self.assertIn("arg_keys", ev["detail"])

    def test_http_feature_federation_loop_refusal_batching_and_catalog(self):
        router = _build_feature_router()
        self.assertEqual(router.undeclared(), [])

        def dispatch(method, path, actor, body=None, context=None):
            resolved = router.resolve_route(method, path)
            self.assertIsNotNone(resolved)
            req = Request(
                method,
                path,
                resolved.params,
                {},
                body if body is not None else {},
                actor,
                self.store,
                context if context is not None else {"config": self.config},
            )
            return resolved.handler(req)

        # Catalog returns 15 tools (with annotations), 6 resources, 4 templates, 4 prompts, 6 client configs.
        status, catalog = dispatch("GET", "/api/v1/mcp/catalog", self.read_actor)
        self.assertEqual(status, 200)
        self.assertEqual(catalog["protocol_version"], "2025-03-26")
        self.assertEqual(catalog["supported_protocol_versions"], ["2025-03-26", "2024-11-05"])
        self.assertEqual(len(catalog["tools"]), 15)
        self.assertTrue(all("annotations" in tool for tool in catalog["tools"]))
        self.assertEqual(len(catalog["resources"]), 6)
        self.assertEqual(len(catalog["resource_templates"]), 4)
        self.assertEqual(len(catalog["prompts"]), 4)
        self.assertEqual(
            set(catalog["client_configs"].keys()),
            {"claude_desktop", "claude_code", "cursor", "vscode", "antigravity", "http"},
        )
        self.assertIn("claude mcp add", catalog["client_configs"]["claude_code"]["command"])
        self.assertIn("servers", catalog["client_configs"]["vscode"]["config"])

        visitor = Actor(None, "Visitor", "visitor", org_id=None, permissions=frozenset())

        # Federation loop refusal: X-Vestra-Federation-Hop >= 2 (or malformed) returns JSON-RPC error -32003.
        for bad_hop in ("2", "3", "99", "invalid", "-1"):
            st, err = dispatch(
                "POST",
                "/api/v1/mcp",
                visitor,
                {"jsonrpc": "2.0", "id": "loop-1", "method": "ping"},
                {"config": self.config, "headers": {"X-Vestra-Federation-Hop": bad_hop}},
            )
            self.assertEqual(st, 400, bad_hop)
            self.assertEqual(err["error"]["code"], mcp_protocol.FEDERATION_LOOP, bad_hop)

        # Hop 1 is allowed and proceeds to auth + raw-bytes batch handling.
        fake_auth = {
            "id": "mcptok_1",
            "org_id": self.org_id,
            "scope": "read_only",
            "actor": self.read_actor,
        }
        batch_bytes = json.dumps([
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ]).encode("utf-8")
        with mock.patch.object(mcp_tokens, "authenticate_token", return_value=fake_auth):
            st, batch_out = dispatch(
                "POST",
                "/api/v1/mcp",
                visitor,
                {},
                {
                    "config": self.config,
                    "headers": {
                        "Authorization": "Bearer vst_mcp_valid_token_value",
                        "X-Vestra-Federation-Hop": "1",
                    },
                    "raw_body": batch_bytes,
                },
            )
            self.assertEqual(st, 200)
            self.assertIsInstance(batch_out, list)
            self.assertEqual(len(batch_out), 1)
            self.assertEqual(batch_out[0]["id"], 1)

            # All-notification batch returns 202.
            notif_bytes = json.dumps([
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ]).encode("utf-8")
            st2, notif_out = dispatch(
                "POST",
                "/api/v1/mcp",
                visitor,
                {},
                {
                    "config": self.config,
                    "headers": {"Authorization": "Bearer vst_mcp_valid_token_value"},
                    "raw_body": notif_bytes,
                },
            )
            self.assertEqual(st2, 202)
            self.assertTrue(notif_out["accepted"])

    def test_bidirectional_federation_outbound_client_against_inbound_vestra_server(self):
        router = _build_feature_router()
        resolved = router.resolve_route("POST", "/api/v1/mcp")
        visitor = Actor(None, "Visitor", "visitor", org_id=None, permissions=frozenset())
        fake_auth = {
            "id": "mcptok_fed",
            "org_id": self.org_id,
            "scope": "read_only",
            "actor": self.read_actor,
        }

        def bridge_open(request, timeout):
            del timeout
            req_headers = dict(request.header_items())
            raw_bytes = bytes(request.data or b"")
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except Exception:
                parsed = {}
            api_req = Request(
                "POST",
                "/api/v1/mcp",
                resolved.params,
                {},
                parsed,
                visitor,
                self.store,
                {"config": self.config, "headers": req_headers, "raw_body": raw_bytes},
            )
            status, payload = resolved.handler(api_req)
            if status >= 400:
                raise urllib.error.HTTPError(
                    request.full_url,
                    status,
                    "Error",
                    {"Content-Type": "application/json"},
                    io.BytesIO(json.dumps(payload).encode("utf-8")),
                )
            return _FakeHttpResponse(
                payload,
                status=status,
                headers={"Content-Type": "application/json"},
            )

        with mock.patch.object(mcp_tokens, "authenticate_token", return_value=fake_auth), mock.patch.object(
            http_module, "open_url", side_effect=bridge_open
        ), mock.patch.object(mcp_tools.evidence_api, "monitoring_view", return_value={}), mock.patch.object(
            mcp_tools.evidence_api, "evidence_count", return_value=3
        ), mock.patch.object(
            mcp_tools.evidence_api, "demo_evidence_count", return_value=0
        ), mock.patch.object(
            mcp_tools.controls_api, "framework_summary", return_value=[]
        ):
            # Normal 1-hop federation succeeds for probe and read-only tool call.
            fed_client = mcp_provider.McpConnectorClient(
                "https://vestra-peer.example.com/api/v1/mcp",
                token_value="vst_mcp_peer_token_abc",
                federation_hop=1,
            )
            _msg, details = mcp_provider.probe_connection(fed_client)
            self.assertEqual(details["server_name"], "Vestra")
            self.assertEqual(details["protocol_version"], "2025-03-26")
            self.assertEqual(details["tool_count"], 15)
            self.assertEqual(details["read_only_tool_count"], 11)
            self.assertEqual(details["resource_count"], 6)

            read_call = fed_client.call_tool("list_frameworks_readiness", {})
            self.assertFalse(read_call["isError"])

            # Client-side read-only guard refuses calling Vestra's compliance_ops tool.
            with self.assertRaises(IntegrationError) as refused:
                fed_client.call_tool("trigger_connector_sync", {"provider": "github"})
            self.assertEqual(refused.exception.kind, "unsafe_tool_refused")

            # Hop 2 is refused by Vestra's inbound server (HTTP 400 loop refusal).
            loop_client = mcp_provider.McpConnectorClient(
                "https://vestra-peer.example.com/api/v1/mcp",
                token_value="vst_mcp_peer_token_abc",
                federation_hop=2,
            )
            with self.assertRaises(IntegrationError) as loop_err:
                loop_client.initialize()
            self.assertEqual(loop_err.exception.status, 400)

    def test_inbound_hop_1_propagates_outbound_hop_2_and_stops_federation_loop(self):
        router = _build_feature_router()
        resolved = router.resolve_route("POST", "/api/v1/mcp")
        visitor = Actor(None, "Visitor", "visitor", org_id=None, permissions=frozenset())
        ops_auth = {
            "id": "mcptok_ops_fed",
            "org_id": self.org_id,
            "scope": "compliance_ops",
            "actor": self.ops_actor,
        }
        outbound_hops_seen = []

        def peer_open(request, timeout):
            del timeout
            req_headers = dict(request.header_items())
            headers_lower = {k.lower(): v for k, v in req_headers.items()}
            outbound_hops_seen.append(headers_lower.get("x-vestra-federation-hop"))
            raw_bytes = bytes(request.data or b"")
            parsed = json.loads(raw_bytes.decode("utf-8"))
            peer_req = Request(
                "POST",
                "/api/v1/mcp",
                resolved.params,
                {},
                parsed,
                visitor,
                self.store,
                {"config": self.config, "headers": req_headers, "raw_body": raw_bytes},
            )
            status, payload = resolved.handler(peer_req)
            if status >= 400:
                raise urllib.error.HTTPError(
                    request.full_url,
                    status,
                    "Bad Request",
                    {"Content-Type": "application/json"},
                    io.BytesIO(json.dumps(payload).encode("utf-8")),
                )
            return _FakeHttpResponse(payload, status=status, headers={"Content-Type": "application/json"})

        saved_mcp_creds = {
            "server_url": "https://vestra-peer.example.com/api/v1/mcp",
            "_secret_value": "vst_mcp_peer_saved_secret",
        }
        mcp_entry = _Provider(
            mcp_provider.SPEC,
            mcp_provider.build_client,
            mcp_provider.DemoClient,
            mcp_provider.SETUP_SCHEMA,
            mcp_provider.probe_connection,
        )

        # 1. Inbound hop-1 calling test_connector_connection("mcp") must emit X-Vestra-Federation-Hop: 2.
        inbound_test_body = {
            "jsonrpc": "2.0",
            "id": "hop-test-1",
            "method": "tools/call",
            "params": {"name": "test_connector_connection", "arguments": {"provider": "mcp"}},
        }
        inbound_test_req = Request(
            "POST",
            "/api/v1/mcp",
            resolved.params,
            {},
            inbound_test_body,
            visitor,
            self.store,
            {
                "config": self.config,
                "headers": {
                    "Authorization": "Bearer vst_mcp_inbound_ops_tok",
                    "X-Vestra-Federation-Hop": "1",
                },
                "raw_body": json.dumps(inbound_test_body).encode("utf-8"),
            },
        )
        with mock.patch.dict(PROVIDERS, {"mcp": mcp_entry}), mock.patch.object(
            mcp_tokens, "authenticate_token", return_value=ops_auth
        ), mock.patch.object(
            mcp_tools.connectors_api, "get_credentials_for_check", return_value=saved_mcp_creds
        ), mock.patch.object(
            mcp_tools.connectors_api, "record_test_result", return_value={"provider_id": "mcp", "last_test_ok": False}
        ), mock.patch.object(
            http_module, "open_url", side_effect=peer_open
        ):
            st, resp = resolved.handler(inbound_test_req)

        self.assertEqual(st, 200)
        self.assertFalse(resp["result"]["isError"])
        self.assertFalse(resp["result"]["structuredContent"]["test"]["ok"])
        self.assertEqual(resp["result"]["structuredContent"]["test"]["details"]["http_status"], 400)
        self.assertEqual(outbound_hops_seen, ["2"])
        # ContextVar must cleanly reset to 0 after the request finishes.
        self.assertEqual(mcp_provider.CURRENT_FEDERATION_HOP.get(), 0)

        # 2. Inbound hop-1 calling trigger_connector_sync("mcp") also propagates hop 2 to McpConnectorClient.
        sync_hops = []

        def fake_run_checks(*_args, **_kwargs):
            client = mcp_provider.build_client(saved_mcp_creds)
            sync_hops.append(client.federation_hop)
            return {"run": {"id": "run-hop"}, "has_errors": False, "results": []}

        inbound_sync_body = {
            "jsonrpc": "2.0",
            "id": "hop-sync-1",
            "method": "tools/call",
            "params": {"name": "trigger_connector_sync", "arguments": {"provider": "mcp", "mode": "live"}},
        }
        inbound_sync_req = Request(
            "POST",
            "/api/v1/mcp",
            resolved.params,
            {},
            inbound_sync_body,
            visitor,
            self.store,
            {
                "config": self.config,
                "headers": {
                    "Authorization": "Bearer vst_mcp_inbound_ops_tok",
                    "X-Vestra-Federation-Hop": "1",
                },
                "raw_body": json.dumps(inbound_sync_body).encode("utf-8"),
            },
        )
        with mock.patch.dict(PROVIDERS, {"mcp": mcp_entry}), mock.patch.object(
            mcp_tokens, "authenticate_token", return_value=ops_auth
        ), mock.patch.object(
            mcp_tools, "run_checks", side_effect=fake_run_checks
        ), mock.patch.object(
            mcp_tools.connectors_api, "record_sync_time", return_value={}
        ):
            st_sync, _resp_sync = resolved.handler(inbound_sync_req)

        self.assertEqual(st_sync, 200)
        self.assertEqual(sync_hops, [2])
        self.assertEqual(mcp_provider.CURRENT_FEDERATION_HOP.get(), 0)

    def test_zero_em_dashes_across_all_owned_files(self):
        for rel_path in OWNED_FILES:
            text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, "Em dash found in %s" % rel_path)


if __name__ == "__main__":
    unittest.main()
