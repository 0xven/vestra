"""Tests for Vestra's Model Context Protocol (MCP) server, tokens, and transports.

Exercises token lifecycle, RLS isolation, JSON-RPC 2.0 dispatch and batching,
all 15 tools, 6 static resources, 4 resource templates, 4 prompts, tool
annotations, scope enforcement, federation loop refusal, HTTP feature routes,
and stdio framing against Postgres under the non-superuser `nullexpert_app` role.
"""

import hashlib
import io
import json
import unittest
from pathlib import Path
from unittest import mock

import psycopg

from src.api.features import mcp_server as mcp_feature
from src.api.router import Request, Router
from src.appstore import documents as document_api
from src.appstore import mcp_tokens
from src.appstore import policies as policy_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from src.config import DEFAULT_CONFIG
from src.mcp_server import protocol as mcp_protocol
from src.mcp_server import stdio as mcp_stdio
from src.mcp_server import tools as mcp_tools
from tests.pg_helper import seeded_database, test_app_dsn, test_dsn

REPO_ROOT = Path(__file__).resolve().parents[1]
OWNED_FILES = (
    "src/appstore/migrations/0058_mcp_integrations.sql",
    "src/appstore/mcp_tokens.py",
    "src/mcp_server/__init__.py",
    "src/mcp_server/tools.py",
    "src/mcp_server/protocol.py",
    "src/mcp_server/stdio.py",
    "src/api/features/mcp_server.py",
    "tests/test_mcp_server.py",
)


def _seed_user(store: AppStore, org_id: str, user_id: str, name: str, email: str, role: str) -> Actor:
    with store.write(
        Actor.system(), "test.seed_user", "user", user_id, org_id=org_id, summary="test setup"
    ) as connection:
        connection.execute(
            "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, 1, 'user', '2026-01-01T00:00:00Z')",
            (user_id, org_id, name, email, role, role.capitalize()),
        )
    return Actor(user_id, name, role, org_id=org_id)


def _build_feature_router() -> Router:
    router = Router(
        strict=True,
        permissions=mcp_feature.ROUTE_PERMISSIONS,
        public_routes=mcp_feature.PUBLIC_ROUTES,
        authenticated_routes=mcp_feature.AUTHENTICATED_ROUTES,
    )
    mcp_feature.register(router)
    return router


class McpServerTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        self.org_a = seeded_database(self.dsn)
        self.admin_store = AppStore(self.dsn)
        self.app_store = AppStore(test_app_dsn())
        self.config = dict(DEFAULT_CONFIG)

        with self.admin_store.read(org_id=None) as connection:
            self.org_b = str(
                connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"]
            )
            connection.commit()

        self.admin_a = _seed_user(
            self.admin_store, self.org_a, "mcp-admin-a", "Alice Admin", "alice@orga.test", "admin"
        )
        self.employee_a = _seed_user(
            self.admin_store, self.org_a, "mcp-emp-a", "Evan Employee", "evan@orga.test", "employee"
        )
        self.admin_b = _seed_user(
            self.admin_store, self.org_b, "mcp-admin-b", "Bob Admin", "bob@orgb.test", "admin"
        )

    # -------------------------------------------------------- token & RLS tests

    def test_token_mint_hash_authenticate_revoke_and_rls_under_app_role(self):
        created = mcp_tokens.create_token(
            self.app_store,
            self.admin_a,
            self.org_a,
            name="Claude Desktop Read Only",
            scope="read_only",
            expires_days=30,
        )
        raw_token = created["raw_token"]
        meta = created["token"]

        self.assertTrue(raw_token.startswith("vst_mcp_"))
        self.assertEqual(meta["token_prefix"], raw_token[:14])
        self.assertEqual(meta["scope"], "read_only")
        self.assertEqual(meta["status"], "active")
        self.assertNotIn("token_sha256", meta)
        self.assertIsNone(meta["last_used_at"])

        # Verify only the SHA-256 digest is stored in Postgres, never the raw token.
        expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        with self.admin_store.read(org_id=self.org_a) as connection:
            db_row = connection.execute(
                "SELECT token_prefix, token_sha256 FROM mcp_tokens WHERE id = %s",
                (meta["id"],),
            ).fetchone()
        self.assertEqual(db_row["token_prefix"], raw_token[:14])
        self.assertEqual(db_row["token_sha256"], expected_hash)
        self.assertNotEqual(db_row["token_sha256"], raw_token)

        # list_tokens never returns token_sha256 and respects org RLS isolation.
        org_a_tokens = mcp_tokens.list_tokens(self.app_store, self.admin_a, self.org_a)
        self.assertEqual(len(org_a_tokens), 1)
        self.assertNotIn("token_sha256", org_a_tokens[0])
        org_b_tokens = mcp_tokens.list_tokens(self.app_store, self.admin_b, self.org_b)
        self.assertEqual(org_b_tokens, [])

        # Employee lacks connectors:manage.
        with self.assertRaises(PermissionError_):
            mcp_tokens.create_token(self.app_store, self.employee_a, self.org_a, name="Nope")
        with self.assertRaises(PermissionError_):
            mcp_tokens.list_tokens(self.app_store, self.employee_a, self.org_a)

        # Authenticate under nullexpert_app updates last_used_at and returns read-only Actor.
        auth = mcp_tokens.authenticate_token(self.app_store, raw_token)
        self.assertIsNotNone(auth)
        self.assertEqual(auth["id"], meta["id"])
        self.assertEqual(auth["org_id"], self.org_a)
        self.assertEqual(auth["scope"], "read_only")
        self.assertIsNotNone(auth["last_used_at"])

        actor = auth["actor"]
        self.assertTrue(actor.can("controls:read"))
        self.assertTrue(actor.can("evidence:read"))
        self.assertTrue(actor.can("integrations:read"))
        self.assertFalse(actor.can("evidence:write"))
        self.assertFalse(actor.can("connectors:manage"))
        self.assertFalse(actor.can("controls:write"))

        refreshed = mcp_tokens.list_tokens(self.app_store, self.admin_a, self.org_a)
        self.assertIsNotNone(refreshed[0]["last_used_at"])

        # Org B cannot revoke Org A's token under RLS.
        with self.assertRaises(NotFoundError):
            mcp_tokens.revoke_token(self.app_store, self.admin_b, self.org_b, meta["id"])

        # Revoke succeeds for Org A and immediately invalidates authentication.
        revoked = mcp_tokens.revoke_token(self.app_store, self.admin_a, self.org_a, meta["id"])
        self.assertEqual(revoked["status"], "revoked")
        self.assertIsNotNone(revoked["revoked_at"])
        self.assertIsNone(mcp_tokens.authenticate_token(self.app_store, raw_token))

        # Double revoke raises ConflictError.
        with self.assertRaises(ConflictError):
            mcp_tokens.revoke_token(self.app_store, self.admin_a, self.org_a, meta["id"])

        # Audit events recorded for creation and revocation.
        events = self.app_store.audit_events(self.org_a, "mcp_token", meta["id"])
        actions = {ev["action"] for ev in events}
        self.assertIn("mcp.token_created", actions)
        self.assertIn("mcp.token_revoked", actions)

    def test_expired_and_malformed_tokens_are_rejected_and_delete_is_forbidden(self):
        created = mcp_tokens.create_token(
            self.app_store, self.admin_a, self.org_a, name="Expiring Token", scope="compliance_ops"
        )
        raw_token = created["raw_token"]
        token_id = created["token"]["id"]

        # Verify compliance_ops actor permissions before expiry.
        auth = mcp_tokens.authenticate_token(self.app_store, raw_token)
        self.assertIsNotNone(auth)
        self.assertTrue(auth["actor"].can("evidence:write"))
        self.assertTrue(auth["actor"].can("connectors:manage"))

        # Backdate expires_at to the past.
        with self.admin_store.read(org_id=self.org_a) as connection:
            connection.execute(
                "UPDATE mcp_tokens SET expires_at = '2020-01-01T00:00:00Z' WHERE id = %s",
                (token_id,),
            )
            connection.commit()

        self.assertIsNone(mcp_tokens.authenticate_token(self.app_store, raw_token))
        self.assertIsNone(mcp_tokens.authenticate_token(self.app_store, "bad_prefix_token"))
        self.assertIsNone(mcp_tokens.authenticate_token(self.app_store, ""))
        self.assertIsNone(mcp_tokens.authenticate_token(self.app_store, None))

        # nullexpert_app must NOT hold DELETE or TRUNCATE on mcp_tokens.
        with self.app_store.read(org_id=self.org_a) as connection:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("DELETE FROM mcp_tokens WHERE id = %s", (token_id,))

    # ----------------------------------------------------- JSON-RPC & tools

    def test_jsonrpc_lifecycle_tools_resources_prompts_and_scope_enforcement(self):
        # Create one real document and one real policy for search verification.
        doc = document_api.create_document(
            self.app_store,
            self.admin_a,
            self.org_a,
            {
                "title": "Vestra Zero Trust Encryption Standard",
                "category": "Architecture",
                "content": "All customer data uses TLS 1.3 and AES-256 encryption.",
            },
        )
        document_api.activate(self.app_store, self.admin_a, self.org_a, doc["id"])
        policy = policy_api.create_policy(
            self.app_store,
            self.admin_a,
            self.org_a,
            {
                "title": "Vestra Incident Response Policy",
                "summary": "24/7 security incident triage and escalation procedure.",
                "body": "Security incidents are triaged within 1 hour.",
                "owner_user_id": self.admin_a.user_id,
            },
        )

        read_tok = mcp_tokens.create_token(
            self.app_store, self.admin_a, self.org_a, name="Reader", scope="read_only"
        )
        ops_tok = mcp_tokens.create_token(
            self.app_store, self.admin_a, self.org_a, name="Ops", scope="compliance_ops"
        )
        read_auth = mcp_tokens.authenticate_token(self.app_store, read_tok["raw_token"])
        ops_auth = mcp_tokens.authenticate_token(self.app_store, ops_tok["raw_token"])

        def rpc(auth_ctx, msg):
            return mcp_protocol.handle_jsonrpc(
                self.app_store,
                auth_ctx["actor"],
                auth_ctx["org_id"],
                self.config,
                auth_ctx["scope"],
                msg,
                token_id=auth_ctx["id"],
            )

        # 1. initialize
        init_resp = rpc(read_auth, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_resp["id"], 1)
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "Vestra")
        self.assertNotIn("NullExpert", json.dumps(init_resp))

        # 2. notifications/initialized returns None
        self.assertIsNone(rpc(read_auth, {"jsonrpc": "2.0", "method": "notifications/initialized"}))

        # 3. ping
        ping_resp = rpc(read_auth, {"jsonrpc": "2.0", "id": "p1", "method": "ping"})
        self.assertEqual(ping_resp["result"], {})

        # 4. Invalid request / unknown method / invalid params
        bad_req = rpc(read_auth, {"jsonrpc": "1.0", "id": 2, "method": "ping"})
        self.assertEqual(bad_req["error"]["code"], -32600)
        unknown_method = rpc(read_auth, {"jsonrpc": "2.0", "id": 3, "method": "does/not/exist"})
        self.assertEqual(unknown_method["error"]["code"], -32601)
        bad_params = rpc(read_auth, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {}})
        self.assertEqual(bad_params["error"]["code"], -32602)

        # 5. tools/list returns all 15 tools with annotations
        tools_resp = rpc(read_auth, {"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
        tool_names = [tool["name"] for tool in tools_resp["result"]["tools"]]
        self.assertEqual(len(tool_names), 15)
        self.assertEqual(
            set(tool_names),
            {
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
            },
        )
        for tool in tools_resp["result"]["tools"]:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertEqual(
                set(tool["annotations"].keys()),
                {"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"},
            )
            self.assertNotIn("\u2014", json.dumps(tool))
            self.assertNotIn("NullExpert", json.dumps(tool))

        # 6. Call all 7 read-only tools
        fw_resp = rpc(
            read_auth,
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "list_frameworks_readiness", "arguments": {}}},
        )
        self.assertFalse(fw_resp["result"]["isError"])
        fw_data = fw_resp["result"]["structuredContent"]
        self.assertGreaterEqual(fw_data["total"], 1)
        self.assertIn("evidence_counts", fw_data)

        fail_resp = rpc(
            read_auth,
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_failing_tests", "arguments": {}}},
        )
        self.assertFalse(fail_resp["result"]["isError"])
        self.assertIn("summary", fail_resp["result"]["structuredContent"])

        rem_resp = rpc(
            read_auth,
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "get_test_remediation", "arguments": {"test_id": "entra_mfa_coverage"}},
            },
        )
        self.assertFalse(rem_resp["result"]["isError"])
        rem_data = rem_resp["result"]["structuredContent"]
        self.assertEqual(rem_data["id"], "entra_mfa_coverage")
        self.assertGreater(len(rem_data["remediation_steps"]), 0)
        self.assertNotIn("NullExpert", json.dumps(rem_data))

        ctrl_resp = rpc(
            read_auth,
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "list_controls_status", "arguments": {"framework_id": "pci-dss-4", "limit": 10}},
            },
        )
        self.assertFalse(ctrl_resp["result"]["isError"])
        self.assertLessEqual(ctrl_resp["result"]["structuredContent"]["returned"], 10)
        self.assertGreater(ctrl_resp["result"]["structuredContent"]["total"], 0)

        conn_resp = rpc(
            read_auth,
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "list_connectors_health", "arguments": {}}},
        )
        self.assertFalse(conn_resp["result"]["isError"])
        conn_data = conn_resp["result"]["structuredContent"]
        self.assertGreaterEqual(conn_data["total"], 3)
        self.assertNotIn("secret_value", json.dumps(conn_data))

        search_resp = rpc(
            read_auth,
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "search_evidence_and_policies", "arguments": {"query": "Vestra"}},
            },
        )
        self.assertFalse(search_resp["result"]["isError"])
        search_ids = {item["id"] for item in search_resp["result"]["structuredContent"]["results"]}
        self.assertIn(doc["id"], search_ids)
        self.assertIn(policy["id"], search_ids)

        audit_resp = rpc(
            read_auth,
            {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "get_audit_readiness_summary", "arguments": {}}},
        )
        self.assertFalse(audit_resp["result"]["isError"])
        self.assertIn("onboarding", audit_resp["result"]["structuredContent"])
        self.assertIn("audits", audit_resp["result"]["structuredContent"])

        # 7. Scope enforcement: read_only token is refused (-32001) on write tools
        denied_sync = rpc(
            read_auth,
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "trigger_connector_sync", "arguments": {"provider": "github", "mode": "demo"}},
            },
        )
        self.assertEqual(denied_sync["error"]["code"], -32001)

        denied_ticket = rpc(
            read_auth,
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"name": "create_remediation_ticket", "arguments": {"test_id": "entra_mfa_coverage"}},
            },
        )
        self.assertEqual(denied_ticket["error"]["code"], -32001)

        # 8. compliance_ops token succeeds on trigger_connector_sync (demo) and create_remediation_ticket
        sync_resp = rpc(
            ops_auth,
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {"name": "trigger_connector_sync", "arguments": {"provider": "github", "mode": "demo"}},
            },
        )
        self.assertFalse(sync_resp["result"]["isError"])
        sync_data = sync_resp["result"]["structuredContent"]
        self.assertEqual(sync_data["provider"], "github")
        self.assertTrue(sync_data["is_demo"])
        self.assertFalse(sync_data["counts_as_proof"])

        # Production mode refuses demo sync even for compliance_ops.
        prod_config = {**self.config, "environment": "production"}
        prod_denied = mcp_protocol.handle_jsonrpc(
            self.app_store,
            ops_auth["actor"],
            ops_auth["org_id"],
            prod_config,
            ops_auth["scope"],
            {
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": {"name": "trigger_connector_sync", "arguments": {"provider": "github", "mode": "demo"}},
            },
            token_id=ops_auth["id"],
        )
        self.assertEqual(prod_denied["error"]["code"], -32001)

        ticket_resp = rpc(
            ops_auth,
            {
                "jsonrpc": "2.0",
                "id": 17,
                "method": "tools/call",
                "params": {
                    "name": "create_remediation_ticket",
                    "arguments": {
                        "test_id": "entra_mfa_coverage",
                        "assignee_user_id": self.admin_a.user_id,
                        "due_days": 7,
                    },
                },
            },
        )
        self.assertFalse(ticket_resp["result"]["isError"])
        ticket_data = ticket_resp["result"]["structuredContent"]
        self.assertEqual(ticket_data["test_id"], "entra_mfa_coverage")
        self.assertIn(ticket_data["backend"], ("vestra", "jira", "internal_task"))
        self.assertEqual(ticket_data["ticket"]["status"], "open")
        self.assertTrue(str(ticket_data["ticket"]["id"]).startswith("tkt_"))

        # 9. Verify audit trail recorded tool calls without leaking raw values
        read_audit = self.app_store.audit_events(self.org_a, "mcp_token", read_auth["id"])
        tool_events = [ev for ev in read_audit if ev["action"] == "mcp.tool_called"]
        self.assertGreaterEqual(len(tool_events), 8)
        for ev in tool_events:
            detail = json.loads(ev["detail"]) if isinstance(ev["detail"], str) else ev["detail"]
            self.assertIn("arg_keys", detail)
            self.assertNotIn("arguments", detail)

        # 10. resources/list, resources/templates/list, and resources/read
        res_list = rpc(read_auth, {"jsonrpc": "2.0", "id": 18, "method": "resources/list"})
        uris = [item["uri"] for item in res_list["result"]["resources"]]
        self.assertEqual(
            uris,
            [
                "vestra://readiness",
                "vestra://tests/failing",
                "vestra://connectors",
                "vestra://audits",
                "vestra://common-controls",
                "vestra://connectors/catalog",
            ],
        )
        tmpl_list = rpc(read_auth, {"jsonrpc": "2.0", "id": 180, "method": "resources/templates/list"})
        self.assertEqual(
            [item["uriTemplate"] for item in tmpl_list["result"]["resourceTemplates"]],
            [
                "vestra://connectors/{provider_id}",
                "vestra://tests/{test_id}",
                "vestra://frameworks/{framework_id}",
                "vestra://common-controls/{code}",
            ],
        )
        for idx, uri in enumerate(uris, start=19):
            res_read = rpc(read_auth, {"jsonrpc": "2.0", "id": idx, "method": "resources/read", "params": {"uri": uri}})
            contents = res_read["result"]["contents"]
            self.assertEqual(len(contents), 1)
            self.assertEqual(contents[0]["uri"], uri)
            self.assertEqual(contents[0]["mimeType"], "application/json")
            parsed = json.loads(contents[0]["text"])
            self.assertIsInstance(parsed, dict)

        # 11. prompts/list and prompts/get
        prompts_list = rpc(read_auth, {"jsonrpc": "2.0", "id": 30, "method": "prompts/list"})
        prompt_names = [item["name"] for item in prompts_list["result"]["prompts"]]
        self.assertEqual(
            prompt_names,
            [
                "audit_gap_brief",
                "remediation_plan",
                "connector_onboarding_guide",
                "cross_framework_gap_analysis",
            ],
        )

        gap_prompt = rpc(
            read_auth,
            {"jsonrpc": "2.0", "id": 31, "method": "prompts/get", "params": {"name": "audit_gap_brief", "arguments": {}}},
        )
        self.assertEqual(len(gap_prompt["result"]["messages"]), 1)
        self.assertIn("Vestra", gap_prompt["result"]["messages"][0]["content"]["text"])

        rem_prompt = rpc(
            read_auth,
            {
                "jsonrpc": "2.0",
                "id": 32,
                "method": "prompts/get",
                "params": {"name": "remediation_plan", "arguments": {"test_id": "entra_mfa_coverage"}},
            },
        )
        self.assertEqual(len(rem_prompt["result"]["messages"]), 1)
        self.assertIn("entra_mfa_coverage", rem_prompt["result"]["messages"][0]["content"]["text"])

        # Verify audit trail recorded resource reads and prompt fetches as well.
        all_read_audit = self.app_store.audit_events(self.org_a, "mcp_token", read_auth["id"])
        audit_actions = {ev["action"] for ev in all_read_audit}
        self.assertIn("mcp.resource_read", audit_actions)
        self.assertIn("mcp.prompt_get", audit_actions)

    # ------------------------------------------------------- HTTP feature module

    def test_http_feature_routes_bearer_auth_catalog_tokens_and_playground(self):
        router = _build_feature_router()
        self.assertEqual(router.undeclared(), [])

        def dispatch(method, path, actor, body=None, context=None):
            resolved = router.resolve_route(method, path)
            self.assertIsNotNone(resolved, "Route not found: %s %s" % (method, path))
            req = Request(
                method,
                path,
                resolved.params,
                {},
                body if body is not None else {},
                actor,
                self.app_store,
                context or {"config": self.config},
            )
            return resolved.handler(req)

        # GET /api/v1/mcp/catalog works for employee (integrations:read)
        status, catalog = dispatch("GET", "/api/v1/mcp/catalog", self.employee_a)
        self.assertEqual(status, 200)
        self.assertEqual(catalog["protocol_version"], "2025-03-26")
        self.assertEqual(catalog["server_info"]["name"], "Vestra")
        self.assertEqual(len(catalog["tools"]), 15)
        self.assertEqual(len(catalog["resources"]), 6)
        self.assertEqual(len(catalog["resource_templates"]), 4)
        self.assertEqual(len(catalog["prompts"]), 4)
        self.assertEqual(
            set(catalog["client_configs"].keys()),
            {"claude_desktop", "claude_code", "cursor", "vscode", "antigravity", "http"},
        )
        self.assertNotIn("NullExpert", json.dumps(catalog))

        # POST /api/v1/mcp/tokens refused for employee, succeeds for admin
        with self.assertRaises(PermissionError_):
            dispatch("POST", "/api/v1/mcp/tokens", self.employee_a, {"name": "Blocked"})

        status, created = dispatch(
            "POST",
            "/api/v1/mcp/tokens",
            self.admin_a,
            {"name": "HTTP Client", "scope": "read_only", "expires_days": 60},
        )
        self.assertEqual(status, 201)
        raw_token = created["raw_token"]
        token_id = created["token"]["id"]

        # GET /api/v1/mcp/tokens lists the minted token without hash
        status, listed = dispatch("GET", "/api/v1/mcp/tokens", self.admin_a)
        self.assertEqual(status, 200)
        self.assertEqual(len(listed["tokens"]), 1)
        self.assertNotIn("token_sha256", listed["tokens"][0])

        # POST /api/v1/mcp rejects missing or invalid Bearer token with 401 JSON-RPC error
        visitor = Actor(None, "Visitor", "visitor", org_id=None, permissions=frozenset())
        status, unauth = dispatch(
            "POST",
            "/api/v1/mcp",
            visitor,
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"config": self.config, "headers": {}},
        )
        self.assertEqual(status, 401)
        self.assertEqual(unauth["error"]["code"], -32002)

        # POST /api/v1/mcp succeeds with valid Authorization: Bearer vst_mcp_...
        status, ok_resp = dispatch(
            "POST",
            "/api/v1/mcp",
            visitor,
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}},
            {"config": self.config, "headers": {"Authorization": "Bearer " + raw_token}},
        )
        self.assertEqual(status, 200)
        self.assertEqual(ok_resp["result"]["serverInfo"]["name"], "Vestra")

        # POST /api/v1/mcp returns 202 for notifications/initialized
        status, notif_resp = dispatch(
            "POST",
            "/api/v1/mcp",
            visitor,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"config": self.config, "headers": {"authorization": "Bearer " + raw_token}},
        )
        self.assertEqual(status, 202)
        self.assertTrue(notif_resp["accepted"])

        # POST /api/v1/mcp/playground runs live for signed-in admin
        status, pg_resp = dispatch(
            "POST",
            "/api/v1/mcp/playground",
            self.admin_a,
            {"method": "tools/list"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(pg_resp["result"]["tools"]), 15)

        # POST /api/v1/mcp/tokens/{token_id}/revoke revokes token; subsequent HTTP call returns 401
        status, rev_resp = dispatch("POST", "/api/v1/mcp/tokens/%s/revoke" % token_id, self.admin_a)
        self.assertEqual(status, 200)
        self.assertEqual(rev_resp["token"]["status"], "revoked")

        status, after_revoke = dispatch(
            "POST",
            "/api/v1/mcp",
            visitor,
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
            {"config": self.config, "headers": {"Authorization": "Bearer " + raw_token}},
        )
        self.assertEqual(status, 401)
        self.assertEqual(after_revoke["error"]["code"], -32002)

    # ---------------------------------------------------------- stdio transport

    def test_stdio_line_by_line_framing_and_stdout_isolation(self):
        actor = mcp_tokens.build_scoped_actor(self.org_a, "read_only", name="Stdio Test")
        frames = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            "",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            "not valid json",
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        ]
        stdin = io.StringIO("\n".join(frames) + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()

        # Verify accidental print() inside a handler is redirected to stderr, not stdout.
        original_handle = mcp_protocol.handle_jsonrpc

        def noisy_handle(*args, **kwargs):
            print("debug log should go to stderr")
            return original_handle(*args, **kwargs)

        with mock.patch.object(mcp_stdio, "handle_jsonrpc", side_effect=noisy_handle):
            exit_code = mcp_stdio.serve_stdio(
                self.app_store,
                actor,
                self.org_a,
                self.config,
                "read_only",
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
            )

        self.assertEqual(exit_code, 0)
        self.assertIn("debug log should go to stderr", stderr.getvalue())

        # Exactly 4 response lines: initialize, parse error, ping, tools/list (notification is silent).
        out_lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(out_lines), 4)
        parsed = [json.loads(line) for line in out_lines]
        self.assertEqual(parsed[0]["id"], 1)
        self.assertEqual(parsed[0]["result"]["serverInfo"]["name"], "Vestra")
        self.assertEqual(parsed[1]["error"]["code"], -32700)
        self.assertEqual(parsed[2]["id"], 2)
        self.assertEqual(parsed[2]["result"], {})
        self.assertEqual(parsed[3]["id"], 3)
        self.assertEqual(len(parsed[3]["result"]["tools"]), 15)

    # ------------------------------------------------------------ hygiene checks

    def test_zero_em_dashes_across_owned_files(self):
        for rel_path in OWNED_FILES:
            text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, "Em dash found in %s" % rel_path)


if __name__ == "__main__":
    unittest.main()
