"""Program routes through the real HTTP handler, not just the router.

The router-level tests could not see two defects this file guards against: the
server had no PUT handler, and path parameters were never percent-decoded.
"""

import json
import unittest
from io import BytesIO
from types import SimpleNamespace
from urllib.parse import quote

from src.api.routes import build_router
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from src.dashboard.app import DashboardHandler
from tests.pg_helper import migrated_database, test_dsn


class ProgramHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.store = AppStore(test_dsn())
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.store, org_id=cls.org)
        cls.state = SimpleNamespace(app_store=cls.store, store=None, config={"sso": {}}, router=build_router())

    def _handler(self, method, path, headers=None, body=None):
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = dict(headers or {})
        if raw:
            handler.headers["Content-Length"] = str(len(raw))
        handler.rfile = BytesIO(raw)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=self.state)
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].setdefault(key, []).append(value)
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *a, **k: response.update(status=status)
        getattr(handler, "do_%s" % method)()
        payload = handler.wfile.getvalue()
        return response["status"], json.loads(payload) if payload else None

    def _cookie(self, email="venkatesh@example.test"):
        status, _ = None, None
        handler_body = {"email": email, "password": seeder.DEV_PASSWORD}
        raw = json.dumps(handler_body).encode("utf-8")
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = "/api/v1/auth/login"
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = {"Content-Length": str(len(raw))}
        handler.rfile = BytesIO(raw)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=self.state)
        captured = {}
        handler.send_response = lambda code: captured.update(status=code)
        handler.send_header = lambda key, value: captured.setdefault(key, value)
        handler.end_headers = lambda: None
        handler.do_POST()
        self.assertEqual(captured["status"], 200)
        return {"Cookie": captured["Set-Cookie"].split(";")[0]}

    def test_put_reaches_the_router(self):
        headers = self._cookie()
        status, payload = self._handler("PUT", "/api/v1/integration-bookmarks/github", headers)
        self.assertEqual(status, 200)
        self.assertEqual(payload["bookmarks"], ["github"])
        status, payload = self._handler("DELETE", "/api/v1/integration-bookmarks/github", headers)
        self.assertEqual(payload["bookmarks"], [])

    def test_an_encoded_control_id_resolves_through_http(self):
        headers = self._cookie()
        status, created = self._handler("POST", "/api/v1/assets", headers, {"name": "http-host"})
        self.assertEqual(status, 201)
        asset_id = created["asset"]["id"]
        control_id = "pci-dss-4-3.5.1::%s" % self.org
        status, linked = self._handler("POST", "/api/v1/assets/%s/controls" % asset_id, headers, {"control": control_id})
        self.assertEqual([item["id"] for item in linked["asset"]["controls"]], [control_id])
        status, unlinked = self._handler(
            "DELETE", "/api/v1/assets/%s/controls/%s" % (asset_id, quote(control_id, safe="")), headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(unlinked["asset"]["controls"], [])

    def test_program_lists_answer_over_http(self):
        headers = self._cookie()
        for path, key in (("/api/v1/ai-systems", "systems"), ("/api/v1/roadmap", "milestones"), ("/api/v1/assets", "assets")):
            status, payload = self._handler("GET", path, headers)
            self.assertEqual(status, 200, path)
            self.assertGreater(len(payload[key]), 0, path)

    def test_legacy_api_routes_enforce_permissions(self):
        employee = [u["email"] for u in self.store.users(org_id=self.org, active_only=True) if u["role"] == "employee"][0]
        headers = self._cookie(employee)
        self.state.payload = lambda org_id, framework_id="pci-dss-4": {"ok": True}
        self.state.integrations = lambda org_id: {"ok": True}
        self.addCleanup(lambda: (delattr(self.state, "payload"), delattr(self.state, "integrations")))
        status, _ = self._handler("POST", "/api/checks/run", headers, {"mode": "demo"})
        self.assertEqual(status, 403)
        for path in ("/api/dashboard", "/api/integrations"):
            status, _ = self._handler("GET", path, headers)
            self.assertEqual(status, 200, path)

    def test_a_refused_request_is_audited(self):
        employee = [u for u in self.store.users(org_id=self.org, active_only=True) if u["role"] == "employee"][0]
        headers = self._cookie(employee["email"])
        status, _ = self._handler("GET", "/api/v1/vendors", headers)
        self.assertEqual(status, 403)
        status, _ = self._handler("POST", "/api/checks/run", headers, {"mode": "demo"})
        self.assertEqual(status, 403)
        with self.store.read(org_id=self.org) as connection:
            rows = connection.execute(
                "SELECT entity_id, actor_user_id, detail FROM audit_events "
                "WHERE action = 'security.permission_denied' AND actor_user_id = %s ORDER BY id",
                (employee["id"],),
            ).fetchall()
        paths = [row["entity_id"] for row in rows]
        self.assertIn("/api/v1/vendors", paths)
        self.assertIn("/api/checks/run", paths)
        self.assertIn("vendors:read", str(rows[paths.index("/api/v1/vendors")]["detail"]))

    def test_program_routes_need_a_session(self):
        status, payload = self._handler("GET", "/api/v1/ai-systems")
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
