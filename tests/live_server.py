"""A real NullExpert server on an ephemeral port, for tests that need real HTTP.

The handler-level tests elsewhere call `do_GET` and friends directly with
stubbed `send_header`, which cannot see what the server really puts on the
wire: the Server banner, headers added in `end_headers`, a HEAD response with
no body, or what happens to a malformed Content-Length. These tests can.
"""

import http.client
import json
import threading
from typing import Any, Dict, Optional, Tuple

from src.appstore.admin import bootstrap_admin
from src.appstore.store import AppStore
from src.config import load_config
from src.dashboard.app import DashboardState, NullExpertServer
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

ADMIN_EMAIL = "admin@example.test"
ADMIN_PASSWORD = "a-long-test-password"


def database_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The NULLEXPERT_* variables that point a config at the test database."""
    env = {"NULLEXPERT_DATABASE_URL": test_dsn(), "NULLEXPERT_APP_DATABASE_URL": test_app_dsn()}
    env.update(extra or {})
    return env


def seed_admin() -> str:
    """A migrated, empty database holding one org and one admin. Returns the org id."""
    migrated_database(test_dsn())
    store = AppStore(test_dsn())
    store.migrate()
    with store.read(org_id=None) as connection:
        org_id = str(connection.execute("INSERT INTO org (name) VALUES ('Test Org') RETURNING id").fetchone()["id"])
        connection.commit()
    bootstrap_admin(store, "Test Admin", ADMIN_EMAIL, ADMIN_PASSWORD, org_id)
    return org_id


class LiveServer:
    def __init__(self, state: Any) -> None:
        self.server = NullExpertServer(("127.0.0.1", 0), state)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "LiveServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        content_length: Optional[str] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        """(status, lower-cased headers, body). `content_length` sends that exact
        header value, even a malformed one, instead of the body's real length."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.putrequest(method, path, skip_accept_encoding=True)
            for key, value in (headers or {}).items():
                connection.putheader(key, value)
            if content_length is not None:
                connection.putheader("Content-Length", content_length)
            elif body is not None:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders()
            if body:
                connection.send(body)
            response = connection.getresponse()
            data = response.read()
            return response.status, {key.lower(): value for key, value in response.getheaders()}, data
        finally:
            connection.close()

    def json(self, method: str, path: str, payload: Any = None, headers: Optional[Dict[str, str]] = None):
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        merged = {"Content-Type": "application/json", **(headers or {})}
        status, response_headers, data = self.request(method, path, merged, body)
        return status, response_headers, (json.loads(data) if data else None)

    def login(self, email: str = ADMIN_EMAIL, password: str = ADMIN_PASSWORD) -> Tuple[int, Dict[str, str], str]:
        status, headers, _payload = self.json("POST", "/api/v1/auth/login", {"email": email, "password": password})
        cookie = headers.get("set-cookie", "")
        return status, headers, cookie.split(";")[0]


def build_state(extra_env: Optional[Dict[str, str]] = None) -> DashboardState:
    config = load_config("/nonexistent/config.yaml", env=database_env(extra_env))
    return DashboardState(config)
