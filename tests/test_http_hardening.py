"""What the server really puts on the wire, over a real socket.

Covers the response headers (banner, Permissions-Policy, CSP, HSTS), HEAD, the
health probe, Content-Length handling, request logging, the client-network gate,
and the production-only behavior (Secure cookie, demo runs refused).
"""

import base64
import hashlib
import json
import re
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.appstore.store import AppStore
from src.dashboard.app import content_security_policy, inline_script_hashes
from tests.live_server import ADMIN_EMAIL, LiveServer, build_state, seed_admin
from tests.pg_helper import test_dsn

REPO_ROOT = Path(__file__).resolve().parents[1]
BROWSER = {"Origin": "https://compliance.example.com", "Sec-Fetch-Site": "same-origin"}


def sha256_token(text: str) -> str:
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


class LiveServerCase(unittest.TestCase):
    extra_env = {}
    quiet = True  # the server logs every request to stdout; only the log tests want that

    def setUp(self):
        if self.quiet:
            patcher = patch("src.dashboard.app.DashboardHandler.log_message")
            patcher.start()
            self.addCleanup(patcher.stop)
        seed_admin()
        self.state = build_state(self.extra_env)
        self.server = LiveServer(self.state).start()
        self.addCleanup(self.server.stop)


class ResponseHeaderTests(LiveServerCase):
    def test_the_server_banner_names_the_product_and_no_python_version(self):
        for path in ("/api/health", "/api/nope", "/"):
            status, headers, _body = self.server.request("GET", path)
            self.assertEqual(headers["server"], "Vestra", path)
            self.assertNotIn("Python", headers["server"])
            self.assertNotIn("BaseHTTP", headers["server"])

    def test_permissions_policy_is_on_every_kind_of_response(self):
        for path in ("/api/health", "/api/nope", "/api/v1/session", "/"):
            _status, headers, _body = self.server.request("GET", path)
            self.assertEqual(headers["permissions-policy"], "camera=(), microphone=(), geolocation=()", path)

    def test_development_sends_no_hsts_and_no_secure_cookie(self):
        status, headers, _cookie = self.server.login()
        self.assertEqual(status, 200)
        self.assertNotIn("strict-transport-security", headers)
        cookie = headers["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertNotIn("Secure", cookie)


class HealthTests(LiveServerCase):
    def test_get_reports_ok_after_a_database_round_trip(self):
        status, headers, body = self.server.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"status": "ok", "service": "nullexpert", "database": "ok"})
        self.assertEqual(headers["cache-control"], "no-store")

    def test_head_has_the_same_headers_and_no_body(self):
        _status, get_headers, get_body = self.server.request("GET", "/api/health")
        status, head_headers, head_body = self.server.request("HEAD", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(head_body, b"")
        self.assertEqual(head_headers["content-length"], str(len(get_body)))
        self.assertEqual(head_headers["content-type"], get_headers["content-type"])
        self.assertEqual(head_headers["permissions-policy"], get_headers["permissions-policy"])

    def test_health_needs_no_session(self):
        status, _headers, _body = self.server.request("GET", "/api/health")
        self.assertEqual(status, 200)

    def test_an_unreachable_database_is_a_503_with_no_details(self):
        unreachable = SimpleNamespace(
            app_store=AppStore("postgresql://nullexpert_app:secret-pw@127.0.0.1:9/none"), config={}, router=None,
        )
        server = LiveServer(unreachable).start()
        self.addCleanup(server.stop)
        for method in ("GET", "HEAD"):
            status, _headers, body = server.request(method, "/api/health")
            self.assertEqual(status, 503, method)
            if method == "GET":
                payload = json.loads(body)
                self.assertEqual(payload["database"], "unavailable")
                self.assertNotIn("secret-pw", body.decode("utf-8"))
                self.assertNotIn("127.0.0.1", body.decode("utf-8"))
            else:
                self.assertEqual(body, b"")


class ContentLengthTests(LiveServerCase):
    BAD_VALUES = ("-1", "abc", "1.5", "+5", "0x10", "-0", "1e3", "5 5", "9" * 40)

    def test_a_bad_content_length_on_every_pre_login_route_is_a_400(self):
        for path in ("/api/v1/auth/login", "/api/v1/auth/forgot-password", "/api/v1/auth/reset-password"):
            for value in self.BAD_VALUES:
                status, _headers, body = self.server.request("POST", path, content_length=value)
                self.assertEqual(status, 400, "%s %r" % (path, value))
                self.assertIn("Content-Length", json.loads(body)["message"])

    def test_a_bad_content_length_on_a_router_route_and_the_check_run_route_is_a_400(self):
        _status, _headers, cookie = self.server.login()
        for path in ("/api/v1/policies", "/api/checks/run"):
            for value in ("-1", "abc"):
                status, _headers, _body = self.server.request("POST", path, {"Cookie": cookie}, content_length=value)
                self.assertEqual(status, 400, "%s %r" % (path, value))

    def test_negative_never_reads_until_the_connection_closes(self):
        # read(-1) would block until the client closed; the request must answer
        # at once (the client keeps the connection open and sends no body).
        status, _headers, _body = self.server.request("POST", "/api/v1/auth/login", content_length="-1")
        self.assertEqual(status, 400)

    def test_an_oversized_declared_length_is_a_413_before_anything_is_read(self):
        status, _headers, _body = self.server.request("POST", "/api/v1/auth/login", content_length="999999")
        self.assertEqual(status, 413)

    def test_a_missing_content_length_is_an_empty_body_not_an_error(self):
        status, _headers, _body = self.server.request("POST", "/api/v1/auth/login")
        self.assertEqual(status, 401)  # an empty body is {}: no email, so no sign-in

    def test_a_normal_login_still_works(self):
        status, _headers, cookie = self.server.login()
        self.assertEqual(status, 200)
        self.assertTrue(cookie.startswith("nullexpert_session="))


class StaticFileTests(LiveServerCase):
    INDEX = (
        "<!doctype html><html><head><title>x</title>\n"
        "<script>window.first = 1;</script>\n"
        '<script type="module" src="/assets/app.js"></script>\n'
        "</head><body><script>\n  window.second = \"two\";\n</script></body></html>\n"
    )

    def setUp(self):
        super().setUp()
        self.dist = tempfile.TemporaryDirectory()
        self.addCleanup(self.dist.cleanup)
        root = Path(self.dist.name)
        (root / "index.html").write_text(self.INDEX, encoding="utf-8")
        (root / "assets").mkdir()
        (root / "assets" / "app.js").write_text("console.log(1);\n", encoding="utf-8")
        patcher = patch("src.dashboard.app.FRONTEND_DIST_DIR", root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_head_mirrors_get_for_the_page_an_asset_and_a_spa_route(self):
        for path in ("/", "/dashboard", "/assets/app.js"):
            get_status, get_headers, get_body = self.server.request("GET", path)
            head_status, head_headers, head_body = self.server.request("HEAD", path)
            self.assertEqual((get_status, head_status), (200, 200), path)
            self.assertEqual(head_body, b"", path)
            self.assertTrue(get_body, path)
            for header in ("content-type", "content-length", "cache-control", "content-security-policy",
                           "x-content-type-options", "permissions-policy"):
                self.assertEqual(head_headers.get(header), get_headers.get(header), "%s %s" % (path, header))
            self.assertEqual(head_headers["content-length"], str(len(get_body)))

    def test_head_of_a_missing_file_is_a_404_with_no_body(self):
        status, _headers, body = self.server.request("HEAD", "/assets/missing.js")
        self.assertEqual(status, 404)
        self.assertEqual(body, b"")

    def test_head_of_an_api_route_other_than_health_is_a_405(self):
        status, _headers, _body = self.server.request("HEAD", "/api/v1/session")
        self.assertEqual(status, 405)

    def test_the_csp_hashes_each_inline_script_and_not_the_external_one(self):
        _status, headers, _body = self.server.request("GET", "/")
        policy = headers["content-security-policy"]
        directives = {part.strip().split(" ", 1)[0]: part.strip() for part in policy.split(";")}
        first = sha256_token("window.first = 1;")
        second = sha256_token('\n  window.second = "two";\n')
        self.assertEqual(directives["script-src"], "script-src 'self' %s %s" % (first, second))
        self.assertEqual(directives["default-src"], "default-src 'self'")
        self.assertEqual(directives["style-src"], "style-src 'self' 'unsafe-inline'")
        self.assertEqual(directives["img-src"], "img-src 'self' data: blob:")
        self.assertEqual(directives["font-src"], "font-src 'self' data:")
        self.assertEqual(directives["connect-src"], "connect-src 'self'")
        self.assertEqual(directives["frame-ancestors"], "frame-ancestors 'none'")
        self.assertEqual(directives["base-uri"], "base-uri 'self'")
        self.assertEqual(directives["form-action"], "form-action 'self'")
        self.assertEqual(directives["object-src"], "object-src 'none'")
        self.assertNotIn("unsafe-inline", directives["script-src"])
        self.assertNotIn("unsafe-eval", policy)

    def test_a_spa_route_gets_the_same_policy_as_the_index(self):
        _status, index_headers, _body = self.server.request("GET", "/")
        _status, route_headers, _body = self.server.request("GET", "/tests/public-ssh")
        self.assertEqual(route_headers["content-security-policy"], index_headers["content-security-policy"])

    def test_only_html_carries_a_csp(self):
        _status, headers, _body = self.server.request("GET", "/assets/app.js")
        self.assertNotIn("content-security-policy", headers)
        _status, headers, _body = self.server.request("GET", "/api/health")
        self.assertNotIn("content-security-policy", headers)

    def test_the_policy_follows_the_file_actually_served(self):
        (Path(self.dist.name) / "index.html").write_text(
            "<html><body><script>window.changed = true;</script></body></html>", encoding="utf-8",
        )
        _status, headers, _body = self.server.request("GET", "/")
        self.assertIn(sha256_token("window.changed = true;"), headers["content-security-policy"])
        self.assertNotIn(sha256_token("window.first = 1;"), headers["content-security-policy"])


class RealIndexPageTests(unittest.TestCase):
    """The CSP for the project's own index.html, not a stand-in."""

    def test_every_inline_script_in_the_source_index_is_allowed_by_hash(self):
        html = (REPO_ROOT / "frontend" / "index.html").read_bytes()
        scripts = [
            match.group(2) for match in re.finditer(rb"<script\b([^>]*)>(.*?)</script>", html, re.S | re.I)
            if b"src=" not in match.group(1)
        ]
        self.assertTrue(scripts, "frontend/index.html is expected to carry an inline theme script")
        policy = content_security_policy(html)
        for script in scripts:
            expected = "'sha256-%s'" % base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
            self.assertIn(expected, policy)
        self.assertEqual(len(inline_script_hashes(html)), len(set(scripts)))
        # The module entry point is external and needs no hash.
        self.assertNotIn("main.tsx", policy)


class RequestLogTests(LiveServerCase):
    quiet = False

    def test_the_query_string_is_never_logged(self):
        captured = StringIO()
        with patch("sys.stdout", captured):
            self.server.request("GET", "/api/v1/auth/sso/entra/callback?code=SECRETCODE&state=SECRETSTATE")
            self.server.request("GET", "/api/health?token=SECRETTOKEN")
            self.server.request("GET", "/api/nope?x=SECRETX#frag")
            self.server.request("POST", "/api/v1/auth/login?password=SECRETPW", content_length="abc")
        output = captured.getvalue()
        for secret in ("SECRETCODE", "SECRETSTATE", "SECRETTOKEN", "SECRETX", "SECRETPW", "frag"):
            self.assertNotIn(secret, output)
        self.assertRegex(output, r"GET /api/v1/auth/sso/entra/callback 302")
        self.assertRegex(output, r"GET /api/health 200")
        self.assertRegex(output, r"GET /api/nope 404")
        self.assertRegex(output, r"POST /api/v1/auth/login 400")

    def test_a_log_line_is_method_path_and_status_only(self):
        captured = StringIO()
        with patch("sys.stdout", captured):
            self.server.request("GET", "/api/health", {"Cookie": "nullexpert_session=SECRETCOOKIE"})
        line = [text for text in captured.getvalue().splitlines() if "/api/health" in text][0]
        self.assertRegex(line, r"^\[[^\]]+\] GET /api/health 200$")
        self.assertNotIn("SECRETCOOKIE", captured.getvalue())


class SsoRedirectHttpTests(LiveServerCase):
    PROVIDER = {
        "label": "Okta", "authorize_endpoint": "https://idp.example/authorize",
        "token_endpoint": "https://idp.example/token", "userinfo_endpoint": "https://idp.example/userinfo",
        "client_id": "client", "client_secret_env_var": "NULLEXPERT_TEST_UNSET_SECRET",
        "redirect_uri": "https://compliance.example.com/api/v1/auth/sso/okta/callback",
    }

    def setUp(self):
        super().setUp()
        self.state.config["sso"] = {"okta": self.PROVIDER}

    def stored_redirects(self):
        with AppStore(test_dsn()).read(org_id=None) as connection:
            return [row["redirect_after"] for row in connection.execute(
                "SELECT redirect_after FROM sso_login_states"
            ).fetchall()]

    def clear_states(self):
        with AppStore(test_dsn()).read(org_id=None) as connection:
            connection.execute("DELETE FROM sso_login_states")
            connection.commit()

    def test_start_keeps_a_same_site_path_and_drops_everything_else(self):
        from urllib.parse import quote
        for submitted, stored in (
            ("/policies", "/policies"),
            ("//evil.example", "/"),
            ("https://evil.example", "/"),
            ("/\\evil.example", "/"),
            ("/x\r\nSet-Cookie: a=b", "/"),
        ):
            self.clear_states()
            status, _headers, payload = self.server.json(
                "GET", "/api/v1/auth/sso/okta/start?redirect_after=%s" % quote(submitted, safe=""),
            )
            self.assertEqual(status, 200, submitted)
            self.assertIn("idp.example/authorize", payload["redirect_url"])
            self.assertEqual(self.stored_redirects(), [stored], repr(submitted))

    def callback_location(self, returned_redirect):
        from src.appstore.store import Actor
        actor = Actor("u", "User", "employee", org_id="org")
        with patch("src.appstore.auth.complete_sso_login", return_value=(actor, "session-token", returned_redirect)):
            status, headers, _body = self.server.request(
                "GET", "/api/v1/auth/sso/okta/callback?code=c&state=s", {"Cookie": "nullexpert_sso_state=s"},
            )
        self.assertEqual(status, 302)
        self.assertIn("nullexpert_session=session-token", headers["set-cookie"])
        return headers["location"]

    def test_start_binds_the_state_to_this_browser(self):
        status, headers, payload = self.server.request("GET", "/api/v1/auth/sso/okta/start")
        self.assertEqual(status, 200)
        state = json.loads(payload)["redirect_url"].split("state=")[1].split("&")[0]
        self.assertIn("nullexpert_sso_state=%s" % state, headers["set-cookie"])
        self.assertIn("HttpOnly", headers["set-cookie"])

    def test_a_callback_from_another_browser_never_signs_in(self):
        # Login CSRF: a valid code and state captured from someone else's
        # sign-in, opened in a browser that did not start it, is refused.
        from src.appstore.store import Actor
        actor = Actor("u", "User", "employee", org_id="org")
        with patch("src.appstore.auth.complete_sso_login", return_value=(actor, "session-token", "/")) as completed:
            for cookie in ({}, {"Cookie": "nullexpert_sso_state=other"}):
                status, headers, _body = self.server.request("GET", "/api/v1/auth/sso/okta/callback?code=c&state=s", cookie)
                self.assertEqual(status, 302)
                self.assertEqual(headers["location"], "/?sso_error=1")
                self.assertNotIn("set-cookie", headers)
        completed.assert_not_called()

    def test_the_callback_only_ever_redirects_to_a_same_site_path(self):
        self.assertEqual(self.callback_location("/policies?tab=1"), "/policies?tab=1")
        for bad in ("//evil.example", "https://evil.example", "/\\evil.example", "/a\r\nSet-Cookie: x=1", "", None):
            self.assertEqual(self.callback_location(bad), "/", repr(bad))

    def test_a_failed_sign_in_redirects_to_the_error_page_without_a_session(self):
        status, headers, _body = self.server.request("GET", "/api/v1/auth/sso/okta/callback?code=c&state=unknown")
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "/?sso_error=1")
        self.assertNotIn("set-cookie", headers)


class ClientGateTests(unittest.TestCase):
    def setUp(self):
        patcher = patch("src.dashboard.app.DashboardHandler.log_message")
        patcher.start()
        self.addCleanup(patcher.stop)
        seed_admin()

    def serve(self, networks):
        state = build_state({"NULLEXPERT_API_ALLOWED_NETWORKS": networks} if networks else {})
        server = LiveServer(state).start()
        self.addCleanup(server.stop)
        return server

    def test_loopback_is_allowed_by_default(self):
        server = self.serve(None)
        status, _headers, _cookie = server.login()
        self.assertEqual(status, 200)

    def test_a_client_outside_the_allowed_networks_is_refused_on_every_api_route(self):
        server = self.serve("10.0.0.0/8")
        refused = [
            ("POST", "/api/v1/auth/login"), ("POST", "/api/v1/auth/forgot-password"),
            ("POST", "/api/v1/auth/reset-password"), ("POST", "/api/v1/auth/logout"), ("GET", "/api/v1/session"),
            ("GET", "/api/v1/auth/sso/providers"), ("GET", "/api/v1/auth/sso/entra/callback"),
            ("POST", "/api/checks/run"), ("GET", "/api/dashboard"), ("GET", "/api/integrations"),
        ]
        for method, path in refused:
            status, _headers, body = server.request(method, path, content_length="0" if method == "POST" else None)
            self.assertEqual(status, 403, "%s %s" % (method, path))
            self.assertEqual(json.loads(body)["error"], "forbidden", path)

    def test_health_stays_reachable_for_probes(self):
        server = self.serve("10.0.0.0/8")
        status, _headers, _body = server.request("GET", "/api/health")
        self.assertEqual(status, 200)

    def test_a_network_that_includes_the_client_is_allowed(self):
        server = self.serve("127.0.0.0/8, 10.0.0.0/8")
        status, _headers, _cookie = server.login()
        self.assertEqual(status, 200)


class ProductionModeTests(LiveServerCase):
    extra_env = {"NULLEXPERT_ENV": "production", "NULLEXPERT_PUBLIC_URL": "https://compliance.example.com"}

    def test_the_session_cookie_is_secure_httponly_and_lax(self):
        status, headers, cookie = self.server.login()
        self.assertEqual(status, 200)
        attributes = [part.strip() for part in headers["set-cookie"].split(";")]
        for expected in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/"):
            self.assertIn(expected, attributes)
        self.assertTrue(cookie.startswith("nullexpert_session="))

    def test_logout_clears_the_cookie_with_the_same_attributes(self):
        _status, _headers, cookie = self.server.login()
        status, headers, _body = self.server.request("POST", "/api/v1/auth/logout", {"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn("Secure", headers["set-cookie"])
        self.assertIn("Max-Age=0", headers["set-cookie"])

    def test_hsts_is_on_every_response(self):
        expected = "max-age=31536000; includeSubDomains"
        for method, path in (
            ("GET", "/api/health"), ("HEAD", "/api/health"), ("GET", "/api/nope"), ("GET", "/api/v1/session"),
            ("GET", "/"), ("POST", "/api/v1/auth/login"),
        ):
            _status, headers, _body = self.server.request(method, path, content_length="0" if method == "POST" else None)
            self.assertEqual(headers.get("strict-transport-security"), expected, "%s %s" % (method, path))

    def test_a_demo_check_run_is_refused_and_records_nothing(self):
        _status, _headers, cookie = self.server.login()
        status, _headers, payload = self.server.json("POST", "/api/checks/run", {"mode": "demo"}, {"Cookie": cookie})
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "forbidden")
        self.assertIn("production", payload["message"])
        with AppStore(test_dsn()).read(org_id=None) as connection:
            runs = connection.execute("SELECT count(*) AS n FROM check_runs").fetchone()["n"]
        self.assertEqual(runs, 0)

    def test_a_demo_check_run_still_works_in_development(self):
        server = self.start_development_server()
        _status, _headers, cookie = server.login()
        status, _headers, payload = server.json("POST", "/api/checks/run", {"mode": "demo"}, {"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertFalse(payload["outcome"]["has_errors"])

    def start_development_server(self):
        server = LiveServer(build_state()).start()
        self.addCleanup(server.stop)
        return server

    def test_forgot_password_without_smtp_gives_the_generic_reply_and_logs_no_link(self):
        captured = StringIO()
        with patch("sys.stdout", captured):
            status, _headers, payload = self.server.json(
                "POST", "/api/v1/auth/forgot-password", {"email": ADMIN_EMAIL}, BROWSER,
            )
            unknown_status, _headers, unknown_payload = self.server.json(
                "POST", "/api/v1/auth/forgot-password", {"email": "nobody@example.test"}, BROWSER,
            )
        self.assertEqual((status, unknown_status), (200, 200))
        self.assertEqual(payload, unknown_payload)
        output = captured.getvalue()
        self.assertIn("password reset requested; SMTP not configured", output)
        for leaked in ("token", "reset-password", ADMIN_EMAIL, "nobody@example.test", "https://compliance"):
            self.assertNotIn(leaked, output)
        with AppStore(test_dsn()).read(org_id=None) as connection:
            issued = connection.execute("SELECT count(*) AS n FROM password_reset_tokens").fetchone()["n"]
        self.assertEqual(issued, 1)

    def test_in_development_the_link_is_still_printed_for_local_use(self):
        server = self.start_development_server()
        captured = StringIO()
        with patch("sys.stdout", captured):
            server.json("POST", "/api/v1/auth/forgot-password", {"email": ADMIN_EMAIL}, BROWSER)
        self.assertIn("http://127.0.0.1:5001/reset-password?token=", captured.getvalue())


class ResetLinkTests(LiveServerCase):
    extra_env = {"NULLEXPERT_PUBLIC_URL": "https://compliance.example.com"}

    def request_reset(self, headers):
        captured = {}

        def capture(_store, _config, _org_id, _to_email, _name, reset_url):
            captured["url"] = reset_url

        with patch("src.appstore.auth._send_password_reset_email", side_effect=capture):
            status, _headers, _body = self.server.json(
                "POST", "/api/v1/auth/forgot-password", {"email": ADMIN_EMAIL}, headers,
            )
        self.assertEqual(status, 200)
        return captured["url"]

    def test_the_link_is_built_from_public_url_never_from_the_origin_header(self):
        url = self.request_reset({**BROWSER, "Origin": "https://evil.example"})
        self.assertTrue(url.startswith("https://compliance.example.com/reset-password?token="), url)
        self.assertNotIn("evil", url)

    def test_a_forged_forwarded_host_is_ignored_too(self):
        url = self.request_reset({**BROWSER, "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http"})
        self.assertTrue(url.startswith("https://compliance.example.com/reset-password?token="), url)


class ResetLinkDevelopmentTests(LiveServerCase):
    def test_development_falls_back_to_the_local_address_not_the_origin(self):
        captured = {}

        def capture(_store, _config, _org_id, _to_email, _name, reset_url):
            captured["url"] = reset_url

        with patch("src.appstore.auth._send_password_reset_email", side_effect=capture):
            self.server.json(
                "POST", "/api/v1/auth/forgot-password", {"email": ADMIN_EMAIL},
                {**BROWSER, "Origin": "https://evil.example"},
            )
        self.assertTrue(captured["url"].startswith("http://127.0.0.1:5001/reset-password?token="), captured["url"])


if __name__ == "__main__":
    unittest.main()
