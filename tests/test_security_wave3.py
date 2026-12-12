"""Wave 2A security, data-integrity, OpenAPI, and Vestra brand regression tests.

Pure unit tests (no live Postgres instance required) covering:
- Trusted-proxy client IP resolution & anti-spoofing (`resolve_client_ip`)
- MCP JSON-RPC 2.0 rate limiting (-32029) & webhook ingestion rate limiting
- SSO email_verified strict default, allowed_domains, and org-scoped visibility
- Asynchronous password reset email dispatch (timing side-channel mitigation)
- Cross-org user-ID savepoint retry & email conflict handling
- Shared AppStore pool reference-counted close & deferred audit entity_id/summary
- OpenAPI path parameter typing and binary/text/JSON export media types
- Scoped audit exception sorting & MCP token tenant-scoped throttled last_used_at
- Migration 0059 RLS policy hardening (no overly broad public UPDATE policies)
- Production S3 FileStore startup validation and Vestra user-facing brand copy
"""

import io
import json
import os
import re
import threading
import time
import unittest
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from http.client import HTTPMessage
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psycopg

from src.api.middleware import TokenBucketRateLimiter
from src.api.openapi import build_openapi_spec
from src.api.routes import build_router
from src.appstore import access_reviews as access_reviews_api
from src.appstore import admin as admin_api
from src.appstore import audit_package as audit_package_api
from src.appstore import audits as audits_api
from src.appstore import auth as auth_api
from src.appstore import dpdp as dpdp_api
from src.appstore import evidence as evidence_api
from src.appstore import mcp_tokens as mcp_tokens_api
from src.appstore import monitors as monitors_api
from src.appstore import notifications as notifications_api
from src.appstore import system_description as sd_api
from src.appstore.errors import ConflictError
from src.appstore.store import Actor, AppStore
from src.dashboard.app import (
    BUCKET_RATE_LIMITS,
    MCP_RATE_LIMITED_CODE,
    SERVER_NAME,
    DashboardHandler,
    resolve_client_ip,
)
from src.production import enforce_production, production_problems

ROOT = Path(__file__).resolve().parents[1]


class ClientIpResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_env = os.environ.pop("NULLEXPERT_TRUSTED_PROXIES", None)

    def tearDown(self) -> None:
        if self._orig_env is None:
            os.environ.pop("NULLEXPERT_TRUSTED_PROXIES", None)
        else:
            os.environ["NULLEXPERT_TRUSTED_PROXIES"] = self._orig_env

    def test_ignores_forwarded_headers_when_no_trusted_proxies_configured(self) -> None:
        headers = {"X-Forwarded-For": "198.51.100.10", "X-Real-IP": "198.51.100.20"}
        self.assertEqual(resolve_client_ip("127.0.0.1", headers, {}), "127.0.0.1")
        self.assertEqual(resolve_client_ip("203.0.113.5", headers, {}), "203.0.113.5")

    def test_untrusted_peer_cannot_spoof_forwarded_headers_even_when_proxies_configured(self) -> None:
        config = {"dashboard": {"trusted_proxies": ["172.18.0.0/16"]}}
        headers = {"X-Forwarded-For": "198.51.100.99", "X-Real-IP": "198.51.100.88"}
        self.assertEqual(resolve_client_ip("203.0.113.5", headers, config), "203.0.113.5")

    def test_trusted_proxy_uses_rightmost_untrusted_ip_defeating_left_spoofing(self) -> None:
        config = {"dashboard": {"trusted_proxies": ["172.18.0.0/16", "10.0.0.0/8"]}}
        headers = {"X-Forwarded-For": "1.2.3.4, 203.0.113.7, 172.18.0.2"}
        self.assertEqual(resolve_client_ip("172.18.0.10", headers, config), "203.0.113.7")

    def test_trusted_proxy_falls_back_to_x_real_ip_and_handles_ipv4_mapped_ipv6(self) -> None:
        config = {"dashboard": {"trusted_proxies": ["172.18.0.0/16"]}}
        self.assertEqual(
            resolve_client_ip("::ffff:172.18.0.10", {"x-real-ip": "198.51.100.42"}, config),
            "198.51.100.42",
        )

    def test_env_var_trusted_proxies_is_honored(self) -> None:
        os.environ["NULLEXPERT_TRUSTED_PROXIES"] = "127.0.0.1/32"
        self.assertEqual(
            resolve_client_ip("127.0.0.1", {"X-Forwarded-For": "198.51.100.55"}, {}),
            "198.51.100.55",
        )

    def test_multi_header_x_forwarded_for_joins_all_values_defeating_first_header_spoofing(self) -> None:
        config = {"dashboard": {"trusted_proxies": ["172.18.0.0/16"]}}
        headers = HTTPMessage()
        headers.add_header("X-Forwarded-For", "1.2.3.4")
        headers.add_header("X-Forwarded-For", "203.0.113.88, 172.18.0.5")
        self.assertEqual(resolve_client_ip("172.18.0.10", headers, config), "203.0.113.88")

    def test_multi_header_x_real_ip_prefers_last_proxy_appended_value(self) -> None:
        config = {"dashboard": {"trusted_proxies": ["172.18.0.0/16"]}}
        headers = HTTPMessage()
        headers.add_header("X-Real-IP", "1.2.3.4")
        headers.add_header("X-Real-IP", "198.51.100.77")
        self.assertEqual(resolve_client_ip("172.18.0.10", headers, config), "198.51.100.77")


class RateLimitingAndMcpTests(unittest.TestCase):
    def _invoke(self, handler_state, method: str, path: str, body: bytes = b"", headers=None):
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = {"Content-Type": "application/json", **(headers or {})}
        if body:
            handler.headers["Content-Length"] = str(len(body))
        handler.rfile = BytesIO(body)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=handler_state)
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].setdefault(key, []).append(value)
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *a, **k: response.update(status=status)
        getattr(handler, "do_%s" % method)()
        return response, handler.wfile.getvalue()

    def test_server_name_is_vestra_and_bucket_limits_are_configured(self) -> None:
        self.assertEqual(SERVER_NAME, "Vestra")
        self.assertLessEqual(BUCKET_RATE_LIMITS["auth_login"][0], 15)
        self.assertLessEqual(BUCKET_RATE_LIMITS["auth_forgot_password"][0], 10)
        self.assertIn("webhook_ingest", BUCKET_RATE_LIMITS)
        self.assertIn("mcp_rpc", BUCKET_RATE_LIMITS)

    def test_mcp_rate_limit_returns_jsonrpc_error_and_retry_after(self) -> None:
        router = build_router()
        config = {
            "dashboard": {
                "rate_limits": {"mcp_rpc": {"limit": 1, "window_seconds": 60}},
            }
        }
        state = SimpleNamespace(
            app_store=MagicMock(),
            store=None,
            config=config,
            router=router,
            rate_limiter=TokenBucketRateLimiter(),
            file_store=None,
        )
        # First call passes the rate limiter (fails Bearer auth cleanly with 401/JSON-RPC).
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8")
        first_resp, _ = self._invoke(state, "POST", "/api/v1/mcp", body=payload)
        self.assertNotEqual(first_resp["status"], 429)

        # Second call hits mcp_rpc limit and returns HTTP 429 + JSON-RPC 2.0 -32029.
        second_resp, raw = self._invoke(state, "POST", "/api/v1/mcp", body=payload)
        self.assertEqual(second_resp["status"], 429)
        self.assertIn("Retry-After", second_resp["headers"])
        body = json.loads(raw.decode("utf-8"))
        self.assertEqual(body["jsonrpc"], "2.0")
        self.assertIsNone(body["id"])
        self.assertEqual(body["error"]["code"], MCP_RATE_LIMITED_CODE)

    def test_webhook_ingest_rate_limit_returns_429(self) -> None:
        router = build_router()
        config = {
            "dashboard": {
                "rate_limits": {"webhook_ingest": {"limit": 1, "window_seconds": 60}},
            }
        }
        # Patch ingest_webhook so first call doesn't touch Postgres.
        state = SimpleNamespace(
            app_store=MagicMock(),
            store=None,
            config=config,
            router=router,
            rate_limiter=TokenBucketRateLimiter(),
            file_store=None,
        )
        with patch("src.appstore.integration_ops.ingest_webhook", return_value={"accepted": True}):
            first_resp, _ = self._invoke(state, "POST", "/api/v1/webhooks/ingest/wh_1", body=b"{}")
            self.assertEqual(first_resp["status"], 202)
            second_resp, raw = self._invoke(state, "POST", "/api/v1/webhooks/ingest/wh_1", body=b"{}")
        self.assertEqual(second_resp["status"], 429)
        self.assertIn("Retry-After", second_resp["headers"])
        self.assertEqual(json.loads(raw.decode("utf-8"))["error"], "rate_limited")


class AuthHardeningTests(unittest.TestCase):
    def test_email_verification_defaults_to_strict_and_supports_opt_out(self) -> None:
        strict_provider = {"label": "Okta"}
        self.assertIsNotNone(auth_api._email_verification_error(strict_provider, {"sub": "1", "email": "a@b.test"}))
        self.assertIsNotNone(
            auth_api._email_verification_error(strict_provider, {"sub": "1", "email_verified": False})
        )
        self.assertIsNotNone(
            auth_api._email_verification_error(strict_provider, {"sub": "1", "email_verified": "false"})
        )
        self.assertIsNone(auth_api._email_verification_error(strict_provider, {"sub": "1", "email_verified": True}))
        self.assertIsNone(auth_api._email_verification_error(strict_provider, {"sub": "1", "email_verified": "true"}))

        opt_out_provider = {"label": "Entra", "require_verified_email": False}
        self.assertIsNone(auth_api._email_verification_error(opt_out_provider, {"sub": "1", "email": "a@b.test"}))
        # Explicit false is STILL refused even when require_verified_email=False.
        self.assertIsNotNone(
            auth_api._email_verification_error(opt_out_provider, {"sub": "1", "email_verified": False})
        )
        self.assertIsNotNone(
            auth_api._email_verification_error(opt_out_provider, {"sub": "1", "email_verified": "FALSE"})
        )

    def test_allowed_domains_enforcement(self) -> None:
        self.assertTrue(auth_api._email_domain_allowed({}, "anyone@anywhere.test"))
        provider = {"allowed_domains": ["Acme.Example", "@sub.acme.example"]}
        self.assertTrue(auth_api._email_domain_allowed(provider, "alice@acme.example"))
        self.assertTrue(auth_api._email_domain_allowed(provider, "bob@sub.acme.example"))
        self.assertFalse(auth_api._email_domain_allowed(provider, "mallory@evil.example"))
        self.assertFalse(auth_api._email_domain_allowed(provider, "not-an-email"))

    def test_password_reset_dispatches_asynchronously_when_smtp_configured(self) -> None:
        caller_thread = threading.current_thread().ident
        worker_threads = []
        started = threading.Event()
        release = threading.Event()

        def fake_send(_store, _config, _org_id, _to_email, _name, _reset_url):
            worker_threads.append(threading.current_thread().ident)
            started.set()
            release.wait(timeout=2.0)

        smtp_config = {"smtp": {"host": "smtp.example.test"}}
        with patch("src.appstore.auth._send_password_reset_email", side_effect=fake_send):
            t0 = time.monotonic()
            auth_api._dispatch_password_reset_email(
                None, smtp_config, "org-1", "a@example.test", "Alice", "https://app.vestra.example/reset?token=t"
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.5, "SMTP dispatch must not block the caller thread")
            self.assertTrue(started.wait(timeout=2.0))
            release.set()
            auth_api.wait_for_password_reset_emails(timeout=2.0)

        self.assertEqual(len(worker_threads), 1)
        self.assertNotEqual(worker_threads[0], caller_thread)

    def test_password_reset_email_uses_vestra_branding_and_no_em_dash(self) -> None:
        sent = {}
        with patch("src.appstore.mail.send_mail", side_effect=lambda cfg, to, subj, body: sent.update(subj=subj, body=body)):
            auth_api._send_password_reset_email(
                None, {"smtp": {"host": "smtp.example.test"}}, "org-1",
                "alice@example.test", "Alice", "https://app.vestra.example/reset?token=abc",
            )
        self.assertEqual(sent["subj"], "Reset your Vestra password")
        self.assertIn("Vestra", sent["body"])
        self.assertNotIn("NullExpert", sent["subj"] + sent["body"])
        self.assertNotIn("\u2014", sent["subj"] + sent["body"])


class _FakeUniqueViolation(psycopg.errors.UniqueViolation):
    def __init__(self, constraint_name: str):
        super().__init__("duplicate key value violates unique constraint %s" % constraint_name)
        self._diag = SimpleNamespace(constraint_name=constraint_name)

    @property
    def diag(self):
        return self._diag


class _FakeSavepointConnection:
    def __init__(self, existing_ids=None):
        self.existing_ids = set(existing_ids or ())
        self.savepoints = 0

    def execute(self, sql_text, params=()):
        if "SELECT 1 FROM users WHERE id = %s" in sql_text:
            hit = params[0] in self.existing_ids
            return SimpleNamespace(fetchone=lambda: {"1": 1} if hit else None)
        return SimpleNamespace(fetchone=lambda: None)

    @contextmanager
    def transaction(self):
        self.savepoints += 1
        yield


class UserIdAllocatorTests(unittest.TestCase):
    def test_retries_on_cross_org_users_pkey_collision(self) -> None:
        conn = _FakeSavepointConnection()
        tried = []

        def insert_fn(candidate_id: str) -> None:
            tried.append(candidate_id)
            if candidate_id == "jane-doe":
                raise _FakeUniqueViolation("users_pkey")

        allocated = admin_api.insert_user_with_unique_id(conn, "org-b", "Jane Doe", insert_fn)
        self.assertEqual(allocated, "jane-doe-2")
        self.assertEqual(tried, ["jane-doe", "jane-doe-2"])
        self.assertEqual(conn.savepoints, 2)

    def test_maps_cross_org_email_collision_to_conflict_error(self) -> None:
        conn = _FakeSavepointConnection()

        def insert_fn(_candidate_id: str) -> None:
            raise _FakeUniqueViolation("users_email_key")

        with self.assertRaises(ConflictError) as caught:
            admin_api.insert_user_with_unique_id(conn, "org-b", "Jane Doe", insert_fn)
        self.assertEqual(caught.exception.detail, {"field": "email"})
        self.assertNotIn("users_email_key", str(caught.exception))

    def test_list_sso_providers_hides_other_orgs_providers(self) -> None:
        class _FakeStore:
            @contextmanager
            def read(self, org_id=None):
                yield MagicMock()

        actor = Actor("u-1", "Admin", "admin", "org-a", permissions=frozenset({"org_settings:manage"}))
        config = {
            "sso": {
                "global_idp": {"label": "Global"},
                "org_a_idp": {"label": "Org A Okta", "org_id": "org-a"},
                "org_b_idp": {"label": "Org B Entra", "org_id": "org-b"},
            }
        }
        providers = admin_api.list_sso_providers(_FakeStore(), actor, "org-a", config)
        self.assertEqual([p["id"] for p in providers], ["global_idp", "org_a_idp"])


class StorePoolAndDpdpTests(unittest.TestCase):
    def test_closing_one_store_does_not_close_shared_pool_until_last_ref(self) -> None:
        fake_pool = MagicMock()
        refs = {}

        def fake_acquire(dsn):
            refs[dsn] = refs.get(dsn, 0) + 1

        def fake_release(dsn):
            refs[dsn] = max(0, refs.get(dsn, 1) - 1)
            if refs[dsn] == 0:
                fake_pool.close()

        with patch("src.appstore.store.acquire_store_ref", side_effect=fake_acquire), \
                patch("src.appstore.store.release_store_ref", side_effect=fake_release):
            s1 = AppStore("postgresql://u:p@localhost/test_refcount")
            s2 = AppStore("postgresql://u:p@localhost/test_refcount")
            s1.close()
            fake_pool.close.assert_not_called()
            s2.close()
            fake_pool.close.assert_called_once()

    def test_store_write_resolves_callable_entity_id_and_summary_after_body(self) -> None:
        executed = []

        class _FakeConn:
            closed = False

            def execute(self, sql_text, params=()):
                executed.append((sql_text, params))

            def commit(self):
                executed.append(("COMMIT", ()))

            def rollback(self):
                executed.append(("ROLLBACK", ()))

        fake_conn = _FakeConn()
        fake_pool = MagicMock()
        fake_pool.checkout.return_value = fake_conn
        store = AppStore.__new__(AppStore)
        store._pool = lambda: fake_pool

        holder = {"ref": ""}
        actor = Actor("u-1", "Privacy Lead", "admin", "org-1")
        with store.write(
            actor, "rights_request.create", "rights_request",
            lambda: holder["ref"], org_id="org-1",
            summary=lambda: "Logged %s" % holder["ref"],
        ):
            holder["ref"] = "DSR-0007"

        audit_insert = [params for sql_text, params in executed if "INSERT INTO audit_events" in sql_text]
        self.assertEqual(len(audit_insert), 1)
        self.assertEqual(audit_insert[0][5], "DSR-0007")
        self.assertEqual(audit_insert[0][6], "Logged DSR-0007")

    def test_dpdp_create_request_allocates_sequence_inside_write_not_read(self) -> None:
        import inspect
        source = inspect.getsource(dpdp_api.create_request)
        self.assertNotIn("store.read", source)
        self.assertLess(source.index("derive_principal_ref"), source.index("_next_seq"))


class OpenApiSchemaFixTests(unittest.TestCase):
    def test_trust_center_request_id_is_string_and_exports_have_exact_media_types(self) -> None:
        spec = build_openapi_spec(build_router(), config={"dashboard": {"public_url": "https://app.vestra.example"}})
        paths = spec["paths"]

        for action in ("approve", "deny", "revoke"):
            tc_path = "/api/v1/trust-center/access-requests/{request_id}/%s" % action
            tc_params = {p["name"]: p["schema"]["type"] for p in paths[tc_path]["post"]["parameters"]}
            self.assertEqual(tc_params["request_id"], "string", tc_path)

        ar_params = {
            p["name"]: p["schema"]["type"]
            for p in paths["/api/v1/access-requests/{request_id}/approve"]["post"]["parameters"]
        }
        self.assertEqual(ar_params["request_id"], "integer")

        ir_params = {
            p["name"]: p["schema"]["type"]
            for p in paths["/api/v1/information-requests/{request_id}/submit"]["post"]["parameters"]
        }
        self.assertEqual(ir_params["request_id"], "integer")

        audit_export = paths["/api/v1/audits/{audit_id}/export"]["get"]["responses"]["200"]["content"]
        self.assertIn("application/zip", audit_export)

        sd_export = paths["/api/v1/soc2/system-description/export"]["get"]["responses"]["200"]["content"]
        self.assertIn("text/markdown", sd_export)

        q_export = paths["/api/v1/questionnaires/{questionnaire_id}/export"]["get"]["responses"]["200"]["content"]
        self.assertIn("application/json", q_export)


class AuditPackageAndMcpRlsTests(unittest.TestCase):
    def test_active_entity_exceptions_sorts_by_test_id_and_resource_key(self) -> None:
        rows = [
            {"id": "2", "test_id": "github_branch_protection", "resource_key": "repo-b", "status": "active", "revoked_at": None, "expires_at": "2099-01-01T00:00:00Z"},
            {"id": "1", "test_id": "aws_s3_public_access", "resource_key": "bucket-a", "status": "active", "revoked_at": None, "expires_at": "2099-01-01T00:00:00Z"},
            {"id": "3", "test_id": "github_branch_protection", "resource_key": "repo-a", "status": "active", "revoked_at": None, "expires_at": "2099-01-01T00:00:00Z"},
        ]

        class _FakeConn:
            def execute(self, sql_text, params=()):
                if "to_regclass" in sql_text:
                    return SimpleNamespace(fetchone=lambda: {"exists": True})
                return SimpleNamespace(fetchall=lambda: rows)

        ordered = audit_package_api._active_entity_exceptions(_FakeConn(), "org-1", "2026-01-01T00:00:00Z")
        self.assertEqual([r["id"] for r in ordered], ["1", "3", "2"])

    def test_mcp_token_auth_updates_last_used_only_under_tenant_org_and_throttles(self) -> None:
        future_exp = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(timespec="seconds").replace("+00:00", "Z")
        recent_used = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat(timespec="seconds").replace("+00:00", "Z")
        stale_used = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat(timespec="seconds").replace("+00:00", "Z")

        def run_with_last_used(last_used_val):
            calls = []
            row = {
                "id": "tok-1",
                "org_id": "org-tenant-1",
                "name": "Cursor",
                "token_prefix": "vst_mcp_abcd1234",
                "scope": "read_only",
                "created_by_user_id": "u-1",
                "expires_at": future_exp,
                "last_used_at": last_used_val,
                "revoked_at": None,
                "created_at": "2026-01-01T00:00:00Z",
            }

            class _FakeStore:
                @contextmanager
                def read(self, org_id=None):
                    class _Conn:
                        def execute(self, sql_text, params=()):
                            calls.append((org_id, sql_text))
                            if sql_text.startswith("SELECT"):
                                return SimpleNamespace(fetchone=lambda: row)
                            return SimpleNamespace(fetchone=lambda: None)

                        def commit(self):
                            calls.append((org_id, "COMMIT"))

                    yield _Conn()

            result = mcp_tokens_api.authenticate_token(_FakeStore(), "vst_mcp_abcdefghijklmnop")
            return result, calls

        # 1. First use (None): SELECT under org_id=None, UPDATE under org_id='org-tenant-1'.
        res1, calls1 = run_with_last_used(None)
        self.assertIsNotNone(res1)
        update_calls_1 = [(o, s) for o, s in calls1 if s.startswith("UPDATE")]
        self.assertEqual(len(update_calls_1), 1)
        self.assertEqual(update_calls_1[0][0], "org-tenant-1")

        # 2. Recent use (10s ago): throttled, ZERO UPDATE queries.
        res2, calls2 = run_with_last_used(recent_used)
        self.assertIsNotNone(res2)
        self.assertEqual(res2["last_used_at"], recent_used)
        self.assertEqual([s for _, s in calls2 if s.startswith("UPDATE")], [])

        # 3. Stale use (120s ago): updates under tenant org_id.
        res3, calls3 = run_with_last_used(stale_used)
        self.assertIsNotNone(res3)
        update_calls_3 = [(o, s) for o, s in calls3 if s.startswith("UPDATE")]
        self.assertEqual(len(update_calls_3), 1)
        self.assertEqual(update_calls_3[0][0], "org-tenant-1")

    def test_webhook_trigger_accepted_by_evidence_and_audit_samples(self) -> None:
        captured_sql = []

        class _FakeConn:
            def execute(self, sql_text, params=()):
                captured_sql.append((sql_text, params))
                return SimpleNamespace(fetchone=lambda: {"id": 42}, fetchall=lambda: [])

        class _FakeStore:
            @contextmanager
            def write(self, *args, **kwargs):
                yield _FakeConn()

        actor = Actor("u-1", "System", "admin", "org-1")
        started = evidence_api.start_run(_FakeStore(), actor, "org-1", "webhook", 1)
        self.assertEqual(started["id"], 42)
        self.assertEqual(captured_sql[0][1][1], "webhook")

        with self.assertRaises(ValueError):
            evidence_api.start_run(_FakeStore(), actor, "org-1", "bogus", 1)

        sample_sql = []

        class _SampleConn:
            def execute(self, sql_text, params=()):
                sample_sql.append(sql_text)
                return SimpleNamespace(fetchall=lambda: [])

        audits_api._samples(_SampleConn(), "org-1", 10)
        self.assertEqual(len(sample_sql), 1)
        self.assertIn("r.trigger != 'demo'", sample_sql[0])
        self.assertNotIn("r.trigger IN ('manual', 'scheduled')", sample_sql[0])

    def test_migration_0059_drops_all_three_public_update_policies_without_grants(self) -> None:
        sql_path = ROOT / "src" / "appstore" / "migrations" / "0059_security_rls_hardening.sql"
        text = sql_path.read_text(encoding="utf-8")
        cleaned = re.sub(r"--[^\n]*", "", text)
        self.assertIn("DROP POLICY IF EXISTS integration_webhooks_public_update ON integration_webhooks", cleaned)
        self.assertIn("DROP POLICY IF EXISTS trust_share_tokens_public_update ON trust_share_tokens", cleaned)
        self.assertIn("DROP POLICY IF EXISTS mcp_tokens_public_update ON mcp_tokens", cleaned)
        self.assertNotRegex(cleaned, r"(?i)\bGRANT\b")


class ProductionAndBrandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = {k: os.environ.get(k) for k in (
            "NULLEXPERT_STORAGE_BACKEND",
            "NULLEXPERT_S3_BUCKET",
            "NULLEXPERT_S3_ACCESS_KEY_ID",
            "NULLEXPERT_S3_SECRET_ACCESS_KEY",
            "NULLEXPERT_S3_REGION",
            "NULLEXPERT_CONNECTOR_SECRET_KEY",
        )}
        for k in self._saved:
            os.environ.pop(k, None)

    def tearDown(self) -> None:
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_production_problems_validates_s3_storage_config_without_leaking_secrets(self) -> None:
        os.environ["NULLEXPERT_CONNECTOR_SECRET_KEY"] = "x" * 32
        os.environ["NULLEXPERT_STORAGE_BACKEND"] = "s3"
        config = {
            "environment": "production",
            "storage": {
                "postgres_dsn": "postgresql://nullexpert:OwnerStrongPass123!@db.internal:5432/vestra?sslmode=require",
                "postgres_app_dsn": "postgresql://nullexpert_app:AppStrongPass123!@db.internal:5432/vestra?sslmode=require",
            },
            "dashboard": {
                "public_url": "https://app.vestra.example",
                "api_allowed_networks": ["127.0.0.1/32"],
            },
        }
        problems = production_problems(config, check_database=False)
        self.assertTrue(any("NULLEXPERT_STORAGE_BACKEND=s3" in p for p in problems), problems)

        os.environ["NULLEXPERT_S3_BUCKET"] = "vestra-evidence-prod"
        os.environ["NULLEXPERT_S3_ACCESS_KEY_ID"] = "AKIAIOSFODNN7EXAMPLE"
        os.environ["NULLEXPERT_S3_SECRET_ACCESS_KEY"] = "test-s3-secret-placeholder-value"
        os.environ["NULLEXPERT_S3_REGION"] = "us-east-1"
        ok_problems = production_problems(config, check_database=False)
        self.assertEqual(ok_problems, [])

    def test_enforce_production_uses_vestra_brand(self) -> None:
        out = io.StringIO()
        with self.assertRaises(SystemExit):
            enforce_production({"environment": "production"}, out=out)
        self.assertIn("Vestra cannot start in production mode:", out.getvalue())
        self.assertNotIn("NullExpert", out.getvalue())

    def test_user_facing_domain_copy_uses_vestra_and_zero_em_dashes(self) -> None:
        subject, body = notifications_api.compose_digest(
            "Alice",
            [{"title": "Review policy", "detail": "Due soon", "href": "/policies", "due_at": "2026-06-01", "severity": "due_soon"}],
        )
        self.assertIn("Your Vestra digest:", subject)
        self.assertIn("Vestra", body)
        self.assertNotIn("NullExpert", subject + body)
        self.assertNotIn("\u2014", subject + body)

        self.assertEqual(access_reviews_api.DEFAULT_SYSTEM, "Vestra")
        self.assertEqual(access_reviews_api._SOURCE_LABELS["nullexpert_users"], "Vestra accounts")

        offboarding = next(m for m in monitors_api.MONITORS if m.id == "offboarding_completed")
        self.assertIn("Vestra", offboarding.description)
        self.assertNotIn("NullExpert", offboarding.description)

        md = sd_api.render_markdown(
            sections=[{"id": "DC5", "title": "Controls", "status": "approved", "content": "Text", "approved_by_name": "A", "approved_at": "2026-01-01"}],
            cuecs=[],
            subservice_orgs=[],
            changes=[],
            dc5={"criteria_total": 61, "applicable": 55, "not_applicable": 6},
            dc8={"not_applicable": [], "out_of_scope_categories": []},
            generated_on=date(2026, 6, 1),
        )
        self.assertIn("records in Vestra", md)
        self.assertIn("Vestra models 61 SOC 2 criteria", md)
        self.assertNotIn("NullExpert", md)
        self.assertNotIn("\u2014", md)

        fallback_html = (ROOT / "src" / "dashboard" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("<title>Vestra: frontend build missing</title>", fallback_html)
        self.assertNotIn("NullExpert", fallback_html)


if __name__ == "__main__":
    unittest.main()
