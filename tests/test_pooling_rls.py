"""Tests for connection pooling, pool-safe RLS tenant isolation, session sliding
expiry under nullexpert_app, middleware rate limiting, and X-Request-ID headers.
"""

import threading
import time
import unittest
from unittest.mock import patch

import psycopg

from src.api.middleware import TokenBucketRateLimiter, make_request_id
from src.appstore import auth as auth_api
from src.appstore.pool import ConnectionPool, close_all_pools, close_pool, get_pool
from src.appstore.store import AppStore
from src.dashboard import app as dashboard_app
from tests.live_server import ADMIN_EMAIL, ADMIN_PASSWORD, LiveServer, build_state, seed_admin
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class MiddlewareUnitTests(unittest.TestCase):
    def test_make_request_id_format_and_uniqueness(self):
        ids = {make_request_id() for _ in range(50)}
        self.assertEqual(len(ids), 50)
        for rid in ids:
            self.assertRegex(rid, r"^[0-9a-f]{16}$")

    def test_token_bucket_allows_up_to_limit_then_rejects_with_retry_after(self):
        clock = FakeClock()
        limiter = TokenBucketRateLimiter(clock=clock)
        for _ in range(3):
            allowed, retry_after = limiter.allow("auth_login:127.0.0.1", limit=3, window_seconds=60)
            self.assertTrue(allowed)
            self.assertEqual(retry_after, 0)

        allowed, retry_after = limiter.allow("auth_login:127.0.0.1", limit=3, window_seconds=60)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)
        self.assertLessEqual(retry_after, 20)

        # Different IP or bucket is independent.
        allowed_other, _ = limiter.allow("auth_login:10.0.0.2", limit=3, window_seconds=60)
        self.assertTrue(allowed_other)
        allowed_bucket, _ = limiter.allow("public_trust:127.0.0.1", limit=3, window_seconds=60)
        self.assertTrue(allowed_bucket)

        # After 20s (1/3 of 60s window for limit=3), one token refills.
        clock.advance(20.0)
        allowed_again, retry_after = limiter.allow("auth_login:127.0.0.1", limit=3, window_seconds=60)
        self.assertTrue(allowed_again)
        self.assertEqual(retry_after, 0)

    def test_token_bucket_prunes_stale_and_bounds_memory(self):
        clock = FakeClock()
        limiter = TokenBucketRateLimiter(max_buckets=10, prune_interval=10.0, clock=clock)
        for idx in range(8):
            limiter.allow("bucket:ip-%d" % idx, limit=5, window_seconds=10)
        self.assertEqual(limiter.bucket_count(), 8)

        # Advance past stale threshold (max(window*2, 60) = 60s) and trigger prune.
        clock.advance(65.0)
        limiter.allow("bucket:fresh", limit=5, window_seconds=10)
        self.assertEqual(limiter.bucket_count(), 1)

        # Flood beyond max_buckets without advancing past stale threshold.
        for idx in range(25):
            clock.advance(0.1)
            limiter.allow("flood:ip-%d" % idx, limit=5, window_seconds=60)
        self.assertLessEqual(limiter.bucket_count(), 10)

    def test_token_bucket_is_thread_safe(self):
        clock = FakeClock()
        limiter = TokenBucketRateLimiter(clock=clock)
        limit = 15
        threads = 40
        barrier = threading.Barrier(threads)
        results = []
        lock = threading.Lock()

        def worker():
            barrier.wait(timeout=5)
            allowed, _ = limiter.allow("shared:127.0.0.1", limit=limit, window_seconds=60)
            with lock:
                results.append(allowed)

        pool = [threading.Thread(target=worker) for _ in range(threads)]
        for t in pool:
            t.start()
        for t in pool:
            t.join(timeout=10)

        self.assertEqual(len(results), threads)
        self.assertEqual(sum(1 for r in results if r), limit)

    def test_public_trust_subroutes_recognized_and_only_overview_is_cacheable(self):
        for path in (
            "/api/v1/public/trust",
            "/api/v1/public/trust/",
            "/api/v1/public/trust/acme-corp",
            "/api/v1/public/trust/acme-corp/nda",
            "/api/v1/public/trust/acme-corp/requests",
            "/api/v1/public/trust/share/tok123",
            "/api/v1/public/trust/share/tok123/files/file-1",
        ):
            self.assertIsNotNone(dashboard_app._PUBLIC_PAGE_PATTERN.match(path), path)

        # Only the top-level overview page may use shared caching.
        self.assertIsNotNone(dashboard_app._PUBLIC_TRUST_PAGE_CACHE_PATTERN.match("/api/v1/public/trust/acme-corp"))
        for uncacheable in (
            "/api/v1/public/trust/acme-corp/nda",
            "/api/v1/public/trust/acme-corp/requests",
            "/api/v1/public/trust/share/tok123",
            "/api/v1/public/trust/share/tok123/files/file-1",
        ):
            self.assertIsNone(dashboard_app._PUBLIC_TRUST_PAGE_CACHE_PATTERN.match(uncacheable), uncacheable)


class ConnectionPoolAndRLSTests(unittest.TestCase):
    def setUp(self):
        close_all_pools()
        self.super_dsn = test_dsn()
        self.app_dsn = test_app_dsn()
        migrated_database(self.super_dsn)
        AppStore(self.super_dsn).migrate()
        with psycopg.connect(self.super_dsn, autocommit=True) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()[0])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()[0])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, password_hash, created_at) "
                    "VALUES ('u-a', %s, 'Alice', 'alice@a.test', 'admin', 1, %s, '2026-01-01T00:00:00Z')",
                    (self.org_a, auth_api.hash_password("correct horse battery")),
                )
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, password_hash, created_at) "
                    "VALUES ('u-b', %s, 'Bob', 'bob@b.test', 'admin', 1, %s, '2026-01-01T00:00:00Z')",
                    (self.org_b, auth_api.hash_password("correct horse battery")),
                )
        self.addCleanup(close_all_pools)

    def test_pool_checkout_checkin_reuses_backend_and_recovers_from_terminated_backend(self):
        pool = ConnectionPool(self.app_dsn, max_size=2, max_lifetime=60.0)
        self.addCleanup(pool.close)

        with pool.connection() as conn1:
            pid1 = conn1.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
        self.assertEqual(pool.idle_count, 1)
        self.assertEqual(pool.in_use_count, 0)

        # Second checkout reuses the exact same Postgres backend.
        with pool.connection() as conn2:
            pid2 = conn2.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
        self.assertEqual(pid1, pid2)

        # Terminate the idle backend from outside (simulating DROP DATABASE WITH (FORCE)).
        with psycopg.connect(self.super_dsn, autocommit=True) as admin:
            admin.execute("SELECT pg_terminate_backend(%s)", (pid1,))

        # Pool transparently discards the dead socket and opens a healthy one.
        with pool.connection() as conn3:
            pid3 = conn3.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
        self.assertNotEqual(pid3, pid1)
        self.assertEqual(pool.idle_count, 1)

    def test_pool_discards_expired_connections(self):
        pool = ConnectionPool(self.app_dsn, max_size=2, max_lifetime=0.05)
        self.addCleanup(pool.close)

        with pool.connection() as conn1:
            pid1 = conn1.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
        time.sleep(0.08)
        with pool.connection() as conn2:
            pid2 = conn2.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
        self.assertNotEqual(pid1, pid2)

    def test_pool_bounded_concurrency_under_load(self):
        pool = ConnectionPool(self.app_dsn, max_size=3, max_lifetime=60.0)
        self.addCleanup(pool.close)

        active = 0
        peak = 0
        lock = threading.Lock()
        errors = []

        def worker():
            nonlocal active, peak
            try:
                with pool.connection() as conn:
                    with lock:
                        active += 1
                        peak = max(peak, active)
                    val = conn.execute("SELECT 1 AS n").fetchone()["n"]
                    self.assertEqual(val, 1)
                    time.sleep(0.02)
                    with lock:
                        active -= 1
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        self.assertEqual(errors, [])
        self.assertLessEqual(peak, 3)
        self.assertEqual(pool.in_use_count, 0)

    def test_tenant_isolation_across_reused_pooled_connection_under_nullexpert_app(self):
        store = AppStore(self.app_dsn, max_pool_size=1)
        self.addCleanup(store.close)

        with store.read(org_id=self.org_a) as conn:
            pid_a = conn.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
            emails_a = [row["email"] for row in conn.execute("SELECT email FROM users").fetchall()]
        self.assertEqual(emails_a, ["alice@a.test"])

        # Same socket (max_pool_size=1) now serves Org B: zero rows from Org A leak.
        with store.read(org_id=self.org_b) as conn:
            pid_b = conn.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
            emails_b = [row["email"] for row in conn.execute("SELECT email FROM users").fetchall()]
        self.assertEqual(pid_b, pid_a)
        self.assertEqual(emails_b, ["bob@b.test"])

        # Same socket now serves an org_id=None pre-auth login lookup!
        # Without NULLIF(current_setting('app.current_org', true), ''), ''::uuid
        # would fail here and IS NULL would evaluate to false.
        with store.read(org_id=None) as conn:
            pid_pre = conn.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
            row = conn.execute("SELECT id, org_id FROM users WHERE email = 'alice@a.test'").fetchone()
        self.assertEqual(pid_pre, pid_a)
        self.assertIsNotNone(row)
        self.assertEqual(str(row["org_id"]), self.org_a)

        # And a non-lookup tenant table (e.g. controls) with org_id=None returns nothing, never crashes.
        with store.read(org_id=None) as conn:
            self.assertEqual(conn.execute("SELECT 1 FROM controls").fetchall(), [])

        # Explicit pool close cleans out idle pooled sockets.
        store.close()
        close_pool(self.app_dsn)
        self.assertEqual(get_pool(self.app_dsn).idle_count, 0)
        close_pool(self.app_dsn)

        # Reference-counted AppStore.close() keeps the shared pool alive until
        # the last AppStore referencing the DSN closes (isolated via
        # application_name so unclosed stores from earlier tests in the same
        # process do not affect the refcount).
        sep = "&" if "?" in self.app_dsn else "?"
        isolated_dsn = self.app_dsn + sep + "application_name=vestra_pool_refcount_test"
        s1 = AppStore(isolated_dsn, max_pool_size=1)
        s2 = AppStore(isolated_dsn, max_pool_size=1)
        self.addCleanup(s1.close)
        self.addCleanup(s2.close)
        with s1.read(org_id=self.org_a) as conn:
            self.assertEqual(conn.execute("SELECT 1 AS n").fetchone()["n"], 1)
        self.assertEqual(get_pool(isolated_dsn).idle_count, 1)
        s1.close()
        self.assertEqual(get_pool(isolated_dsn).idle_count, 1)
        s2.close()
        self.assertEqual(get_pool(isolated_dsn).idle_count, 0)
        close_pool(isolated_dsn)

    def test_resolve_session_sliding_expiry_updates_under_nullexpert_app(self):
        store = AppStore(self.app_dsn, max_pool_size=1)
        self.addCleanup(store.close)

        _actor, token, org_id = auth_api.login_with_password(
            store, "alice@a.test", "correct horse battery", "unit-test"
        )
        self.assertEqual(org_id, self.org_a)

        # Rewind last_seen_at to the past and expires_at to a near-future
        # timestamp so sliding forward moves both columns.
        old_seen = "2026-01-01T00:00:00Z"
        near_future = auth_api._future(auth_api.timedelta(minutes=5))
        with psycopg.connect(self.super_dsn, autocommit=True) as admin:
            admin.execute(
                "UPDATE sessions SET last_seen_at = %s, expires_at = %s WHERE user_id = 'u-a'",
                (old_seen, near_future),
            )

        # Warm the single pooled connection with an org-scoped query first to
        # verify sliding expiry works even on a reused connection where
        # current_setting('app.current_org', true) is '' rather than NULL.
        with store.read(org_id=self.org_b) as conn:
            conn.execute("SELECT 1 FROM users").fetchall()

        resolved = auth_api.resolve_session(store, token)
        self.assertIsNotNone(resolved)
        resolved_actor, resolved_org = resolved
        self.assertEqual(resolved_actor.user_id, "u-a")
        self.assertEqual(resolved_org, self.org_a)

        # Verify via superuser that last_seen_at and expires_at actually moved forward!
        with psycopg.connect(self.super_dsn, autocommit=True) as admin:
            row = admin.execute(
                "SELECT last_seen_at, expires_at FROM sessions WHERE user_id = 'u-a'"
            ).fetchone()
        self.assertIsNotNone(row)
        new_seen, new_expires = row
        self.assertGreater(new_seen, old_seen, "resolve_session() must update last_seen_at under nullexpert_app")
        self.assertGreater(new_expires, near_future, "resolve_session() must slide expires_at forward under nullexpert_app")

        # Verify sessions_login_touch is inert once app.current_org is set:
        # Org B cannot update Org A's session!
        with store.read(org_id=self.org_b) as conn:
            result = conn.execute(
                "UPDATE sessions SET last_seen_at = '2000-01-01T00:00:00Z' WHERE user_id = 'u-a'"
            )
            conn.commit()
            self.assertEqual(result.rowcount, 0)

    def test_migration_0051_performance_indexes_exist(self):
        expected = {
            "idx_controls_org_framework",
            "idx_control_documents_org_control",
            "idx_control_policies_org_control",
            "idx_evidence_snapshots_org_module_id",
            "idx_documents_org_status",
            "idx_policies_org_status",
            "idx_information_requests_org_audit",
        }
        with psycopg.connect(self.super_dsn, autocommit=True) as conn:
            present = {
                row[0]
                for row in conn.execute(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = 'public'"
                ).fetchall()
            }
        self.assertTrue(expected.issubset(present), "Missing indexes: %s" % sorted(expected - present))


class HttpMiddlewareIntegrationTests(unittest.TestCase):
    def setUp(self):
        close_all_pools()
        patcher = patch("src.dashboard.app.DashboardHandler.log_message")
        patcher.start()
        self.addCleanup(patcher.stop)
        seed_admin()
        self.state = build_state()
        self.server = LiveServer(self.state).start()
        self.addCleanup(self.server.stop)
        self.addCleanup(close_all_pools)

    def test_responses_carry_x_request_id(self):
        seen = set()
        for path in ("/api/health", "/api/nope", "/api/v1/session"):
            _status, headers, _body = self.server.request("GET", path)
            rid = headers.get("x-request-id", "")
            self.assertRegex(rid, r"^[0-9a-f]{16}$", path)
            seen.add(rid)
        self.assertEqual(len(seen), 3)

    def test_login_rate_limiting_returns_429_with_retry_after_and_respects_disable_flag(self):
        self.state.config["dashboard"]["rate_limits"] = {
            "auth_login": {"limit": 2, "window_seconds": 60},
        }
        for _ in range(2):
            status, _headers, _payload = self.server.json(
                "POST", "/api/v1/auth/login", {"email": ADMIN_EMAIL, "password": "wrong-password"}
            )
            self.assertEqual(status, 401)

        status, headers, payload = self.server.json(
            "POST", "/api/v1/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
        )
        self.assertEqual(status, 429)
        self.assertEqual(payload["error"], "rate_limited")
        self.assertGreaterEqual(int(headers["retry-after"]), 1)
        self.assertRegex(headers.get("x-request-id", ""), r"^[0-9a-f]{16}$")

        # Disabling rate limiting lets the login succeed immediately.
        self.state.config["dashboard"]["rate_limit_disabled"] = True
        status, _headers, _cookie = self.server.login()
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
