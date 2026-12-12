"""Tests for batched read paths and evidence query optimizations.

Verifies that:
1. Batched list_controls, framework_summary, list_documents, and list_policies
   return 100% identical shapes to their single-row counterparts.
2. SQL query counts are O(1) (constant and bounded independent of row count).
3. Evidence DISTINCT ON queries, window-function recent_snapshots, and
   record_run_results preserve exact semantics, truth boundaries, and RLS.
"""

import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Any, List, Optional

from src.appstore import controls as control_api
from src.appstore import document_files
from src.appstore import documents as document_api
from src.appstore import evidence
from src.appstore import monitors as monitor_api
from src.appstore import policies as policy_api
from src.appstore import seed_compliance
from src.appstore.file_store import LocalFileStore
from src.appstore.store import Actor, AppStore, utc_now
from src.checks.base import CheckResult
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class _CountingConnection:
    """Thin proxy around a psycopg connection that records every executed SQL statement."""

    def __init__(self, inner: Any, queries: List[str]) -> None:
        self._inner = inner
        self._queries = queries

    def execute(self, query: Any, params: Any = None, *args: Any, **kwargs: Any) -> Any:
        self._queries.append(str(query))
        return self._inner.execute(query, params, *args, **kwargs)

    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        inner_cursor = self._inner.cursor(*args, **kwargs)
        queries = self._queries

        class _CountingCursor:
            def __enter__(self_cur):
                inner_cursor.__enter__()
                return self_cur

            def __exit__(self_cur, *exc):
                return inner_cursor.__exit__(*exc)

            def execute(self_cur, query: Any, params: Any = None, *c_args: Any, **c_kwargs: Any) -> Any:
                queries.append(str(query))
                return inner_cursor.execute(query, params, *c_args, **c_kwargs)

            def __getattr__(self_cur, name: str) -> Any:
                return getattr(inner_cursor, name)

        return _CountingCursor()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class CountingAppStore(AppStore):
    """AppStore subclass that counts queries issued inside read() and write()."""

    def __init__(self, dsn: str) -> None:
        super().__init__(dsn)
        self.queries: List[str] = []

    def reset_queries(self) -> None:
        self.queries.clear()

    @contextmanager
    def read(self, org_id: Optional[str]):
        with super().read(org_id=org_id) as connection:
            yield _CountingConnection(connection, self.queries)

    @contextmanager
    def write(self, *args: Any, **kwargs: Any):
        with super().write(*args, **kwargs) as connection:
            yield _CountingConnection(connection, self.queries)


SAMPLE_USERS = [
    ("venkatesh", "Venkatesh C", "venkatesh@example.test", "admin"),
    ("alex-kennedy", "Alex Kennedy", "alex.kennedy@example.test", "approver"),
    ("priya-raman", "Priya Raman", "priya.raman@example.test", "owner"),
    ("ben-aldridge", "Ben Aldridge", "ben.aldridge@example.test", "employee"),
]


class QueryBatchingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = CountingAppStore(self.dsn)
        self.store.migrate()
        self.app_store = CountingAppStore(test_app_dsn())
        now = utc_now()
        with AppStore(self.dsn).read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Batch Org') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                for user_id, name, email, role in SAMPLE_USERS:
                    cur.execute(
                        "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                        "VALUES (%s, %s, %s, %s, %s, 1, 'user', %s)",
                        (user_id, self.org_id, name, email, role, now),
                    )
            connection.commit()
        seed_compliance.sync_catalogs(self.store, now, self.org_id)
        self.admin = self.store.actor_from_user_id(self.org_id, "venkatesh")
        self.author = self.store.actor_from_user_id(self.org_id, "priya-raman")
        self.approver = self.store.actor_from_user_id(self.org_id, "alex-kennedy")
        self.employee = self.store.actor_from_user_id(self.org_id, "ben-aldridge")

    # --------------------------------------------------------- controls tests

    def test_controls_list_and_summary_batch_queries_and_match_single_get(self) -> None:
        all_controls = control_api.list_controls(self.store, self.admin, self.org_id)
        self.assertGreaterEqual(len(all_controls), 180)

        # Link real + sample documents and approved + draft policies to several controls,
        # and assign owners so every prefetch path is exercised.
        doc_real = document_api.create_document(
            self.store, self.admin, self.org_id,
            {"title": "Firewall Evidence", "content": "verified rules", "owner_user_id": "priya-raman"},
        )
        doc_real = document_api.activate(self.store, self.admin, self.org_id, doc_real["id"])
        doc_sample = document_api.create_document(
            self.store, self.admin, self.org_id,
            {"title": "Sample Evidence", "content": "sample text", "origin": "sample"},
        )
        doc_sample = document_api.activate(self.store, self.admin, self.org_id, doc_sample["id"])

        pol_pub = policy_api.create_policy(
            self.store, self.author, self.org_id,
            {"title": "Access Policy", "body": "Policy body", "owner_user_id": "priya-raman"},
        )
        policy_api.submit(self.store, self.author, self.org_id, pol_pub["id"])
        policy_api.approve(self.store, self.approver, self.org_id, pol_pub["id"])
        policy_api.publish(self.store, self.approver, self.org_id, pol_pub["id"])

        pol_draft = policy_api.create_policy(
            self.store, self.author, self.org_id,
            {"title": "Draft Policy", "body": "Draft body", "owner_user_id": "alex-kennedy"},
        )

        target_a = all_controls[0]
        target_b = all_controls[1]
        target_c = all_controls[2]
        control_api.update_control(self.store, self.admin, self.org_id, target_a["id"], {"owner_user_id": "priya-raman"})
        control_api.link_document(self.store, self.admin, self.org_id, target_a["id"], doc_real["id"])
        control_api.link_document(self.store, self.admin, self.org_id, target_a["id"], doc_sample["id"])
        control_api.link_policy(self.store, self.admin, self.org_id, target_a["id"], pol_pub["id"])
        control_api.link_policy(self.store, self.admin, self.org_id, target_a["id"], pol_draft["id"])
        control_api.update_control(
            self.store, self.admin, self.org_id, target_a["id"], {"implementation_status": "implemented"}
        )

        control_api.update_control(
            self.store, self.admin, self.org_id, target_b["id"],
            {"owner_user_id": "alex-kennedy", "exception_note": "Out of scope", "implementation_status": "not_applicable"},
        )
        control_api.link_document(self.store, self.admin, self.org_id, target_c["id"], doc_sample["id"])
        soc2_sample = next(item for item in all_controls if "soc2" in item["framework_id"])
        control_api.update_control(
            self.store, self.admin, self.org_id, soc2_sample["id"], {"owner_user_id": "priya-raman"}
        )

        # Measure monitor_api.evaluate_all baseline query count once so we can verify
        # the control shaping overhead itself is tiny and O(1).
        self.store.reset_queries()
        with self.store.read(org_id=self.org_id) as conn:
            monitor_api.evaluate_all(conn, self.org_id)
        monitor_queries = len(self.store.queries)

        # Measure list_controls for ALL (~189) controls.
        self.store.reset_queries()
        batched_all = control_api.list_controls(self.store, self.admin, self.org_id)
        all_queries = len(self.store.queries)
        non_monitor_all = all_queries - monitor_queries
        self.assertLessEqual(
            non_monitor_all, 5,
            "list_controls for %d controls fired %d non-monitor queries (expected <= 5)" % (
                len(batched_all), non_monitor_all
            ),
        )

        # Measure list_controls for ONE framework (~61 controls) and assert same O(1) overhead.
        soc2_fw = next(item["framework_id"] for item in batched_all if "soc2" in item["framework_id"])
        self.store.reset_queries()
        batched_one = control_api.list_controls(self.store, self.admin, self.org_id, framework_id=soc2_fw)
        one_queries = len(self.store.queries)
        self.assertEqual(all_queries, one_queries, "Query count must be independent of control count")

        # Verify exact shape parity against single-row get_control().
        by_id = {item["id"]: item for item in batched_all}
        for cid in (target_a["id"], target_b["id"], target_c["id"], batched_one[0]["id"]):
            single = control_api.get_control(self.store, self.admin, self.org_id, cid)
            self.assertEqual(by_id[cid], single)

        # Truth boundary: sample doc does not prove target_c; real doc + published policy prove target_a.
        self.assertEqual(by_id[target_a["id"]]["evidence_count"], 2)
        self.assertEqual(by_id[target_a["id"]]["proving_evidence_count"], 1)
        self.assertEqual(by_id[target_a["id"]]["policy_count"], 2)
        self.assertEqual(by_id[target_a["id"]]["proving_policy_count"], 1)
        self.assertEqual(by_id[target_a["id"]]["readiness"], "ready")
        self.assertEqual(by_id[target_c["id"]]["evidence_count"], 1)
        self.assertEqual(by_id[target_c["id"]]["proving_evidence_count"], 0)

        # Measure framework_summary across all frameworks (~189 controls).
        self.store.reset_queries()
        summary = control_api.framework_summary(self.store, self.admin, self.org_id)
        summary_non_monitor = len(self.store.queries) - monitor_queries
        self.assertGreaterEqual(len(summary), 2)
        self.assertLessEqual(
            summary_non_monitor, 8,
            "framework_summary fired %d non-monitor queries (expected <= 8)" % summary_non_monitor,
        )
        total_across_frameworks = sum(fw["control_total"] for fw in summary)
        self.assertEqual(total_across_frameworks, len(batched_all))
        for fw in summary:
            self.assertIn("requirements", fw)
            self.assertIn("owner_name", fw)
            if fw["requirements"]:
                self.assertEqual(set(fw["requirements"][0].keys()), {"id", "code", "title", "position"})

        # Empty framework filter must return [] cleanly.
        self.assertEqual(control_api.list_controls(self.store, self.admin, self.org_id, framework_id="no-such-fw"), [])

    # -------------------------------------------------------- documents tests

    def test_documents_list_batches_queries_and_matches_single_get(self) -> None:
        controls = control_api.list_controls(self.store, self.admin, self.org_id)
        c1, c2 = controls[0]["id"], controls[1]["id"]

        with tempfile.TemporaryDirectory() as tmp:
            file_store = LocalFileStore(Path(tmp))
            created_ids = []
            for idx in range(2):
                doc = document_api.create_document(
                    self.store, self.admin, self.org_id,
                    {"title": "Doc %02d" % idx, "content": "Evidence %d" % idx, "owner_user_id": "priya-raman"},
                )
                control_api.link_document(self.store, self.admin, self.org_id, c1, doc["id"])
                document_files.attach(
                    self.store, file_store, self.admin, self.org_id, doc["id"],
                    {"filename": "proof-%d.txt" % idx, "content_type": "text/plain", "data_base64": "aGVsbG8="},
                )
                created_ids.append(doc["id"])

            self.store.reset_queries()
            list_small = document_api.list_documents(self.store, self.admin, self.org_id)
            queries_small = len(self.store.queries)
            self.assertLessEqual(queries_small, 5)

            # Add 18 more documents (total 20) with mixed states and control links.
            for idx in range(2, 20):
                doc = document_api.create_document(
                    self.store, self.admin, self.org_id,
                    {
                        "title": "Doc %02d" % idx,
                        "content": "Evidence %d" % idx,
                        "owner_user_id": "alex-kennedy" if idx % 2 else "priya-raman",
                    },
                )
                if idx % 3 == 0:
                    control_api.link_document(self.store, self.admin, self.org_id, c1, doc["id"])
                    control_api.link_document(self.store, self.admin, self.org_id, c2, doc["id"])
                if idx % 4 == 0:
                    document_api.activate(self.store, self.admin, self.org_id, doc["id"])
                created_ids.append(doc["id"])

            self.store.reset_queries()
            list_large = document_api.list_documents(self.store, self.admin, self.org_id)
            queries_large = len(self.store.queries)
            self.assertEqual(len(list_large), 20)
            self.assertEqual(
                queries_small, queries_large,
                "list_documents query count grew from %d to %d" % (queries_small, queries_large),
            )

            # Exact parity with single get_document().
            for doc in list_large[:6]:
                single = document_api.get_document(self.store, self.admin, self.org_id, doc["id"])
                self.assertEqual(doc, single)

    # --------------------------------------------------------- policies tests

    def test_policies_list_batches_queries_and_matches_single_get(self) -> None:
        def make_policy(idx: int, publish: bool = False) -> str:
            pol = policy_api.create_policy(
                self.store, self.author, self.org_id,
                {
                    "title": "Policy %02d" % idx,
                    "body": "Body for policy %d" % idx,
                    "owner_user_id": "priya-raman" if idx % 2 == 0 else "alex-kennedy",
                    "controls": ["10.2.1"] if idx % 2 == 0 else ["7.2.4", "8.4.2"],
                },
            )
            if publish:
                policy_api.submit(self.store, self.author, self.org_id, pol["id"])
                policy_api.approve(self.store, self.approver, self.org_id, pol["id"])
                policy_api.publish(self.store, self.approver, self.org_id, pol["id"])
                rows = policy_api.assignments(self.store, self.org_id, pol["id"])
                own = next(r for r in rows if r["user_id"] == self.employee.user_id)
                policy_api.acknowledge(self.store, self.employee, self.org_id, own["id"])
            return pol["id"]

        make_policy(0, publish=True)
        make_policy(1, publish=False)

        self.store.reset_queries()
        small_list = policy_api.list_policies(self.store, self.org_id)
        queries_small = len(self.store.queries)
        self.assertLessEqual(queries_small, 6)

        # Grow to 15 policies, including a published policy with a new v2 draft revision.
        revised_id = make_policy(2, publish=True)
        policy_api.create_version(self.store, self.author, self.org_id, revised_id, "Updated v2 body", "Annual review")
        for idx in range(3, 15):
            make_policy(idx, publish=(idx % 3 == 0))

        self.store.reset_queries()
        large_list = policy_api.list_policies(self.store, self.org_id)
        queries_large = len(self.store.queries)
        self.assertEqual(len(large_list), 15)
        self.assertEqual(
            queries_small, queries_large,
            "list_policies query count grew from %d to %d" % (queries_small, queries_large),
        )

        # Exact parity with get_policy().
        for pol in large_list:
            single = policy_api.get_policy(self.store, self.org_id, pol["id"])
            self.assertEqual(pol, single)

    # --------------------------------------------------------- evidence tests

    def test_record_run_results_batches_inserts_in_one_transaction_and_matches_record_result(self) -> None:
        run = evidence.start_run(self.app_store, self.admin, self.org_id, "manual", 4)
        r1 = CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-11-01T10:00:00Z", {"coverage": 100}, summary="OK")
        r2 = CheckResult("6.2.1", "github_branch_protection", "fail", "2026-11-01T10:01:00Z", {"findings": [{"repository": "app", "reason": "No PR review"}]}, summary="1 finding")
        r3 = CheckResult("4.2.1", "cloudflare_tls_minimum", "pass", "2026-11-01T10:02:00Z", {"zones": 2}, summary="TLS 1.2+")
        r4 = CheckResult("CC6.1", "entra_mfa_coverage", "pass", "2026-11-01T10:03:00Z", {"coverage": 100}, summary="OK")

        # Empty list should execute 0 queries.
        self.app_store.reset_queries()
        self.assertEqual(evidence.record_run_results(self.app_store, self.admin, self.org_id, run["id"], []), [])
        self.assertEqual(len(self.app_store.queries), 0)

        # Batch insert with mixed input forms (tuple, dict, bare CheckResult) under nullexpert_app RLS role.
        self.app_store.reset_queries()
        ids = evidence.record_run_results(
            self.app_store,
            self.admin,
            self.org_id,
            run["id"],
            [
                (r1, 12, 24),
                {"result": r2, "expected_interval_hours": 6, "stale_after_hours": 12},
                r3,
                r4,
            ],
            expected_interval_hours=24,
            stale_after_hours=48,
        )
        self.assertEqual(len(ids), 4)
        # Single multi-row INSERT INTO evidence_snapshots inside the write transaction.
        self.assertEqual(len(self.app_store.queries), 1)
        events = self.store.audit_events(self.org_id, "check_run", str(run["id"]), limit=10)
        self.assertTrue(any(ev["action"] == "evidence.record_run_results" for ev in events))

        with self.store.read(org_id=self.org_id) as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_snapshots WHERE id = ANY(%s) ORDER BY id", (ids,)
            ).fetchall()
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0]["evidence_sha256"], evidence.digest_for(r1.as_dict()))
        self.assertEqual(rows[0]["expected_interval_hours"], 12)
        self.assertEqual(rows[0]["stale_after_hours"], 24)
        self.assertEqual(rows[1]["evidence_sha256"], evidence.digest_for(r2.as_dict()))
        self.assertEqual(rows[1]["expected_interval_hours"], 6)
        self.assertEqual(rows[2]["expected_interval_hours"], 24)
        self.assertEqual(rows[2]["stale_after_hours"], 48)

    def test_evidence_distinct_on_and_display_view_single_query(self) -> None:
        # Older real run vs newer demo run: real MUST win in display_view().
        real_run = evidence.start_run(self.store, self.admin, self.org_id, "manual", 2)
        evidence.record_run_results(
            self.store, self.admin, self.org_id, real_run["id"],
            [
                CheckResult("4.2.1", "cloudflare_tls_minimum", "fail", "2026-11-01T09:00:00Z", {}, summary="Old fail"),
                CheckResult("4.2.1", "cloudflare_tls_minimum", "pass", "2026-11-01T10:00:00Z", {}, summary="Real pass"),
            ],
        )
        demo_run = evidence.start_run(self.store, self.admin, self.org_id, "demo", 2)
        evidence.record_run_results(
            self.store, self.admin, self.org_id, demo_run["id"],
            [
                CheckResult("4.2.1", "cloudflare_tls_minimum", "fail", "2026-11-02T10:00:00Z", {}, summary="Newer demo"),
                CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-11-02T10:00:00Z", {}, summary="Demo only"),
            ],
        )

        self.app_store.reset_queries()
        shown = evidence.display_view(self.app_store, self.org_id)
        self.assertEqual(len(self.app_store.queries), 1)
        self.assertEqual(shown["4.2.1"]["cloudflare_tls_minimum"]["status"], "pass")
        self.assertFalse(shown["4.2.1"]["cloudflare_tls_minimum"]["is_demo"])
        self.assertEqual(shown["8.4.2"]["entra_mfa_coverage"]["status"], "pass")
        self.assertTrue(shown["8.4.2"]["entra_mfa_coverage"]["is_demo"])

        self.app_store.reset_queries()
        real_only = evidence.latest_by_control_module(self.app_store, self.org_id, include_demo=False)
        self.assertEqual(len(self.app_store.queries), 1)
        self.assertIn("4.2.1", real_only)
        self.assertNotIn("8.4.2", real_only)

        self.app_store.reset_queries()
        by_module = evidence.latest_real_run_by_module(self.app_store, self.org_id)
        self.assertEqual(len(self.app_store.queries), 1)
        self.assertEqual(set(by_module.keys()), {"cloudflare_tls_minimum"})
        self.assertEqual(by_module["cloudflare_tls_minimum"]["status"], "pass")

    def test_recent_snapshots_window_function_preserves_review_due_and_is_single_query(self) -> None:
        with self.store.read(org_id=self.org_id) as conn:
            conn.execute(
                "INSERT INTO org_settings (org_id, observation_review_window) VALUES (%s, '24h')",
                (self.org_id,),
            )
            conn.commit()

        def rec(day: str, status: str, trigger: str, control: str = "4.2.1") -> None:
            run = evidence.start_run(self.store, self.admin, self.org_id, trigger, 1)
            payload = {"findings": [{"zone": "edge.invalid", "reason": "TLS 1.0"}]} if status == "fail" else {}
            error = "upstream timeout" if status == "check_failed" else None
            res = CheckResult(control, "cloudflare_tls_minimum", status, "2026-11-%sT12:00:00Z" % day, payload, error=error)
            evidence.record_result(self.store, self.admin, self.org_id, run, res, 24, 48)

        # Streak 1: fail (day 01) -> demo pass (day 02, ignored) -> check_failed (day 03, ignored) -> fail (day 04)
        rec("01", "fail", "manual")
        rec("02", "pass", "demo")
        rec("03", "check_failed", "scheduled")
        rec("04", "fail", "scheduled")

        self.app_store.reset_queries()
        snaps = evidence.recent_snapshots(self.app_store, self.org_id, limit=24)
        self.assertEqual(len(self.app_store.queries), 1)
        self.assertEqual(snaps[0]["review_due_at"], "2026-11-02T12:00:00+00:00")
        self.assertEqual(snaps[0]["resource_findings"], [{"resource": "edge.invalid", "reason": "TLS 1.0"}])
        # Verify no internal CTE columns leaked into the returned dict.
        for forbidden in ("failure_since", "observation_review_window", "is_demo_flag", "pass_group", "payload"):
            self.assertNotIn(forbidden, snaps[0])

        # Real pass resets the streak; subsequent fail starts a fresh 24h deadline.
        rec("05", "pass", "manual")
        rec("06", "fail", "manual")
        rec("07", "fail", "scheduled")

        self.app_store.reset_queries()
        snaps2 = evidence.recent_snapshots(self.app_store, self.org_id, limit=24)
        self.assertEqual(len(self.app_store.queries), 1)
        # Newest (day 07) and day 06 both trace back to day 06 -> due day 07.
        self.assertEqual(snaps2[0]["review_due_at"], "2026-11-07T12:00:00+00:00")
        self.assertEqual(snaps2[1]["review_due_at"], "2026-11-07T12:00:00+00:00")
        # Day 05 pass has no review_due_at.
        self.assertNotIn("review_due_at", snaps2[2])
        # Day 04 fail still traces back to day 01 -> due day 02.
        self.assertEqual(snaps2[3]["review_due_at"], "2026-11-02T12:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
