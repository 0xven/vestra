import unittest

from src.appstore import evidence
from src.appstore.store import Actor, AppStore, utc_now
from src.checks.base import CheckResult
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class EvidenceStoreRunLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        self.app_store = AppStore(test_app_dsn())
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()
        self.actor = Actor.system()

    def test_investigation_notes_are_separate_from_immutable_observations(self):
        from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
        run = evidence.start_run(self.store, self.actor, self.org_id, "demo", 1)
        result = CheckResult("4.2.1", "cloudflare_tls_minimum", "fail", utc_now(), {})
        sample = evidence.record_result(self.store, self.actor, self.org_id, run, result, 24, 48)
        before = evidence.recent_snapshots(self.store, self.org_id)[0]["evidence_sha256"]
        with self.assertRaises(ValidationError):
            evidence.add_observation_note(self.app_store, self.actor, self.org_id, sample, " ")
        with self.assertRaises(PermissionError_):
            evidence.add_observation_note(self.app_store, Actor(None, "Reader", "auditor"), self.org_id, sample, "Review")
        with self.assertRaises(NotFoundError):
            evidence.add_observation_note(self.app_store, self.actor, self.org_id, sample + 1, "Review")
        evidence.add_observation_note(self.app_store, self.actor, self.org_id, sample, "Review zone scope")
        self.assertEqual(evidence.observation_notes(self.app_store, self.actor, self.org_id, sample)[0]["body"], "Review zone scope")
        self.assertEqual(evidence.recent_snapshots(self.store, self.org_id)[0]["evidence_sha256"], before)

    def test_review_window_follows_unresolved_failures_without_mixing_demo(self):
        with self.store.read(org_id=self.org_id) as connection:
            connection.execute("INSERT INTO org_settings (org_id, observation_review_window) VALUES (%s, '24h')", (self.org_id,))
            connection.commit()

        def record(day, status, trigger):
            run = evidence.start_run(self.store, self.actor, self.org_id, trigger, 1)
            payload = {"findings": [{"zone": "sample.invalid", "reason": "TLS setting"}]}
            result = CheckResult("4.2.1", "cloudflare_tls_minimum", status, "2026-11-%sT12:00:00Z" % day, payload)
            evidence.record_result(self.store, self.actor, self.org_id, run, result, 24, 48)
        record("01", "fail", "manual")
        record("02", "pass", "demo")
        record("03", "fail", "scheduled")
        current = evidence.recent_snapshots(self.app_store, self.org_id)[0]
        self.assertEqual(current["review_due_at"], "2026-11-02T12:00:00+00:00")
        self.assertEqual(current["status"], "fail")
        self.assertEqual(current["resource_findings"], [{"resource": "sample.invalid", "reason": "TLS setting"}])
        record("04", "pass", "manual")
        record("05", "fail", "manual")
        self.assertEqual(evidence.recent_snapshots(self.app_store, self.org_id)[0]["review_due_at"], "2026-11-06T12:00:00+00:00")

    def test_start_run_then_finish_run_round_trips(self):
        run = evidence.start_run(self.store, self.actor, self.org_id, "manual", 3)
        self.assertIn("id", run)
        self.assertIn("run_key", run)
        self.assertIn("started_at", run)

        evidence.finish_run(self.store, self.actor, self.org_id, run["id"], 3, has_errors=False)

        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT status, checks_completed FROM check_runs WHERE id = %s", (run["id"],)
            ).fetchone()
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["checks_completed"], 3)

    def test_finish_run_with_errors_is_recorded_distinctly(self):
        run = evidence.start_run(self.store, self.actor, self.org_id, "demo", 1)
        evidence.finish_run(self.store, self.actor, self.org_id, run["id"], 1, has_errors=True)
        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT status FROM check_runs WHERE id = %s", (run["id"],)
            ).fetchone()
        self.assertEqual(row["status"], "completed_with_errors")

    def test_finish_run_succeeds_under_nullexpert_app_runtime_role(self):
        # Regression guard: migration 0011 revoked UPDATE on check_runs from
        # the runtime role (fides_app then, nullexpert_app since 0033), the
        # real role every production connection uses. That made finish_run's
        # UPDATE fail with a permission error in production even though tests
        # connecting as the superuser never noticed. Migration 0017 restores it.
        run = evidence.start_run(self.store, self.actor, self.org_id, "manual", 2)
        evidence.finish_run(self.app_store, self.actor, self.org_id, run["id"], 2, has_errors=False)
        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT status, checks_completed FROM check_runs WHERE id = %s", (run["id"],)
            ).fetchone()
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["checks_completed"], 2)


class EvidenceStoreRecordResultTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        self.actor = Actor.system()

    def test_record_result_stores_the_payload_and_a_matching_sha256(self):
        run = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        result = CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z", {"coverage": 100}, summary="All covered")
        snapshot_id = evidence.record_result(self.store, self.actor, self.org_a, run, result, 24, 48)

        with self.store.read(org_id=self.org_a) as connection:
            row = connection.execute(
                "SELECT * FROM evidence_snapshots WHERE id = %s", (snapshot_id,)
            ).fetchone()
        self.assertEqual(row["payload"]["control_id"], "8.4.2")
        self.assertEqual(row["payload"]["evidence"], {"coverage": 100})
        expected_digest = evidence.digest_for(result.as_dict())
        self.assertEqual(row["evidence_sha256"], expected_digest)

    def test_snapshot_rows_cannot_be_updated_or_deleted(self):
        # RLS (migration 0011) revokes UPDATE/DELETE on evidence_snapshots for
        # the runtime (nullexpert_app) role; enforce that here rather than trusting
        # a SQLite trigger, since the whole point of this migration is to move
        # append-only enforcement to the database.
        from tests.pg_helper import test_app_dsn

        run = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        result = CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z")
        snapshot_id = evidence.record_result(self.store, self.actor, self.org_a, run, result, 24, 48)

        app_store = AppStore(test_app_dsn())
        with self.assertRaises(Exception):
            with app_store.read(org_id=self.org_a) as connection:
                connection.execute(
                    "UPDATE evidence_snapshots SET status = 'fail' WHERE id = %s", (snapshot_id,)
                )
                connection.commit()

    def test_a_demo_run_never_counts_as_a_real_verified_result(self):
        demo_run = evidence.start_run(self.store, self.actor, self.org_a, "demo", 1)
        evidence.record_result(
            self.store, self.actor, self.org_a,
            demo_run, CheckResult("6.2.1", "github_branch_protection", "pass", "2026-08-20T00:00:00Z"), 24, 48,
        )
        self.assertNotIn("github_branch_protection", evidence.latest_real_run_by_module(self.store, self.org_a))

        real_run = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        evidence.record_result(
            self.store, self.actor, self.org_a,
            real_run, CheckResult("6.2.1", "github_branch_protection", "pass", "2026-08-20T01:00:00Z"), 24, 48,
        )
        latest = evidence.latest_real_run_by_module(self.store, self.org_a)
        self.assertEqual(latest["github_branch_protection"]["status"], "pass")

    def test_the_latest_snapshot_is_kept_per_control_and_module(self):
        """One control can be evidenced by two modules; each keeps its own latest."""
        run = evidence.start_run(self.store, self.actor, self.org_a, "manual", 3)
        for module, status in (
            ("entra_mfa_coverage", "fail"), ("entra_mfa_coverage", "pass"), ("github_org_two_factor", "fail"),
        ):
            evidence.record_result(
                self.store, self.actor, self.org_a, run,
                CheckResult("CC6.1", module, status, "2026-08-20T00:00:00Z"), 24, 48,
            )
        by_module = evidence.latest_by_control_module(self.store, self.org_a)["CC6.1"]
        self.assertEqual(set(by_module), {"entra_mfa_coverage", "github_org_two_factor"})
        self.assertEqual(by_module["entra_mfa_coverage"]["status"], "pass")
        self.assertEqual(by_module["github_org_two_factor"]["status"], "fail")
        self.assertEqual(by_module["entra_mfa_coverage"]["run_trigger"], "manual")
        self.assertFalse(by_module["entra_mfa_coverage"]["is_demo"])

    def test_evidence_never_crosses_an_org_boundary(self):
        run_a = evidence.start_run(self.store, self.actor, self.org_a, "manual", 1)
        evidence.record_result(
            self.store, self.actor, self.org_a,
            run_a, CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-08-20T00:00:00Z"), 24, 48,
        )
        run_b = evidence.start_run(self.store, self.actor, self.org_b, "manual", 1)
        evidence.record_result(
            self.store, self.actor, self.org_b,
            run_b, CheckResult("8.4.2", "entra_mfa_coverage", "fail", "2026-08-20T00:00:00Z"), 24, 48,
        )

        self.assertEqual(evidence.latest_by_control_module(self.store, self.org_a)["8.4.2"]["entra_mfa_coverage"]["status"], "pass")
        self.assertEqual(evidence.latest_by_control_module(self.store, self.org_b)["8.4.2"]["entra_mfa_coverage"]["status"], "fail")
        self.assertEqual(evidence.evidence_count(self.store, self.org_a), 1)
        self.assertEqual(evidence.evidence_count(self.store, self.org_b), 1)
        self.assertEqual(len(evidence.recent_runs(self.store, self.org_a)), 1)
        self.assertEqual(len(evidence.recent_snapshots(self.store, self.org_a)), 1)


if __name__ == "__main__":
    unittest.main()
