"""Unit and Postgres RLS tests for the Unified Continuous Tests Engine and Background Job Queue."""

import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict

import psycopg

from src.api.features import tests_engine as tests_feature
from src.api.router import Request, Router
from src.appstore import evidence
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from src.checks.base import CheckResult, utc_now
from src.integrations.providers.cloudflare import DemoCloudflareClient
from src.integrations.providers.github import DemoGitHubClient
from src.checks.graph import DemoGraphClient
from src.jobs import queue as job_queue
from src.jobs import worker as job_worker
from src.runner import CHECK_REGISTRY, run_checks
from src.tests_engine import entities as engine_entities
from src.tests_engine import registry as engine_registry
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


def _build_feature_router() -> Router:
    router = Router(
        strict=True,
        permissions=dict(tests_feature.ROUTE_PERMISSIONS),
        public_routes=tests_feature.PUBLIC_ROUTES,
        authenticated_routes=tests_feature.AUTHENTICATED_ROUTES,
    )
    tests_feature.register(router)
    return router


def _dispatch(
    router: Router,
    store: AppStore,
    actor: Actor,
    method: str,
    path: str,
    *,
    body: Dict[str, Any] = None,
    query: Dict[str, Any] = None,
    config: Dict[str, Any] = None,
):
    resolved = router.resolve_route(method, path)
    if resolved is None:
        raise AssertionError("Route did not resolve: %s %s" % (method, path))
    q = {k: [str(v)] for k, v in (query or {}).items()}
    req = Request(
        method=method,
        path=path,
        params=resolved.params,
        query=q,
        body=dict(body or {}),
        actor=actor,
        store=store,
        context={"config": config or {}},
    )
    return resolved.handler(req)


class PureTestsEngineUnitTests(unittest.TestCase):
    """Fast unit tests covering metadata, entity extraction, exception overlay, and feature contract."""

    def test_metadata_covers_all_registered_checks_without_em_dashes(self):
        self.assertEqual(set(engine_registry.TEST_METADATA.keys()), set(CHECK_REGISTRY.keys()))
        self.assertEqual(len(engine_registry.TEST_METADATA), 73)
        allowed_categories = (
            "Identity & Access",
            "Endpoint Security",
            "Code & SDLC",
            "Network & Edge",
            "Cloud Infrastructure",
            "Change Management",
            "Collaboration & Access",
            "AI & MCP Federation",
            "Cloud Security Posture",
            "Data Platforms",
            "Incident Response",
            "Observability & Logging",
            "Payments & Billing",
            "People & Access",
            "Vulnerability Management",
        )
        for module, meta in engine_registry.TEST_METADATA.items():
            self.assertIn(meta["category"], allowed_categories)
            self.assertIn(meta["sla_hours"], (24, 48, 72))
            self.assertGreaterEqual(len(meta["remediation_steps"]), 3)
            self.assertLessEqual(len(meta["remediation_steps"]), 4)
            self.assertNotIn("\u2014", meta["title"], module)
            self.assertNotIn("\u2014", meta["description"], module)
            for step in meta["remediation_steps"]:
                self.assertNotIn("\u2014", step, module)

    def test_feature_module_contract_and_strict_router(self):
        self.assertEqual(len(tests_feature.ROUTE_PERMISSIONS), 7)
        self.assertEqual(
            tests_feature.HISTORY_RESOURCE,
            {"entity_exception": "evidence", "background_job": "evidence"},
        )
        router = _build_feature_router()
        self.assertEqual(router.undeclared(), [])
        self.assertEqual(len(router.routes()), 7)

    def test_entity_extraction_across_vendor_checks(self):
        # 1. Entra MFA
        mfa = engine_entities.extract_vendor_entities(
            "entra_mfa_coverage",
            {
                "evidence": {
                    "active_users": 3,
                    "mfa_registered_users": 2,
                    "users_without_mfa": [
                        {
                            "id": "u-1",
                            "display_name": "Alex Admin",
                            "user_principal_name": "alex@example.com",
                            "is_privileged": True,
                            "privileged_roles": ["Global Administrator"],
                        }
                    ],
                }
            },
        )
        self.assertEqual((mfa["passing_count"], mfa["failing_count"], mfa["total_count"]), (2, 1, 3))
        self.assertEqual(mfa["entities"][0]["resource_key"], "user:u-1")
        self.assertIn("Privileged", mfa["entities"][0]["reason"])

        # 2. Entra Conditional Access (fail with no qualifying policies)
        ca = engine_entities.extract_vendor_entities(
            "entra_conditional_access",
            {
                "evidence": {
                    "policy_count": 1,
                    "policies": [
                        {
                            "id": "ca-1",
                            "display_name": "MFA Report Only",
                            "state": "enabledForReportingButNotEnforced",
                            "covers_all_users_and_apps": True,
                            "requires_mfa": True,
                        }
                    ],
                    "qualifying_policies": [],
                }
            },
        )
        self.assertEqual(ca["failing_count"], 1)
        self.assertEqual(ca["entities"][0]["resource_key"], "policy:ca-1")

        # 3. Entra Privileged Roles
        roles = engine_entities.extract_vendor_entities(
            "entra_privileged_roles",
            {
                "evidence": {
                    "privileged_assignment_count": 2,
                    "privileged_assignments": [
                        {"id": "u-a", "display_name": "Active Admin", "role": "Global Administrator", "account_enabled": True},
                        {"id": "u-b", "display_name": "Old Admin", "role": "Security Administrator", "account_enabled": False},
                    ],
                    "disabled_accounts_with_privileged_role": [
                        {"id": "u-b", "display_name": "Old Admin", "role": "Security Administrator", "account_enabled": False}
                    ],
                }
            },
        )
        self.assertEqual((roles["passing_count"], roles["failing_count"]), (1, 1))
        self.assertEqual(roles["entities"][0]["status"], "failing")

        # 4. Intune Devices
        intune = engine_entities.extract_vendor_entities(
            "intune_device_compliance",
            {
                "evidence": {
                    "devices_evaluated": 3,
                    "compliant_devices": 1,
                    "non_compliant_device_count": 1,
                    "in_grace_period_device_count": 1,
                    "non_compliant_devices": [{"id": "d-1", "device_name": "mac-01", "compliance_state": "noncompliant"}],
                    "in_grace_period_devices": [{"id": "d-2", "device_name": "mac-02", "compliance_state": "inGracePeriod"}],
                }
            },
        )
        self.assertEqual((intune["passing_count"], intune["failing_count"], intune["total_count"]), (1, 2, 3))

        # 5. GitHub Branch Protection + Org 2FA + Dependabot
        gh_bp = engine_entities.extract_vendor_entities(
            "github_branch_protection",
            {
                "evidence": {
                    "repositories_checked": 2,
                    "compliant_repositories": ["core-api"],
                    "findings": [{"repository": "legacy-web", "default_branch": "main", "reason": "no required status checks"}],
                }
            },
        )
        self.assertEqual((gh_bp["passing_count"], gh_bp["failing_count"]), (1, 1))
        self.assertEqual(gh_bp["entities"][0]["resource_key"], "repo:legacy-web")

        gh_2fa = engine_entities.extract_vendor_entities(
            "github_org_two_factor",
            {"evidence": {"organization": "acme", "two_factor_requirement_enabled": False}},
        )
        self.assertEqual((gh_2fa["passing_count"], gh_2fa["failing_count"]), (0, 1))

        gh_dep = engine_entities.extract_vendor_entities(
            "github_dependabot_alerts",
            {
                "evidence": {
                    "repositories_checked": 2,
                    "repositories_with_alerts": ["core-api"],
                    "repositories_without_alerts": [{"repository": "scripts", "reason": "Dependabot alerts are not enabled"}],
                }
            },
        )
        self.assertEqual((gh_dep["passing_count"], gh_dep["failing_count"]), (1, 1))

        # 6. Cloudflare TLS / WAF / Always Use HTTPS
        cf = engine_entities.extract_vendor_entities(
            "cloudflare_tls_minimum",
            {
                "evidence": {
                    "zones_checked": 2,
                    "compliant_zones": [{"zone": "app.example.com", "zone_id": "z-1"}],
                    "findings": [{"zone": "old.example.com", "zone_id": "z-2", "reason": "minimum TLS version is 1.0"}],
                }
            },
        )
        self.assertEqual((cf["passing_count"], cf["failing_count"]), (1, 1))
        self.assertEqual(cf["entities"][0]["resource_key"], "zone:z-2")

    def test_apply_exceptions_marks_snoozed_and_reduces_remaining_failures(self):
        entities = [
            {"resource_key": "repo:a", "resource_label": "a", "status": "failing", "reason": "missing review"},
            {"resource_key": "repo:b", "resource_label": "b", "status": "failing", "reason": "missing checks"},
        ]
        exceptions = [
            {
                "id": "exc_1",
                "resource_key": "repo:a",
                "reason": "Migration scheduled next week",
                "expires_at": "2027-01-01T00:00:00Z",
                "created_by_name": "Admin",
                "created_at": "2026-12-01T00:00:00Z",
            }
        ]
        annotated, remaining, snoozed = engine_entities.apply_exceptions(entities, exceptions, 2)
        self.assertEqual((remaining, snoozed), (1, 1))
        self.assertEqual(annotated[0]["resource_key"], "repo:b")
        self.assertEqual(annotated[0]["status"], "failing")
        self.assertEqual(annotated[1]["resource_key"], "repo:a")
        self.assertEqual(annotated[1]["status"], "snoozed")
        self.assertEqual(annotated[1]["exception"]["id"], "exc_1")


class TestsEnginePostgresRLSTests(unittest.TestCase):
    """Integration tests exercising Postgres migration 0052, RLS under nullexpert_app, truth boundary, and API routes."""

    def setUp(self):
        self.admin_dsn = test_dsn()
        migrated_database(self.admin_dsn)
        self.admin_store = AppStore(self.admin_dsn)
        self.store = AppStore(test_app_dsn())
        self.addCleanup(self.store.close)
        self.addCleanup(self.admin_store.close)
        with self.admin_store.read(org_id=None) as conn:
            self.org_a = str(conn.execute("INSERT INTO org (name) VALUES ('Org Alpha') RETURNING id").fetchone()["id"])
            self.org_b = str(conn.execute("INSERT INTO org (name) VALUES ('Org Beta') RETURNING id").fetchone()["id"])
            now_iso = utc_now()
            for uid, org_id, name, email, role in (
                ("user-admin-a", self.org_a, "Alice Admin", "alice@alpha.test", "admin"),
                ("user-emp-a", self.org_a, "Bob Employee", "bob@alpha.test", "employee"),
                ("user-aud-a", self.org_a, "Carol Auditor", "carol@alpha.test", "auditor"),
                ("user-admin-b", self.org_b, "Dave Beta", "dave@beta.test", "admin"),
            ):
                conn.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, 1, 'user', %s)",
                    (uid, org_id, name, email, role, now_iso),
                )
            conn.commit()
        self.admin_a = Actor("user-admin-a", "Alice Admin", "admin", org_id=self.org_a)
        self.employee_a = Actor("user-emp-a", "Bob Employee", "employee", org_id=self.org_a)
        self.auditor_a = Actor("user-aud-a", "Carol Auditor", "auditor", org_id=self.org_a)
        self.admin_b = Actor("user-admin-b", "Dave Beta", "admin", org_id=self.org_b)
        self.router = _build_feature_router()

    def _record_manual_snapshot(
        self,
        org_id: str,
        check_module: str,
        control_id: str,
        status: str,
        evidence_payload: Dict[str, Any],
        *,
        trigger: str = "manual",
        checked_at: str = None,
        stale_after_hours: int = 48,
        summary: str = "Check completed",
    ) -> int:
        actor = Actor.system()
        run = evidence.start_run(self.store, actor, org_id, trigger, 1)
        result = CheckResult(
            control_id=control_id,
            check_module=check_module,
            status=status,
            checked_at=checked_at or utc_now(),
            evidence=evidence_payload,
            summary=summary,
        )
        snap_id = evidence.record_result(self.store, actor, org_id, run, result, 24, stale_after_hours)
        evidence.finish_run(self.store, actor, org_id, run["id"], 1, has_errors=(status == "check_failed"))
        return snap_id

    def test_runtime_role_cannot_delete_or_truncate_new_tables(self):
        with self.store.read(org_id=self.org_a) as conn:
            for table in ("background_jobs", "monitored_resources", "entity_exceptions"):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    conn.execute("DELETE FROM %s" % table)
                conn.rollback()
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    conn.execute("TRUNCATE %s" % table)
                conn.rollback()

    def test_unified_tests_aggregation_and_monitor_permission_scoping(self):
        admin_tests = engine_registry.list_unified_tests(self.store, self.admin_a, self.org_a, {})
        vendor_tests = [t for t in admin_tests if t["kind"] == "vendor_check"]
        monitor_tests = [t for t in admin_tests if t["kind"] == "internal_monitor"]
        self.assertEqual(len(vendor_tests), 73)
        self.assertGreater(len(monitor_tests), 10)
        self.assertTrue(all(t["status"] == "awaiting_first_run" for t in vendor_tests))
        self.assertTrue(all(t["counts_as_proof"] is False for t in vendor_tests))

        # Employee holds evidence:read but NOT monitors:read: monitors are skipped gracefully.
        emp_tests = engine_registry.list_unified_tests(self.store, self.employee_a, self.org_a, {})
        self.assertEqual(len(emp_tests), 73)
        self.assertTrue(all(t["kind"] == "vendor_check" for t in emp_tests))

        # Direct detail lookup on an internal monitor by employee raises PermissionError_.
        with self.assertRaises(PermissionError_):
            engine_registry.get_unified_test(
                self.store, self.employee_a, self.org_a, {}, "policy_acknowledgements_current"
            )

    def test_demo_truth_boundary_and_real_override(self):
        # Record a passing DEMO snapshot: must NEVER count as proof and must mark is_demo_only=True.
        self._record_manual_snapshot(
            self.org_a,
            "github_org_two_factor",
            "CC6.1",
            "pass",
            {"organization": "demo-org", "two_factor_requirement_enabled": True},
            trigger="demo",
            summary="demo-org requires two-factor authentication",
        )
        demo_detail = engine_registry.get_unified_test(
            self.store, self.admin_a, self.org_a, {}, "github_org_two_factor"
        )
        self.assertEqual(demo_detail["status"], "passing")
        self.assertTrue(demo_detail["is_demo_only"])
        self.assertFalse(demo_detail["counts_as_proof"])

        # Now record a REAL passing snapshot: supersedes demo and counts_as_proof becomes True.
        self._record_manual_snapshot(
            self.org_a,
            "github_org_two_factor",
            "CC6.1",
            "pass",
            {"organization": "real-org", "two_factor_requirement_enabled": True},
            trigger="manual",
            summary="real-org requires two-factor authentication",
        )
        real_detail = engine_registry.get_unified_test(
            self.store, self.admin_a, self.org_a, {}, "github_org_two_factor"
        )
        self.assertEqual(real_detail["status"], "passing")
        self.assertFalse(real_detail["is_demo_only"])
        self.assertTrue(real_detail["counts_as_proof"])

    def test_stale_snapshot_never_counts_as_proof(self):
        old_stamp = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat(timespec="seconds").replace("+00:00", "Z")
        self._record_manual_snapshot(
            self.org_a,
            "github_org_two_factor",
            "CC6.1",
            "pass",
            {"organization": "real-org", "two_factor_requirement_enabled": True},
            trigger="manual",
            checked_at=old_stamp,
            stale_after_hours=48,
        )
        detail = engine_registry.get_unified_test(
            self.store, self.admin_a, self.org_a, {}, "github_org_two_factor"
        )
        self.assertEqual(detail["status"], "stale")
        self.assertFalse(detail["counts_as_proof"])

    def test_exception_snooze_lifecycle_expiry_revocation_and_rls_isolation(self):
        self._record_manual_snapshot(
            self.org_a,
            "github_branch_protection",
            "6.2.1",
            "fail",
            {
                "repositories_checked": 3,
                "compliant_repositories": ["core-api"],
                "findings": [
                    {"repository": "repo-one", "default_branch": "main", "reason": "Default branch has no protection rule"},
                    {"repository": "repo-two", "default_branch": "main", "reason": "no required status checks"},
                ],
            },
            summary="2 of 3 active repositories allow unreviewed changes",
        )

        now = datetime.now(timezone.utc)
        in_2_hours = (now + timedelta(hours=2)).isoformat(timespec="seconds").replace("+00:00", "Z")
        in_past = (now - timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
        too_far = (now + timedelta(days=400)).isoformat(timespec="seconds").replace("+00:00", "Z")

        # Validation guards.
        with self.assertRaises(ValidationError):
            engine_registry.create_exception(
                self.store, self.admin_a, self.org_a, "github_branch_protection",
                "repo:repo-one", "repo-one", "no", in_2_hours, now=now,
            )
        with self.assertRaises(ValidationError):
            engine_registry.create_exception(
                self.store, self.admin_a, self.org_a, "github_branch_protection",
                "repo:repo-one", "repo-one", "Valid reason text", in_past, now=now,
            )
        with self.assertRaises(ValidationError):
            engine_registry.create_exception(
                self.store, self.admin_a, self.org_a, "github_branch_protection",
                "repo:repo-one", "repo-one", "Valid reason text", too_far, now=now,
            )
        with self.assertRaises(PermissionError_):
            engine_registry.create_exception(
                self.store, self.auditor_a, self.org_a, "github_branch_protection",
                "repo:repo-one", "repo-one", "Auditor cannot snooze", in_2_hours, now=now,
            )

        # Snooze 1 of 2 failing repos -> still failing with 1 remaining and 1 snoozed.
        exc1 = engine_registry.create_exception(
            self.store, self.admin_a, self.org_a, "github_branch_protection",
            "repo:repo-one", "repo-one", "Decommissioning repo-one this sprint", in_2_hours, now=now,
        )
        self.assertTrue(exc1["is_active"])
        partial = engine_registry.get_unified_test(
            self.store, self.admin_a, self.org_a, {}, "github_branch_protection", now=now
        )
        self.assertEqual(partial["status"], "failing")
        self.assertEqual(partial["failing_count"], 1)
        self.assertEqual(partial["snoozed_count"], 1)
        self.assertEqual(partial["active_exception_count"], 1)
        self.assertFalse(partial["counts_as_proof"])

        # Snooze 2nd failing repo -> ALL failing entities snoozed -> status becomes "snoozed" (still NOT proof).
        exc2 = engine_registry.create_exception(
            self.store, self.admin_a, self.org_a, "github_branch_protection",
            "repo:repo-two", "repo-two", "CI checks being migrated to new runner", in_2_hours, now=now,
        )
        full = engine_registry.get_unified_test(
            self.store, self.admin_a, self.org_a, {}, "github_branch_protection", now=now
        )
        self.assertEqual(full["status"], "snoozed")
        self.assertEqual(full["failing_count"], 0)
        self.assertEqual(full["snoozed_count"], 2)
        self.assertEqual(full["active_exception_count"], 2)
        self.assertFalse(full["counts_as_proof"])

        # Evaluate 3 hours later (snapshot still fresh within 48h, exceptions expired) -> back to failing.
        after_expiry = engine_registry.get_unified_test(
            self.store, self.admin_a, self.org_a, {}, "github_branch_protection",
            now=now + timedelta(hours=3),
        )
        self.assertEqual(after_expiry["status"], "failing")
        self.assertEqual(after_expiry["failing_count"], 2)
        self.assertEqual(after_expiry["snoozed_count"], 0)
        self.assertEqual(after_expiry["active_exception_count"], 0)

        # Cross-org RLS isolation: Org B cannot see or revoke Org A's exception.
        with self.assertRaises(NotFoundError):
            engine_registry.revoke_exception(self.store, self.admin_b, self.org_b, exc1["id"], now=now)

        # Revoke exc1 in Org A -> immediately back to failing (1 remaining, 1 snoozed).
        revoked = engine_registry.revoke_exception(self.store, self.admin_a, self.org_a, exc1["id"], now=now)
        self.assertTrue(revoked["is_revoked"])
        self.assertFalse(revoked["is_active"])
        with self.assertRaises(ConflictError):
            engine_registry.revoke_exception(self.store, self.admin_a, self.org_a, exc1["id"], now=now)

        after_revoke = engine_registry.get_unified_test(
            self.store, self.admin_a, self.org_a, {}, "github_branch_protection", now=now
        )
        self.assertEqual(after_revoke["status"], "failing")
        self.assertEqual(after_revoke["failing_count"], 1)
        self.assertEqual(after_revoke["snoozed_count"], 1)
        self.assertEqual(len(after_revoke["exceptions"]), 2)
        self.assertEqual(exc2["id"], next(e["id"] for e in after_revoke["exceptions"] if e["is_active"]))

    def test_background_job_queue_skip_locked_and_rls_isolation(self):
        now = datetime.now(timezone.utc)
        t1 = (now - timedelta(seconds=10)).isoformat(timespec="seconds").replace("+00:00", "Z")
        t2 = (now - timedelta(seconds=5)).isoformat(timespec="seconds").replace("+00:00", "Z")
        j1 = job_queue.enqueue_job(self.store, self.admin_a, self.org_a, "tests.run", {"mode": "live"}, run_at=t1)
        j2 = job_queue.enqueue_job(self.store, self.admin_a, self.org_a, "tests.run", {"mode": "live"}, run_at=t2)
        self.assertEqual(j1["status"], "queued")
        self.assertEqual(j2["status"], "queued")

        # Org B sees zero jobs and gets NotFoundError on Org A's job.
        self.assertEqual(job_queue.list_jobs(self.store, self.org_b), [])
        with self.assertRaises(NotFoundError):
            job_queue.get_job(self.store, self.org_b, j1["id"])

        # Claim j1 via FOR UPDATE SKIP LOCKED.
        claimed1 = job_queue.claim_next_job(self.store, self.org_a, "worker-1")
        self.assertIsNotNone(claimed1)
        self.assertEqual(claimed1["id"], j1["id"])
        self.assertEqual(claimed1["status"], "running")
        self.assertEqual(claimed1["attempts"], 1)
        self.assertEqual(claimed1["locked_by"], "worker-1")

        # Claim next returns j2 (skipping running j1).
        claimed2 = job_queue.claim_next_job(self.store, self.org_a, "worker-2")
        self.assertIsNotNone(claimed2)
        self.assertEqual(claimed2["id"], j2["id"])
        self.assertEqual(claimed2["locked_by"], "worker-2")

        # Queue is now empty.
        self.assertIsNone(job_queue.claim_next_job(self.store, self.org_a, "worker-3"))

        # Complete j1 and fail j2 with retry, then exhaust failure.
        done = job_queue.complete_job(self.store, self.org_a, j1["id"], {"checks_recorded": 11})
        self.assertEqual(done["status"], "succeeded")
        self.assertEqual(done["result"]["checks_recorded"], 11)
        self.assertIsNone(done["locked_by"])

        requeued = job_queue.fail_job(self.store, self.org_a, j2["id"], "transient timeout", retry=True)
        self.assertEqual(requeued["status"], "queued")
        self.assertEqual(requeued["error"], "transient timeout")

        failed = job_queue.fail_job(self.store, self.org_a, j2["id"], "permanent failure", retry=False)
        self.assertEqual(failed["status"], "failed")
        self.assertIsNotNone(failed["finished_at"])

    def test_api_routes_run_sync_and_production_demo_refusal(self):
        # Demo run in production MUST be refused with 403 PermissionError_.
        prod_config = {"environment": "production"}
        with self.assertRaises(PermissionError_):
            _dispatch(
                self.router, self.store, self.admin_a, "POST", "/api/v1/tests/run",
                body={"mode": "demo", "sync": True},
                config=prod_config,
            )

        # Demo run in dev mode with sync=True runs inline and returns 202 with succeeded job.
        dev_config = {"environment": "development"}
        status, body = _dispatch(
            self.router, self.store, self.admin_a, "POST", "/api/v1/tests/run",
            body={"mode": "demo", "providers": ["github"], "sync": True},
            config=dev_config,
        )
        self.assertEqual(status, 202)
        job = body["job"]
        self.assertEqual(job["status"], "succeeded")
        self.assertTrue(job["result"]["is_demo"])
        self.assertGreater(job["result"]["checks_recorded"], 0)
        # Demo runs must NEVER write into monitored_resources.
        self.assertEqual(job["result"]["resources_synced"], 0)

        # GET /api/v1/jobs and GET /api/v1/jobs/{job_id}
        st_list, jobs_body = _dispatch(self.router, self.store, self.admin_a, "GET", "/api/v1/jobs")
        self.assertEqual(st_list, 200)
        self.assertEqual(len(jobs_body["jobs"]), 1)

        st_one, job_body = _dispatch(self.router, self.store, self.admin_a, "GET", "/api/v1/jobs/%s" % job["id"])
        self.assertEqual(st_one, 200)
        self.assertEqual(job_body["job"]["id"], job["id"])

        # GET /api/v1/tests filtered by provider=github shows demo_only=True, counts_as_proof=False.
        st_tests, tests_body = _dispatch(
            self.router, self.store, self.admin_a, "GET", "/api/v1/tests",
            query={"provider": "github"},
            config=dev_config,
        )
        self.assertEqual(st_tests, 200)
        self.assertEqual(len(tests_body["tests"]), 4)
        for item in tests_body["tests"]:
            self.assertTrue(item["is_demo_only"])
            self.assertFalse(item["counts_as_proof"])

        # Create & revoke exception via HTTP routes.
        expires = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat(timespec="seconds").replace("+00:00", "Z")
        st_exc, exc_body = _dispatch(
            self.router, self.store, self.admin_a, "POST", "/api/v1/tests/github_branch_protection/exceptions",
            body={
                "resource_key": "repo:payments-legacy",
                "resource_label": "payments-legacy",
                "reason": "Scheduled archival in 14 days",
                "expires_at": expires,
            },
        )
        self.assertEqual(st_exc, 201)
        exc_id = exc_body["exception"]["id"]

        st_rev, rev_body = _dispatch(
            self.router, self.store, self.admin_a, "POST", "/api/v1/tests/exceptions/%s/revoke" % exc_id,
        )
        self.assertEqual(st_rev, 200)
        self.assertTrue(rev_body["exception"]["is_revoked"])

    def test_real_run_syncs_monitored_resources_via_demo_clients_injected_as_overrides(self):
        # Run a non-demo run with fake clients injected via runner to prove real resource syncing works.
        outcome = run_checks(
            {"environment": "development"},
            self.store,
            self.org_a,
            trigger="manual",
            demo=False,
            client_overrides={
                "entra": DemoGraphClient(),
                "github": DemoGitHubClient(),
                "cloudflare": DemoCloudflareClient(),
            },
        )
        synced = 0
        for item in outcome["results"]:
            extracted = engine_entities.extract_vendor_entities(item["check_module"], item)
            synced += engine_entities.sync_monitored_resources(
                self.store, self.org_a, "entra", extracted["entities"]
            )
        self.assertGreater(synced, 0)
        with self.store.read(org_id=self.org_a) as conn:
            count_a = conn.execute("SELECT COUNT(*) AS n FROM monitored_resources").fetchone()["n"]
        with self.store.read(org_id=self.org_b) as conn:
            count_b = conn.execute("SELECT COUNT(*) AS n FROM monitored_resources").fetchone()["n"]
        self.assertGreater(count_a, 0)
        self.assertEqual(count_b, 0)


if __name__ == "__main__":
    unittest.main()
