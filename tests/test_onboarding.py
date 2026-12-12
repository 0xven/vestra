"""Onboarding checklist progress, policy_profile persistence, and dismiss/restore under RLS."""

import json
import unittest

from src.api.features import onboarding as onboarding_feature
from src.api.router import Request, Router
from src.appstore import admin as admin_api
from src.appstore import connectors as connectors_api
from src.appstore import evidence as evidence_api
from src.appstore import onboarding as onboarding_api
from src.appstore import policies as policy_api
from src.appstore import soc2_program as soc2_api
from src.appstore import trust_center as trust_center_api
from src.appstore.errors import PermissionError_, ValidationError
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


def _steps_by_id(status):
    return {step["id"]: step for step in status["steps"]}


class OnboardingAndPolicyProfileTests(unittest.TestCase):
    def setUp(self):
        self.admin_dsn = test_dsn()
        self.app_dsn = test_app_dsn()
        migrated_database(self.admin_dsn)
        self.admin_store = AppStore(self.admin_dsn)
        self.store = AppStore(self.app_dsn)

        with self.admin_store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org Alpha') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org Beta') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()

        admin_a = admin_api.bootstrap_admin(
            self.admin_store, "Alice Admin", "alice@alpha.test", "correct-horse-battery", self.org_a,
        )
        admin_b = admin_api.bootstrap_admin(
            self.admin_store, "Bob Admin", "bob@beta.test", "correct-horse-battery", self.org_b,
        )
        self.admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id=admin_a["id"])
        self.admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id=admin_b["id"])

    def _insert_framework_and_control(self, org_id, framework_id, origin="catalog", owner_user_id=None, control_status="not_started"):
        now = utc_now()
        with self.admin_store.read(org_id=org_id) as connection:
            connection.execute(
                "INSERT INTO frameworks (id, org_id, name, version, description, status, owner_user_id, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, '1.0', '', 'in_scope', %s, %s, %s, %s)",
                (framework_id, org_id, "Framework " + framework_id, owner_user_id, origin, now, now),
            )
            connection.execute(
                "INSERT INTO controls (id, org_id, framework_id, code, title, implementation_status, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'C1', 'Control 1', %s, %s, %s, %s)",
                (framework_id + "-c1", org_id, framework_id, control_status, origin, now, now),
            )
            connection.commit()

    def test_sample_records_and_demo_runs_never_advance_onboarding(self):
        now = utc_now()
        # Add sample users, sample framework + control, sample soc2_programs, sample published policy,
        # connector without secret, demo check run, and unpublished trust center.
        with self.admin_store.read(org_id=self.org_a) as connection:
            for idx in range(3):
                connection.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at, employment_status) "
                    "VALUES (%s, %s, %s, %s, 'approver', 1, 'sample', %s, 'active')",
                    ("sample-user-%d" % idx, self.org_a, "Sample %d" % idx, "sample%d@alpha.test" % idx, now),
                )
            connection.execute(
                "INSERT INTO soc2_programs (org_id, report_type, as_of_date, categories, status, origin, created_at, updated_at) "
                "VALUES (%s, 'type_1', '2026-12-31', ARRAY['security']::TEXT[], 'planning', 'sample', %s, %s)",
                (self.org_a, now, now),
            )
            connection.commit()

        self._insert_framework_and_control(self.org_a, "sample-fw::" + self.org_a, origin="sample", owner_user_id="sample-user-0")
        self._insert_framework_and_control(self.org_a, "catalog-fw::" + self.org_a, origin="catalog", owner_user_id="sample-user-0")

        # Sample published policy.
        sample_actor = self.store.actor_from_user_id(org_id=self.org_a, user_id="sample-user-0")
        sample_approver = self.store.actor_from_user_id(org_id=self.org_a, user_id="sample-user-1")
        pol = policy_api.create_policy(
            self.store, sample_actor, self.org_a,
            {"title": "Sample Policy", "body": "Sample body", "owner_user_id": "sample-user-0", "origin": "sample"},
        )
        policy_api.submit(self.store, sample_actor, self.org_a, pol["id"])
        policy_api.approve(self.store, sample_approver, self.org_a, pol["id"])
        policy_api.publish(self.store, sample_approver, self.org_a, pol["id"])

        # Connector config saved WITHOUT secret.
        connectors_api.set_credentials(
            self.store, self.admin_a, self.org_a, "github", {"organization": "alpha"}, "passphrase", secret=None,
        )

        # Demo check run only.
        demo_run = evidence_api.start_run(self.store, self.admin_a, self.org_a, "demo", 1)
        evidence_api.finish_run(self.store, self.admin_a, self.org_a, demo_run["id"], 1, has_errors=False)

        # Trust center initialized with slug but NOT published.
        trust_center_api.ensure_config(self.store, self.admin_a, self.org_a)
        trust_center_api.update_config(self.store, self.admin_a, self.org_a, {"slug": "alpha-sec"})

        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertEqual(status["completed_count"], 0)
        self.assertEqual(status["total_count"], 6)
        self.assertEqual(status["percent"], 0)
        self.assertFalse(status["all_complete"])
        self.assertFalse(status["dismissed"])
        self.assertIsNone(status["dismissed_at"])
        self.assertTrue(status["has_demo_only_runs"])

        steps = _steps_by_id(status)
        for step_id in (
            "frameworks_scoped",
            "connector_configured",
            "policies_published",
            "team_onboarded",
            "live_checks_run",
            "trust_center_published",
        ):
            self.assertFalse(steps[step_id]["completed"], "Step %s must stay incomplete on sample/demo data" % step_id)

        # Verify zero em dashes in any returned onboarding copy.
        self.assertNotIn("\u2014", json.dumps(status, ensure_ascii=False))

    def test_real_records_advance_each_step_to_100_percent(self):
        # 1. frameworks_scoped: catalog framework with applicable control + real owner.
        self._insert_framework_and_control(
            self.org_a, "soc2::" + self.org_a, origin="catalog", owner_user_id=self.admin_a.user_id,
        )
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["frameworks_scoped"]["completed"])
        self.assertEqual(_steps_by_id(status)["frameworks_scoped"]["href"], "/frameworks")
        self.assertEqual(status["completed_count"], 1)

        # 2. connector_configured: encrypted secret stored via connectors API.
        connectors_api.set_credentials(
            self.store, self.admin_a, self.org_a, "github", {"organization": "alpha"}, "test-passphrase-123", secret="ghp_secret1234",
        )
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["connector_configured"]["completed"])
        self.assertEqual(_steps_by_id(status)["connector_configured"]["href"], "/integrations")
        self.assertEqual(status["completed_count"], 2)

        # 3. team_onboarded: add 2nd active real user (approver).
        second = admin_api.create_user(
            self.store, self.admin_a, self.org_a,
            {"name": "Clara Approver", "email": "clara@alpha.test", "role": "approver"},
        )
        approver_a = self.store.actor_from_user_id(org_id=self.org_a, user_id=second["id"])
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["team_onboarded"]["completed"])
        self.assertEqual(_steps_by_id(status)["team_onboarded"]["href"], "/personnel")
        self.assertEqual(status["completed_count"], 3)

        # 4. policies_published: draft does not count; published real policy does.
        real_policy = policy_api.create_policy(
            self.store, self.admin_a, self.org_a,
            {"title": "Access Control Policy", "body": "All access requires MFA.", "owner_user_id": self.admin_a.user_id},
        )
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertFalse(_steps_by_id(status)["policies_published"]["completed"])

        policy_api.submit(self.store, self.admin_a, self.org_a, real_policy["id"])
        policy_api.approve(self.store, approver_a, self.org_a, real_policy["id"])
        policy_api.publish(self.store, approver_a, self.org_a, real_policy["id"])
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["policies_published"]["completed"])
        self.assertEqual(_steps_by_id(status)["policies_published"]["href"], "/policies")
        self.assertEqual(status["completed_count"], 4)

        # 5. live_checks_run: non-demo check run.
        live_run = evidence_api.start_run(self.store, self.admin_a, self.org_a, "manual", 1)
        evidence_api.finish_run(self.store, self.admin_a, self.org_a, live_run["id"], 1, has_errors=False)
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["live_checks_run"]["completed"])
        self.assertEqual(_steps_by_id(status)["live_checks_run"]["href"], "/monitoring")
        self.assertFalse(status["has_demo_only_runs"])
        self.assertEqual(status["completed_count"], 5)

        # 6. trust_center_published: requires both slug and published_at.
        trust_center_api.ensure_config(self.store, self.admin_a, self.org_a)
        trust_center_api.select_item(self.store, self.admin_a, self.org_a, "framework", "soc2::" + self.org_a)
        trust_center_api.publish(self.store, self.admin_a, self.org_a)
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertFalse(_steps_by_id(status)["trust_center_published"]["completed"])

        trust_center_api.update_config(self.store, self.admin_a, self.org_a, {"slug": "alpha-trust"})
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["trust_center_published"]["completed"])
        self.assertEqual(_steps_by_id(status)["trust_center_published"]["href"], "/trust-center")
        self.assertEqual(status["completed_count"], 6)
        self.assertEqual(status["percent"], 100)
        self.assertTrue(status["all_complete"])

        # Org B remains completely isolated (0/6).
        status_b = onboarding_api.get_onboarding_status(self.store, self.admin_b, self.org_b)
        self.assertEqual(status_b["completed_count"], 0)

    def test_frameworks_scoped_via_soc2_program_and_connector_via_live_run(self):
        # Catalog framework with applicable control, NO owner.
        self._insert_framework_and_control(self.org_a, "soc2::" + self.org_a, origin="catalog", owner_user_id=None)
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertFalse(_steps_by_id(status)["frameworks_scoped"]["completed"])

        # Saving a real SOC 2 program satisfies frameworks_scoped.
        soc2_api.upsert_program(
            self.store, self.admin_a, self.org_a,
            {"report_type": "type_1", "as_of_date": "2026-12-31", "categories": ["security"]},
        )
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["frameworks_scoped"]["completed"])

        # Succeeded live check run satisfies connector_configured even without DB secret row.
        live_run = evidence_api.start_run(self.store, self.admin_a, self.org_a, "scheduled", 2)
        evidence_api.finish_run(self.store, self.admin_a, self.org_a, live_run["id"], 2, has_errors=False)
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertTrue(_steps_by_id(status)["connector_configured"]["completed"])
        self.assertTrue(_steps_by_id(status)["live_checks_run"]["completed"])

    def test_not_applicable_controls_only_do_not_satisfy_frameworks_scoped(self):
        self._insert_framework_and_control(
            self.org_a, "pci::" + self.org_a, origin="catalog",
            owner_user_id=self.admin_a.user_id, control_status="not_applicable",
        )
        status = onboarding_api.get_onboarding_status(self.store, self.admin_a, self.org_a)
        self.assertFalse(_steps_by_id(status)["frameworks_scoped"]["completed"])

    def test_dismiss_and_restore_round_trip_and_permissions_under_rls(self):
        emp = admin_api.create_user(
            self.store, self.admin_a, self.org_a,
            {"name": "Evan Employee", "email": "evan@alpha.test", "role": "employee"},
        )
        employee_a = self.store.actor_from_user_id(org_id=self.org_a, user_id=emp["id"])

        # Any signed-in user may view onboarding progress.
        emp_status = onboarding_api.get_onboarding_status(self.store, employee_a, self.org_a)
        self.assertFalse(emp_status["dismissed"])

        # Non-admin may not dismiss or restore.
        with self.assertRaises(PermissionError_):
            onboarding_api.dismiss_onboarding(self.store, employee_a, self.org_a)
        with self.assertRaises(PermissionError_):
            onboarding_api.restore_onboarding(self.store, employee_a, self.org_a)

        # Admin dismisses under RLS; Org B stays unaffected.
        dismissed = onboarding_api.dismiss_onboarding(self.store, self.admin_a, self.org_a)
        self.assertTrue(dismissed["dismissed"])
        self.assertIsNotNone(dismissed["dismissed_at"])
        settings_a = admin_api.get_org_settings(self.store, self.admin_a, self.org_a)
        self.assertEqual(settings_a["onboarding_dismissed_at"], dismissed["dismissed_at"])

        status_b = onboarding_api.get_onboarding_status(self.store, self.admin_b, self.org_b)
        self.assertFalse(status_b["dismissed"])

        # Admin restores under RLS.
        restored = onboarding_api.restore_onboarding(self.store, self.admin_a, self.org_a)
        self.assertFalse(restored["dismissed"])
        self.assertIsNone(restored["dismissed_at"])
        settings_a = admin_api.get_org_settings(self.store, self.admin_a, self.org_a)
        self.assertIsNone(settings_a["onboarding_dismissed_at"])

    def test_policy_profile_persistence_and_validation_under_rls(self):
        initial = admin_api.get_org_settings(self.store, self.admin_a, self.org_a)
        self.assertEqual(initial["policy_profile"], {})
        self.assertIsNone(initial["onboarding_dismissed_at"])

        # Existing update callers without policy_profile keep working identically.
        updated = admin_api.update_org_settings(
            self.store, self.admin_a, self.org_a, {"company_name": "Alpha Corp"},
        )
        self.assertEqual(updated["company_name"], "Alpha Corp")
        self.assertEqual(updated["policy_profile"], {})

        # Save initial policy_profile fields.
        with_profile = admin_api.update_org_settings(
            self.store, self.admin_a, self.org_a,
            {
                "policy_profile": {
                    "company_name": "  Alpha Corp  ",
                    "legal_entity": "Alpha Corp Inc.",
                    "security_email": "security@alpha.test",
                    "jurisdiction": "Delaware, USA",
                }
            },
        )
        self.assertEqual(
            with_profile["policy_profile"],
            {
                "company_name": "Alpha Corp",
                "legal_entity": "Alpha Corp Inc.",
                "security_email": "security@alpha.test",
                "jurisdiction": "Delaware, USA",
            },
        )

        # Partial update merges with existing policy_profile.
        merged = admin_api.update_org_settings(
            self.store, self.admin_a, self.org_a,
            {
                "policy_profile": {
                    "owner_name": "Alice Admin",
                    "owner_title": "VP Security",
                    "review_cadence": "Annual",
                    "effective_date": "2026-01-01",
                }
            },
        )
        self.assertEqual(merged["policy_profile"]["company_name"], "Alpha Corp")
        self.assertEqual(merged["policy_profile"]["owner_name"], "Alice Admin")
        self.assertEqual(merged["policy_profile"]["effective_date"], "2026-01-01")

        # Org B does not see Org A's policy_profile.
        settings_b = admin_api.get_org_settings(self.store, self.admin_b, self.org_b)
        self.assertEqual(settings_b["policy_profile"], {})

        # Validation errors on bad shapes, unknown keys, non-strings, and excessive lengths.
        with self.assertRaises(ValidationError):
            admin_api.update_org_settings(self.store, self.admin_a, self.org_a, {"policy_profile": "not-a-dict"})
        with self.assertRaises(ValidationError):
            admin_api.update_org_settings(
                self.store, self.admin_a, self.org_a, {"policy_profile": {"unknown_key": "value"}},
            )
        with self.assertRaises(ValidationError):
            admin_api.update_org_settings(
                self.store, self.admin_a, self.org_a, {"policy_profile": {"company_name": 123}},
            )
        with self.assertRaises(ValidationError):
            admin_api.update_org_settings(
                self.store, self.admin_a, self.org_a, {"policy_profile": {"company_name": "x" * 201}},
            )

    def test_feature_module_routes_and_authorization(self):
        emp = admin_api.create_user(
            self.store, self.admin_a, self.org_a,
            {"name": "Evan Employee", "email": "evan@alpha.test", "role": "employee"},
        )
        employee_a = self.store.actor_from_user_id(org_id=self.org_a, user_id=emp["id"])

        router = Router(
            strict=True,
            permissions=onboarding_feature.ROUTE_PERMISSIONS,
            public_routes=onboarding_feature.PUBLIC_ROUTES,
            authenticated_routes=onboarding_feature.AUTHENTICATED_ROUTES,
        )
        onboarding_feature.register(router)

        get_handler, params = router.resolve("GET", "/api/v1/onboarding")
        code, payload = get_handler(Request("GET", "/api/v1/onboarding", params, {}, {}, employee_a, self.store))
        self.assertEqual(code, 200)
        self.assertEqual(payload["total_count"], 6)

        dismiss_handler, params = router.resolve("POST", "/api/v1/onboarding/dismiss")
        with self.assertRaises(PermissionError_):
            dismiss_handler(Request("POST", "/api/v1/onboarding/dismiss", params, {}, {}, employee_a, self.store))
        code, payload = dismiss_handler(Request("POST", "/api/v1/onboarding/dismiss", params, {}, {}, self.admin_a, self.store))
        self.assertEqual(code, 200)
        self.assertTrue(payload["dismissed"])

        restore_handler, params = router.resolve("POST", "/api/v1/onboarding/restore")
        with self.assertRaises(PermissionError_):
            restore_handler(Request("POST", "/api/v1/onboarding/restore", params, {}, {}, employee_a, self.store))
        code, payload = restore_handler(Request("POST", "/api/v1/onboarding/restore", params, {}, {}, self.admin_a, self.store))
        self.assertEqual(code, 200)
        self.assertFalse(payload["dismissed"])


if __name__ == "__main__":
    unittest.main()
