"""Unit, cross-framework readiness, API feature, and Postgres RLS tests for Common Controls."""

import unittest
from typing import Any, Dict, List, Optional

import psycopg

from src.api.features import common_controls as cc_feature
from src.api.router import Request, Router
from src.appstore import common_controls as cc_api
from src.appstore import controls as control_api
from src.appstore import documents as document_api
from src.appstore import evidence as evidence_api
from src.appstore import policies as policy_api
from src.appstore import seed_compliance
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.permissions import PERMISSIONS
from src.appstore.store import Actor, AppStore, utc_now
from src.checks.base import CheckResult
from src.runner import CHECK_REGISTRY
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


def _build_feature_router() -> Router:
    router = Router(
        strict=True,
        permissions=dict(cc_feature.ROUTE_PERMISSIONS),
        public_routes=cc_feature.PUBLIC_ROUTES,
        authenticated_routes=cc_feature.AUTHENTICATED_ROUTES,
    )
    cc_feature.register(router)
    return router


def _dispatch(
    router: Router,
    store: AppStore,
    actor: Actor,
    method: str,
    path: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    query: Optional[Dict[str, Any]] = None,
    registered: Optional[List[str]] = None,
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
        context={"registered": list(registered) if registered is not None else list(CHECK_REGISTRY.keys())},
    )
    return resolved.handler(req)


class PureCommonControlsUnitTests(unittest.TestCase):
    """Fast unit tests for templates, readiness derivation, and feature contract."""

    def test_default_templates_are_complete_unique_and_free_of_em_dashes(self):
        templates = cc_api.DEFAULT_COMMON_CONTROL_TEMPLATES
        self.assertEqual(len(templates), 10)
        codes = [t["code"] for t in templates]
        self.assertEqual(len(codes), len(set(codes)))
        expected_codes = {
            "CC-IAM-01", "CC-IAM-02", "CC-IAM-03", "CC-IAM-04", "CC-IAM-05",
            "CC-SDLC-01", "CC-NET-01", "CC-NET-02", "CC-LOG-01", "CC-DATA-01",
        }
        self.assertEqual(set(codes), expected_codes)
        for template in templates:
            self.assertGreaterEqual(len(template["control_codes"]), 2)
            for field in ("code", "title", "domain", "description"):
                self.assertNotIn("\u2014", template[field])
                self.assertNotIn("NullExpert", template[field])

    def test_feature_module_contract_and_strict_router(self):
        self.assertEqual(len(cc_feature.ROUTE_PERMISSIONS), 8)
        self.assertEqual(cc_feature.HISTORY_RESOURCE, {"common_control": "controls"})
        self.assertEqual(cc_feature.PUBLIC_ROUTES, ())
        self.assertEqual(cc_feature.AUTHENTICATED_ROUTES, ())
        for perm in cc_feature.ROUTE_PERMISSIONS.values():
            if isinstance(perm, tuple):
                for key in perm:
                    self.assertIn(key, PERMISSIONS)
            else:
                self.assertIn(perm, PERMISSIONS)

        router = _build_feature_router()
        self.assertEqual(router.undeclared(), [])
        self.assertEqual(len(router.routes()), 8)

        # Static /seed must resolve cleanly without matching {common_control_id}.
        resolved = router.resolve_route("POST", "/api/v1/common-controls/seed")
        self.assertIsNotNone(resolved)
        self.assertEqual(resolved.params, {})

    def test_readiness_derivation_edge_cases(self):
        self.assertEqual(cc_api._derive_readiness([]), ("unmapped", 0, 0))
        self.assertEqual(
            cc_api._derive_readiness([{"readiness": "excluded", "in_scope": True}]),
            ("excluded", 0, 0),
        )
        self.assertEqual(
            cc_api._derive_readiness([
                {"readiness": "gap", "in_scope": True},
                {"readiness": "partial", "in_scope": True},
            ]),
            ("gap", 2, 0),
        )
        self.assertEqual(
            cc_api._derive_readiness([
                {"readiness": "ready", "in_scope": True},
                {"readiness": "gap", "in_scope": True},
            ]),
            ("partial", 2, 1),
        )
        self.assertEqual(
            cc_api._derive_readiness([
                {"readiness": "ready", "in_scope": True},
                {"readiness": "ready", "in_scope": True},
                {"readiness": "excluded", "in_scope": True},
            ]),
            ("ready", 2, 2),
        )


class CommonControlsPostgresTests(unittest.TestCase):
    """Integration tests against Postgres using the non-superuser nullexpert_app role."""

    def setUp(self):
        self.superuser_dsn = test_dsn()
        self.app_dsn = test_app_dsn()
        migrated_database(self.superuser_dsn)

        admin_store = AppStore(self.superuser_dsn)
        with admin_store.read(org_id=None) as conn:
            self.org_a = str(conn.execute("INSERT INTO org (name) VALUES ('Org Alpha') RETURNING id").fetchone()["id"])
            self.org_b = str(conn.execute("INSERT INTO org (name) VALUES ('Org Beta') RETURNING id").fetchone()["id"])
            now = utc_now()
            conn.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
                "VALUES ('admin-a', %s, 'Alice Admin', 'alice@alpha.test', 'admin', 'CISO', 1, 'user', %s), "
                "('approver-a', %s, 'Alex Approver', 'alex@alpha.test', 'approver', 'Compliance Lead', 1, 'user', %s), "
                "('auditor-a', %s, 'Arthur Auditor', 'arthur@alpha.test', 'auditor', 'Auditor', 1, 'user', %s), "
                "('admin-b', %s, 'Bob Admin', 'bob@beta.test', 'admin', 'CISO', 1, 'user', %s)",
                (self.org_a, now, self.org_a, now, self.org_a, now, self.org_b, now),
            )
            conn.commit()

        # Sync PCI DSS v4.0.1 and SOC 2 catalogs into both orgs.
        seed_compliance.sync_catalogs(admin_store, utc_now(), self.org_a)
        seed_compliance.sync_catalogs(admin_store, utc_now(), self.org_b)

        # Exercise all behavior under the non-superuser runtime role (FORCE RLS active).
        self.store = AppStore(self.app_dsn)
        self.actor_a = self.store.actor_from_user_id(self.org_a, "admin-a")
        self.approver_a = self.store.actor_from_user_id(self.org_a, "approver-a")
        self.auditor_a = self.store.actor_from_user_id(self.org_a, "auditor-a")
        self.actor_b = self.store.actor_from_user_id(self.org_b, "admin-b")
        self.router = _build_feature_router()

    def _control_id(self, org_id: str, code: str) -> str:
        with self.store.read(org_id=org_id) as conn:
            row = conn.execute(
                "SELECT id FROM controls WHERE org_id = %s AND code = %s",
                (org_id, code),
            ).fetchone()
            self.assertIsNotNone(row, "Expected catalog control %s in org %s" % (code, org_id))
            return str(row["id"])

    def test_seeding_idempotency_and_cross_framework_mappings(self):
        status, first = _dispatch(self.router, self.store, self.actor_a, "POST", "/api/v1/common-controls/seed")
        self.assertEqual(status, 200)
        self.assertEqual(first["created"], 10)
        self.assertEqual(first["existing"], 0)
        self.assertEqual(first["total_templates"], 10)
        # 10 templates map to 23 total PCI DSS + SOC 2 control links.
        self.assertEqual(first["links_created"], 23)
        self.assertEqual(len(first["common_controls"]), 10)

        # Catalog origin keeps sample_counts clean.
        self.assertEqual(self.store.sample_counts(self.org_a).get("common_controls", 0), 0)

        by_code = {item["code"]: item for item in first["common_controls"]}
        iam01 = by_code["CC-IAM-01"]
        self.assertEqual(iam01["origin"], "catalog")
        self.assertEqual(iam01["frameworks_covered"], ["PCI DSS v4.0.1", "SOC 2"])
        self.assertEqual(iam01["mapped_count"], 2)
        self.assertEqual(iam01["ready_count"], 0)
        self.assertEqual(iam01["readiness"], "gap")
        self.assertIn("entra_mfa_coverage", iam01["check_modules"])
        self.assertIn("github_org_two_factor", iam01["check_modules"])

        net01 = by_code["CC-NET-01"]
        self.assertEqual(net01["frameworks_covered"], ["PCI DSS v4.0.1", "SOC 2"])
        self.assertIn("cloudflare_tls_minimum", net01["check_modules"])
        self.assertIn("cloudflare_always_use_https", net01["check_modules"])

        # Edit one seeded control, then re-seed: idempotent and preserves user edit.
        cc_api.update_common_control(
            self.store, self.actor_a, self.org_a, iam01["id"],
            {"title": "Workforce & Admin MFA Enforcement", "owner_user_id": "admin-a"},
        )
        second = cc_api.seed_default_common_controls(self.store, self.actor_a, self.org_a)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["existing"], 10)
        self.assertEqual(second["links_created"], 0)
        refreshed = cc_api.get_common_control(self.store, self.actor_a, self.org_a, iam01["id"])
        self.assertEqual(refreshed["title"], "Workforce & Admin MFA Enforcement")
        self.assertEqual(refreshed["owner_name"], "Alice Admin")

    def test_cross_framework_readiness_progression_and_proof_deduplication(self):
        seeded = cc_api.seed_default_common_controls(self.store, self.actor_a, self.org_a)
        iam01_id = next(item["id"] for item in seeded["common_controls"] if item["code"] == "CC-IAM-01")
        pci_842 = self._control_id(self.org_a, "8.4.2")
        soc2_cc61 = self._control_id(self.org_a, "CC6.1")
        registered = list(CHECK_REGISTRY.keys())

        # Demo check run must NOT satisfy proof or readiness.
        demo_run = evidence_api.start_run(self.store, self.actor_a, self.org_a, "demo", 2)
        for code in ("8.4.2", "CC6.1"):
            evidence_api.record_result(
                self.store, self.actor_a, self.org_a, demo_run,
                CheckResult(
                    control_id=code,
                    check_module="entra_mfa_coverage",
                    status="pass",
                    checked_at=utc_now(),
                    summary="Demo MFA pass",
                    evidence={"active_users": 10},
                ),
                24, 48,
            )
        evidence_api.finish_run(self.store, self.actor_a, self.org_a, demo_run["id"], 2)

        view_after_demo = evidence_api.monitoring_view(self.store, self.org_a)
        with self.assertRaises(ConflictError):
            control_api.update_control(
                self.store, self.actor_a, self.org_a, pci_842,
                {"implementation_status": "implemented"},
                monitoring=view_after_demo, registered=registered,
            )

        # Create ONE real proving document (activated to current) and ONE real published policy,
        # linked to BOTH 8.4.2 and CC6.1.
        doc = document_api.create_document(
            self.store, self.actor_a, self.org_a,
            {
                "title": "MFA Enforcement Configuration Export",
                "category": "Access",
                "content": "Verified conditional access and MFA enforcement.",
                "owner_user_id": "admin-a",
            },
        )
        document_api.activate(self.store, self.approver_a, self.org_a, doc["id"])
        pol = policy_api.create_policy(
            self.store, self.actor_a, self.org_a,
            {
                "title": "Identity and Authentication Policy",
                "body": "MFA is mandatory for every workforce and privileged account.",
                "summary": "Enforces MFA across systems.",
                "owner_user_id": "admin-a",
            },
        )
        policy_api.submit(self.store, self.actor_a, self.org_a, pol["id"])
        policy_api.approve(self.store, self.approver_a, self.org_a, pol["id"])
        policy_api.publish(self.store, self.approver_a, self.org_a, pol["id"])

        for cid in (pci_842, soc2_cc61):
            control_api.link_document(self.store, self.actor_a, self.org_a, cid, doc["id"])
            control_api.link_policy(self.store, self.actor_a, self.org_a, cid, pol["id"])

        # Mark PCI 8.4.2 implemented -> CC-IAM-01 becomes "partial" (1 of 2 ready),
        # and proving counts are deduplicated to 1 document and 1 policy (not 2).
        control_api.update_control(
            self.store, self.actor_a, self.org_a, pci_842,
            {"implementation_status": "implemented"},
            monitoring=view_after_demo, registered=registered,
        )
        partial_state = cc_api.get_common_control(
            self.store, self.actor_a, self.org_a, iam01_id,
            monitoring=view_after_demo, registered=registered,
        )
        self.assertEqual(partial_state["readiness"], "partial")
        self.assertEqual(partial_state["mapped_count"], 2)
        self.assertEqual(partial_state["ready_count"], 1)
        self.assertEqual(partial_state["proving_evidence_count"], 1)
        self.assertEqual(partial_state["proving_policy_count"], 1)

        # Mark SOC 2 CC6.1 implemented -> CC-IAM-01 becomes "ready" (2 of 2 ready).
        control_api.update_control(
            self.store, self.actor_a, self.org_a, soc2_cc61,
            {"implementation_status": "implemented"},
            monitoring=view_after_demo, registered=registered,
        )
        ready_state = cc_api.get_common_control(
            self.store, self.actor_a, self.org_a, iam01_id,
            monitoring=view_after_demo, registered=registered,
        )
        self.assertEqual(ready_state["readiness"], "ready")
        self.assertEqual(ready_state["ready_count"], 2)
        self.assertEqual(ready_state["proving_evidence_count"], 1)
        self.assertEqual(ready_state["proving_policy_count"], 1)

        # Verify query filters on GET /api/v1/common-controls.
        code_status, ready_list = _dispatch(
            self.router, self.store, self.actor_a, "GET", "/api/v1/common-controls",
            query={"readiness": "ready", "domain": "Identity & Access"},
        )
        self.assertEqual(code_status, 200)
        self.assertEqual([item["code"] for item in ready_list["common_controls"]], ["CC-IAM-01"])

    def test_crud_link_unlink_permissions_and_audit_trail(self):
        pci_421 = self._control_id(self.org_a, "4.2.1")
        soc2_cc67 = self._control_id(self.org_a, "CC6.7")

        # Create custom common control via router.
        status, created = _dispatch(
            self.router, self.store, self.actor_a, "POST", "/api/v1/common-controls",
            body={
                "code": "CC-CUSTOM-01",
                "title": "Zero Trust Transport Security",
                "domain": "Network & Edge",
                "description": "Custom transport encryption baseline.",
            },
        )
        self.assertEqual(status, 201)
        cc = created["common_control"]
        cc_id = cc["id"]
        self.assertEqual(cc["readiness"], "unmapped")
        self.assertEqual(cc["mapped_count"], 0)
        self.assertEqual(cc["origin"], "user")

        # Duplicate code fails with ConflictError.
        with self.assertRaises(ConflictError):
            cc_api.create_common_control(
                self.store, self.actor_a, self.org_a,
                {"code": "CC-CUSTOM-01", "title": "Dup", "domain": "Network & Edge"},
            )

        # Link single control, then batch link second control.
        status, linked1 = _dispatch(
            self.router, self.store, self.actor_a, "POST", "/api/v1/common-controls/%s/links" % cc_id,
            body={"control_id": pci_421},
        )
        self.assertEqual(status, 200)
        self.assertEqual(linked1["common_control"]["mapped_count"], 1)
        self.assertEqual(linked1["common_control"]["frameworks_covered"], ["PCI DSS v4.0.1"])

        status, linked2 = _dispatch(
            self.router, self.store, self.actor_a, "POST", "/api/v1/common-controls/%s/links" % cc_id,
            body={"control_ids": [pci_421, soc2_cc67]},
        )
        self.assertEqual(status, 200)
        self.assertEqual(linked2["common_control"]["mapped_count"], 2)
        self.assertEqual(linked2["common_control"]["frameworks_covered"], ["PCI DSS v4.0.1", "SOC 2"])

        # PATCH metadata.
        status, patched = _dispatch(
            self.router, self.store, self.actor_a, "PATCH", "/api/v1/common-controls/%s" % cc_id,
            body={"title": "Updated Transport Security", "owner_user_id": "admin-a"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(patched["common_control"]["title"], "Updated Transport Security")
        self.assertEqual(patched["common_control"]["owner_name"], "Alice Admin")

        # Auditor can read, cannot write.
        status, fetched = _dispatch(
            self.router, self.store, self.auditor_a, "GET", "/api/v1/common-controls/%s" % cc_id,
        )
        self.assertEqual(status, 200)
        self.assertEqual(fetched["common_control"]["id"], cc_id)
        with self.assertRaises(PermissionError_):
            cc_api.update_common_control(self.store, self.auditor_a, self.org_a, cc_id, {"title": "Blocked"})
        with self.assertRaises(PermissionError_):
            cc_api.seed_default_common_controls(self.store, self.auditor_a, self.org_a)

        # Unlink one control, then verify missing link raises NotFoundError.
        status, unlinked = _dispatch(
            self.router, self.store, self.actor_a, "DELETE",
            "/api/v1/common-controls/%s/links/%s" % (cc_id, soc2_cc67),
        )
        self.assertEqual(status, 200)
        self.assertEqual(unlinked["common_control"]["mapped_count"], 1)
        with self.assertRaises(NotFoundError):
            cc_api.unlink_control(self.store, self.actor_a, self.org_a, cc_id, soc2_cc67)

        # Delete common control and verify audit events were recorded.
        status, deleted = _dispatch(
            self.router, self.store, self.actor_a, "DELETE", "/api/v1/common-controls/%s" % cc_id,
        )
        self.assertEqual(status, 200)
        self.assertTrue(deleted["deleted"])
        with self.assertRaises(NotFoundError):
            cc_api.get_common_control(self.store, self.actor_a, self.org_a, cc_id)

        events = self.store.audit_events(self.org_a, "common_control", cc_id)
        actions = {e["action"] for e in events}
        self.assertTrue({
            "common_control.create",
            "common_control.link_control",
            "common_control.update",
            "common_control.unlink_control",
            "common_control.delete",
        }.issubset(actions))

    def test_rls_tenant_isolation_under_nullexpert_app(self):
        seeded_a = cc_api.seed_default_common_controls(self.store, self.actor_a, self.org_a)
        seeded_b = cc_api.seed_default_common_controls(self.store, self.actor_b, self.org_b)
        self.assertEqual(len(seeded_a["common_controls"]), 10)
        self.assertEqual(len(seeded_b["common_controls"]), 10)

        cc_a = seeded_a["common_controls"][0]["id"]
        cc_b = seeded_b["common_controls"][0]["id"]
        ctrl_b = self._control_id(self.org_b, "8.4.2")

        # Org A cannot read, mutate, delete, or link Org B's common controls or framework controls.
        with self.assertRaises(NotFoundError):
            cc_api.get_common_control(self.store, self.actor_a, self.org_a, cc_b)
        with self.assertRaises(NotFoundError):
            cc_api.update_common_control(self.store, self.actor_a, self.org_a, cc_b, {"title": "Cross-Tenant"})
        with self.assertRaises(NotFoundError):
            cc_api.delete_common_control(self.store, self.actor_a, self.org_a, cc_b)
        with self.assertRaises(NotFoundError):
            cc_api.link_control(self.store, self.actor_a, self.org_a, cc_a, ctrl_b)

        # Direct SQL check as nullexpert_app: without app.current_org, 0 rows visible;
        # with app.current_org = org_a, only org_a rows visible.
        with psycopg.connect(self.app_dsn) as conn:
            self.assertEqual(conn.execute("SELECT current_user").fetchone()[0], "nullexpert_app")
            self.assertEqual(conn.execute("SELECT count(*) FROM common_controls").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT count(*) FROM common_control_links").fetchone()[0], 0)

            conn.execute("SELECT set_config('app.current_org', %s, true)", (self.org_a,))
            rows_a = conn.execute("SELECT DISTINCT org_id::text FROM common_controls").fetchall()
            links_a = conn.execute("SELECT DISTINCT org_id::text FROM common_control_links").fetchall()
            self.assertEqual([r[0] for r in rows_a], [self.org_a])
            self.assertEqual([r[0] for r in links_a], [self.org_a])
            conn.rollback()


if __name__ == "__main__":
    unittest.main()
