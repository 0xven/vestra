"""Compliance core tests: controls, frameworks, documents, audits."""

import unittest

from src.appstore import audits as audit_api
from src.appstore import controls as control_api
from src.appstore import documents as document_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from src.catalog import load_catalog
from tests.pg_helper import seeded_database, test_dsn

PCI = "pci-dss-4"
REGISTERED = ["entra_mfa_coverage", "github_branch_protection", "cloudflare_tls_minimum"]


class ComplianceTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        self.org = seeded_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.admin = self.store.actor_from_user_id(org_id=self.org, user_id="venkatesh")
        self.approver = self.store.actor_from_user_id(org_id=self.org, user_id="alex-kennedy")
        self.owner = self.store.actor_from_user_id(org_id=self.org, user_id="priya-raman")
        self.employee = self.store.actor_from_user_id(org_id=self.org, user_id="ben-aldridge")
        # Framework and control row ids are org-suffixed ("<id>::<org>").
        self.pci = "%s::%s" % (PCI, self.org)

    def real_document(self, title):
        """A current, in-force, non-sample document: the only kind that proves a control."""
        document = document_api.create_document(self.store, self.admin, self.org, {"title": title, "content": "x"})
        document_api.activate(self.store, self.admin, self.org, document["id"])
        return document

    def real_policy(self, policy_id):
        """Seeded policies are sample data, which proves nothing. Make one the org's own."""
        with self.store.read(org_id=None) as connection:
            connection.execute(
                "UPDATE policies SET origin = 'user', status = 'published' WHERE id = %s AND org_id = %s",
                (policy_id, self.org),
            )
            connection.commit()

    def cid(self, code):
        return "%s-%s::%s" % (PCI, code, self.org)

    def control(self, code):
        return control_api.get_control(self.store, self.admin, self.org, self.cid(code), {}, REGISTERED)

    def frameworks(self, monitoring=None):
        return {
            item["id"]: item
            for item in control_api.framework_summary(self.store, self.admin, self.org, monitoring or {}, REGISTERED)
        }


class ControlTests(ComplianceTestCase):
    def test_catalog_is_the_source_of_controls(self):
        """Counted from the catalog itself, so growing it is not a test failure."""
        catalog = load_catalog()
        expected_codes = {
            str(control["control_id"])
            for family in catalog["requirement_families"]
            for control in family["controls"]
        }
        controls = control_api.list_controls(self.store, self.admin, self.org, self.pci, {}, REGISTERED)
        self.assertEqual({item["code"] for item in controls}, expected_codes)
        for expected in ("8.4.2", "6.2.1", "4.2.1", "8.2.6"):
            self.assertIn(expected, expected_codes)

    def test_cannot_mark_implemented_without_proof(self):
        # 10.1.1 is manual and no sample document or policy points at it.
        control = self.control("10.1.1")
        self.assertEqual(control["evidence_count"], 0)
        self.assertEqual(control["policy_count"], 0)
        self.assertEqual(control["monitoring_state"], "manual")
        self.assertFalse(control["can"]["mark_implemented"]["allowed"])
        self.assertIn("Link evidence", control["can"]["mark_implemented"]["reason"])
        with self.assertRaises(ConflictError) as caught:
            control_api.update_control(self.store, self.admin, self.org, control["id"], {"implementation_status": "implemented"})
        self.assertIn("Link evidence", str(caught.exception))

    def test_linking_evidence_unlocks_implementation(self):
        document = self.real_document("Storage minimisation note")
        control = self.control("3.2.1")
        control_api.link_document(self.store, self.admin, self.org, control["id"], document["id"])
        control_api.update_control(self.store, self.admin, self.org, control["id"], {"implementation_status": "implemented"})
        updated = self.control("3.2.1")
        self.assertEqual(updated["readiness"], "ready")
        self.assertEqual(updated["evidence_count"], 1)

    def test_removing_the_last_evidence_demotes_an_implemented_control(self):
        document = self.real_document("Temp evidence")
        control = self.control("10.2.1")
        control_api.link_document(self.store, self.admin, self.org, control["id"], document["id"])
        control_api.update_control(self.store, self.admin, self.org, control["id"], {"implementation_status": "implemented"})

        control_api.unlink_document(self.store, self.admin, self.org, control["id"], document["id"])
        demoted = self.control("10.2.1")
        self.assertEqual(demoted["implementation_status"], "in_progress")
        self.assertNotEqual(demoted["readiness"], "ready")

    def test_a_declared_module_alone_is_not_proof(self):
        """A registered module that has never run proves nothing yet."""
        control_api.unlink_policy(self.store, self.admin, self.org, self.cid("8.4.2"), "access-control-policy")
        control = self.control("8.4.2")
        self.assertEqual(control["check_module"], "entra_mfa_coverage")
        self.assertEqual(control["monitoring_state"], "awaiting_first_run")
        self.assertEqual(control["policy_count"], 0)
        self.assertFalse(control["can"]["mark_implemented"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            control_api.update_control(
                self.store, self.admin, self.org, control["id"],
                {"implementation_status": "implemented"}, {}, REGISTERED,
            )
        self.assertEqual(caught.exception.detail["monitoring_state"], "awaiting_first_run")

    def test_a_caller_with_no_evidence_view_cannot_use_a_module_as_proof(self):
        """Omitting the evidence view refuses instead of trusting a module name."""
        control_api.unlink_policy(self.store, self.admin, self.org, self.cid("8.4.2"), "access-control-policy")
        with self.assertRaises(ConflictError) as caught:
            control_api.update_control(
                self.store, self.admin, self.org, self.cid("8.4.2"), {"implementation_status": "implemented"},
            )
        self.assertEqual(caught.exception.detail["monitoring_state"], "declared_only")

    def test_a_passing_registered_check_counts_as_proof(self):
        control_api.unlink_policy(self.store, self.admin, self.org, self.cid("8.4.2"), "access-control-policy")
        passing = {"8.4.2": {"entra_mfa_coverage": {"status": "pass", "is_stale": False}}}
        control_api.update_control(
            self.store, self.admin, self.org, self.cid("8.4.2"),
            {"implementation_status": "implemented"}, passing, REGISTERED,
        )
        proven = control_api.get_control(self.store, self.admin, self.org, self.cid("8.4.2"), passing, REGISTERED)
        self.assertEqual(proven["implementation_status"], "implemented")
        self.assertEqual(proven["readiness"], "ready")
        # The same stored row, read without that passing evidence, is an unproven claim.
        self.assertEqual(self.control("8.4.2")["readiness"], "unproven")

    def test_a_stale_or_failing_check_does_not_prove_a_control(self):
        control_api.unlink_policy(self.store, self.admin, self.org, self.cid("8.4.2"), "access-control-policy")
        for monitoring in (
            {"8.4.2": {"entra_mfa_coverage": {"status": "pass", "is_stale": True}}},
            {"8.4.2": {"entra_mfa_coverage": {"status": "fail", "is_stale": False}}},
            {"8.4.2": {"entra_mfa_coverage": {"status": "check_failed", "is_stale": False}}},
        ):
            with self.assertRaises(ConflictError):
                control_api.update_control(
                    self.store, self.admin, self.org, self.cid("8.4.2"),
                    {"implementation_status": "implemented"}, monitoring, REGISTERED,
                )

    def test_an_unregistered_module_is_not_proof_even_with_a_passing_row(self):
        """8.3.6 declares entra_password_policy, which is not in this test's REGISTERED list."""
        with self.assertRaises(ConflictError) as caught:
            control_api.update_control(
                self.store, self.admin, self.org, self.cid("8.3.6"),
                {"implementation_status": "implemented"},
                {"8.3.6": {"entra_password_policy": {"status": "pass", "is_stale": False}}}, REGISTERED,
            )
        self.assertEqual(caught.exception.detail["monitoring_state"], "declared_only")

    def test_a_mapped_policy_is_proof_for_the_control_it_names(self):
        """The policy library and the control register read the same rows."""
        self.real_policy("data-management-policy")
        control = self.control("3.2.1")
        self.assertEqual(control["policy_count"], 1)
        self.assertEqual([item["id"] for item in control["policies"]], ["data-management-policy"])
        control_api.update_control(self.store, self.admin, self.org, control["id"], {"implementation_status": "implemented"})
        self.assertEqual(self.control("3.2.1")["readiness"], "ready")

    def test_unmapping_the_last_policy_demotes_the_control(self):
        self.real_policy("data-management-policy")
        control_api.update_control(self.store, self.admin, self.org, self.cid("3.2.1"), {"implementation_status": "implemented"})
        self.assertEqual(self.control("3.2.1")["readiness"], "ready")
        control_api.unlink_policy(self.store, self.admin, self.org, self.cid("3.2.1"), "data-management-policy")
        demoted = self.control("3.2.1")
        self.assertEqual(demoted["policy_count"], 0)
        self.assertEqual(demoted["implementation_status"], "in_progress")

    def test_unmapping_a_policy_that_was_never_mapped_is_not_found(self):
        with self.assertRaises(NotFoundError):
            control_api.unlink_policy(self.store, self.admin, self.org, self.cid("10.2.1"), "data-management-policy")

    def test_employees_cannot_unmap_a_policy(self):
        with self.assertRaises(PermissionError_):
            control_api.unlink_policy(self.store, self.employee, self.org, self.cid("3.2.1"), "data-management-policy")

    def test_exclusion_requires_an_exception_note(self):
        control = self.control("9.2.1")
        with self.assertRaises(ConflictError) as caught:
            control_api.update_control(self.store, self.admin, self.org, control["id"], {"implementation_status": "not_applicable"})
        self.assertIn("exception note", str(caught.exception))

        control_api.update_control(self.store, self.admin, self.org, control["id"], {
            "implementation_status": "not_applicable",
            "exception_note": "All infrastructure is cloud hosted. No company controlled facility is in scope.",
        })
        excluded = self.control("9.2.1")
        self.assertEqual(excluded["readiness"], "excluded")

    def test_excluded_controls_leave_the_readiness_denominator(self):
        before = self.frameworks()[self.pci]
        control_api.update_control(self.store, self.admin, self.org, self.cid("9.2.1"), {
            "implementation_status": "not_applicable", "exception_note": "Cloud hosted only.",
        })
        after = self.frameworks()[self.pci]
        self.assertEqual(after["control_applicable"], before["control_applicable"] - 1)
        self.assertEqual(after["control_excluded"], before["control_excluded"] + 1)
        # Excluding a control shrinks the denominator, so readiness can only hold
        # or rise. Whether it moves a whole percentage point depends on how many
        # controls the catalog holds, which is not what this test is about.
        self.assertGreaterEqual(after["readiness_percent"], before["readiness_percent"])
        self.assertEqual(
            after["readiness_percent"],
            int(round(after["control_ready"] / after["control_applicable"] * 100)),
        )

    def test_employees_cannot_change_controls(self):
        with self.assertRaises(PermissionError_):
            control_api.update_control(self.store, self.employee, self.org, self.cid("3.2.1"), {"notes": "hello"})

    def test_owner_must_be_an_active_user(self):
        with self.assertRaises(ValidationError):
            control_api.update_control(self.store, self.admin, self.org, self.cid("3.2.1"), {"owner_user_id": "nobody"})

    def test_unknown_status_is_rejected(self):
        with self.assertRaises(ValidationError):
            control_api.update_control(self.store, self.admin, self.org, self.cid("3.2.1"), {"implementation_status": "done"})


class MonitoringCompositionTests(ComplianceTestCase):
    def test_declared_but_unregistered_modules_are_labelled_honestly(self):
        # 8.3.6 declares entra_password_policy, which is not in this test's REGISTERED list.
        self.assertEqual(self.control("8.3.6")["monitoring_state"], "declared_only")

    def test_registered_module_with_no_evidence_is_awaiting_its_first_run(self):
        self.assertEqual(self.control("8.4.2")["monitoring_state"], "awaiting_first_run")

    def test_evidence_states_map_through(self):
        cases = [
            ({"8.4.2": {"entra_mfa_coverage": {"status": "pass", "is_stale": False}}}, "passing"),
            ({"8.4.2": {"entra_mfa_coverage": {"status": "fail", "is_stale": False}}}, "failing"),
            ({"8.4.2": {"entra_mfa_coverage": {"status": "check_failed", "is_stale": False}}}, "check_failed"),
            ({"8.4.2": {"entra_mfa_coverage": {"status": "pass", "is_stale": True}}}, "stale"),
        ]
        for monitoring, expected in cases:
            control = control_api.get_control(self.store, self.admin, self.org, self.cid("8.4.2"), monitoring, REGISTERED)
            self.assertEqual(control["monitoring_state"], expected, expected)

    def test_a_control_with_no_module_is_manual(self):
        self.assertEqual(self.control("9.1.1")["monitoring_state"], "manual")


class DocumentTests(ComplianceTestCase):
    def test_activation_requires_something_to_point_at(self):
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Empty evidence"})
        with self.assertRaises(ValidationError) as caught:
            document_api.activate(self.store, self.admin, self.org, document["id"])
        self.assertIn("Add content", str(caught.exception))

    def test_activation_sets_an_expiry_from_the_cadence(self):
        document = document_api.create_document(
            self.store, self.admin, self.org, {"title": "Config export", "content": "x", "review_cadence_months": 6}
        )
        current = document_api.activate(self.store, self.admin, self.org, document["id"])
        self.assertEqual(current["status"], "current")
        self.assertIsNotNone(current["expires_at"])
        self.assertGreater(current["days_until_expiry"], 150)

    def test_expiry_is_derived_from_the_date_not_the_stored_status(self):
        expired = next(
            item for item in document_api.list_documents(self.store, self.admin, self.org)
            if item["title"] == "Security awareness training completion"
        )
        self.assertEqual(expired["status"], "current")
        self.assertEqual(expired["effective_status"], "expired")
        self.assertLess(expired["days_until_expiry"], 0)

    def test_expiring_soon_is_flagged(self):
        soon = next(
            item for item in document_api.list_documents(self.store, self.admin, self.org)
            if item["title"] == "Incident response tabletop record"
        )
        self.assertTrue(soon["is_expiring"])

    def test_renewal_pushes_the_window_forward(self):
        expired = next(
            item for item in document_api.list_documents(self.store, self.admin, self.org)
            if item["title"] == "Security awareness training completion"
        )
        renewed = document_api.renew(self.store, self.admin, self.org, expired["id"], "2026 completion export")
        self.assertEqual(renewed["effective_status"], "current")
        self.assertGreater(renewed["days_until_expiry"], 0)
        self.assertEqual(renewed["content"], "2026 completion export")

    def test_a_linked_document_cannot_be_deleted(self):
        linked = next(
            item for item in document_api.list_documents(self.store, self.admin, self.org) if item["control_count"] > 0
        )
        self.assertFalse(linked["can"]["delete"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            document_api.delete_document(self.store, self.admin, self.org, linked["id"])
        self.assertIn("Archive", str(caught.exception))

    def test_an_unlinked_draft_can_be_deleted(self):
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Scratch note"})
        self.assertTrue(document["can"]["delete"]["allowed"])
        document_api.delete_document(self.store, self.admin, self.org, document["id"])
        with self.assertRaises(NotFoundError):
            document_api.get_document(self.store, self.admin, self.org, document["id"])

    def test_archived_documents_are_hidden_by_default(self):
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Old export", "content": "x"})
        document_api.archive(self.store, self.admin, self.org, document["id"])
        visible = {item["id"] for item in document_api.list_documents(self.store, self.admin, self.org)}
        self.assertNotIn(document["id"], visible)

    def test_archiving_is_not_terminal_and_a_restore_returns_a_draft(self):
        """Archiving used to leave a record no action could touch."""
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Recoverable", "content": "x"})
        document_api.activate(self.store, self.admin, self.org, document["id"])
        archived = document_api.archive(self.store, self.admin, self.org, document["id"])
        self.assertEqual(archived["status"], "archived")
        self.assertTrue(archived["can"]["restore"]["allowed"])

        restored = document_api.restore(self.store, self.admin, self.org, document["id"])
        self.assertEqual(restored["status"], "draft")
        self.assertIsNone(restored["archived_at"])
        # It has to be made current again before it counts as evidence.
        self.assertTrue(restored["can"]["activate"]["allowed"])

    def test_a_document_that_is_not_archived_cannot_be_restored(self):
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Live doc", "content": "x"})
        self.assertFalse(document["can"]["restore"]["allowed"])
        with self.assertRaises(ConflictError):
            document_api.restore(self.store, self.admin, self.org, document["id"])

    def test_only_an_author_role_restores_a_document(self):
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Role check", "content": "x"})
        document_api.archive(self.store, self.admin, self.org, document["id"])
        with self.assertRaises(PermissionError_):
            document_api.restore(self.store, self.employee, self.org, document["id"])


class AuditTests(ComplianceTestCase):
    def audit(self):
        return audit_api.list_audits(self.store, self.admin, self.org)[0]

    def test_seeded_audit_derives_its_completion(self):
        audit = self.audit()
        self.assertEqual(audit["status"], "fieldwork")
        self.assertEqual(audit["request_total"], 6)
        self.assertEqual(audit["request_accepted"], 2)
        self.assertEqual(audit["request_rejected"], 1)
        self.assertEqual(audit["completion_percent"], 33)

    def test_audit_sample_is_scoped_to_period_control_and_real_runs(self):
        from src.appstore import evidence
        from src.checks.base import CheckResult

        audit = audit_api.create_audit(self.store, self.admin, self.org, {
            "name": "Sample window", "framework_id": self.pci,
            "period_start": "2026-01-01", "period_end": "2026-01-31",
        })
        updated = audit_api.add_request(self.store, self.admin, self.org, audit["id"], {
            "title": "Transport settings", "control_id": self.cid("4.2.1"),
        })
        request_id = updated["requests"][0]["id"]

        def record(trigger, date, module="cloudflare_tls_minimum"):
            run = evidence.start_run(self.store, self.admin, self.org, trigger, 1)
            result = CheckResult("4.2.1", module, "fail", date, {})
            return evidence.record_result(self.store, self.admin, self.org, run, result, 24, 48)

        valid = record("manual", "2026-01-31T23:59:59Z")
        invalid = [record("demo", "2026-01-31"), record("manual", "2026-02-01"),
                   record("manual", "2026-01-31", "entra_mfa_coverage")]
        options = audit_api.get_audit(self.store, self.admin, self.org, audit["id"])["requests"][0]["sample_options"]
        self.assertEqual([item["id"] for item in options], [valid])
        by_day = audit_api.get_audit(self.store, self.admin, self.org, audit["id"], "2026-01-30")
        self.assertEqual(by_day["requests"][0]["sample_options"], [])
        with self.assertRaises(ValidationError):
            audit_api.get_audit(self.store, self.admin, self.org, audit["id"], "December")
        for snapshot_id in invalid:
            with self.assertRaises(ValidationError):
                audit_api.submit_request(self.store, self.admin, self.org, request_id, snapshot_id)
        submitted = audit_api.submit_request(self.store, self.admin, self.org, request_id, valid)["requests"][0]
        self.assertEqual(submitted["prepared_manifest"]["observation"]["id"], valid)
        self.assertEqual(submitted["prepared_manifest"]["period_end"], "2026-01-31")
        self.assertEqual(submitted["submitted_sample"]["id"], valid)
        self.assertEqual(submitted["submitted_sample"]["status"], "fail")
        self.assertEqual(submitted["status"], "submitted")

    def test_fieldwork_requires_an_observation_period(self):
        audit = audit_api.create_audit(self.store, self.admin, self.org, {"name": "No period audit", "framework_id": self.pci})
        self.assertFalse(audit["can"]["advance"]["allowed"])
        self.assertIn("observation period", audit["can"]["advance"]["reason"])
        with self.assertRaises(ConflictError):
            audit_api.advance_audit(self.store, self.admin, self.org, audit["id"])

    def test_completion_is_blocked_while_requests_are_open(self):
        audit = self.audit()
        audit_api.advance_audit(self.store, self.admin, self.org, audit["id"])  # fieldwork -> remediation
        remediation = audit_api.get_audit(self.store, self.admin, self.org, audit["id"])
        self.assertEqual(remediation["status"], "remediation")
        self.assertFalse(remediation["can"]["advance"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            audit_api.advance_audit(self.store, self.admin, self.org, audit["id"])
        self.assertIn("still open or rejected", str(caught.exception))

    def test_excluding_a_document_keeps_the_source_and_blocks_empty_submission(self):
        audit = self.audit()
        request = next(item for item in audit["requests"] if not item["document_count"])
        document = self.real_document("Observation for review")
        audit_api.attach_document(self.store, self.admin, self.org, request["id"], document["id"])
        updated = audit_api.attach_document(self.store, self.admin, self.org, request["id"], document["id"], exclude=True)
        current = next(item for item in updated["requests"] if item["id"] == request["id"])
        self.assertFalse(current["can"]["submit"]["allowed"])
        self.assertEqual(document_api.get_document(self.store, self.admin, self.org, document["id"])["title"], document["title"])

    def test_assigned_review_only_exposes_prepared_requests_and_can_be_revoked(self):
        from src.appstore import admin, roles
        role = roles.create_role(self.store, self.admin, self.org, {
            "name": "External review", "permissions": ["audits:review_assigned"],
        })
        user = admin.create_user(self.store, self.admin, self.org, {
            "name": "Review guest", "email": "review@example.test", "role": role["key"],
        })
        reviewer = self.store.actor_from_user_id(self.org, user["id"])
        audit = self.audit()
        self.assertEqual(audit_api.list_audits(self.store, reviewer, self.org), [])
        audit_api.update_audit(self.store, self.admin, self.org, audit["id"], {"reviewer_email": user["email"]})
        self.assertFalse(any(r["status"] == "open" for r in audit_api.get_audit(self.store, reviewer, self.org, audit["id"])["requests"]))
        request = next(item for item in audit["requests"] if item["status"] == "open")
        doc = self.real_document("Scoped evidence")
        audit_api.attach_document(self.store, self.admin, self.org, request["id"], doc["id"])
        audit_api.submit_request(self.store, self.admin, self.org, request["id"])
        with self.assertRaises(ValidationError):
            audit_api.decide_request(self.store, reviewer, self.org, request["id"], False, "", True)
        result = audit_api.decide_request(self.store, reviewer, self.org, request["id"], False, "Outside the agreed scope", True)
        self.assertEqual(next(r for r in result["requests"] if r["id"] == request["id"])["status"], "not_required")
        audit_api.update_audit(self.store, self.admin, self.org, audit["id"], {"reviewer_email": ""})
        with self.assertRaises(NotFoundError):
            audit_api.get_audit(self.store, reviewer, self.org, audit["id"])

    def test_a_request_cannot_be_submitted_without_evidence(self):
        audit = self.audit()
        empty = next(item for item in audit["requests"] if item["document_count"] == 0)
        self.assertFalse(empty["can"]["submit"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            audit_api.submit_request(self.store, self.admin, self.org, empty["id"])
        self.assertIn("Attach at least one document", str(caught.exception))

    def test_only_an_approver_decides_a_request(self):
        audit = self.audit()
        submitted = next(item for item in audit["requests"] if item["status"] == "submitted")
        with self.assertRaises(PermissionError_):
            audit_api.decide_request(self.store, self.owner, self.org, submitted["id"], True)

    def test_rejection_requires_a_reason(self):
        audit = self.audit()
        submitted = next(item for item in audit["requests"] if item["status"] == "submitted")
        with self.assertRaises(ValidationError) as caught:
            audit_api.decide_request(self.store, self.approver, self.org, submitted["id"], False, "   ")
        self.assertIn("Explain why", str(caught.exception))

    def test_a_rejected_request_can_be_reworked_and_resubmitted(self):
        audit = self.audit()
        rejected = next(item for item in audit["requests"] if item["status"] == "rejected")
        self.assertTrue(rejected["can"]["attach"]["allowed"])
        again = audit_api.submit_request(self.store, self.admin, self.org, rejected["id"])
        reworked = next(item for item in again["requests"] if item["id"] == rejected["id"])
        self.assertEqual(reworked["status"], "submitted")

    def test_evidence_cannot_be_changed_on_a_submitted_request(self):
        audit = self.audit()
        submitted = next(item for item in audit["requests"] if item["status"] == "submitted")
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Late addition", "content": "x"})
        with self.assertRaises(ConflictError):
            audit_api.attach_document(self.store, self.admin, self.org, submitted["id"], document["id"])

    def test_a_complete_audit_is_frozen(self):
        audit = audit_api.create_audit(self.store, self.admin, self.org, {
            "name": "Tiny audit", "framework_id": self.pci,
            "period_start": "2026-01-01T00:00:00Z", "period_end": "2026-03-31T00:00:00Z",
        })
        audit_api.advance_audit(self.store, self.admin, self.org, audit["id"])   # fieldwork
        audit_api.advance_audit(self.store, self.admin, self.org, audit["id"])   # remediation
        done = audit_api.advance_audit(self.store, self.admin, self.org, audit["id"])  # complete
        self.assertEqual(done["status"], "complete")
        self.assertIsNotNone(done["closed_at"])
        self.assertFalse(done["can"]["add_request"]["allowed"])
        with self.assertRaises(ConflictError):
            audit_api.update_audit(self.store, self.admin, self.org, audit["id"], {"auditor_org": "Someone else"})


class AuditTrailTests(ComplianceTestCase):
    def test_compliance_mutations_are_recorded(self):
        document = document_api.create_document(self.store, self.admin, self.org, {"title": "Trail test", "content": "x"})
        control_api.link_document(self.store, self.admin, self.org, self.cid("3.2.1"), document["id"])
        # The seed's own implemented marking is refused (its documents are sample data), so record
        # one control update here with real proof.
        proof = self.real_document("Trail proof")
        control_api.link_document(self.store, self.admin, self.org, self.cid("10.2.1"), proof["id"])
        control_api.update_control(self.store, self.admin, self.org, self.cid("10.2.1"), {"implementation_status": "implemented"})
        # store.audit_events() now filters to one entity, so read the org's whole trail
        # directly. No LIMIT: the seed writes hundreds of events across modules.
        with self.store.read(org_id=self.org) as connection:
            actions = [
                row["action"]
                for row in connection.execute(
                    "SELECT DISTINCT action FROM audit_events WHERE org_id = %s", (self.org,)
                ).fetchall()
            ]
        for expected in ("document.create", "control.link_document", "audit.request.decide", "control.update"):
            self.assertIn(expected, actions)


if __name__ == "__main__":
    unittest.main()
