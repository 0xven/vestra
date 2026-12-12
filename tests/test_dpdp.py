"""DPDP operations: frozen notice versions, append-only consent ledger, rights inbox.

Everything the application does runs as the non-superuser `nullexpert_app`
role, so row-level security and the append-only grants are really enforced.
"""

import hashlib
import json
import unittest
from datetime import datetime, timedelta, timezone

import psycopg.errors

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import dpdp as api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

PASS = "test-passphrase-for-dpdp"
SUBJECT = "customer-4711@example.test"
NOW = datetime(2026, 11, 23, 12, 0, 0, tzinfo=timezone.utc)


class DpdpTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.super = AppStore(test_dsn())
        cls.super.migrate()
        with cls.super.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            cls.other_org = str(
                connection.execute("INSERT INTO org (name) VALUES ('Other') RETURNING id").fetchone()["id"]
            )
            connection.commit()
        seeder.seed(cls.super, org_id=cls.org)
        with cls.super.write(Actor.system(), "test.arrange", "user", "other-admin", org_id=cls.other_org) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, 1, %s, %s)",
                ("other-admin", cls.other_org, "Other Admin", "other-admin@example.test", "admin", "", "user",
                 "2026-11-23T00:00:00Z"),
            )
        cls.store = AppStore(test_app_dsn())
        admin = cls.store.actor_from_user_id(cls.org, "venkatesh")
        cls.auditor_id = admin_api.create_user(
            cls.store, admin, cls.org, {"name": "Dpdp Auditor", "email": "dpdp-auditor@example.test", "role": "auditor"}
        )["id"]

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org, "alex-kennedy")
        self.owner = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")
        self.auditor = self.store.actor_from_user_id(self.org, self.auditor_id)
        self.other_admin = self.store.actor_from_user_id(self.other_org, "other-admin")

    def notice(self, actor=None, org=None, **fields):
        return api.create_notice(
            self.store, actor or self.admin, org or self.org, {"title": "Customer privacy notice", **fields}
        )

    def version(self, notice_id, actor=None, org=None, **fields):
        return api.add_version(
            self.store, actor or self.admin, org or self.org, notice_id,
            {"language_code": "en", "body": "We process your data to serve you.", **fields},
        )

    def consent(self, notice_id, kind="granted", subject=SUBJECT, actor=None, org=None, **fields):
        return api.record_consent(
            self.store, actor or self.admin, org or self.org,
            {"notice_id": notice_id, "subject_id": subject, "kind": kind, **fields}, PASS,
        )

    def request(self, actor=None, org=None, now=NOW, **fields):
        return api.create_request(
            self.store, actor or self.admin, org or self.org,
            {"kind": "access", "subject_id": SUBJECT, "summary": "Wants a copy of their data.", **fields}, PASS, now=now,
        )

    def dump_org_text(self, org):
        """Every text column of every DPDP table for an org, as one string."""
        parts = []
        with self.super.read(org_id=org) as connection:
            for table in (
                "privacy_notices", "privacy_notice_versions", "consent_events", "rights_requests", "audit_events",
            ):
                for row in connection.execute("SELECT * FROM %s WHERE org_id = %%s" % table, (org,)).fetchall():
                    parts.append(json.dumps(row, default=str))
        return "\n".join(parts)


class NoticeTests(DpdpTestCase):
    def test_versions_number_from_one_and_store_a_hash_of_language_and_body(self):
        notice = self.notice()
        first = self.version(notice["id"])
        second = self.version(notice["id"], language_code="hi", body="Hindi text")
        self.assertEqual((first["version"], second["version"]), (1, 2))
        self.assertEqual(first["body_sha256"], hashlib.sha256(b"en\nWe process your data to serve you.").hexdigest())
        self.assertNotEqual(first["body_sha256"], second["body_sha256"])
        detail = api.get_notice(self.store, self.admin, self.org, notice["id"])
        self.assertEqual(detail["version_count"], 2)
        self.assertEqual(detail["latest_version"]["version"], 2)
        self.assertEqual([v["version"] for v in detail["versions"]], [2, 1])

    def test_the_same_body_in_another_language_hashes_differently(self):
        notice = self.notice()
        english = self.version(notice["id"], language_code="en", body="Same")
        hindi = self.version(notice["id"], language_code="hi", body="Same")
        self.assertNotEqual(english["body_sha256"], hindi["body_sha256"])

    def test_a_version_is_frozen_for_the_runtime_role(self):
        notice = self.notice()
        version = self.version(notice["id"])
        with psycopg.connect(test_app_dsn()) as connection:
            connection.execute("SELECT set_config('app.current_org', %s, false)", (self.org,))
            for statement in (
                "UPDATE privacy_notice_versions SET body = 'changed' WHERE id = %s",
                "DELETE FROM privacy_notice_versions WHERE id = %s",
            ):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    connection.execute(statement, (version["id"],))
                connection.rollback()
                connection.execute("SELECT set_config('app.current_org', %s, false)", (self.org,))
        stored = api.get_notice(self.store, self.admin, self.org, notice["id"])["versions"][0]
        self.assertEqual(stored["body"], "We process your data to serve you.")

    def test_validation(self):
        notice = self.notice()
        with self.assertRaises(ValidationError):
            self.version(notice["id"], language_code="English")
        with self.assertRaises(ValidationError):
            self.version(notice["id"], body="   ")
        with self.assertRaises(ValidationError):
            api.create_notice(self.store, self.admin, self.org, {"title": " "})
        with self.assertRaises(NotFoundError):
            self.version(999999)

    def test_org_isolation(self):
        notice = self.notice()
        with self.assertRaises(NotFoundError):
            api.get_notice(self.store, self.other_admin, self.other_org, notice["id"])
        with self.assertRaises(NotFoundError):
            self.version(notice["id"], actor=self.other_admin, org=self.other_org)
        self.assertNotIn(notice["id"], [n["id"] for n in api.list_notices(self.store, self.other_admin, self.other_org)])

    def test_writes_are_audited(self):
        notice = self.notice()
        self.version(notice["id"])
        actions = [e["action"] for e in self.store.audit_events(self.org, "privacy_notice", str(notice["id"]))]
        self.assertIn("privacy_notice.add_version", actions)


class ConsentTests(DpdpTestCase):
    def test_current_state_is_the_latest_event_and_history_is_kept(self):
        notice = self.notice()
        self.version(notice["id"])
        subject = "ledger-subject-%d" % notice["id"]
        granted = self.consent(notice["id"], "granted", subject=subject, purpose="marketing", consent_manager_id="cm-1")
        ref = granted["event"]["principal_ref"]
        self.assertEqual(len(ref), 64)
        self.assertEqual(granted["consent"]["notices"][0]["state"], "granted")
        withdrawn = self.consent(notice["id"], "withdrawn", subject=subject)
        self.assertEqual(withdrawn["event"]["principal_ref"], ref)
        state = api.get_consent(self.store, self.admin, self.org, ref)
        self.assertEqual(state["notices"][0]["state"], "withdrawn")
        self.assertEqual([e["kind"] for e in state["history"]], ["withdrawn", "granted"])
        self.assertEqual(state["history"][1]["consent_manager_id"], "cm-1")
        self.assertEqual(state["history"][1]["purpose"], "marketing")

    def test_the_ledger_is_append_only_for_the_runtime_role(self):
        notice = self.notice()
        self.version(notice["id"])
        self.consent(notice["id"])
        with psycopg.connect(test_app_dsn()) as connection:
            connection.execute("SELECT set_config('app.current_org', %s, false)", (self.org,))
            for statement in (
                "UPDATE consent_events SET kind = 'granted'",
                "DELETE FROM consent_events",
                "TRUNCATE consent_events",
            ):
                with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                    connection.execute(statement)
                connection.rollback()
                connection.execute("SELECT set_config('app.current_org', %s, false)", (self.org,))

    def test_the_key_cannot_be_replaced_or_read_back_by_the_runtime_role_api(self):
        notice = self.notice()
        self.version(notice["id"])
        self.consent(notice["id"])
        with psycopg.connect(test_app_dsn()) as connection:
            connection.execute("SELECT set_config('app.current_org', %s, false)", (self.org,))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("UPDATE privacy_principal_keys SET secret = NULL")

    def test_hmac_is_deterministic_within_an_org_and_differs_across_orgs(self):
        notice = self.notice()
        self.version(notice["id"])
        other = self.notice(actor=self.other_admin, org=self.other_org)
        self.version(other["id"], actor=self.other_admin, org=self.other_org)
        first = self.consent(notice["id"])["event"]["principal_ref"]
        again = self.consent(notice["id"], "withdrawn")["event"]["principal_ref"]
        elsewhere = self.consent(other["id"], actor=self.other_admin, org=self.other_org)["event"]["principal_ref"]
        different = self.consent(notice["id"], subject="someone-else")["event"]["principal_ref"]
        self.assertEqual(first, again)
        self.assertNotEqual(first, elsewhere)
        self.assertNotEqual(first, different)

    def test_the_raw_subject_id_is_nowhere_in_the_database_or_responses(self):
        subject = "unique-raw-subject-91827@example.test"
        notice = self.notice()
        self.version(notice["id"])
        result = self.consent(notice["id"], subject=subject)
        created = self.request(subject_id=subject)
        listed = api.list_requests(self.store, self.admin, self.org, now=NOW)
        state = api.get_consent(self.store, self.admin, self.org, result["event"]["principal_ref"])
        for payload in (result, created, listed, state):
            self.assertNotIn(subject, json.dumps(payload, default=str))
        self.assertNotIn(subject, self.dump_org_text(self.org))
        with self.super.read(org_id=self.org) as connection:
            stored_key = connection.execute(
                "SELECT secret FROM privacy_principal_keys WHERE org_id = %s", (self.org,)
            ).fetchone()["secret"]
            plain = connection.execute(
                "SELECT pgp_sym_decrypt(secret, %s) AS k FROM privacy_principal_keys WHERE org_id = %s",
                (PASS, self.org),
            ).fetchone()["k"]
        self.assertNotIn(plain.encode(), bytes(stored_key))

    def test_a_wrong_passphrase_is_refused_and_a_missing_one_too(self):
        notice = self.notice()
        self.version(notice["id"])
        self.consent(notice["id"])
        with self.assertRaises(ValidationError):
            api.record_consent(
                self.store, self.admin, self.org,
                {"notice_id": notice["id"], "subject_id": SUBJECT, "kind": "granted"}, "wrong",
            )
        with self.assertRaises(ValidationError):
            api.record_consent(
                self.store, self.admin, self.org,
                {"notice_id": notice["id"], "subject_id": SUBJECT, "kind": "granted"}, "",
            )

    def test_validation_and_gates(self):
        notice = self.notice()
        with self.assertRaises(ValidationError):  # no version published yet
            self.consent(notice["id"])
        self.version(notice["id"])
        with self.assertRaises(ValidationError):
            self.consent(notice["id"], kind="maybe")
        with self.assertRaises(ValidationError):
            self.consent(notice["id"], subject=" ")
        with self.assertRaises(ValidationError):
            self.consent(notice["id"], notice_version=9)
        with self.assertRaises(NotFoundError):
            self.consent(999999)
        with self.assertRaises(ValidationError):
            api.get_consent(self.store, self.admin, self.org, "not-a-ref")

    def test_a_ref_from_another_org_shows_nothing(self):
        notice = self.notice()
        self.version(notice["id"])
        ref = self.consent(notice["id"])["event"]["principal_ref"]
        state = api.get_consent(self.store, self.other_admin, self.other_org, ref)
        self.assertEqual(state["notices"], [])
        self.assertEqual(state["history"], [])

    def test_consent_is_audited_without_the_subject(self):
        notice = self.notice()
        self.version(notice["id"])
        self.consent(notice["id"])
        events = self.store.audit_events(self.org, "consent_event", str(notice["id"]))
        self.assertTrue(events)
        self.assertNotIn(SUBJECT, json.dumps(events, default=str))


class RightsRequestTests(DpdpTestCase):
    def test_due_date_uses_the_default_policy_then_the_org_setting(self):
        created = self.request()
        self.assertEqual(created["due_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(created["status"], "received")
        self.assertTrue(created["reference"].startswith("DSR-"))
        settings = api.set_settings(self.store, self.admin, self.org, {"rights_response_days": 10})
        self.assertEqual(settings["rights_response_days"], 10)
        self.assertIn("not the legal maximum", settings["basis"])
        shorter = self.request()
        self.assertEqual(shorter["due_at"], "2026-12-03T12:00:00Z")
        # Earlier requests keep the due date they were given.
        kept = api.get_request(self.store, self.admin, self.org, created["id"], now=NOW)
        self.assertEqual(kept["due_at"], "2026-12-23T12:00:00Z")
        api.set_settings(self.store, self.admin, self.org, {"rights_response_days": 30})

    def test_overdue_is_derived_on_read_with_an_injected_clock(self):
        created = self.request()
        before = api.get_request(self.store, self.admin, self.org, created["id"], now=NOW + timedelta(days=29))
        after = api.get_request(self.store, self.admin, self.org, created["id"], now=NOW + timedelta(days=31))
        self.assertFalse(before["is_overdue"])
        self.assertTrue(after["is_overdue"])
        self.assertLess(after["days_until_due"], 0)
        listed = api.list_requests(self.store, self.admin, self.org, overdue=True, now=NOW + timedelta(days=31))
        self.assertIn(created["id"], [r["id"] for r in listed["requests"]])
        self.assertGreaterEqual(listed["summary"]["overdue"], 1)
        fresh = api.list_requests(self.store, self.admin, self.org, overdue=True, now=NOW)
        self.assertNotIn(created["id"], [r["id"] for r in fresh["requests"]])

    def test_a_backdated_receipt_sets_due_from_that_date(self):
        created = self.request(received_at="2026-10-01T00:00:00Z")
        self.assertEqual(created["due_at"], "2026-10-31T00:00:00Z")
        self.assertTrue(api.get_request(self.store, self.admin, self.org, created["id"], now=NOW)["is_overdue"])
        with self.assertRaises(ValidationError):
            self.request(received_at="2027-01-01T00:00:00Z")

    def test_status_flow_and_gates(self):
        created = self.request()
        rid = created["id"]

        def patch(**fields):
            return api.update_request(self.store, self.admin, self.org, rid, fields, now=NOW)

        with self.assertRaises(ConflictError):  # cannot skip ahead
            patch(status="in_progress")
        with self.assertRaises(ConflictError):
            patch(status="fulfilled", proof_note="done")
        self.assertEqual(patch(status="verifying")["status"], "verifying")
        self.assertEqual(patch(status="in_progress")["status"], "in_progress")
        with self.assertRaises(ValidationError) as caught:
            patch(status="fulfilled")
        self.assertEqual(caught.exception.detail["field"], "proof_note")
        with self.assertRaises(ValidationError):
            patch(status="fulfilled", proof_note="   ")
        done = patch(status="fulfilled", proof_note="Export sent, ticket 123.")
        self.assertEqual(done["status"], "fulfilled")
        self.assertEqual(done["proof_note"], "Export sent, ticket 123.")
        self.assertIsNotNone(done["closed_at"])
        self.assertFalse(done["is_overdue"])
        with self.assertRaises(ConflictError):  # closed is final
            patch(status="rejected", rejection_reason="late")

    def test_rejection_needs_a_reason_and_can_happen_early(self):
        created = self.request()
        rid = created["id"]
        with self.assertRaises(ValidationError) as caught:
            api.update_request(self.store, self.admin, self.org, rid, {"status": "rejected"}, now=NOW)
        self.assertEqual(caught.exception.detail["field"], "rejection_reason")
        rejected = api.update_request(
            self.store, self.admin, self.org, rid,
            {"status": "rejected", "rejection_reason": "Identity could not be verified."}, now=NOW,
        )
        self.assertEqual(rejected["status"], "rejected")
        self.assertEqual(rejected["rejection_reason"], "Identity could not be verified.")

    def test_closed_late_is_derived(self):
        created = self.request(received_at="2026-09-01T00:00:00Z")
        api.update_request(self.store, self.admin, self.org, created["id"], {"status": "verifying"}, now=NOW)
        api.update_request(self.store, self.admin, self.org, created["id"], {"status": "in_progress"}, now=NOW)
        done = api.update_request(
            self.store, self.admin, self.org, created["id"], {"status": "fulfilled", "proof_note": "ok"}, now=NOW
        )
        self.assertTrue(done["closed_late"])

    def test_owner_must_be_an_active_person_in_the_org(self):
        created = self.request()
        updated = api.update_request(
            self.store, self.admin, self.org, created["id"], {"owner_user_id": "priya-raman"}, now=NOW
        )
        self.assertEqual(updated["owner_user_id"], "priya-raman")
        with self.assertRaises(ValidationError):
            api.update_request(self.store, self.admin, self.org, created["id"], {"owner_user_id": "nobody"}, now=NOW)
        with self.assertRaises(ValidationError):
            api.update_request(self.store, self.admin, self.org, created["id"], {}, now=NOW)

    def test_kinds_and_filters(self):
        for kind in api.REQUEST_KINDS:
            self.assertEqual(self.request(kind=kind)["kind"], kind)
        with self.assertRaises(ValidationError):
            self.request(kind="portability")
        with self.assertRaises(ValidationError):
            self.request(subject_id="")
        erasures = api.list_requests(self.store, self.admin, self.org, kind="erasure", now=NOW)["requests"]
        self.assertTrue(erasures and all(r["kind"] == "erasure" for r in erasures))
        with self.assertRaises(ValidationError):
            api.list_requests(self.store, self.admin, self.org, status="bogus")

    def test_the_same_subject_gets_the_same_ref_on_requests_and_consent(self):
        notice = self.notice()
        self.version(notice["id"])
        ref = self.consent(notice["id"])["event"]["principal_ref"]
        self.assertEqual(self.request()["principal_ref"], ref)

    def test_references_never_repeat_and_orgs_are_isolated(self):
        a = self.request()
        b = self.request()
        self.assertNotEqual(a["reference"], b["reference"])
        with self.assertRaises(NotFoundError):
            api.get_request(self.store, self.other_admin, self.other_org, a["id"], now=NOW)
        with self.assertRaises(NotFoundError):
            api.update_request(self.store, self.other_admin, self.other_org, a["id"], {"status": "verifying"}, now=NOW)
        ids = [r["id"] for r in api.list_requests(self.store, self.other_admin, self.other_org, now=NOW)["requests"]]
        self.assertNotIn(a["id"], ids)

    def test_every_write_is_audited(self):
        created = self.request()
        api.update_request(self.store, self.admin, self.org, created["id"], {"status": "verifying"}, now=NOW)
        actions = [e["action"] for e in self.store.audit_events(self.org, "rights_request", created["reference"])]
        self.assertEqual(sorted(actions), ["rights_request.create", "rights_request.update"])

    def test_settings_validation(self):
        for bad in (0, 366, "30", True, None):
            with self.assertRaises(ValidationError):
                api.set_settings(self.store, self.admin, self.org, {"rights_response_days": bad})


class PermissionTests(DpdpTestCase):
    def test_role_grants(self):
        for actor in (self.admin, self.approver, self.owner):
            self.assertTrue(actor.can("privacy_rights:read") and actor.can("privacy_rights:manage"))
        self.assertTrue(self.auditor.can("privacy_rights:read"))
        self.assertFalse(self.auditor.can("privacy_rights:manage"))
        self.assertFalse(self.employee.can("privacy_rights:read"))
        self.assertFalse(self.employee.can("privacy_rights:manage"))

    def test_an_auditor_reads_but_cannot_write(self):
        notice = self.notice()
        self.assertTrue(api.list_notices(self.store, self.auditor, self.org))
        api.list_requests(self.store, self.auditor, self.org, now=NOW)
        with self.assertRaises(PermissionError_):
            self.notice(actor=self.auditor)
        with self.assertRaises(PermissionError_):
            self.version(notice["id"], actor=self.auditor)
        with self.assertRaises(PermissionError_):
            self.consent(notice["id"], actor=self.auditor)
        with self.assertRaises(PermissionError_):
            self.request(actor=self.auditor)
        with self.assertRaises(PermissionError_):
            api.set_settings(self.store, self.auditor, self.org, {"rights_response_days": 5})

    def test_an_employee_reads_nothing(self):
        with self.assertRaises(PermissionError_):
            api.list_notices(self.store, self.employee, self.org)
        with self.assertRaises(PermissionError_):
            api.list_requests(self.store, self.employee, self.org, now=NOW)
        with self.assertRaises(PermissionError_):
            api.get_consent(self.store, self.employee, self.org, "a" * 64)

    def test_routes_resolve_and_carry_the_declared_permissions(self):
        router = build_router()
        notice = self.notice()
        self.version(notice["id"])

        def call(actor, method, path, body=None, query=None):
            handler, params = router.resolve(method, path)
            return handler(Request(
                method, path, params, query or {}, body or {}, actor, self.store,
                {"registered": [], "config": {"storage": {"connector_secret_key_env_var": "NULLEXPERT_DPDP_TEST_KEY"}}},
            ))

        import os
        os.environ["NULLEXPERT_DPDP_TEST_KEY"] = PASS
        try:
            status, payload = call(self.admin, "POST", "/api/v1/privacy/consent-events", {
                "notice_id": notice["id"], "subject_id": "route-subject-%d" % notice["id"], "kind": "granted",
            })
            self.assertEqual(status, 201)
            ref = payload["event"]["principal_ref"]
            status, payload = call(self.admin, "GET", "/api/v1/privacy/consent/" + ref)
            self.assertEqual((status, payload["consent"]["notices"][0]["state"]), (200, "granted"))
            status, payload = call(self.admin, "POST", "/api/v1/privacy/rights-requests", {
                "kind": "erasure", "subject_id": SUBJECT,
            })
            self.assertEqual(status, 201)
            status, payload = call(
                self.admin, "PATCH", "/api/v1/privacy/rights-requests/%d" % payload["request"]["id"],
                {"status": "verifying"},
            )
            self.assertEqual(payload["request"]["status"], "verifying")
            status, payload = call(self.admin, "GET", "/api/v1/privacy/rights-requests", query={"overdue": ["false"]})
            self.assertEqual(status, 200)
            with self.assertRaises(ValidationError):
                call(self.admin, "GET", "/api/v1/privacy/rights-requests", query={"overdue": ["maybe"]})
        finally:
            del os.environ["NULLEXPERT_DPDP_TEST_KEY"]
        with self.assertRaises(PermissionError_):
            call(self.auditor, "POST", "/api/v1/privacy/notices", {"title": "x"})
        with self.assertRaises(PermissionError_):
            call(self.employee, "GET", "/api/v1/privacy/notices")


if __name__ == "__main__":
    unittest.main()
