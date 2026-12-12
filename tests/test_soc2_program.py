"""SOC 2 program (workstream C1): scope and report rules, the approve-only
'report_issued' status, readiness by category, the criteria browser, the control
matrix export, and isolation between organizations.

The class database is seeded once. Tests that touch the seeded organization put
back what they changed, so each reads a known baseline.
"""

import csv
import io
import json
import unittest
from datetime import date

import psycopg.errors

from src.api.features import soc2_program as soc2_feature
from src.api.router import FileResponse, Request
from src.api.routes import build_router
from src.appstore import controls as control_api
from src.appstore import seed as seeder
from src.appstore import seed_soc2_program
from src.appstore import soc2_program as api
from src.appstore.errors import PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

TODAY = date(2026, 10, 25)
TYPE_2 = {"report_type": "type_2", "period_start": "2026-01-01", "period_end": "2026-07-01"}


def local_category(code):
    """An independent restatement of the prefix rule, PI before P and CC before C."""
    for prefix, category in (
        ("CC", "security"), ("PI", "processing_integrity"), ("A", "availability"),
        ("C", "confidentiality"), ("P", "privacy"),
    ):
        if code.startswith(prefix):
            return category
    return None


class Soc2TestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner_store = AppStore(test_dsn())
        cls.owner_store.migrate()
        with cls.owner_store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
            cls.other = str(connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.owner_store, org_id=cls.org)
        # The runtime role, so every test runs under row-level security.
        cls.store = AppStore(test_app_dsn())
        cls.router = build_router()

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org, "alex-kennedy")
        self.author = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")
        self.auditor = Actor(None, "Quinn Auditor", "auditor", self.org)
        self.b_admin = Actor(None, "B Admin", "admin", self.other)
        self.b_author = Actor(None, "B Author", "owner", self.other)
        self.b_approver = Actor(None, "B Approver", "approver", self.other)
        self._reset_other_org()

    def _reset_other_org(self):
        with self.owner_store.read(org_id=None) as connection:
            connection.execute("DELETE FROM soc2_programs WHERE org_id = %s", (self.other,))
            connection.commit()

    def _make_real(self, table, record_id, status):
        """Seeded records are sample data, which proves nothing. Turn one into a real, in-force record."""
        extra = ", expires_at = NULL" if table == "documents" else ""
        with self.owner_store.read(org_id=None) as connection:
            connection.execute(
                "UPDATE %s SET origin = 'user', status = %%s%s WHERE id = %%s" % (table, extra), (status, record_id)
            )
            connection.commit()

    def _control_id(self, code):
        return "soc2-%s::%s" % (code, self.org)

    def _save(self, actor=None, org=None, **fields):
        org = org or self.other
        return api.upsert_program(self.store, actor or self.b_admin, org, fields, today=TODAY)

    def _events(self, org):
        return self.owner_store.audit_events(org, "soc2_program", "program")


class ProgramRuleTests(Soc2TestCase):
    def test_before_anyone_sets_it_up_there_is_no_program_and_there_are_defaults(self):
        result = api.get_program(self.store, self.b_admin, self.other, TODAY)
        self.assertIsNone(result["program"])
        self.assertEqual(result["defaults"]["report_type"], "type_2")
        self.assertEqual(result["defaults"]["categories"], ["security"])
        self.assertEqual(result["limits"], {"min_period_days": 90, "max_period_days": 366})
        self.assertEqual([item["id"] for item in result["categories"]], list(api.CATEGORY_IDS))
        self.assertTrue(result["categories"][0]["required"])
        self.assertEqual(result["today"], "2026-10-25")

    def test_a_type_2_program_is_saved_and_read_back(self):
        saved = self._save(**TYPE_2, system_name="  Payments  ", auditor_firm="Ridgeline Audit")["program"]
        self.assertEqual(saved["report_type"], "type_2")
        self.assertEqual(saved["period_start"], "2026-01-01")
        self.assertEqual(saved["period_end"], "2026-07-01")
        self.assertIsNone(saved["as_of_date"])
        self.assertEqual(saved["period_days"], 181)
        self.assertEqual(saved["system_name"], "Payments")
        self.assertEqual(saved["categories"], ["security"])
        self.assertEqual(saved["status"], "planning")
        self.assertEqual(saved["origin"], "user")

    def test_a_type_2_period_spans_90_to_366_days_inclusive(self):
        for end, days in (("2026-04-01", 90), ("2027-01-02", 366)):
            with self.subTest(days=days):
                self._reset_other_org()
                saved = self._save(report_type="type_2", period_start="2026-01-01", period_end=end)["program"]
                self.assertEqual(saved["period_days"], days)
        for end, days in (("2026-03-31", 89), ("2027-01-03", 367)):
            with self.subTest(days=days):
                self._reset_other_org()
                with self.assertRaises(ValidationError) as caught:
                    self._save(report_type="type_2", period_start="2026-01-01", period_end=end)
                self.assertEqual(caught.exception.detail["days"], days)
                self.assertEqual(caught.exception.detail["field"], "period_end")

    def test_a_type_2_period_must_end_after_it_starts(self):
        for end in ("2025-12-01", "2026-01-01"):
            with self.assertRaises(ValidationError) as caught:
                self._save(report_type="type_2", period_start="2026-01-01", period_end=end)
            self.assertIn("end after it starts", caught.exception.message)

    def test_a_type_2_program_needs_both_period_dates(self):
        with self.assertRaises(ValidationError):
            self._save(report_type="type_2")
        with self.assertRaises(ValidationError):
            self._save(report_type="type_2", period_start="2026-01-01")

    def test_a_type_1_program_needs_an_as_of_date_and_keeps_no_period(self):
        with self.assertRaises(ValidationError) as caught:
            self._save(report_type="type_1")
        self.assertEqual(caught.exception.detail["field"], "as_of_date")
        self._save(**TYPE_2)
        switched = self._save(report_type="type_1", as_of_date="2026-09-30")["program"]
        self.assertEqual(switched["as_of_date"], "2026-09-30")
        self.assertIsNone(switched["period_start"])
        self.assertIsNone(switched["period_end"])
        self.assertIsNone(switched["observation"])

    def test_dates_must_be_real_iso_dates(self):
        for bad in ("2026-13-01", "01/02/2026", "tomorrow", 20260101, "1999-01-01"):
            with self.subTest(value=bad):
                with self.assertRaises(ValidationError):
                    self._save(report_type="type_1", as_of_date=bad)

    def test_security_cannot_be_removed_and_unknown_categories_are_refused(self):
        with self.assertRaises(ValidationError) as caught:
            self._save(**TYPE_2, categories=["availability"])
        self.assertIn("Security", caught.exception.message)
        with self.assertRaises(ValidationError) as caught:
            self._save(**TYPE_2, categories=["security", "payments"])
        self.assertEqual(caught.exception.detail["allowed"], list(api.CATEGORY_IDS))
        with self.assertRaises(ValidationError):
            self._save(**TYPE_2, categories="security")
        saved = self._save(**TYPE_2, categories=["privacy", "security", "privacy", "availability"])["program"]
        self.assertEqual(saved["categories"], ["security", "availability", "privacy"])

    def test_fields_not_named_keep_their_value(self):
        self._save(**TYPE_2, system_name="Payments", categories=["security", "availability"])
        saved = self._save(auditor_firm="Ridgeline Audit")["program"]
        self.assertEqual(saved["system_name"], "Payments")
        self.assertEqual(saved["categories"], ["security", "availability"])
        self.assertEqual(saved["period_start"], "2026-01-01")
        self.assertEqual(saved["auditor_firm"], "Ridgeline Audit")

    def test_observation_needs_a_type_2_program_whose_period_has_begun(self):
        with self.assertRaises(ValidationError) as caught:
            self._save(report_type="type_1", as_of_date="2026-09-30", status="observation")
        self.assertIn("Type 2", caught.exception.message)
        with self.assertRaises(ValidationError) as caught:
            self._save(report_type="type_2", period_start="2026-11-01", period_end="2027-04-30", status="observation")
        self.assertIn("2026-11-01", caught.exception.message)
        started = self._save(report_type="type_2", period_start="2026-10-25", period_end="2027-04-24", status="observation")
        self.assertEqual(started["program"]["status"], "observation")

    def test_unknown_values_and_oversized_text_are_refused(self):
        for fields in (
            {"report_type": "type_3"}, {"status": "certified"}, {"system_name": "x" * 201},
            {"notes": "x" * 4001}, {"auditor_firm": 7},
        ):
            with self.subTest(fields=fields):
                with self.assertRaises(ValidationError):
                    self._save(**{**TYPE_2, **fields})

    def test_an_empty_payload_is_refused(self):
        with self.assertRaises(ValidationError):
            api.upsert_program(self.store, self.b_admin, self.other, {}, today=TODAY)
        with self.assertRaises(ValidationError):
            api.upsert_program(self.store, self.b_admin, self.other, {"unrelated": 1}, today=TODAY)

    def test_the_database_repeats_the_rules_the_code_enforces(self):
        def insert(**overrides):
            row = {
                "report_type": "type_2", "period_start": "2026-01-01", "period_end": "2026-07-01",
                "categories": ["security"], "status": "planning", **overrides,
            }
            with self.owner_store.read(org_id=None) as connection:
                try:
                    connection.execute(
                        "INSERT INTO soc2_programs (org_id, report_type, as_of_date, period_start, period_end, categories, "
                        "status, report_issued_at, created_at, updated_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'now', 'now')",
                        (self.other, row["report_type"], row.get("as_of_date"), row.get("period_start"),
                         row.get("period_end"), row["categories"], row["status"], row.get("report_issued_at")),
                    )
                finally:
                    connection.rollback()

        insert()
        for overrides in (
            {"period_end": "2026-03-31"}, {"period_end": "2027-01-03"}, {"period_end": "2025-12-01"},
            {"categories": ["availability"]}, {"categories": ["security", "payments"]},
            {"report_type": "type_1", "period_start": None, "period_end": None},
            {"report_type": "type_1", "as_of_date": "2026-09-30", "status": "observation",
             "period_start": None, "period_end": None},
            {"status": "report_issued"}, {"report_issued_at": "2026-07-02"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(psycopg.errors.CheckViolation):
                    insert(**overrides)


class ReportIssuedApprovalTests(Soc2TestCase):
    ENDED = {"report_type": "type_2", "period_start": "2025-10-01", "period_end": "2026-04-01"}

    def test_only_an_approver_can_mark_the_report_issued(self):
        self._save(self.b_author, **self.ENDED, status="fieldwork")
        with self.assertRaises(PermissionError_) as caught:
            self._save(self.b_author, status="report_issued")
        self.assertIn("An approver or admin must", caught.exception.message)
        self.assertEqual(api.get_program(self.store, self.b_author, self.other, TODAY)["program"]["status"], "fieldwork")
        issued = self._save(self.b_approver, status="report_issued")["program"]
        self.assertEqual(issued["status"], "report_issued")
        self.assertEqual(issued["report_issued_at"], "2026-10-25")

    def test_every_other_status_needs_only_write_access(self):
        for status in ("planning", "readiness", "observation", "fieldwork"):
            with self.subTest(status=status):
                self._reset_other_org()
                saved = self._save(self.b_author, report_type="type_2", period_start="2026-06-01",
                                   period_end="2026-12-01", status=status)["program"]
                self.assertEqual(saved["status"], status)

    def test_a_writer_cannot_change_a_program_once_its_report_is_issued(self):
        self._save(self.b_approver, **self.ENDED, status="report_issued")
        with self.assertRaises(PermissionError_):
            self._save(self.b_author, notes="Quietly reopening")
        with self.assertRaises(PermissionError_):
            self._save(self.b_author, status="fieldwork")
        shown = api.get_program(self.store, self.b_author, self.other, TODAY)
        self.assertFalse(shown["can"]["edit"]["allowed"])
        self.assertIn("approver", shown["can"]["edit"]["reason"])
        reopened = self._save(self.b_approver, status="fieldwork")["program"]
        self.assertEqual(reopened["status"], "fieldwork")
        self.assertIsNone(reopened["report_issued_at"])

    def test_a_report_cannot_be_issued_before_its_period_or_as_of_date_is_behind_us(self):
        with self.assertRaises(ValidationError) as caught:
            self._save(self.b_approver, report_type="type_2", period_start="2026-07-01", period_end="2027-01-01",
                       status="report_issued")
        self.assertIn("2027-01-01", caught.exception.message)
        self._reset_other_org()
        with self.assertRaises(ValidationError):
            self._save(self.b_approver, report_type="type_1", as_of_date="2026-12-31", status="report_issued")

    def test_an_issue_date_applies_only_to_an_issued_report(self):
        with self.assertRaises(ValidationError):
            self._save(self.b_approver, **self.ENDED, status="fieldwork", report_issued_at="2026-05-01")
        with self.assertRaises(ValidationError):
            self._save(self.b_approver, **self.ENDED, status="report_issued", report_issued_at="2026-12-01")
        with self.assertRaises(ValidationError):
            self._save(self.b_approver, **self.ENDED, status="report_issued", report_issued_at="2026-03-01")
        issued = self._save(self.b_approver, **self.ENDED, status="report_issued", report_issued_at="2026-05-15")
        self.assertEqual(issued["program"]["report_issued_at"], "2026-05-15")

    def test_what_each_role_may_do_is_reported_with_a_reason(self):
        self._save(self.b_admin, **self.ENDED)
        writer = api.get_program(self.store, self.b_author, self.other, TODAY)["can"]
        self.assertTrue(writer["edit"]["allowed"])
        self.assertFalse(writer["set_report_issued"]["allowed"])
        self.assertIn("approver", writer["set_report_issued"]["reason"])
        approver = api.get_program(self.store, self.b_approver, self.other, TODAY)["can"]
        self.assertTrue(approver["set_report_issued"]["allowed"])
        auditor = api.get_program(self.store, Actor(None, "Auditor", "auditor", self.other), self.other, TODAY)["can"]
        self.assertFalse(auditor["edit"]["allowed"])
        self.assertEqual(auditor["edit"]["reason"], "Your role cannot edit the SOC 2 program")

    def test_employees_and_auditors_cannot_write(self):
        for actor in (self.employee, self.auditor):
            with self.assertRaises(PermissionError_):
                api.upsert_program(self.store, actor, self.org, {"notes": "x"}, today=TODAY)


class AuditTests(Soc2TestCase):
    def test_a_save_records_who_changed_what(self):
        self._save(self.b_admin, **TYPE_2)
        self._save(self.b_author, status="readiness", system_name="Payments")
        events = self._events(self.other)
        self.assertEqual([event["action"] for event in events], ["soc2.program_save", "soc2.program_save"])
        latest = json.loads(events[0]["detail"]) if isinstance(events[0]["detail"], str) else events[0]["detail"]
        self.assertFalse(latest["created"])
        self.assertEqual(latest["changes"]["status"], {"from": "planning", "to": "readiness"})
        self.assertEqual(latest["changes"]["system_name"], {"from": "", "to": "Payments"})
        self.assertEqual(events[0]["actor_name"], "B Author")
        first = json.loads(events[1]["detail"]) if isinstance(events[1]["detail"], str) else events[1]["detail"]
        self.assertTrue(first["created"])
        self.assertEqual(first["changes"]["period_end"]["to"], "2026-07-01")

    def test_a_refused_save_leaves_no_event_and_no_row(self):
        with self.assertRaises(ValidationError):
            self._save(report_type="type_2", period_start="2026-01-01", period_end="2026-02-01")
        with self.assertRaises(PermissionError_):
            self._save(self.b_author, **TYPE_2, status="report_issued")
        self.assertEqual(self._events(self.other), [])
        self.assertIsNone(api.get_program(self.store, self.b_admin, self.other, TODAY)["program"])

    def test_the_history_is_guarded_by_the_soc2_register(self):
        self.assertEqual(soc2_feature.HISTORY_RESOURCE, {"soc2_program": "soc2"})
        from src.api import routes
        self.assertEqual(routes._HISTORY_RESOURCE["soc2_program"], "soc2")


class ObservationTests(Soc2TestCase):
    def test_observation_progress_is_derived_from_today(self):
        self._save(report_type="type_2", period_start="2026-01-01", period_end="2026-07-01")
        expected = {
            date(2025, 12, 15): ("not_started", 0, 181, 181, 17),
            date(2026, 1, 1): ("in_progress", 0, 181, 181, 0),
            date(2026, 4, 1): ("in_progress", 90, 181, 91, 0),
            date(2026, 6, 30): ("in_progress", 180, 181, 1, 0),
            date(2026, 7, 1): ("ended", 181, 181, 0, 0),
            date(2026, 9, 1): ("ended", 181, 181, 0, 0),
        }
        for today, (state, elapsed, total, remaining, starts_in) in expected.items():
            with self.subTest(today=today.isoformat()):
                progress = api.readiness(self.store, self.b_admin, self.other, today=today)["observation"]
                self.assertEqual(progress["state"], state)
                self.assertEqual(progress["elapsed_days"], elapsed)
                self.assertEqual(progress["total_days"], total)
                self.assertEqual(progress["remaining_days"], remaining)
                self.assertEqual(progress["starts_in_days"], starts_in)
                self.assertEqual(progress["elapsed_days"] + progress["remaining_days"], total)

    def test_a_type_1_program_has_no_observation_period(self):
        self._save(report_type="type_1", as_of_date="2026-09-30")
        self.assertIsNone(api.readiness(self.store, self.b_admin, self.other, today=TODAY)["observation"])

    def test_before_a_program_exists_readiness_says_so_and_scopes_security_only(self):
        result = api.readiness(self.store, self.b_admin, self.other, today=TODAY)
        self.assertFalse(result["program_configured"])
        self.assertFalse(result["framework_found"])
        self.assertEqual([row["category"] for row in result["categories"] if row["in_scope"]], ["security"])
        self.assertEqual(result["overall"]["total"], 0)
        self.assertEqual(result["overall"]["percent"], 0)


class ReadinessTests(Soc2TestCase):
    TOUCHED = ("CC6.1", "CC1.1")

    def setUp(self):
        super().setUp()
        self._original = api.get_program(self.store, self.admin, self.org, TODAY)["program"]

    def tearDown(self):
        with self.owner_store.read(org_id=None) as connection:
            for code in self.TOUCHED:
                control_id = self._control_id(code)
                connection.execute("DELETE FROM control_documents WHERE control_id = %s", (control_id,))
                connection.execute(
                    "UPDATE controls SET implementation_status = 'not_started', exception_note = '' WHERE id = %s",
                    (control_id,),
                )
            connection.execute("DELETE FROM controls WHERE id = %s", (self._control_id("CC9.9"),))
            connection.commit()
        api.upsert_program(self.store, self.admin, self.org, {
            key: self._original[key] for key in api.EDITABLE_FIELDS if key not in ("report_issued_at",)
        }, today=TODAY)

    def _scope(self, *categories):
        api.upsert_program(self.store, self.admin, self.org, {"categories": ["security", *categories]}, today=TODAY)

    def _rows(self, **kwargs):
        result = api.readiness(self.store, self.admin, self.org, today=TODAY, **kwargs)
        return result, {row["category"]: row for row in result["categories"]}

    def _controls_by_category(self):
        controls = control_api.list_controls(self.store, self.admin, self.org, "soc2::%s" % self.org)
        grouped = {}
        for control in controls:
            grouped.setdefault(local_category(control["code"]), []).append(control)
        return grouped

    def _link_a_document(self, code):
        with self.store.read(org_id=self.org) as connection:
            document_id = connection.execute(
                "SELECT id FROM documents WHERE org_id = %s ORDER BY id LIMIT 1", (self.org,)
            ).fetchone()["id"]
        self._make_real("documents", document_id, "current")
        control_api.link_document(self.store, self.admin, self.org, self._control_id(code), document_id)
        return document_id

    def test_controls_are_grouped_by_category_and_counted_by_the_controls_rule(self):
        self._scope("availability", "confidentiality")
        result, rows = self._rows()
        grouped = self._controls_by_category()
        for category in api.CATEGORY_IDS:
            controls = grouped.get(category, [])
            row = rows[category]
            self.assertEqual(row["total"], len(controls), category)
            for state in api.READINESS_STATES:
                self.assertEqual(row[state], sum(1 for item in controls if item["readiness"] == state), (category, state))
            self.assertEqual(row["applicable"], row["total"] - row["excluded"])
        self.assertEqual(
            sum(row["total"] for row in result["categories"]),
            len(control_api.list_controls(self.store, self.admin, self.org, "soc2::%s" % self.org)),
        )
        self.assertTrue(rows["security"]["required"])
        self.assertFalse(rows["availability"]["required"])

    def test_out_of_scope_categories_are_reported_but_never_counted(self):
        self._scope()
        result, rows = self._rows()
        self.assertFalse(rows["availability"]["in_scope"])
        availability = len(self._controls_by_category()["availability"])
        self.assertGreater(availability, 0)
        self.assertEqual(rows["availability"]["total"], availability)
        self.assertEqual(rows["availability"]["gap"], availability)
        overall = result["overall"]
        self.assertEqual(overall["total"], rows["security"]["total"])
        self.assertEqual(overall["gap"], rows["security"]["gap"])

        self._scope("availability")
        widened, rows = self._rows()
        self.assertTrue(rows["availability"]["in_scope"])
        self.assertEqual(widened["overall"]["total"], overall["total"] + availability)
        self.assertEqual(widened["overall"]["gap"], overall["gap"] + availability)

    def test_removing_a_category_never_turns_it_into_gaps_in_the_overall_figure(self):
        self._scope("availability")
        before, _ = self._rows()
        self._scope()
        after, _ = self._rows()
        self.assertGreater(before["overall"]["gap"], after["overall"]["gap"])

    def test_the_overall_percent_uses_the_framework_rounding_over_applicable_controls(self):
        self._scope("availability")
        self._link_a_document("CC6.1")
        control_api.update_control(self.store, self.admin, self.org, self._control_id("CC6.1"),
                                   {"implementation_status": "implemented"})
        control_api.update_control(self.store, self.admin, self.org, self._control_id("CC1.1"), {
            "implementation_status": "not_applicable", "exception_note": "Not part of this system",
        })
        result, rows = self._rows()
        overall = result["overall"]
        self.assertEqual(rows["security"]["ready"], 1)
        self.assertEqual(rows["security"]["excluded"], 1)
        self.assertEqual(overall["applicable"], overall["total"] - 1)
        self.assertEqual(overall["percent"], int(round(overall["ready"] / overall["applicable"] * 100)))
        # The framework's own figure counts the categories in scope, the way readiness does, so the
        # two agree at every scope. With everything in scope they agree over every category.
        summary = next(
            item for item in control_api.framework_summary(self.store, self.admin, self.org) if item["id"] == "soc2::%s" % self.org
        )
        self.assertEqual(summary["readiness_percent"], overall["percent"])
        self.assertEqual(summary["control_total"], overall["total"])
        self._scope(*[category for category in api.CATEGORY_IDS if category != "security"])
        summary = next(
            item for item in control_api.framework_summary(self.store, self.admin, self.org) if item["id"] == "soc2::%s" % self.org
        )
        everything, _ = self._rows()
        self.assertEqual(everything["overall"]["percent"], summary["readiness_percent"])
        self.assertEqual(everything["overall"]["ready"], summary["control_ready"])
        self.assertEqual(everything["overall"]["excluded"], summary["control_excluded"])

    def test_a_control_with_proof_reads_ready_and_one_without_stays_a_gap_or_partial(self):
        self._link_a_document("CC6.1")
        control_api.update_control(self.store, self.admin, self.org, self._control_id("CC6.1"),
                                   {"implementation_status": "implemented"})
        control_api.update_control(self.store, self.admin, self.org, self._control_id("CC1.1"),
                                   {"implementation_status": "in_progress"})
        _, rows = self._rows()
        by_code = {item["code"]: item for item in self._controls_by_category()["security"]}
        self.assertEqual(by_code["CC6.1"]["readiness"], "ready")
        self.assertEqual(by_code["CC1.1"]["readiness"], "partial")
        self.assertEqual(rows["security"]["ready"], 1)
        self.assertEqual(rows["security"]["partial"], 1)

    def test_a_control_the_catalog_does_not_name_is_counted_by_its_code_prefix(self):
        _, before = self._rows()
        with self.owner_store.read(org_id=None) as connection:
            connection.execute(
                "INSERT INTO controls (id, org_id, framework_id, code, title, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'CC9.9', 'A control this workspace added', 'user', 'now', 'now')",
                (self._control_id("CC9.9"), self.org, "soc2::%s" % self.org),
            )
            connection.commit()
        _, after = self._rows()
        self.assertEqual(after["security"]["total"], before["security"]["total"] + 1)
        self.assertEqual(after["security"]["gap"], before["security"]["gap"] + 1)
        listed = api.criteria(self.store, self.admin, self.org, today=TODAY)
        orphan = next(
            item for family in listed["families"] for item in family["criteria"] if item["code"] == "CC9.9"
        )
        self.assertFalse(orphan["in_catalog"])
        self.assertEqual(orphan["category"], "security")
        self.assertEqual(orphan["control"]["readiness"], "gap")

    def test_the_readiness_note_does_not_claim_an_opinion_or_certification(self):
        result, _ = self._rows()
        self.assertIn("not an auditor's opinion", result["note"])
        for forbidden in ("certified", "compliant", "—"):
            self.assertNotIn(forbidden, result["note"].lower())


class CategoryRuleTests(unittest.TestCase):
    def test_the_prefix_rule_matches_pi_before_p_and_cc_before_c(self):
        for code, category in (
            ("CC1.1", "security"), ("CC9.2", "security"), ("A1.2", "availability"), ("C1.1", "confidentiality"),
            ("PI1.4", "processing_integrity"), ("P1.1", "privacy"), ("P8.1", "privacy"), ("cc6.1", "security"),
        ):
            self.assertEqual(api.category_for_code(code), category, code)
        self.assertIsNone(api.category_for_code("8.4.2"))
        self.assertIsNone(api.category_for_code(""))

    def test_the_catalog_reader_handles_the_old_and_the_new_file_shape(self):
        old = api._Catalog({"requirement_families": [{"id": "cc6", "title": "Access", "controls": [
            {"control_id": "CC6.1", "summary": "Access is restricted", "status": "hybrid", "check_module": "entra_mfa_coverage"},
            {"control_id": "A1.2", "summary": "Backups", "status": "manual", "check_module": None},
        ]}]})
        self.assertEqual(old.by_code["CC6.1"]["category"], "security")
        self.assertEqual(old.by_code["CC6.1"]["check_modules"], ["entra_mfa_coverage"])
        self.assertEqual(old.by_code["CC6.1"]["points_of_focus"], [])
        self.assertIsNone(old.by_code["CC6.1"]["coso_principle"])
        self.assertEqual(old.by_code["A1.2"]["category"], "availability")
        self.assertEqual(old.by_code["A1.2"]["check_modules"], [])
        self.assertEqual([item["id"] for item in old.categories], list(api.CATEGORY_IDS))
        self.assertTrue(old.categories[0]["required"])

        new = api._Catalog({
            "_meta": {"categories": [
                {"id": "security", "title": "Security", "required": True, "description": "Common Criteria"},
                {"id": "privacy", "title": "Privacy", "required": False, "description": "Personal information"},
            ]},
            "requirement_families": [
                {"id": "p1", "title": "Notice", "category": "privacy", "controls": [
                    {"control_id": "P1.1", "summary": "Notice", "status": "manual", "check_modules": [],
                     "points_of_focus": ["Notice is plain", "Notice is current"], "coso_principle": None},
                ]},
                {"id": "cc1", "title": "Environment", "category": "security", "controls": [
                    {"control_id": "CC1.1", "summary": "Integrity", "status": "manual",
                     "check_modules": ["a", "b"], "points_of_focus": ["Code of conduct"], "coso_principle": 1},
                ]},
            ],
        })
        self.assertEqual(new.by_code["P1.1"]["category"], "privacy")
        self.assertEqual(new.by_code["P1.1"]["points_of_focus"], ["Notice is plain", "Notice is current"])
        self.assertEqual(new.by_code["CC1.1"]["coso_principle"], 1)
        self.assertEqual(new.by_code["CC1.1"]["check_modules"], ["a", "b"])
        self.assertEqual(new.categories[4]["description"], "Personal information")
        self.assertEqual(new.category_of("PI1.1"), "processing_integrity")

    def test_a_bad_category_in_the_catalog_falls_back_to_the_prefix(self):
        catalog = api._Catalog({"requirement_families": [{"id": "pi1", "title": "PI", "category": "nonsense", "controls": [
            {"control_id": "PI1.1", "summary": "x", "status": "manual", "category": "also nonsense"},
        ]}]})
        self.assertEqual(catalog.by_code["PI1.1"]["category"], "processing_integrity")


class CriteriaTests(Soc2TestCase):
    def test_every_catalog_criterion_is_listed_with_its_control_row(self):
        listed = api.criteria(self.store, self.admin, self.org, today=TODAY)
        self.assertEqual(listed["framework"]["id"], "soc2::%s" % self.org)
        criteria = [item for family in listed["families"] for item in family["criteria"]]
        self.assertEqual(listed["criteria_total"], len(criteria))
        catalog = api.load_soc2_catalog()
        self.assertEqual([item["code"] for item in criteria if item["in_catalog"]], list(catalog.by_code))
        sample = next(item for item in criteria if item["code"] == "CC6.1")
        self.assertEqual(sample["category"], "security")
        self.assertIsInstance(sample["points_of_focus"], list)
        self.assertIn("coso_principle", sample)
        self.assertEqual(sample["control"]["id"], self._control_id("CC6.1"))
        for key in ("readiness", "implementation_status", "owner_user_id", "owner_name", "evidence_count", "policy_count"):
            self.assertIn(key, sample["control"])
        self.assertEqual([item["id"] for item in listed["categories"]], list(api.CATEGORY_IDS))

    def test_each_criterion_knows_whether_its_category_is_in_scope(self):
        listed = api.criteria(self.store, self.admin, self.org, today=TODAY)
        by_code = {item["code"]: item for family in listed["families"] for item in family["criteria"]}
        self.assertTrue(by_code["CC1.1"]["in_scope"])
        program = api.get_program(self.store, self.admin, self.org, TODAY)["program"]
        self.assertEqual(by_code["A1.1"]["in_scope"], "availability" in program["categories"])

    def test_an_org_without_the_framework_gets_an_empty_join_not_an_error(self):
        listed = api.criteria(self.store, self.b_admin, self.other, today=TODAY)
        self.assertIsNone(listed["framework"])
        criteria = [item for family in listed["families"] for item in family["criteria"]]
        self.assertGreater(len(criteria), 0)
        self.assertTrue(all(item["control"] is None for item in criteria))


class ControlMatrixTests(Soc2TestCase):
    def setUp(self):
        super().setUp()
        self._original = api.get_program(self.store, self.admin, self.org, TODAY)["program"]

    def tearDown(self):
        with self.owner_store.read(org_id=None) as connection:
            control_id = self._control_id("CC1.1")
            connection.execute("DELETE FROM control_documents WHERE control_id = %s", (control_id,))
            connection.execute("DELETE FROM control_policies WHERE control_id = %s", (control_id,))
            connection.execute(
                "UPDATE controls SET implementation_status = 'not_started', exception_note = '' WHERE id = %s",
                (control_id,),
            )
            connection.commit()
        api.upsert_program(self.store, self.admin, self.org, {
            key: self._original[key] for key in api.EDITABLE_FIELDS if key != "report_issued_at"
        }, today=TODAY)

    def _matrix(self, scope=None):
        if scope is not None:
            api.upsert_program(self.store, self.admin, self.org, {"categories": ["security", *scope]}, today=TODAY)
        return api.control_matrix(self.store, self.admin, self.org, today=TODAY)

    def test_there_is_one_row_per_in_scope_criterion(self):
        matrix = self._matrix(["availability"])
        codes = [row["code"] for row in matrix["rows"]]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertEqual(matrix["meta"]["row_count"], len(codes))
        self.assertEqual(matrix["meta"]["categories_in_scope"], ["security", "availability"])
        expected = [
            item["code"] for family in api.criteria(self.store, self.admin, self.org, today=TODAY)["families"]
            for item in family["criteria"] if local_category(item["code"]) in ("security", "availability")
        ]
        self.assertEqual(codes, expected)
        self.assertEqual({row["category"] for row in matrix["rows"]}, {"security", "availability"})

    def test_out_of_scope_criteria_are_left_out(self):
        wide = self._matrix(["availability"])
        narrow = self._matrix([])
        self.assertEqual({row["category"] for row in narrow["rows"]}, {"security"})
        removed = {row["code"] for row in wide["rows"]} - {row["code"] for row in narrow["rows"]}
        self.assertTrue(removed)
        self.assertTrue(all(local_category(code) == "availability" for code in removed))

    def test_a_row_carries_what_the_register_holds_for_the_criterion(self):
        with self.store.read(org_id=self.org) as connection:
            document = connection.execute(
                "SELECT id, title, status FROM documents WHERE org_id = %s ORDER BY id LIMIT 1", (self.org,)
            ).fetchone()
            policy = connection.execute(
                "SELECT id, title, status FROM policies WHERE org_id = %s ORDER BY id LIMIT 1", (self.org,)
            ).fetchone()
        control_id = self._control_id("CC1.1")
        self._make_real("documents", document["id"], "current")
        self._make_real("policies", policy["id"], "published")
        document = {**document, "status": "current"}
        policy = {**policy, "status": "published"}
        control_api.link_document(self.store, self.admin, self.org, control_id, document["id"])
        control_api.link_policy(self.store, self.admin, self.org, control_id, policy["id"])
        control_api.update_control(self.store, self.admin, self.org, control_id, {
            "implementation_status": "implemented", "owner_user_id": "priya-raman",
        })
        row = next(item for item in self._matrix()["rows"] if item["code"] == "CC1.1")
        self.assertEqual(row["readiness"], "ready")
        self.assertEqual(row["implementation_status"], "implemented")
        self.assertEqual(row["owner"], "Priya Raman")
        self.assertEqual(row["linked_documents"], [{"title": document["title"], "status": document["status"]}])
        self.assertEqual(row["linked_policies"], [{"title": policy["title"], "status": policy["status"]}])
        self.assertIn("summary", row)
        self.assertIn("coso_principle", row)

    def test_the_csv_has_the_documented_columns_and_human_labels(self):
        matrix = self._matrix(["availability"])
        body, content_type, filename = api.matrix_file(matrix, "csv")
        self.assertEqual(content_type, "text/csv; charset=utf-8")
        self.assertRegex(filename, r"^soc2-control-matrix-\d{4}-\d{2}-\d{2}\.csv$")
        parsed = list(csv.reader(io.StringIO(body.decode("utf-8"))))
        self.assertEqual(tuple(parsed[0]), api.MATRIX_COLUMNS)
        self.assertEqual(len(parsed) - 1, matrix["meta"]["row_count"])
        first = dict(zip(parsed[0], parsed[1]))
        self.assertEqual(first["Category"], "Security")
        self.assertEqual(first["Readiness"], "Gap")
        self.assertEqual(first["Implementation status"], "Not started")

    def test_the_csv_neutralizes_cells_a_spreadsheet_would_run_as_formulas(self):
        control_id = self._control_id("CC1.1")
        control_api.update_control(self.store, self.admin, self.org, control_id, {
            "implementation_status": "not_applicable", "exception_note": '=HYPERLINK("http://example.test","x")',
        })
        matrix = self._matrix()
        row = next(item for item in matrix["rows"] if item["code"] == "CC1.1")
        self.assertEqual(row["readiness"], "excluded")
        self.assertTrue(row["exception_note"].startswith("="))
        body, _, _ = api.matrix_file(matrix, "csv")
        parsed = list(csv.DictReader(io.StringIO(body.decode("utf-8"))))
        cell = next(item for item in parsed if item["Criterion"] == "CC1.1")
        self.assertEqual(cell["Readiness"], "Excluded")
        self.assertTrue(cell["Exception note"].startswith("'="))

    def test_the_json_download_matches_the_rows(self):
        matrix = self._matrix(["availability"])
        body, content_type, filename = api.matrix_file(matrix, "json")
        self.assertEqual(content_type, "application/json; charset=utf-8")
        self.assertTrue(filename.endswith(".json"))
        parsed = json.loads(body.decode("utf-8"))
        self.assertEqual(parsed["rows"], matrix["rows"])
        self.assertEqual(parsed["meta"]["framework"], "SOC 2")
        self.assertEqual(parsed["meta"]["report_type"], "type_2")
        self.assertIn("not an auditor's opinion", parsed["meta"]["note"])

    def test_an_unknown_format_is_refused(self):
        with self.assertRaises(ValidationError):
            api.matrix_file(self._matrix(), "xlsx")


class OrganizationIsolationTests(Soc2TestCase):
    def test_each_org_sees_only_its_own_program(self):
        self._save(self.b_admin, **TYPE_2, system_name="Org B system")
        mine = api.get_program(self.store, self.admin, self.org, TODAY)["program"]
        theirs = api.get_program(self.store, self.b_admin, self.other, TODAY)["program"]
        self.assertEqual(theirs["system_name"], "Org B system")
        self.assertNotEqual(mine["system_name"], theirs["system_name"])
        self.assertEqual(mine["origin"], "sample")

    def test_row_level_security_hides_and_blocks_another_orgs_rows(self):
        self._save(self.b_admin, **TYPE_2)
        with self.owner_store.read(org_id=None) as connection:
            self.assertEqual(connection.execute("SELECT count(*) AS n FROM soc2_programs").fetchone()["n"], 2)
        with self.store.read(org_id=self.other) as connection:
            rows = connection.execute("SELECT org_id FROM soc2_programs").fetchall()
            self.assertEqual([str(row["org_id"]) for row in rows], [self.other])
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "INSERT INTO soc2_programs (org_id, report_type, period_start, period_end, created_at, updated_at) "
                    "VALUES (%s, 'type_2', '2026-01-01', '2026-07-01', 'now', 'now')", (self.org,),
                )
        with self.store.read(org_id=self.other) as connection:
            changed = connection.execute(
                "UPDATE soc2_programs SET notes = 'taken over' WHERE org_id = %s", (self.org,)
            ).rowcount
            self.assertEqual(changed, 0)
            deleted = connection.execute("DELETE FROM soc2_programs WHERE org_id = %s", (self.org,)).rowcount
            self.assertEqual(deleted, 0)
            connection.rollback()
        self.assertNotEqual(api.get_program(self.store, self.admin, self.org, TODAY)["program"]["notes"], "taken over")

    def test_saving_one_orgs_program_leaves_the_others_untouched(self):
        before = api.get_program(self.store, self.admin, self.org, TODAY)["program"]
        self._save(self.b_admin, **TYPE_2, notes="B only")
        after = api.get_program(self.store, self.admin, self.org, TODAY)["program"]
        self.assertEqual(before, after)
        self.assertEqual(len(self._events(self.org)), 1)

    def test_readiness_and_criteria_never_include_another_orgs_controls(self):
        readiness = api.readiness(self.store, self.b_admin, self.other, today=TODAY)
        self.assertFalse(readiness["framework_found"])
        self.assertEqual(readiness["overall"]["total"], 0)
        matrix = api.control_matrix(self.store, self.b_admin, self.other, today=TODAY)
        self.assertTrue(all(row["readiness"] is None for row in matrix["rows"]))
        self.assertTrue(all(row["owner"] is None for row in matrix["rows"]))

    def test_one_program_per_org(self):
        self._save(self.b_admin, **TYPE_2)
        with self.owner_store.read(org_id=None) as connection:
            with self.assertRaises(psycopg.errors.UniqueViolation):
                connection.execute(
                    "INSERT INTO soc2_programs (org_id, report_type, period_start, period_end, created_at, updated_at) "
                    "VALUES (%s, 'type_2', '2026-01-01', '2026-07-01', 'now', 'now')", (self.other,),
                )
            connection.rollback()


class SeedTests(Soc2TestCase):
    def test_the_sample_program_is_a_labelled_type_2_in_observation(self):
        program = api.get_program(self.store, self.admin, self.org)["program"]
        self.assertEqual(program["origin"], "sample")
        self.assertEqual(program["report_type"], "type_2")
        self.assertEqual(program["status"], "observation")
        self.assertEqual(program["categories"], ["security", "availability", "confidentiality"])
        self.assertGreaterEqual(program["period_days"], 150)
        self.assertEqual(program["observation"]["state"], "in_progress")
        self.assertGreater(program["observation"]["remaining_days"], 0)
        self.assertEqual(program["updated_by_name"], "Venkatesh C")

    def test_seeding_again_changes_nothing(self):
        before = api.get_program(self.store, self.admin, self.org)["program"]
        self.assertEqual(seed_soc2_program.seed(self.owner_store, self.org), {"soc2_programs": 0})
        self.assertEqual(api.get_program(self.store, self.admin, self.org)["program"], before)

    def test_a_workspace_without_the_sample_admin_still_seeds_and_the_purge_removes_it(self):
        self.assertEqual(seed_soc2_program.seed(self.owner_store, self.other), {"soc2_programs": 1})
        seeded = api.get_program(self.store, self.b_admin, self.other)["program"]
        self.assertEqual(seeded["origin"], "sample")
        self.assertIsNone(seeded["updated_by"])
        self.assertIn("soc2_programs", seed_soc2_program.PURGE_TABLES)
        seeder.purge_samples(self.owner_store, org_id=self.other)
        self.assertIsNone(api.get_program(self.store, self.b_admin, self.other)["program"])


class RouteTests(Soc2TestCase):
    def _call(self, method, path, actor, body=None, query=None, org=None):
        handler, params = self.router.resolve(method, path)
        request = Request(method, path, params, query or {}, body or {}, actor, self.store,
                          {"registered": [], "config": {}})
        return handler(request)

    def test_every_route_is_declared_with_its_permission(self):
        listed = {(method, pattern): permission for method, pattern, permission, _ in self.router.routes()}
        self.assertEqual(set(soc2_feature.ROUTE_PERMISSIONS), {
            ("GET", "/api/v1/soc2/program"), ("PUT", "/api/v1/soc2/program"), ("GET", "/api/v1/soc2/readiness"),
            ("GET", "/api/v1/soc2/criteria"), ("GET", "/api/v1/soc2/control-matrix"),
        })
        for route, permission in soc2_feature.ROUTE_PERMISSIONS.items():
            self.assertEqual(listed[route], permission)
        self.assertEqual(soc2_feature.ROUTE_PERMISSIONS[("PUT", "/api/v1/soc2/program")], "soc2:write")

    def test_an_auditor_reads_everything_and_writes_nothing(self):
        for path in ("/api/v1/soc2/program", "/api/v1/soc2/readiness", "/api/v1/soc2/criteria",
                     "/api/v1/soc2/control-matrix"):
            status, _ = self._call("GET", path, self.auditor)
            self.assertEqual(status, 200, path)
        with self.assertRaises(PermissionError_):
            self._call("PUT", "/api/v1/soc2/program", self.auditor, {"notes": "x"})

    def test_an_employee_reads_none_of_it(self):
        for path in ("/api/v1/soc2/program", "/api/v1/soc2/readiness", "/api/v1/soc2/criteria",
                     "/api/v1/soc2/control-matrix"):
            with self.assertRaises(PermissionError_):
                self._call("GET", path, self.employee)

    def test_put_saves_and_ignores_fields_that_are_not_the_callers_to_set(self):
        body = {**TYPE_2, "origin": "sample", "org_id": self.org, "updated_by": "venkatesh", "id": 99}
        status, payload = self._call("PUT", "/api/v1/soc2/program", self.b_author, body)
        self.assertEqual(status, 200)
        self.assertEqual(payload["program"]["origin"], "user")
        self.assertEqual(payload["program"]["period_end"], "2026-07-01")
        self.assertNotIn("org_id", payload["program"])
        self.assertEqual(api.get_program(self.store, self.admin, self.org)["program"]["origin"], "sample")

    def test_put_by_a_writer_cannot_issue_the_report(self):
        self._call("PUT", "/api/v1/soc2/program", self.b_author,
                   {"report_type": "type_2", "period_start": "2025-10-01", "period_end": "2026-04-01"})
        with self.assertRaises(PermissionError_):
            self._call("PUT", "/api/v1/soc2/program", self.b_author, {"status": "report_issued"})
        status, payload = self._call("PUT", "/api/v1/soc2/program", self.b_approver, {"status": "report_issued"})
        self.assertEqual(payload["program"]["status"], "report_issued")

    def test_get_program_returns_the_envelope_the_page_reads(self):
        status, payload = self._call("GET", "/api/v1/soc2/program", self.admin)
        self.assertEqual(status, 200)
        for key in ("program", "defaults", "limits", "report_types", "categories", "statuses", "can", "today"):
            self.assertIn(key, payload)

    def test_readiness_and_criteria_routes_return_the_derived_payloads(self):
        status, payload = self._call("GET", "/api/v1/soc2/readiness", self.admin)
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["categories"]), 5)
        self.assertIn("overall", payload)
        status, payload = self._call("GET", "/api/v1/soc2/criteria", self.admin)
        self.assertEqual(status, 200)
        self.assertGreater(payload["criteria_total"], 0)

    def test_the_control_matrix_is_a_download_in_either_format(self):
        status, csv_file = self._call("GET", "/api/v1/soc2/control-matrix", self.admin)
        self.assertEqual(status, 200)
        self.assertIsInstance(csv_file, FileResponse)
        self.assertEqual(csv_file.content_type, "text/csv; charset=utf-8")
        self.assertTrue(csv_file.body.decode("utf-8").startswith("Category,Criterion,Summary"))
        self.assertIn("attachment", csv_file.content_disposition())
        status, json_file = self._call("GET", "/api/v1/soc2/control-matrix", self.admin, query={"format": ["JSON"]})
        self.assertEqual(json_file.content_type, "application/json; charset=utf-8")
        self.assertGreater(len(json.loads(json_file.body)["rows"]), 0)
        with self.assertRaises(ValidationError):
            self._call("GET", "/api/v1/soc2/control-matrix", self.admin, query={"format": ["pdf"]})


if __name__ == "__main__":
    unittest.main()
