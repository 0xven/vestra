"""Business continuity exercises: gates, derivations, isolation, audit, and routes."""

import itertools
import unittest
import uuid
from datetime import date, datetime, timedelta, timezone
from unittest import mock

import psycopg

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import continuity as api
from src.appstore import documents as document_api
from src.appstore import risks as risk_api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

_counter = itertools.count(1)


def on(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


class DerivationTests(unittest.TestCase):
    """Pure date and target arithmetic, no database."""

    def test_a_year_after_a_leap_day_is_the_last_day_of_february(self):
        self.assertEqual(api.add_months(date(2024, 2, 29), 12), date(2025, 2, 28))
        self.assertEqual(api.add_months(date(2028, 2, 29), 12), date(2029, 2, 28))

    def test_a_year_after_the_last_day_of_february_keeps_that_day_number(self):
        self.assertEqual(api.add_months(date(2023, 2, 28), 12), date(2024, 2, 28))
        self.assertEqual(api.add_months(date(2025, 2, 28), 12), date(2026, 2, 28))

    def test_months_clamp_to_the_end_of_a_shorter_month(self):
        self.assertEqual(api.add_months(date(2024, 1, 31), 1), date(2024, 2, 29))
        self.assertEqual(api.add_months(date(2025, 1, 31), 1), date(2025, 2, 28))
        self.assertEqual(api.add_months(date(2025, 12, 15), 12), date(2026, 12, 15))
        self.assertEqual(api.add_months(date(2025, 3, 1), 12), date(2026, 3, 1))

    def test_never_performed_has_no_due_date(self):
        self.assertEqual(api.coverage_state(None, date(2026, 10, 25)), ("never_performed", None, None))

    def test_state_follows_the_due_date(self):
        today = date(2026, 10, 25)
        # Performed 2025-10-25: due exactly today, which is not yet overdue.
        self.assertEqual(api.coverage_state(date(2025, 10, 25), today), ("due_soon", date(2026, 10, 25), 0))
        self.assertEqual(api.coverage_state(date(2025, 10, 24), today)[0], "overdue")
        self.assertEqual(api.coverage_state(date(2025, 11, 24), today)[0], "due_soon")  # due in 30 days
        self.assertEqual(api.coverage_state(date(2025, 11, 25), today)[0], "current")  # due in 31 days
        self.assertEqual(api.coverage_state(date(2026, 1, 1), today)[0], "current")

    def test_a_leap_day_exercise_is_due_on_the_28th(self):
        state, due, days = api.coverage_state(date(2024, 2, 29), date(2025, 2, 28))
        self.assertEqual((state, due, days), ("due_soon", date(2025, 2, 28), 0))
        self.assertEqual(api.coverage_state(date(2024, 2, 29), date(2025, 3, 1))[0], "overdue")

    def test_an_objective_is_met_at_or_under_the_target(self):
        self.assertTrue(api.objective_met(60, 45))
        self.assertTrue(api.objective_met(60, 60))
        self.assertFalse(api.objective_met(60, 61))
        self.assertIsNone(api.objective_met(None, 10))
        self.assertIsNone(api.objective_met(60, None))
        self.assertIsNone(api.objective_met(None, None))

    def test_every_kind_maps_to_its_soc_2_criteria(self):
        self.assertEqual(api.KINDS["incident_response_tabletop"]["criteria"], ["CC7.4", "CC7.5"])
        self.assertEqual(api.KINDS["disaster_recovery_test"]["criteria"], ["A1.3", "CC7.5"])
        self.assertEqual(api.KINDS["backup_restore_test"]["criteria"], ["A1.2", "A1.3"])
        self.assertEqual(api.KINDS["business_continuity_walkthrough"]["criteria"], ["CC9.1"])


class ContinuityTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner_store = AppStore(test_dsn())
        cls.owner_store.migrate()
        cls.store = AppStore(test_app_dsn())

    def new_org(self):
        """An empty workspace with one person per role. Users are global by id
        and email, so every one carries a unique suffix."""
        suffix = "%d-%s" % (next(_counter), uuid.uuid4().hex[:6])
        with self.owner_store.read(org_id=None) as connection:
            org = str(connection.execute("INSERT INTO org (name) VALUES (%s) RETURNING id", ("Org " + suffix,)).fetchone()["id"])
            for role in ("admin", "approver", "owner", "employee", "auditor"):
                connection.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, 1, 'user', %s)",
                    ("%s-%s" % (role, suffix), org, role.capitalize() + " " + suffix, "%s-%s@example.test" % (role, suffix),
                     role, utc_now()),
                )
            connection.commit()
        people = {role: self.store.actor_from_user_id(org, "%s-%s" % (role, suffix))
                  for role in ("admin", "approver", "owner", "employee", "auditor")}
        return org, people, suffix

    def setUp(self):
        self.org, self.people, self.suffix = self.new_org()
        self.owner = self.people["owner"]

    def plan(self, kind="incident_response_tabletop", actor=None, **fields):
        payload = {"title": "Exercise %d" % next(_counter), "kind": kind, "scheduled_for": on(7)}
        payload.update(fields)
        return api.create_exercise(self.store, actor or self.owner, self.org, payload)

    def result(self, **fields):
        payload = {"performed_at": on(-1), "outcome": "passed", "summary": "The team followed the runbook."}
        payload.update(fields)
        return payload

    def finish(self, exercise, actor=None, **fields):
        # Recording a result needs continuity:approve, which the owner role lacks.
        return api.complete(self.store, actor or self.people["approver"], self.org, exercise["id"], self.result(**fields))

    # Document and risk ids are slugs of their title or scenario and are unique
    # across workspaces, so every test workspace gets its own.
    def document(self, title="Exercise report"):
        return document_api.create_document(self.store, self.owner, self.org, {"title": "%s %s" % (title, self.suffix)})["id"]

    def risk(self, scenario="Region outage"):
        return risk_api.create_risk(self.store, self.owner, self.org, {"scenario": "%s %s" % (scenario, self.suffix)})["id"]


class PlanningTests(ContinuityTestCase):
    def test_a_new_exercise_is_planned_with_its_criteria(self):
        exercise = self.plan("disaster_recovery_test", rto_target_minutes=240, rpo_target_minutes=15,
                             scope="Payments API", participants="Engineering")
        self.assertEqual(exercise["status"], "planned")
        self.assertEqual(exercise["kind_title"], "Disaster recovery test")
        self.assertEqual(exercise["criteria"], ["A1.3", "CC7.5"])
        self.assertEqual(exercise["origin"], "user")
        self.assertIsNone(exercise["outcome"])
        self.assertEqual(exercise["schedule_state"], "due_soon")
        self.assertEqual(exercise["days_until_scheduled"], 7)
        self.assertEqual(self.plan(scheduled_for=on(60))["schedule_state"], "scheduled")
        self.assertEqual(exercise["requires_actuals"], {"rto": True, "rpo": True})
        # The owner plans (continuity:write) but cannot record a result (continuity:approve).
        self.assertFalse(exercise["can"]["complete"]["allowed"])
        self.assertTrue(api.get_exercise(self.store, self.people["approver"], self.org, exercise["id"])["can"]["complete"]["allowed"])

    def test_a_tabletop_target_does_not_require_an_actual(self):
        exercise = self.plan("incident_response_tabletop", rto_target_minutes=60)
        self.assertEqual(exercise["requires_actuals"], {"rto": False, "rpo": False})

    def test_title_kind_and_date_are_required(self):
        for missing in ("title", "kind", "scheduled_for"):
            payload = {"title": "X", "kind": "backup_restore_test", "scheduled_for": on(3)}
            del payload[missing]
            with self.assertRaises(ValidationError) as caught:
                api.create_exercise(self.store, self.owner, self.org, payload)
            self.assertEqual(caught.exception.detail["field"], missing)

    def test_bad_values_are_refused_with_the_field_named(self):
        cases = [
            ({"kind": "fire_drill"}, "kind"),
            ({"scheduled_for": "2026-13-45"}, "scheduled_for"),
            ({"scheduled_for": "tomorrow"}, "scheduled_for"),
            ({"scheduled_for": "20261031"}, "scheduled_for"),
            ({"title": "   "}, "title"),
            ({"rto_target_minutes": 0}, "rto_target_minutes"),
            ({"rto_target_minutes": 1.5}, "rto_target_minutes"),
            ({"rpo_target_minutes": True}, "rpo_target_minutes"),
            ({"rpo_target_minutes": 10 ** 7}, "rpo_target_minutes"),
            ({"facilitator_user_id": "nobody"}, "facilitator_user_id"),
        ]
        for fields, field in cases:
            with self.assertRaises(ValidationError, msg=str(fields)) as caught:
                self.plan(**fields)
            self.assertEqual(caught.exception.detail["field"], field, str(fields))

    def test_a_facilitator_must_be_active_in_this_workspace(self):
        other_org, other_people, _ = self.new_org()
        with self.assertRaises(ValidationError):
            self.plan(facilitator_user_id=other_people["owner"].user_id)
        self.assertEqual(self.plan(facilitator_user_id=self.people["admin"].user_id)["facilitator_name"],
                         self.people["admin"].name)

    def test_only_writers_can_plan(self):
        for role in ("employee", "auditor"):
            with self.assertRaises(PermissionError_, msg=role):
                self.plan(actor=self.people[role])
        for role in ("owner", "approver", "admin"):
            self.assertEqual(self.plan(actor=self.people[role])["status"], "planned")

    def test_a_planned_exercise_can_be_edited(self):
        exercise = self.plan()
        edited = api.update_exercise(self.store, self.owner, self.org, exercise["id"], {
            "title": "Renamed", "kind": "backup_restore_test", "scheduled_for": on(30), "scope": "Snapshots",
            "rto_target_minutes": 90,
        })
        self.assertEqual((edited["title"], edited["kind"], edited["scheduled_for"]), ("Renamed", "backup_restore_test", on(30)))
        self.assertEqual(edited["criteria"], ["A1.2", "A1.3"])
        with self.assertRaises(ValidationError):
            api.update_exercise(self.store, self.owner, self.org, exercise["id"], {"scheduled_for": None})
        with self.assertRaises(ValidationError):
            api.update_exercise(self.store, self.owner, self.org, exercise["id"], {"outcome": "passed"})
        with self.assertRaises(PermissionError_):
            api.update_exercise(self.store, self.people["auditor"], self.org, exercise["id"], {"title": "No"})

    def test_a_past_planned_date_shows_overdue(self):
        exercise = self.plan(scheduled_for=on(-3))
        self.assertEqual(exercise["schedule_state"], "overdue")
        self.assertEqual(self.plan(scheduled_for=on(10))["schedule_state"], "due_soon")

    def test_the_list_puts_planned_first_then_completed_then_cancelled(self):
        cancelled = self.plan(title="C")
        api.cancel(self.store, self.owner, self.org, cancelled["id"], "Superseded")
        done = self.finish(self.plan(title="B"))
        later = self.plan(title="A", scheduled_for=on(40))
        sooner = self.plan(title="S", scheduled_for=on(5))
        ordered = [item["id"] for item in api.list_exercises(self.store, self.owner, self.org)]
        self.assertEqual(ordered, [sooner["id"], later["id"], done["id"], cancelled["id"]])


class CompletionGateTests(ContinuityTestCase):
    def refused(self, exercise, field, **fields):
        with self.assertRaises(ValidationError, msg=str(fields)) as caught:
            self.finish(exercise, **fields)
        self.assertEqual(caught.exception.detail.get("field"), field)
        self.assertEqual(api.get_exercise(self.store, self.owner, self.org, exercise["id"])["status"], "planned")

    def test_a_passing_result_is_recorded(self):
        exercise = self.plan()
        done = self.finish(exercise, performed_at=on(-2), participants="Security and support")
        self.assertEqual(done["status"], "completed")
        self.assertEqual((done["outcome"], done["performed_at"]), ("passed", on(-2)))
        self.assertEqual(done["participants"], "Security and support")
        self.assertEqual(done["completed_by_user_id"], self.people["approver"].user_id)
        self.assertEqual(done["completed_by_name"], self.people["approver"].name)
        self.assertIsNone(done["schedule_state"])
        self.assertFalse(done["can"]["edit"]["allowed"])
        self.assertTrue(done["can"]["link_document"]["allowed"])

    def test_the_date_cannot_be_in_the_future(self):
        exercise = self.plan()
        self.refused(exercise, "performed_at", performed_at=on(1))
        self.assertEqual(self.finish(exercise, performed_at=on(0))["performed_at"], on(0))

    def test_the_date_outcome_and_summary_are_required(self):
        exercise = self.plan()
        self.refused(exercise, "performed_at", performed_at=None)
        self.refused(exercise, "performed_at", performed_at="last week")
        self.refused(exercise, "outcome", outcome=None)
        self.refused(exercise, "outcome", outcome="great")
        self.refused(exercise, "summary", summary="   ")
        self.refused(exercise, "summary", summary=None)

    def test_a_recovery_exercise_with_a_target_needs_the_matching_actual(self):
        for kind in ("disaster_recovery_test", "backup_restore_test"):
            exercise = self.plan(kind, rto_target_minutes=120, rpo_target_minutes=30)
            self.refused(exercise, "rto_actual_minutes")
            self.refused(exercise, "rpo_actual_minutes", rto_actual_minutes=100)
            self.refused(exercise, "rto_actual_minutes", rpo_actual_minutes=20)
            done = self.finish(exercise, rto_actual_minutes=100, rpo_actual_minutes=20)
            self.assertEqual((done["met_rto"], done["met_rpo"]), (True, True))

    def test_only_the_targets_that_exist_need_an_actual(self):
        exercise = self.plan("backup_restore_test", rpo_target_minutes=30)
        done = self.finish(exercise, rpo_actual_minutes=30)
        self.assertEqual((done["met_rto"], done["met_rpo"]), (None, True))
        bare = self.plan("disaster_recovery_test")
        self.assertEqual(self.finish(bare)["met_rto"], None)

    def test_other_kinds_do_not_need_an_actual_even_with_a_target(self):
        for kind in ("incident_response_tabletop", "business_continuity_walkthrough"):
            done = self.finish(self.plan(kind, rto_target_minutes=60))
            self.assertEqual((done["status"], done["met_rto"]), ("completed", None))

    def test_a_missed_target_cannot_be_recorded_as_a_pass(self):
        exercise = self.plan("disaster_recovery_test", rto_target_minutes=60, rpo_target_minutes=15)
        self.refused(exercise, "outcome", rto_actual_minutes=90, rpo_actual_minutes=10)
        self.refused(exercise, "outcome", rto_actual_minutes=30, rpo_actual_minutes=16)
        done = self.finish(exercise, outcome="passed_with_findings", rto_actual_minutes=90, rpo_actual_minutes=10,
                           findings="Failover was slow.", follow_up="Automate the promotion step.")
        self.assertEqual((done["met_rto"], done["met_rpo"]), (False, True))

    def test_a_result_that_is_not_a_pass_needs_findings_and_a_follow_up(self):
        exercise = self.plan()
        for outcome in ("passed_with_findings", "failed"):
            self.refused(exercise, "findings", outcome=outcome, follow_up="Fix it.")
            self.refused(exercise, "findings", outcome=outcome, findings="  ", follow_up="Fix it.")
            self.refused(exercise, "follow_up", outcome=outcome, findings="Something broke.")
            self.refused(exercise, "follow_up", outcome=outcome, findings="Something broke.", follow_up=" ")
        done = self.finish(exercise, outcome="failed", findings="Nobody knew the escalation path.",
                           follow_up="Publish the escalation path and rerun.")
        self.assertEqual((done["outcome"], done["follow_up"]), ("failed", "Publish the escalation path and rerun."))

    def test_a_pass_may_still_record_observations(self):
        done = self.finish(self.plan(), findings="Two minor wording fixes.", follow_up="Edit the runbook.")
        self.assertEqual((done["outcome"], done["findings"]), ("passed", "Two minor wording fixes."))

    def test_a_failed_attempt_leaves_no_audit_event(self):
        exercise = self.plan()
        with self.assertRaises(ValidationError):
            self.finish(exercise, summary="")
        actions = [event["action"] for event in self.store.audit_events(self.org, "continuity_exercise", str(exercise["id"]))]
        self.assertEqual(actions, ["continuity.create"])

    def test_the_result_can_link_a_report_and_a_risk(self):
        document, risk = self.document(), self.risk()
        done = self.finish(self.plan(), outcome="failed", findings="x", follow_up="y",
                           report_document_id=document, follow_up_risk_id=risk)
        self.assertEqual(done["report_document"]["id"], document)
        self.assertEqual(done["follow_up_risk"]["id"], risk)
        self.assertEqual(done["follow_up_risk"]["scenario"], "Region outage " + self.suffix)
        with self.assertRaises(ValidationError):
            self.finish(self.plan(), report_document_id="no-such-document")
        with self.assertRaises(ValidationError):
            self.finish(self.plan(), follow_up_risk_id="no-such-risk")

    def test_only_writers_can_record_a_result(self):
        exercise = self.plan()
        for role in ("employee", "auditor"):
            with self.assertRaises(PermissionError_, msg=role):
                self.finish(exercise, actor=self.people[role])
        self.assertEqual(self.finish(exercise, actor=self.people["approver"])["status"], "completed")


class ImmutabilityTests(ContinuityTestCase):
    def test_a_completed_exercise_cannot_be_edited_completed_again_or_cancelled(self):
        done = self.finish(self.plan())
        with self.assertRaises(ConflictError):
            api.update_exercise(self.store, self.owner, self.org, done["id"], {"title": "Rewritten"})
        with self.assertRaises(ConflictError):
            self.finish(done, summary="A second result")
        with self.assertRaises(ConflictError):
            api.cancel(self.store, self.owner, self.org, done["id"], "Changed our mind")
        unchanged = api.get_exercise(self.store, self.owner, self.org, done["id"])
        self.assertEqual((unchanged["title"], unchanged["summary"], unchanged["status"]),
                         (done["title"], done["summary"], "completed"))

    def test_a_completed_exercise_still_accepts_links(self):
        done = self.finish(self.plan())
        document, risk = self.document(), self.risk()
        linked = api.link_document(self.store, self.owner, self.org, done["id"], document)
        linked = api.link_risk(self.store, self.owner, self.org, done["id"], risk)
        self.assertEqual((linked["report_document"]["title"], linked["follow_up_risk"]["code"][:2]),
                         ("Exercise report " + self.suffix, "R-"))
        self.assertEqual((linked["summary"], linked["outcome"], linked["status"]), (done["summary"], "passed", "completed"))
        replaced = api.link_document(self.store, self.owner, self.org, done["id"], self.document("Second report"))
        self.assertEqual(replaced["report_document"]["title"], "Second report " + self.suffix)
        cleared = api.unlink_risk(self.store, self.owner, self.org, done["id"])
        cleared = api.unlink_document(self.store, self.owner, self.org, done["id"])
        self.assertEqual((cleared["report_document"], cleared["follow_up_risk"]), (None, None))

    def test_a_link_must_point_at_a_real_unarchived_record(self):
        done = self.finish(self.plan())
        with self.assertRaises(ValidationError):
            api.link_document(self.store, self.owner, self.org, done["id"], "missing")
        with self.assertRaises(ValidationError):
            api.link_document(self.store, self.owner, self.org, done["id"], "")
        with self.assertRaises(ValidationError):
            api.link_risk(self.store, self.owner, self.org, done["id"], "missing")
        archived = self.document("Old report")
        document_api.archive(self.store, self.owner, self.org, archived)
        with self.assertRaises(ValidationError) as caught:
            api.link_document(self.store, self.owner, self.org, done["id"], archived)
        self.assertIn("archived", caught.exception.message)

    def test_only_writers_can_link(self):
        done = self.finish(self.plan())
        document = self.document()
        for role in ("employee", "auditor"):
            with self.assertRaises(PermissionError_, msg=role):
                api.link_document(self.store, self.people[role], self.org, done["id"], document)
        reader = api.get_exercise(self.store, self.people["auditor"], self.org, done["id"])
        self.assertFalse(reader["can"]["link_document"]["allowed"])
        self.assertEqual(reader["can"]["link_document"]["reason"], "Your role cannot change exercises")

    def test_a_cancelled_exercise_is_final(self):
        exercise = self.plan()
        cancelled = api.cancel(self.store, self.owner, self.org, exercise["id"], "The system was decommissioned")
        self.assertEqual((cancelled["status"], cancelled["cancelled_reason"]), ("cancelled", "The system was decommissioned"))
        self.assertIsNotNone(cancelled["cancelled_at"])
        self.assertTrue(all(not cancelled["can"][key]["allowed"] for key in cancelled["can"]))
        with self.assertRaises(ConflictError):
            api.update_exercise(self.store, self.owner, self.org, exercise["id"], {"title": "Back"})
        with self.assertRaises(ConflictError):
            self.finish(exercise)
        with self.assertRaises(ConflictError):
            api.link_document(self.store, self.owner, self.org, exercise["id"], self.document())
        with self.assertRaises(ConflictError):
            api.cancel(self.store, self.owner, self.org, exercise["id"], "Again")

    def test_cancelling_needs_a_reason(self):
        exercise = self.plan()
        for reason in ("", "   ", None):
            with self.assertRaises(ValidationError):
                api.cancel(self.store, self.owner, self.org, exercise["id"], reason)
        with self.assertRaises(PermissionError_):
            api.cancel(self.store, self.people["employee"], self.org, exercise["id"], "No")
        self.assertEqual(api.get_exercise(self.store, self.owner, self.org, exercise["id"])["status"], "planned")

    def test_the_database_also_refuses_a_result_without_the_gates(self):
        """The CHECK constraints stand behind the application rules."""
        exercise = self.plan()
        bad = [
            "status = 'completed', performed_at = '2026-01-01', outcome = 'passed', summary = ''",
            "status = 'completed', performed_at = '2026-01-01', summary = 'x'",
            "status = 'completed', performed_at = '2026-01-01', outcome = 'failed', summary = 'x', findings = 'f'",
            "status = 'completed', outcome = 'passed', summary = 'x'",
            "status = 'cancelled'",
            "outcome = 'passed'",
        ]
        for assignment in bad:
            with self.store.read(org_id=self.org) as connection:
                with self.assertRaises(psycopg.errors.CheckViolation, msg=assignment):
                    connection.execute("UPDATE continuity_exercises SET %s WHERE id = %%s" % assignment, (exercise["id"],))


class CoverageTests(ContinuityTestCase):
    def kinds(self):
        summary = api.coverage(self.store, self.owner, self.org)
        return summary, {item["kind"]: item for item in summary["kinds"]}

    def test_an_empty_workspace_has_never_performed_every_kind(self):
        summary, kinds = self.kinds()
        self.assertEqual(list(kinds), list(api.KINDS))
        for entry in kinds.values():
            self.assertEqual(entry["state"], "never_performed")
            self.assertIsNone(entry["last_completed"])
            self.assertIsNone(entry["next_due"])
            self.assertEqual(entry["counts"], {"planned": 0, "completed": 0, "cancelled": 0})
        self.assertEqual(summary["totals"], {"current": 0, "due_soon": 0, "overdue": 0, "retest_needed": 0, "never_performed": 4})
        self.assertEqual(kinds["backup_restore_test"]["criteria"], ["A1.2", "A1.3"])
        self.assertEqual(summary["cadence_months"], 12)

    def test_each_kind_has_its_own_state(self):
        self.finish(self.plan("incident_response_tabletop"), performed_at=on(-100))
        self.finish(self.plan("disaster_recovery_test"), performed_at=on(-340))
        self.finish(self.plan("backup_restore_test"), performed_at=on(-400))
        summary, kinds = self.kinds()
        self.assertEqual(kinds["incident_response_tabletop"]["state"], "current")
        self.assertEqual(kinds["disaster_recovery_test"]["state"], "due_soon")
        self.assertEqual(kinds["backup_restore_test"]["state"], "overdue")
        self.assertEqual(kinds["business_continuity_walkthrough"]["state"], "never_performed")
        self.assertEqual(summary["totals"], {"current": 1, "due_soon": 1, "overdue": 1, "retest_needed": 0, "never_performed": 1})
        self.assertLess(kinds["backup_restore_test"]["days_until_due"], 0)
        self.assertGreater(kinds["incident_response_tabletop"]["days_until_due"], 30)

    def test_the_next_due_date_is_a_year_after_the_last_completed_exercise(self):
        performed = date.today() - timedelta(days=100)
        self.finish(self.plan("incident_response_tabletop"), performed_at=performed.isoformat())
        _, kinds = self.kinds()
        self.assertEqual(kinds["incident_response_tabletop"]["next_due"], api.add_months(performed, 12).isoformat())

    def test_a_leap_day_exercise_falls_due_on_the_28th(self):
        self.finish(self.plan("business_continuity_walkthrough"), performed_at="2024-02-29")
        _, kinds = self.kinds()
        entry = kinds["business_continuity_walkthrough"]
        self.assertEqual(entry["next_due"], "2025-02-28")
        self.assertEqual(entry["state"], "overdue")
        self.assertEqual(entry["last_completed"]["performed_at"], "2024-02-29")

    def test_the_last_completed_exercise_is_the_latest_one_performed(self):
        older = self.finish(self.plan("backup_restore_test", title="Older"), performed_at=on(-200))
        newer = self.finish(self.plan("backup_restore_test", title="Newer"), performed_at=on(-50))
        # Recorded last, but performed before both: it must not become "last".
        self.finish(self.plan("backup_restore_test", title="Backfilled"), performed_at=on(-300))
        self.plan("backup_restore_test", title="Planned only")
        cancelled = self.plan("backup_restore_test", title="Cancelled")
        api.cancel(self.store, self.owner, self.org, cancelled["id"], "Not needed")
        _, kinds = self.kinds()
        entry = kinds["backup_restore_test"]
        self.assertEqual(entry["last_completed"]["id"], newer["id"])
        self.assertNotEqual(entry["last_completed"]["id"], older["id"])
        self.assertEqual(entry["counts"], {"planned": 1, "completed": 3, "cancelled": 1})

    def test_a_planned_or_cancelled_exercise_does_not_count_as_performed(self):
        self.plan("disaster_recovery_test")
        api.cancel(self.store, self.owner, self.org, self.plan("disaster_recovery_test")["id"], "Moved")
        _, kinds = self.kinds()
        self.assertEqual(kinds["disaster_recovery_test"]["state"], "never_performed")

    def test_the_next_planned_exercise_is_the_soonest_scheduled(self):
        self.plan("disaster_recovery_test", title="Later", scheduled_for=on(90))
        soon = self.plan("disaster_recovery_test", title="Soon", scheduled_for=on(10))
        _, kinds = self.kinds()
        self.assertEqual(kinds["disaster_recovery_test"]["next_planned"],
                         {"id": soon["id"], "title": "Soon", "scheduled_for": on(10)})
        self.assertIsNone(kinds["backup_restore_test"]["next_planned"])

    def test_a_sample_exercise_is_marked_sample_based(self):
        self.finish(api.create_exercise(self.store, self.owner, self.org, {
            "title": "Sample drill", "kind": "disaster_recovery_test", "scheduled_for": on(-5), "origin": "sample"}))
        self.finish(self.plan("backup_restore_test"))
        _, kinds = self.kinds()
        self.assertTrue(kinds["disaster_recovery_test"]["sample_based"])
        self.assertEqual(kinds["disaster_recovery_test"]["last_completed"]["origin"], "sample")
        self.assertFalse(kinds["backup_restore_test"]["sample_based"])

    def test_the_summary_says_whether_the_actor_may_plan(self):
        self.assertTrue(api.coverage(self.store, self.owner, self.org)["can"]["plan"]["allowed"])
        reader = api.coverage(self.store, self.people["auditor"], self.org)["can"]["plan"]
        self.assertEqual((reader["allowed"], reader["reason"]), (False, "Your role cannot plan exercises"))

    def test_the_summary_uses_todays_date_at_read_time(self):
        self.finish(self.plan("incident_response_tabletop"), performed_at=on(-100))
        future = date.today() + timedelta(days=400)
        with mock.patch.object(api, "_today", return_value=future):
            _, kinds = self.kinds()
        self.assertEqual(kinds["incident_response_tabletop"]["state"], "overdue")
        _, kinds = self.kinds()
        self.assertEqual(kinds["incident_response_tabletop"]["state"], "current")


class IsolationTests(ContinuityTestCase):
    def test_another_workspace_cannot_see_or_change_an_exercise(self):
        exercise = self.finish(self.plan(title="Private drill"))
        other_org, other_people, _ = self.new_org()
        other = other_people["admin"]
        self.assertEqual(api.list_exercises(self.store, other, other_org), [])
        for call in (
            lambda: api.get_exercise(self.store, other, other_org, exercise["id"]),
            lambda: api.update_exercise(self.store, other, other_org, exercise["id"], {"title": "Mine now"}),
            lambda: api.complete(self.store, other, other_org, exercise["id"], self.result()),
            lambda: api.cancel(self.store, other, other_org, exercise["id"], "Hijack"),
            lambda: api.link_risk(self.store, other, other_org, exercise["id"], "anything"),
        ):
            with self.assertRaises((NotFoundError, ValidationError)):
                call()
        coverage = api.coverage(self.store, other, other_org)
        self.assertEqual(coverage["totals"]["never_performed"], 4)
        self.assertEqual(api.get_exercise(self.store, self.owner, self.org, exercise["id"])["title"], "Private drill")

    def test_a_link_cannot_point_into_another_workspace(self):
        other_org, other_people, _ = self.new_org()
        foreign_document = document_api.create_document(
            self.store, other_people["owner"], other_org, {"title": "Theirs " + self.suffix})["id"]
        foreign_risk = risk_api.create_risk(
            self.store, other_people["owner"], other_org, {"scenario": "Theirs " + self.suffix})["id"]
        done = self.finish(self.plan())
        with self.assertRaises(ValidationError):
            api.link_document(self.store, self.owner, self.org, done["id"], foreign_document)
        with self.assertRaises(ValidationError):
            api.link_risk(self.store, self.owner, self.org, done["id"], foreign_risk)
        with self.assertRaises(ValidationError):
            self.finish(self.plan(), report_document_id=foreign_document)

    def test_row_level_security_hides_and_guards_the_table(self):
        exercise = self.plan()
        other_org, _, _ = self.new_org()
        with psycopg.connect(test_app_dsn()) as connection:
            # No org context: nothing is visible.
            self.assertEqual(connection.execute("SELECT count(*) FROM continuity_exercises").fetchone()[0], 0)
        with self.store.read(org_id=other_org) as connection:
            self.assertEqual(connection.execute("SELECT count(*) AS n FROM continuity_exercises").fetchone()["n"], 0)
            # Cannot write a row for a workspace other than the active one.
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "INSERT INTO continuity_exercises (org_id, title, kind, created_at, updated_at) "
                    "VALUES (%s, 'x', 'disaster_recovery_test', 'now', 'now')", (self.org,))
        with self.store.read(org_id=other_org) as connection:
            # An update aimed at another workspace's row matches nothing.
            updated = connection.execute("UPDATE continuity_exercises SET title = 'x' WHERE id = %s", (exercise["id"],))
            self.assertEqual(updated.rowcount, 0)
            deleted = connection.execute("DELETE FROM continuity_exercises WHERE id = %s", (exercise["id"],))
            self.assertEqual(deleted.rowcount, 0)

    def test_the_runtime_role_holds_only_the_privileges_the_table_needs(self):
        with psycopg.connect(test_dsn()) as connection:
            granted = {row[0] for row in connection.execute(
                "SELECT privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'nullexpert_app' AND table_name = 'continuity_exercises'").fetchall()}
        self.assertEqual(granted, {"SELECT", "INSERT", "UPDATE", "DELETE"})


class AuditTests(ContinuityTestCase):
    def events(self, exercise):
        return list(reversed(self.store.audit_events(self.org, "continuity_exercise", str(exercise["id"]))))

    def test_every_mutation_writes_an_audit_event(self):
        exercise = self.plan("disaster_recovery_test", rto_target_minutes=60)
        api.update_exercise(self.store, self.owner, self.org, exercise["id"], {"scope": "Payments"})
        document, risk = self.document(), self.risk()
        done = self.finish(exercise, outcome="passed_with_findings", rto_actual_minutes=90,
                           findings="Slow.", follow_up="Automate.")
        api.link_document(self.store, self.owner, self.org, done["id"], document)
        api.link_risk(self.store, self.owner, self.org, done["id"], risk)
        api.unlink_document(self.store, self.owner, self.org, done["id"])
        cancelled = self.plan()
        api.cancel(self.store, self.owner, self.org, cancelled["id"], "Not needed")

        self.assertEqual([event["action"] for event in self.events(done)], [
            "continuity.create", "continuity.update", "continuity.complete",
            "continuity.link_document", "continuity.link_risk", "continuity.unlink_document",
        ])
        self.assertEqual([event["action"] for event in self.events(cancelled)], ["continuity.create", "continuity.cancel"])
        for event in self.events(done):
            expected = self.people["approver"] if event["action"] == "continuity.complete" else self.owner
            self.assertEqual(event["actor_user_id"], expected.user_id)
            self.assertEqual(str(event["org_id"]), self.org)

    def test_the_completion_event_records_the_outcome_and_whether_targets_were_met(self):
        exercise = self.plan("disaster_recovery_test", rto_target_minutes=60)
        self.finish(exercise, outcome="failed", rto_actual_minutes=120, findings="Down.", follow_up="Fix.")
        event = self.events(exercise)[-1]
        self.assertEqual(event["summary"], "Recorded the result: failed")
        self.assertIn('"outcome": "failed"', event["detail"])
        self.assertIn('"met_rto": false', event["detail"])

    def test_a_link_event_records_the_old_and_new_value(self):
        done = self.finish(self.plan())
        first, second = self.document("First"), self.document("Second")
        api.link_document(self.store, self.owner, self.org, done["id"], first)
        api.link_document(self.store, self.owner, self.org, done["id"], second)
        events = [event for event in self.events(done) if event["action"] == "continuity.link_document"]
        self.assertIn('"from": null', events[0]["detail"])
        self.assertIn('"to": "%s"' % first, events[0]["detail"])
        self.assertIn('"from": "%s"' % first, events[1]["detail"])
        self.assertIn('"to": "%s"' % second, events[1]["detail"])

    def test_a_refused_change_leaves_no_event(self):
        done = self.finish(self.plan())
        before = len(self.events(done))
        for call in (
            lambda: api.update_exercise(self.store, self.owner, self.org, done["id"], {"title": "No"}),
            lambda: api.link_document(self.store, self.owner, self.org, done["id"], "missing"),
            lambda: api.cancel(self.store, self.owner, self.org, done["id"], "No"),
        ):
            with self.assertRaises((ConflictError, ValidationError)):
                call()
        self.assertEqual(len(self.events(done)), before)


class FailedExerciseTests(ContinuityTestCase):
    """A failed exercise is a record, but it does not satisfy the annual cadence."""

    def fail_one(self, kind, days_ago=5):
        return self.finish(self.plan(kind), performed_at=on(-days_ago), outcome="failed",
                           findings="Could not restore.", follow_up="Fix the backups.")

    def kind_entry(self, kind):
        return {entry["kind"]: entry for entry in api.coverage(self.store, self.owner, self.org)["kinds"]}[kind]

    def evaluation(self, monitor_id):
        from src.appstore import monitors

        with self.store.read(org_id=self.org) as connection:
            return monitors.MONITORS_BY_ID[monitor_id].check(connection, self.org, datetime.now(timezone.utc))

    def test_a_failed_exercise_shows_retest_needed_and_fails_the_monitor(self):
        self.fail_one("backup_restore_test")
        entry = self.kind_entry("backup_restore_test")
        self.assertEqual(entry["state"], "retest_needed")
        self.assertIsNone(entry["next_due"])
        self.assertEqual(api.coverage(self.store, self.owner, self.org)["totals"]["retest_needed"], 1)
        result = self.evaluation("exercise_backup_restore_test")
        self.assertEqual(len(result.failing), 1)
        self.assertIn("failed", result.failing[0]["reason"])

    def test_a_later_pass_restores_the_kind_and_the_monitor(self):
        self.fail_one("backup_restore_test", days_ago=10)
        self.finish(self.plan("backup_restore_test"), performed_at=on(-2))
        self.assertEqual(self.kind_entry("backup_restore_test")["state"], "current")
        self.assertEqual(self.evaluation("exercise_backup_restore_test").failing, ())

    def test_a_failure_after_a_pass_needs_a_retest_in_both_places(self):
        self.finish(self.plan("backup_restore_test"), performed_at=on(-30))
        self.fail_one("backup_restore_test", days_ago=2)
        self.assertEqual(self.kind_entry("backup_restore_test")["state"], "retest_needed")
        self.assertEqual(len(self.evaluation("exercise_backup_restore_test").failing), 1)

    def test_a_pass_with_findings_still_counts(self):
        self.finish(self.plan("backup_restore_test"), performed_at=on(-3), outcome="passed_with_findings",
                    findings="Slow.", follow_up="Tune.")
        self.assertEqual(self.kind_entry("backup_restore_test")["state"], "current")
        self.assertEqual(self.evaluation("exercise_backup_restore_test").failing, ())

    def test_recording_a_result_needs_the_approve_permission(self):
        exercise = self.plan()
        for role in ("owner", "employee", "auditor"):
            with self.assertRaises(PermissionError_, msg=role):
                self.finish(exercise, actor=self.people[role])
        self.assertEqual(self.finish(exercise, actor=self.people["admin"])["status"], "completed")

    def due_again(self):
        from src.appstore import calendar as calendar_api

        found = calendar_api.events(self.store, self.owner, self.org, date.today() - timedelta(days=400),
                                    date.today() + timedelta(days=800))["events"]
        return [event for event in found if event["title"].endswith("due again")]

    def test_the_calendar_shows_the_cadence_date_unless_a_planned_exercise_covers_it(self):
        self.finish(self.plan("backup_restore_test"), performed_at=on(-300))
        self.assertEqual([event["title"] for event in self.due_again()], ["Backup restore test due again"])
        self.plan("backup_restore_test", scheduled_for=on(30))
        self.assertEqual(self.due_again(), [])

    def test_the_calendar_has_no_cadence_date_after_a_failed_exercise(self):
        self.fail_one("backup_restore_test")
        self.assertEqual(self.due_again(), [])

    def test_the_monitors_agree_with_the_kind_criteria(self):
        from src.appstore import monitors

        for kind, meta in api.KINDS.items():
            monitor = monitors.MONITORS_BY_ID["exercise_" + kind]
            self.assertEqual(sorted(monitor.criteria["soc2"]), sorted(meta["criteria"]), kind)


class RouteTests(ContinuityTestCase):
    def call(self, method, path, actor, body=None, query=None):
        router = build_router()
        resolved = router.resolve(method, path)
        self.assertIsNotNone(resolved, "%s %s is not routed" % (method, path))
        handler, params = resolved
        return handler(Request(method, path, params, query or {}, body or {}, actor, self.store,
                               {"registered": [], "config": {}}))

    def test_every_route_declares_the_continuity_permission(self):
        router = build_router()
        declared = {(method, pattern): permission for method, pattern, permission, _ in router.routes()
                    if "/continuity" in pattern}
        self.assertEqual(len(declared), 11)
        for (method, pattern), permission in declared.items():
            self.assertEqual(permission, "continuity:read" if method == "GET" else "continuity:approve" if pattern.endswith("/complete") else "continuity:write")

    def test_the_whole_lifecycle_through_the_routes(self):
        status, created = self.call("POST", "/api/v1/continuity/exercises", self.owner, {
            "title": "Tabletop", "kind": "incident_response_tabletop", "scheduled_for": on(5), "origin": "sample"})
        self.assertEqual(status, 201)
        exercise = created["exercise"]
        self.assertEqual(exercise["origin"], "user", "a request cannot create a sample record")
        base = "/api/v1/continuity/exercises/%s" % exercise["id"]

        status, listed = self.call("GET", "/api/v1/continuity/exercises", self.people["auditor"])
        self.assertEqual([item["id"] for item in listed["exercises"]], [exercise["id"]])
        self.assertEqual(self.call("GET", base, self.people["auditor"])[1]["exercise"]["title"], "Tabletop")
        status, patched = self.call("PATCH", base, self.owner, {"title": "Renamed", "origin": "sample", "status": "completed"})
        self.assertEqual((patched["exercise"]["title"], patched["exercise"]["status"], patched["exercise"]["origin"]),
                         ("Renamed", "planned", "user"))

        status, summary = self.call("GET", "/api/v1/continuity/summary", self.people["auditor"])
        self.assertEqual(len(summary["summary"]["kinds"]), 4)

        with self.assertRaises(PermissionError_):
            self.call("POST", base + "/complete", self.owner, self.result())
        status, done = self.call("POST", base + "/complete", self.people["approver"], self.result())
        self.assertEqual(done["exercise"]["status"], "completed")
        document, risk = self.document(), self.risk()
        self.assertEqual(self.call("POST", base + "/document", self.owner, {"document_id": document})[1]
                         ["exercise"]["report_document"]["id"], document)
        self.assertEqual(self.call("POST", base + "/risk", self.owner, {"risk_id": risk})[1]
                         ["exercise"]["follow_up_risk"]["id"], risk)
        self.assertIsNone(self.call("DELETE", base + "/document", self.owner)[1]["exercise"]["report_document"])
        self.assertIsNone(self.call("DELETE", base + "/risk", self.owner)[1]["exercise"]["follow_up_risk"])

        status, second = self.call("POST", "/api/v1/continuity/exercises", self.owner, {
            "title": "Walkthrough", "kind": "business_continuity_walkthrough", "scheduled_for": on(9)})
        cancelled = self.call("POST", "/api/v1/continuity/exercises/%s/cancel" % second["exercise"]["id"],
                              self.owner, {"reason": "Merged into the tabletop"})
        self.assertEqual(cancelled[1]["exercise"]["cancelled_reason"], "Merged into the tabletop")

    def test_readers_can_read_and_cannot_write(self):
        exercise = self.plan()
        base = "/api/v1/continuity/exercises/%s" % exercise["id"]
        reader = self.people["auditor"]
        for method, path in (("GET", "/api/v1/continuity/exercises"), ("GET", "/api/v1/continuity/summary"), ("GET", base)):
            self.assertEqual(self.call(method, path, reader)[0], 200)
        writes = (
            ("POST", "/api/v1/continuity/exercises", {"title": "x", "kind": "backup_restore_test", "scheduled_for": on(1)}),
            ("PATCH", base, {"title": "x"}), ("POST", base + "/complete", self.result()),
            ("POST", base + "/cancel", {"reason": "x"}), ("POST", base + "/document", {"document_id": "x"}),
            ("DELETE", base + "/document", {}), ("POST", base + "/risk", {"risk_id": "x"}), ("DELETE", base + "/risk", {}),
        )
        for method, path, body in writes:
            with self.assertRaises(PermissionError_, msg="%s %s" % (method, path)):
                self.call(method, path, reader, body)

    def test_an_employee_can_do_neither(self):
        employee = self.people["employee"]
        for path in ("/api/v1/continuity/exercises", "/api/v1/continuity/summary"):
            with self.assertRaises(PermissionError_):
                self.call("GET", path, employee)

    def test_an_exercises_history_is_readable_by_whoever_reads_the_register(self):
        exercise = self.finish(self.plan())
        query = {"entity_type": ["continuity_exercise"], "entity_id": [exercise["id"]]}
        status, history = self.call("GET", "/api/v1/audit-events", self.people["auditor"], query=query)
        self.assertEqual([event["action"] for event in reversed(history["events"])],
                         ["continuity.create", "continuity.complete"])
        with self.assertRaises(PermissionError_):
            self.call("GET", "/api/v1/audit-events", self.people["employee"], query=query)

    def test_an_unknown_exercise_is_refused(self):
        for path in ("/api/v1/continuity/exercises/not-a-real-id", "/api/v1/continuity/exercises/999999"):
            with self.assertRaises(NotFoundError):
                self.call("GET", path, self.owner)
        with self.assertRaises(ValidationError):
            self.call("POST", "/api/v1/continuity/exercises/x/document", self.owner, {})


class SeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner_store = AppStore(test_dsn())
        cls.owner_store.migrate()
        with cls.owner_store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Seeded') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.owner_store, org_id=cls.org)
        cls.store = AppStore(test_app_dsn())
        cls.admin = cls.store.actor_from_user_id(cls.org, "venkatesh")

    def exercises(self):
        return {item["kind"]: item for item in api.list_exercises(self.store, self.admin, self.org)}

    def test_the_seed_has_a_passed_tabletop_a_missed_rto_and_a_planned_restore_test(self):
        exercises = self.exercises()
        self.assertEqual(len(exercises), 3)
        self.assertTrue(all(item["origin"] == "sample" for item in exercises.values()))

        tabletop = exercises["incident_response_tabletop"]
        self.assertEqual((tabletop["status"], tabletop["outcome"]), ("completed", "passed"))
        self.assertEqual(tabletop["report_document"]["title"], "Incident response tabletop record")

        recovery = exercises["disaster_recovery_test"]
        self.assertEqual((recovery["status"], recovery["outcome"]), ("completed", "passed_with_findings"))
        self.assertEqual((recovery["met_rto"], recovery["met_rpo"]), (False, True))
        self.assertTrue(recovery["follow_up"] and recovery["findings"])
        self.assertEqual(recovery["follow_up_risk"]["scenario"], "Extended outage of a critical cloud region")

        restore = exercises["backup_restore_test"]
        self.assertEqual((restore["status"], restore["outcome"]), ("planned", None))

    def test_the_seed_coverage_is_derived_and_marked_sample_based(self):
        summary = api.coverage(self.store, self.admin, self.org)
        kinds = {item["kind"]: item for item in summary["kinds"]}
        self.assertEqual(kinds["incident_response_tabletop"]["state"], "current")
        self.assertEqual(kinds["disaster_recovery_test"]["state"], "due_soon")
        self.assertEqual(kinds["backup_restore_test"]["state"], "never_performed")
        self.assertIsNotNone(kinds["backup_restore_test"]["next_planned"])
        self.assertEqual(kinds["business_continuity_walkthrough"]["state"], "never_performed")
        self.assertTrue(kinds["incident_response_tabletop"]["sample_based"])

    def test_seeding_again_adds_nothing(self):
        from src.appstore import seed_continuity

        self.assertEqual(seed_continuity.seed(self.owner_store, self.org), {"continuity_exercises": 0})
        self.assertEqual(len(self.exercises()), 3)


class PurgeTests(unittest.TestCase):
    """Its own seeded workspace: purging would otherwise remove what SeedTests reads."""

    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner_store = AppStore(test_dsn())
        cls.owner_store.migrate()
        with cls.owner_store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Purged') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.owner_store, org_id=cls.org)
        cls.store = AppStore(test_app_dsn())
        cls.admin = cls.store.actor_from_user_id(cls.org, "venkatesh")

    def test_the_runtime_role_can_delete_a_sample_exercise(self):
        throwaway = api.create_exercise(self.store, self.admin, self.org, {
            "title": "Throwaway", "kind": "backup_restore_test", "scheduled_for": on(5), "origin": "sample"})
        with self.store.write(self.admin, "test.delete", "continuity_exercise", throwaway["id"], org_id=self.org) as connection:
            deleted = connection.execute("DELETE FROM continuity_exercises WHERE id = %s AND org_id = %s",
                                         (throwaway["id"], self.org))
        self.assertEqual(deleted.rowcount, 1)

    def test_purging_samples_removes_the_exercises_and_keeps_real_ones_and_the_audit_trail(self):
        sample_risk = next(item for item in risk_api.list_risks(self.store, self.admin, self.org)
                           if item["origin"] == "sample")
        mine = api.create_exercise(self.store, self.admin, self.org, {
            "title": "My own drill", "kind": "disaster_recovery_test", "scheduled_for": on(60)})
        mine = api.complete(self.store, self.admin, self.org, mine["id"], {
            "performed_at": on(-1), "outcome": "passed", "summary": "Worked."})
        mine = api.link_risk(self.store, self.admin, self.org, mine["id"], sample_risk["id"])
        self.assertEqual(mine["follow_up_risk"]["id"], sample_risk["id"])
        sample = next(item for item in api.list_exercises(self.store, self.admin, self.org) if item["origin"] == "sample")
        self.assertEqual(self.store.sample_counts(self.org)["continuity_exercises"], 3)

        # The command line purges as the database owner. (The runtime role cannot
        # finish a purge: it cannot read the constraint catalog that decides which
        # sample users are still referenced, whatever the register.)
        seeder.purge_samples(self.owner_store, org_id=self.org)

        remaining = api.list_exercises(self.store, self.admin, self.org)
        self.assertEqual([item["id"] for item in remaining], [mine["id"]])
        # The sample risk is gone; the real exercise keeps its result and loses only the link.
        self.assertEqual((remaining[0]["status"], remaining[0]["follow_up_risk"]), ("completed", None))
        self.assertEqual(self.store.sample_counts(self.org)["continuity_exercises"], 0)
        self.assertTrue(self.store.audit_events(self.org, "continuity_exercise", str(sample["id"])))


if __name__ == "__main__":
    unittest.main()
