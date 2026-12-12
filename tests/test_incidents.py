"""Incident register (workstream D): gates, approval, scoping, timings, RLS, audit.

Everything the application does runs as the non-superuser `nullexpert_app`
role, so row-level security and the append-only grants are really enforced.
The superuser store is used only to arrange state the application would never
produce (an incident reported a day and a half ago) and to read it back.
"""

import threading
import unittest
from datetime import datetime, timedelta, timezone

import psycopg.errors

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import incidents as api
from src.appstore import seed as seeder
from src.appstore import seed_incidents
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


def ago(**delta):
    return (datetime.now(timezone.utc) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ahead(**delta):
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


class IncidentTestCase(unittest.TestCase):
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
        cls.store = AppStore(test_app_dsn())
        admin = cls.store.actor_from_user_id(cls.org, "venkatesh")
        cls.auditor_id = admin_api.create_user(
            cls.store, admin, cls.org, {"name": "Incident Auditor", "email": "inc-auditor@example.test", "role": "auditor"}
        )["id"]

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org, "alex-kennedy")
        self.owner = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")
        self.other_employee = self.store.actor_from_user_id(self.org, "ben-aldridge")
        self.auditor = self.store.actor_from_user_id(self.org, self.auditor_id)

    # ------------------------------------------------------------------ helpers

    def report(self, actor=None, **fields):
        payload = {"title": "Laptop reported lost", "description": "Left on a train.", **fields}
        return api.report_incident(self.store, actor or self.employee, self.org, payload)

    def triage_fields(self, **fields):
        return {
            "severity": "medium", "classification": "security_event",
            "classification_rationale": "No data was accessed.", "owner_user_id": "priya-raman", **fields,
        }

    def triaged(self, actor=None, **fields):
        incident = self.report(**{k: v for k, v in fields.items() if k in ("detected_at",)})
        return api.triage(
            self.store, actor or self.owner, self.org, incident["id"],
            self.triage_fields(**{k: v for k, v in fields.items() if k != "detected_at"}),
        )

    def contained(self, **fields):
        incident = self.triaged(**fields)
        return api.contain(self.store, self.owner, self.org, incident["id"], {"containment_summary": "Wiped remotely."})

    def resolved(self, **fields):
        incident = self.contained(**fields)
        return api.resolve(
            self.store, self.owner, self.org, incident["id"],
            {"root_cause": "Device left unattended.", "resolution_summary": "Replaced and wiped."},
        )

    def arrange(self, incident_id, **columns):
        """Sets columns the application never would, as the table owner."""
        assignments = ", ".join("%s = %%s" % key for key in columns)
        with self.super.write(Actor.system(), "test.arrange", "incident", str(incident_id), org_id=self.org) as connection:
            connection.execute(
                "UPDATE incidents SET %s WHERE id = %%s" % assignments, list(columns.values()) + [incident_id]
            )

    def events(self, entity):
        return [event["action"] for event in reversed(self.store.audit_events(self.org, "incident", entity, limit=50))]


class ReportingTests(IncidentTestCase):
    def test_anyone_with_the_report_permission_may_report(self):
        for person in (self.employee, self.owner, self.approver, self.admin):
            incident = self.report(person)
            self.assertEqual(incident["status"], "reported")
        self.assertTrue(self.employee.can("incidents:report"))

    def test_an_auditor_cannot_report(self):
        with self.assertRaises(PermissionError_):
            self.report(self.auditor)

    def test_a_report_needs_a_title_and_a_description(self):
        with self.assertRaises(ValidationError) as caught:
            api.report_incident(self.store, self.employee, self.org, {"title": "  ", "description": "x"})
        self.assertEqual(caught.exception.detail["field"], "title")
        with self.assertRaises(ValidationError) as caught:
            api.report_incident(self.store, self.employee, self.org, {"title": "Lost laptop"})
        self.assertEqual(caught.exception.detail["field"], "description")

    def test_a_report_gets_the_next_reference_and_keeps_the_suggestion_apart_from_the_severity(self):
        before = api.list_incidents(self.store, self.admin, self.org)[0]["seq"]
        incident = self.report(suggested_severity="high", detected_at=ago(hours=3))
        self.assertEqual(incident["view"], "reporter")
        self.assertEqual(incident["reference"], api.reference(before + 1))
        full = api.get_incident(self.store, self.admin, self.org, incident["id"])
        self.assertEqual(full["suggested_severity"], "high")
        self.assertIsNone(full["severity"])
        self.assertEqual(full["reported_by"], self.employee.user_id)
        gap = abs((api.parse_stamp(full["detected_at"]) - api.parse_stamp(ago(hours=3))).total_seconds())
        self.assertLess(gap, 30)

    def test_a_report_defaults_the_detection_time_to_now(self):
        incident = self.report()
        full = api.get_incident(self.store, self.admin, self.org, incident["id"])
        self.assertEqual(full["detected_at"], full["reported_at"])

    def test_a_detection_time_in_the_future_is_refused(self):
        with self.assertRaises(ValidationError) as caught:
            self.report(detected_at=ahead(hours=2))
        self.assertEqual(caught.exception.detail["field"], "detected_at")
        self.assertIn("future", caught.exception.message)

    def test_a_clock_a_few_seconds_ahead_is_stored_as_now(self):
        incident = self.report(detected_at=ahead(seconds=20))
        full = api.get_incident(self.store, self.admin, self.org, incident["id"])
        self.assertLessEqual(full["detected_at"], full["reported_at"])

    def test_a_date_that_is_not_a_date_and_a_bad_severity_are_refused(self):
        with self.assertRaises(ValidationError):
            self.report(detected_at="yesterday afternoon")
        with self.assertRaises(ValidationError):
            self.report(suggested_severity="catastrophic")

    def test_offsets_in_a_submitted_time_are_converted_to_utc(self):
        incident = self.report(detected_at="2026-01-05T10:00:00+02:00")
        full = api.get_incident(self.store, self.admin, self.org, incident["id"])
        self.assertEqual(full["detected_at"], "2026-01-05T08:00:00Z")

    def test_a_report_is_audited_under_its_reference_with_the_new_id(self):
        incident = self.report()
        events = self.store.audit_events(self.org, "incident", incident["reference"])
        self.assertEqual([event["action"] for event in events], ["incident.report"])
        self.assertEqual(events[0]["actor_user_id"], self.employee.user_id)
        self.assertIn(str(incident["id"]), events[0]["detail"])

    def test_concurrent_reports_never_share_a_reference(self):
        references, errors = [], []

        def run(index):
            try:
                references.append(
                    self.report(self.employee, title="Concurrent report %d" % index)["reference"]
                )
            except Exception as error:  # noqa: BLE001 - the test reports whatever went wrong
                errors.append(error)

        threads = [threading.Thread(target=run, args=(index,)) for index in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(set(references)), 6)


class ScopingTests(IncidentTestCase):
    def test_a_report_only_role_sees_only_its_own_reports_in_a_reduced_view(self):
        mine = self.report(self.employee, title="Dana's report")
        theirs = self.report(self.other_employee, title="Ben's report")
        listed = api.list_incidents(self.store, self.employee, self.org)
        ids = {item["id"] for item in listed}
        self.assertIn(mine["id"], ids)
        self.assertNotIn(theirs["id"], ids)
        self.assertTrue(all(item["view"] == "reporter" for item in listed))
        self.assertEqual(api.view_for(self.employee), "reporter")
        sample = next(item for item in listed if item["id"] == mine["id"])
        for hidden in ("owner_user_id", "root_cause", "containment_summary", "can", "customer_impact", "severity"):
            self.assertNotIn(hidden, sample)
        self.assertEqual(sample["status"], "reported")

    def test_a_report_only_role_cannot_open_another_persons_incident(self):
        theirs = self.report(self.other_employee)
        with self.assertRaises(NotFoundError):
            api.get_incident(self.store, self.employee, self.org, theirs["id"])
        own = self.report(self.employee)
        self.assertEqual(api.get_incident(self.store, self.employee, self.org, own["id"])["view"], "reporter")

    def test_a_reporter_follows_the_status_but_never_reads_the_investigation(self):
        incident = self.triaged()
        seen = api.get_incident(self.store, self.employee, self.org, incident["id"])
        self.assertEqual(seen["status"], "triaged")
        self.assertNotIn("classification", seen)
        self.assertNotIn("updates", seen)

    def test_a_reader_sees_every_incident_in_full(self):
        mine = self.report(self.employee)
        listed = api.list_incidents(self.store, self.owner, self.org)
        self.assertIn(mine["id"], {item["id"] for item in listed})
        self.assertTrue(all(item["view"] == "full" for item in listed))
        self.assertEqual(api.view_for(self.owner), "full")

    def test_an_auditor_reads_everything_and_can_change_nothing(self):
        incident = self.report()
        full = api.get_incident(self.store, self.auditor, self.org, incident["id"])
        self.assertEqual(full["view"], "full")
        self.assertTrue(all(not action["allowed"] for action in full["can"].values()))
        self.assertIn("cannot change incidents", full["can"]["triage"]["reason"])
        with self.assertRaises(PermissionError_):
            api.triage(self.store, self.auditor, self.org, incident["id"], self.triage_fields())
        with self.assertRaises(PermissionError_):
            api.update_incident(self.store, self.auditor, self.org, incident["id"], {"title": "Renamed"})
        with self.assertRaises(PermissionError_):
            api.add_update(self.store, self.auditor, self.org, incident["id"], "A note")

    def test_a_report_only_role_cannot_run_the_register_summary_or_any_step(self):
        incident = self.report()
        with self.assertRaises(PermissionError_):
            api.summary(self.store, self.employee, self.org)
        with self.assertRaises(PermissionError_):
            api.triage(self.store, self.employee, self.org, incident["id"], self.triage_fields())
        with self.assertRaises(PermissionError_):
            api.update_incident(self.store, self.employee, self.org, incident["id"], {"title": "Renamed"})
        with self.assertRaises(PermissionError_):
            api.reopen(self.store, self.employee, self.org, incident["id"], {"reason": "No"})

    def test_a_role_with_neither_permission_reads_nothing(self):
        nobody = Actor(self.employee.user_id, "Nobody", "custom_probe", self.org, permissions=frozenset({"history:read"}))
        with self.assertRaises(PermissionError_):
            api.list_incidents(self.store, nobody, self.org)

    def test_routes_apply_the_same_scoping(self):
        router = build_router()

        def call(actor, method, path, body=None):
            handler, params = router.resolve(method, path)
            return handler(Request(method, path, params, {}, body or {}, actor, self.store, {"registered": [], "config": {}}))

        incident = self.report(self.other_employee)
        _status, payload = call(self.employee, "GET", "/api/v1/incidents")
        self.assertEqual(payload["view"], "reporter")
        self.assertNotIn(incident["id"], {item["id"] for item in payload["incidents"]})
        with self.assertRaises(NotFoundError):
            call(self.employee, "GET", "/api/v1/incidents/%d" % incident["id"])
        status, created = call(self.employee, "POST", "/api/v1/incidents", {
            "title": "Via the route", "description": "From the route table", "severity": "critical",
        })
        self.assertEqual(status, 201)
        self.assertEqual(created["incident"]["view"], "reporter")
        # Severity is not part of a report; it is a triage decision.
        full = api.get_incident(self.store, self.admin, self.org, created["incident"]["id"])
        self.assertIsNone(full["severity"])
        # `summary` is a literal route, never an incident id.
        _status, counts = call(self.owner, "GET", "/api/v1/incidents/summary")
        self.assertIn("open_by_severity", counts["summary"])
        with self.assertRaises(PermissionError_):
            call(self.employee, "GET", "/api/v1/incidents/summary")
        with self.assertRaises(ValidationError):
            call(self.owner, "GET", "/api/v1/incidents/not-a-number")


class TriageTests(IncidentTestCase):
    def test_triage_needs_severity_classification_rationale_and_owner(self):
        for missing, message in (
            ("severity", "severity"), ("classification", "security incident or a security event"),
            ("classification_rationale", "Explain"), ("owner_user_id", "owner"),
        ):
            incident = self.report()
            body = self.triage_fields()
            body.pop(missing)
            with self.assertRaises(ValidationError) as caught:
                api.triage(self.store, self.owner, self.org, incident["id"], body)
            self.assertEqual(caught.exception.detail["field"], missing)
            self.assertIn(message, caught.exception.message)
            self.assertEqual(api.get_incident(self.store, self.owner, self.org, incident["id"])["status"], "reported")

    def test_a_suggested_severity_does_not_stand_in_for_the_decision(self):
        incident = self.report(suggested_severity="high")
        body = self.triage_fields()
        body.pop("severity")
        with self.assertRaises(ValidationError):
            api.triage(self.store, self.owner, self.org, incident["id"], body)

    def test_triage_records_the_decision_and_the_time(self):
        incident = self.report(suggested_severity="low")
        done = api.triage(
            self.store, self.owner, self.org, incident["id"],
            self.triage_fields(severity="high", classification="security_incident", category="confidentiality"),
        )
        self.assertEqual(
            (done["status"], done["severity"], done["classification"], done["category"], done["owner_name"]),
            ("triaged", "high", "security_incident", "confidentiality", "Priya Raman"),
        )
        self.assertIsNotNone(done["triaged_at"])
        self.assertEqual(done["hours_to_triage"], 0.0)
        self.assertFalse(done["triage_overdue"])

    def test_the_owner_must_be_an_active_person_in_the_workspace(self):
        incident = self.report()
        with self.assertRaises(ValidationError):
            api.triage(self.store, self.owner, self.org, incident["id"], self.triage_fields(owner_user_id="nobody"))

    def test_values_saved_by_an_edit_stand_in_for_an_omitted_field(self):
        incident = self.report()
        api.update_incident(self.store, self.owner, self.org, incident["id"], self.triage_fields())
        done = api.triage(self.store, self.owner, self.org, incident["id"], {})
        self.assertEqual(done["status"], "triaged")

    def test_only_a_reported_incident_can_be_triaged(self):
        incident = self.triaged()
        with self.assertRaises(ConflictError):
            api.triage(self.store, self.owner, self.org, incident["id"], self.triage_fields())
        self.assertFalse(incident["can"]["triage"]["allowed"])


class LifecycleTests(IncidentTestCase):
    def test_the_steps_run_in_order_and_each_refuses_the_wrong_state(self):
        incident = self.report()
        for step, body in (
            (api.contain, {"containment_summary": "x"}),
            (api.resolve, {"root_cause": "x", "resolution_summary": "x"}),
        ):
            with self.assertRaises(ConflictError):
                step(self.store, self.owner, self.org, incident["id"], body)
        with self.assertRaises(ConflictError):
            api.close(self.store, self.owner, self.org, incident["id"])
        with self.assertRaises(ConflictError):
            api.reopen(self.store, self.owner, self.org, incident["id"], {"reason": "Too soon"})
        shown = api.get_incident(self.store, self.owner, self.org, incident["id"])
        self.assertEqual(shown["can"]["contain"]["reason"], "Triage the incident before containing it")
        self.assertEqual(shown["can"]["resolve"]["reason"], "Contain the incident before resolving it")
        self.assertEqual(shown["can"]["close"]["reason"], "Only a resolved incident can be closed")

    def test_containing_needs_a_summary(self):
        incident = self.triaged()
        with self.assertRaises(ValidationError) as caught:
            api.contain(self.store, self.owner, self.org, incident["id"], {"containment_summary": "   "})
        self.assertEqual(caught.exception.detail["field"], "containment_summary")
        done = api.contain(self.store, self.owner, self.org, incident["id"], {"containment_summary": "Blocked."})
        self.assertEqual(done["status"], "contained")
        self.assertIsNotNone(done["hours_to_contain"])

    def test_resolving_needs_a_root_cause_and_a_resolution(self):
        incident = self.contained()
        with self.assertRaises(ValidationError) as caught:
            api.resolve(self.store, self.owner, self.org, incident["id"], {"resolution_summary": "Fixed"})
        self.assertEqual(caught.exception.detail["field"], "root_cause")
        with self.assertRaises(ValidationError) as caught:
            api.resolve(self.store, self.owner, self.org, incident["id"], {"root_cause": "Human error"})
        self.assertEqual(caught.exception.detail["field"], "resolution_summary")
        done = api.resolve(
            self.store, self.owner, self.org, incident["id"],
            {"root_cause": "Human error", "resolution_summary": "Fixed"},
        )
        self.assertEqual(done["status"], "resolved")

    def test_containment_cannot_precede_detection_or_lie_in_the_future(self):
        incident = self.triaged(detected_at=ago(hours=10))
        with self.assertRaises(ValidationError) as before:
            api.contain(self.store, self.owner, self.org, incident["id"], {
                "containment_summary": "x", "contained_at": ago(hours=11),
            })
        self.assertIn("before the incident was detected", before.exception.message)
        with self.assertRaises(ValidationError) as later:
            api.contain(self.store, self.owner, self.org, incident["id"], {
                "containment_summary": "x", "contained_at": ahead(hours=3),
            })
        self.assertIn("future", later.exception.message)
        done = api.contain(self.store, self.owner, self.org, incident["id"], {
            "containment_summary": "x", "contained_at": ago(hours=8),
        })
        self.assertEqual(done["status"], "contained")

    def test_resolution_cannot_precede_detection_containment_or_lie_in_the_future(self):
        incident = self.triaged(detected_at=ago(hours=10))
        api.contain(self.store, self.owner, self.org, incident["id"], {
            "containment_summary": "x", "contained_at": ago(hours=7),
        })
        body = {"root_cause": "Cause", "resolution_summary": "Fix"}
        with self.assertRaises(ValidationError):
            api.resolve(self.store, self.owner, self.org, incident["id"], {**body, "resolved_at": ago(hours=9)})
        with self.assertRaises(ValidationError):
            api.resolve(self.store, self.owner, self.org, incident["id"], {**body, "resolved_at": ahead(hours=1)})
        done = api.resolve(self.store, self.owner, self.org, incident["id"], {**body, "resolved_at": ago(hours=5)})
        self.assertEqual(done["hours_to_contain"], 3.0)
        self.assertEqual(done["hours_to_resolve"], 5.0)

    def test_a_security_incident_cannot_close_without_its_review(self):
        incident = self.resolved(classification="security_incident", severity="medium")
        self.assertEqual(incident["close_gaps"], ["Write the post-incident review"])
        self.assertFalse(incident["can"]["close"]["allowed"])
        self.assertEqual(incident["can"]["close"]["reason"], "Write the post-incident review")
        with self.assertRaises(ConflictError) as caught:
            api.close(self.store, self.owner, self.org, incident["id"])
        self.assertEqual(caught.exception.detail["gaps"], ["Write the post-incident review"])
        written = api.update_incident(self.store, self.owner, self.org, incident["id"], {
            "post_incident_review": "Lessons: lock screens sooner.",
        })
        self.assertIsNotNone(written["post_incident_review_at"])
        closed = api.close(self.store, self.owner, self.org, incident["id"])
        self.assertEqual((closed["status"], closed["closed_by"]), ("closed", self.owner.user_id))
        self.assertIsNotNone(closed["closed_at"])

    def test_a_security_event_closes_without_a_review(self):
        incident = self.resolved(classification="security_event", severity="low")
        self.assertEqual(incident["close_gaps"], [])
        self.assertEqual(api.close(self.store, self.owner, self.org, incident["id"])["status"], "closed")

    def test_every_notification_marked_required_needs_its_date_before_closing(self):
        incident = self.resolved(classification="security_event", severity="medium", detected_at=ago(hours=6))
        api.update_incident(self.store, self.owner, self.org, incident["id"], {
            "customer_notification_required": True, "regulators_notification_required": True,
        })
        with self.assertRaises(ConflictError) as caught:
            api.close(self.store, self.owner, self.org, incident["id"])
        self.assertEqual(
            caught.exception.detail["gaps"],
            ["Record when customers were notified", "Record when regulators were notified"],
        )
        api.update_incident(self.store, self.owner, self.org, incident["id"], {"customers_notified_at": ago(hours=1)})
        with self.assertRaises(ConflictError) as caught:
            api.close(self.store, self.owner, self.org, incident["id"])
        self.assertEqual(caught.exception.detail["gaps"], ["Record when regulators were notified"])
        shown = api.get_incident(self.store, self.owner, self.org, incident["id"])
        checklist = {item["id"]: item for item in shown["closure_checklist"]}
        self.assertTrue(checklist["customers"]["done"] and checklist["customers"]["required"])
        self.assertFalse(checklist["regulators"]["done"])
        self.assertFalse(checklist["review"]["required"])
        api.update_incident(self.store, self.owner, self.org, incident["id"], {"regulators_notified_at": ago(minutes=30)})
        self.assertEqual(api.close(self.store, self.owner, self.org, incident["id"])["status"], "closed")

    def test_a_notification_that_is_not_required_does_not_block_closing(self):
        incident = self.resolved(classification="security_event", severity="low")
        self.assertEqual(api.close(self.store, self.owner, self.org, incident["id"])["status"], "closed")


class ApprovalTests(IncidentTestCase):
    def closable(self, severity):
        incident = self.resolved(classification="security_event", severity=severity)
        self.assertEqual(incident["close_gaps"], [])
        return incident

    def test_closing_a_high_or_critical_incident_needs_the_approve_permission(self):
        for severity in ("critical", "high"):
            incident = self.closable(severity)
            self.assertTrue(incident["approval_required_to_close"])
            self.assertFalse(incident["can"]["close"]["allowed"])
            self.assertIn("approver or admin", incident["can"]["close"]["reason"])
            with self.assertRaises(PermissionError_) as caught:
                api.close(self.store, self.owner, self.org, incident["id"])
            self.assertEqual(caught.exception.detail["permission"], "incidents:approve")
            self.assertEqual(api.get_incident(self.store, self.owner, self.org, incident["id"])["status"], "resolved")
            as_approver = api.get_incident(self.store, self.approver, self.org, incident["id"])
            self.assertTrue(as_approver["can"]["close"]["allowed"])
            self.assertEqual(api.close(self.store, self.approver, self.org, incident["id"])["status"], "closed")

    def test_an_admin_may_close_a_critical_incident(self):
        incident = self.closable("critical")
        self.assertEqual(api.close(self.store, self.admin, self.org, incident["id"])["status"], "closed")

    def test_a_medium_or_low_incident_closes_with_write_alone(self):
        for severity in ("medium", "low"):
            incident = self.closable(severity)
            self.assertFalse(incident["approval_required_to_close"])
            self.assertEqual(api.close(self.store, self.owner, self.org, incident["id"])["status"], "closed")

    def test_raising_the_severity_of_a_resolved_incident_brings_the_approval_rule_with_it(self):
        incident = self.closable("low")
        raised = api.update_incident(self.store, self.owner, self.org, incident["id"], {"severity": "high"})
        self.assertTrue(raised["approval_required_to_close"])
        with self.assertRaises(PermissionError_):
            api.close(self.store, self.owner, self.org, incident["id"])


class ReopenAndEditTests(IncidentTestCase):
    def test_reopen_needs_a_reason_and_returns_the_incident_to_triaged(self):
        incident = self.resolved()
        with self.assertRaises(ValidationError) as caught:
            api.reopen(self.store, self.owner, self.org, incident["id"], {"reason": "  "})
        self.assertEqual(caught.exception.detail["field"], "reason")
        reopened = api.reopen(self.store, self.owner, self.org, incident["id"], {"reason": "The wipe did not complete."})
        self.assertEqual(reopened["status"], "triaged")
        for cleared in ("contained_at", "resolved_at", "closed_at", "closed_by"):
            self.assertIsNone(reopened[cleared])
        self.assertEqual(reopened["containment_summary"], "Wiped remotely.")
        note = reopened["updates"][-1]
        self.assertEqual((note["kind"], note["note"]), ("reopened", "The wipe did not complete."))
        self.assertEqual(note["author_name"], "Priya Raman")
        self.assertEqual(reopened["can"]["contain"]["allowed"], True)

    def test_a_closed_incident_can_be_reopened_and_taken_through_again(self):
        incident = self.resolved(classification="security_event", severity="low")
        api.close(self.store, self.owner, self.org, incident["id"])
        reopened = api.reopen(self.store, self.owner, self.org, incident["id"], {"reason": "Found a second device."})
        self.assertEqual(reopened["status"], "triaged")
        again = api.contain(self.store, self.owner, self.org, incident["id"], {"containment_summary": "Both wiped."})
        self.assertEqual(again["status"], "contained")
        events = self.events(incident["reference"])
        self.assertIn("incident.reopen", events)
        self.assertEqual(events[-1], "incident.contain")

    def test_a_closed_incident_is_closed_to_edits_until_reopened(self):
        incident = self.resolved(classification="security_event", severity="low")
        api.close(self.store, self.owner, self.org, incident["id"])
        with self.assertRaises(ConflictError):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"title": "Renamed"})
        shown = api.get_incident(self.store, self.owner, self.org, incident["id"])
        self.assertFalse(shown["can"]["edit"]["allowed"])
        self.assertTrue(shown["can"]["reopen"]["allowed"])

    def test_an_edit_cannot_undo_a_gate_the_incident_already_passed(self):
        incident = self.resolved()
        for field in ("owner_user_id", "severity", "classification", "classification_rationale",
                      "containment_summary", "root_cause", "resolution_summary"):
            with self.assertRaises(ValidationError, msg=field) as caught:
                api.update_incident(self.store, self.owner, self.org, incident["id"], {field: ""})
            self.assertEqual(caught.exception.detail["field"], field)

    def test_a_reported_incident_may_still_be_edited_freely(self):
        incident = self.report()
        edited = api.update_incident(self.store, self.owner, self.org, incident["id"], {
            "severity": "high", "classification": "security_incident", "owner_user_id": "priya-raman",
            "title": "Laptop lost on the train", "category": "confidentiality", "significant": True,
            "affected_systems": "Finance laptop", "customer_impact": "None known.",
        })
        self.assertEqual((edited["status"], edited["severity"], edited["category"]), ("reported", "high", "confidentiality"))
        self.assertTrue(edited["significant"])
        cleared = api.update_incident(self.store, self.owner, self.org, incident["id"], {"severity": None, "owner_user_id": None})
        self.assertIsNone(cleared["severity"])
        self.assertIsNone(cleared["owner_user_id"])

    def test_edit_validates_every_field(self):
        incident = self.report()
        bad = (
            {"title": ""}, {"title": "x" * 201}, {"description": ""}, {"category": "weather"}, {"severity": "urgent"},
            {"classification": "oops"}, {"owner_user_id": "nobody"}, {"significant": "yes"},
            {"customer_notification_required": 1}, {"detected_at": "someday"}, {"detected_at": ahead(days=1)},
            {"customers_notified_at": ahead(hours=3)}, {"related_vendor_id": "no-such-vendor"},
            {"root_cause": "y" * 4001},
        )
        for patch in bad:
            with self.assertRaises(ValidationError, msg=str(patch)):
                api.update_incident(self.store, self.owner, self.org, incident["id"], patch)
        with self.assertRaises(ValidationError):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"status": "closed"})

    def test_notification_and_review_times_cannot_precede_detection(self):
        incident = self.report(detected_at=ago(hours=5))
        with self.assertRaises(ValidationError):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"customers_notified_at": ago(hours=6)})
        with self.assertRaises(ValidationError):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"post_incident_review_at": ago(hours=9)})

    def test_detection_cannot_move_after_containment_or_after_the_report(self):
        incident = self.contained(detected_at=ago(hours=6))
        self.arrange(incident["id"], contained_at=ago(hours=3))
        with self.assertRaises(ValidationError):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"detected_at": ago(hours=1)})
        later = self.report()
        self.arrange(later["id"], reported_at=ago(hours=2))
        with self.assertRaises(ValidationError):
            api.update_incident(self.store, self.owner, self.org, later["id"], {"detected_at": ago(hours=1)})

    def test_the_review_date_follows_the_review_text(self):
        incident = self.report()
        written = api.update_incident(self.store, self.owner, self.org, incident["id"], {"post_incident_review": "Learned."})
        self.assertIsNotNone(written["post_incident_review_at"])
        cleared = api.update_incident(self.store, self.owner, self.org, incident["id"], {"post_incident_review": ""})
        self.assertIsNone(cleared["post_incident_review_at"])

    def test_a_related_vendor_must_belong_to_this_workspace(self):
        with self.super.read(org_id=self.org) as connection:
            vendor = connection.execute("SELECT id, name FROM vendors WHERE org_id = %s LIMIT 1", (self.org,)).fetchone()
        incident = self.report()
        linked = api.update_incident(self.store, self.owner, self.org, incident["id"], {"related_vendor_id": vendor["id"]})
        self.assertEqual(linked["related_vendor_name"], vendor["name"])
        other_vendor = "other-org-vendor"
        with self.super.write(Actor.system(), "test.vendor", "vendor", other_vendor, org_id=self.other_org) as connection:
            connection.execute(
                "INSERT INTO vendors (id, org_id, name, created_at, updated_at) VALUES (%s, %s, 'Elsewhere', 'x', 'x')",
                (other_vendor, self.other_org),
            )
        with self.assertRaises(ValidationError):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"related_vendor_id": other_vendor})

    def test_an_edit_that_changes_nothing_supported_is_refused(self):
        incident = self.report()
        with self.assertRaises(ValidationError):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"reported_by": "venkatesh"})


class TimelineTests(IncidentTestCase):
    def test_notes_are_added_in_order_with_their_author(self):
        incident = self.report()
        api.add_update(self.store, self.owner, self.org, incident["id"], "First look: logs requested.")
        shown = api.add_update(self.store, self.admin, self.org, incident["id"], "Escalated to the CISO.")
        self.assertEqual([(n["author_name"], n["note"]) for n in shown["updates"]], [
            ("Priya Raman", "First look: logs requested."), ("Venkatesh C", "Escalated to the CISO."),
        ])
        self.assertEqual(shown["update_count"], 2)
        self.assertTrue(all(n["kind"] == "note" for n in shown["updates"]))

    def test_a_note_cannot_be_empty_or_overlong(self):
        incident = self.report()
        for note in ("  ", None, "n" * 4001):
            with self.assertRaises(ValidationError):
                api.add_update(self.store, self.owner, self.org, incident["id"], note)

    def test_a_note_can_follow_a_closed_incident(self):
        incident = self.resolved(classification="security_event", severity="low")
        api.close(self.store, self.owner, self.org, incident["id"])
        shown = api.add_update(self.store, self.owner, self.org, incident["id"], "Follow-up: device returned.")
        self.assertEqual(shown["status"], "closed")
        self.assertEqual(shown["update_count"], 1)

    def test_updates_are_append_only_for_the_runtime_role(self):
        incident = self.report()
        api.add_update(self.store, self.owner, self.org, incident["id"], "Keep me.")
        for statement, params in (
            ("UPDATE incident_updates SET note = 'changed' WHERE org_id = %s", (self.org,)),
            ("DELETE FROM incident_updates WHERE org_id = %s", (self.org,)),
            ("TRUNCATE incident_updates", ()),
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege, msg=statement):
                with self.store.read(org_id=self.org) as connection:
                    connection.execute(statement, params)
        self.assertEqual(api.get_incident(self.store, self.owner, self.org, incident["id"])["update_count"], 1)

    def test_every_step_leaves_an_audit_event_under_the_reference(self):
        incident = self.report()
        api.triage(self.store, self.owner, self.org, incident["id"], self.triage_fields())
        api.add_update(self.store, self.owner, self.org, incident["id"], "A note")
        api.update_incident(self.store, self.owner, self.org, incident["id"], {"significant": True})
        api.contain(self.store, self.owner, self.org, incident["id"], {"containment_summary": "Done"})
        api.resolve(self.store, self.owner, self.org, incident["id"], {"root_cause": "A", "resolution_summary": "B"})
        api.reopen(self.store, self.owner, self.org, incident["id"], {"reason": "Not done"})
        self.assertEqual(self.events(incident["reference"]), [
            "incident.report", "incident.triage", "incident.note", "incident.update",
            "incident.contain", "incident.resolve", "incident.reopen",
        ])
        triage_event = self.store.audit_events(self.org, "incident", incident["reference"])[-2]
        self.assertEqual(triage_event["actor_user_id"], self.owner.user_id)

    def test_a_refused_step_leaves_no_audit_event(self):
        incident = self.report()
        with self.assertRaises(ValidationError):
            api.triage(self.store, self.owner, self.org, incident["id"], {})
        self.assertEqual(self.events(incident["reference"]), ["incident.report"])

    def test_the_history_resource_maps_the_incident_entity_to_its_register(self):
        from src.api.features import incidents as feature

        self.assertEqual(feature.HISTORY_RESOURCE, {"incident": "incidents"})


class DerivedTests(IncidentTestCase):
    def test_hours_to_triage_contain_and_resolve_are_derived_from_the_timestamps(self):
        incident = self.report(detected_at=ago(hours=20))
        self.arrange(incident["id"], reported_at=ago(hours=18))
        triaged = api.triage(self.store, self.owner, self.org, incident["id"], self.triage_fields())
        self.assertEqual(triaged["hours_to_triage"], 18.0)
        self.assertTrue(triaged["triaged_late"] is False)
        contained = api.contain(self.store, self.owner, self.org, incident["id"], {
            "containment_summary": "x", "contained_at": ago(hours=16, minutes=30),
        })
        self.assertEqual(contained["hours_to_contain"], 3.5)
        resolved = api.resolve(self.store, self.owner, self.org, incident["id"], {
            "root_cause": "x", "resolution_summary": "y", "resolved_at": ago(hours=12),
        })
        self.assertEqual(resolved["hours_to_resolve"], 8.0)
        self.assertIsNone(resolved["open_age_hours"])
        self.assertFalse(resolved["is_open"])

    def test_triage_is_late_when_it_took_longer_than_the_target(self):
        incident = self.report()
        self.arrange(incident["id"], reported_at=ago(hours=30), detected_at=ago(hours=31))
        triaged = api.triage(self.store, self.owner, self.org, incident["id"], self.triage_fields())
        self.assertGreater(triaged["hours_to_triage"], 24)
        self.assertTrue(triaged["triaged_late"])

    def test_triage_is_overdue_24_hours_after_the_report_and_not_before(self):
        fresh = self.report()
        self.assertFalse(api.get_incident(self.store, self.owner, self.org, fresh["id"])["triage_overdue"])
        borderline = self.report()
        self.arrange(borderline["id"], reported_at=ago(hours=23, minutes=30), detected_at=ago(hours=24))
        self.assertFalse(api.get_incident(self.store, self.owner, self.org, borderline["id"])["triage_overdue"])
        late = self.report()
        self.arrange(late["id"], reported_at=ago(hours=25), detected_at=ago(hours=26))
        shown = api.get_incident(self.store, self.owner, self.org, late["id"])
        self.assertTrue(shown["triage_overdue"])
        self.assertEqual(shown["open_age_hours"], 26.0)
        triaged = api.triage(self.store, self.owner, self.org, late["id"], self.triage_fields())
        self.assertFalse(triaged["triage_overdue"])

    def test_open_age_runs_from_detection_while_the_incident_is_open(self):
        incident = self.triaged(detected_at=ago(hours=5))
        self.assertEqual(incident["open_age_hours"], 5.0)
        self.assertTrue(incident["is_open"])

    def test_nothing_derived_is_stored(self):
        with self.super.read(org_id=self.org) as connection:
            columns = {row["column_name"] for row in connection.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'incidents'"
            ).fetchall()}
        for derived in ("reference", "hours_to_triage", "hours_to_contain", "hours_to_resolve", "open_age_hours",
                        "triage_overdue", "is_open", "update_count"):
            self.assertNotIn(derived, columns)

    def test_the_summary_counts_come_from_the_records(self):
        # A clean workspace so the counts are exact.
        with self.super.read(org_id=None) as connection:
            org = str(connection.execute("INSERT INTO org (name) VALUES ('Counting') RETURNING id").fetchone()["id"])
            connection.commit()
        with self.super.write(Actor.system(), "test.users", "user", "x", org_id=org) as connection:
            for user_id, role in (("rep", "employee"), ("own", "owner"), ("adm", "admin")):
                connection.execute(
                    "INSERT INTO users (id, org_id, name, email, role, created_at) VALUES (%s, %s, %s, %s, %s, 'x')",
                    (user_id, org, user_id.upper(), user_id + "@counting.test", role),
                )
        reporter, owner, admin = (self.store.actor_from_user_id(org, key) for key in ("rep", "own", "adm"))
        empty = api.summary(self.store, owner, org)
        self.assertEqual((empty["total"], empty["open"], empty["mean_hours_to_contain"]), (0, 0, None))

        def make(severity=None, upto="reported", detected_ago=None, contained_ago=None):
            incident = api.report_incident(self.store, reporter, org, {
                "title": "Incident", "description": "Details", "detected_at": detected_ago or ago(hours=10),
            })
            if upto == "reported":
                return incident
            api.triage(self.store, owner, org, incident["id"], {
                "severity": severity, "classification": "security_event", "classification_rationale": "Why",
                "owner_user_id": "own",
            })
            if upto == "triaged":
                return incident
            api.contain(self.store, owner, org, incident["id"], {
                "containment_summary": "Done", **({"contained_at": contained_ago} if contained_ago else {}),
            })
            if upto == "contained":
                return incident
            api.resolve(self.store, owner, org, incident["id"], {"root_cause": "A", "resolution_summary": "B"})
            return incident

        make()                                                       # awaiting triage
        make(upto="triaged", severity="critical")
        make(upto="triaged", severity="high")
        make(upto="triaged", severity="medium")
        make(upto="contained", severity="high", detected_ago=ago(hours=10), contained_ago=ago(hours=6))   # 4h
        make(upto="resolved", severity="low", detected_ago=ago(hours=10), contained_ago=ago(hours=8))     # 2h
        old = make(upto="contained", severity="low", detected_ago=ago(days=120), contained_ago=ago(days=119))
        # Another incident that is awaiting triage but only just reported.
        stale = make()
        with self.super.write(Actor.system(), "test.arrange", "incident", "x", org_id=org) as connection:
            connection.execute("UPDATE incidents SET reported_at = %s WHERE id = %s", (ago(hours=30), stale["id"]))
        counts = api.summary(self.store, admin, org)
        self.assertEqual(counts["total"], 8)
        self.assertEqual(counts["open"], 7)          # everything but the resolved one
        self.assertEqual(counts["awaiting_closure"], 1)
        self.assertEqual(counts["awaiting_triage"], 2)
        self.assertEqual(counts["triage_overdue"], 1)
        self.assertEqual(counts["open_unrated"], 2)  # the two awaiting triage
        self.assertEqual(counts["open_by_severity"], {"critical": 1, "high": 2, "medium": 1, "low": 1})
        self.assertEqual(counts["critical_high_open"], 3)
        # Mean time to contain over the last 90 days: 4h and 2h count, the 120 day old one does not.
        self.assertEqual(counts["contained_in_window"], 2)
        self.assertEqual(counts["mean_hours_to_contain"], 3.0)
        self.assertFalse(counts["includes_sample"])
        self.assertIsNotNone(old)

    def test_the_summary_needs_read_access(self):
        self.assertIn("open", api.summary(self.store, self.auditor, self.org))

    def test_significant_incidents_feed_the_system_description(self):
        incident = self.report(title="Significant outage")
        api.update_incident(self.store, self.owner, self.org, incident["id"], {"significant": True})
        found = {item["reference"]: item for item in api.significant_incidents(self.store, self.org)}
        self.assertIn(incident["reference"], found)
        self.assertEqual(found[incident["reference"]]["title"], "Significant outage")
        others = {item["id"] for item in api.significant_incidents(self.store, self.other_org)}
        self.assertNotIn(incident["id"], others)


class IsolationTests(IncidentTestCase):
    def setUp(self):
        super().setUp()
        with self.super.write(Actor.system(), "test.users", "user", "x", org_id=self.other_org) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, created_at) "
                "VALUES ('rival', %s, 'Rival', 'rival@other.test', 'admin', 'x') ON CONFLICT DO NOTHING",
                (self.other_org,),
            )
        self.rival = self.store.actor_from_user_id(self.other_org, "rival")

    def test_another_workspace_cannot_see_open_or_change_this_ones_incidents(self):
        incident = self.report()
        theirs = api.report_incident(
            self.store, self.rival, self.other_org, {"title": "Their incident", "description": "Details"}
        )
        self.assertEqual(theirs["reference"], "INC-0001")  # references are per workspace
        titles = {item["title"] for item in api.list_incidents(self.store, self.rival, self.other_org)}
        self.assertEqual(titles, {"Their incident"})
        with self.assertRaises(NotFoundError):
            api.get_incident(self.store, self.rival, self.other_org, incident["id"])
        with self.assertRaises(NotFoundError):
            api.triage(self.store, self.rival, self.other_org, incident["id"], self.triage_fields(owner_user_id="rival"))
        with self.assertRaises(NotFoundError):
            api.add_update(self.store, self.rival, self.other_org, incident["id"], "Not yours")
        self.assertEqual(api.get_incident(self.store, self.admin, self.org, incident["id"])["status"], "reported")

    def test_row_level_security_hides_rows_even_without_the_org_filter(self):
        self.report()
        for table in ("incidents", "incident_updates"):
            with self.store.read(org_id=self.other_org) as connection:
                leaked = connection.execute("SELECT COUNT(*) AS n FROM %s WHERE org_id = %%s" % table, (self.org,)).fetchone()["n"]
                everything = connection.execute("SELECT COUNT(*) AS n FROM %s" % table).fetchone()["n"]
            self.assertEqual(leaked, 0, table)
            with self.super.read(org_id=self.other_org) as connection:
                mine = connection.execute(
                    "SELECT COUNT(*) AS n FROM %s WHERE org_id = %%s" % table, (self.other_org,)
                ).fetchone()["n"]
            self.assertEqual(everything, mine, table)

    def test_a_row_cannot_be_written_into_another_workspace(self):
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.store.write(Actor.system(), "test.rls", "incident", "x", org_id=self.other_org) as connection:
                connection.execute(
                    "INSERT INTO incidents (org_id, seq, title, status, detected_at, reported_at, reported_by, "
                    "created_at, updated_at) VALUES (%s, 99, 'Smuggled', 'reported', 'x', 'x', 'rival', 'x', 'x')",
                    (self.org,),
                )

    def test_the_runtime_role_holds_no_privilege_beyond_the_catalog(self):
        with self.super.read(org_id=None) as connection:
            granted = {(row["table_name"], row["privilege_type"]) for row in connection.execute(
                "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'nullexpert_app' AND table_name IN ('incidents', 'incident_updates')"
            ).fetchall()}
        self.assertEqual(granted, {
            ("incidents", "SELECT"), ("incidents", "INSERT"), ("incidents", "UPDATE"), ("incidents", "DELETE"),
            ("incident_updates", "SELECT"), ("incident_updates", "INSERT"),
        })


class SeedTests(IncidentTestCase):
    def test_the_sample_incidents_cover_the_lifecycle_and_are_badged_as_samples(self):
        sample = {item["title"]: item for item in api.list_incidents(self.store, self.admin, self.org)
                  if item["origin"] == "sample"}
        self.assertEqual(len(sample), 4)
        by_status = {item["status"]: item for item in sample.values()}
        self.assertEqual(set(by_status), {"closed", "resolved", "triaged", "reported"})
        closed = by_status["closed"]
        self.assertEqual((closed["classification"], closed["severity"]), ("security_incident", "high"))
        self.assertTrue(closed["post_incident_review"])
        self.assertEqual(closed["closed_by"], "alex-kennedy")
        resolved = by_status["resolved"]
        self.assertTrue(resolved["significant"])
        self.assertEqual(resolved["category"], "availability")
        self.assertEqual(resolved["close_gaps"], ["Write the post-incident review"])
        self.assertEqual(by_status["triaged"]["classification"], "security_event")
        reported = by_status["reported"]
        self.assertTrue(reported["triage_overdue"])
        self.assertEqual(reported["reported_by"], "dana-reed")
        self.assertGreaterEqual(sum(item["update_count"] for item in sample.values()), 5)

    def test_every_sample_follows_the_modules_own_rules(self):
        for item in api.list_incidents(self.store, self.admin, self.org):
            if item["origin"] != "sample":
                continue
            stamps = [item[key] for key in ("detected_at", "contained_at", "resolved_at", "closed_at") if item[key]]
            self.assertEqual(stamps, sorted(stamps), item["title"])
            self.assertLessEqual(item["detected_at"], item["reported_at"])
            self.assertLessEqual(item["reported_at"], datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
            if item["status"] != "reported":
                for key in ("severity", "classification", "classification_rationale", "owner_user_id"):
                    self.assertTrue(item[key], (item["title"], key))

    def test_seeding_twice_adds_nothing(self):
        again = seed_incidents.seed(self.super, self.org)
        self.assertEqual(again, {"incidents": 0, "incident_updates": 0})

    def test_sample_counts_include_incidents(self):
        self.assertGreaterEqual(self.store.sample_counts(self.org)["incidents"], 4)


class PurgeTests(unittest.TestCase):
    """Sample users have fixed global ids, so a purge runs in a database of its own."""

    def test_purging_samples_removes_them_and_their_notes_but_keeps_real_incidents(self):
        migrated_database(test_dsn())
        super_store = AppStore(test_dsn())
        super_store.migrate()
        with super_store.read(org_id=None) as connection:
            org = str(connection.execute("INSERT INTO org (name) VALUES ('Purge') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(super_store, org_id=org)
        store = AppStore(test_app_dsn())
        reporter = store.actor_from_user_id(org, "dana-reed")
        real = api.report_incident(store, reporter, org, {"title": "A real one", "description": "Details"})
        with store.read(org_id=org) as connection:
            before = connection.execute("SELECT COUNT(*) AS n FROM incident_updates").fetchone()["n"]
        self.assertGreater(before, 0)
        seeder.purge_samples(super_store, org_id=org)
        with store.read(org_id=org) as connection:
            rows = connection.execute("SELECT id, origin FROM incidents").fetchall()
            notes = connection.execute("SELECT COUNT(*) AS n FROM incident_updates").fetchone()["n"]
        self.assertEqual([(row["id"], row["origin"]) for row in rows], [(real["id"], "user")])
        self.assertEqual(notes, 0)


class SchemaTests(IncidentTestCase):
    def test_the_database_refuses_an_incident_that_skips_the_vocabulary(self):
        for column, value in (("status", "escalated"), ("severity", "urgent"), ("category", "weather"),
                              ("classification", "mishap")):
            with self.assertRaises(psycopg.errors.CheckViolation, msg=column):
                with self.super.write(Actor.system(), "test.schema", "incident", "x", org_id=self.org) as connection:
                    connection.execute(
                        "INSERT INTO incidents (org_id, seq, title, %s, detected_at, reported_at, reported_by, "
                        "created_at, updated_at) VALUES (%%s, 9999, 'T', %%s, 'x', 'x', 'venkatesh', 'x', 'x')" % column,
                        (self.org, value),
                    )

    def test_a_reference_is_never_reused_within_a_workspace(self):
        first = self.report()
        with self.assertRaises(psycopg.errors.UniqueViolation):
            with self.super.write(Actor.system(), "test.schema", "incident", "x", org_id=self.org) as connection:
                connection.execute(
                    "INSERT INTO incidents (org_id, seq, title, detected_at, reported_at, reported_by, created_at, "
                    "updated_at) VALUES (%s, %s, 'Dup', 'x', 'x', 'venkatesh', 'x', 'x')",
                    (self.org, first["seq"]),
                )


if __name__ == "__main__":
    unittest.main()


class ApprovalBypassTests(IncidentTestCase):
    def triaged_high(self, **fields):
        return self.triaged(classification="security_incident", severity="critical", **fields)

    def test_a_writer_cannot_lower_the_severity_of_a_triaged_incident(self):
        incident = self.triaged_high()
        with self.assertRaises(PermissionError_) as caught:
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"severity": "low"})
        self.assertEqual(caught.exception.detail["permission"], "incidents:approve")
        self.assertEqual(api.get_incident(self.store, self.owner, self.org, incident["id"])["severity"], "critical")

    def test_a_writer_cannot_reclassify_a_security_incident_as_an_event(self):
        incident = self.triaged_high()
        with self.assertRaises(PermissionError_):
            api.update_incident(self.store, self.owner, self.org, incident["id"], {"classification": "security_event"})
        self.assertEqual(
            api.get_incident(self.store, self.owner, self.org, incident["id"])["classification"], "security_incident"
        )

    def test_a_writer_cannot_clear_a_notification_requirement(self):
        incident = self.triaged_high()
        api.update_incident(self.store, self.owner, self.org, incident["id"], {
            "customer_notification_required": True, "regulators_notification_required": True,
        })
        for field in ("customer_notification_required", "regulators_notification_required"):
            with self.assertRaises(PermissionError_, msg=field):
                api.update_incident(self.store, self.owner, self.org, incident["id"], {field: False})
            self.assertTrue(api.get_incident(self.store, self.owner, self.org, incident["id"])[field])

    def test_an_approver_may_weaken_it_and_the_timeline_records_who(self):
        incident = self.triaged_high()
        shown = api.update_incident(self.store, self.approver, self.org, incident["id"], {"severity": "low"})
        self.assertEqual(shown["severity"], "low")
        note = shown["updates"][-1]
        self.assertIn("severity critical to low", note["note"])
        self.assertEqual(note["author_name"], "Alex Kennedy")

    def test_tightening_needs_only_write(self):
        incident = self.triaged(classification="security_event", severity="low")
        shown = api.update_incident(self.store, self.owner, self.org, incident["id"], {
            "severity": "high", "classification": "security_incident", "customer_notification_required": True,
        })
        self.assertEqual(shown["severity"], "high")
        self.assertEqual(shown["update_count"], 0)

    def test_a_reported_incident_can_still_be_edited_by_a_writer(self):
        incident = self.report()
        api.update_incident(self.store, self.owner, self.org, incident["id"], {"severity": "high"})
        shown = api.update_incident(self.store, self.owner, self.org, incident["id"], {"severity": "low"})
        self.assertEqual(shown["severity"], "low")

    def test_a_writer_cannot_reopen_a_closed_critical_or_high_incident(self):
        for severity in ("critical", "high"):
            incident = self.resolved(classification="security_event", severity=severity)
            api.close(self.store, self.approver, self.org, incident["id"])
            shown = api.get_incident(self.store, self.owner, self.org, incident["id"])
            self.assertFalse(shown["can"]["reopen"]["allowed"])
            with self.assertRaises(PermissionError_) as caught:
                api.reopen(self.store, self.owner, self.org, incident["id"], {"reason": "Wanted to edit it."})
            self.assertEqual(caught.exception.detail["permission"], "incidents:approve")
            self.assertEqual(api.get_incident(self.store, self.owner, self.org, incident["id"])["status"], "closed")
            self.assertEqual(
                api.reopen(self.store, self.approver, self.org, incident["id"], {"reason": "New facts."})["status"],
                "triaged",
            )

    def test_a_writer_may_reopen_resolved_critical_and_closed_low_incidents(self):
        resolved = self.resolved(classification="security_event", severity="critical")
        self.assertEqual(
            api.reopen(self.store, self.owner, self.org, resolved["id"], {"reason": "Not done."})["status"], "triaged"
        )
        low = self.resolved(classification="security_event", severity="low")
        api.close(self.store, self.owner, self.org, low["id"])
        self.assertEqual(
            api.reopen(self.store, self.owner, self.org, low["id"], {"reason": "Not done."})["status"], "triaged"
        )


class ReferenceCounterTests(IncidentTestCase):
    def test_a_purged_top_incident_number_is_not_reused(self):
        first = self.report(title="Counter probe one")
        with self.super.write(Actor.system(), "test.purge", "incident", first["reference"], org_id=self.org) as connection:
            connection.execute("DELETE FROM incidents WHERE id = %s", (first["id"],))
        second = self.report(title="Counter probe two")
        self.assertGreater(second["seq"], first["seq"])


class UntriagedVisibilityTests(IncidentTestCase):
    def mine(self, actor):
        from src.appstore import notifications
        return [i for i in notifications.for_actor(self.store, actor, self.org) if i["kind"] == "incident"]

    def calendar(self, actor):
        from src.appstore import calendar
        today = datetime.now(timezone.utc).date()
        found = calendar.events(self.store, actor, self.org, today - timedelta(days=30), today + timedelta(days=30))
        return [e for e in found["events"] if e["kind"] == "incident"]

    def test_a_late_or_serious_untriaged_report_reaches_the_bell_and_the_calendar(self):
        late = self.report(title="Untriaged late probe")
        self.arrange(late["id"], reported_at=ago(hours=30), detected_at=ago(hours=31))
        self.report(title="Untriaged serious probe", suggested_severity="critical")
        self.report(title="Untriaged quiet probe", suggested_severity="low")
        bell = {i["title"].split(": ", 1)[1]: i for i in self.mine(self.admin)}
        self.assertEqual(bell["Untriaged late probe"]["severity"], "overdue")
        self.assertIn("Untriaged serious probe", bell)
        self.assertNotIn("Untriaged quiet probe", bell)
        titles = [e["title"] for e in self.calendar(self.admin)]
        self.assertTrue(any("Untriaged late probe" in t for t in titles))
        self.assertTrue(any("Untriaged serious probe" in t for t in titles))
        self.assertFalse(any("Untriaged quiet probe" in t for t in titles))
        self.assertEqual(self.mine(self.employee), [])
        self.assertEqual(self.calendar(self.employee), [])
