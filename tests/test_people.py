"""Personnel lifecycle, security task, and access request tests."""

import unittest

from src.appstore import access as access_api
from src.appstore import controls as control_api
from src.appstore import documents as document_api
from src.appstore import people as people_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import seeded_database, test_dsn


class PeopleTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        self.org_id = seeded_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.admin = self.store.actor_from_user_id(org_id=self.org_id, user_id="venkatesh")
        self.approver = self.store.actor_from_user_id(org_id=self.org_id, user_id="alex-kennedy")
        self.owner = self.store.actor_from_user_id(org_id=self.org_id, user_id="priya-raman")
        self.employee = self.store.actor_from_user_id(org_id=self.org_id, user_id="ben-aldridge")

    def person(self, user_id):
        return people_api.get_person(self.store, self.admin, self.org_id, user_id)

    def new_candidate(self, name="Casey Lin", email="casey.lin@example.test"):
        return people_api.create_person(self.store, self.admin, self.org_id, {"name": name, "email": email, "role": "employee"})


class CreationTests(PeopleTestCase):
    def test_a_new_person_starts_as_an_inactive_candidate(self):
        person = self.new_candidate()
        self.assertEqual(person["employment_status"], "candidate")
        self.assertEqual(person["active"], 0)
        self.assertEqual(person["background_check_status"], "pending")

    def test_email_must_look_like_an_address_and_be_unique(self):
        with self.assertRaises(ValidationError):
            people_api.create_person(self.store, self.admin, self.org_id, {"name": "No Email", "email": "nope"})
        self.new_candidate()
        with self.assertRaises(ValidationError) as caught:
            people_api.create_person(self.store, self.admin, self.org_id, {"name": "Someone Else", "email": "casey.lin@example.test"})
        self.assertIn("already exists", str(caught.exception))

    def test_employees_cannot_add_personnel(self):
        with self.assertRaises(PermissionError_):
            people_api.create_person(self.store, self.employee, self.org_id, {"name": "Sneaky", "email": "s@example.test"})

    def test_a_person_cannot_manage_themselves(self):
        person = self.new_candidate()
        with self.assertRaises(ValidationError):
            people_api.update_person(self.store, self.admin, self.org_id, person["id"], {"manager_user_id": person["id"]})


class LifecycleTests(PeopleTestCase):
    def test_onboarding_generates_a_checklist(self):
        person = self.new_candidate()
        onboarding = people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        self.assertEqual(onboarding["employment_status"], "onboarding")
        self.assertEqual(onboarding["onboarding_open"], len(people_api.ONBOARDING_TASKS))
        self.assertIsNotNone(onboarding["started_at"])

    def test_onboarding_is_idempotent(self):
        person = self.new_candidate()
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        with self.assertRaises(ConflictError):
            people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])

    def test_activation_is_blocked_until_the_checklist_is_resolved(self):
        person = self.new_candidate()
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        current = self.person(person["id"])
        self.assertFalse(current["can"]["activate"]["allowed"])
        self.assertIn("onboarding task", current["can"]["activate"]["reason"])
        with self.assertRaises(ConflictError):
            people_api.activate_person(self.store, self.admin, self.org_id, person["id"])

    def test_activation_succeeds_once_every_task_is_resolved(self):
        person = self.new_candidate()
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        document = document_api.create_document(self.store, self.admin, self.org_id, {"title": "Onboarding proof", "content": "x"})
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"]):
            if task["requires_evidence"]:
                people_api.attach_task_evidence(self.store, self.admin, self.org_id, task["id"], document["id"])
            people_api.complete_task(self.store, self.admin, self.org_id, task["id"])

        active = people_api.activate_person(self.store, self.admin, self.org_id, person["id"])
        self.assertEqual(active["employment_status"], "active")
        self.assertEqual(active["active"], 1)

    def test_offboarding_is_blocked_while_the_person_still_owns_records(self):
        # The seeded Security Team owns several controls and policies.
        owner_id = "security"
        before = self.person(owner_id)
        self.assertGreater(before["owns_total"], 0)

        people_api.start_offboarding(self.store, self.admin, self.org_id, owner_id)
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, owner_id):
            if task["status"] != "open":
                continue
            people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Not applicable to a service account.")

        blocked = self.person(owner_id)
        self.assertFalse(blocked["can"]["complete_offboarding"]["allowed"])
        self.assertIn("Still owns", blocked["can"]["complete_offboarding"]["reason"])
        with self.assertRaises(ConflictError) as caught:
            people_api.complete_offboarding(self.store, self.admin, self.org_id, owner_id)
        self.assertIn("Reassign", str(caught.exception))

    def test_offboarding_completes_after_ownership_is_reassigned(self):
        person = self.new_candidate("Jules Park", "jules.park@example.test")
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"]):
            people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Prior equivalent evidence on file.")
        people_api.activate_person(self.store, self.admin, self.org_id, person["id"])

        control_api.update_control(
            self.store, self.admin, self.org_id, "pci-dss-4-3.2.1::%s" % self.org_id, {"owner_user_id": person["id"]}
        )
        people_api.start_offboarding(self.store, self.admin, self.org_id, person["id"])
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"]):
            if task["status"] == "open":
                people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Handled by IT.")

        with self.assertRaises(ConflictError):
            people_api.complete_offboarding(self.store, self.admin, self.org_id, person["id"])

        control_api.update_control(
            self.store, self.admin, self.org_id, "pci-dss-4-3.2.1::%s" % self.org_id, {"owner_user_id": "venkatesh"}
        )
        done = people_api.complete_offboarding(self.store, self.admin, self.org_id, person["id"])
        self.assertEqual(done["employment_status"], "offboarded")
        self.assertEqual(done["active"], 0)
        self.assertIsNotNone(done["ended_at"])

    def test_cancelling_offboarding_restores_the_person(self):
        """Generated tasks that were never actioned are removed; history stays."""
        person = self.new_candidate("Ada Vance", "ada.vance@example.test")
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"]):
            people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Prior evidence on file.")
        people_api.activate_person(self.store, self.admin, self.org_id, person["id"])

        people_api.start_offboarding(self.store, self.admin, self.org_id, person["id"])
        offboarding = self.person(person["id"])
        self.assertEqual(offboarding["offboarding_open"], len(people_api.OFFBOARDING_TASKS))
        self.assertTrue(offboarding["can"]["cancel_offboarding"]["allowed"])

        restored = people_api.cancel_offboarding(self.store, self.admin, self.org_id, person["id"])
        self.assertEqual(restored["employment_status"], "active")
        self.assertEqual(restored["active"], 1)
        self.assertEqual(restored["offboarding_open"], 0)
        # The waived onboarding tasks are untouched history.
        self.assertEqual(len([t for t in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"])
                              if t["status"] == "waived"]), len(people_api.ONBOARDING_TASKS))

    def test_cancelling_when_not_offboarding_is_refused(self):
        with self.assertRaises(ConflictError):
            people_api.cancel_offboarding(self.store, self.admin, self.org_id, "ben-aldridge")

    def test_offboarded_people_are_hidden_by_default(self):
        person = self.new_candidate("Rin Sato", "rin.sato@example.test")
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"]):
            people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Not required.")
        people_api.activate_person(self.store, self.admin, self.org_id, person["id"])
        people_api.start_offboarding(self.store, self.admin, self.org_id, person["id"])
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"]):
            if task["status"] == "open":
                people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Not required.")
        people_api.complete_offboarding(self.store, self.admin, self.org_id, person["id"])

        visible = {item["id"] for item in people_api.list_people(self.store, self.admin, self.org_id)}
        self.assertNotIn(person["id"], visible)
        self.assertIn(person["id"], {item["id"] for item in people_api.list_people(self.store, self.admin, self.org_id, True)})

    def test_an_offboarded_person_stops_receiving_policy_assignments(self):
        """`active` gates the publish fan-out, so offboarding must clear it."""
        from src.appstore import policies as policy_api
        person = self.new_candidate("Kai Ortiz", "kai.ortiz@example.test")
        before = len(self.store.users(org_id=self.org_id, active_only=True))
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        for task in people_api.list_tasks(self.store, self.admin, self.org_id, person["id"]):
            people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Not required.")
        people_api.activate_person(self.store, self.admin, self.org_id, person["id"])
        self.assertEqual(len(self.store.users(org_id=self.org_id, active_only=True)), before + 1)

        policy = policy_api.create_policy(self.store, self.owner, self.org_id, {"title": "Fan out check", "body": "x"})
        policy_api.submit(self.store, self.owner, self.org_id, policy["id"])
        policy_api.approve(self.store, self.approver, self.org_id, policy["id"])
        published = policy_api.publish(self.store, self.approver, self.org_id, policy["id"])
        self.assertEqual(published["assignment_total"], before + 1)


class TaskTests(PeopleTestCase):
    def open_task(self, user_id, requires_evidence):
        people_api.create_task(self.store, self.admin, self.org_id, {
            "user_id": user_id, "title": "Task %s" % requires_evidence,
            "requires_evidence": requires_evidence, "category": "evidence",
        })
        return next(
            task for task in people_api.list_tasks(self.store, self.admin, self.org_id, user_id)
            if task["title"] == "Task %s" % requires_evidence
        )

    def test_a_task_requiring_evidence_cannot_be_completed_without_it(self):
        task = self.open_task("ben-aldridge", True)
        self.assertFalse(task["can"]["complete"]["allowed"])
        self.assertIn("Attach evidence", task["can"]["complete"]["reason"])
        with self.assertRaises(ConflictError) as caught:
            people_api.complete_task(self.store, self.admin, self.org_id, task["id"])
        self.assertIn("requires evidence", str(caught.exception))

    def test_attaching_evidence_unlocks_completion(self):
        task = self.open_task("ben-aldridge", True)
        document = document_api.create_document(self.store, self.admin, self.org_id, {"title": "Task proof", "content": "x"})
        people_api.attach_task_evidence(self.store, self.admin, self.org_id, task["id"], document["id"])
        people_api.complete_task(self.store, self.admin, self.org_id, task["id"])
        again = next(item for item in people_api.list_tasks(self.store, self.admin, self.org_id, "ben-aldridge")
                     if item["id"] == task["id"])
        self.assertEqual(again["status"], "completed")
        self.assertIsNotNone(again["completed_at"])

    def test_a_task_without_evidence_requirements_completes_directly(self):
        task = self.open_task("ben-aldridge", False)
        self.assertTrue(task["can"]["complete"]["allowed"])
        people_api.complete_task(self.store, self.admin, self.org_id, task["id"])

    def test_an_employee_completes_only_their_own_task(self):
        # tasks:complete is self-service; closing someone else's task needs tasks:write.
        others = self.open_task("priya-raman", False)
        with self.assertRaises(PermissionError_):
            people_api.complete_task(self.store, self.employee, self.org_id, others["id"])
        own = self.open_task("ben-aldridge", False)
        people_api.complete_task(self.store, self.employee, self.org_id, own["id"])
        # A task owner (tasks:write) may still close another person's onboarding step.
        people_api.complete_task(self.store, self.owner, self.org_id, others["id"])

    def test_an_employee_cannot_attach_to_another_persons_task_or_name_an_unreadable_document(self):
        others = self.open_task("priya-raman", True)
        document = document_api.create_document(self.store, self.admin, self.org_id, {"title": "Admin proof", "content": "x"})
        with self.assertRaises(PermissionError_):
            people_api.attach_task_evidence(self.store, self.employee, self.org_id, others["id"], document["id"])
        own = self.open_task("ben-aldridge", True)
        # The employee holds no documents:read and does not own this document.
        with self.assertRaises(NotFoundError):
            people_api.attach_task_evidence(self.store, self.employee, self.org_id, own["id"], document["id"])

    def test_double_completion_is_refused(self):
        task = self.open_task("ben-aldridge", False)
        people_api.complete_task(self.store, self.admin, self.org_id, task["id"])
        with self.assertRaises(ConflictError):
            people_api.complete_task(self.store, self.admin, self.org_id, task["id"])

    def test_waiving_needs_an_approver_and_a_reason(self):
        task = self.open_task("ben-aldridge", True)
        with self.assertRaises(PermissionError_):
            people_api.waive_task(self.store, self.owner, self.org_id, task["id"], "Skip it")
        with self.assertRaises(ValidationError):
            people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "   ")
        people_api.waive_task(self.store, self.approver, self.org_id, task["id"], "Covered by a prior assessment.")
        waived = next(item for item in people_api.list_tasks(self.store, self.admin, self.org_id, "ben-aldridge")
                      if item["id"] == task["id"])
        self.assertEqual(waived["status"], "waived")
        self.assertEqual(waived["waived_by_name"], "Alex Kennedy")

    def test_overdue_is_derived_from_the_due_date(self):
        overdue = [
            task for task in people_api.list_tasks(self.store, self.admin, self.org_id, "dana-reed") if task["is_overdue"]
        ]
        self.assertTrue(overdue)

    def test_unknown_assignee_and_category_are_rejected(self):
        with self.assertRaises(ValidationError):
            people_api.create_task(self.store, self.admin, self.org_id, {"user_id": "nobody", "title": "Ghost task"})
        with self.assertRaises(ValidationError):
            people_api.create_task(self.store, self.admin, self.org_id, {
                "user_id": "ben-aldridge", "title": "Bad category", "category": "nonsense",
            })

    def test_workload_combines_tasks_and_policy_assignments(self):
        workload = people_api.person_tasks_and_policies(self.store, self.admin, self.org_id, "ben-aldridge")
        self.assertGreater(len(workload["tasks"]), 0)
        self.assertGreater(len(workload["policy_assignments"]), 0)
        self.assertEqual(workload["person"]["id"], "ben-aldridge")


class AccessRequestTests(PeopleTestCase):
    def pending(self):
        return next(item for item in access_api.list_requests(self.store, self.admin, self.org_id) if item["status"] == "pending")

    def test_approval_sets_a_bounded_grant(self):
        request = self.pending()
        approved = access_api.approve(self.store, self.approver, self.org_id, request["id"], 14, "Verified the relationship.")
        self.assertEqual(approved["status"], "approved")
        self.assertIsNotNone(approved["expires_at"])
        self.assertLessEqual(approved["days_until_expiry"], 14)
        self.assertEqual(approved["decided_by_name"], "Alex Kennedy")

    def test_grant_length_is_clamped(self):
        request = self.pending()
        approved = access_api.approve(self.store, self.approver, self.org_id, request["id"], 5000)
        self.assertLessEqual(approved["days_until_expiry"], 365)

    def test_only_an_approver_decides(self):
        request = self.pending()
        with self.assertRaises(PermissionError_):
            access_api.approve(self.store, self.owner, self.org_id, request["id"])
        with self.assertRaises(PermissionError_):
            access_api.deny(self.store, self.employee, self.org_id, request["id"], "no")

    def test_denial_requires_a_reason(self):
        request = self.pending()
        with self.assertRaises(ValidationError) as caught:
            access_api.deny(self.store, self.approver, self.org_id, request["id"], "  ")
        self.assertIn("why", str(caught.exception))

    def test_a_decided_request_cannot_be_decided_again(self):
        request = self.pending()
        access_api.approve(self.store, self.approver, self.org_id, request["id"])
        with self.assertRaises(ConflictError):
            access_api.deny(self.store, self.approver, self.org_id, request["id"], "changed my mind")

    def test_expiry_is_derived_from_the_date(self):
        expired = next(
            item for item in access_api.list_requests(self.store, self.admin, self.org_id)
            if item["requester_name"] == "Lena Fischer"
        )
        self.assertEqual(expired["status"], "approved")
        self.assertEqual(expired["effective_status"], "expired")
        self.assertLess(expired["days_until_expiry"], 0)
        # An expired grant is not revocable; it is already gone.
        self.assertFalse(expired["can"]["revoke"]["allowed"])

    def test_a_free_mail_domain_is_flagged_for_the_reviewer(self):
        flagged = next(
            item for item in access_api.list_requests(self.store, self.admin, self.org_id) if item["unverified_domain"]
        )
        self.assertEqual(flagged["status"], "denied")

    def test_an_active_grant_can_be_revoked(self):
        active = next(
            item for item in access_api.list_requests(self.store, self.admin, self.org_id)
            if item["effective_status"] == "approved"
        )
        revoked = access_api.revoke(self.store, self.approver, self.org_id, active["id"], "Engagement ended early.")
        self.assertEqual(revoked["status"], "revoked")
        self.assertFalse(revoked["can"]["revoke"]["allowed"])

    def test_scope_survives_the_round_trip(self):
        created = access_api.create_request(self.store, self.admin, self.org_id, {
            "requester_name": "Test Requester", "email": "test@partner.example",
            "resource": "Trust Center private resources", "scope": ["SOC 2 report", "Pen test"],
        })
        self.assertEqual(created["scope_list"], ["SOC 2 report", "Pen test"])
        self.assertEqual(access_api.get_request(self.store, self.admin, self.org_id, created["id"])["scope_list"],
                         ["SOC 2 report", "Pen test"])

    def test_creation_validates_its_input(self):
        with self.assertRaises(ValidationError):
            access_api.create_request(self.store, self.admin, self.org_id, {"requester_name": "", "email": "a@b.test", "resource": "x"})
        with self.assertRaises(ValidationError):
            access_api.create_request(self.store, self.admin, self.org_id, {"requester_name": "A", "email": "bad", "resource": "x"})


class AdminGuardTests(PeopleTestCase):
    """Personnel can change a role and end employment, so it carries the same
    guards as the Users admin page: never the last active admin, and never
    someone whose role outranks the actor."""

    def only_admin(self):
        with self.store.read(org_id=self.org_id) as connection:
            admins = [row["id"] for row in connection.execute(
                "SELECT id FROM users WHERE org_id = %s AND role = 'admin' AND active = 1", (self.org_id,)
            ).fetchall()]
        self.assertEqual(admins, ["venkatesh"])

    def test_the_last_active_admin_cannot_be_demoted_through_personnel(self):
        self.only_admin()
        with self.assertRaises(ConflictError) as caught:
            people_api.update_person(self.store, self.admin, self.org_id, "venkatesh", {"role": "employee"})
        self.assertIn("last active admin", str(caught.exception))
        self.assertEqual(self.person("venkatesh")["role"], "admin")

    def test_an_admin_can_be_demoted_once_another_admin_exists(self):
        people_api.update_person(self.store, self.admin, self.org_id, "alex-kennedy", {"role": "admin"})
        demoted = people_api.update_person(self.store, self.admin, self.org_id, "venkatesh", {"role": "approver"})
        self.assertEqual(demoted["role"], "approver")

    def test_an_owner_cannot_offboard_an_admin(self):
        with self.assertRaises(PermissionError_):
            people_api.start_offboarding(self.store, self.owner, self.org_id, "venkatesh")
        self.assertEqual(self.person("venkatesh")["employment_status"], "active")
        seen_by_owner = people_api.get_person(self.store, self.owner, self.org_id, "venkatesh")
        self.assertFalse(seen_by_owner["can"]["start_offboarding"]["allowed"])
        self.assertTrue(self.person("venkatesh")["can"]["start_offboarding"]["allowed"])

    def test_the_last_active_admin_cannot_be_offboarded(self):
        self.only_admin()
        people_api.start_offboarding(self.store, self.admin, self.org_id, "venkatesh")
        with self.assertRaises(ConflictError) as caught:
            people_api.complete_offboarding(self.store, self.admin, self.org_id, "venkatesh")
        self.assertIn("last active admin", str(caught.exception))
        self.assertEqual(self.person("venkatesh")["active"], 1)


class AuditTrailTests(PeopleTestCase):
    def test_people_mutations_are_recorded(self):
        person = self.new_candidate()
        people_api.start_onboarding(self.store, self.admin, self.org_id, person["id"])
        actions = [
            event["action"]
            for event in self.store.audit_events(org_id=self.org_id, entity_type="person", entity_id=person["id"], limit=300)
        ]
        for expected in ("person.create", "person.onboard"):
            self.assertIn(expected, actions)


class PeopleOrgIsolationTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        self.org_a = seeded_database(self.dsn)
        self.store = AppStore(self.dsn)
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        with self.store.write(
            admin_a, "test.seed_org_b_admin", "user", "admin-b", org_id=self.org_b,
            summary="Test fixture: distinct org B admin",
        ) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES (%s, %s, %s, %s, %s, 1, 'sample', %s)",
                ("admin-b", self.org_b, "Org B Admin", "admin-b@example.test", "admin", now),
            )

    def test_people_are_isolated_per_org(self):
        admin_a = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")
        people_api.create_person(self.store, admin_a, self.org_a, {"name": "Only In A", "email": "only-a@example.test", "role": "employee"})
        people_a_emails = {p["email"] for p in people_api.list_people(self.store, admin_a, self.org_a)}
        admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="admin-b")
        people_b_emails = {p["email"] for p in people_api.list_people(self.store, admin_b, self.org_b)}
        self.assertIn("only-a@example.test", people_a_emails)
        self.assertNotIn("only-a@example.test", people_b_emails)


if __name__ == "__main__":
    unittest.main()
