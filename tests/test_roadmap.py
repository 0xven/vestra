import unittest
from datetime import datetime, timedelta, timezone

from src.appstore import roadmap as api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


def in_days(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


class RoadmapTestCase(unittest.TestCase):
    """One seeded database for the class. Each test creates its own milestones."""

    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        owner_store = AppStore(test_dsn())
        owner_store.migrate()
        with owner_store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(owner_store, org_id=cls.org)
        cls.store = AppStore(test_app_dsn())
        cls.pci = "pci-dss-4::%s" % cls.org

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")

    def _milestone(self, title, **extra):
        return api.create_milestone(self.store, self.admin, self.org, {"title": title, **extra})

    def test_new_milestone_is_planned_and_unscheduled_without_a_date(self):
        milestone = self._milestone("Unscheduled")
        self.assertEqual(milestone["status"], "planned")
        self.assertEqual(milestone["schedule_state"], "unscheduled")
        self.assertIsNone(milestone["progress"])

    def test_employee_cannot_add_milestones(self):
        with self.assertRaises(PermissionError_):
            api.create_milestone(self.store, self.employee, self.org, {"title": "No"})

    def test_bad_dates_frameworks_and_phases_are_refused(self):
        with self.assertRaises(ValidationError):
            self._milestone("Bad date", due_date="31/10/2026")
        with self.assertRaises(ValidationError):
            self._milestone("Bad framework", framework_id="nist::nowhere")
        with self.assertRaises(ValidationError):
            self._milestone("Bad phase", phase="celebrate")

    def test_schedule_state_is_derived_from_the_due_date(self):
        self.assertEqual(self._milestone("Late", due_date=in_days(-3))["schedule_state"], "overdue")
        self.assertEqual(self._milestone("Soon", due_date=in_days(5))["schedule_state"], "due_soon")
        self.assertEqual(self._milestone("Later", due_date=in_days(60))["schedule_state"], "on_track")

    def test_progress_comes_from_linked_controls(self):
        milestone = self._milestone("Progress", framework_id=self.pci)
        # 1.2.1 is implemented by the sample seed; 3.5.1 is not.
        api.link_control(self.store, self.admin, self.org, milestone["id"], "1.2.1")
        linked = api.link_control(self.store, self.admin, self.org, milestone["id"], "3.5.1")
        self.assertEqual(linked["progress"], 50)
        self.assertEqual(linked["controls_done"], 1)
        self.assertEqual(linked["framework_name"], "PCI DSS")

    def test_completion_needs_every_control_implemented(self):
        milestone = self._milestone("Needs controls")
        api.link_control(self.store, self.admin, self.org, milestone["id"], "3.5.1")
        api.start(self.store, self.admin, self.org, milestone["id"])
        with self.assertRaises(ConflictError) as raised:
            api.complete(self.store, self.admin, self.org, milestone["id"])
        self.assertIn("3.5.1", str(raised.exception))

    def test_completion_waits_for_dependencies(self):
        first = self._milestone("First step")
        second = self._milestone("Second step")
        api.add_dependency(self.store, self.admin, self.org, second["id"], first["id"])
        api.start(self.store, self.admin, self.org, second["id"])
        with self.assertRaises(ConflictError):
            api.complete(self.store, self.admin, self.org, second["id"])
        api.start(self.store, self.admin, self.org, first["id"])
        api.complete(self.store, self.admin, self.org, first["id"])
        done = api.complete(self.store, self.admin, self.org, second["id"])
        self.assertEqual(done["status"], "complete")
        self.assertEqual(done["progress"], 100)
        self.assertEqual(done["schedule_state"], "complete")

    def test_dependency_cycles_are_refused(self):
        a = self._milestone("Cycle A")
        b = self._milestone("Cycle B")
        c = self._milestone("Cycle C")
        api.add_dependency(self.store, self.admin, self.org, b["id"], a["id"])
        api.add_dependency(self.store, self.admin, self.org, c["id"], b["id"])
        with self.assertRaises(ConflictError):
            api.add_dependency(self.store, self.admin, self.org, a["id"], c["id"])
        with self.assertRaises(ValidationError):
            api.add_dependency(self.store, self.admin, self.org, a["id"], a["id"])

    def test_blocking_needs_a_note_and_unblocking_clears_it(self):
        milestone = self._milestone("Blocker")
        with self.assertRaises(ValidationError):
            api.block(self.store, self.admin, self.org, milestone["id"], " ")
        blocked = api.block(self.store, self.admin, self.org, milestone["id"], "Waiting on procurement")
        self.assertEqual(blocked["schedule_state"], "blocked")
        self.assertEqual(blocked["blocker_note"], "Waiting on procurement")
        unblocked = api.unblock(self.store, self.admin, self.org, milestone["id"])
        self.assertEqual(unblocked["status"], "in_progress")
        self.assertEqual(unblocked["blocker_note"], "")

    def test_only_a_planned_milestone_nothing_depends_on_can_be_deleted(self):
        base = self._milestone("Depended on")
        top = self._milestone("Depends")
        api.add_dependency(self.store, self.admin, self.org, top["id"], base["id"])
        with self.assertRaises(ConflictError):
            api.delete_milestone(self.store, self.admin, self.org, base["id"])
        started = self._milestone("Started")
        api.start(self.store, self.admin, self.org, started["id"])
        with self.assertRaises(ConflictError):
            api.delete_milestone(self.store, self.admin, self.org, started["id"])
        self.assertEqual(api.delete_milestone(self.store, self.admin, self.org, top["id"]), {"deleted": str(top["id"])})

    def test_seeded_board_has_a_truthful_mix(self):
        milestones = {item["title"]: item for item in api.list_milestones(self.store, self.admin, self.org)}
        self.assertEqual(milestones["Confirm cardholder data environment boundary"]["status"], "complete")
        self.assertEqual(milestones["Collect quarterly access review evidence"]["schedule_state"], "overdue")
        self.assertEqual(milestones["Close vendor assessment gaps for critical processors"]["schedule_state"], "blocked")
        readiness = milestones["Run internal readiness review with the GRC owner"]
        self.assertEqual(readiness["open_dependencies"], 2)
        self.assertEqual(readiness["framework_name"], "SOC 2")


if __name__ == "__main__":
    unittest.main()
