import unittest

from src.appstore import privacy as api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

COMPLETE = {
    "purpose": "Send invoices", "lawful_basis": "contract", "data_subjects": ["Customers"],
    "data_categories": ["Billing"], "locations": ["United States"], "retention": "Seven years",
    "owner_user_id": "priya-raman",
}


class PrivacyTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        owner = AppStore(test_dsn())
        owner.migrate()
        with owner.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(owner, org_id=cls.org)
        cls.store = AppStore(test_app_dsn())

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org, "privacy")
        self.author = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")

    def _activity(self, name, **fields):
        return api.create_activity(self.store, self.author, self.org, {"name": name, **fields})

    def test_a_new_record_lists_every_missing_fact(self):
        activity = self._activity("Bare record")
        self.assertEqual(activity["status"], "draft")
        self.assertIn("Choose a lawful basis", activity["activation_gaps"])
        self.assertIn("State the retention period", activity["activation_gaps"])
        self.assertFalse(activity["can"]["activate"]["allowed"])

    def test_a_complete_record_is_activated_by_an_approver(self):
        activity = self._activity("Invoicing", **COMPLETE)
        self.assertEqual(activity["activation_gaps"], [])
        with self.assertRaises(PermissionError_):
            api.activate(self.store, self.author, self.org, activity["id"])
        active = api.activate(self.store, self.approver, self.org, activity["id"])
        self.assertEqual(active["status"], "active")
        self.assertEqual(active["activated_by_name"], "Privacy Office")
        self.assertFalse(active["review_due"])

    def test_special_categories_need_a_current_assessment(self):
        activity = self._activity("Health records", **COMPLETE, special_categories=True)
        self.assertIn("Link an assessment document for special category data", activity["activation_gaps"])
        with self.assertRaises(ConflictError):
            api.activate(self.store, self.approver, self.org, activity["id"])
        with self.store.read(org_id=self.org) as connection:
            draft_doc = connection.execute(
                "SELECT id FROM documents WHERE org_id = %s AND status = 'draft' LIMIT 1", (self.org,)
            ).fetchone()["id"]
        linked = api.update_activity(self.store, self.author, self.org, activity["id"], {"assessment_document_id": draft_doc})
        self.assertIn("The linked assessment is not current", linked["activation_gaps"])

    def test_legitimate_interests_needs_an_assessment_too(self):
        activity = self._activity("Marketing emails", **{**COMPLETE, "lawful_basis": "legitimate_interests"})
        self.assertTrue(activity["assessment_required"])
        self.assertIn("Link an assessment document for legitimate interests", activity["activation_gaps"])

    def test_an_edit_that_opens_a_gap_returns_an_active_record_to_draft(self):
        activity = self._activity("Payroll export", **COMPLETE)
        api.activate(self.store, self.approver, self.org, activity["id"])
        kept = api.update_activity(self.store, self.author, self.org, activity["id"], {"description": "Monthly"})
        self.assertEqual(kept["status"], "active")
        reverted = api.update_activity(self.store, self.author, self.org, activity["id"], {"retention": ""})
        self.assertEqual(reverted["status"], "draft")

    def test_archive_needs_a_reason_and_restore_returns_a_draft(self):
        activity = self._activity("Old survey", **COMPLETE)
        with self.assertRaises(ValidationError):
            api.archive(self.store, self.approver, self.org, activity["id"], "")
        archived = api.archive(self.store, self.approver, self.org, activity["id"], "Survey ended")
        self.assertEqual(archived["archive_reason"], "Survey ended")
        with self.assertRaises(ConflictError):
            api.update_activity(self.store, self.author, self.org, activity["id"], {"purpose": "x"})
        self.assertEqual(api.restore(self.store, self.author, self.org, activity["id"])["status"], "draft")

    def test_links_to_assets_and_vendors(self):
        activity = self._activity("Linked processing")
        with self.store.read(org_id=self.org) as connection:
            asset_id = connection.execute("SELECT id FROM assets WHERE org_id = %s LIMIT 1", (self.org,)).fetchone()["id"]
            vendor_id = connection.execute("SELECT id FROM vendors WHERE org_id = %s LIMIT 1", (self.org,)).fetchone()["id"]
        api.link_asset(self.store, self.author, self.org, activity["id"], asset_id)
        linked = api.link_vendor(self.store, self.author, self.org, activity["id"], vendor_id)
        self.assertEqual(len(linked["assets"]), 1)
        self.assertEqual(len(linked["vendors"]), 1)
        removed = api.link_asset(self.store, self.author, self.org, activity["id"], asset_id, remove=True)
        self.assertEqual(removed["assets"], [])
        with self.assertRaises(ValidationError):
            api.link_vendor(self.store, self.author, self.org, activity["id"], "no-such-vendor")

    def test_employee_cannot_record_processing(self):
        with self.assertRaises(PermissionError_):
            api.create_activity(self.store, self.employee, self.org, {"name": "No"})

    def test_seeded_records_follow_the_rules(self):
        activities = {item["name"]: item for item in api.list_activities(self.store, self.admin, self.org)}
        employee = activities["Employee management"]
        self.assertEqual(employee["status"], "active")
        self.assertTrue(employee["assessment"]["is_current"])
        self.assertEqual(activities["Lead generation"]["status"], "draft")
        self.assertIn("Assign an owner", activities["Subscription billing"]["activation_gaps"])
        self.assertEqual(len(activities["Provide automated compliance monitoring"]["assets"]), 2)


if __name__ == "__main__":
    unittest.main()
