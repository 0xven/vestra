import unittest

from src.appstore import assets as api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class AssetsTestCase(unittest.TestCase):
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

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org, "alex-kennedy")
        self.author = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")

    def _asset(self, name, **extra):
        return api.create_asset(self.store, self.author, self.org, {"name": name, **extra})

    def test_a_new_asset_lists_what_is_outstanding(self):
        asset = self._asset("bare-host")
        self.assertEqual(asset["state"], "needs_attention")
        self.assertEqual(asset["attention_reasons"], ["No owner assigned", "Encryption not confirmed", "Never reviewed"])

    def test_owned_encrypted_reviewed_asset_is_healthy(self):
        asset = self._asset("good-host", owner_user_id="priya-raman", encryption_confirmed=True)
        reviewed = api.record_review(self.store, self.author, self.org, asset["id"], "Checked config")
        self.assertEqual(reviewed["state"], "healthy")
        self.assertEqual(reviewed["reviewed_by_name"], "Priya Raman")
        self.assertIn("asset.review", [event["action"] for event in reviewed["history"]])

    def test_a_review_needs_an_owner(self):
        asset = self._asset("orphan-host")
        self.assertFalse(asset["can"]["review"]["allowed"])
        with self.assertRaises(ConflictError):
            api.record_review(self.store, self.author, self.org, asset["id"])

    def test_invalid_values_are_refused(self):
        with self.assertRaises(ValidationError):
            self._asset("weird", kind="toaster")
        with self.assertRaises(ValidationError):
            self._asset("weird-2", internet_facing="yes")
        self._asset("unique-name")
        with self.assertRaises(ValidationError):
            self._asset("UNIQUE-name")

    def test_leaving_scope_needs_an_approver_and_a_reason(self):
        asset = self._asset("scoped-host", owner_user_id="priya-raman")
        with self.assertRaises(PermissionError_):
            api.set_scope(self.store, self.author, self.org, asset["id"], False, "Not needed")
        with self.assertRaises(ValidationError):
            api.set_scope(self.store, self.approver, self.org, asset["id"], False, " ")
        out = api.set_scope(self.store, self.approver, self.org, asset["id"], False, "Decommissioned in Q3")
        self.assertEqual(out["state"], "out_of_scope")
        self.assertEqual(out["attention_reasons"], [])
        self.assertEqual(out["scope_decided_by_name"], "Alex Kennedy")
        back = api.set_scope(self.store, self.author, self.org, asset["id"], True)
        self.assertTrue(back["in_scope"])
        self.assertEqual(back["scope_note"], "")

    def test_open_findings_that_name_the_asset_are_shown(self):
        assets = {item["name"]: item for item in api.list_assets(self.store, self.admin, self.org)}
        identifiers = [finding["identifier"] for finding in assets["payments-api"]["open_findings"]]
        self.assertIn("CVE-2026-21841", identifiers)

    def test_only_an_unreviewed_unlinked_asset_can_be_deleted(self):
        linked = self._asset("linked-host", owner_user_id="priya-raman")
        api.link_control(self.store, self.author, self.org, linked["id"], "3.5.1")
        with self.assertRaises(ConflictError):
            api.delete_asset(self.store, self.author, self.org, linked["id"])
        scratch = self._asset("scratch-host")
        self.assertEqual(api.delete_asset(self.store, self.author, self.org, scratch["id"]), {"deleted": str(scratch["id"])})

    def test_employee_cannot_edit(self):
        with self.assertRaises(PermissionError_):
            api.create_asset(self.store, self.employee, self.org, {"name": "nope"})

    def test_seeded_inventory_is_truthful(self):
        assets = {item["name"]: item for item in api.list_assets(self.store, self.admin, self.org)}
        self.assertEqual(assets["nullexpert-production"]["state"], "healthy")
        self.assertIn("Encryption not confirmed", assets["customer-data-primary"]["attention_reasons"])
        self.assertIn("No owner assigned", assets["analytics-staging"]["attention_reasons"])
        self.assertEqual(assets["nullexpert-marketing"]["state"], "out_of_scope")


if __name__ == "__main__":
    unittest.main()
