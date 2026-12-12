import unittest

from src.appstore import custom_tests as api
from src.appstore import seed as seeder
from src.appstore.errors import PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class CustomTestsTestCase(unittest.TestCase):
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
        self.author = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")

    def test_a_definition_never_reports_a_result(self):
        test = api.create_test(self.store, self.author, self.org, {
            "name": "Databases are encrypted", "category": "Infrastructure", "source": "AWS",
            "framework_id": "pci-dss-4::%s" % self.org, "control_id": "pci-dss-4-3.5.1::%s" % self.org,
        })
        self.assertEqual(test["result"], "not_run")
        self.assertFalse(test["can"]["run"]["allowed"])
        self.assertEqual(test["framework_name"], "PCI DSS")
        self.assertEqual(test["control_code"], "3.5.1")
        self.assertEqual(test["created_by_name"], "Priya Raman")

    def test_bad_references_are_refused(self):
        with self.assertRaises(ValidationError):
            api.create_test(self.store, self.author, self.org, {"name": "Bad", "category": "Snacks"})
        with self.assertRaises(ValidationError):
            api.create_test(self.store, self.author, self.org, {"name": "Bad control", "control_id": "nope"})

    def test_names_are_unique_and_edits_and_deletes_work(self):
        test = api.create_test(self.store, self.author, self.org, {"name": "Unique test"})
        with self.assertRaises(ValidationError):
            api.create_test(self.store, self.author, self.org, {"name": "unique TEST"})
        renamed = api.update_test(self.store, self.author, self.org, test["id"], {"description": "Checks the thing"})
        self.assertEqual(renamed["description"], "Checks the thing")
        self.assertEqual(api.delete_test(self.store, self.author, self.org, test["id"]), {"deleted": str(test["id"])})

    def test_employee_cannot_define_tests(self):
        with self.assertRaises(PermissionError_):
            api.create_test(self.store, self.employee, self.org, {"name": "No"})


if __name__ == "__main__":
    unittest.main()
