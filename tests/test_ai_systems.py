import unittest

from src.appstore import ai_systems as api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class AiSystemsTestCase(unittest.TestCase):
    """One seeded database for the class. Each test creates its own records."""

    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        owner_store = AppStore(test_dsn())
        owner_store.migrate()
        with owner_store.read(org_id=None) as connection:
            cls.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
            cls.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"])
            connection.commit()
        cls.seeded = seeder.seed(owner_store, org_id=cls.org_a)
        admin = owner_store.actor_from_user_id(cls.org_a, "venkatesh")
        with owner_store.write(admin, "test.setup", "user", "org-b-admin", org_id=cls.org_b) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
                "VALUES ('org-b-admin', %s, 'Org B Admin', 'org-b-admin@example.com', 'admin', '', 1, 'user', %s)",
                (cls.org_b, utc_now()),
            )
        # Behavior under test runs as the non-superuser role, so RLS is enforced.
        cls.store = AppStore(test_app_dsn())
        cls.owner_store = owner_store

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org_a, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org_a, "alex-kennedy")
        self.author = self.store.actor_from_user_id(self.org_a, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org_a, "dana-reed")

    def _complete(self, name, **overrides):
        payload = {
            "name": name, "vendor": "Acme", "purpose": "Summarises tickets", "data_classes": ["Support content"],
            "owner_user_id": "priya-raman", "risk": "medium", "human_review": True,
        }
        payload.update(overrides)
        return api.create_system(self.store, self.author, self.org_a, payload)

    def test_new_system_starts_unreviewed_with_its_gaps_listed(self):
        system = api.create_system(self.store, self.author, self.org_a, {"name": "Bare record"})
        self.assertEqual(system["status"], "not_reviewed")
        self.assertIn("Assign an owner", system["approval_gaps"])
        self.assertIn("Document the purpose", system["approval_gaps"])
        self.assertFalse(system["can"]["approve"]["allowed"])

    def test_employee_cannot_add_systems(self):
        with self.assertRaises(PermissionError_):
            api.create_system(self.store, self.employee, self.org_a, {"name": "Shadow tool"})

    def test_duplicate_names_are_refused_case_insensitively(self):
        self._complete("Duplicate check")
        with self.assertRaises(ValidationError):
            api.create_system(self.store, self.author, self.org_a, {"name": "duplicate CHECK"})

    def test_approval_needs_an_open_review(self):
        system = self._complete("Needs review first")
        with self.assertRaises(ConflictError):
            api.approve(self.store, self.approver, self.org_a, system["id"])

    def test_owner_cannot_approve_their_own_system(self):
        system = self._complete("Self approval", owner_user_id="alex-kennedy")
        api.start_review(self.store, self.author, self.org_a, system["id"])
        with self.assertRaises(PermissionError_):
            api.approve(self.store, self.approver, self.org_a, system["id"])

    def test_high_risk_without_human_review_cannot_be_approved(self):
        system = self._complete("Unsupervised", risk="high", human_review=False)
        api.start_review(self.store, self.author, self.org_a, system["id"])
        with self.assertRaises(ConflictError) as raised:
            api.approve(self.store, self.approver, self.org_a, system["id"])
        self.assertIn("human review", str(raised.exception))

    def test_training_on_customer_data_needs_a_justification(self):
        system = self._complete("Trains on tickets", trains_on_customer_data=True)
        api.start_review(self.store, self.author, self.org_a, system["id"])
        with self.assertRaises(ConflictError):
            api.approve(self.store, self.approver, self.org_a, system["id"])
        api.update_system(self.store, self.author, self.org_a, system["id"], {
            "training_justification": "Contract DPA section 4 permits model improvement on pseudonymised tickets.",
        })
        approved = api.approve(self.store, self.approver, self.org_a, system["id"])
        self.assertEqual(approved["status"], "approved")

    def test_approval_records_who_and_when(self):
        system = self._complete("Recorded approval")
        api.start_review(self.store, self.author, self.org_a, system["id"])
        approved = api.approve(self.store, self.approver, self.org_a, system["id"], "Looks fine")
        self.assertEqual(approved["decided_by_name"], "Alex Kennedy")
        self.assertIsNotNone(approved["reviewed_at"])
        self.assertFalse(approved["review_overdue"])
        events = self.store.audit_events(self.org_a, "ai_system", str(system["id"]))
        self.assertIn("ai_system.approve", [event["action"] for event in events])

    def test_changing_data_handling_withdraws_approval(self):
        system = self._complete("Withdrawn on change")
        api.start_review(self.store, self.author, self.org_a, system["id"])
        api.approve(self.store, self.approver, self.org_a, system["id"])
        renamed = api.update_system(self.store, self.author, self.org_a, system["id"], {"vendor": "Acme Corp"})
        self.assertEqual(renamed["status"], "approved")
        changed = api.update_system(self.store, self.author, self.org_a, system["id"], {
            "data_classes": ["Support content", "Payment card data"],
        })
        self.assertEqual(changed["status"], "in_review")
        self.assertIsNone(changed["decided_by_name"])

    def test_restricting_needs_an_approver_and_a_reason(self):
        system = self._complete("Restrict me")
        with self.assertRaises(PermissionError_):
            api.restrict(self.store, self.author, self.org_a, system["id"], "No")
        with self.assertRaises(ValidationError):
            api.restrict(self.store, self.approver, self.org_a, system["id"], "  ")
        restricted = api.restrict(self.store, self.approver, self.org_a, system["id"], "Vendor failed review")
        self.assertEqual(restricted["status"], "restricted")
        self.assertEqual(restricted["decision_reason"], "Vendor failed review")

    def test_only_an_unreviewed_system_can_be_deleted(self):
        keep = self._complete("Has history")
        api.start_review(self.store, self.author, self.org_a, keep["id"])
        with self.assertRaises(ConflictError):
            api.delete_system(self.store, self.author, self.org_a, keep["id"])
        scratch = self._complete("Mistaken entry")
        self.assertEqual(api.delete_system(self.store, self.author, self.org_a, scratch["id"]), {"deleted": str(scratch["id"])})

    def test_controls_link_by_code_and_unlink(self):
        system = self._complete("Linked system")
        linked = api.link_control(self.store, self.author, self.org_a, system["id"], "8.4.2")
        self.assertEqual([control["code"] for control in linked["controls"]], ["8.4.2"])
        control_id = linked["controls"][0]["id"]
        unlinked = api.unlink_control(self.store, self.author, self.org_a, system["id"], control_id)
        self.assertEqual(unlinked["controls"], [])

    def test_seeded_samples_follow_the_rules(self):
        systems = {item["name"]: item for item in api.list_systems(self.store, self.admin, self.org_a)}
        self.assertEqual(systems["Meeting transcription"]["status"], "restricted")
        self.assertEqual(systems["Code completion"]["status"], "approved")
        self.assertEqual(systems["Fraud scoring model"]["status"], "in_review")
        self.assertIn("Justify training on customer data", systems["Fraud scoring model"]["approval_gaps"])
        self.assertEqual(systems["Contract clause extraction"]["origin"], "sample")

    def test_records_are_isolated_per_org(self):
        self._complete("Org A only")
        admin_b = self.store.actor_from_user_id(self.org_b, "org-b-admin")
        self.assertEqual(api.list_systems(self.store, admin_b, self.org_b), [])


class AiSystemsPurgeTestCase(unittest.TestCase):
    def test_purge_removes_sample_systems_and_keeps_user_ones(self):
        migrated_database(test_dsn())
        store = AppStore(test_dsn())
        store.migrate()
        with store.read(org_id=None) as connection:
            org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(store, org_id=org)
        admin = store.actor_from_user_id(org, "venkatesh")
        api.create_system(store, admin, org, {"name": "Kept after purge"})
        seeder.purge_samples(store, org_id=org)
        with store.read(org_id=org) as connection:
            names = [row["name"] for row in connection.execute("SELECT name FROM ai_systems").fetchall()]
        self.assertEqual(names, ["Kept after purge"])


if __name__ == "__main__":
    unittest.main()
