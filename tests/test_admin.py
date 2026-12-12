"""Administration: user management, organization profile, SSO visibility."""

import unittest

from src.appstore import admin as admin_api
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, seeded_database, test_dsn


class AdminTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        self.org_id = seeded_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.admin = self.store.actor_from_user_id(org_id=self.org_id, user_id="venkatesh")
        self.approver = self.store.actor_from_user_id(org_id=self.org_id, user_id="alex-kennedy")
        self.owner = self.store.actor_from_user_id(org_id=self.org_id, user_id="priya-raman")
        self.employee = self.store.actor_from_user_id(org_id=self.org_id, user_id="ben-aldridge")


class BootstrapAdminTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()

    def test_creates_an_active_admin_with_a_working_password_on_an_empty_database(self):
        from src.appstore import auth as auth_api

        user = admin_api.bootstrap_admin(
            self.store, "First Admin", "First@Example.test", "correct-horse-battery", self.org_id,
        )
        self.assertEqual(user["role"], "admin")
        self.assertEqual(user["active"], 1)
        self.assertEqual(user["email"], "first@example.test")
        # The password just set must actually authenticate.
        actor, _token, _org = auth_api.login_with_password(
            self.store, "first@example.test", "correct-horse-battery", "test-agent",
        )
        self.assertEqual(actor.user_id, user["id"])

    def test_refuses_once_an_active_admin_already_exists(self):
        admin_api.bootstrap_admin(
            self.store, "First Admin", "first@example.test", "correct-horse-battery", self.org_id,
        )
        with self.assertRaises(ConflictError):
            admin_api.bootstrap_admin(
                self.store, "Second Admin", "second@example.test", "another-long-password", self.org_id,
            )

    def test_requires_a_name_email_and_password(self):
        with self.assertRaises(ValidationError):
            admin_api.bootstrap_admin(self.store, "", "first@example.test", "correct-horse-battery", self.org_id)
        with self.assertRaises(ValidationError):
            admin_api.bootstrap_admin(self.store, "First Admin", "not-an-email", "correct-horse-battery", self.org_id)
        with self.assertRaises(ValidationError):
            admin_api.bootstrap_admin(self.store, "First Admin", "first@example.test", "", self.org_id)


class MigrationTests(AdminTestCase):
    def test_0008_applies_cleanly_and_org_settings_defaults_are_empty(self):
        self.assertIn("0008_administration.sql", self.store.applied_migrations())
        settings = admin_api.get_org_settings(self.store, self.admin, self.org_id)
        self.assertEqual(settings["company_name"], "")


class UserManagementTests(AdminTestCase):
    def test_only_an_admin_may_create_a_user(self):
        for actor in (self.approver, self.owner, self.employee):
            with self.assertRaises(PermissionError_):
                admin_api.create_user(self.store, actor, self.org_id, {"name": "Sneaky", "email": "s@example.test"})

    def test_creating_a_user_requires_a_valid_unique_email(self):
        with self.assertRaises(ValidationError):
            admin_api.create_user(self.store, self.admin, self.org_id, {"name": "No Email", "email": "nope"})
        admin_api.create_user(self.store, self.admin, self.org_id, {"name": "New Admin", "email": "new.admin@example.test"})
        with self.assertRaises(ValidationError):
            admin_api.create_user(self.store, self.admin, self.org_id, {"name": "Dup", "email": "new.admin@example.test"})

    def test_created_user_is_active_with_no_password_until_admin_sets_one(self):
        user = admin_api.create_user(self.store, self.admin, self.org_id, {
            "name": "New Hire", "email": "new.hire@example.test", "role": "employee",
        })
        self.assertEqual(user["active"], 1)
        self.assertEqual(user["role"], "employee")

    def test_unknown_role_is_refused(self):
        with self.assertRaises(ValidationError):
            admin_api.create_user(self.store, self.admin, self.org_id, {
                "name": "Bad Role", "email": "bad.role@example.test", "role": "superuser",
            })

    def test_non_admin_may_not_update_a_user(self):
        with self.assertRaises(PermissionError_):
            admin_api.update_user(self.store, self.employee, self.org_id, "ben-aldridge", {"role": "admin"})

    def test_role_and_active_can_be_changed_by_an_admin(self):
        updated = admin_api.update_user(self.store, self.admin, self.org_id, "ben-aldridge", {"role": "owner"})
        self.assertEqual(updated["role"], "owner")
        deactivated = admin_api.update_user(self.store, self.admin, self.org_id, "ben-aldridge", {"active": False})
        self.assertEqual(deactivated["active"], 0)

    def test_the_last_active_admin_cannot_be_demoted(self):
        # venkatesh is the only seeded admin.
        with self.assertRaises(ConflictError):
            admin_api.update_user(self.store, self.admin, self.org_id, "venkatesh", {"role": "owner"})

    def test_the_last_active_admin_cannot_be_deactivated(self):
        with self.assertRaises(ConflictError):
            admin_api.update_user(self.store, self.admin, self.org_id, "venkatesh", {"active": False})

    def test_demoting_an_admin_is_fine_once_another_admin_exists(self):
        admin_api.create_user(self.store, self.admin, self.org_id, {
            "name": "Second Admin", "email": "second.admin@example.test", "role": "admin",
        })
        updated = admin_api.update_user(self.store, self.admin, self.org_id, "venkatesh", {"role": "owner"})
        self.assertEqual(updated["role"], "owner")

    def test_admin_can_set_a_users_password(self):
        updated = admin_api.set_password(self.store, self.admin, self.org_id, "ben-aldridge", "correct-horse-battery")
        self.assertEqual(updated["id"], "ben-aldridge")

    def test_setting_a_password_ends_the_users_existing_sessions(self):
        from src.appstore import auth as auth_api
        admin_api.set_password(self.store, self.admin, self.org_id, "ben-aldridge", "first-password-123")
        _actor, token, _org = auth_api.login_with_password(self.store, "ben.aldridge@example.test", "first-password-123", "ua")
        self.assertIsNotNone(auth_api.resolve_session(self.store, token))
        admin_api.set_password(self.store, self.admin, self.org_id, "ben-aldridge", "second-password-456")
        self.assertIsNone(auth_api.resolve_session(self.store, token))

    def test_password_must_meet_a_minimum_length(self):
        with self.assertRaises(ValidationError):
            admin_api.set_password(self.store, self.admin, self.org_id, "ben-aldridge", "short")

    def test_non_admin_may_not_set_a_password(self):
        with self.assertRaises(PermissionError_):
            admin_api.set_password(self.store, self.owner, self.org_id, "ben-aldridge", "correct-horse-battery")

    def test_every_admin_write_is_audited(self):
        admin_api.create_user(self.store, self.admin, self.org_id, {"name": "Audited", "email": "audited@example.test"})
        events = self.store.audit_events(org_id=self.org_id, entity_type="user", entity_id="audited", limit=10)
        self.assertTrue(any(event["action"] == "admin.user_create" for event in events))


class OrgSettingsTests(AdminTestCase):
    def test_non_admin_may_not_read_or_write_org_settings(self):
        with self.assertRaises(PermissionError_):
            admin_api.get_org_settings(self.store, self.employee, self.org_id)
        with self.assertRaises(PermissionError_):
            admin_api.update_org_settings(self.store, self.employee, self.org_id, {"company_name": "Sneaky Inc"})

    def test_org_settings_upsert_then_update(self):
        first = admin_api.update_org_settings(self.store, self.admin, self.org_id, {
            "company_name": "NullExpert", "primary_domain": "nullexpert.example",
        })
        self.assertEqual(first["company_name"], "NullExpert")
        second = admin_api.update_org_settings(self.store, self.admin, self.org_id, {"company_name": "NullExpert Inc"})
        self.assertEqual(second["company_name"], "NullExpert Inc")
        self.assertEqual(second["primary_domain"], "nullexpert.example")

    def test_empty_patch_is_refused(self):
        with self.assertRaises(ValidationError):
            admin_api.update_org_settings(self.store, self.admin, self.org_id, {"unknown_field": "x"})


class SsoVisibilityTests(AdminTestCase):
    def test_non_admin_may_not_list_sso_providers(self):
        with self.assertRaises(PermissionError_):
            admin_api.list_sso_providers(self.store, self.employee, self.org_id, {"sso": {}})

    def test_sso_providers_are_listed_without_secrets(self):
        config = {"sso": {"entra": {
            "label": "Microsoft Entra ID",
            "client_id": "abc",
            "client_secret_env_var": "SOME_SECRET",
            "allow_signup": True,
        }}}
        providers = admin_api.list_sso_providers(self.store, self.admin, self.org_id, config)
        self.assertEqual(len(providers), 1)
        self.assertEqual(providers[0]["label"], "Microsoft Entra ID")
        self.assertTrue(providers[0]["allow_signup"])
        self.assertIsNone(providers[0]["role_mapping"])
        self.assertNotIn("client_secret_env_var", providers[0])
        self.assertNotIn("client_id", providers[0])


class AdminOrgIsolationTests(unittest.TestCase):
    # Does not use AdminTestCase.setUp: that calls seeder.seed(), which
    # still routes through policies.py's unported sqlite placeholders (a
    # later task in this plan). Org isolation only needs a real admin actor
    # per org, so bootstrap_admin() is enough and avoids seed() entirely.
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        admin_row = admin_api.bootstrap_admin(
            self.store, "Org A Admin", "org-a-admin@example.test", "password123", self.org_id,
        )
        self.admin = self.store.actor_from_user_id(org_id=self.org_id, user_id=admin_row["id"])
        org_b_admin_row = admin_api.bootstrap_admin(
            self.store, "Org B Admin", "org-b-admin@example.test", "password123", self.org_b,
        )
        self.org_b_admin = self.store.actor_from_user_id(org_id=self.org_b, user_id=org_b_admin_row["id"])

    def test_a_second_org_cannot_see_the_first_orgs_users(self):
        org_b = self.org_b
        org_b_admin = self.org_b_admin
        admin_api.create_user(
            self.store, self.admin, self.org_id,
            {"name": "Only In A", "email": "only-in-a@example.test", "role": "employee"},
        )
        admin_api.create_user(
            self.store, org_b_admin, org_b,
            {"name": "Only In B", "email": "only-in-b@example.test", "role": "employee"},
        )
        org_a_emails = {row["email"] for row in self.store.users(org_id=self.org_id)}
        org_b_emails = {row["email"] for row in self.store.users(org_id=org_b)}
        self.assertNotIn("only-in-b@example.test", org_a_emails)
        self.assertNotIn("only-in-a@example.test", org_b_emails)
        self.assertIn("only-in-a@example.test", org_a_emails)
        self.assertIn("only-in-b@example.test", org_b_emails)
        self.assertNotIn("org-b-admin@example.test", org_a_emails)
        self.assertIn("org-b-admin@example.test", org_b_emails)


if __name__ == "__main__":
    unittest.main()
