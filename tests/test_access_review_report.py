"""Access review report (PCI DSS 7.2.4): every account and what it can do, built
from live records at generation time, admin-only, and never carrying a secret."""

import csv
import hashlib
import io
import json
import unittest

from src.appstore import admin as admin_api
from src.appstore import auth as auth_api
from src.appstore import reports as api
from src.appstore import roles as roles_api
from src.appstore import seed as seeder
from src.appstore.errors import PermissionError_
from src.appstore.permissions import PERMISSIONS, ROLE_PERMISSIONS
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

SSO_SUBJECT = "idp-subject-for-access-review-test"


class AccessReviewReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner_store = AppStore(test_dsn())
        cls.owner_store.migrate()
        with cls.owner_store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            other = str(connection.execute("INSERT INTO org (name) VALUES ('Other') RETURNING id").fetchone()["id"])
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES ('outsider', %s, 'Outsider', 'outsider@example.test', 'admin', 1, 'user', '2026-09-30T00:00:00Z')",
                (other,),
            )
            connection.commit()
        seeder.seed(cls.owner_store, org_id=cls.org)
        with cls.owner_store.read(org_id=None) as connection:
            # One account per other sign-in method: SSO only, neither, and both.
            connection.execute("UPDATE users SET password_hash = NULL, sso_provider = 'entra', sso_subject = %s "
                               "WHERE id = 'security'", (SSO_SUBJECT,))
            connection.execute("UPDATE users SET password_hash = NULL WHERE id = 'people'")
            connection.execute("UPDATE users SET sso_provider = 'entra', sso_subject = %s WHERE id = 'engineering'",
                               (SSO_SUBJECT + "-2",))
            connection.commit()
        cls.store = AppStore(test_app_dsn())
        admin = cls.store.actor_from_user_id(cls.org, "venkatesh")
        cls.role = roles_api.create_role(cls.store, admin, cls.org, {
            "name": "Vendor manager", "permissions": ["vendors:read", "vendors:write", "risks:read"],
        })
        admin_api.update_user(cls.store, admin, cls.org, "ben-aldridge", {"role": cls.role["key"]})
        admin_api.update_user(cls.store, admin, cls.org, "dana-reed", {"active": False})
        _actor, cls.token, _org = auth_api.login_with_password(
            cls.store, "priya.raman@example.test", seeder.DEV_PASSWORD, "tests"
        )

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.owner = self.store.actor_from_user_id(self.org, "priya-raman")

    def generate(self, fmt="csv"):
        return api.generate(self.store, self.admin, self.org, "access-review", fmt)

    def rows_by_email(self):
        return {row["Email"]: row for row in csv.DictReader(io.StringIO(self.generate()["content"]))}

    def test_an_admin_gets_every_active_and_inactive_account(self):
        with self.owner_store.read(org_id=None) as connection:
            accounts = {row["email"]: row["active"] for row in connection.execute(
                "SELECT email, active FROM users WHERE org_id = %s", (self.org,)
            ).fetchall()}
        self.assertIn(0, accounts.values())
        rows = self.rows_by_email()
        self.assertEqual(set(rows), set(accounts))
        self.assertNotIn("outsider@example.test", rows)
        self.assertEqual(rows["dana.reed@example.test"]["Active"], "no")
        self.assertEqual(rows["venkatesh@example.test"]["Active"], "yes")

        payload = json.loads(self.generate("json")["content"])
        self.assertEqual(payload["report"]["period"], "snapshot")
        self.assertEqual(payload["report"]["row_count"], len(accounts))
        self.assertEqual({row["Email"] for row in payload["rows"]}, set(accounts))

    def test_roles_show_their_name_permission_count_and_administration(self):
        rows = self.rows_by_email()
        custom = rows["ben.aldridge@example.test"]
        self.assertEqual((custom["Role"], custom["Role key"]), ("Vendor manager", self.role["key"]))
        self.assertEqual(custom["Permissions"], "3")
        self.assertEqual(custom["Administration access"], "no")
        admin = rows["venkatesh@example.test"]
        self.assertEqual((admin["Role"], admin["Permissions"], admin["Administration access"]),
                         ("Admin", str(len(PERMISSIONS)), "yes"))
        owner = rows["priya.raman@example.test"]
        self.assertEqual((owner["Role"], owner["Permissions"], owner["Administration access"]),
                         ("Owner", str(len(ROLE_PERMISSIONS["owner"])), "no"))

    def test_sign_in_method_and_last_sign_in_come_from_live_records(self):
        rows = self.rows_by_email()
        self.assertEqual(rows["priya.raman@example.test"]["Sign-in method"], "Password")
        self.assertEqual(rows["security@example.test"]["Sign-in method"], "SSO")
        self.assertEqual(rows["people@example.test"]["Sign-in method"], "None")
        self.assertEqual(rows["engineering@example.test"]["Sign-in method"], "Password and SSO")
        with self.owner_store.read(org_id=None) as connection:
            signed_in = connection.execute(
                "SELECT MAX(at) AS at FROM audit_events WHERE actor_user_id = 'priya-raman' AND action = 'auth.login'"
            ).fetchone()["at"]
        self.assertTrue(signed_in)
        self.assertEqual(rows["priya.raman@example.test"]["Last sign-in"], signed_in)
        self.assertEqual(rows["dana.reed@example.test"]["Last sign-in"], "")

    def test_a_non_admin_is_refused(self):
        with self.assertRaises(PermissionError_):
            api.generate(self.store, self.owner, self.org, "access-review", "csv")
        listed = {item["key"]: item for item in api.list_reports(self.store, self.owner, self.org)}
        self.assertEqual(listed["access-review"]["can_run"],
                         {"allowed": False, "reason": "Only an admin can export the access review"})
        run = self.generate()["run"]
        with self.assertRaises(PermissionError_):
            api.get_run(self.store, self.owner, self.org, run["id"])
        self.assertNotIn(run["id"], [item["id"] for item in api.list_runs(self.store, self.owner, self.org)])

    def test_no_secret_reaches_the_output(self):
        with self.owner_store.read(org_id=None) as connection:
            hashes = [row["password_hash"] for row in connection.execute(
                "SELECT password_hash FROM users WHERE org_id = %s AND password_hash IS NOT NULL", (self.org,)
            ).fetchall()]
        self.assertTrue(hashes)
        secrets = hashes + [SSO_SUBJECT, self.token, hashlib.sha256(self.token.encode("utf-8")).hexdigest()]
        for fmt in api.FORMATS:
            result = self.generate(fmt)
            stored = api.get_run(self.store, self.admin, self.org, result["run"]["id"])["content"]
            for content in (result["content"], stored):
                for secret in secrets:
                    self.assertNotIn(secret, content)
        header = [name.lower() for name, _ in api._BY_KEY["access-review"]["columns"]]
        for word in ("password", "hash", "subject", "token", "secret"):
            self.assertFalse([name for name in header if word in name], word)


if __name__ == "__main__":
    unittest.main()
