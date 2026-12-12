import unittest
from io import StringIO
from unittest.mock import patch

from src.appstore import auth as auth_api
from src.appstore import cli
from tests.pg_helper import migrated_database, test_dsn


class TestCliOrgCommands(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        store = cli.build_store()
        store.dsn = self.dsn
        self.patcher = patch("src.appstore.cli.build_store", return_value=store)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        store.migrate()

    def test_create_org_prints_the_new_org_id(self):
        buf = StringIO()
        with patch("sys.stdout", buf):
            code = cli.main(["create-org", "Acme Inc"])
        self.assertEqual(code, 0)
        self.assertIn("Created org", buf.getvalue())
        self.assertIn("Acme Inc", buf.getvalue())

    def test_create_admin_requires_an_existing_org(self):
        out, err = StringIO(), StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err), \
                patch("getpass.getpass", side_effect=["pw123456", "pw123456"]):
            code = cli.main(["create-admin", "admin@acme.com", "Admin Name", "--org", "00000000-0000-0000-0000-000000000000"])
        self.assertNotEqual(code, 0)
        self.assertIn("org", (out.getvalue() + err.getvalue()).lower())

    def test_passwd_updates_an_existing_users_password(self):
        create_out = StringIO()
        with patch("sys.stdout", create_out):
            code = cli.main(["create-org", "Acme Inc"])
        self.assertEqual(code, 0)
        org_id = create_out.getvalue().strip().split(" ")[2]

        with patch("sys.stdout", StringIO()), patch("getpass.getpass", side_effect=["pw123456", "pw123456"]):
            code = cli.main(["create-admin", "admin@acme.com", "Admin Name", "--org", org_id])
        self.assertEqual(code, 0)

        out = StringIO()
        with patch("sys.stdout", out), patch("getpass.getpass", side_effect=["newpass123", "newpass123"]):
            code = cli.main(["passwd", "admin@acme.com"])
        self.assertEqual(code, 0)
        self.assertIn("updated", out.getvalue().lower())

        store = cli.build_store()
        with store.read(org_id=None) as connection:
            row = connection.execute(
                "SELECT password_hash FROM users WHERE email = %s", ("admin@acme.com",)
            ).fetchone()
        self.assertTrue(auth_api.verify_password("newpass123", row["password_hash"]))


if __name__ == "__main__":
    unittest.main()
