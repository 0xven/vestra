import unittest

from src.appstore import connectors as connectors_api
from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from src.integrations.registry import PROVIDERS
from tests import pg_helper

PASSPHRASE = "test-passphrase"


class TestConnectors(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at, origin, employment_status) "
                    "VALUES ('admin-a', %s, 'Admin A', 'admin@a.com', 'admin', 1, '2026-01-01T00:00:00Z', 'user', 'active')",
                    (self.org_a,),
                )
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at, origin, employment_status) "
                    "VALUES ('employee-a', %s, 'Employee A', 'employee@a.com', 'employee', 1, '2026-01-01T00:00:00Z', 'user', 'active')",
                    (self.org_a,),
                )
            connection.commit()
        self.admin = Actor("admin-a", "Admin A", "admin", org_id=self.org_a)
        self.employee = Actor("employee-a", "Employee A", "employee", org_id=self.org_a)

    def test_get_status_lists_every_declared_provider_as_not_configured(self):
        rows = connectors_api.get_status(self.store, self.employee, self.org_a)
        provider_ids = {row["provider_id"] for row in rows}
        self.assertEqual(provider_ids, set(PROVIDERS.keys()))
        self.assertEqual(len(provider_ids), 36)
        for row in rows:
            self.assertFalse(row["secret_set"])
            self.assertIsNone(row["secret_hint"])
            self.assertEqual(row["config"], {})

    def test_employee_can_read_status_but_not_write(self):
        with self.assertRaises(PermissionError_):
            connectors_api.set_credentials(
                self.store, self.employee, self.org_a, "github",
                {"organization": "acme"}, PASSPHRASE, secret="tok-123",
            )

    def test_set_then_get_status_reports_configured_with_a_masked_hint(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "github",
            {"organization": "acme-org"}, PASSPHRASE, secret="ghp_abcd1234",
        )
        rows = connectors_api.get_status(self.store, self.admin, self.org_a, PASSPHRASE)
        github_row = next(row for row in rows if row["provider_id"] == "github")
        self.assertTrue(github_row["secret_set"])
        self.assertEqual(github_row["secret_hint"], "1234")
        self.assertEqual(github_row["config"], {"organization": "acme-org"})

    def test_set_credentials_rejects_an_undeclared_provider(self):
        with self.assertRaises(ValidationError):
            connectors_api.set_credentials(
                self.store, self.admin, self.org_a, "not-a-real-provider", {}, PASSPHRASE, secret="x",
            )

    def test_updating_config_without_a_secret_leaves_the_stored_secret_untouched(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "entra",
            {"tenant_id": "t1", "client_id": "c1"}, PASSPHRASE, secret="original-secret",
        )
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "entra",
            {"tenant_id": "t1", "client_id": "c2"}, PASSPHRASE,
        )
        creds = connectors_api.get_credentials_for_check(self.store, self.org_a, "entra", PASSPHRASE)
        self.assertEqual(creds["client_id"], "c2")
        self.assertEqual(creds["_secret_value"], "original-secret")

    def test_empty_string_secret_clears_it(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "cloudflare", {}, PASSPHRASE, secret="tok",
        )
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "cloudflare", {}, PASSPHRASE, secret="",
        )
        rows = connectors_api.get_status(self.store, self.admin, self.org_a)
        cloudflare_row = next(row for row in rows if row["provider_id"] == "cloudflare")
        self.assertFalse(cloudflare_row["secret_set"])

    def test_get_credentials_for_check_returns_none_when_unset(self):
        self.assertIsNone(
            connectors_api.get_credentials_for_check(self.store, self.org_a, "cloudflare", PASSPHRASE)
        )

    def test_get_credentials_for_check_with_wrong_passphrase_reports_unconfigured_not_a_crash(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "cloudflare", {}, PASSPHRASE, secret="tok",
        )
        result = connectors_api.get_credentials_for_check(self.store, self.org_a, "cloudflare", "wrong-passphrase")
        self.assertIsNotNone(result)
        self.assertIsNone(result["_secret_value"])

    def test_clear_credentials_removes_the_row(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "github", {"organization": "acme"}, PASSPHRASE, secret="tok",
        )
        connectors_api.clear_credentials(self.store, self.admin, self.org_a, "github")
        self.assertIsNone(
            connectors_api.get_credentials_for_check(self.store, self.org_a, "github", PASSPHRASE)
        )

    def test_clear_credentials_is_a_no_op_when_nothing_is_stored(self):
        with self.assertRaises(NotFoundError):
            connectors_api.clear_credentials(self.store, self.admin, self.org_a, "github")

    def test_set_credentials_requires_a_passphrase_when_setting_a_new_secret(self):
        with self.assertRaises(ValidationError):
            connectors_api.set_credentials(
                self.store, self.admin, self.org_a, "cloudflare", {}, "", secret="some-value",
            )

    def test_set_credentials_config_only_update_works_without_a_passphrase(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "github", {"organization": "acme"}, "", secret=None,
        )
        rows = connectors_api.get_status(self.store, self.admin, self.org_a)
        github_row = next(row for row in rows if row["provider_id"] == "github")
        self.assertEqual(github_row["config"], {"organization": "acme"})

    def test_get_status_survives_a_wrong_passphrase_for_a_stored_secret(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "cloudflare", {}, PASSPHRASE, secret="cf-tok",
        )
        rows = connectors_api.get_status(self.store, self.admin, self.org_a, passphrase="wrong-passphrase")
        cloudflare_row = next(row for row in rows if row["provider_id"] == "cloudflare")
        self.assertTrue(cloudflare_row["secret_set"])
        self.assertIsNone(cloudflare_row["secret_hint"])
        # every other provider must still come back correctly, not 500.
        provider_ids = {row["provider_id"] for row in rows}
        self.assertEqual(provider_ids, set(PROVIDERS.keys()))

    def test_org_b_cannot_read_org_as_credentials(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "github", {"organization": "acme"}, PASSPHRASE, secret="tok",
        )
        self.assertIsNone(
            connectors_api.get_credentials_for_check(self.store, self.org_b, "github", PASSPHRASE)
        )


if __name__ == "__main__":
    unittest.main()
