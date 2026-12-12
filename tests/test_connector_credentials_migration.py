import unittest

from src.appstore.store import AppStore
from tests import pg_helper


class TestConnectorCredentialsMigration(unittest.TestCase):
    def setUp(self):
        self.super_dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.super_dsn)
        AppStore(self.super_dsn).migrate()
        # Use test_app_dsn() for RLS enforcement (non-superuser role)
        self.store = AppStore(pg_helper.test_app_dsn())
        # Use superuser store to create orgs
        with AppStore(self.super_dsn).read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()

    def test_pgcrypto_round_trips_a_secret(self):
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, secret, updated_at) "
                    "VALUES (%s, 'entra', '{}', pgp_sym_encrypt(%s, %s), '2026-01-01T00:00:00Z')",
                    (self.org_a, "top-secret-value", "test-passphrase"),
                )
                cur.execute(
                    "SELECT pgp_sym_decrypt(secret, %s) AS plaintext FROM connector_credentials "
                    "WHERE org_id = %s AND provider_id = 'entra'",
                    ("test-passphrase", self.org_a),
                )
                self.assertEqual(cur.fetchone()["plaintext"], "top-secret-value")
            connection.commit()

    def test_rls_hides_the_other_orgs_row(self):
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at) "
                    "VALUES (%s, 'github', '{}', '2026-01-01T00:00:00Z')",
                    (self.org_a,),
                )
            connection.commit()
        with self.store.read(org_id=self.org_b) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT * FROM connector_credentials WHERE provider_id = 'github'")
                self.assertIsNone(cur.fetchone())

    def test_unique_constraint_on_org_and_provider(self):
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at) "
                    "VALUES (%s, 'cloudflare', '{}', '2026-01-01T00:00:00Z')",
                    (self.org_a,),
                )
                with self.assertRaises(Exception):
                    cur.execute(
                        "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at) "
                        "VALUES (%s, 'cloudflare', '{}', '2026-01-01T00:00:00Z')",
                        (self.org_a,),
                    )


if __name__ == "__main__":
    unittest.main()
