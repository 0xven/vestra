import unittest

from src.appstore.seed_compliance import sync_catalogs
from src.appstore.store import Actor, AppStore, utc_now
from tests.pg_helper import migrated_database, test_dsn

EXPECTED_CC6_1_MODULES = [
    "entra_mfa_coverage",
    "entra_password_policy",
    "github_org_two_factor",
    "github_secret_scanning",
    "aws_iam_mfa_root",
    "aws_rds_encryption",
    "okta_mfa_enforcement",
    "gws_two_step_verification",
    "slack_workspace_security",
    "digitalocean_database_security",
    "auth0_mfa_policy",
    "auth0_attack_protection",
    "jumpcloud_user_mfa",
    "onelogin_mfa_users",
    "gitlab_group_two_factor",
    "bitbucket_workspace_access",
    "sentry_org_security_controls",
    "snowflake_mfa_and_network_policy",
    "mcp_server_governance",
]

EXPECTED_CC6_7_MODULES = [
    "cloudflare_tls_minimum",
    "cloudflare_always_use_https",
    "azure_storage_security",
    "fastly_tls_configuration",
    "mongodb_atlas_cluster_security",
    "stripe_webhook_tls_security",
]


class SyncCatalogsSeedsSoc2ControlsTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                # sync_catalogs' frameworks row hardcodes owner_user_id='venkatesh'
                # (a pre-existing limitation, not this task's to fix); satisfy the
                # FK the same way tests/test_controls_org_scoping.py's setUp does.
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at) VALUES "
                    "('venkatesh', %s, 'Venkatesh', 've@example.test', 'admin', 1, %s)",
                    (self.org_id, utc_now()),
                )
            connection.commit()

    def test_sync_catalogs_seeds_real_soc2_controls_not_a_stub(self):
        now = utc_now()
        counts = sync_catalogs(self.store, now, self.org_id)
        self.assertGreater(counts["controls"], 0)

        with self.store.read(org_id=self.org_id) as connection:
            rows = connection.execute(
                "SELECT code FROM controls WHERE org_id = %s AND framework_id = %s",
                (self.org_id, "soc2::%s" % self.org_id),
            ).fetchall()
        codes = {row["code"] for row in rows}
        self.assertIn("CC6.1", codes)
        self.assertEqual(len(codes), 61)
        self.assertNotIn("CC6.9", codes)

    def test_sync_catalogs_refreshes_a_pre_existing_stub_frameworks_row(self):
        row_id = "soc2::%s" % self.org_id
        now = utc_now()
        with self.store.write(
            Actor.system(), "test.setup", "framework", row_id, org_id=self.org_id, summary="seed stub",
        ) as connection:
            connection.execute(
                "INSERT INTO frameworks (id, org_id, name, version, description, status, scope_note, "
                "owner_user_id, origin, created_at, updated_at) VALUES "
                "(%s, %s, 'SOC 2', '', %s, 'not_started', '', 'venkatesh', 'sample', %s, %s)",
                (
                    row_id, self.org_id,
                    "Trust services criteria. Controls are not mapped in this workspace yet.",
                    now, now,
                ),
            )

        sync_catalogs(self.store, utc_now(), self.org_id)

        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT description, status FROM frameworks WHERE id = %s AND org_id = %s",
                (row_id, self.org_id),
            ).fetchone()
        self.assertEqual(row["status"], "in_scope")
        self.assertNotIn("not mapped", row["description"])

    def _framework_row(self):
        return "soc2::%s" % self.org_id

    def _insert_retired_criterion(self, origin="sample"):
        """A pre-existing org that synced the old catalog still has CC6.9.

        `origin` is 'sample' for a database from before migration 0034 and
        'catalog' once that migration (or a newer sync) has labelled the row.
        """
        sync_catalogs(self.store, utc_now(), self.org_id)
        now = utc_now()
        control_id = "soc2-CC6.9::%s" % self.org_id
        with self.store.write(
            Actor.system(), "test.setup", "control", control_id, org_id=self.org_id, summary="old catalog row",
        ) as connection:
            connection.execute(
                "INSERT INTO controls (id, org_id, framework_id, requirement_id, code, title, description, "
                "implementation_status, automation, check_module, notes, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, 'CC6.9', 'Old subdivision', '', 'in_progress', 'automatable', "
                "'entra_password_policy', '', %s, %s, %s)",
                (control_id, self.org_id, self._framework_row(), "soc2-cc6::%s" % self.org_id, origin, now, now),
            )
        return control_id

    def test_sync_retires_a_removed_criterion_without_deleting_it(self):
        control_id = self._insert_retired_criterion()

        counts = sync_catalogs(self.store, utc_now(), self.org_id)
        self.assertEqual(counts["controls_retired"], 1)

        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT implementation_status, exception_note, check_module FROM controls "
                "WHERE id = %s AND org_id = %s", (control_id, self.org_id),
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["implementation_status"], "not_applicable")
        self.assertTrue(row["exception_note"].startswith("Retired from the catalog"))
        self.assertIsNone(row["check_module"])

        again = sync_catalogs(self.store, utc_now(), self.org_id)
        self.assertEqual(again["controls_retired"], 0)
        self.assertEqual(again["controls"], 0)

    def test_sync_retires_a_removed_catalog_origin_criterion(self):
        """The same retirement for a row labelled 'catalog' (migration 0034, or
        created by this sync before the criterion left the catalog)."""
        control_id = self._insert_retired_criterion(origin="catalog")

        counts = sync_catalogs(self.store, utc_now(), self.org_id)
        self.assertEqual(counts["controls_retired"], 1)

        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT implementation_status, exception_note, check_module, check_modules, origin FROM controls "
                "WHERE id = %s AND org_id = %s", (control_id, self.org_id),
            ).fetchone()
        self.assertEqual(row["implementation_status"], "not_applicable")
        self.assertTrue(row["exception_note"].startswith("Retired from the catalog"))
        self.assertIsNone(row["check_module"])
        self.assertEqual(row["check_modules"], [])
        self.assertEqual(row["origin"], "catalog")

        self.assertEqual(sync_catalogs(self.store, utc_now(), self.org_id)["controls_retired"], 0)

    def test_sync_labels_the_soc2_framework_and_controls_catalog_and_stores_every_check_module(self):
        sync_catalogs(self.store, utc_now(), self.org_id)
        with self.store.read(org_id=self.org_id) as connection:
            framework = connection.execute(
                "SELECT origin FROM frameworks WHERE id = %s AND org_id = %s", (self._framework_row(), self.org_id),
            ).fetchone()
            origins = {row["origin"] for row in connection.execute(
                "SELECT DISTINCT origin FROM controls WHERE org_id = %s AND framework_id = %s",
                (self.org_id, self._framework_row()),
            ).fetchall()}
            multi = connection.execute(
                "SELECT check_module, check_modules FROM controls WHERE org_id = %s AND framework_id = %s "
                "AND code = 'CC6.1'", (self.org_id, self._framework_row()),
            ).fetchone()
        self.assertEqual(framework["origin"], "catalog")
        self.assertEqual(origins, {"catalog"})
        self.assertEqual(multi["check_module"], "entra_mfa_coverage")
        self.assertEqual(multi["check_modules"], EXPECTED_CC6_1_MODULES)

    def test_sync_refreshes_check_modules_on_a_legacy_sample_row_and_a_catalog_row(self):
        sync_catalogs(self.store, utc_now(), self.org_id)
        with self.store.read(org_id=self.org_id) as connection:
            connection.execute(
                "UPDATE controls SET check_modules = '{}'::text[], origin = 'sample' "
                "WHERE org_id = %s AND code = 'CC6.1'", (self.org_id,),
            )
            connection.execute(
                "UPDATE controls SET check_modules = '{}'::text[] WHERE org_id = %s AND code = 'CC6.7'", (self.org_id,),
            )
            connection.commit()

        counts = sync_catalogs(self.store, utc_now(), self.org_id)
        self.assertEqual(counts["controls_updated"], 2)
        with self.store.read(org_id=self.org_id) as connection:
            modules = {row["code"]: row["check_modules"] for row in connection.execute(
                "SELECT code, check_modules FROM controls WHERE org_id = %s AND code IN ('CC6.1', 'CC6.7')",
                (self.org_id,),
            ).fetchall()}
        self.assertEqual(modules["CC6.1"], EXPECTED_CC6_1_MODULES)
        self.assertEqual(modules["CC6.7"], EXPECTED_CC6_7_MODULES)

    def test_sync_never_retires_a_user_created_control(self):
        sync_catalogs(self.store, utc_now(), self.org_id)
        now = utc_now()
        control_id = "custom-1::%s" % self.org_id
        with self.store.write(
            Actor.system(), "test.setup", "control", control_id, org_id=self.org_id, summary="user control",
        ) as connection:
            connection.execute(
                "INSERT INTO controls (id, org_id, framework_id, code, title, implementation_status, origin, "
                "created_at, updated_at) VALUES (%s, %s, %s, 'X-1', 'Custom', 'in_progress', 'user', %s, %s)",
                (control_id, self.org_id, self._framework_row(), now, now),
            )
        counts = sync_catalogs(self.store, utc_now(), self.org_id)
        self.assertEqual(counts["controls_retired"], 0)
        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT implementation_status FROM controls WHERE id = %s AND org_id = %s",
                (control_id, self.org_id),
            ).fetchone()
        self.assertEqual(row["implementation_status"], "in_progress")

    def test_sync_stores_the_first_check_module_for_multi_module_criteria(self):
        sync_catalogs(self.store, utc_now(), self.org_id)
        with self.store.read(org_id=self.org_id) as connection:
            rows = connection.execute(
                "SELECT code, check_module FROM controls WHERE org_id = %s AND framework_id = %s "
                "AND code IN ('CC6.1', 'CC6.7', 'CC1.1')",
                (self.org_id, self._framework_row()),
            ).fetchall()
        modules = {row["code"]: row["check_module"] for row in rows}
        self.assertEqual(modules, {"CC6.1": "entra_mfa_coverage", "CC6.7": "cloudflare_tls_minimum", "CC1.1": None})


if __name__ == "__main__":
    unittest.main()
