"""Catalog-derived frameworks and controls carry origin 'catalog' (migration 0034).

'sample' means demonstration data everywhere in the product, so real PCI DSS
and SOC 2 content in a production org must not be labelled that way. The ISO 27001
placeholder is demo-only and is added by seed_compliance(), never by sync_catalogs().
"""

import re
import unittest
from pathlib import Path

import psycopg

from src.appstore import seed as seeder
from src.appstore.seed_compliance import sync_catalogs
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import migrated_database, test_dsn

MIGRATION = Path(__file__).resolve().parents[1] / "src" / "appstore" / "migrations" / "0034_catalog_origin.sql"


def new_org(store, name):
    with store.read(org_id=None) as connection:
        org_id = str(connection.execute("INSERT INTO org (name) VALUES (%s) RETURNING id", (name,)).fetchone()["id"])
        connection.commit()
    return org_id


class CatalogOriginTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()

    def origins(self, table, org_id):
        with self.store.read(org_id=org_id) as connection:
            return {
                row["origin"] for row in connection.execute(
                    "SELECT DISTINCT origin FROM %s WHERE org_id = %%s" % table, (org_id,)
                ).fetchall()
            }

    def framework_names(self, org_id):
        with self.store.read(org_id=org_id) as connection:
            return sorted(row["name"] for row in connection.execute(
                "SELECT name FROM frameworks WHERE org_id = %s", (org_id,)
            ).fetchall())

    def test_sync_catalogs_alone_gives_catalog_origin_and_no_iso_placeholder(self):
        org_id = new_org(self.store, "Real Org")
        sync_catalogs(self.store, utc_now(), org_id)
        self.assertEqual(self.framework_names(org_id), ["PCI DSS", "SOC 2"])
        self.assertEqual(self.origins("frameworks", org_id), {"catalog"})
        self.assertEqual(self.origins("controls", org_id), {"catalog"})

    def test_sync_is_idempotent(self):
        org_id = new_org(self.store, "Real Org")
        sync_catalogs(self.store, utc_now(), org_id)
        again = sync_catalogs(self.store, utc_now(), org_id)
        self.assertEqual(
            again,
            {"frameworks": 0, "requirements": 0, "controls": 0, "controls_updated": 0, "controls_retired": 0},
        )

    def test_the_sample_seed_still_adds_the_iso_placeholder_as_sample(self):
        org_id = new_org(self.store, "Sample Org")
        seeder.seed(self.store, org_id=org_id)
        self.assertEqual(self.framework_names(org_id), ["ISO 27001", "PCI DSS", "SOC 2"])
        with self.store.read(org_id=org_id) as connection:
            iso = connection.execute("SELECT origin FROM frameworks WHERE name = 'ISO 27001'").fetchone()
        self.assertEqual(iso["origin"], "sample")
        self.assertEqual(self.origins("controls", org_id) - {"catalog"}, set())

    def test_sync_refreshes_catalog_rows_and_rows_an_older_database_still_marks_sample(self):
        org_id = new_org(self.store, "Old Org")
        sync_catalogs(self.store, utc_now(), org_id)
        with self.store.read(org_id=org_id) as connection:
            connection.execute("UPDATE controls SET title = 'stale' WHERE code = '8.4.2' AND org_id = %s", (org_id,))
            connection.execute(
                "UPDATE controls SET title = 'stale', origin = 'sample' WHERE code = 'CC6.1' AND org_id = %s", (org_id,)
            )
            connection.commit()
        again = sync_catalogs(self.store, utc_now(), org_id)
        self.assertEqual(again["controls_updated"], 2)
        with self.store.read(org_id=org_id) as connection:
            titles = {
                row["code"]: row["title"] for row in connection.execute(
                    "SELECT code, title FROM controls WHERE org_id = %s AND code IN ('8.4.2', 'CC6.1')", (org_id,)
                ).fetchall()
            }
        self.assertNotIn("stale", titles.values())

    def test_purge_samples_resets_unproven_sample_implemented_controls_and_owners(self):
        org_id = new_org(self.store, "Purge KLR-103 Org")
        seeder.seed(self.store, org_id=org_id)
        with self.store.read(org_id=org_id) as connection:
            before = connection.execute(
                "SELECT COUNT(*) AS n FROM controls "
                "WHERE org_id = %s AND origin = 'catalog' AND implementation_status = 'implemented'",
                (org_id,),
            ).fetchone()["n"]
        self.assertGreaterEqual(before, 6)

        result = seeder.purge_samples(self.store, org_id=org_id)
        self.assertGreaterEqual(result["controls_reset"], 6)

        with self.store.read(org_id=org_id) as connection:
            after_impl = connection.execute(
                "SELECT COUNT(*) AS n FROM controls "
                "WHERE org_id = %s AND origin = 'catalog' AND implementation_status = 'implemented'",
                (org_id,),
            ).fetchone()["n"]
            sample_owners = connection.execute(
                "SELECT COUNT(*) AS n FROM controls c "
                "JOIN users u ON u.id = c.owner_user_id AND u.org_id = c.org_id "
                "WHERE c.org_id = %s AND u.origin = 'sample'",
                (org_id,),
            ).fetchone()["n"]
            fw_sample_owners = connection.execute(
                "SELECT COUNT(*) AS n FROM frameworks f "
                "JOIN users u ON u.id = f.owner_user_id AND u.org_id = f.org_id "
                "WHERE f.org_id = %s AND u.origin = 'sample'",
                (org_id,),
            ).fetchone()["n"]
        self.assertEqual(after_impl, 0)
        self.assertEqual(sample_owners, 0)
        self.assertEqual(fw_sample_owners, 0)


class MigrationTests(unittest.TestCase):
    """0034 on a database that is still on the old CHECK and 'sample' labels."""

    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        self.org_id = new_org(self.store, "Migrated Org")
        sync_catalogs(self.store, utc_now(), self.org_id)
        self.connection = psycopg.connect(self.dsn, autocommit=True)
        self.addCleanup(self.connection.close)

    def revert_to_pre_0034(self):
        for table in ("frameworks", "controls"):
            name = "%s_origin_check" % table
            self.connection.execute("ALTER TABLE %s DROP CONSTRAINT %s" % (table, name))
            self.connection.execute("UPDATE %s SET origin = 'sample' WHERE origin = 'catalog'" % table)
            self.connection.execute(
                "ALTER TABLE %s ADD CONSTRAINT %s CHECK (origin IN ('sample', 'user'))" % (table, name)
            )

    def apply(self):
        self.connection.execute(MIGRATION.read_text(encoding="utf-8"))

    def origin_rows(self, table):
        return self.connection.execute(
            "SELECT origin, count(*) FROM %s WHERE org_id = %%s GROUP BY origin" % table, (self.org_id,)
        ).fetchall()

    def check_definitions(self, table):
        return [row[0] for row in self.connection.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid = %s::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%%origin%%'",
            (table,),
        ).fetchall()]

    def test_it_widens_the_check_and_converts_catalog_rows(self):
        self.revert_to_pre_0034()
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.connection.execute("UPDATE frameworks SET origin = 'catalog' WHERE org_id = %s", (self.org_id,))
        self.apply()
        for table in ("frameworks", "controls"):
            self.assertEqual({row[0] for row in self.origin_rows(table)}, {"catalog"})
            definitions = self.check_definitions(table)
            self.assertEqual(len(definitions), 1)
            self.assertIn("catalog", definitions[0])

    def test_it_leaves_user_rows_and_non_catalog_sample_rows_alone(self):
        self.revert_to_pre_0034()
        self.connection.execute(
            "INSERT INTO frameworks (id, org_id, name, origin, created_at, updated_at) VALUES "
            "('iso-27001::%s', %s, 'ISO 27001', 'sample', 'now', 'now'), "
            "('custom::%s', %s, 'Custom', 'user', 'now', 'now')" % (self.org_id, "%s", self.org_id, "%s"),
            (self.org_id, self.org_id),
        )
        self.apply()
        rows = dict(self.connection.execute(
            "SELECT name, origin FROM frameworks WHERE org_id = %s AND name IN ('ISO 27001', 'Custom')", (self.org_id,)
        ).fetchall())
        self.assertEqual(rows, {"ISO 27001": "sample", "Custom": "user"})

    def test_migrate_applies_it_late_to_a_database_that_already_ran_the_later_migrations(self):
        """The line that shipped 0035 to 0044 never had a 0034. The runner keys on the file name, not on a
        high-water mark, so such a database picks 0034 up on its next start, after 0044, instead of skipping it."""
        self.revert_to_pre_0034()
        self.connection.execute("DELETE FROM schema_migrations WHERE version = %s", (MIGRATION.name,))
        store = AppStore(self.dsn)
        before = store.applied_migrations()
        self.assertNotIn(MIGRATION.name, before)
        self.assertTrue(any(name > MIGRATION.name for name in before), "later migrations are already applied")

        self.assertEqual(store.migrate(), [MIGRATION.name])

        for table in ("frameworks", "controls"):
            self.assertEqual({row[0] for row in self.origin_rows(table)}, {"catalog"})
            self.assertEqual(len(self.check_definitions(table)), 1)
        self.assertEqual(store.migrate(), [])

    def test_running_it_twice_changes_nothing(self):
        self.revert_to_pre_0034()
        self.apply()
        before = {t: sorted(self.origin_rows(t)) for t in ("frameworks", "controls")}
        self.apply()
        self.assertEqual({t: sorted(self.origin_rows(t)) for t in ("frameworks", "controls")}, before)
        for table in ("frameworks", "controls"):
            self.assertEqual(len(self.check_definitions(table)), 1)

    def test_it_grants_nothing(self):
        text = re.sub(r"--[^\n]*", "", MIGRATION.read_text(encoding="utf-8"))
        self.assertNotRegex(text, r"(?i)\bGRANT\b")


if __name__ == "__main__":
    unittest.main()
