"""What the runtime role may do to each table, checked against the catalog.

Row-level security and the append-only REVOKEs only hold if the role that
serves requests (`nullexpert_app`) cannot step around them. TRUNCATE ignores
both, which is why 0032 revokes it. This fails if a later migration's
`GRANT ALL` brings it back, or if an append-only table regains UPDATE or
DELETE.

The role used to be called `fides_app` (renamed by 0033, KLR-093). 0033
transfers the old role's privileges instead of renaming it, so the second
half of this file replays migrations 0001-0032, runs 0033, and proves the new
role ends up with exactly what the old one held and the old one with nothing.
"""

import unittest

import psycopg
from psycopg import sql

from src.appstore.store import MIGRATIONS_DIR, AppStore
from tests.pg_helper import fresh_database, test_app_dsn, test_dsn

RUNTIME_ROLE = "nullexpert_app"
LEGACY_ROLE = "fides_app"
MIGRATION_0033 = MIGRATIONS_DIR / "0033_rename_app_role.sql"

APPEND_ONLY = ("audit_events", "evidence_snapshots")
# A run updates its own status (0017) but is never deleted.
NEVER_DELETED = APPEND_ONLY + ("check_runs",)
# Rows are immutable once stored (0030/0031); vendor_files may still extend
# its own valid_until through a column-level grant.
NO_TABLE_UPDATE = ("document_files", "vendor_files")


class RuntimeRolePrivilegeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dsn = test_dsn()
        fresh_database(dsn)
        cls.store = AppStore(dsn)
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.tables = [row["tablename"] for row in connection.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
            ).fetchall()]
            cls.granted = {
                (row["table_name"], row["privilege_type"]) for row in connection.execute(
                    "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee = %s AND table_schema = 'public'", (RUNTIME_ROLE,)
                ).fetchall()
            }
            cls.updatable_columns = {
                table: sorted(row["attname"] for row in connection.execute(
                    "SELECT a.attname FROM pg_attribute a WHERE a.attrelid = %s::regclass "
                    "AND a.attnum > 0 AND NOT a.attisdropped "
                    "AND has_column_privilege(%s, a.attrelid, a.attnum, 'UPDATE')",
                    ("public." + table, RUNTIME_ROLE),
                ).fetchall())
                for table in NO_TABLE_UPDATE
            }
        with psycopg.connect(dsn, autocommit=True) as connection:
            cls.legacy_acl = acl_entries(connection, LEGACY_ROLE)
            cls.role = connection.execute(
                "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb "
                "FROM pg_roles WHERE rolname = %s", (RUNTIME_ROLE,)
            ).fetchone()

    def test_the_catalog_has_tables_to_check(self):
        self.assertIn("audit_events", self.tables)
        self.assertGreater(len(self.tables), 30)

    def test_the_runtime_role_is_a_plain_login_role(self):
        self.assertIsNotNone(self.role, "migrations did not create %s" % RUNTIME_ROLE)
        can_login, *elevated = self.role
        self.assertTrue(can_login)
        self.assertEqual(elevated, [False, False, False, False], "superuser, bypassrls, createrole, or createdb")

    def test_the_runtime_role_cannot_truncate_trigger_or_reference_any_table(self):
        for privilege in ("TRUNCATE", "TRIGGER", "REFERENCES"):
            holders = sorted(table for table in self.tables if (table, privilege) in self.granted)
            self.assertEqual(holders, [], "%s holds %s on %s" % (RUNTIME_ROLE, privilege, ", ".join(holders)))

    def test_append_only_tables_stay_append_only(self):
        for table in APPEND_ONLY:
            self.assertNotIn((table, "UPDATE"), self.granted, "%s may UPDATE %s" % (RUNTIME_ROLE, table))
        for table in NEVER_DELETED:
            self.assertNotIn((table, "DELETE"), self.granted, "%s may DELETE %s" % (RUNTIME_ROLE, table))
            self.assertIn((table, "INSERT"), self.granted)
            self.assertIn((table, "SELECT"), self.granted)

    def test_check_runs_may_update_its_own_lifecycle_but_never_delete(self):
        self.assertIn(("check_runs", "UPDATE"), self.granted)
        self.assertNotIn(("check_runs", "DELETE"), self.granted)

    def test_stored_files_have_no_table_level_update(self):
        for table in NO_TABLE_UPDATE:
            self.assertNotIn((table, "UPDATE"), self.granted, "%s may UPDATE %s" % (RUNTIME_ROLE, table))
            for privilege in ("SELECT", "INSERT", "DELETE"):
                self.assertIn((table, privilege), self.granted)

    def test_only_vendor_files_valid_until_is_updatable_among_stored_files(self):
        self.assertEqual(self.updatable_columns["document_files"], [])
        self.assertEqual(self.updatable_columns["vendor_files"], ["valid_until"])

    def test_ordinary_tables_keep_the_privileges_the_app_uses(self):
        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            self.assertIn(("users", privilege), self.granted)

    def test_the_old_role_holds_nothing_in_this_database(self):
        self.assertEqual(self.legacy_acl, set())


# ---------------------------------------------------------------------------
# 0033: transfer, not rename.


def acl_entries(connection, role):
    """Every explicit ACL entry naming `role` as grantee in this database, as
    (kind, object, privilege, grantable). A role that does not exist holds
    none. Reads the catalogs directly, which is also what 0033 does, so the
    checks that compare *effective* privileges (effective_privileges) stay as
    the independent witness."""
    rows = connection.execute(
        """
        SELECT 'database', d.datname, a.privilege_type, a.is_grantable
        FROM pg_database d, aclexplode(d.datacl) a, pg_roles r
        WHERE d.datname = current_database() AND a.grantee = r.oid AND r.rolname = %(role)s
        UNION ALL
        SELECT 'schema', n.nspname, a.privilege_type, a.is_grantable
        FROM pg_namespace n, aclexplode(n.nspacl) a, pg_roles r
        WHERE n.nspname = 'public' AND a.grantee = r.oid AND r.rolname = %(role)s
        UNION ALL
        SELECT CASE WHEN c.relkind = 'S' THEN 'sequence' ELSE 'table' END,
               c.relname, a.privilege_type, a.is_grantable
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public',
             aclexplode(c.relacl) a, pg_roles r
        WHERE a.grantee = r.oid AND r.rolname = %(role)s
        UNION ALL
        SELECT 'column', c.relname || '.' || t.attname, a.privilege_type, a.is_grantable
        FROM pg_attribute t
        JOIN pg_class c ON c.oid = t.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public',
             aclexplode(t.attacl) a, pg_roles r
        WHERE a.grantee = r.oid AND r.rolname = %(role)s AND t.attnum > 0 AND NOT t.attisdropped
        UNION ALL
        SELECT 'routine', p.proname || '/' || p.pronargs, a.privilege_type, a.is_grantable
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace AND n.nspname = 'public',
             aclexplode(p.proacl) a, pg_roles r
        WHERE a.grantee = r.oid AND r.rolname = %(role)s
        """,
        {"role": role},
    ).fetchall()
    return {tuple(row) for row in rows}


def effective_privileges(connection, role):
    """Everything `role` can do to objects in public through has_*_privilege()
    (so grants inherited from PUBLIC count, and are equal for both roles)."""
    rows = connection.execute(
        """
        SELECT 'table', c.relname, p.priv
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
        CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) AS p(priv)
        WHERE c.relkind IN ('r','p','v','m','f') AND has_table_privilege(%(role)s::name, c.oid, p.priv)
        UNION ALL
        SELECT 'column', c.relname || '.' || t.attname, p.priv
        FROM pg_attribute t
        JOIN pg_class c ON c.oid = t.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
        CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES']) AS p(priv)
        WHERE c.relkind IN ('r','p','v','m','f') AND t.attnum > 0 AND NOT t.attisdropped
          AND has_column_privilege(%(role)s::name, c.oid, t.attnum, p.priv)
        UNION ALL
        SELECT 'sequence', c.relname, p.priv
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
        CROSS JOIN unnest(ARRAY['USAGE','SELECT','UPDATE']) AS p(priv)
        WHERE c.relkind = 'S' AND has_sequence_privilege(%(role)s::name, c.oid, p.priv)
        UNION ALL
        SELECT 'schema', 'public', p.priv
        FROM unnest(ARRAY['USAGE','CREATE']) AS p(priv)
        WHERE has_schema_privilege(%(role)s::name, 'public', p.priv)
        UNION ALL
        SELECT 'routine', pr.proname || '/' || pr.pronargs, 'EXECUTE'
        FROM pg_proc pr JOIN pg_namespace n ON n.oid = pr.pronamespace AND n.nspname = 'public'
        WHERE has_function_privilege(%(role)s::name, pr.oid, 'EXECUTE')
        UNION ALL
        SELECT 'database', current_database(), p.priv
        FROM unnest(ARRAY['CONNECT','CREATE','TEMPORARY']) AS p(priv)
        WHERE has_database_privilege(%(role)s::name, current_database(), p.priv)
        """,
        {"role": role},
    ).fetchall()
    return {tuple(row) for row in rows}


class RoleTransferMigrationTests(unittest.TestCase):
    """Replays 0001-0032 (fides_app era), then applies 0033 by itself."""

    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.connection = psycopg.connect(self.dsn, autocommit=True)
        self.addCleanup(self.connection.close)
        self.addCleanup(self.revoke_database_privileges)
        self.revoke_database_privileges()
        for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
            if path.name < MIGRATION_0033.name:
                self.connection.execute(path.read_text(encoding="utf-8"))

    def revoke_database_privileges(self):
        """Database-level ACLs survive fresh_database(); clear what a previous
        test of this class may have left on either role."""
        database = sql.Identifier(self.connection.info.dbname)
        for role in (LEGACY_ROLE, RUNTIME_ROLE):
            exists = self.connection.execute("SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = %s)", (role,)).fetchone()[0]
            if exists:
                self.connection.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(database, sql.Identifier(role)))

    def apply_0033(self):
        self.connection.execute(MIGRATION_0033.read_text(encoding="utf-8"))

    def grant_extra_privileges_to_legacy_role(self):
        """Privilege kinds the shipped migrations never grant, so the transfer
        is shown to follow the catalogs rather than a list of known grants."""
        connection = self.connection
        database = sql.Identifier(connection.info.dbname)
        connection.execute(sql.SQL("GRANT TEMPORARY ON DATABASE {} TO fides_app").format(database))
        connection.execute("GRANT CREATE ON SCHEMA public TO fides_app WITH GRANT OPTION")
        connection.execute('CREATE SEQUENCE public."Odd Seq"')
        connection.execute('GRANT USAGE, SELECT ON SEQUENCE public."Odd Seq" TO fides_app')
        connection.execute('CREATE TABLE public."Odd Table" ("Odd Column" integer, plain integer)')
        connection.execute('GRANT SELECT, TRUNCATE ON public."Odd Table" TO fides_app')
        connection.execute('GRANT DELETE ON public."Odd Table" TO fides_app WITH GRANT OPTION')
        connection.execute('GRANT UPDATE ("Odd Column") ON public."Odd Table" TO fides_app')
        connection.execute('GRANT INSERT (plain) ON public."Odd Table" TO fides_app WITH GRANT OPTION')
        connection.execute("CREATE VIEW public.transfer_view AS SELECT 1 AS one")
        connection.execute("GRANT SELECT ON public.transfer_view TO fides_app")
        connection.execute("CREATE FUNCTION public.transfer_fn(integer) RETURNS integer LANGUAGE sql AS 'SELECT $1'")
        connection.execute("REVOKE EXECUTE ON FUNCTION public.transfer_fn(integer) FROM PUBLIC")
        connection.execute("GRANT EXECUTE ON FUNCTION public.transfer_fn(integer) TO fides_app")
        connection.execute("CREATE PROCEDURE public.transfer_proc() LANGUAGE sql AS 'SELECT 1'")
        connection.execute("REVOKE EXECUTE ON PROCEDURE public.transfer_proc() FROM PUBLIC")
        connection.execute("GRANT EXECUTE ON PROCEDURE public.transfer_proc() TO fides_app WITH GRANT OPTION")

    def assert_transferred(self, before_acl, before_effective):
        connection = self.connection
        self.assertEqual(acl_entries(connection, RUNTIME_ROLE), before_acl)
        self.assertEqual(effective_privileges(connection, RUNTIME_ROLE), before_effective)
        self.assertEqual(acl_entries(connection, LEGACY_ROLE), set())

    def test_replaying_0001_to_0032_gives_the_old_role_its_known_privileges(self):
        acl = acl_entries(self.connection, LEGACY_ROLE)
        self.assertIn(("table", "users", "DELETE", False), acl)
        self.assertIn(("table", "check_runs", "UPDATE", False), acl)
        self.assertIn(("column", "vendor_files.valid_until", "UPDATE", False), acl)
        self.assertNotIn(("table", "audit_events", "UPDATE", False), acl)
        self.assertNotIn(("table", "audit_events", "TRUNCATE", False), acl)
        self.assertNotIn(("table", "vendor_files", "UPDATE", False), acl)

    def test_the_new_role_ends_up_with_exactly_what_the_old_role_held(self):
        before_acl = acl_entries(self.connection, LEGACY_ROLE)
        before_effective = effective_privileges(self.connection, LEGACY_ROLE)
        self.assertGreater(len(before_acl), 100)

        self.apply_0033()

        self.assert_transferred(before_acl, before_effective)
        self.assertEqual(
            sorted(self.connection.execute(
                "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = %s AND table_schema = 'public' "
                "AND table_name IN ('audit_events', 'evidence_snapshots') AND privilege_type IN ('UPDATE', 'DELETE')",
                (RUNTIME_ROLE,),
            ).fetchall()),
            [],
        )

    def test_the_transfer_follows_the_catalogs_for_every_privilege_kind(self):
        self.grant_extra_privileges_to_legacy_role()
        before_acl = acl_entries(self.connection, LEGACY_ROLE)
        before_effective = effective_privileges(self.connection, LEGACY_ROLE)
        for expected in (
            ("schema", "public", "CREATE", True),
            ("sequence", "Odd Seq", "USAGE", False),
            ("table", "Odd Table", "SELECT", False),
            ("table", "Odd Table", "TRUNCATE", False),
            ("table", "Odd Table", "DELETE", True),
            ("column", "Odd Table.Odd Column", "UPDATE", False),
            ("column", "Odd Table.plain", "INSERT", True),
            ("table", "transfer_view", "SELECT", False),
            ("routine", "transfer_fn/1", "EXECUTE", False),
            ("routine", "transfer_proc/0", "EXECUTE", True),
        ):
            self.assertIn(expected, before_acl)
        self.assertTrue(any(entry[0] == "database" for entry in before_acl))

        self.apply_0033()

        self.assert_transferred(before_acl, before_effective)
        self.assertTrue(self.connection.execute(
            "SELECT has_function_privilege(%s::name, 'public.transfer_fn(integer)', 'EXECUTE')", (RUNTIME_ROLE,)
        ).fetchone()[0])
        if self.connection.execute("SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = %s)", (LEGACY_ROLE,)).fetchone()[0]:
            self.assertFalse(self.connection.execute(
                "SELECT has_function_privilege(%s::name, 'public.transfer_fn(integer)', 'EXECUTE')", (LEGACY_ROLE,)
            ).fetchone()[0])

    def test_running_0033_again_changes_nothing(self):
        self.apply_0033()
        acl_after_first = acl_entries(self.connection, RUNTIME_ROLE)
        effective_after_first = effective_privileges(self.connection, RUNTIME_ROLE)
        password_after_first = self.connection.execute(
            "SELECT rolpassword FROM pg_authid WHERE rolname = %s", (RUNTIME_ROLE,)
        ).fetchone()[0]

        self.apply_0033()
        self.apply_0033()

        self.assertEqual(acl_entries(self.connection, RUNTIME_ROLE), acl_after_first)
        self.assertEqual(effective_privileges(self.connection, RUNTIME_ROLE), effective_after_first)
        self.assertEqual(acl_entries(self.connection, LEGACY_ROLE), set())
        self.assertEqual(
            self.connection.execute(
                "SELECT rolpassword FROM pg_authid WHERE rolname = %s", (RUNTIME_ROLE,)
            ).fetchone()[0],
            password_after_first,
            "re-running 0033 must not reset the runtime role's credential",
        )

    def test_no_dependency_on_the_old_role_remains_in_this_database(self):
        """The old role is dropped when nothing references it. It may survive
        because another database in the cluster (for example an older test
        database) still holds privileges for it, but never because of this one."""
        self.apply_0033()
        references = self.connection.execute(
            "SELECT count(*) FROM pg_shdepend s JOIN pg_roles r ON r.oid = s.refobjid "
            "JOIN pg_database d ON d.oid = s.dbid "
            "WHERE r.rolname = %s AND d.datname = current_database()", (LEGACY_ROLE,)
        ).fetchone()[0]
        self.assertEqual(references, 0)

    def test_the_new_role_can_log_in_and_read_under_row_level_security(self):
        self.apply_0033()
        with psycopg.connect(test_app_dsn(), autocommit=True) as connection:
            self.assertEqual(connection.execute("SELECT current_user").fetchone()[0], RUNTIME_ROLE)
            self.assertEqual(connection.execute("SELECT count(*) FROM users").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
