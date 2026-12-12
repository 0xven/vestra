"""The deployment commands: provision-app-role, bootstrap, run-daily, and the
password-stdin / DSN-masking behavior they share with the older commands.

Every command reads its settings through the NULLEXPERT_* environment, so these
tests drive it that way instead of patching `build_store`.
"""

import os
import unittest
from datetime import datetime, timedelta, timezone
from io import StringIO
from unittest.mock import patch

import psycopg
from psycopg.conninfo import make_conninfo

from src.appstore import auth as auth_api
from src.appstore import cli
from src.appstore import notifications
from src.appstore.admin import bootstrap_admin
from src.appstore.seed_compliance import sync_catalogs
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import migrated_database, test_dsn

PROBE_ROLE = "ne_ws1_probe_role"
STRONG = "Zk3pQ9vLx2Rw7TnBq5"


def base_env(**extra):
    """The NULLEXPERT_* environment for one CLI run: the test database, nothing
    inherited from the developer's shell."""
    env = {key: "" for key in os.environ if key.startswith("NULLEXPERT_") and not key.startswith("NULLEXPERT_TEST_")}
    env["NULLEXPERT_DATABASE_URL"] = test_dsn()
    # Never read the developer's ignored config/config.yaml (it may configure
    # SMTP or SSO); a missing file means the built-in defaults.
    env["NULLEXPERT_CONFIG"] = os.path.join(os.path.dirname(__file__), "no-such-config.yaml")
    env.update(extra)
    return env


def run_cli(argv, env=None, stdin=""):
    out, err = StringIO(), StringIO()
    with patch.dict(os.environ, env if env is not None else base_env()), patch("sys.stdout", out), \
            patch("sys.stderr", err), patch("sys.stdin", StringIO(stdin)):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class CliCase(unittest.TestCase):
    def setUp(self):
        migrated_database(test_dsn())
        self.store = AppStore(test_dsn())
        self.store.migrate()

    def count(self, table):
        with self.store.read(org_id=None) as connection:
            return connection.execute("SELECT count(*) AS n FROM %s" % table).fetchone()["n"]

    def new_org(self, name="Org"):
        with self.store.read(org_id=None) as connection:
            org_id = str(connection.execute("INSERT INTO org (name) VALUES (%s) RETURNING id", (name,)).fetchone()["id"])
            connection.commit()
        return org_id


class EnvironmentHonoredTests(CliCase):
    def test_the_store_uses_the_owner_url_from_the_environment(self):
        with patch.dict(os.environ, base_env(NULLEXPERT_DATABASE_URL="postgresql://o:p@elsewhere:5555/other")):
            self.assertEqual(cli.build_store().dsn, "postgresql://o:p@elsewhere:5555/other")

    def test_the_cli_connects_as_the_owner_not_the_runtime_role(self):
        env = base_env(NULLEXPERT_APP_DATABASE_URL="postgresql://nullexpert_app:x@127.0.0.1:9/none")
        with patch.dict(os.environ, env):
            self.assertEqual(cli.build_store().dsn, test_dsn())

    def test_the_provisioned_role_is_the_one_the_migrations_and_docs_name(self):
        self.assertEqual(cli.APP_ROLE, "nullexpert_app")

    def test_status_prints_the_dsn_with_its_password_masked(self):
        code, out, _err = run_cli(["status"])
        self.assertEqual(code, 0)
        self.assertNotIn("nullexpert:nullexpert@", out)
        self.assertIn("nullexpert:***@", out)

    def test_a_bad_environment_value_is_a_clear_exit_2(self):
        code, _out, err = run_cli(["status"], base_env(NULLEXPERT_ENV="staging"))
        self.assertEqual(code, 2)
        self.assertIn("NULLEXPERT_ENV", err)


class ProvisionAppRoleTests(CliCase):
    def setUp(self):
        super().setUp()
        self.role_patch = patch("src.appstore.cli.APP_ROLE", PROBE_ROLE)
        self.role_patch.start()
        self.addCleanup(self.role_patch.stop)
        self.addCleanup(self.drop_probe)
        self.drop_probe()

    def drop_probe(self):
        with psycopg.connect(test_dsn(), autocommit=True) as connection:
            connection.execute("DROP ROLE IF EXISTS %s" % PROBE_ROLE)

    def role_row(self):
        with psycopg.connect(test_dsn(), autocommit=True) as connection:
            return connection.execute(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = %s",
                (PROBE_ROLE,),
            ).fetchone()

    def can_connect(self, password):
        dsn = make_conninfo(test_dsn(), user=PROBE_ROLE, password=password)
        try:
            with psycopg.connect(dsn, connect_timeout=5) as connection:
                return connection.execute("SELECT current_user").fetchone()[0] == PROBE_ROLE
        except psycopg.OperationalError:
            return False

    def provision(self, password):
        return run_cli(["provision-app-role"], base_env(NULLEXPERT_APP_DB_PASSWORD=password))

    def test_it_creates_a_login_role_that_is_not_privileged(self):
        code, out, err = self.provision(STRONG)
        self.assertEqual(code, 0, err)
        self.assertIn("created", out)
        row = self.role_row()
        self.assertEqual(tuple(row), (False, False, False, True, False))
        self.assertTrue(self.can_connect(STRONG))
        self.assertFalse(self.can_connect("not-the-password"))

    def test_running_it_again_changes_only_the_password(self):
        self.provision(STRONG)
        new_password = "Hy6mW4dCe8Ua1SgJ9x"
        code, out, _err = self.provision(new_password)
        self.assertEqual(code, 0)
        self.assertIn("updated", out)
        self.assertTrue(self.can_connect(new_password))
        self.assertFalse(self.can_connect(STRONG))
        self.assertEqual(tuple(self.role_row()), (False, False, False, True, False))

    def test_it_demotes_a_role_that_exists_with_too_many_privileges(self):
        with psycopg.connect(test_dsn(), autocommit=True) as connection:
            connection.execute("CREATE ROLE %s LOGIN SUPERUSER CREATEDB CREATEROLE PASSWORD 'old-password-here'" % PROBE_ROLE)
        code, _out, _err = self.provision(STRONG)
        self.assertEqual(code, 0)
        self.assertEqual(tuple(self.role_row()), (False, False, False, True, False))

    def test_the_password_is_never_printed(self):
        for password in (STRONG, "Hy6mW4dCe8Ua1SgJ9x"):
            _code, out, err = self.provision(password)
            self.assertNotIn(password, out + err)

    def test_the_password_is_stored_as_a_scram_verifier_not_plain_text(self):
        self.provision(STRONG)
        with psycopg.connect(test_dsn(), autocommit=True) as connection:
            stored = connection.execute("SELECT rolpassword FROM pg_authid WHERE rolname = %s", (PROBE_ROLE,)).fetchone()[0]
        self.assertTrue(stored.startswith("SCRAM-SHA-256$"))
        self.assertNotIn(STRONG, stored)

    def test_a_missing_or_short_password_is_refused_and_creates_nothing(self):
        for password in ("", "short", "x" * 15):
            code, _out, err = self.provision(password)
            self.assertEqual(code, 2, repr(password))
            self.assertIn("NULLEXPERT_APP_DB_PASSWORD", err)
            if password:
                self.assertNotIn(password, err)
        self.assertIsNone(self.role_row())

    def test_sixteen_characters_is_enough(self):
        code, _out, _err = self.provision("x" * 16)
        self.assertEqual(code, 0)

    def test_an_unreachable_owner_database_is_a_clean_failure(self):
        env = base_env(NULLEXPERT_APP_DB_PASSWORD=STRONG, NULLEXPERT_DATABASE_URL="postgresql://o:p@127.0.0.1:9/none")
        code, _out, err = run_cli(["provision-app-role"], env)
        self.assertEqual(code, 1)
        self.assertNotIn(STRONG, err)


class BootstrapTests(CliCase):
    ARGS = ["bootstrap", "--org-name", "Acme Inc", "--admin-email", "Admin@Acme.com", "--admin-name", "Ada Admin"]

    def bootstrap(self, password=STRONG, argv=None, stdin=""):
        env = base_env(NULLEXPERT_BOOTSTRAP_ADMIN_PASSWORD=password) if password is not None else base_env()
        return run_cli(argv or self.ARGS, env, stdin)

    def test_it_creates_the_org_the_first_admin_and_every_catalog(self):
        code, out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        self.assertNotIn(STRONG, out + err)
        self.assertEqual(self.count("org"), 1)
        with self.store.read(org_id=None) as connection:
            org = connection.execute("SELECT id, name FROM org").fetchone()
            admin = connection.execute("SELECT * FROM users").fetchone()
            frameworks = [row["id"] for row in connection.execute("SELECT id FROM frameworks ORDER BY id").fetchall()]
            controls = connection.execute("SELECT count(*) AS n FROM controls").fetchone()["n"]
        self.assertEqual(org["name"], "Acme Inc")
        self.assertEqual((admin["email"], admin["role"], admin["active"], str(admin["org_id"])),
                         ("admin@acme.com", "admin", 1, str(org["id"])))
        self.assertEqual(admin["name"], "Ada Admin")
        self.assertTrue(auth_api.verify_password(STRONG, admin["password_hash"]))
        suffix = "::%s" % org["id"]
        self.assertIn("pci-dss-4" + suffix, frameworks)
        self.assertIn("soc2" + suffix, frameworks)
        self.assertGreater(controls, 150)
        self.assertIn(str(org["id"]), out)
        # The new admin can sign in.
        actor, _token, _org = auth_api.login_with_password(self.store, "admin@acme.com", STRONG, "test")
        self.assertEqual(actor.role, "admin")

    def test_a_fresh_org_has_only_real_catalog_frameworks_and_no_iso_placeholder(self):
        code, _out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        with self.store.read(org_id=None) as connection:
            frameworks = connection.execute("SELECT id, name, origin FROM frameworks ORDER BY id").fetchall()
            control_origins = {row["origin"] for row in connection.execute("SELECT DISTINCT origin FROM controls").fetchall()}
        self.assertEqual(sorted(row["name"] for row in frameworks), ["PCI DSS", "SOC 2"])
        self.assertEqual({row["origin"] for row in frameworks}, {"catalog"})
        self.assertEqual(control_origins, {"catalog"})
        self.assertFalse(any(row["id"].startswith("iso-27001") for row in frameworks))

    def test_running_the_catalog_sync_again_changes_nothing(self):
        code, _out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        with self.store.read(org_id=None) as connection:
            org_id = str(connection.execute("SELECT id FROM org").fetchone()["id"])
        again = sync_catalogs(self.store, utc_now(), org_id=org_id)
        self.assertEqual(
            again,
            {"frameworks": 0, "requirements": 0, "controls": 0, "controls_updated": 0, "controls_retired": 0},
        )
        self.assertEqual(self.count("frameworks"), 2)

    def test_the_password_can_come_from_stdin(self):
        code, _out, err = self.bootstrap(password=None, argv=self.ARGS + ["--password-stdin"], stdin="from-stdin-secret-9\n")
        self.assertEqual(code, 0, err)
        with self.store.read(org_id=None) as connection:
            stored = connection.execute("SELECT password_hash FROM users").fetchone()["password_hash"]
        self.assertTrue(auth_api.verify_password("from-stdin-secret-9", stored))

    def test_stdin_wins_over_the_environment_when_asked_for(self):
        code, _out, _err = self.bootstrap(password=STRONG, argv=self.ARGS + ["--password-stdin"], stdin="stdin-wins-9999\n")
        self.assertEqual(code, 0)
        with self.store.read(org_id=None) as connection:
            stored = connection.execute("SELECT password_hash FROM users").fetchone()["password_hash"]
        self.assertTrue(auth_api.verify_password("stdin-wins-9999", stored))

    def test_it_refuses_when_an_active_admin_already_exists(self):
        self.assertEqual(self.bootstrap()[0], 0)
        code, out, err = self.bootstrap(argv=["bootstrap", "--org-name", "Second", "--admin-email", "b@b.com", "--admin-name", "B"])
        self.assertEqual(code, 1)
        self.assertIn("active admin already exists", err)
        self.assertNotIn(STRONG, out + err)
        self.assertEqual(self.count("org"), 1)
        self.assertEqual(self.count("users"), 1)

    def test_an_admin_in_any_other_org_blocks_it_too(self):
        other = self.new_org("Elsewhere")
        bootstrap_admin(self.store, "Existing Admin", "existing@example.test", STRONG, other)
        code, _out, err = self.bootstrap()
        self.assertEqual(code, 1)
        self.assertIn("active admin already exists", err)
        self.assertEqual(self.count("org"), 1)

    def test_an_inactive_admin_does_not_block_it(self):
        other = self.new_org("Dormant")
        bootstrap_admin(self.store, "Old Admin", "old@example.test", STRONG, other)
        with self.store.read(org_id=other) as connection:
            connection.execute("UPDATE users SET active = 0")
            connection.commit()
        code, _out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.count("org"), 2)

    def test_it_needs_a_password_of_at_least_eight_characters(self):
        for password in (None, "", "short"):
            code, _out, err = self.bootstrap(password=password)
            self.assertEqual(code, 2, repr(password))
            self.assertIn("NULLEXPERT_BOOTSTRAP_ADMIN_PASSWORD", err)
        self.assertEqual(self.count("org"), 0)

    def test_it_needs_all_three_names(self):
        for argv in (
            ["bootstrap", "--admin-email", "a@b.com", "--admin-name", "A"],
            ["bootstrap", "--org-name", "O", "--admin-name", "A"],
            ["bootstrap", "--org-name", "O", "--admin-email", "a@b.com"],
            ["bootstrap", "--org-name", " ", "--admin-email", "a@b.com", "--admin-name", "A"],
        ):
            code, _out, err = self.bootstrap(argv=argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("requires", err)
        self.assertEqual(self.count("org"), 0)

    def test_a_malformed_email_is_refused_before_anything_is_created(self):
        code, _out, _err = self.bootstrap(argv=["bootstrap", "--org-name", "O", "--admin-email", "nope", "--admin-name", "A"])
        self.assertEqual(code, 2)
        self.assertEqual(self.count("org"), 0)

    def test_the_org_and_its_admin_are_created_together_or_not_at_all(self):
        # A failure after the org row is written (here a NULL created_at) must
        # roll the org back with it.
        with patch("src.appstore.admin.utc_now", return_value=None):
            with self.assertRaises(psycopg.Error):
                self.bootstrap()
        self.assertEqual(self.count("org"), 0)
        self.assertEqual(self.count("users"), 0)
        self.assertEqual(self.bootstrap()[0], 0)
        self.assertEqual(self.count("org"), 1)

    def test_a_validation_failure_creates_nothing(self):
        other = self.new_org("Dormant")
        bootstrap_admin(self.store, "Old Admin", "admin@acme.com", STRONG, other)
        with self.store.read(org_id=other) as connection:
            connection.execute("UPDATE users SET active = 0")
            connection.commit()
        code, _out, err = self.bootstrap()
        self.assertEqual(code, 1)
        self.assertIn("already exists", err)
        self.assertEqual(self.count("org"), 1)

    def test_a_catalog_sync_failure_keeps_the_org_and_says_how_to_finish(self):
        with patch("src.appstore.cli.sync_catalogs", side_effect=RuntimeError("boom")):
            code, out, err = self.bootstrap()
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        with self.store.read(org_id=None) as connection:
            org_id = str(connection.execute("SELECT id FROM org").fetchone()["id"])
        self.assertIn("sync-catalog --org %s" % org_id, err)
        self.assertEqual(self.count("users"), 1)
        # The suggested command finishes the job.
        code, _out, err = run_cli(["sync-catalog", "--org", org_id])
        self.assertEqual(code, 0, err)
        self.assertGreater(self.count("controls"), 150)

    def test_the_audit_trail_records_the_new_org_and_admin(self):
        self.assertEqual(self.bootstrap()[0], 0)
        with self.store.read(org_id=None) as connection:
            actions = {row["action"] for row in connection.execute("SELECT action FROM audit_events").fetchall()}
        self.assertTrue({"org.create", "admin.bootstrap_admin", "seed.catalog_sync"} <= actions, actions)

    def test_catalog_frameworks_start_unowned_in_a_real_workspace(self):
        self.assertEqual(self.bootstrap()[0], 0)
        with self.store.read(org_id=None) as connection:
            owners = {row["owner_user_id"] for row in connection.execute("SELECT owner_user_id FROM frameworks").fetchall()}
        self.assertEqual(owners, {None})

    def test_it_runs_the_migrations_first_on_a_fresh_database(self):
        from tests.pg_helper import fresh_database

        fresh_database(test_dsn())
        code, _out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.count("org"), 1)


class PasswordStdinTests(CliCase):
    def test_create_admin_reads_the_password_from_stdin(self):
        org_id = self.new_org()
        code, out, err = run_cli(
            ["create-admin", "admin@acme.com", "Admin Name", "--org", org_id, "--password-stdin"],
            stdin="stdin-password-1\n",
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn("stdin-password-1", out + err)
        with self.store.read(org_id=None) as connection:
            stored = connection.execute("SELECT password_hash FROM users WHERE email = 'admin@acme.com'").fetchone()
        self.assertTrue(auth_api.verify_password("stdin-password-1", stored["password_hash"]))

    def test_passwd_reads_the_password_from_stdin_and_unlocks_the_account(self):
        org_id = self.new_org()
        bootstrap_admin(self.store, "Admin Name", "admin@acme.com", "original-password", org_id)
        with self.store.read(org_id=org_id) as connection:
            connection.execute("UPDATE users SET failed_login_count = 9, locked_until = '2999-01-01T00:00:00Z'")
            connection.commit()
        code, out, err = run_cli(["passwd", "admin@acme.com", "--password-stdin"], stdin="rotated-password-2\r\n")
        self.assertEqual(code, 0, err)
        self.assertNotIn("rotated-password-2", out + err)
        actor, _token, _org = auth_api.login_with_password(self.store, "admin@acme.com", "rotated-password-2", "test")
        self.assertEqual(actor.role, "admin")

    def test_an_empty_stdin_is_refused(self):
        org_id = self.new_org()
        code, _out, err = run_cli(
            ["create-admin", "a@b.com", "A B", "--org", org_id, "--password-stdin"], stdin="",
        )
        self.assertEqual(code, 2)
        self.assertIn("password", err)
        self.assertEqual(self.count("users"), 0)


class RunDailyTests(CliCase):
    def setUp(self):
        super().setUp()
        self.org_a = self.new_org("Alpha")
        self.org_b = self.new_org("Beta")
        for org_id, email in ((self.org_a, "alpha@example.test"), (self.org_b, "beta@example.test")):
            bootstrap_admin(self.store, "Admin %s" % email[:4], email, STRONG, org_id)
            sync_catalogs(self.store, utc_now(), org_id=org_id)

    def test_collection_is_opt_in_org_scoped_and_once_per_day(self):
        from src.appstore import evidence
        from src.appstore.store import Actor

        with patch("src.runner.run_checks") as runner:
            self.assertEqual(cli._collect_daily(self.store, {}, self.org_a), "manual")
            with self.store.read(org_id=self.org_a) as connection:
                connection.execute(
                    "INSERT INTO org_settings (org_id, collection_cadence) VALUES (%s, 'daily') "
                    "ON CONFLICT (org_id) DO UPDATE SET collection_cadence = 'daily'", (self.org_a,),
                )
                connection.commit()
            self.assertEqual(cli._collect_daily(self.store, {}, self.org_a), "no-connectors")
            with self.store.read(org_id=self.org_a) as connection:
                connection.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, secret, updated_at) "
                    "VALUES (%s, 'github', %s, %s)", (self.org_a, b'test', utc_now()),
                )
                connection.commit()
            runner.return_value = {"has_errors": False}
            self.assertEqual(cli._collect_daily(self.store, {}, self.org_a), "completed")
            runner.assert_called_once_with({}, self.store, self.org_a, trigger="scheduled", providers=["github"])
            run = evidence.start_run(self.store, Actor.system(), self.org_a, "scheduled", 0)
            evidence.finish_run(self.store, Actor.system(), self.org_a, run["id"], 0, False)
            self.assertEqual(cli._collect_daily(self.store, {}, self.org_a), "already-run")
            self.assertEqual(cli._collect_daily(self.store, {}, self.org_b), "manual")
            self.assertEqual(runner.call_count, 1)

    @staticmethod
    def stamp(delta):
        return (datetime.now(timezone.utc) + delta).isoformat(timespec="seconds").replace("+00:00", "Z")

    def add_rows(self, org_id, user_id):
        with self.store.read(org_id=org_id) as connection:
            for name, delta in (("old", timedelta(hours=-1)), ("fresh", timedelta(hours=1))):
                connection.execute(
                    "INSERT INTO sessions (id, org_id, user_id, created_at, expires_at, last_seen_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s)",
                    ("%s-%s" % (name, org_id), org_id, user_id, utc_now(), self.stamp(delta), utc_now()),
                )
                connection.execute(
                    "INSERT INTO password_reset_tokens (id, org_id, user_id, created_at, expires_at) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    ("%s-%s" % (name, org_id), org_id, user_id, utc_now(), self.stamp(delta)),
                )
            connection.commit()

    def add_sso_states(self):
        with self.store.read(org_id=None) as connection:
            for name, delta in (("old", timedelta(minutes=-5)), ("fresh", timedelta(minutes=5))):
                connection.execute(
                    "INSERT INTO sso_login_states (state, provider, code_verifier, redirect_after, created_at, expires_at) "
                    "VALUES (%s, 'okta', 'v', '/', %s, %s)", ("state-" + name, utc_now(), self.stamp(delta)),
                )
            connection.commit()

    def ids(self, table, org_id=None):
        # The test connection is a superuser (row-level security is bypassed), so
        # an org's rows are selected by org_id explicitly.
        key = "state" if table == "sso_login_states" else "id"
        where = " WHERE org_id = '%s'" % org_id if org_id else ""
        with self.store.read(org_id=org_id) as connection:
            return sorted(row[key] for row in connection.execute("SELECT %s FROM %s%s" % (key, table, where)).fetchall())

    def user_id(self, org_id):
        with self.store.read(org_id=org_id) as connection:
            return connection.execute("SELECT id FROM users").fetchone()["id"]

    def test_it_snapshots_digests_and_purges_every_org_and_prints_one_line_each(self):
        self.add_rows(self.org_a, self.user_id(self.org_a))
        self.add_rows(self.org_b, self.user_id(self.org_b))
        self.add_sso_states()
        code, out, err = run_cli(["run-daily"])
        self.assertEqual(code, 0, err)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 3, out)
        for org_id, name in ((self.org_a, "Alpha"), (self.org_b, "Beta")):
            line = next(text for text in lines if org_id in text)
            self.assertIn("(%s)" % name, line)
            self.assertIn("readiness=ok(", line)
            self.assertIn("digests=ok(", line)
            self.assertIn("purged=sessions:1,reset_tokens:1", line)
        self.assertIn("global: purged sso_states:1", lines[-1])
        # Expired rows are gone; live ones stay.
        for table in ("sessions", "password_reset_tokens"):
            self.assertEqual(self.ids(table, self.org_a), ["fresh-%s" % self.org_a])
            self.assertEqual(self.ids(table, self.org_b), ["fresh-%s" % self.org_b])
        self.assertEqual(self.ids("sso_login_states"), ["state-fresh"])
        # One readiness row per framework per org, recorded as scheduled.
        with self.store.read(org_id=None) as connection:
            rows = connection.execute(
                "SELECT org_id, trigger FROM readiness_snapshots"
            ).fetchall()
        self.assertEqual({str(row["org_id"]) for row in rows}, {self.org_a, self.org_b})
        self.assertEqual({row["trigger"] for row in rows}, {"scheduled"})

    def test_a_purge_leaves_an_audit_event_only_when_something_was_removed(self):
        self.add_rows(self.org_a, self.user_id(self.org_a))
        run_cli(["run-daily"])
        for org_id, expected in ((self.org_a, 1), (self.org_b, 0)):
            with self.store.read(org_id=org_id) as connection:
                n = connection.execute(
                    "SELECT count(*) AS n FROM audit_events WHERE action = 'maintenance.purge_expired' AND org_id = %s",
                    (org_id,),
                ).fetchone()["n"]
            self.assertEqual(n, expected, org_id)

    def test_digest_links_use_public_url_not_the_local_address(self):
        seen = []
        real = notifications.send_digests

        def spy(store, config, org_id, **kwargs):
            seen.append(kwargs["base_url"])
            return real(store, config, org_id, **kwargs)

        with patch("src.appstore.notifications.send_digests", side_effect=spy):
            code, _out, _err = run_cli(["run-daily"], base_env(NULLEXPERT_PUBLIC_URL="https://compliance.example.com/"))
        self.assertEqual(code, 0)
        self.assertEqual(seen, ["https://compliance.example.com"] * 2)

    def test_the_base_url_falls_back_to_the_local_address_in_development(self):
        seen = []
        real = notifications.send_digests

        def spy(store, config, org_id, **kwargs):
            seen.append(kwargs["base_url"])
            return real(store, config, org_id, **kwargs)

        with patch("src.appstore.notifications.send_digests", side_effect=spy):
            run_cli(["run-daily"])
        self.assertEqual(set(seen), {"http://127.0.0.1:5001"})

    def test_digest_bodies_are_not_printed_when_smtp_is_not_configured(self):
        code, out, _err = run_cli(["run-daily"])
        self.assertEqual(code, 0)
        self.assertNotIn("Subject:", out)
        self.assertIn("smtp-not-configured", out)

    def test_one_orgs_failure_does_not_stop_the_others_and_sets_the_exit_code(self):
        from src.appstore import readiness_history

        real = readiness_history.record

        def flaky(store, org_id, trigger, **kwargs):
            if org_id == self.org_a:
                raise RuntimeError("boom with a secret detail")
            return real(store, org_id, trigger, **kwargs)

        with patch("src.appstore.readiness_history.record", side_effect=flaky):
            code, out, _err = run_cli(["run-daily"])
        self.assertEqual(code, 1)
        line_a = next(text for text in out.splitlines() if self.org_a in text)
        line_b = next(text for text in out.splitlines() if self.org_b in text)
        self.assertIn("readiness=FAILED(RuntimeError)", line_a)
        self.assertNotIn("secret detail", out)
        self.assertIn("readiness=ok(", line_b)
        self.assertIn("digests=ok(", line_a)

    def test_a_failed_digest_send_sets_the_exit_code(self):
        failed = {"recipients": 1, "sent": 0, "failed": 1, "delivery": "smtp"}
        with patch("src.appstore.notifications.send_digests", return_value=failed):
            code, out, _err = run_cli(["run-daily"])
        self.assertEqual(code, 1)
        self.assertIn("digests=FAILED(", out)

    def test_a_table_the_role_may_not_delete_from_is_skipped_and_left_alone(self):
        self.add_rows(self.org_a, self.user_id(self.org_a))
        with patch("src.appstore.cli._can_delete", return_value=False):
            code, out, _err = run_cli(["run-daily"])
        self.assertEqual(code, 0)
        self.assertIn("sessions:skipped", out)
        self.assertIn("sso_states:skipped", out)
        self.assertEqual(len(self.ids("sessions", self.org_a)), 2)

    def test_with_no_organizations_it_says_so_and_succeeds(self):
        migrated_database(test_dsn())
        code, out, _err = run_cli(["run-daily"])
        self.assertEqual(code, 0)
        self.assertIn("no organizations", out)

    def test_running_it_twice_is_harmless(self):
        self.add_rows(self.org_a, self.user_id(self.org_a))
        self.assertEqual(run_cli(["run-daily"])[0], 0)
        code, out, _err = run_cli(["run-daily"])
        self.assertEqual(code, 0)
        self.assertIn("purged=sessions:0,reset_tokens:0", out)


if __name__ == "__main__":
    unittest.main()
