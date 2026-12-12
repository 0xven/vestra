"""Production mode refuses to start on development defaults, and says why.

Every problem is listed at once, and no secret value ever appears in the output.
"""

import os
import unittest
from io import StringIO
from unittest.mock import MagicMock, patch

from src.appstore import cli
from src.config import load_config
from src.dashboard import app as dashboard_app
from src.production import (
    KNOWN_DEV_PASSWORDS, _check_runtime_role, enforce_production, production_problems, production_warnings,
)
from tests.pg_helper import test_app_dsn, test_dsn

GOOD_KEY = "k" * 32
STRONG_OWNER = "postgresql://owner:Zk3pQ9vLx2Rw7TnB@db.internal:5432/nullexpert"
STRONG_APP = "postgresql://nullexpert_app:Hy6mW4dCe8Ua1SgJ@db.internal:5432/nullexpert"
GOOD_ENV = {
    "NULLEXPERT_ENV": "production",
    "NULLEXPERT_PUBLIC_URL": "https://compliance.example.com",
    "NULLEXPERT_DATABASE_URL": STRONG_OWNER,
    "NULLEXPERT_APP_DATABASE_URL": STRONG_APP,
    "NULLEXPERT_CONNECTOR_SECRET_KEY": GOOD_KEY,
    "NULLEXPERT_API_ALLOWED_NETWORKS": "172.16.0.0/12",
}


def production_config(**overrides):
    env = dict(GOOD_ENV)
    env.update(overrides)
    return load_config("/nonexistent/config.yaml", env=env)


def problems_for(**overrides):
    """Static problems only (no database), with the connector key read from `overrides`."""
    env = dict(GOOD_ENV)
    env.update(overrides)
    config = load_config("/nonexistent/config.yaml", env=env)
    with patch.dict(os.environ, {"NULLEXPERT_CONNECTOR_SECRET_KEY": env.get("NULLEXPERT_CONNECTOR_SECRET_KEY", "")}):
        return production_problems(config, check_database=False)


class StaticProblemTests(unittest.TestCase):
    def test_a_complete_configuration_has_no_static_problems(self):
        self.assertEqual(problems_for(), [])

    def test_the_built_in_development_defaults_list_every_problem_at_once(self):
        config = load_config("/nonexistent/config.yaml", env={"NULLEXPERT_ENV": "production"})
        with patch.dict(os.environ, {"NULLEXPERT_CONNECTOR_SECRET_KEY": ""}):
            problems = production_problems(config, check_database=False)
        text = "\n".join(problems)
        self.assertEqual(len(problems), 4, text)
        self.assertIn("NULLEXPERT_PUBLIC_URL", text)
        self.assertIn("NULLEXPERT_DATABASE_URL", text)
        self.assertIn("NULLEXPERT_APP_DATABASE_URL", text)
        self.assertIn("NULLEXPERT_CONNECTOR_SECRET_KEY", text)

    def test_public_url_must_be_https(self):
        for value in ("http://compliance.example.com", "ftp://x", "compliance.example.com"):
            text = "\n".join(problems_for(NULLEXPERT_PUBLIC_URL=value))
            self.assertIn("https://", text, value)
        self.assertEqual(problems_for(NULLEXPERT_PUBLIC_URL="HTTPS://compliance.example.com"), [])

    def test_a_trailing_slash_on_public_url_is_tolerated(self):
        config = production_config(NULLEXPERT_PUBLIC_URL="https://compliance.example.com/")
        self.assertEqual(config["dashboard"]["public_url"], "https://compliance.example.com")

    def test_each_known_development_password_is_refused_in_either_dsn(self):
        for password in sorted(KNOWN_DEV_PASSWORDS):
            owner = problems_for(NULLEXPERT_DATABASE_URL="postgresql://owner:%s@db:5432/app" % password)
            self.assertEqual(len(owner), 1, password)
            self.assertIn("NULLEXPERT_DATABASE_URL", owner[0])
            self.assertIn("development password", owner[0])
            self.assertNotIn(password, owner[0])
            runtime = problems_for(NULLEXPERT_APP_DATABASE_URL="postgresql://nullexpert_app:%s@db:5432/app" % password)
            self.assertEqual(len(runtime), 1, password)
            self.assertIn("NULLEXPERT_APP_DATABASE_URL", runtime[0])

    def test_a_keyword_style_dsn_is_checked_too(self):
        problems = problems_for(NULLEXPERT_APP_DATABASE_URL="host=db user=nullexpert_app password=fides dbname=app")
        self.assertEqual(len(problems), 1)
        self.assertIn("development password", problems[0])

    def test_a_malformed_dsn_is_reported_without_echoing_it(self):
        problems = problems_for(NULLEXPERT_APP_DATABASE_URL="this is not a dsn password=oops")
        self.assertEqual(len(problems), 1)
        self.assertNotIn("oops", problems[0])

    def test_the_built_in_default_dsns_are_not_explicit_settings(self):
        defaults = load_config("/nonexistent/config.yaml", env={})["storage"]
        problems = problems_for(
            NULLEXPERT_DATABASE_URL=defaults["postgres_dsn"], NULLEXPERT_APP_DATABASE_URL=defaults["postgres_app_dsn"],
        )
        text = "\n".join(problems)
        self.assertIn("must be set explicitly", text)
        self.assertEqual(sum("must be set explicitly" in problem for problem in problems), 2)

    def test_the_connector_key_must_be_set_and_at_least_32_characters(self):
        self.assertIn("must be set", "\n".join(problems_for(NULLEXPERT_CONNECTOR_SECRET_KEY="")))
        short = problems_for(NULLEXPERT_CONNECTOR_SECRET_KEY="s" * 31)
        self.assertEqual(len(short), 1)
        self.assertIn("at least 32", short[0])
        self.assertNotIn("s" * 31, short[0])
        self.assertEqual(problems_for(NULLEXPERT_CONNECTOR_SECRET_KEY="s" * 32), [])

    def test_the_key_variable_named_in_the_config_is_the_one_checked(self):
        config = production_config()
        config["storage"]["connector_secret_key_env_var"] = "SOME_OTHER_KEY_VAR"
        with patch.dict(os.environ, {"SOME_OTHER_KEY_VAR": "", "NULLEXPERT_CONNECTOR_SECRET_KEY": GOOD_KEY}):
            problems = production_problems(config, check_database=False)
        self.assertEqual(len(problems), 1)
        self.assertIn("SOME_OTHER_KEY_VAR", problems[0])

    def test_a_loopback_only_gate_is_a_warning_not_a_failure(self):
        config = production_config()
        config["dashboard"]["api_allowed_networks"] = ["127.0.0.1/32", "::1/128"]
        self.assertEqual(len(production_warnings(config)), 1)
        self.assertEqual(production_warnings(production_config()), [])


class RuntimeRoleTests(unittest.TestCase):
    def test_a_superuser_runtime_connection_is_refused(self):
        problems = []
        _check_runtime_role(test_dsn(), "APP", problems)
        # A bootstrap superuser also holds BYPASSRLS, so a second problem may follow.
        self.assertIn(len(problems), (1, 2))
        self.assertIn("superuser", problems[0])
        self.assertIn("row-level security", problems[0])

    def test_the_non_superuser_application_role_passes(self):
        problems = []
        _check_runtime_role(test_app_dsn(), "APP", problems)
        self.assertEqual(problems, [])

    def test_an_unreachable_database_is_reported_without_the_password(self):
        problems = []
        _check_runtime_role("postgresql://nullexpert_app:Sup3rSecretPw@127.0.0.1:9/none", "APP", problems)
        self.assertEqual(len(problems), 1)
        self.assertIn("could not connect", problems[0])
        self.assertNotIn("Sup3rSecretPw", problems[0])


class EnforceProductionTests(unittest.TestCase):
    def test_development_is_never_checked(self):
        out = StringIO()
        enforce_production(load_config("/nonexistent/config.yaml", env={}), out)
        self.assertEqual(out.getvalue(), "")

    def test_production_with_problems_exits_non_zero_and_lists_all_of_them(self):
        secret = "Sup3rS3cretDsnPassword"
        config = load_config("/nonexistent/config.yaml", env={
            "NULLEXPERT_ENV": "production",
            "NULLEXPERT_PUBLIC_URL": "http://insecure.example.com",
            "NULLEXPERT_APP_DATABASE_URL": "postgresql://nullexpert_app:%s@127.0.0.1:9/none" % secret,
        })
        out = StringIO()
        with patch.dict(os.environ, {"NULLEXPERT_CONNECTOR_SECRET_KEY": "short-secret-key"}):
            with self.assertRaises(SystemExit) as caught:
                enforce_production(config, out)
        self.assertEqual(caught.exception.code, 1)
        text = out.getvalue()
        for expected in ("https://", "NULLEXPERT_DATABASE_URL", "could not connect", "at least 32"):
            self.assertIn(expected, text)
        self.assertGreaterEqual(text.count("\n  - "), 4)
        for secret_value in (secret, "short-secret-key"):
            self.assertNotIn(secret_value, text)

    def test_a_clean_production_config_passes_and_prints_only_warnings(self):
        config = production_config()
        out = StringIO()
        with patch("src.production._check_runtime_role"), patch.dict(os.environ, {"NULLEXPERT_CONNECTOR_SECRET_KEY": GOOD_KEY}):
            enforce_production(config, out)
        self.assertEqual(out.getvalue(), "")


class ServerMainTests(unittest.TestCase):
    def run_main(self, env):
        err = StringIO()
        state = MagicMock(name="DashboardState")
        server = MagicMock(name="NullExpertServer")
        server.return_value.serve_forever.side_effect = KeyboardInterrupt
        with patch.dict(os.environ, env, clear=False), patch("sys.stderr", err), patch("sys.stdout", StringIO()), \
                patch("src.dashboard.app.DashboardState", state), patch("src.dashboard.app.NullExpertServer", server):
            try:
                dashboard_app.main(["--config", "/nonexistent/config.yaml"])
                code = 0
            except SystemExit as exc:
                code = exc.code
        return code, err.getvalue(), state, server

    def clean_env(self, **extra):
        env = {key: "" for key in os.environ if key.startswith("NULLEXPERT_") and not key.startswith("NULLEXPERT_TEST_")}
        env.update(extra)
        return env

    def test_production_on_defaults_exits_before_any_migration_or_listener(self):
        code, err, state, server = self.run_main(self.clean_env(NULLEXPERT_ENV="production"))
        self.assertEqual(code, 1)
        self.assertIn("cannot start in production mode", err)
        state.assert_not_called()
        server.assert_not_called()

    def test_a_typo_in_the_environment_name_exits_instead_of_running_in_development(self):
        code, err, state, server = self.run_main(self.clean_env(NULLEXPERT_ENV="prod"))
        self.assertEqual(code, 2)
        self.assertIn("NULLEXPERT_ENV", err)
        state.assert_not_called()

    def test_development_starts_as_before(self):
        code, _err, state, server = self.run_main(self.clean_env())
        self.assertEqual(code, 0)
        state.assert_called_once()
        server.assert_called_once()
        self.assertEqual(server.call_args[0][0], ("127.0.0.1", 5001))

    def test_a_valid_production_config_starts_and_binds_the_configured_address(self):
        env = self.clean_env(**GOOD_ENV, NULLEXPERT_HOST="0.0.0.0", NULLEXPERT_PORT="8080")
        with patch("src.production._check_runtime_role"):
            code, _err, state, server = self.run_main(env)
        self.assertEqual(code, 0)
        self.assertEqual(server.call_args[0][0], ("0.0.0.0", 8080))


class CliProductionTests(unittest.TestCase):
    def test_seed_is_refused_in_production(self):
        err = StringIO()
        with patch.dict(os.environ, {"NULLEXPERT_ENV": "production"}), patch("sys.stderr", err), \
                patch("src.appstore.cli.seed") as seed:
            code = cli.main(["seed", "--org", "00000000-0000-0000-0000-000000000000"])
        self.assertEqual(code, 1)
        self.assertIn("production", err.getvalue())
        seed.assert_not_called()

    def test_demo_runs_are_refused_by_the_runner_in_production(self):
        from src.appstore.errors import PermissionError_
        from src.runner import run_checks

        with self.assertRaises(PermissionError_):
            run_checks({"environment": "production", "checks": {}}, MagicMock(), "org", trigger="demo", demo=True)
        with self.assertRaises(PermissionError_):
            run_checks({"environment": "production", "checks": {}}, MagicMock(), "org", trigger="demo")


if __name__ == "__main__":
    unittest.main()
