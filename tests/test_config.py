import tempfile
import unittest
from pathlib import Path

from src.config import (
    DEFAULT_CONFIG, ConfigError, apply_env_overrides, client_allowed, is_production, load_config, mask_dsn,
    parse_simple_yaml, public_base_url,
)


class TestPostgresConfig(unittest.TestCase):
    def test_default_config_has_postgres_dsn(self):
        self.assertIn("postgres_dsn", DEFAULT_CONFIG["storage"])
        self.assertNotIn("sqlite_path", DEFAULT_CONFIG["storage"])
        self.assertNotIn("app_sqlite_path", DEFAULT_CONFIG["storage"])

    def test_parses_postgres_dsn_from_yaml(self):
        text = "storage:\n  postgres_dsn: \"postgresql://nullexpert:nullexpert@127.0.0.1:5432/nullexpert\"\n"
        parsed = parse_simple_yaml(text)
        self.assertEqual(
            parsed["storage"]["postgres_dsn"],
            "postgresql://nullexpert:nullexpert@127.0.0.1:5432/nullexpert",
        )


class TestListsOfMappings(unittest.TestCase):
    """An SSO provider's `role_mapping.rules` is a list of flat mappings."""

    def test_parses_a_list_of_mappings_in_order(self):
        text = (
            "rules:\n"
            "  - group: \"NullExpert-Admins\"\n"
            "    role: admin\n"
            "  - group: \"Security-Auditors\"\n"
            "    role: auditor\n"
            "default_role: employee\n"
        )
        self.assertEqual(parse_simple_yaml(text), {
            "rules": [{"group": "NullExpert-Admins", "role": "admin"}, {"group": "Security-Auditors", "role": "auditor"}],
            "default_role": "employee",
        })

    def test_scalar_lists_still_parse_as_scalars(self):
        text = "scopes:\n  - \"Directory.Read.All\"\n  - https://graph.example.test/x\n  - plain\n"
        self.assertEqual(parse_simple_yaml(text), {
            "scopes": ["Directory.Read.All", "https://graph.example.test/x", "plain"],
        })

    def test_bad_indentation_inside_a_mapping_item_is_refused(self):
        with self.assertRaises(ValueError):
            parse_simple_yaml("rules:\n  - group: \"A\"\n      role: admin\n")

    def test_the_commented_role_mapping_example_parses_once_uncommented(self):
        lines = (Path(__file__).resolve().parents[1] / "config" / "config.example.yaml").read_text().splitlines()
        start = next(i for i, line in enumerate(lines) if line.strip() == "# role_mapping:")
        prefix = lines[start][: lines[start].index("#")]
        block = [prefix + "role_mapping:"]
        for line in lines[start + 1:]:
            if not line.startswith(prefix + "#   "):
                break
            block.append(prefix + line[len(prefix) + 2:])
        uncommented = lines[:start] + block + lines[start + len(block):]
        parsed = parse_simple_yaml("\n".join(uncommented))
        self.assertEqual(parsed["sso"]["okta"]["role_mapping"], {
            "groups_claim": "groups",
            "rules": [{"group": "Vestra-Admins", "role": "admin"}, {"group": "Security-Auditors", "role": "auditor"}],
            "default_role": "employee",
        })
        self.assertNotIn("role_mapping", parse_simple_yaml("\n".join(lines))["sso"]["okta"])


class TestQuotedHash(unittest.TestCase):
    """A `#` inside a quoted value is part of the value, not a comment."""

    def test_a_hash_inside_double_quotes_is_kept(self):
        self.assertEqual(parse_simple_yaml('group: "Team #1"\n'), {"group": "Team #1"})

    def test_a_hash_inside_single_quotes_is_kept(self):
        self.assertEqual(parse_simple_yaml("password: 'p#ss'\n"), {"password": "p#ss"})

    def test_a_comment_after_a_quoted_value_is_still_dropped(self):
        self.assertEqual(parse_simple_yaml('group: "Team #1"  # the real comment\n'), {"group": "Team #1"})

    def test_a_hash_inside_a_quoted_list_item_is_kept(self):
        self.assertEqual(parse_simple_yaml('rules:\n  - "a#b" # note\n  - c\n'), {"rules": ["a#b", "c"]})

    def test_a_hash_inside_a_quoted_mapping_item_is_kept(self):
        text = 'rules:\n  - group: "Eng #1"\n    role: admin\n'
        self.assertEqual(parse_simple_yaml(text), {"rules": [{"group": "Eng #1", "role": "admin"}]})

    def test_an_escaped_quote_does_not_end_the_string(self):
        self.assertEqual(parse_simple_yaml('a: "x \\" # y"\n'), {"a": 'x \\" # y'})

    def test_an_unquoted_hash_still_starts_a_comment(self):
        self.assertEqual(parse_simple_yaml("a: value # comment\n"), {"a": "value"})

    def test_an_apostrophe_in_plain_text_does_not_hide_a_comment(self):
        self.assertEqual(parse_simple_yaml("a: don't # comment\n"), {"a": "don't"})

    def test_a_dsn_with_a_hash_in_its_password_survives_when_quoted(self):
        text = 'storage:\n  postgres_dsn: "postgresql://u:pa#ss@db:5432/app"\n'
        self.assertEqual(parse_simple_yaml(text)["storage"]["postgres_dsn"], "postgresql://u:pa#ss@db:5432/app")


class TestEnvironmentOverrides(unittest.TestCase):
    def load(self, env, yaml_text=""):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            path.write_text(yaml_text, encoding="utf-8")
            return load_config(str(path), env=env)

    def test_defaults_are_development_and_loopback_only(self):
        config = self.load({})
        self.assertEqual(config["environment"], "development")
        self.assertFalse(is_production(config))
        self.assertEqual(config["dashboard"]["api_allowed_networks"], ["127.0.0.1/32", "::1/128"])
        self.assertEqual(config["dashboard"]["public_url"], "")

    def test_every_documented_variable_overrides_the_yaml(self):
        yaml_text = (
            'storage:\n  postgres_dsn: "postgresql://yaml:yaml@yaml/db"\n  files_dir: "yaml-files"\n'
            'dashboard:\n  host: "1.2.3.4"\n  port: 9999\n'
            'smtp:\n  host: "yaml.example"\n  port: 25\n  password_env_var: "OTHER_SECRET"\n'
        )
        env = {
            "NULLEXPERT_ENV": "production",
            "NULLEXPERT_DATABASE_URL": "postgresql://owner:o@db:5432/app",
            "NULLEXPERT_APP_DATABASE_URL": "postgresql://nullexpert_app:a@db:5432/app",
            "NULLEXPERT_FILES_DIR": "/var/lib/nullexpert/files",
            "NULLEXPERT_PUBLIC_URL": "https://compliance.example.com/",
            "NULLEXPERT_HOST": "0.0.0.0",
            "NULLEXPERT_PORT": "8080",
            "NULLEXPERT_API_ALLOWED_NETWORKS": "10.0.0.0/8, 172.16.0.0/12",
            "NULLEXPERT_SMTP_HOST": "smtp.example.com",
            "NULLEXPERT_SMTP_PORT": "465",
            "NULLEXPERT_SMTP_USERNAME": "mailer",
            "NULLEXPERT_SMTP_FROM": "no-reply@example.com",
            "NULLEXPERT_SMTP_SECURITY": "SSL",
        }
        config = self.load(env, yaml_text)
        self.assertEqual(config["environment"], "production")
        self.assertTrue(is_production(config))
        self.assertEqual(config["storage"]["postgres_dsn"], "postgresql://owner:o@db:5432/app")
        self.assertEqual(config["storage"]["postgres_app_dsn"], "postgresql://nullexpert_app:a@db:5432/app")
        self.assertEqual(config["storage"]["files_dir"], "/var/lib/nullexpert/files")
        self.assertEqual(config["dashboard"]["public_url"], "https://compliance.example.com")
        self.assertEqual(config["dashboard"]["host"], "0.0.0.0")
        self.assertEqual(config["dashboard"]["port"], 8080)
        self.assertEqual(config["dashboard"]["api_allowed_networks"], ["10.0.0.0/8", "172.16.0.0/12"])
        self.assertEqual(config["smtp"], {
            "host": "smtp.example.com", "port": 465, "username": "mailer", "from_address": "no-reply@example.com",
            "security": "ssl", "password_env_var": "OTHER_SECRET",
        })

    def test_an_empty_variable_does_not_override(self):
        yaml_text = 'dashboard:\n  port: 9999\n  public_url: "https://yaml.example.com"\n'
        config = self.load({"NULLEXPERT_PORT": "", "NULLEXPERT_PUBLIC_URL": "   ", "NULLEXPERT_ENV": ""}, yaml_text)
        self.assertEqual(config["dashboard"]["port"], 9999)
        self.assertEqual(config["dashboard"]["public_url"], "https://yaml.example.com")
        self.assertEqual(config["environment"], "development")

    def test_the_yaml_values_hold_when_no_variable_is_set(self):
        config = self.load({}, "environment: production\ndashboard:\n  port: 9999\n")
        self.assertEqual(config["environment"], "production")
        self.assertEqual(config["dashboard"]["port"], 9999)

    def test_loading_never_mutates_the_shared_defaults(self):
        self.load({"NULLEXPERT_API_ALLOWED_NETWORKS": "10.0.0.0/8", "NULLEXPERT_PORT": "1234"})
        self.assertEqual(DEFAULT_CONFIG["dashboard"]["api_allowed_networks"], ["127.0.0.1/32", "::1/128"])
        self.assertEqual(DEFAULT_CONFIG["dashboard"]["port"], 5001)

    def test_a_bad_environment_name_is_refused_not_ignored(self):
        with self.assertRaises(ConfigError):
            self.load({"NULLEXPERT_ENV": "prod"})

    def test_a_bad_port_is_refused(self):
        for value in ("abc", "0", "70000", "-1", "80.5"):
            with self.assertRaises(ConfigError, msg=value):
                self.load({"NULLEXPERT_PORT": value})

    def test_a_bad_smtp_security_is_refused(self):
        with self.assertRaises(ConfigError):
            self.load({"NULLEXPERT_SMTP_SECURITY": "tls"})

    def test_smtp_security_accepts_the_three_modes(self):
        for mode in ("starttls", "ssl", "none"):
            self.assertEqual(self.load({"NULLEXPERT_SMTP_SECURITY": mode})["smtp"]["security"], mode)

    def test_a_bad_network_is_refused(self):
        with self.assertRaises(ConfigError):
            self.load({"NULLEXPERT_API_ALLOWED_NETWORKS": "10.0.0.0/8,not-a-network"})

    def test_env_overrides_apply_to_a_plain_dict(self):
        config = apply_env_overrides({}, {"NULLEXPERT_PORT": "7000"})
        self.assertEqual(config["dashboard"]["port"], 7000)


class TestAllowedNetworks(unittest.TestCase):
    def test_default_allows_only_loopback(self):
        config = load_config("/nonexistent/config.yaml", env={})
        for address in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            self.assertTrue(client_allowed(config, address), address)
        for address in ("10.0.0.5", "192.168.1.1", "172.18.0.2", "2001:db8::1", "not-an-ip", ""):
            self.assertFalse(client_allowed(config, address), address)

    def test_a_configured_network_is_allowed_and_loopback_no_longer_is(self):
        config = load_config("/nonexistent/config.yaml", env={"NULLEXPERT_API_ALLOWED_NETWORKS": "172.16.0.0/12"})
        self.assertTrue(client_allowed(config, "172.18.0.4"))
        self.assertFalse(client_allowed(config, "172.32.0.1"))
        self.assertFalse(client_allowed(config, "127.0.0.1"))

    def test_a_single_address_and_an_ipv6_range(self):
        config = load_config(
            "/nonexistent/config.yaml", env={"NULLEXPERT_API_ALLOWED_NETWORKS": "203.0.113.7,fd00::/8"},
        )
        self.assertTrue(client_allowed(config, "203.0.113.7"))
        self.assertFalse(client_allowed(config, "203.0.113.8"))
        self.assertTrue(client_allowed(config, "fd12:3456::1"))

    def test_the_yaml_list_form_is_accepted(self):
        text = 'dashboard:\n  api_allowed_networks:\n    - "10.1.0.0/16"\n    - "127.0.0.1/32"\n'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.yaml"
            path.write_text(text, encoding="utf-8")
            config = load_config(str(path), env={})
        self.assertTrue(client_allowed(config, "10.1.2.3"))
        self.assertTrue(client_allowed(config, "127.0.0.1"))
        self.assertFalse(client_allowed(config, "10.2.0.1"))

    def test_a_config_with_no_dashboard_block_is_loopback_only(self):
        self.assertTrue(client_allowed({}, "127.0.0.1"))
        self.assertFalse(client_allowed({}, "10.0.0.1"))


class TestPublicBaseUrl(unittest.TestCase):
    def test_public_url_wins_and_loses_its_trailing_slash(self):
        config = {"dashboard": {"public_url": "https://c.example.com/", "host": "127.0.0.1", "port": 5001}}
        self.assertEqual(public_base_url(config), "https://c.example.com")

    def test_development_falls_back_to_the_local_address(self):
        self.assertEqual(public_base_url({}), "http://127.0.0.1:5001")
        self.assertEqual(public_base_url({"dashboard": {"host": "0.0.0.0", "port": 8080}}), "http://127.0.0.1:8080")
        self.assertEqual(public_base_url({"dashboard": {"host": "::1", "port": 8080}}), "http://[::1]:8080")


class TestMaskDsn(unittest.TestCase):
    def test_a_url_password_is_masked(self):
        masked = mask_dsn("postgresql://nullexpert:s3cret%40x@db:5432/app?sslmode=require")
        self.assertNotIn("s3cret", masked)
        self.assertEqual(masked, "postgresql://nullexpert:***@db:5432/app?sslmode=require")

    def test_a_url_without_a_password_is_unchanged(self):
        self.assertEqual(mask_dsn("postgresql://nullexpert@db/app"), "postgresql://nullexpert@db/app")

    def test_a_password_query_parameter_is_masked(self):
        masked = mask_dsn("postgresql://db/app?user=u&password=hunter2&sslmode=require")
        self.assertNotIn("hunter2", masked)
        self.assertIn("sslmode=require", masked)

    def test_a_keyword_dsn_password_is_masked(self):
        for dsn in ("host=db user=u password=hunter2 dbname=app", "host=db password='hun ter2' dbname=app"):
            masked = mask_dsn(dsn)
            self.assertNotIn("hunter2", masked)
            self.assertNotIn("hun ter2", masked)
            self.assertIn("password=***", masked)
            self.assertIn("dbname=app", masked)


if __name__ == "__main__":
    unittest.main()
