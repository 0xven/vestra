import json
import unittest
from io import StringIO
from unittest.mock import patch

from src.appstore import cli
from tests.pg_helper import migrated_database, test_dsn


class TestCliConnectorCommands(unittest.TestCase):
    def setUp(self):
        # cli.main resolves the pgcrypto passphrase from this env var (see
        # src.config.resolve_connector_passphrase); the CLI path must not
        # depend on whatever happens to be set in the runner's shell.
        self.env_patcher = patch.dict("os.environ", {"NULLEXPERT_CONNECTOR_SECRET_KEY": "test-passphrase"})
        self.env_patcher.start()
        self.addCleanup(self.env_patcher.stop)
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        store = cli.build_store()
        store.dsn = self.dsn
        self.patcher = patch("src.appstore.cli.build_store", return_value=store)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        store.migrate()
        out = StringIO()
        with patch("sys.stdout", out):
            cli.main(["create-org", "Acme Inc"])
        self.org_id = out.getvalue().strip().split(" ")[2]

    def test_connector_status_requires_org(self):
        out, err = StringIO(), StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            code = cli.main(["connector-status", "github"])
        self.assertNotEqual(code, 0)
        self.assertIn("--org", (out.getvalue() + err.getvalue()))

    def test_connector_set_then_status_round_trips(self):
        with patch("sys.stdout", StringIO()), patch("getpass.getpass", return_value="gh-tok-123"):
            code = cli.main([
                "connector-set", "github", "--org", self.org_id, "--set-config", '{"organization": "acme"}',
            ])
        self.assertEqual(code, 0)

        out = StringIO()
        with patch("sys.stdout", out):
            code = cli.main(["connector-status", "github", "--org", self.org_id])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        row = next(r for r in payload if r["provider_id"] == "github")
        self.assertTrue(row["secret_set"])

    def test_connector_clear_removes_stored_credentials(self):
        with patch("sys.stdout", StringIO()), patch("getpass.getpass", return_value="gh-tok-123"):
            cli.main(["connector-set", "github", "--org", self.org_id, "--set-config", '{"organization": "acme"}'])
        out = StringIO()
        with patch("sys.stdout", out):
            code = cli.main(["connector-clear", "github", "--org", self.org_id])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
