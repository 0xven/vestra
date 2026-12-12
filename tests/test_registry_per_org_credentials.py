import unittest
from unittest.mock import patch

from src.appstore import connectors as connectors_api
from src.appstore.store import Actor, AppStore
from src.integrations.base import ProviderNotConfiguredError
from src.integrations.registry import build_client, provider_configured
from tests import pg_helper

PASSPHRASE = "test-passphrase"


class TestRegistryPerOrgCredentials(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()
        self.admin = Actor(None, "System", "admin", org_id=self.org_id)

    def test_build_client_raises_when_org_has_no_credentials(self):
        with self.assertRaises(ProviderNotConfiguredError):
            build_client("github", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)

    def test_build_client_builds_a_real_client_from_stored_org_credentials(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_id, "github",
            {"organization": "acme-org"}, PASSPHRASE, secret="gh-tok",
        )
        client = build_client("github", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)
        self.assertEqual(client.organization, "acme-org")

    def test_build_client_demo_flag_ignores_org_credentials_entirely(self):
        client = build_client("github", {}, demo=True, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)
        self.assertEqual(client.organization, "example-org")  # DemoGitHubClient's fixed org

    def test_provider_configured_reports_true_once_an_org_sets_credentials(self):
        self.assertFalse(provider_configured("cloudflare", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE))
        connectors_api.set_credentials(self.store, self.admin, self.org_id, "cloudflare", {}, PASSPHRASE, secret="cf-tok")
        self.assertTrue(provider_configured("cloudflare", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE))

    def test_build_client_raises_when_config_saved_but_no_secret_ever_set(self):
        # Config-only save (e.g. a GitHub organization name) with no secret must
        # not fall through to an env var - a row existing is not enough.
        connectors_api.set_credentials(
            self.store, self.admin, self.org_id, "github",
            {"organization": "acme-org"}, PASSPHRASE, secret=None,
        )
        with patch.dict("os.environ", {"NULLEXPERT_GITHUB_TOKEN": "env-leaked-token"}):
            with self.assertRaises(ProviderNotConfiguredError):
                build_client("github", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)
            self.assertFalse(
                provider_configured("github", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)
            )


if __name__ == "__main__":
    unittest.main()
