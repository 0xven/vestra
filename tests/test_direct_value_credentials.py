import unittest
from unittest.mock import patch

from src.checks.graph import GraphClient, GraphError
from src.integrations.auth import BearerTokenAuth
from src.integrations.providers.cloudflare import CloudflareClient
from src.integrations.providers.github import GitHubClient


class TestDirectValueCredentials(unittest.TestCase):
    def test_graph_client_uses_direct_secret_value_over_env_var(self):
        client = GraphClient("tenant-1", "client-1", client_secret_value="direct-secret")
        with patch.object(client, "_request_json", return_value={"access_token": "tok", "expires_in": 3600}) as mocked:
            token = client._token()
        self.assertEqual(token, "tok")
        sent_body = mocked.call_args[0][0].data.decode("utf-8")
        self.assertIn("client_secret=direct-secret", sent_body)

    def test_graph_client_without_any_secret_source_raises(self):
        client = GraphClient("tenant-1", "client-1")
        with self.assertRaises(GraphError):
            client._token()

    def test_bearer_token_auth_prefers_direct_value(self):
        auth = BearerTokenAuth(env_var=None, provider="Test", direct_value="tok-123")
        self.assertEqual(auth.headers(), {"Authorization": "Bearer tok-123"})

    def test_github_client_accepts_a_direct_token_value(self):
        client = GitHubClient("acme-org", token_value="gh-tok")
        # No env var read at all: constructing with a direct value must not
        # raise even with no NULLEXPERT_GITHUB_TOKEN set in the environment.
        self.assertEqual(client.organization, "acme-org")

    def test_cloudflare_client_accepts_a_direct_token_value(self):
        client = CloudflareClient(token_value="cf-tok")
        self.assertIsNotNone(client)


if __name__ == "__main__":
    unittest.main()
