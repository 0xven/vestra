import os
import unittest

from src.api.router import Router
from src.api.routes import build_router
from src.appstore.store import Actor, AppStore
from src.integrations.registry import PROVIDERS
from tests import pg_helper


class FakeRequest:
    def __init__(self, store, actor, config, body=None, params=None):
        self.store = store
        self.actor = actor
        self.context = {"config": config}
        self.body = body or {}
        self.params = params or {}

    def param(self, name):
        return self.params[name]

    def require(self, name):
        if name not in self.body:
            from src.appstore.errors import ValidationError
            raise ValidationError("'%s' is required" % name)
        return self.body[name]

    def flag(self, name):
        return bool(self.body.get(name))


class TestConnectorRoutes(unittest.TestCase):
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
        os.environ["NULLEXPERT_TEST_CONNECTOR_SECRET_KEY"] = "test-passphrase"
        self.addCleanup(lambda: os.environ.pop("NULLEXPERT_TEST_CONNECTOR_SECRET_KEY", None))
        self.config = {"storage": {"connector_secret_key_env_var": "NULLEXPERT_TEST_CONNECTOR_SECRET_KEY"}}
        self.router: Router = build_router()

    def _dispatch(self, method, path, body=None):
        handler, params = self.router.resolve(method, path)
        request = FakeRequest(self.store, self.admin, self.config, body=body, params=params)
        return handler(request)

    def test_get_connectors_lists_declared_providers(self):
        status, payload = self._dispatch("GET", "/api/v1/admin/connectors")
        self.assertEqual(status, 200)
        provider_ids = {row["provider_id"] for row in payload["connectors"]}
        self.assertEqual(provider_ids, set(PROVIDERS.keys()))
        self.assertEqual(len(provider_ids), 36)

    def test_put_connectors_sets_credentials(self):
        status, payload = self._dispatch(
            "PUT", "/api/v1/admin/connectors/github",
            body={"config": {"organization": "acme"}, "secret": "gh-tok"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["connector"]["secret_set"])

    def test_delete_connectors_clears_credentials(self):
        self._dispatch("PUT", "/api/v1/admin/connectors/github", body={"config": {}, "secret": "gh-tok"})
        status, _ = self._dispatch("DELETE", "/api/v1/admin/connectors/github")
        self.assertEqual(status, 204)


if __name__ == "__main__":
    unittest.main()
