"""No API response may carry credential material.

Every user row used to leave the server whole: `GET /api/v1/users`, the user
list inside every `GET /api/v1/session`, the admin user responses, and each
Personnel record all included `password_hash` and `sso_subject`, so any
signed-in employee received every account's password hash. This sweeps every
GET route as the admin (who sees the most), plus the mutations that return a
user, and fails on the secret column names or their real values.
"""

import json
import unittest

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import seed as seeder
from src.appstore.store import USER_SECRET_COLUMNS, AppStore
from tests import pg_helper

SSO_SUBJECT = "idp-subject-must-never-leave"


class NoSecretFieldsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(dsn)
        cls.store = AppStore(dsn)
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Secrets') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.store, org_id=cls.org)
        with cls.store.read(org_id=cls.org) as connection:
            connection.execute(
                "UPDATE users SET sso_provider = 'entra', sso_subject = %s, failed_login_count = 3 "
                "WHERE id = (SELECT id FROM users WHERE org_id = %s AND role = 'owner' ORDER BY id LIMIT 1)",
                (SSO_SUBJECT, cls.org),
            )
            cls.hashes = [row["password_hash"] for row in connection.execute(
                "SELECT password_hash FROM users WHERE org_id = %s AND password_hash IS NOT NULL", (cls.org,)
            ).fetchall()]
            cls.user_ids = [row["id"] for row in connection.execute(
                "SELECT id FROM users WHERE org_id = %s ORDER BY id", (cls.org,)
            ).fetchall()]
            connection.commit()
        admin_id = next(u["id"] for u in cls.store.users(org_id=cls.org) if u["role"] == "admin")
        cls.admin = cls.store.actor_from_user_id(cls.org, admin_id)
        cls.router = build_router()

    def call(self, method, path, body=None, query=None):
        handler, params = self.router.resolve(method, path)
        request = Request(method, path, params, query or {}, body or {}, self.admin, self.store,
                          {"registered": [], "config": {}})
        return handler(request)

    def assert_clean(self, label, payload):
        text = json.dumps(payload, default=str)
        for column in USER_SECRET_COLUMNS:
            self.assertNotIn('"%s"' % column, text, "%s returns %s" % (label, column))
        self.assertNotIn(SSO_SUBJECT, text, "%s returns an SSO subject" % label)
        for value in self.hashes:
            self.assertNotIn(value, text, "%s returns a password hash" % label)

    def test_the_fixture_really_has_secrets_to_leak(self):
        self.assertTrue(self.hashes)

    def test_no_get_route_returns_credential_material(self):
        swept = 0
        for method, pattern, _permission, public in self.router.routes():
            if method != "GET" or public:
                continue
            # A person route is swept once per real user; the rest with a dummy id.
            ids = self.user_ids if "{user_id}" in pattern else ["x"]
            for value in ids:
                path = pattern.replace("{user_id}", value)
                while "{" in path:
                    start = path.index("{")
                    path = path[:start] + "x" + path[path.index("}") + 1:]
                try:
                    _status, payload = self.call(method, path)
                except Exception:
                    continue
                swept += 1
                self.assert_clean("%s %s" % (method, path), payload)
        self.assertGreater(swept, 40)

    def test_user_mutations_return_no_credential_material(self):
        owner = next(u["id"] for u in self.store.users(org_id=self.org) if u["role"] == "owner")
        _status, created = self.call("POST", "/api/v1/admin/users",
                                     {"name": "Leak Probe", "email": "leak-probe@example.test", "role": "employee"})
        self.assert_clean("POST /admin/users", created)
        self.assert_clean("PATCH /admin/users", self.call("PATCH", "/api/v1/admin/users/%s" % owner, {"title": "Lead"})[1])
        _status, password = self.call("POST", "/api/v1/admin/users/%s/password" % created["user"]["id"],
                                      {"password": "a-long-new-password"})
        self.assert_clean("POST /admin/users/password", password)
        self.assert_clean("PATCH /people", self.call("PATCH", "/api/v1/people/%s" % owner, {"department": "Security"})[1])


if __name__ == "__main__":
    unittest.main()
