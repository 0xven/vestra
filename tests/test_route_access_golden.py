import json
import os
import unittest
from pathlib import Path

from src.appstore import admin as admin_api
from src.appstore import seed as seeder
from src.appstore.store import AppStore
from tests import pg_helper
from tests.route_access import ROLES, sweep

GOLDEN = Path(__file__).with_name("golden") / "route_access.json"


class RouteAccessGoldenTests(unittest.TestCase):
    def test_route_access_matches_golden(self):
        dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(dsn)
        store = AppStore(dsn)
        store.migrate()
        with store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Golden') RETURNING id")
                org_id = str(cur.fetchone()["id"])
            connection.commit()
        seeder.seed(store, org_id=org_id)
        users = {user["role"]: user["id"] for user in reversed(store.users(org_id=org_id, active_only=True))}
        admin = store.actor_from_user_id(org_id, users["admin"])
        users["auditor"] = admin_api.create_user(
            store, admin, org_id, {"name": "Golden Auditor", "email": "auditor@example.test", "role": "auditor"}
        )["id"]
        actors = {role: store.actor_from_user_id(org_id, users[role]) for role in ROLES}
        observed = sweep(store, org_id, actors)
        if os.environ.get("REGEN_ROUTE_ACCESS") == "1":
            GOLDEN.write_text(json.dumps(observed, indent=1, sort_keys=True) + "\n")
        expected = json.loads(GOLDEN.read_text())
        changed = {k: (expected.get(k), v) for k, v in observed.items() if expected.get(k) != v}
        missing = sorted(set(expected) - set(observed))
        self.assertEqual({}, changed, "role access changed for these routes")
        self.assertEqual([], missing)


if __name__ == "__main__":
    unittest.main()
