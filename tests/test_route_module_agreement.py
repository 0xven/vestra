"""The route table and the in-module checks must name the same permission.

For every permissioned route, an actor holding only that route's declared
permission calls the handler (dummy path ids, empty body, as in
`tests/route_access.py`). If the handler still raises `PermissionError_`, the
module checks a different key than the route table, which a custom role would
expose as "the page lets me in, the action refuses me" (KLR-080 phase 4).

Limit: an in-module check that sits behind validation or a not-found lookup is
never reached with an empty body, so this cannot prove agreement everywhere.
"""

import unittest

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import seed as seeder
from src.appstore.errors import PermissionError_
from src.appstore.store import Actor, AppStore
from tests import pg_helper
from tests.route_access import SKIP

# Deliberate second checks after the route permission: (method, pattern) to the
# keys that are expected to be refused, or None for every key.
EXPECTED_SECOND_CHECK = {
    # Record history also needs read access to the record's own register;
    # with no entity type it needs the whole audit log.
    ("GET", "/api/v1/audit-events"): None,
    # `read_own` opens only the caller's own record; the probe asks for another.
    ("GET", "/api/v1/people/{user_id}"): {"people:read_own"},
    ("GET", "/api/v1/people/{user_id}/workload"): {"people:read_own"},
}


class RouteModuleAgreementTests(unittest.TestCase):
    def test_the_route_permission_alone_passes_every_module_check(self):
        dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(dsn)
        store = AppStore(dsn)
        store.migrate()
        with store.read(org_id=None) as connection:
            org_id = str(connection.execute("INSERT INTO org (name) VALUES ('Agree') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(store, org_id=org_id)
        owner = next(u for u in store.users(org_id=org_id, active_only=True) if u["role"] == "owner")

        router = build_router()
        disagreements = []
        for method, pattern, permission, public in router.routes():
            if public or permission is None or (method, pattern) in SKIP:
                continue
            expected = EXPECTED_SECOND_CHECK.get((method, pattern), set())
            keys = (permission,) if isinstance(permission, str) else permission
            path = pattern
            while "{" in path:
                start = path.index("{")
                path = path[:start] + "x" + path[path.index("}") + 1:]
            for key in keys:
                if expected is None or key in expected:
                    continue
                actor = Actor(owner["id"], owner["name"], "custom_probe", org_id, permissions=frozenset({key}))
                handler, params = router.resolve(method, path)
                request = Request(method, path, params, {}, {}, actor, store, {"registered": [], "config": {}})
                try:
                    handler(request)
                except PermissionError_ as exc:
                    disagreements.append("%s %s with only %s: %s" % (method, pattern, key, exc.message))
                except Exception:
                    pass
        from src.jobs.worker import wait_for_active_jobs
        wait_for_active_jobs()
        self.assertEqual([], disagreements)


if __name__ == "__main__":
    unittest.main()
