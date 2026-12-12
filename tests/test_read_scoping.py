"""Phase 3 read scoping (KLR-080): own-record filters and history checks."""

import unittest

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import seed as seeder
from src.appstore.errors import PermissionError_
from src.appstore.store import AppStore
from tests import pg_helper


class ReadScopingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(dsn)
        cls.store = AppStore(dsn)
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Scope') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.store, org_id=cls.org)
        users = {u["role"]: u["id"] for u in reversed(cls.store.users(org_id=cls.org, active_only=True))}
        cls.admin = cls.store.actor_from_user_id(cls.org, users["admin"])
        users["auditor"] = admin_api.create_user(
            cls.store, cls.admin, cls.org, {"name": "Scope Auditor", "email": "scope-auditor@example.test", "role": "auditor"}
        )["id"]
        cls.actors = {role: cls.store.actor_from_user_id(cls.org, uid) for role, uid in users.items()}
        cls.router = build_router()

    def call(self, role, method, path, query=None):
        handler, params = self.router.resolve(method, path)
        request = Request(method, path, params, query or {}, {}, self.actors[role], self.store,
                          {"registered": [], "config": {}})
        return handler(request)

    def test_employee_people_list_is_only_themselves(self):
        _status, payload = self.call("employee", "GET", "/api/v1/people")
        self.assertEqual([p["id"] for p in payload["people"]], [self.actors["employee"].user_id])

    def test_owner_people_list_is_the_roster(self):
        _status, payload = self.call("owner", "GET", "/api/v1/people")
        self.assertGreater(len(payload["people"]), 1)

    def test_employee_cannot_open_someone_elses_record_or_workload(self):
        other = self.actors["owner"].user_id
        for path in ("/api/v1/people/%s" % other, "/api/v1/people/%s/workload" % other):
            with self.assertRaises(PermissionError_):
                self.call("employee", "GET", path)

    def test_employee_can_open_their_own_record_and_workload(self):
        me = self.actors["employee"].user_id
        self.call("employee", "GET", "/api/v1/people/%s" % me)
        self.call("employee", "GET", "/api/v1/people/%s/workload" % me)

    def test_employee_tasks_default_to_their_own_and_refuse_others(self):
        me = self.actors["employee"].user_id
        _status, payload = self.call("employee", "GET", "/api/v1/tasks")
        self.assertTrue(all(task["user_id"] == me for task in payload["tasks"]))
        with self.assertRaises(PermissionError_):
            self.call("employee", "GET", "/api/v1/tasks", {"user_id": [self.actors["owner"].user_id]})

    def test_owner_tasks_are_unfiltered(self):
        _status, everyone = self.call("owner", "GET", "/api/v1/tasks")
        _status, mine = self.call("employee", "GET", "/api/v1/tasks")
        self.assertGreaterEqual(len(everyone["tasks"]), len(mine["tasks"]))

    def test_history_follows_the_entitys_read_permission(self):
        query = {"entity_type": ["vendor"], "entity_id": ["x"]}
        with self.assertRaises(PermissionError_):
            self.call("employee", "GET", "/api/v1/audit-events", query)
        # The auditor cannot read vendor records but reads the whole audit log,
        # which includes vendor change events; that is what the log is for.
        self.call("auditor", "GET", "/api/v1/audit-events", query)
        self.call("owner", "GET", "/api/v1/audit-events", query)
        policy = {"entity_type": ["policy"], "entity_id": ["x"]}
        self.call("employee", "GET", "/api/v1/audit-events", policy)
        self.call("auditor", "GET", "/api/v1/audit-events", policy)

    def test_history_for_an_unmapped_entity_needs_the_audit_log(self):
        query = {"entity_type": ["session"], "entity_id": ["x"]}
        with self.assertRaises(PermissionError_):
            self.call("owner", "GET", "/api/v1/audit-events", query)
        self.call("auditor", "GET", "/api/v1/audit-events", query)
        self.call("admin", "GET", "/api/v1/audit-events", query)

    def test_auditor_reads_evidence_but_cannot_write_or_self_serve(self):
        self.call("auditor", "GET", "/api/v1/controls")
        for method, path in (("POST", "/api/v1/policies"), ("POST", "/api/v1/tasks/1/complete"),
                             ("POST", "/api/v1/policy-assignments/1/acknowledge")):
            with self.assertRaises(PermissionError_):
                self.call("auditor", method, path)

    def test_employee_sees_published_trust_center_only(self):
        self.call("employee", "GET", "/api/v1/trust-center/public")
        for path in ("/api/v1/trust-center", "/api/v1/trust-center/candidates"):
            with self.assertRaises(PermissionError_):
                self.call("employee", "GET", path)


if __name__ == "__main__":
    unittest.main()
