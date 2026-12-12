"""Custom roles (KLR-080 phase 4): storage integrity, the API, no escalation,
and permissions resolved on every request."""

import json
import unittest

import psycopg

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import people as people_api
from src.appstore import roles as roles_api
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.permissions import ROLE_PERMISSIONS
from src.appstore.store import AppStore
from tests import pg_helper


class RolesTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        self.org = pg_helper.seeded_database(self.dsn)
        self.store = AppStore(self.dsn)
        with self.store.read(org_id=None) as connection:
            self.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('B') RETURNING id").fetchone()["id"])
            connection.commit()
        self.users = {u["role"]: u["id"] for u in reversed(self.store.users(org_id=self.org, active_only=True))}
        self.admin = self.store.actor_from_user_id(self.org, self.users["admin"])

    def create(self, name, permissions, actor=None):
        return roles_api.create_role(self.store, actor or self.admin, self.org, {"name": name, "permissions": permissions})

    def give_role(self, user_id, key):
        return admin_api.update_user(self.store, self.admin, self.org, user_id, {"role": key})


class StorageIntegrityTests(RolesTestCase):
    def raw(self, sql, params=()):
        with psycopg.connect(self.dsn, autocommit=True) as connection:
            connection.execute(sql, params)

    def test_an_unknown_role_is_refused_by_the_database(self):
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            self.raw("UPDATE users SET role = 'wizard' WHERE id = %s", (self.users["employee"],))

    def test_a_custom_role_is_valid_only_in_its_own_org(self):
        key = self.create("Vendor manager", ["vendors:read"])["key"]
        self.raw("UPDATE users SET role = %s WHERE id = %s", (key, self.users["employee"]))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            self.raw(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES ('b-user', %s, 'B', 'b@example.test', %s, 1, 'user', '2026-09-30T00:00:00Z')",
                (self.org_b, key),
            )

    def test_an_assigned_role_cannot_be_deleted_or_rekeyed_in_the_database(self):
        key = self.create("Vendor manager", ["vendors:read"])["key"]
        self.raw("UPDATE users SET role = %s WHERE id = %s", (key, self.users["employee"]))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            self.raw("DELETE FROM roles WHERE key = %s", (key,))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            self.raw("UPDATE roles SET key = 'renamed' WHERE key = %s", (key,))

    def test_a_custom_key_cannot_shadow_a_system_role(self):
        with self.assertRaises(psycopg.errors.CheckViolation):
            self.raw(
                "INSERT INTO roles (org_id, key, name, created_at, updated_at) VALUES (%s, 'admin', 'X', 'n', 'n')",
                (self.org,),
            )

    def test_one_org_cannot_see_another_orgs_roles(self):
        self.create("Vendor manager", ["vendors:read"])
        with psycopg.connect(pg_helper.test_app_dsn()) as connection:
            connection.execute("SELECT set_config('app.current_org', %s, false)", (self.org_b,))
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM roles").fetchone()[0], 0)

    def test_the_trigger_lists_exactly_the_system_roles(self):
        from pathlib import Path
        import re
        sql = (Path(__file__).resolve().parents[1] / "src/appstore/migrations/0027_custom_roles.sql").read_text()
        for listed in re.findall(r"IN \(([^)]*'auditor'[^)]*)\)", sql):
            self.assertEqual(set(re.findall(r"'([a-z]+)'", listed)), set(ROLE_PERMISSIONS), listed)


class RolesApiTests(RolesTestCase):
    def test_create_derives_a_key_sorts_permissions_and_audits(self):
        role = self.create("Vendor manager", ["vendors:write", "vendors:read", "vendors:read"])
        self.assertEqual(role["key"], "vendor_manager")
        self.assertEqual(role["permissions"], ["vendors:read", "vendors:write"])
        self.assertFalse(role["is_system"])
        events = self.store.audit_events(self.org, "role", "Vendor manager")
        self.assertEqual(events[0]["action"], "role.create")

    def test_the_list_holds_system_roles_first_with_member_counts(self):
        self.create("Vendor manager", ["vendors:read"])
        listed = roles_api.list_roles(self.store, self.admin, self.org)
        self.assertEqual([r["key"] for r in listed[:5]], ["admin", "approver", "owner", "employee", "auditor"])
        self.assertEqual(listed[-1]["key"], "vendor_manager")
        self.assertGreaterEqual(next(r for r in listed if r["key"] == "admin")["member_count"], 1)
        self.assertFalse(listed[0]["can"]["edit"]["allowed"])

    def test_update_records_what_changed(self):
        key = self.create("Vendor manager", ["vendors:read"])["key"]
        role = roles_api.update_role(self.store, self.admin, self.org, key,
                                     {"name": "Vendor lead", "permissions": ["vendors:read", "vendors:approve"]})
        self.assertEqual(role["name"], "Vendor lead")
        event = self.store.audit_events(self.org, "role", key)[0]
        detail = json.loads(event["detail"]) if isinstance(event["detail"], str) else event["detail"]
        self.assertEqual(detail["added"], ["vendors:approve"])
        self.assertEqual(detail["removed"], [])

    def test_system_roles_cannot_be_changed_or_deleted_but_can_be_duplicated(self):
        with self.assertRaises(ConflictError):
            roles_api.update_role(self.store, self.admin, self.org, "owner", {"name": "Boss"})
        with self.assertRaises(ConflictError):
            roles_api.delete_role(self.store, self.admin, self.org, "owner")
        copy = roles_api.duplicate_role(self.store, self.admin, self.org, "owner", {})
        self.assertEqual(copy["name"], "Owner (custom)")
        self.assertEqual(set(copy["permissions"]), ROLE_PERMISSIONS["owner"])

    def test_delete_is_refused_while_the_role_is_held(self):
        key = self.create("Vendor manager", ["vendors:read"])["key"]
        self.give_role(self.users["employee"], key)
        with self.assertRaises(ConflictError):
            roles_api.delete_role(self.store, self.admin, self.org, key)
        self.give_role(self.users["employee"], "employee")
        self.assertEqual(roles_api.delete_role(self.store, self.admin, self.org, key), {"deleted": key})

    def test_bad_input_is_refused(self):
        for name, permissions in (("", ["vendors:read"]), ("Owner", []), ("admin", []),
                                  ("X", ["vendors:fly"]), ("X", "vendors:read")):
            with self.assertRaises(ValidationError, msg=repr((name, permissions))):
                self.create(name, permissions)
        self.create("Vendor manager", [])
        with self.assertRaises(ValidationError):
            self.create("vendor MANAGER", [])

    def test_the_routes_answer(self):
        router = build_router()

        def call(method, path, body=None):
            handler, params = router.resolve(method, path)
            return handler(Request(method, path, params, {}, body or {}, self.admin, self.store, {}))

        status, payload = call("POST", "/api/v1/roles", {"name": "Vendor manager", "permissions": ["vendors:read"]})
        self.assertEqual(status, 201)
        self.assertEqual(call("GET", "/api/v1/roles")[1]["roles"][-1]["key"], "vendor_manager")
        self.assertTrue(call("GET", "/api/v1/permissions")[1]["resources"])
        self.assertEqual(call("DELETE", "/api/v1/roles/vendor_manager")[1], {"deleted": "vendor_manager"})


class NoEscalationTests(RolesTestCase):
    def actor_with(self, name, permissions, user_role="employee"):
        key = self.create(name, permissions)["key"]
        self.give_role(self.users[user_role], key)
        return self.store.actor_from_user_id(self.org, self.users[user_role])

    def test_a_role_manager_cannot_create_a_role_above_themselves(self):
        manager = self.actor_with("Role manager", ["roles:manage", "vendors:read"])
        self.create("Vendor reader", ["vendors:read"], actor=manager)
        with self.assertRaises(PermissionError_):
            self.create("Vendor writer", ["vendors:write"], actor=manager)

    def test_a_user_manager_cannot_promote_or_take_over_a_stronger_user(self):
        manager = self.actor_with("User manager", ["users:manage"])
        with self.assertRaises(PermissionError_):
            admin_api.update_user(self.store, manager, self.org, self.users["owner"], {"role": "admin"})
        with self.assertRaises(PermissionError_):
            admin_api.set_password(self.store, manager, self.org, self.users["admin"], "a-long-new-password")

    def test_an_owner_cannot_promote_anyone_to_admin_through_personnel(self):
        owner = self.store.actor_from_user_id(self.org, self.users["owner"])
        for target in (self.users["employee"], self.users["owner"]):
            with self.assertRaises(PermissionError_):
                people_api.update_person(self.store, owner, self.org, target, {"role": "admin"})
        people_api.update_person(self.store, owner, self.org, self.users["employee"], {"role": "owner"})

    def test_an_owner_cannot_demote_an_approver(self):
        owner = self.store.actor_from_user_id(self.org, self.users["owner"])
        with self.assertRaises(PermissionError_):
            people_api.update_person(self.store, owner, self.org, self.users["approver"], {"role": "employee"})


class ResolutionTests(RolesTestCase):
    def test_a_custom_role_user_holds_exactly_the_stored_set_and_edits_apply_at_once(self):
        key = self.create("Vendor manager", ["vendors:read", "vendors:write"])["key"]
        self.give_role(self.users["employee"], key)
        actor = self.store.actor_from_user_id(self.org, self.users["employee"])
        self.assertEqual(actor.permissions, {"vendors:read", "vendors:write"})
        roles_api.update_role(self.store, self.admin, self.org, key, {"permissions": ["vendors:read"]})
        self.assertEqual(self.store.actor_from_user_id(self.org, self.users["employee"]).permissions, {"vendors:read"})

    def test_a_stored_key_the_catalog_no_longer_has_is_dropped(self):
        key = self.create("Vendor manager", ["vendors:read"])["key"]
        with psycopg.connect(self.dsn, autocommit=True) as connection:
            connection.execute("UPDATE roles SET permissions = '{vendors:read,vendors:teleport}' WHERE key = %s", (key,))
        self.give_role(self.users["employee"], key)
        self.assertEqual(self.store.actor_from_user_id(self.org, self.users["employee"]).permissions, {"vendors:read"})

    def test_the_session_reports_the_custom_role_by_name(self):
        key = self.create("Vendor manager", ["vendors:read"])["key"]
        self.give_role(self.users["employee"], key)
        actor = self.store.actor_from_user_id(self.org, self.users["employee"])
        handler, params = build_router().resolve("GET", "/api/v1/session")
        _status, payload = handler(Request("GET", "/api/v1/session", params, {}, {}, actor, self.store, {}))
        self.assertEqual(payload["actor"]["role"], key)
        self.assertEqual(payload["actor"]["role_name"], "Vendor manager")
        self.assertEqual(payload["actor"]["permissions"], ["vendors:read"])


if __name__ == "__main__":
    unittest.main()
