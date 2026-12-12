import json
import re
import unittest
from pathlib import Path

from src.api.router import Request, Router
from src.api.routes import build_router
from src.appstore.errors import PermissionError_
from src.appstore.permissions import PERMISSIONS, ROLE_PERMISSIONS, permissions_for_role
from src.appstore.store import Actor

ROLES = ("admin", "approver", "owner", "employee")
ADMIN_ONLY = {"users:manage", "org_settings:manage", "connectors:manage", "reports:read_admin", "audit_log:read", "roles:manage"}


class CatalogTests(unittest.TestCase):
    def test_keys_are_never_removed_or_renamed(self):
        """Stored custom roles name these keys. Add a key by appending it to
        tests/golden/permission_keys.json; never remove or rename one."""
        snapshot = set(json.loads((Path(__file__).with_name("golden") / "permission_keys.json").read_text()))
        self.assertEqual(snapshot - PERMISSIONS, set(), "a permission key was removed or renamed")
        self.assertEqual(PERMISSIONS - snapshot, set(), "new keys: add them to tests/golden/permission_keys.json")

    def test_every_resource_and_action_has_a_label(self):
        from src.appstore.permissions import ACTION_LABELS, RESOURCE_LABELS, RESOURCES

        self.assertEqual(set(RESOURCES) - set(RESOURCE_LABELS), set())
        self.assertEqual({a for actions in RESOURCES.values() for a in actions} - set(ACTION_LABELS), set())

    def test_keys_are_well_formed(self):
        for key in PERMISSIONS:
            resource, _, action = key.partition(":")
            self.assertTrue(resource and action, key)

    def test_every_role_set_is_inside_the_catalog(self):
        for role, granted in ROLE_PERMISSIONS.items():
            self.assertLessEqual(granted, PERMISSIONS, role)

    def test_unknown_role_gets_nothing(self):
        self.assertEqual(permissions_for_role("nobody"), frozenset())


class RoleParityTests(unittest.TestCase):
    """The permission sets must agree with the legacy role rules they replaced
    (KLR-080 phase 4 swapped every `may_author`/`may_approve`/`is_admin` call
    for a `can(...)` on the same actor). Kept inline so the proof survives."""

    LEGACY_AUTHOR = {"admin", "owner", "approver"}
    LEGACY_APPROVE = {"admin", "approver"}
    ALL_ROLES = ROLES + ("auditor",)

    def actor(self, role):
        return Actor("u", "U", role, "org")

    def test_write_matches_the_legacy_author_rule(self):
        writes = {k for k in PERMISSIONS if k.endswith(":write")}
        for role in self.ALL_ROLES:
            held = writes & self.actor(role).permissions
            self.assertEqual(held, writes if role in self.LEGACY_AUTHOR else set(), role)

    def test_approve_matches_the_legacy_approve_rule(self):
        approves = {k for k in PERMISSIONS if k.endswith(":approve")}
        for role in self.ALL_ROLES:
            held = approves & self.actor(role).permissions
            self.assertEqual(held, approves if role in self.LEGACY_APPROVE else set(), role)

    def test_admin_only_permissions_match_the_legacy_admin_rule(self):
        for role in self.ALL_ROLES:
            held = (ADMIN_ONLY - {"audit_log:read"}) & self.actor(role).permissions
            expected = ADMIN_ONLY - {"audit_log:read"} if role == "admin" else set()
            self.assertEqual(held, expected, role)

    def test_the_legacy_role_helpers_are_gone(self):
        for name in ("may_author", "may_approve", "is_admin"):
            self.assertFalse(hasattr(Actor, name), name)
        root = Path(__file__).resolve().parents[1] / "src"
        pattern = re.compile(r"\.(may_author|may_approve)\(|\.is_admin\b")
        offenders = [str(path) for path in root.rglob("*.py") if pattern.search(path.read_text())]
        self.assertEqual(offenders, [])

    def test_owner_approver_admin_still_read_every_register(self):
        reads = {k for k in PERMISSIONS if k.endswith(":read")} - ADMIN_ONLY
        for role in ("admin", "approver", "owner"):
            self.assertLessEqual(reads, self.actor(role).permissions, role)


class NarrowReadTests(unittest.TestCase):
    """Phase 3: employee and auditor read only what the table in the plan grants."""

    def can(self, role, key):
        return Actor("u", "U", role, "org").can(key)

    def test_employee_reads_are_narrow(self):
        for key in ("policies:read", "evidence:read", "people:read_own", "tasks:read_own",
                    "trust_center:read_published", "policies:acknowledge", "tasks:complete"):
            self.assertTrue(self.can("employee", key), key)
        for key in ("vendors:read", "risks:read", "vulnerabilities:read", "people:read", "tasks:read",
                    "access:read", "controls:read", "documents:read", "audits:read", "questionnaires:read",
                    "trust_center:read", "audit_log:read"):
            self.assertFalse(self.can("employee", key), key)

    def test_auditor_is_read_only(self):
        granted = permissions_for_role("auditor")
        for key in granted:
            self.assertTrue(key.endswith(":read") or key.endswith(":read_published"), key)
        for key in ("vendors:read", "people:read", "answers:read", "reports:read", "roadmap:read"):
            self.assertNotIn(key, granted)
        for key in ("controls:read", "documents:read", "risks:read", "audit_log:read"):
            self.assertIn(key, granted)
        self.assertFalse({k for k in granted if k.endswith((":write", ":approve", ":manage"))})


class FrontendMirrorTests(unittest.TestCase):
    """The frontend keeps a copy of the role sets for its fakes and a route map."""

    ROOT = Path(__file__).resolve().parents[1] / "frontend" / "src"

    def test_frontend_role_fixture_matches_the_backend(self):
        fixture = json.loads((self.ROOT / "test" / "rolePermissions.json").read_text())
        self.assertEqual(fixture, {role: sorted(keys) for role, keys in ROLE_PERMISSIONS.items()})

    def test_frontend_catalog_fixture_matches_the_backend(self):
        from src.appstore.permissions import SYSTEM_ROLE_INFO, SYSTEM_ROLES, catalog

        fixture = json.loads((self.ROOT / "test" / "permissionCatalog.json").read_text())
        self.assertEqual(fixture["resources"], catalog())
        self.assertEqual(fixture["system_roles"], [
            {"key": key, "name": SYSTEM_ROLE_INFO[key][0], "description": SYSTEM_ROLE_INFO[key][1]} for key in SYSTEM_ROLES
        ])

    def test_frontend_route_map_only_names_real_permissions(self):
        text = (self.ROOT / "lib" / "permissions.ts").read_text()
        block = text[text.index("ROUTE_REQUIRES"):]
        keys = set(re.findall(r'"([a-z_]+:[a-z_]+)"', block))
        self.assertTrue(keys)
        self.assertLessEqual(keys, PERMISSIONS)


class ActorTests(unittest.TestCase):
    def test_require_raises_forbidden_with_the_permission(self):
        with self.assertRaises(PermissionError_) as caught:
            Actor("u", "U", "employee", "org").require("policies:write")
        self.assertEqual(caught.exception.detail, {"permission": "policies:write"})

    def test_unknown_permission_is_a_programming_error(self):
        with self.assertRaises(ValueError):
            Actor("u", "U", "admin", "org").can("policies:writ")

    def test_explicit_permissions_override_the_role(self):
        actor = Actor("u", "U", "employee", "org", permissions=frozenset({"policies:write"}))
        self.assertTrue(actor.can("policies:write"))
        self.assertFalse(actor.can("policies:read"))

    def test_system_actor_can_do_everything(self):
        self.assertEqual(Actor.system().permissions, PERMISSIONS)


class RouterEnforcementTests(unittest.TestCase):
    def call(self, router, role):
        handler, params = router.resolve("POST", "/api/v1/things")
        request = Request("POST", "/api/v1/things", params, {}, {}, Actor("u", "U", role, "org"), None)
        return handler(request)

    def test_permission_is_enforced_before_the_handler_runs(self):
        ran = []
        router = Router()
        router.add("POST", "/api/v1/things", lambda r: ran.append(1) or (201, {}), permission="policies:write")
        self.assertEqual(self.call(router, "owner"), (201, {}))
        with self.assertRaises(PermissionError_):
            self.call(router, "employee")
        self.assertEqual(ran, [1])

    def test_strict_router_rejects_an_undeclared_route(self):
        with self.assertRaises(ValueError):
            Router(strict=True).add("GET", "/x", lambda r: (200, {}))

    def test_strict_router_accepts_declared_and_public_routes(self):
        router = Router(strict=True)
        router.add("GET", "/a", lambda r: (200, {}), permission="policies:read")
        router.add("GET", "/b", lambda r: (200, {}), public=True)
        self.assertEqual(router.undeclared(), [])

    def test_unknown_permission_or_public_plus_permission_is_rejected(self):
        with self.assertRaises(ValueError):
            Router().add("GET", "/a", lambda r: (200, {}), permission="nope:read")
        with self.assertRaises(ValueError):
            Router().add("GET", "/a", lambda r: (200, {}), permission="policies:read", public=True)

    def test_undeclared_routes_are_listed_on_a_lenient_router(self):
        router = Router()
        router.add("get", "/a", lambda r: (200, {}))
        self.assertEqual(router.undeclared(), [("GET", "/a")])


class SessionPayloadTests(unittest.TestCase):
    def test_session_reports_the_sorted_permission_list(self):
        class Store:
            def users(self, org_id, active_only=False):
                return []

        handler, params = build_router().resolve("GET", "/api/v1/session")
        actor = Actor("u", "U", "employee", "org")
        _status, payload = handler(Request("GET", "/api/v1/session", params, {}, {}, actor, Store()))
        self.assertEqual(payload["actor"]["permissions"], sorted(actor.permissions))
        self.assertNotIn("policies:write", payload["actor"]["permissions"])


class RealRouterCoverageTests(unittest.TestCase):
    def test_every_route_declares_authorization(self):
        router = build_router()
        self.assertEqual(router.undeclared(), [])
        self.assertTrue(router.strict)

    def test_route_table_has_no_stale_entries(self):
        from src.api.route_permissions import AUTHENTICATED, PUBLIC, ROUTE_PERMISSIONS

        actual = {(method, pattern) for method, pattern, _p, _pub in build_router().routes()}
        declared = set(ROUTE_PERMISSIONS) | set(PUBLIC) | set(AUTHENTICATED)
        self.assertEqual(declared - actual, set())
        self.assertEqual(actual - declared, set())
        used = set()
        for value in ROUTE_PERMISSIONS.values():
            used |= {value} if isinstance(value, str) else set(value)
        self.assertLessEqual(used, PERMISSIONS)

    def test_no_route_is_both_permissioned_and_open(self):
        from src.api.route_permissions import AUTHENTICATED, PUBLIC, ROUTE_PERMISSIONS

        self.assertEqual(set(ROUTE_PERMISSIONS) & (set(PUBLIC) | set(AUTHENTICATED)), set())


if __name__ == "__main__":
    unittest.main()
