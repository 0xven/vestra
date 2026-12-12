"""The public Trust Center: the one unauthenticated data read in the product.

Covers the address (slug) an admin sets, the narrow pre-org lookup policy from
0028_trust_center_slug.sql under the real non-superuser role, the allowlisted
payload, and the route through the real HTTP handler with no session. Every
way the page can be missing must look identical from outside.

The database is seeded once for the class (seeding takes several seconds);
setUp puts the two Trust Centers back into a known state before each test.
"""

import json
import re
import unittest
from io import BytesIO
from types import SimpleNamespace

from src.api.route_permissions import AUTHENTICATED, PUBLIC, ROUTE_PERMISSIONS
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import documents as document_api
from src.appstore import seed as seeder
from src.appstore import trust_center as trust_api
from src.appstore.auth import hash_password
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from src.dashboard import app as dashboard_app
from src.dashboard.app import DashboardHandler
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

SLUG_A = "org-a-trust"
SLUG_B = "org-b-private"
EMAIL_SHAPE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class PublicTrustCenterTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.store = AppStore(test_dsn())
        cls.app_store = AppStore(test_app_dsn())
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
            cls.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"])
            connection.commit()
        #  Seeding publishes a sample Trust Center for org A with frameworks,
        #  documents, answers, and subprocessors on it.
        seeder.seed(cls.store, org_id=cls.org_a)
        cls.admin = cls.store.actor_from_user_id(org_id=cls.org_a, user_id="venkatesh")
        cls.approver = cls.store.actor_from_user_id(org_id=cls.org_a, user_id="alex-kennedy")
        cls.employee = cls.store.actor_from_user_id(org_id=cls.org_a, user_id="ben-aldridge")

        #  A document that stops holding up after it was published: withheld.
        withheld = document_api.create_document(cls.store, cls.admin, cls.org_a, {
            "title": "Public page withheld report", "category": "Assessment", "content": "Sample.",
        })
        document_api.activate(cls.store, cls.admin, cls.org_a, withheld["id"])
        trust_api.select_item(cls.store, cls.admin, cls.org_a, "document", withheld["id"])
        trust_api.publish(cls.store, cls.approver, cls.org_a)
        document_api.archive(cls.store, cls.admin, cls.org_a, withheld["id"])
        cls.withheld_document = withheld

        #  Org B: a real page with content, addressed but not published.
        with cls.store.write(
            Actor.system(), "test.seed_user", "user", "admin-b", org_id=cls.org_b, summary="test setup",
        ) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at, password_hash) "
                "VALUES ('admin-b', %s, 'Org B Admin', 'admin-b@example.test', 'admin', 'Admin', 1, 'sample', "
                "'2026-01-01T00:00:00Z', %s)",
                (cls.org_b, hash_password(seeder.DEV_PASSWORD)),
            )
        cls.admin_b = cls.store.actor_from_user_id(org_id=cls.org_b, user_id="admin-b")
        private = document_api.create_document(cls.store, cls.admin_b, cls.org_b, {
            "title": "Org B private assessment", "category": "Assessment", "content": "Sample.",
        })
        document_api.activate(cls.store, cls.admin_b, cls.org_b, private["id"])
        trust_api.select_item(cls.store, cls.admin_b, cls.org_b, "document", private["id"])
        trust_api.update_config(cls.store, cls.admin_b, cls.org_b, {"headline": "Org B security"})
        cls.private_document = private

        cls.state = SimpleNamespace(app_store=cls.store, store=None, config={"sso": {}}, router=build_router())

    def setUp(self):
        """Org A published at SLUG_A, org B unpublished at SLUG_B."""
        with self.store.read(org_id=None) as connection:  # superuser: sees both orgs
            connection.execute("UPDATE trust_center SET slug = NULL")
            connection.execute(
                "UPDATE trust_center SET published_at = NULL, published_by_user_id = NULL WHERE org_id = %s",
                (self.org_b,),
            )
            connection.commit()
        if not trust_api.get_config(self.store, self.admin, self.org_a)["is_published"]:
            trust_api.publish(self.store, self.approver, self.org_a)
        trust_api.update_config(self.store, self.admin, self.org_a, {"slug": SLUG_A})
        trust_api.update_config(self.store, self.admin_b, self.org_b, {"slug": SLUG_B})

    # ------------------------------------------------------------ http helpers

    def request(self, path, method="GET", headers=None, state=None):
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.command = method
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = dict(headers or {})
        handler.rfile = BytesIO(b"")
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=state or self.state)
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].setdefault(key, []).append(value)
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *a, **k: response.update(status=status)
        getattr(handler, "do_%s" % method)()
        raw = handler.wfile.getvalue()
        return response["status"], response["headers"], raw

    def cookie(self, email="venkatesh@example.test"):
        body = json.dumps({"email": email, "password": seeder.DEV_PASSWORD}).encode("utf-8")
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = "/api/v1/auth/login"
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = {"Content-Length": str(len(body))}
        handler.rfile = BytesIO(body)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=self.state)
        captured = {}
        handler.send_response = lambda code: captured.update(status=code)
        handler.send_header = lambda key, value: captured.setdefault(key, value)
        handler.end_headers = lambda: None
        handler.do_POST()
        self.assertEqual(captured["status"], 200)
        return {"Cookie": captured["Set-Cookie"].split(";")[0]}


def _strings(value):
    """Every string key and value in a JSON-shaped payload."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from _strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _strings(inner)
    elif isinstance(value, str):
        yield value


class SlugTests(PublicTrustCenterTestCase):
    def test_a_valid_address_is_normalized(self):
        self.assertEqual(trust_api.validate_slug("  Acme-Trust-2026 "), "acme-trust-2026")
        self.assertEqual(trust_api.validate_slug("abc"), "abc")
        self.assertEqual(trust_api.validate_slug("a" * 60), "a" * 60)

    def test_an_empty_address_clears_it(self):
        self.assertIsNone(trust_api.validate_slug(None))
        self.assertIsNone(trust_api.validate_slug("   "))
        config = trust_api.update_config(self.store, self.admin, self.org_a, {"slug": ""})
        self.assertIsNone(config["slug"])

    def test_malformed_addresses_are_refused_with_the_reason(self):
        cases = {
            "ab": "3 to 60 characters",
            "a" * 61: "3 to 60 characters",
            "acme_trust": "lowercase letters, digits, and hyphens",
            "acme trust": "lowercase letters, digits, and hyphens",
            "acme/trust": "lowercase letters, digits, and hyphens",
            "acmé-trust": "lowercase letters, digits, and hyphens",
            "-acme": "start and end with a letter or digit",
            "acme-": "start and end with a letter or digit",
        }
        for value, reason in cases.items():
            with self.subTest(value=value):
                with self.assertRaises(ValidationError) as caught:
                    trust_api.update_config(self.store, self.admin, self.org_a, {"slug": value})
                self.assertIn(reason, str(caught.exception))
                self.assertEqual(caught.exception.detail, {"field": "slug"})
        with self.assertRaises(ValidationError):
            trust_api.validate_slug(12345)
        self.assertEqual(trust_api.get_config(self.store, self.admin, self.org_a)["slug"], SLUG_A)

    def test_the_database_refuses_a_malformed_address_too(self):
        import psycopg

        with self.assertRaises(psycopg.errors.CheckViolation):
            with self.store.read(org_id=None) as connection:
                connection.execute("UPDATE trust_center SET slug = 'Not_Valid' WHERE org_id = %s", (self.org_a,))

    def test_setting_the_address_needs_trust_center_write(self):
        with self.assertRaises(PermissionError_):
            trust_api.update_config(self.store, self.employee, self.org_a, {"slug": "employee-choice"})
        self.assertEqual(trust_api.get_config(self.store, self.admin, self.org_a)["slug"], SLUG_A)

    def test_setting_the_address_is_audited_with_its_value(self):
        trust_api.update_config(self.store, self.admin, self.org_a, {"slug": "org-a-renamed"})
        event = self.store.audit_events(self.org_a, "trust_center", trust_api.SINGLETON, limit=1)[0]
        self.assertEqual(event["action"], "trust_center.update")
        self.assertEqual(event["actor_user_id"], "venkatesh")
        self.assertEqual(json.loads(event["detail"])["slug"], "org-a-renamed")

    def test_an_address_is_unique_across_orgs(self):
        for value in (SLUG_A, SLUG_A.upper()):
            with self.subTest(value=value):
                with self.assertRaises(ConflictError) as caught:
                    trust_api.update_config(self.store, self.admin_b, self.org_b, {"slug": value})
                self.assertIn("already in use", str(caught.exception))
        self.assertEqual(trust_api.get_config(self.store, self.admin_b, self.org_b)["slug"], SLUG_B)

    def test_uniqueness_holds_under_row_level_security(self):
        """As the app role, org B cannot see org A's row, but the constraint can."""
        with self.assertRaises(ConflictError):
            trust_api.update_config(self.app_store, self.admin_b, self.org_b, {"slug": SLUG_A})

    def test_keeping_your_own_address_is_not_a_conflict(self):
        config = trust_api.update_config(self.store, self.admin, self.org_a, {"slug": SLUG_A, "headline": "Kept"})
        self.assertEqual(config["slug"], SLUG_A)


class PublicPageTests(PublicTrustCenterTestCase):
    def page(self, slug=SLUG_A):
        return trust_api.public_page(self.store, slug)

    def test_a_published_page_is_served_at_its_address(self):
        page = self.page()
        self.assertEqual(page["company_name"], "Org A")
        self.assertTrue(page["headline"])
        self.assertTrue(page["frameworks"] or page["documents"] or page["answers"])

    def test_an_unpublished_page_is_not_found(self):
        with self.assertRaises(NotFoundError) as caught:
            self.page(SLUG_B)
        self.assertEqual(caught.exception.message, trust_api.PUBLIC_NOT_FOUND)

        trust_api.unpublish(self.store, self.approver, self.org_a)
        with self.assertRaises(NotFoundError):
            self.page()
        trust_api.publish(self.store, self.approver, self.org_a)
        self.assertTrue(self.page()["headline"])

    def test_every_miss_is_the_same_not_found(self):
        for slug in ("no-such-org", SLUG_B, "", None, "Org-A-Trust", "a", "x" * 200, "%s\n" % SLUG_A, 7):
            with self.subTest(slug=slug):
                with self.assertRaises(NotFoundError) as caught:
                    self.page(slug)
                self.assertEqual(caught.exception.as_dict(), NotFoundError(trust_api.PUBLIC_NOT_FOUND).as_dict())

    def test_withheld_items_are_absent(self):
        config = trust_api.get_config(self.store, self.admin, self.org_a)
        withheld = [item for item in config["items"] if item["withheld"]]
        self.assertIn(self.withheld_document["id"], [item["ref_id"] for item in withheld])

        page = self.page()
        published_titles = {item["title"] for section in trust_api._PUBLIC_SECTIONS for item in page[section]}
        for item in withheld:
            self.assertNotIn(item["title"], published_titles)
        live = [item for item in config["items"] if not item["withheld"]]
        self.assertEqual(len(published_titles), len({item["title"] for item in live}))

    def test_the_payload_is_an_allowlist(self):
        page = self.page()
        self.assertEqual(set(page), {
            "company_name", "headline", "intro", "contact_email", "request_access_note", "published_at",
            "frameworks", "documents", "answers", "subprocessors",
        })
        for section in trust_api._PUBLIC_SECTIONS:
            for item in page[section]:
                self.assertLessEqual(set(item), set(trust_api._PUBLIC_ITEM_FIELDS), section)
                self.assertNotIn("ref_id", item)

    def test_no_account_emails_names_or_internal_ids_are_published(self):
        page = self.page()
        text = json.dumps(page)
        values = set(_strings(page))
        with self.store.read(org_id=self.org_a) as connection:
            users = connection.execute("SELECT id, name, email FROM users WHERE org_id = %s", (self.org_a,)).fetchall()
            items = connection.execute(
                "SELECT ref_id FROM trust_center_items WHERE org_id = %s", (self.org_a,)
            ).fetchall()
        self.assertGreater(len(users), 3)
        self.assertGreater(len(items), 3)
        for user in users:
            self.assertNotIn(user["email"], text)
            self.assertNotIn(user["id"], values)
            self.assertNotIn(user["name"], values)
        for item in items:
            self.assertNotIn(item["ref_id"], values)
        self.assertNotIn(self.org_a, text)
        # The one address on the page is the contact the org chose to publish.
        self.assertEqual(set(EMAIL_SHAPE.findall(text)), {page["contact_email"]} - {""})

    def test_the_company_name_comes_from_the_organization_profile(self):
        admin_api.update_org_settings(self.store, self.admin, self.org_a, {"company_name": "Example Payments Ltd"})
        self.addCleanup(admin_api.update_org_settings, self.store, self.admin, self.org_a, {"company_name": ""})
        self.assertEqual(self.page()["company_name"], "Example Payments Ltd")


class RowLevelSecurityTests(PublicTrustCenterTestCase):
    """As the non-superuser app role, so Row-Level Security is really enforced."""

    def test_the_lookup_resolves_a_published_address(self):
        self.assertEqual(trust_api.resolve_public_slug(self.app_store, SLUG_A), self.org_a)

    def test_the_lookup_cannot_see_an_unpublished_page(self):
        self.assertIsNone(trust_api.resolve_public_slug(self.app_store, SLUG_B))
        self.assertIsNone(trust_api.resolve_public_slug(self.app_store, "no-such-org"))

    def test_without_an_org_only_published_addressed_rows_are_visible(self):
        with self.app_store.read(org_id=None) as connection:
            rows = connection.execute("SELECT org_id, slug FROM trust_center").fetchall()
            other = connection.execute(
                "SELECT 1 FROM trust_center WHERE org_id = %s", (self.org_b,)
            ).fetchall()
            items = connection.execute("SELECT 1 FROM trust_center_items").fetchall()
        self.assertEqual([(str(row["org_id"]), row["slug"]) for row in rows], [(self.org_a, SLUG_A)])
        self.assertEqual(other, [])
        # The policy opens only the trust_center row, never what is selected on it.
        self.assertEqual(items, [])

    def test_a_published_page_without_an_address_stays_invisible(self):
        trust_api.update_config(self.store, self.admin, self.org_a, {"slug": None})
        with self.app_store.read(org_id=None) as connection:
            self.assertEqual(connection.execute("SELECT 1 FROM trust_center").fetchall(), [])

    def test_the_lookup_policy_is_inert_once_an_org_is_set(self):
        trust_api.update_config(self.store, self.admin_b, self.org_b, {"headline": "Org B security"})
        trust_api.publish(self.store, self.admin_b, self.org_b)
        with self.app_store.read(org_id=self.org_a) as connection:
            seen = connection.execute("SELECT org_id FROM trust_center WHERE slug = %s", (SLUG_B,)).fetchall()
        self.assertEqual(seen, [])
        self.assertEqual(trust_api.resolve_public_slug(self.app_store, SLUG_B), self.org_b)

    def test_the_whole_page_reads_under_row_level_security(self):
        page = trust_api.public_page(self.app_store, SLUG_A)
        self.assertEqual(page, trust_api.public_page(self.store, SLUG_A))
        with self.assertRaises(NotFoundError):
            trust_api.public_page(self.app_store, SLUG_B)


class PublicRouteHttpTests(PublicTrustCenterTestCase):
    def test_the_page_is_served_with_no_session(self):
        status, headers, raw = self.request("/api/v1/public/trust/%s" % SLUG_A)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], ["public, max-age=300"])
        page = json.loads(raw)["page"]
        self.assertEqual(page["company_name"], "Org A")
        self.assertEqual(page, json.loads(json.dumps(trust_api.public_page(self.store, SLUG_A))))

    def test_a_session_changes_nothing(self):
        _status, _headers, anonymous = self.request("/api/v1/public/trust/%s" % SLUG_A)
        status, _headers, signed_in = self.request("/api/v1/public/trust/%s" % SLUG_A, headers=self.cookie())
        self.assertEqual(status, 200)
        self.assertEqual(signed_in, anonymous)
        # Org B's admin, signed in, still cannot reach org B's unpublished page.
        status, _headers, _raw = self.request("/api/v1/public/trust/%s" % SLUG_B, headers=self.cookie("admin-b@example.test"))
        self.assertEqual(status, 404)

    def test_every_miss_is_byte_identical(self):
        paths = (
            "/api/v1/public/trust/no-such-org",  # unknown
            "/api/v1/public/trust/%s" % SLUG_B,  # exists, not published
            "/api/v1/public/trust/Not_A_Slug",  # malformed
            "/api/v1/public/trust/%2F%2E%2E",  # encoded junk
            "/api/v1/public/trust",  # no slug
            "/api/v1/public/trust/",  # no slug, trailing slash
        )
        responses = {path: self.request(path) for path in paths}
        first = responses[paths[0]]
        self.assertEqual(first[0], 404)
        self.assertEqual(first[1]["Cache-Control"], ["no-store"])
        self.assertEqual(json.loads(first[2]), {"error": "not_found", "message": trust_api.PUBLIC_NOT_FOUND})
        for path, response in responses.items():
            with self.subTest(path=path):
                self.assertEqual(response, first)

    def test_the_page_is_read_only(self):
        for method in ("POST", "PATCH", "DELETE"):
            with self.subTest(method=method):
                status, _headers, _raw = self.request("/api/v1/public/trust/%s" % SLUG_A, method=method)
                self.assertEqual(status, 405)

    def test_it_works_end_to_end_as_the_app_role(self):
        state = SimpleNamespace(app_store=self.app_store, store=None, config={"sso": {}}, router=self.state.router)
        status, _headers, raw = self.request("/api/v1/public/trust/%s" % SLUG_A, state=state)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["page"]["company_name"], "Org A")
        status, _headers, _raw = self.request("/api/v1/public/trust/%s" % SLUG_B, state=state)
        self.assertEqual(status, 404)

    def test_the_signed_in_preview_still_needs_a_session(self):
        status, _headers, _raw = self.request("/api/v1/trust-center/public")
        self.assertEqual(status, 401)


class PublicRouteWiringTests(unittest.TestCase):
    """app.py decides pre-login by path pattern, the router by its PUBLIC set.
    The two must agree, and the pre-login patterns must reach nothing else."""

    @staticmethod
    def sample_path(pattern):
        return re.sub(r"\{[a-z_]+\}", "sample-value", pattern)

    def test_every_public_route_is_recognized_before_login(self):
        for _method, pattern in PUBLIC:
            path = self.sample_path(pattern)
            with self.subTest(path=path):
                self.assertTrue(
                    dashboard_app._PUBLIC_API_PATTERN.match(path)
                    or dashboard_app._PUBLIC_PAGE_PATTERN.match(path)
                    or dashboard_app._PUBLIC_INTEGRATION_PATTERN.match(path)
                )

    def test_no_other_route_is_treated_as_pre_login(self):
        for _method, pattern in set(ROUTE_PERMISSIONS) | set(AUTHENTICATED):
            path = self.sample_path(pattern)
            with self.subTest(path=path):
                self.assertIsNone(dashboard_app._PUBLIC_PAGE_PATTERN.match(path))
                self.assertIsNone(dashboard_app._PUBLIC_API_PATTERN.match(path))
                self.assertIsNone(dashboard_app._PUBLIC_INTEGRATION_PATTERN.match(path))

    def test_the_public_visitor_holds_no_permission(self):
        visitor = dashboard_app._public_visitor()
        self.assertEqual(visitor.permissions, frozenset())
        self.assertIsNone(visitor.user_id)
        self.assertIsNone(visitor.org_id)
        self.assertFalse(visitor.can("trust_center:read"))


if __name__ == "__main__":
    unittest.main()
