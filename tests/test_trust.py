"""Trust Center tests.

Answer-library and questionnaire coverage moved to test_answers_org_scoping.py
and test_questionnaires_org_scoping.py; this file covers trust_center.py only.
"""

import unittest

from src.appstore import documents as document_api
from src.appstore import trust_center as trust_api
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import seeded_database, test_dsn


class TrustCenterTestCase(unittest.TestCase):
    """Each test gets a fresh database, seeded through seed_compliance.

    seeder.seed() also seeds risk findings and Trust Center content (via
    seed_risk.py/seed_trust.py, now org-scoped as of Tasks 13/18). That
    seeding legitimately publishes a Trust Center page with sample selections,
    so this fixture resets Trust Center state to a clean, unpublished slate
    right after seeding — tests build their own trust-center selections
    directly rather than relying on seed_trust's output.
    """

    def setUp(self):
        self.dsn = test_dsn()
        self.org_a = seeded_database(self.dsn)
        self.store = AppStore(self.dsn)
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        with self.store.write(
            Actor.system(), "test.reset_trust_center", "trust_center", "default",
            org_id=self.org_a, summary="Reset for test isolation",
        ) as connection:
            connection.execute("DELETE FROM trust_center_items WHERE org_id = %s", (self.org_a,))
            connection.execute(
                "UPDATE trust_center SET published_at = NULL, revision = 0 WHERE org_id = %s", (self.org_a,)
            )
        self.admin = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")
        self.approver = self.store.actor_from_user_id(org_id=self.org_a, user_id="alex-kennedy")
        self.owner = self.store.actor_from_user_id(org_id=self.org_a, user_id="priya-raman")
        self.employee = self.store.actor_from_user_id(org_id=self.org_a, user_id="ben-aldridge")

    def config(self):
        return trust_api.get_config(self.store, self.admin, self.org_a)

    def a_framework_id(self):
        with self.store.read(org_id=self.org_a) as connection:
            row = connection.execute(
                "SELECT id FROM frameworks WHERE org_id = %s AND status != 'not_started' LIMIT 1", (self.org_a,)
            ).fetchone()
        return row["id"]

    def a_document(self, current=True):
        document = document_api.create_document(self.store, self.admin, self.org_a, {
            "title": "Trust test document %s" % id(current), "category": "Evidence",
            "content": "Sample evidence content.",
        })
        if current:
            document = document_api.activate(self.store, self.admin, self.org_a, document["id"])
        return document

    def publish_something(self):
        """Selects a current document and publishes, so tests have a live page."""
        document = self.a_document()
        trust_api.select_item(self.store, self.admin, self.org_a, "document", document["id"])
        trust_api.update_config(self.store, self.admin, self.org_a, {"headline": "Our security program"})
        trust_api.publish(self.store, self.approver, self.org_a)
        return document


class TrustCenterTests(TrustCenterTestCase):
    def test_ensure_config_creates_a_row_scoped_to_the_org(self):
        config = self.config()
        self.assertFalse(config["is_published"])
        self.assertEqual(config["item_count"], 0)

    def test_selecting_and_publishing_a_document(self):
        document = self.publish_something()
        page = trust_api.public_view(self.store, self.org_a)
        self.assertTrue(page["published"])
        self.assertIn(document["title"], [item["title"] for item in page["documents"]])

    def test_framework_readiness_on_the_public_page_is_derived_from_controls(self):
        from src.appstore import controls as control_api
        framework_id = self.a_framework_id()
        trust_api.select_item(self.store, self.admin, self.org_a, "framework", framework_id)
        trust_api.update_config(self.store, self.admin, self.org_a, {"headline": "Our security program"})
        trust_api.publish(self.store, self.approver, self.org_a)

        internal = {item["id"]: item for item in control_api.framework_summary(self.store, self.admin, self.org_a)}
        page = trust_api.public_view(self.store, self.org_a)
        published = page["frameworks"][0]
        matching = internal[framework_id]
        self.assertEqual(published["readiness_percent"], matching["readiness_percent"])
        self.assertEqual(published["control_ready"], matching["control_ready"])
        self.assertEqual(
            published["detail"],
            "%d of %d controls ready" % (matching["control_ready"], matching["control_applicable"]),
        )

    def test_nothing_is_public_until_it_is_published(self):
        document = self.a_document()
        trust_api.select_item(self.store, self.admin, self.org_a, "document", document["id"])
        page = trust_api.public_view(self.store, self.org_a)
        self.assertFalse(page["published"])
        self.assertEqual(page["documents"], [])
        self.assertEqual(page["headline"], "")

    def test_unpublishing_keeps_the_revision_history(self):
        self.publish_something()
        before = self.config()["revision"]
        trust_api.unpublish(self.store, self.approver, self.org_a)
        self.assertEqual(self.config()["revision"], before)
        trust_api.publish(self.store, self.approver, self.org_a)
        self.assertEqual(self.config()["revision"], before + 1)

    def test_only_an_approver_publishes(self):
        document = self.a_document()
        trust_api.select_item(self.store, self.admin, self.org_a, "document", document["id"])
        trust_api.update_config(self.store, self.admin, self.org_a, {"headline": "Ours"})
        with self.assertRaises(PermissionError_) as caught:
            trust_api.publish(self.store, self.owner, self.org_a)
        self.assertIn("approver or admin", str(caught.exception))

    def test_an_archived_document_stops_being_published_without_anyone_acting(self):
        """The rule the whole surface exists for."""
        document = self.publish_something()
        page_before = trust_api.public_view(self.store, self.org_a)
        self.assertIn(document["title"], [item["title"] for item in page_before["documents"]])

        document_api.archive(self.store, self.admin, self.org_a, document["id"])

        page_after = trust_api.public_view(self.store, self.org_a)
        self.assertNotIn(document["title"], [item["title"] for item in page_after["documents"]])
        withheld = next(item for item in self.config()["items"] if item["ref_id"] == document["id"])
        self.assertTrue(withheld["withheld"])
        self.assertIn("archived", withheld["withheld_reason"])
        self.assertEqual(self.config()["withheld_count"], 1)

    def test_a_document_that_is_not_current_is_refused_at_selection(self):
        draft = self.a_document(current=False)
        with self.assertRaises(ConflictError) as caught:
            trust_api.select_item(self.store, self.admin, self.org_a, "document", draft["id"])
        self.assertIn("cannot be offered to a customer", str(caught.exception))

    def test_a_framework_outside_the_catalog_cannot_be_published(self):
        with self.assertRaises(ValidationError) as caught:
            trust_api.select_item(self.store, self.admin, self.org_a, "framework", "no-such-framework")
        self.assertIn("catalog", str(caught.exception))

    def test_the_same_record_cannot_be_added_twice(self):
        document = self.a_document()
        trust_api.select_item(self.store, self.admin, self.org_a, "document", document["id"])
        with self.assertRaises(ConflictError) as caught:
            trust_api.select_item(self.store, self.admin, self.org_a, "document", document["id"])
        self.assertIn("already on the page", str(caught.exception))

    def test_candidates_offer_only_publishable_records(self):
        self.a_document(current=False)
        self.a_document()
        candidates = trust_api.candidates(self.store, self.admin, self.org_a)
        with self.store.read(org_id=self.org_a) as connection:
            for record in candidates["documents"]:
                status = connection.execute(
                    "SELECT status FROM documents WHERE id = %s AND org_id = %s", (record["id"], self.org_a)
                ).fetchone()["status"]
                self.assertEqual(status, "current")

    def test_publishing_with_nothing_selected_is_refused(self):
        config = self.config()
        self.assertFalse(config["can"]["publish"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            trust_api.publish(self.store, self.approver, self.org_a)
        self.assertIn("at least one", str(caught.exception))

    def test_publishing_without_a_headline_is_refused(self):
        document = self.a_document()
        trust_api.select_item(self.store, self.admin, self.org_a, "document", document["id"])
        trust_api.update_config(self.store, self.admin, self.org_a, {"headline": "  "})
        with self.assertRaises(ConflictError) as caught:
            trust_api.publish(self.store, self.approver, self.org_a)
        self.assertIn("headline", str(caught.exception))

    def test_an_employee_cannot_edit_the_page(self):
        with self.assertRaises(PermissionError_):
            trust_api.update_config(self.store, self.employee, self.org_a, {"headline": "Ours now"})

    def test_deselecting_an_item(self):
        document = self.publish_something()
        item = next(entry for entry in self.config()["items"] if entry["ref_id"] == document["id"])
        trust_api.deselect_item(self.store, self.admin, self.org_a, item["id"])
        self.assertEqual(self.config()["item_count"], 0)


class TrustCenterOrgIsolationTests(TrustCenterTestCase):
    def setUp(self):
        super().setUp()
        with self.store.write(
            Actor.system(), "test.seed_user", "user", "admin-b", org_id=self.org_b, summary="test setup",
        ) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, 1, 'sample', %s)",
                ("admin-b", self.org_b, "Org B Admin", "admin-b@example.test", "admin", "Admin", "2024-01-01T00:00:00Z"),
            )
        self.admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="admin-b")

    def test_org_b_never_sees_org_a_trust_center(self):
        self.publish_something()

        page_a = trust_api.public_view(self.store, self.org_a)
        self.assertTrue(page_a["published"])

        # Org B has no trust_center row yet; get_config lazily creates an empty,
        # unpublished one scoped to org_b rather than reusing org A's.
        config_b = trust_api.get_config(self.store, self.admin_b, self.org_b)
        self.assertFalse(config_b["is_published"])
        self.assertEqual(config_b["item_count"], 0)

        page_b = trust_api.public_view(self.store, self.org_b)
        self.assertFalse(page_b["published"])
        self.assertEqual(page_b["documents"], [])


if __name__ == "__main__":
    unittest.main()
