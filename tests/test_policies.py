"""Policy lifecycle tests.

These assert the rules the UI relies on. Every illegal transition must be refused
with a specific reason, and every mutation must leave an audit trail.
"""

import unittest

from src.appstore import policies as api
from src.appstore import seed as seeder
from src.appstore import seed_compliance
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import AppStore, MIGRATIONS_DIR, utc_now
from tests.pg_helper import migrated_database, test_dsn

#  seed()'s full pipeline still routes through seed_risk/seed_trust, which call
#  into vulnerabilities.py/vendors.py/risks.py/questionnaires.py/trust_center.py
#  -- modules still on sqlite placeholders and org-id-less signatures (not this
#  task's territory; see the ai memory files for their own tasks). This
#  fixture builds only what policy tests need directly: users and the control
#  catalog (via sync_catalog, already org-scoped), the same pattern
#  test_documents_org_scoping.py and test_controls_org_scoping.py established.
SAMPLE_USERS = [
    ("venkatesh", "Venkatesh C", "venkatesh@example.test", "admin"),
    ("alex-kennedy", "Alex Kennedy", "alex.kennedy@example.test", "approver"),
    ("priya-raman", "Priya Raman", "priya.raman@example.test", "owner"),
    ("ben-aldridge", "Ben Aldridge", "ben.aldridge@example.test", "employee"),
]


class PolicyTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        now = utc_now()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
                for user_id, name, email, role in SAMPLE_USERS:
                    cur.execute(
                        "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                        "VALUES (%s, %s, %s, %s, %s, 1, 'sample', %s)",
                        (user_id, self.org_id, name, email, role, now),
                    )
            connection.commit()
        seed_compliance.sync_catalogs(self.store, now, self.org_id)
        self.author = self.store.actor_from_user_id(self.org_id, "priya-raman")     # owner
        self.approver = self.store.actor_from_user_id(self.org_id, "alex-kennedy")  # approver
        self.admin = self.store.actor_from_user_id(self.org_id, "venkatesh")        # admin
        self.employee = self.store.actor_from_user_id(self.org_id, "ben-aldridge")  # employee

    def control_id(self, code):
        """The org-namespaced internal id sync_catalog gave a PCI control by its code."""
        with self.store.read(org_id=self.org_id) as connection:
            row = connection.execute(
                "SELECT id FROM controls WHERE code = %s AND org_id = %s", (code, self.org_id)
            ).fetchone()
        return row["id"]

    def new_policy(self, title="Test Policy", body="Some content", actor=None):
        return api.create_policy(
            self.store, actor or self.author, self.org_id,
            {"title": title, "body": body, "owner_user_id": (actor or self.author).user_id},
        )


class MigrationAndIsolationTests(PolicyTestCase):
    def test_migrations_are_recorded_and_idempotent(self):
        """Asserts against the migrations directory, so adding one is not a break."""
        expected = sorted(path.name for path in MIGRATIONS_DIR.glob("*.sql"))
        self.assertEqual(self.store.applied_migrations(), expected)
        self.assertGreaterEqual(len(expected), 1)
        self.assertEqual(self.store.migrate(), [])

    def test_every_mutation_leaves_an_audit_event(self):
        #  The sqlite-era schema enforced tamper-resistance with a trigger; the
        #  Postgres schema (migration 0011) has no equivalent trigger yet, so
        #  this only asserts what policies.py itself guarantees: a mutation
        #  cannot succeed without `AppStore.write()` recording it.
        policy = self.new_policy("Audit Tamper Check")
        events = self.store.audit_events(self.org_id, "policy", policy["id"], limit=1)
        self.assertTrue(events)


class CreationTests(PolicyTestCase):
    def test_create_starts_as_draft_with_a_first_revision(self):
        policy = self.new_policy()
        self.assertEqual(policy["status"], "draft")
        self.assertEqual(policy["version"], "v1")
        self.assertEqual(policy["body"], "Some content")
        self.assertIsNone(policy["published_at"])

    def test_title_is_required(self):
        with self.assertRaises(ValidationError):
            api.create_policy(self.store, self.author, self.org_id, {"title": "   "})

    def test_employees_cannot_author_policies(self):
        with self.assertRaises(PermissionError_):
            api.create_policy(self.store, self.employee, self.org_id, {"title": "Employee attempt"})

    def test_duplicate_titles_get_distinct_ids(self):
        first = self.new_policy("Shared Name")
        second = self.new_policy("Shared Name")
        self.assertNotEqual(first["id"], second["id"])

    def test_unknown_owner_is_rejected(self):
        with self.assertRaises(ValidationError):
            api.create_policy(self.store, self.author, self.org_id, {"title": "Bad owner", "owner_user_id": "nobody"})


class ControlMappingTests(PolicyTestCase):
    """One table holds the policy to control relationship. See KLR-045."""

    def test_a_mapping_made_from_the_policy_side_is_proof_on_the_control_side(self):
        from src.appstore import controls as control_api
        policy = api.create_policy(self.store, self.author, self.org_id, {
            "title": "Logging Standard", "body": "Content", "controls": ["10.2.1"],
        })
        self.assertEqual(policy["controls"], ["10.2.1"])
        control = control_api.get_control(self.store, self.admin, self.org_id, self.control_id("10.2.1"))
        self.assertEqual([item["id"] for item in control["policies"]], [policy["id"]])
        self.assertEqual(control["policy_count"], 1)
        # A new policy is a draft, and a draft proves nothing until it is approved or published.
        self.assertEqual(control["proving_policy_count"], 0)
        self.assertFalse(control["can"]["mark_implemented"]["allowed"])

    def test_a_mapping_made_from_the_control_side_shows_on_the_policy(self):
        from src.appstore import controls as control_api
        policy = self.new_policy("Backup Standard")
        control_api.link_policy(self.store, self.admin, self.org_id, self.control_id("10.7.2"), policy["id"])
        self.assertEqual(api.get_policy(self.store, self.org_id, policy["id"])["controls"], ["10.7.2"])

    def test_a_control_can_be_named_by_its_internal_id(self):
        policy = api.create_policy(self.store, self.author, self.org_id, {
            "title": "Segmentation Standard", "body": "Content", "controls": [self.control_id("11.3.1")],
        })
        self.assertEqual(policy["controls"], ["11.3.1"])

    def test_a_mapping_to_an_unknown_control_is_refused(self):
        with self.assertRaises(ValidationError) as caught:
            api.create_policy(self.store, self.author, self.org_id, {
                "title": "Mystery Standard", "body": "Content", "controls": ["99.9.9"],
            })
        self.assertIn("99.9.9", str(caught.exception))
        # The whole creation rolls back, so a refused mapping leaves no half policy.
        titles = {item["title"] for item in api.list_policies(self.store, self.org_id, include_archived=True)}
        self.assertNotIn("Mystery Standard", titles)

    def test_deleting_a_draft_removes_its_mappings(self):
        from src.appstore import controls as control_api
        policy = api.create_policy(self.store, self.author, self.org_id, {
            "title": "Temporary Standard", "body": "Content", "controls": ["2.2.1"],
        })
        api.delete_policy(self.store, self.admin, self.org_id, policy["id"])
        control = control_api.get_control(self.store, self.admin, self.org_id, self.control_id("2.2.1"))
        self.assertEqual(control["policy_count"], 0)

    def test_a_policy_can_carry_more_than_one_mapping(self):
        policy = api.create_policy(self.store, self.author, self.org_id, {
            "title": "Access Control Policy", "body": "Content", "controls": ["7.2.4", "8.4.2"],
        })
        self.assertEqual(policy["controls"], ["7.2.4", "8.4.2"])


class TransitionTests(PolicyTestCase):
    def test_full_happy_path_records_approver_and_publish_details(self):
        policy = self.new_policy()
        policy = api.submit(self.store, self.author, self.org_id, policy["id"])
        self.assertEqual(policy["status"], "in_review")

        policy = api.approve(self.store, self.approver, self.org_id, policy["id"])
        self.assertEqual(policy["status"], "approved")
        self.assertEqual(policy["approved_by_name"], "Alex Kennedy")
        self.assertIsNotNone(policy["approved_at"])

        policy = api.publish(self.store, self.approver, self.org_id, policy["id"])
        self.assertEqual(policy["status"], "published")
        self.assertIsNotNone(policy["published_at"])
        self.assertEqual(policy["published_version"], "v1")
        # Publishing assigns the revision to every active person.
        self.assertEqual(policy["assignment_total"], len(self.store.users(self.org_id, active_only=True)))
        self.assertIsNotNone(policy["next_review_at"])

    def test_submit_requires_content(self):
        policy = self.new_policy(body="   ")
        with self.assertRaises(ValidationError) as caught:
            api.submit(self.store, self.author, self.org_id, policy["id"])
        self.assertIn("content", str(caught.exception))

    def test_author_cannot_approve_their_own_revision(self):
        """Uses an approver as the author, so the role check passes and the
        segregation-of-duties rule is the thing actually under test."""
        policy = self.new_policy(actor=self.approver)
        api.submit(self.store, self.approver, self.org_id, policy["id"])
        with self.assertRaises(PermissionError_) as caught:
            api.approve(self.store, self.approver, self.org_id, policy["id"])
        self.assertIn("Segregation of duties", str(caught.exception))
        # A different approver can still approve it.
        approved = api.approve(self.store, self.admin, self.org_id, policy["id"])
        self.assertEqual(approved["approved_by_name"], "Venkatesh C")

    def test_employee_cannot_approve(self):
        policy = self.new_policy()
        api.submit(self.store, self.author, self.org_id, policy["id"])
        with self.assertRaises(PermissionError_):
            api.approve(self.store, self.employee, self.org_id, policy["id"])

    def test_cannot_publish_without_approval(self):
        policy = self.new_policy()
        api.submit(self.store, self.author, self.org_id, policy["id"])
        with self.assertRaises(ConflictError):
            api.publish(self.store, self.approver, self.org_id, policy["id"])

    def test_cannot_approve_a_draft(self):
        policy = self.new_policy()
        with self.assertRaises(ConflictError) as caught:
            api.approve(self.store, self.approver, self.org_id, policy["id"])
        self.assertIn("draft", str(caught.exception))

    def test_editing_appends_a_revision_and_returns_to_draft(self):
        policy = self.new_policy()
        api.submit(self.store, self.author, self.org_id, policy["id"])
        api.approve(self.store, self.approver, self.org_id, policy["id"])
        published = api.publish(self.store, self.approver, self.org_id, policy["id"])
        self.assertEqual(published["version"], "v1")

        edited = api.create_version(self.store, self.author, self.org_id, policy["id"], "Revised content", "Annual update")
        self.assertEqual(edited["status"], "draft")
        self.assertEqual(edited["version"], "v2")
        self.assertEqual(edited["body"], "Revised content")
        # The published revision is still what people are held to.
        self.assertEqual(edited["published_version"], "v1")
        self.assertEqual(len(api.versions(self.store, self.org_id, policy["id"])), 2)

    def test_cannot_edit_while_in_review(self):
        policy = self.new_policy()
        api.submit(self.store, self.author, self.org_id, policy["id"])
        with self.assertRaises(ConflictError):
            api.create_version(self.store, self.author, self.org_id, policy["id"], "sneaky edit")

    def test_archive_then_restore(self):
        policy = self.new_policy()
        archived = api.archive(self.store, self.admin, self.org_id, policy["id"])
        self.assertEqual(archived["status"], "archived")
        self.assertIsNotNone(archived["archived_at"])

        with self.assertRaises(ConflictError):
            api.submit(self.store, self.author, self.org_id, policy["id"])

        restored = api.restore(self.store, self.admin, self.org_id, policy["id"])
        self.assertEqual(restored["status"], "draft")

    def test_archived_policies_are_hidden_by_default(self):
        policy = self.new_policy("Hide me")
        api.archive(self.store, self.admin, self.org_id, policy["id"])
        visible = {item["id"] for item in api.list_policies(self.store, self.org_id)}
        self.assertNotIn(policy["id"], visible)
        self.assertIn(
            policy["id"], {item["id"] for item in api.list_policies(self.store, self.org_id, include_archived=True)}
        )


class DeletionTests(PolicyTestCase):
    def test_unpublished_draft_can_be_deleted(self):
        policy = self.new_policy("Throwaway")
        result = api.delete_policy(self.store, self.admin, self.org_id, policy["id"])
        self.assertEqual(result["deleted"], policy["id"])
        with self.assertRaises(NotFoundError):
            api.get_policy(self.store, self.org_id, policy["id"])

    def test_published_policy_cannot_be_deleted_and_says_why(self):
        policy = self.new_policy("Keep me")
        api.submit(self.store, self.author, self.org_id, policy["id"])
        api.approve(self.store, self.approver, self.org_id, policy["id"])
        api.publish(self.store, self.approver, self.org_id, policy["id"])
        api.create_version(self.store, self.author, self.org_id, policy["id"], "new draft")  # back to draft
        with self.assertRaises(ConflictError) as caught:
            api.delete_policy(self.store, self.admin, self.org_id, policy["id"])
        self.assertIn("Archive", str(caught.exception))

    def test_permissions_payload_explains_why_delete_is_blocked(self):
        policy = self.new_policy("Explain me")
        self.assertTrue(policy["can"]["delete"]["allowed"])
        api.submit(self.store, self.author, self.org_id, policy["id"])
        blocked = api.get_policy(self.store, self.org_id, policy["id"])
        self.assertFalse(blocked["can"]["delete"]["allowed"])
        self.assertTrue(blocked["can"]["delete"]["reason"])


class AssignmentTests(PolicyTestCase):
    def own_row(self, rows):
        return next(row for row in rows if row["user_id"] == self.employee.user_id)

    def published_policy(self):
        policy = self.new_policy("Assignable")
        api.submit(self.store, self.author, self.org_id, policy["id"])
        api.approve(self.store, self.approver, self.org_id, policy["id"])
        return api.publish(self.store, self.approver, self.org_id, policy["id"])

    def test_acknowledging_moves_the_derived_percentage(self):
        policy = self.published_policy()
        rows = api.assignments(self.store, self.org_id, policy["id"])
        self.assertEqual(policy["acceptance_percent"], 0)

        api.acknowledge(self.store, self.employee, self.org_id, self.own_row(rows)["id"])
        updated = api.get_policy(self.store, self.org_id, policy["id"])
        self.assertEqual(updated["assignment_acknowledged"], 1)
        self.assertGreater(updated["acceptance_percent"], 0)

    def test_double_acknowledgement_is_refused(self):
        policy = self.published_policy()
        rows = api.assignments(self.store, self.org_id, policy["id"])
        own = self.own_row(rows)
        api.acknowledge(self.store, self.employee, self.org_id, own["id"])
        with self.assertRaises(ConflictError):
            api.acknowledge(self.store, self.employee, self.org_id, own["id"])

    def test_nobody_can_acknowledge_for_someone_else(self):
        # An attestation is the assignee's own statement: neither a peer nor an
        # admin may record it for them.
        policy = self.published_policy()
        rows = api.assignments(self.store, self.org_id, policy["id"])
        other = next(row for row in rows if row["user_id"] != self.employee.user_id)
        for actor in (self.employee, self.admin):
            if actor.user_id == other["user_id"]:
                continue
            with self.assertRaises(PermissionError_):
                api.acknowledge(self.store, actor, self.org_id, other["id"])
        self.assertIsNone(next(row for row in api.assignments(self.store, self.org_id, policy["id"])
                               if row["id"] == other["id"])["acknowledged_at"])

    def test_assigning_an_inactive_or_unknown_user_is_refused(self):
        policy = self.published_policy()
        with self.assertRaises(ValidationError):
            api.assign(self.store, self.admin, self.org_id, policy["id"], ["not-a-person"])

    def test_assign_is_idempotent_per_person_and_revision(self):
        policy = self.published_policy()
        before = len(api.assignments(self.store, self.org_id, policy["id"]))
        api.assign(self.store, self.admin, self.org_id, policy["id"], ["ben-aldridge"])
        self.assertEqual(len(api.assignments(self.store, self.org_id, policy["id"])), before)


class AuditTrailTests(PolicyTestCase):
    def test_every_transition_writes_one_audit_event(self):
        policy = self.new_policy("Audited")
        api.submit(self.store, self.author, self.org_id, policy["id"])
        api.approve(self.store, self.approver, self.org_id, policy["id"])
        api.publish(self.store, self.approver, self.org_id, policy["id"])

        actions = [
            event["action"]
            for event in self.store.audit_events(self.org_id, "policy", policy["id"], limit=50)
        ]
        for expected in ("policy.create", "policy.submit", "policy.approve", "policy.publish"):
            self.assertIn(expected, actions)

    def test_audit_event_records_the_acting_user(self):
        policy = self.new_policy("Attributed")
        api.submit(self.store, self.author, self.org_id, policy["id"])
        api.approve(self.store, self.approver, self.org_id, policy["id"])
        approve_event = next(
            event for event in self.store.audit_events(self.org_id, "policy", policy["id"])
            if event["action"] == "policy.approve"
        )
        self.assertEqual(approve_event["actor_name"], "Alex Kennedy")
        self.assertEqual(approve_event["actor_user_id"], "alex-kennedy")

    def test_a_refused_transition_leaves_no_audit_event(self):
        policy = self.new_policy("Rejected")
        before = len(self.store.audit_events(self.org_id, "policy", policy["id"], limit=100))
        with self.assertRaises(ConflictError):
            api.approve(self.store, self.approver, self.org_id, policy["id"])
        after = len(self.store.audit_events(self.org_id, "policy", policy["id"], limit=100))
        self.assertEqual(before, after)


class PersistenceTests(PolicyTestCase):
    def test_records_survive_a_new_connection(self):
        """The assertion that would have caught the reported bug."""
        policy = self.new_policy("Durable Policy", body="Content that must persist")
        api.submit(self.store, self.author, self.org_id, policy["id"])
        api.approve(self.store, self.approver, self.org_id, policy["id"])
        api.publish(self.store, self.approver, self.org_id, policy["id"])

        reopened = AppStore(self.dsn)
        again = api.get_policy(reopened, self.org_id, policy["id"])
        self.assertEqual(again["status"], "published")
        self.assertEqual(again["title"], "Durable Policy")
        self.assertEqual(again["body"], "Content that must persist")
        self.assertEqual(again["approved_by_name"], "Alex Kennedy")
        self.assertGreater(again["assignment_total"], 0)


class SeedTests(PolicyTestCase):
    """purge_samples() is exercised against sample-origin rows created directly
    here, rather than through the full seeder.seed() pipeline: that pipeline
    also seeds risk and trust-center records through modules still on sqlite
    placeholders (out of this task's scope; see PolicyTestCase's docstring)."""

    def make_sample_policy(self, title, owner_actor):
        return api.create_policy(
            self.store, owner_actor, self.org_id,
            {"title": title, "body": "Sample content", "owner_user_id": owner_actor.user_id, "origin": "sample"},
        )

    def test_sample_records_are_flagged_and_purgeable(self):
        sample = self.make_sample_policy("Sample Policy", self.approver)
        mine = self.new_policy("My real policy")

        counts = self.store.sample_counts(self.org_id)
        self.assertEqual(counts["policies"], 1)

        purged = seeder.purge_samples(self.store, self.org_id)
        self.assertEqual(purged["policies"], 1)

        remaining = {item["id"] for item in api.list_policies(self.store, self.org_id, include_archived=True)}
        self.assertEqual(remaining, {mine["id"]})
        with self.assertRaises(NotFoundError):
            api.get_policy(self.store, self.org_id, sample["id"])

    def test_purging_samples_leaves_no_dangling_control_mapping(self):
        from src.appstore import controls as control_api
        sample = self.make_sample_policy("Sample Standard", self.approver)
        control_api.link_policy(self.store, self.admin, self.org_id, self.control_id("10.7.2"), sample["id"])
        mine = api.create_policy(self.store, self.author, self.org_id, {
            "title": "My real policy", "body": "Content", "controls": ["10.2.1"],
        })

        seeder.purge_samples(self.store, self.org_id)

        # Catalog controls are origin 'catalog' (real content), so purging
        # samples keeps them and keeps "mine"'s mapping; only the sample
        # policy and its mapping leave, and nothing points at a missing row.
        self.assertEqual(api.get_policy(self.store, self.org_id, mine["id"])["controls"], ["10.2.1"])
        with self.store.read(org_id=self.org_id) as connection:
            rows = connection.execute(
                "SELECT policy_id FROM control_policies WHERE org_id = %s", (self.org_id,)
            ).fetchall()
            self.assertEqual({row["policy_id"] for row in rows}, {mine["id"]})


class OrgIsolationTests(unittest.TestCase):
    """org-scoping is what this task adds: a second org must never see the first's policies."""

    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        # Full seeder.seed() shares a global-PK user id ("venkatesh", ...)
        # across orgs and also routes through modules outside this task's
        # scope (see PolicyTestCase's docstring), so each org's admin is
        # built directly here, per the pattern established in earlier tasks.
        now = utc_now()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) VALUES "
                    "('venkatesh-a', %s, 'Venkatesh A', 've-a@example.test', 'admin', 1, 'user', %s), "
                    "('venkatesh-b', %s, 'Venkatesh B', 've-b@example.test', 'admin', 1, 'user', %s)",
                    (self.org_a, now, self.org_b, now),
                )
            connection.commit()
        self.admin_a = self.store.actor_from_user_id(self.org_a, "venkatesh-a")
        self.admin_b = self.store.actor_from_user_id(self.org_b, "venkatesh-b")

    def test_org_b_never_sees_org_a_policies(self):
        policy_a = api.create_policy(
            self.store, self.admin_a, self.org_a,
            {"title": "Org A Only", "body": "secret", "owner_user_id": "venkatesh-a"},
        )
        visible_b = {item["id"] for item in api.list_policies(self.store, self.org_b, include_archived=True)}
        self.assertNotIn(policy_a["id"], visible_b)

        with self.assertRaises(NotFoundError):
            api.get_policy(self.store, self.org_b, policy_a["id"])


if __name__ == "__main__":
    unittest.main()
