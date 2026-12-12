"""The truth boundary for control readiness (review fixes, workstream G).

What may prove a control, what blocks it, which SOC 2 criteria count, and the
smaller rules that keep a stale or demo result from reading as fresh.
"""

import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from src.appstore import controls as control_api
from src.appstore import documents as document_api
from src.appstore import evidence
from src.appstore import monitors as monitor_api
from src.appstore import seed as seeder
from src.appstore import soc2_program
from src.appstore import trust_center
from src.appstore.errors import ConflictError
from src.appstore.store import Actor, AppStore, utc_now
from src.runner import run_checks
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

CODE = "CC1.1"          # a SOC 2 criterion with no check module of its own
MODULE = "entra_mfa_coverage"


def result(status="passing", population=3, sample=False, monitor_id="m"):
    return {"id": monitor_id, "status": status, "population": population, "sample_based": sample, "failing": []}


class FakeMonitors:
    """Pins what every control monitor says, so a test does not depend on the seeded records."""

    def __init__(self, **statuses):
        self.statuses = statuses

    def __enter__(self):
        def evaluate_all(connection, org_id, now=None, only=None):
            return {
                monitor.id: {**result(*self.statuses[monitor.id]), "id": monitor.id, "title": monitor.title}
                for monitor in (monitor_api.MONITORS if only is None else only) if monitor.id in self.statuses
            }
        self._patches = [
            patch.object(monitor_api, "evaluate_all", evaluate_all),
            patch.object(
                monitor_api, "evaluate_for_control",
                lambda connection, org_id, framework_id, code, now=None: evaluate_all(
                    connection, org_id, now, monitor_api.for_control(framework_id, code)),
            ),
        ]
        for item in self._patches:
            item.start()
        return self

    def __exit__(self, *exc):
        for item in self._patches:
            item.stop()


class TruthTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner = AppStore(test_dsn())
        cls.owner.migrate()
        with cls.owner.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Truth Org') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.owner, org_id=cls.org)
        cls.store = AppStore(test_app_dsn())
        cls.admin = cls.store.actor_from_user_id(cls.org, "venkatesh")

    def setUp(self):
        with self.owner.read(org_id=None) as connection:
            connection.execute("DELETE FROM control_documents WHERE org_id = %s", (self.org,))
            connection.execute("DELETE FROM control_policies WHERE org_id = %s", (self.org,))
            connection.execute("DELETE FROM soc2_programs WHERE org_id = %s", (self.org,))
            connection.execute(
                "UPDATE controls SET implementation_status = 'not_started' WHERE org_id = %s", (self.org,)
            )
            connection.commit()

    def control_id(self, code=CODE):
        return "soc2-%s::%s" % (code, self.org)

    def document(self, status="current", origin="user", expires=None):
        created = document_api.create_document(self.store, self.admin, self.org, {
            "title": "Truth document %d" % datetime.now().timestamp(), "category": "policy",
            "origin": origin,
        })
        with self.owner.read(org_id=None) as connection:
            connection.execute(
                "UPDATE documents SET status = %s, expires_at = %s WHERE id = %s", (status, expires, created["id"]),
            )
            connection.commit()
        return created["id"]

    def policy(self, status="published", origin="user"):
        with self.store.read(org_id=self.org) as connection:
            policy_id = connection.execute(
                "SELECT id FROM policies WHERE org_id = %s ORDER BY id OFFSET %s LIMIT 1",
                (self.org, getattr(type(self), "_policy_index", 0)),
            ).fetchone()["id"]
        type(self)._policy_index = getattr(type(self), "_policy_index", 0) + 1
        with self.owner.read(org_id=None) as connection:
            connection.execute("UPDATE policies SET status = %s, origin = %s WHERE id = %s", (status, origin, policy_id))
            connection.commit()
        return policy_id

    def implement(self, **kwargs):
        return control_api.update_control(
            self.store, self.admin, self.org, self.control_id(), {"implementation_status": "implemented"}, **kwargs
        )

    def control(self, monitoring=None, registered=None):
        return control_api.get_control(self.store, self.admin, self.org, self.control_id(), monitoring, registered)


class DocumentAndPolicyProofTests(TruthTestCase):
    def refused(self):
        with FakeMonitors():
            with self.assertRaises(ConflictError):
                self.implement()

    def test_a_draft_archived_expired_or_sample_document_proves_nothing(self):
        for label, kwargs in (
            ("draft", {"status": "draft"}),
            ("archived", {"status": "archived"}),
            ("expired", {"expires": "2020-01-01T00:00:00Z"}),
            ("sample", {"origin": "sample"}),
        ):
            with self.subTest(label):
                control_api.link_document(self.store, self.admin, self.org, self.control_id(), self.document(**kwargs))
                self.refused()
                with FakeMonitors():
                    shown = self.control()
                self.assertEqual(shown["evidence_count"], 1)          # linked
                self.assertEqual(shown["proving_evidence_count"], 0)  # not proof
                self.assertFalse(shown["can"]["mark_implemented"]["allowed"])
                self.setUp()

    def test_a_current_unexpired_user_document_proves_the_control(self):
        control_api.link_document(
            self.store, self.admin, self.org, self.control_id(), self.document(expires="2999-01-01T00:00:00Z"),
        )
        with FakeMonitors():
            self.assertEqual(self.implement()["readiness"], "ready")

    def test_only_an_approved_or_published_user_policy_proves_the_control(self):
        for status, origin in (("draft", "user"), ("in_review", "user"), ("needs_review", "user"),
                               ("archived", "user"), ("published", "sample")):
            with self.subTest(status=status, origin=origin):
                control_api.link_policy(self.store, self.admin, self.org, self.control_id(), self.policy(status, origin))
                self.refused()
                self.setUp()
        for status in ("approved", "published"):
            with self.subTest(status=status):
                control_api.link_policy(self.store, self.admin, self.org, self.control_id(), self.policy(status))
                with FakeMonitors():
                    self.assertEqual(self.implement()["readiness"], "ready")
                self.setUp()

    def test_a_document_that_expires_later_turns_a_ready_control_unproven(self):
        document_id = self.document(expires="2999-01-01T00:00:00Z")
        control_api.link_document(self.store, self.admin, self.org, self.control_id(), document_id)
        with FakeMonitors():
            self.assertEqual(self.implement()["readiness"], "ready")
            with self.owner.read(org_id=None) as connection:
                connection.execute("UPDATE documents SET expires_at = '2020-01-01T00:00:00Z' WHERE id = %s", (document_id,))
                connection.commit()
            self.assertEqual(self.control()["readiness"], "unproven")


class MonitorProofTests(TruthTestCase):
    def test_proves_and_blocking_rules(self):
        mapped = [m.id for m in monitor_api.for_control("soc2::x", "CC6.1")]
        self.assertGreaterEqual(len(mapped), 2)
        first, second = mapped[:2]
        view = lambda a, b: {first: result(*a, monitor_id=first), second: result(*b, monitor_id=second)}  # noqa: E731
        proves = lambda r: monitor_api.proves(r, "soc2::x", "CC6.1")  # noqa: E731
        blockers = lambda r: monitor_api.blocking(r, "soc2::x", "CC6.1")  # noqa: E731

        self.assertTrue(proves(view(("passing",), ("no_data", 0))))
        self.assertFalse(proves(view(("passing", 3, True), ("no_data", 0))))        # sample based
        self.assertFalse(proves(view(("no_data", 0), ("no_data", 0))))
        failing_real = view(("passing",), ("failing",))
        self.assertFalse(proves(failing_real))                                       # one failing blocks
        self.assertEqual(blockers(failing_real), [monitor_api.MONITORS_BY_ID[second].title])
        self.assertTrue(proves(view(("passing",), ("failing", 3, True))))            # failing over sample data
        self.assertEqual(blockers(view(("passing",), ("failing", 3, True))), [])
        self.assertEqual(blockers(view(("passing",), ("no_data", 0))), [])

    def test_a_failing_real_monitor_blocks_ready_and_the_gate_and_names_itself(self):
        document_id = self.document(expires="2999-01-01T00:00:00Z")
        control_api.link_document(self.store, self.admin, self.org, self.control_id(), document_id)
        title = monitor_api.MONITORS_BY_ID["policy_acknowledgements_current"].title
        with FakeMonitors(policy_acknowledgements_current=("failing",)):
            with self.assertRaises(ConflictError) as raised:
                self.implement()
            self.assertIn(title, str(raised.exception))
            shown = self.control()
            self.assertFalse(shown["can"]["mark_implemented"]["allowed"])
            self.assertIn(title, shown["can"]["mark_implemented"]["reason"])
            self.assertEqual(shown["monitor_blockers"], [title])
        with FakeMonitors(policy_acknowledgements_current=("failing", 3, True)):      # sample data never blocks
            self.assertEqual(self.implement()["readiness"], "ready")
        with FakeMonitors(policy_acknowledgements_current=("failing",)):
            self.assertEqual(self.control()["readiness"], "unproven")

    def test_a_passing_real_monitor_proves_alone_and_a_sample_one_does_not(self):
        with FakeMonitors(policy_acknowledgements_current=("passing", 3, True)):
            with self.assertRaises(ConflictError):
                self.implement()
        with FakeMonitors(policy_acknowledgements_current=("passing",)):
            self.assertEqual(self.implement()["readiness"], "ready")


class FrameworkScopeTests(TruthTestCase):
    def soc2(self):
        return next(
            item for item in control_api.framework_summary(self.store, self.admin, self.org)
            if item["id"] == "soc2::%s" % self.org
        )

    def test_out_of_scope_categories_are_left_out_and_agree_with_program_readiness(self):
        with FakeMonitors():
            everything = self.soc2()
            soc2_program.upsert_program(self.store, self.admin, self.org, {
                "report_type": "type_2", "period_start": "2026-01-01", "period_end": "2026-07-01",
                "categories": ["security"],
            })
            scoped = self.soc2()
            program = soc2_program.readiness(self.store, self.admin, self.org)["overall"]
        self.assertLess(scoped["control_total"], everything["control_total"])
        self.assertEqual(scoped["control_total"], program["total"])
        self.assertEqual(scoped["control_applicable"], program["applicable"])
        self.assertEqual(scoped["control_ready"], program["ready"])
        self.assertEqual(scoped["readiness_percent"], program["percent"])

    def test_the_filter_is_none_without_a_program(self):
        with self.store.read(org_id=self.org) as connection:
            self.assertIsNone(soc2_program.in_scope_filter(connection, self.org))


class UpdateFrameworkTests(TruthTestCase):
    def test_the_patch_response_uses_the_monitoring_view_and_registered_modules(self):
        control = next(
            item for item in control_api.list_controls(self.store, self.admin, self.org, "soc2::%s" % self.org)
            if MODULE in item["check_modules"]
        )
        stamp = utc_now()
        view = {control["code"]: {MODULE: {
            "status": "pass", "checked_at": stamp, "is_demo": False, "is_stale": False,
            "stale_after_hours": 48, "summary": "ok",
        }}}
        with FakeMonitors():
            control_api.update_control(
                self.store, self.admin, self.org, control["id"], {"implementation_status": "implemented"},
                view, [MODULE],
            )
            patched = control_api.update_framework(
                self.store, self.admin, self.org, "soc2::%s" % self.org, {"scope_note": "x"}, view, [MODULE],
            )
            bare = control_api.update_framework(
                self.store, self.admin, self.org, "soc2::%s" % self.org, {"scope_note": "y"},
            )
        self.assertEqual(patched["control_ready"], 1)
        self.assertEqual(bare["control_ready"], 0)


class RunnerDemoTriggerTests(TruthTestCase):
    def test_a_demo_run_is_always_recorded_as_demo(self):
        for trigger in ("manual", "scheduled", "demo"):
            with self.subTest(trigger):
                run_checks({"checks": {}}, self.store, self.org, trigger=trigger, demo=True)
                self.assertEqual(evidence.recent_runs(self.store, self.org, 1)[0]["trigger"], "demo")


class StalenessTests(unittest.TestCase):
    NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)

    def stale(self, checked_at, hours=24):
        return evidence._is_stale({"checked_at": checked_at, "stale_after_hours": hours}, self.NOW)

    def test_an_unparseable_or_missing_checked_at_is_stale(self):
        for value in ("not a date", "", None, "2026-13-45T00:00:00Z", 12345):
            self.assertTrue(self.stale(value), repr(value))
        self.assertTrue(evidence._is_stale({"stale_after_hours": 24}, self.NOW))
        self.assertTrue(evidence._is_stale({"checked_at": "2026-10-30T11:00:00Z"}, self.NOW))

    def test_offsets_are_read_not_discarded(self):
        self.assertFalse(self.stale("2026-10-30T11:00:00Z"))
        self.assertFalse(self.stale("2026-10-30T11:00:00+00:00"))
        self.assertFalse(self.stale("2026-10-30T11:00:00"))                  # naive means UTC
        self.assertFalse(self.stale("2026-10-30T11:00:00.123456Z"))
        # 17:30+05:30 is 12:00 UTC, so it is current; read as UTC it would be five hours in the future.
        self.assertFalse(self.stale("2026-10-30T17:30:00+05:30", hours=1))
        # 2026-10-29T12:30:00-05:00 is 17:30 UTC on the 29th, 18.5 hours before NOW.
        self.assertFalse(self.stale("2026-10-29T12:30:00-05:00", hours=19))
        self.assertTrue(self.stale("2026-10-29T12:30:00-05:00", hours=18))

    def test_old_results_are_stale(self):
        self.assertTrue(self.stale("2026-10-28T11:00:00Z", hours=24))
        self.assertFalse(self.stale((self.NOW - timedelta(hours=1)).isoformat(), hours=24))


class PublicReadinessCacheTests(TruthTestCase):
    def setUp(self):
        super().setUp()
        trust_center.clear_public_readiness_cache()

    def tearDown(self):
        trust_center.clear_public_readiness_cache()

    def test_the_public_path_evaluates_once_per_ttl_and_per_org(self):
        calls = []
        views = []

        def index(store, actor, org_id, monitoring, registered):
            calls.append(org_id)
            return {"x": {"readiness_percent": len(calls)}}

        def monitoring_for(org_id):
            views.append(org_id)
            return {}

        clock = [1000.0]
        with patch.object(trust_center, "_readiness_index", index), patch.object(
            trust_center.time, "monotonic", lambda: clock[0],
        ):
            first = trust_center._cached_public_readiness(self.store, self.org, monitoring_for, ["a"])
            again = trust_center._cached_public_readiness(self.store, self.org, monitoring_for, ["a"])
            self.assertIs(first, again)
            self.assertEqual((calls, views), ([self.org], [self.org]))
            trust_center._cached_public_readiness(self.store, "another-org", monitoring_for, ["a"])
            self.assertEqual(len(calls), 2)
            clock[0] += trust_center.PUBLIC_READINESS_TTL_SECONDS + 1
            fresh = trust_center._cached_public_readiness(self.store, self.org, monitoring_for, ["a"])
            self.assertIsNot(fresh, first)
            self.assertEqual(len(calls), 3)

    def test_the_authenticated_view_is_never_cached(self):
        calls = []
        real = trust_center._readiness_index

        def index(*args):
            calls.append(1)
            return real(*args)

        with FakeMonitors(), patch.object(trust_center, "_readiness_index", index):
            trust_center.get_config(self.store, self.admin, self.org, {}, [])
            trust_center.get_config(self.store, self.admin, self.org, {}, [])
        self.assertEqual(len(calls), 2)


class MonitorRedactionTests(TruthTestCase):
    def actor(self, *without):
        from src.appstore.permissions import permissions_for_role
        return Actor(None, "Limited", "auditor", self.org, permissions_for_role("auditor") - set(without))

    ITEMS = [
        {"kind": "incident", "id": "1", "label": "INC-0001: Breach of Acme", "reason": "No review"},
        {"kind": "access_review_item", "id": "2", "label": "Jo on Prod", "reason": "Revoke unconfirmed"},
        {"kind": "person", "id": "3", "label": "Dana", "reason": "No training"},
    ]

    def test_incident_and_access_review_items_show_only_kind_and_id_without_the_permission(self):
        payload = {"failing": list(self.ITEMS), "failing_count": 3, "status": "failing"}
        for lacking, hidden_kind in (("incidents:read", "incident"), ("access_reviews:read", "access_review_item")):
            with self.subTest(lacking):
                shown = monitor_api._redact(self.actor(lacking), payload)
                by_kind = {item["kind"]: item for item in shown["failing"]}
                self.assertEqual(set(by_kind[hidden_kind]), {"kind", "id"})
                self.assertEqual(by_kind["person"]["label"], "Dana")
                self.assertEqual(shown["failing_count"], 3)
        whole = monitor_api._redact(self.actor(), payload)
        self.assertEqual(whole["failing"], self.ITEMS)

    def test_the_read_paths_redact(self):
        with self.owner.read(org_id=None) as connection:
            user = connection.execute("SELECT id FROM users WHERE org_id = %s LIMIT 1", (self.org,)).fetchone()["id"]
            connection.execute("DELETE FROM incidents WHERE org_id = %s", (self.org,))
            connection.execute(
                "INSERT INTO incidents (org_id, seq, title, status, classification, detected_at, reported_at, "
                "reported_by, post_incident_review, origin, created_at, updated_at) VALUES (%s, 901, 'Secret breach', "
                "'closed', 'security_incident', %s, %s, %s, '', 'user', 'n', 'n')",
                (self.org, utc_now(), utc_now(), user),
            )
            connection.commit()
        try:
            limited = self.actor("incidents:read")
            single = monitor_api.get_monitor(self.store, limited, self.org, "incident_reviews")
            listed = {m["id"]: m for m in monitor_api.list_monitors(self.store, limited, self.org)}["incident_reviews"]
            for shown in (single, listed):
                self.assertEqual(shown["failing_count"], 1)
                self.assertEqual([set(item) for item in shown["failing"]], [{"kind", "id"}])
                self.assertNotIn("Secret breach", repr(shown))
            full = monitor_api.get_monitor(self.store, self.actor(), self.org, "incident_reviews")
            self.assertIn("Secret breach", repr(full))
        finally:
            with self.owner.read(org_id=None) as connection:
                connection.execute("DELETE FROM incidents WHERE org_id = %s", (self.org,))
                connection.commit()


if __name__ == "__main__":
    unittest.main()
