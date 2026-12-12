"""Control monitors (workstream G): each monitor against real tables under Row-Level
Security, the proof rule they add to controls, and the routes that serve them.

Fixtures are written as the superuser (`test_dsn`); every evaluation runs as the
`nullexpert_app` role, so an org filter that is dropped would be caught by RLS
and not hidden by a superuser bypass. Dates are relative to a fixed `NOW` passed
into the evaluation, so no test depends on the clock.
"""

import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import controls as control_api
from src.appstore import monitors, seed_compliance, vulnerabilities
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_
from src.appstore.store import AppStore, utc_now
from tests import pg_helper

NOW = datetime(2026, 10, 25, 12, 0, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]


def at(days: float = 0, now: datetime = NOW) -> str:
    """A timestamp `days` before `now` (negative is later), as the application stores one."""
    return (now - timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")


class MonitorTestCase(unittest.TestCase):
    """Two orgs, a superuser store for fixtures, and an app-role store for reads."""

    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.migrated_database(self.dsn)
        self.admin = AppStore(self.dsn)
        self.admin.migrate()
        self.store = AppStore(pg_helper.test_app_dsn())
        with self.admin.read(org_id=None) as connection:
            self.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
            self.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"])
            connection.commit()
        self._serial = 0

    # ------------------------------------------------------------- fixtures

    def insert(self, table: str, **columns):
        names = ", ".join(columns)
        marks = ", ".join(["%s"] * len(columns))
        with self.admin.read(org_id=None) as connection:
            row = connection.execute(
                "INSERT INTO %s (%s) VALUES (%s) RETURNING id" % (table, names, marks), list(columns.values())
            ).fetchone()
            connection.commit()
        return row["id"]

    def run_sql(self, sql: str, params=()):
        with self.admin.read(org_id=None) as connection:
            connection.execute(sql, params)
            connection.commit()

    def serial(self) -> int:
        self._serial += 1
        return self._serial

    def user(self, org, name="Alex", origin="user", **columns):
        n = self.serial()
        user_id = columns.pop("id", "u%d-%s" % (n, name.lower().replace(" ", "-")))
        self.insert(
            "users", id=user_id, org_id=org, name=name, email="%s@%d.example.test" % (user_id, n), role="employee",
            origin=origin, created_at=at(400), **columns,
        )
        return user_id

    def policy(self, org, title="Policy", status="published", origin="user", owner=None, versions=(("1", 60, 59),)):
        """A policy with one revision per `(version, approved days ago, published days ago or None)`."""
        n = self.serial()
        owner = owner or self.user(org, "Owner %d" % n)
        policy_id = "pol-%d" % n
        self.insert(
            "policies", id=policy_id, org_id=org, slug=policy_id, title=title, owner_user_id=owner, status=status,
            origin=origin, created_at=at(400), updated_at=at(1),
        )
        ids = []
        for version, approved, published in versions:
            ids.append(self.insert(
                "policy_versions", policy_id=policy_id, org_id=org, version=version, author_user_id=owner,
                created_at=at(400), approved_at=None if approved is None else at(approved),
                published_at=None if published is None else at(published),
            ))
        return policy_id, ids

    def assign(self, org, policy_id, version_id, user_id, acknowledged=None, due_days=-14):
        return self.insert(
            "policy_assignments", policy_id=policy_id, policy_version_id=version_id, user_id=user_id, org_id=org,
            assigned_at=at(30), due_at=at(due_days), acknowledged_at=None if acknowledged is None else at(acknowledged),
        )

    def task(self, org, user_id, category="training", status="open", completed=None, origin="user", source="manual", due=None):
        return self.insert(
            "security_tasks", user_id=user_id, org_id=org, title="%s task" % category, category=category, source=source,
            status=status, due_at=None if due is None else at(due), completed_at=None if completed is None else at(completed),
            origin=origin, created_at=at(100), updated_at=at(1),
        )

    def run_monitor(self, monitor_id, org=None, now=NOW):
        org = org or self.org_a
        with self.store.read(org_id=org) as connection:
            return monitors.MONITORS_BY_ID[monitor_id].evaluate(connection, org, now)

    def assert_result(self, result, status, population, failing=0, sample=False):
        self.assertEqual(
            (result["status"], result["population"], result["failing_count"], result["sample_based"]),
            (status, population, failing, sample),
            result,
        )
        self.assertEqual(len(result["failing"]), failing)


# ---------------------------------------------------------------- definitions


class DefinitionTests(unittest.TestCase):
    def test_ids_are_unique_and_every_monitor_explains_itself(self):
        ids = [monitor.id for monitor in monitors.MONITORS]
        self.assertEqual(len(ids), len(set(ids)))
        for monitor in monitors.MONITORS:
            self.assertTrue(monitor.title and monitor.description and monitor.rationale, monitor.id)
            self.assertTrue(monitor.criteria.get("soc2"), "%s maps to no SOC 2 criterion" % monitor.id)
            self.assertNotIn("—", monitor.description + monitor.rationale + monitor.title)

    def test_every_mapped_criterion_exists_in_its_catalog(self):
        known = {}
        for name, key in (("soc2.json", "soc2"), ("pci_dss.json", "pci-dss-4")):
            catalog = json.loads((ROOT / "catalogs" / name).read_text())
            known[key] = {
                control["control_id"] for family in catalog["requirement_families"] for control in family["controls"]
            }
        for monitor in monitors.MONITORS:
            for framework, codes in monitor.criteria.items():
                for code in codes:
                    self.assertIn(code, known[framework], "%s maps to %s %s, which the catalog lacks" % (monitor.id, framework, code))

    def test_the_initial_mapping_is_exactly_what_was_decided(self):
        mapping = {monitor.id: {k: tuple(v) for k, v in monitor.criteria.items()} for monitor in monitors.MONITORS}
        self.assertEqual(mapping, {
            "policy_acknowledgements_current": {"soc2": ("CC1.1", "CC2.2")},
            "security_training_current": {"soc2": ("CC1.4", "CC2.2"), "pci-dss-4": ("12.6.3",)},
            "background_checks_cleared": {"soc2": ("CC1.4",), "pci-dss-4": ("12.7.1",)},
            "offboarding_completed": {"soc2": ("CC6.2",), "pci-dss-4": ("8.2.5",)},
            "access_grants_within_expiry": {"soc2": ("CC6.2", "CC6.3")},
            "policies_reviewed_annually": {"soc2": ("CC5.3",)},
            "risks_reviewed_annually": {"soc2": ("CC3.2",)},
            "critical_vendors_assured": {"soc2": ("CC9.2",)},
            "vulnerabilities_within_sla": {"soc2": ("CC7.1",)},
            "assets_have_owners": {"soc2": ("CC6.1",)},
            "controls_have_owners": {"soc2": ("CC1.3",)},
            "incident_reviews": {"soc2": ("CC7.4", "CC7.5")},
            "incidents_not_stuck": {"soc2": ("CC7.4",)},
            "exercise_backup_restore_test": {"soc2": ("A1.2", "A1.3")},
            "exercise_disaster_recovery_test": {"soc2": ("A1.3", "CC7.5")},
            "exercise_incident_response_tabletop": {"soc2": ("CC7.4", "CC7.5")},
            "exercise_business_continuity_walkthrough": {"soc2": ("CC9.1",)},
            "access_reviews_current": {"soc2": ("CC6.1", "CC6.2", "CC6.3")},
            "access_review_remediation": {"soc2": ("CC6.2", "CC6.3")},
        })

    def test_controls_are_matched_by_catalog_framework_and_code(self):
        found = {monitor.id for monitor in monitors.for_control("soc2::0f0f", "CC6.2")}
        self.assertEqual(found, {
            "offboarding_completed", "access_grants_within_expiry", "access_reviews_current", "access_review_remediation",
        })
        self.assertEqual([m.id for m in monitors.for_control("pci-dss-4", "12.6.3")], ["security_training_current"])
        self.assertEqual(monitors.for_control("soc2", "CC6.7"), ())
        #  The same code in another framework is a different control.
        self.assertEqual(monitors.for_control("pci-dss-4", "CC6.2"), ())

    def test_only_a_passing_populated_real_monitor_is_proof(self):
        def result(status, population, sample):
            return {"status": status, "population": population, "sample_based": sample}

        self.assertTrue(monitors.is_proof(result("passing", 3, False)))
        self.assertFalse(monitors.is_proof(result("passing", 3, True)))
        self.assertFalse(monitors.is_proof(result("passing", 0, False)))
        self.assertFalse(monitors.is_proof(result("no_data", 0, False)))
        self.assertFalse(monitors.is_proof(result("failing", 3, False)))


# ------------------------------------------------------------------- monitors


class PolicyAcknowledgementTests(MonitorTestCase):
    MONITOR = "policy_acknowledgements_current"

    def test_no_data_without_a_published_policy_assigned_to_an_active_person(self):
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)
        #  A draft that was never published, with an assignment pointing at its revision, is not in force.
        person = self.user(self.org_a, "Alice")
        policy_id, (version,) = self.policy(self.org_a, status="draft", versions=(("1", None, None),))
        self.assign(self.org_a, policy_id, version, person)
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_every_assignment_is_acknowledged(self):
        alice, bob = self.user(self.org_a, "Alice"), self.user(self.org_a, "Bob")
        policy_id, (version,) = self.policy(self.org_a)
        self.assign(self.org_a, policy_id, version, alice, acknowledged=20)
        self.assign(self.org_a, policy_id, version, bob, acknowledged=3)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_failing_names_the_person_and_the_policy(self):
        alice, bob = self.user(self.org_a, "Alice"), self.user(self.org_a, "Bob")
        policy_id, (version,) = self.policy(self.org_a, title="Acceptable use")
        self.assign(self.org_a, policy_id, version, alice, acknowledged=5)
        self.assign(self.org_a, policy_id, version, bob, due_days=-3)
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 2, 1)
        item = result["failing"][0]
        self.assertEqual((item["kind"], item["id"], item["label"]), ("person", bob, "Bob"))
        self.assertIn("Acceptable use", item["reason"])
        self.assertIn("due %s" % at(-3)[:10], item["reason"])

    def test_only_the_latest_published_revision_counts(self):
        alice, bob = self.user(self.org_a, "Alice"), self.user(self.org_a, "Bob")
        policy_id, (one, two) = self.policy(self.org_a, versions=(("1", 90, 89), ("2", 20, 19)))
        self.assign(self.org_a, policy_id, one, alice, acknowledged=80)
        self.assign(self.org_a, policy_id, two, alice)          # acknowledged the old text, not the new
        self.assign(self.org_a, policy_id, one, bob)            # an old assignment nobody chased
        self.assign(self.org_a, policy_id, two, bob, acknowledged=2)
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 2, 1)
        self.assertEqual(result["failing"][0]["id"], alice)

    def test_service_accounts_inactive_people_and_archived_policies_are_left_out(self):
        alice = self.user(self.org_a, "Alice")
        service = self.user(self.org_a, "Robot", employment_type="service")
        onboarding = self.user(self.org_a, "Newhire", active=0, employment_status="onboarding")
        policy_id, (version,) = self.policy(self.org_a)
        archived_id, (archived_version,) = self.policy(self.org_a, status="archived")
        for person in (alice, service, onboarding):
            self.assign(self.org_a, policy_id, version, person, acknowledged=1 if person == alice else None)
            self.assign(self.org_a, archived_id, archived_version, person)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1)

    def test_a_sample_policy_or_person_makes_it_sample_based(self):
        alice = self.user(self.org_a, "Alice")
        policy_id, (version,) = self.policy(self.org_a, origin="sample")
        self.assign(self.org_a, policy_id, version, alice, acknowledged=1)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)

        sample_person = self.user(self.org_b, "Sam", origin="sample")
        other_policy, (other_version,) = self.policy(self.org_b)
        self.assign(self.org_b, other_policy, other_version, sample_person, acknowledged=1)
        self.assert_result(self.run_monitor(self.MONITOR, self.org_b), "passing", 1, 0, sample=True)


class SecurityTrainingTests(MonitorTestCase):
    MONITOR = "security_training_current"

    def test_no_data_without_active_people(self):
        self.user(self.org_a, "Newhire", active=0, employment_status="onboarding")
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_everyone_trained_within_twelve_months(self):
        alice, bob = self.user(self.org_a, "Alice"), self.user(self.org_a, "Bob")
        self.task(self.org_a, alice, status="completed", completed=90)
        self.task(self.org_a, bob, status="completed", completed=360)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_failing_cases_each_say_why(self):
        waived = self.user(self.org_a, "Waived")
        stale = self.user(self.org_a, "Stale")
        open_only = self.user(self.org_a, "Open")
        trained = self.user(self.org_a, "Trained")
        self.task(self.org_a, waived, status="waived", completed=10)       # a waiver is not training
        self.task(self.org_a, stale, status="completed", completed=420)
        self.task(self.org_a, open_only, status="open", due=-5)
        self.task(self.org_a, trained, status="completed", completed=30)
        self.task(self.org_a, trained, category="device", status="open")   # other categories are ignored
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 4, 3)
        reasons = {item["label"]: item["reason"] for item in result["failing"]}
        self.assertEqual(set(reasons), {"Waived", "Stale", "Open"})
        self.assertIn("No security training completed", reasons["Waived"])
        self.assertIn("more than 12 months ago", reasons["Stale"])
        self.assertIn(at(420)[:10], reasons["Stale"])

    def test_the_newest_completion_decides(self):
        alice = self.user(self.org_a, "Alice")
        self.task(self.org_a, alice, status="completed", completed=500)
        self.task(self.org_a, alice, status="completed", completed=40)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1)

    def test_service_accounts_and_people_in_onboarding_are_not_counted(self):
        self.user(self.org_a, "Robot", employment_type="service")
        self.user(self.org_a, "Newhire", active=0, employment_status="onboarding")
        self.user(self.org_a, "Leaving", employment_status="offboarding")
        alice = self.user(self.org_a, "Alice")
        self.task(self.org_a, alice, status="completed", completed=5)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1)

    def test_sample_person_or_sample_training_record_is_sample_based(self):
        sample = self.user(self.org_a, "Sam", origin="sample")
        self.task(self.org_a, sample, status="completed", completed=5)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)

        real = self.user(self.org_b, "Real")
        self.task(self.org_b, real, status="completed", completed=5, origin="sample")
        self.assert_result(self.run_monitor(self.MONITOR, self.org_b), "passing", 1, 0, sample=True)


class BackgroundCheckTests(MonitorTestCase):
    MONITOR = "background_checks_cleared"

    def test_no_data_when_no_check_is_required(self):
        self.user(self.org_a, "Alice")                                    # defaults to not_required
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_every_required_check_is_cleared(self):
        self.user(self.org_a, "Alice", background_check_status="cleared")
        self.user(self.org_a, "Bob", background_check_status="cleared")
        self.user(self.org_a, "Carol")                                    # not required, not counted
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_pending_and_failed_checks_fail_and_onboarding_is_not_counted(self):
        self.user(self.org_a, "Alice", background_check_status="cleared")
        pending = self.user(self.org_a, "Pending", background_check_status="pending")
        failed = self.user(self.org_a, "Failed", background_check_status="failed")
        self.user(self.org_a, "Newhire", background_check_status="pending", active=0, employment_status="onboarding")
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 3, 2)
        reasons = {item["id"]: item["reason"] for item in result["failing"]}
        self.assertEqual(set(reasons), {pending, failed})
        self.assertIn("pending", reasons[pending])
        self.assertIn("did not clear", reasons[failed])

    def test_sample_person_is_sample_based(self):
        self.user(self.org_a, "Sam", origin="sample", background_check_status="cleared")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)


class OffboardingTests(MonitorTestCase):
    MONITOR = "offboarding_completed"

    def test_no_data_when_nobody_has_left(self):
        self.user(self.org_a, "Alice")
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_leavers_are_disabled_and_nothing_is_overdue(self):
        self.user(self.org_a, "Gone", active=0, employment_status="offboarded")
        leaving = self.user(self.org_a, "Leaving", employment_status="offboarding")
        self.task(self.org_a, leaving, category="access", source="offboarding", due=-3)   # due in three days
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_an_active_account_after_leaving_or_an_overdue_task_fails(self):
        self.user(self.org_a, "Gone", active=0, employment_status="offboarded")
        still_active = self.user(self.org_a, "Lingering", active=1, employment_status="offboarded")
        slow = self.user(self.org_a, "Slow", employment_status="offboarding")
        self.task(self.org_a, slow, category="access", source="offboarding", due=9)
        self.task(self.org_a, slow, category="device", source="offboarding", due=2)
        self.task(self.org_a, slow, category="device", source="offboarding", status="completed", completed=1, due=20)
        self.user(self.org_a, "Employed")                                   # never counted
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 3, 2)
        reasons = {item["id"]: item["reason"] for item in result["failing"]}
        self.assertIn("still active", reasons[still_active])
        self.assertIn("2 offboarding tasks past due", reasons[slow])
        self.assertIn(at(9)[:10], reasons[slow])

    def test_service_accounts_are_not_people_and_are_left_out(self):
        self.user(self.org_a, "Old bot", active=1, employment_status="offboarded", employment_type="service")
        self.user(self.org_a, "Gone", active=0, employment_status="offboarded")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1)

    def test_a_sample_leaver_is_sample_based(self):
        self.user(self.org_a, "Sam", origin="sample", active=0, employment_status="offboarded")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)


class AccessGrantTests(MonitorTestCase):
    MONITOR = "access_grants_within_expiry"

    def grant(self, org, status="approved", expires=-30, origin="user", name="Dana", kind="internal_system"):
        return self.insert(
            "access_requests", org_id=org, requester_name=name, resource="Trust Center", status=status, kind=kind,
            requested_at=at(60), expires_at=None if expires is None else at(expires), origin=origin,
            created_at=at(60), updated_at=at(1),
        )

    def test_no_data_without_an_approved_grant(self):
        self.grant(self.org_a, status="pending")
        self.grant(self.org_a, status="revoked", expires=10)
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_every_approved_grant_is_still_inside_its_window(self):
        self.grant(self.org_a, expires=-20)
        self.grant(self.org_a, expires=-1)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_an_approved_grant_past_its_expiry_fails_and_revoked_grants_do_not(self):
        self.grant(self.org_a, expires=-20)
        expired = self.grant(self.org_a, expires=15, name="Expired Eve")
        self.grant(self.org_a, status="revoked", expires=15)               # revoking ended it
        undated = self.grant(self.org_a, expires=None, name="Open Ollie")
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 3, 2)
        reasons = {item["id"]: item["reason"] for item in result["failing"]}
        self.assertEqual(set(reasons), {str(expired), str(undated)})
        self.assertIn("never revoked", reasons[str(expired)])
        self.assertIn("no valid expiry", reasons[str(undated)])
        self.assertEqual({item["kind"] for item in result["failing"]}, {"access_request"})

    def test_only_internal_system_grants_are_in_the_population(self):
        self.grant(self.org_a, expires=-20)
        self.grant(self.org_a, expires=-20, kind="trust_center")
        self.grant(self.org_a, expires=-20, kind="evidence_package")
        self.grant(self.org_a, expires=None, kind="trust_center")           # would fail if it counted
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1)

    def test_a_sample_grant_is_sample_based(self):
        self.grant(self.org_a, expires=-20, origin="sample")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)


class PolicyReviewTests(MonitorTestCase):
    MONITOR = "policies_reviewed_annually"

    def test_no_data_without_a_published_policy(self):
        self.policy(self.org_a, status="draft", versions=(("1", None, None),))
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_every_policy_was_approved_or_published_recently(self):
        self.policy(self.org_a, versions=(("1", 70, 60),))
        self.policy(self.org_a, versions=(("1", 500, 20),))                # approved long ago, published recently
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_a_policy_not_touched_in_a_year_fails(self):
        old, _ = self.policy(self.org_a, title="Old policy", versions=(("1", 430, 420),))
        self.policy(self.org_a, title="Fresh policy", versions=(("1", 30, 20),))
        self.policy(self.org_a, title="Archived", status="archived", versions=(("1", 900, 890),))
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 2, 1)
        item = result["failing"][0]
        self.assertEqual((item["kind"], item["id"], item["label"]), ("policy", old, "Old policy"))
        self.assertIn(at(420)[:10], item["reason"])

    def test_the_latest_published_revision_is_the_one_in_force(self):
        self.policy(self.org_a, versions=(("1", 500, 490), ("2", 12, 10)))             # v2 renewed it
        self.policy(self.org_a, status="draft", versions=(("1", 40, 30), ("2", None, None)))  # v1 still in force
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_a_sample_policy_is_sample_based(self):
        self.policy(self.org_a, origin="sample")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)


class RiskReviewTests(MonitorTestCase):
    MONITOR = "risks_reviewed_annually"

    def risk(self, org, code, status="approved", approved=30, origin="user"):
        return self.insert(
            "risks", id="risk-%s-%d" % (code, self.serial()), org_id=org, code=code, scenario="Scenario %s" % code,
            status=status, approved_at=None if approved is None else at(approved), identified_at=at(500),
            origin=origin, created_at=at(500), updated_at=at(1),
        )

    def test_no_data_without_an_open_risk(self):
        self.risk(self.org_a, "R-1", status="closed", approved=800)
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_every_open_risk_was_approved_within_a_year(self):
        self.risk(self.org_a, "R-1", approved=30)
        self.risk(self.org_a, "R-2", approved=360)
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_stale_and_never_approved_risks_fail_and_closed_ones_do_not(self):
        self.risk(self.org_a, "R-1", approved=30)
        self.risk(self.org_a, "R-2", approved=400)
        self.risk(self.org_a, "R-3", status="draft", approved=None)
        self.risk(self.org_a, "R-4", status="closed", approved=900)
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 3, 2)
        reasons = {item["label"].split(":")[0]: item["reason"] for item in result["failing"]}
        self.assertIn("more than 12 months ago", reasons["R-2"])
        self.assertIn("Not yet approved", reasons["R-3"])
        self.assertEqual({item["kind"] for item in result["failing"]}, {"risk"})

    def test_a_sample_risk_is_sample_based(self):
        self.risk(self.org_a, "R-1", origin="sample")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)


class VendorAssuranceTests(MonitorTestCase):
    MONITOR = "critical_vendors_assured"

    def vendor(self, org, name, criticality="critical", status="active", assessment="complete", next_review=200,
               assessed=165, origin="user"):
        return self.insert(
            "vendors", id="v-%s-%d" % (name.lower(), self.serial()), org_id=org, name=name, criticality=criticality,
            status=status, assessment_status=assessment, assessed_at=None if assessed is None else at(assessed),
            next_review_at=None if next_review is None else at(-next_review), origin=origin,
            created_at=at(400), updated_at=at(1),
        )

    def report(self, org, vendor_id, valid_until, kind="soc2_type2"):
        n = self.serial()
        self.insert(
            "vendor_files", org_id=org, vendor_id=vendor_id, kind=kind, title="Report %d" % n, sha256="%064x" % n,
            size_bytes=10, content_type="application/pdf", filename="report.pdf", valid_until=valid_until.date(),
            uploaded_at=at(5),
        )

    def test_no_data_without_an_active_critical_or_high_vendor(self):
        self.vendor(self.org_a, "Mid", criticality="medium", assessment="not_started")
        self.vendor(self.org_a, "Prospect", status="prospective", assessment="not_started")
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_with_a_current_assessment_or_a_current_report(self):
        self.vendor(self.org_a, "Assessed")
        reported = self.vendor(self.org_a, "Reported", criticality="high", assessment="not_started", next_review=None, assessed=None)
        self.report(self.org_a, reported, NOW + timedelta(days=120), kind="iso27001")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_a_vendor_with_neither_fails_with_the_reason(self):
        self.vendor(self.org_a, "Assessed")
        bare = self.vendor(self.org_a, "Bare", assessment="not_started", next_review=None, assessed=None)
        overdue = self.vendor(self.org_a, "Overdue", next_review=-20, assessed=385)
        lapsed = self.vendor(self.org_a, "Lapsed", assessment="in_progress", next_review=None, assessed=None)
        self.report(self.org_a, lapsed, NOW - timedelta(days=3))             # the only report has expired
        self.report(self.org_a, overdue, NOW + timedelta(days=30), kind="pen_test")   # not an assurance report
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 4, 3)
        reasons = {item["id"]: item["reason"] for item in result["failing"]}
        self.assertIn("No completed assessment", reasons[bare])
        self.assertIn("review was due", reasons[overdue])
        self.assertIn("No completed assessment", reasons[lapsed])

    def test_an_overdue_assessment_is_rescued_by_a_current_report(self):
        vendor = self.vendor(self.org_a, "Rescued", next_review=-20, assessed=385)
        self.report(self.org_a, vendor, NOW + timedelta(days=1))              # the last day it is valid
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1)

    def test_the_review_date_falls_back_to_the_assessment_date_and_cadence(self):
        self.vendor(self.org_a, "Cadence", next_review=None, assessed=100)    # assessed 100 days ago, 12 month cadence
        self.vendor(self.org_a, "Stale", next_review=None, assessed=400)
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 2, 1)
        self.assertTrue(result["failing"][0]["label"].startswith("Stale"))

    def test_a_sample_vendor_is_sample_based(self):
        self.vendor(self.org_a, "Assessed", origin="sample")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)


class VulnerabilityWindowTests(MonitorTestCase):
    MONITOR = "vulnerabilities_within_sla"

    def finding(self, org, severity, discovered, status="open", origin="user", identifier=None):
        return self.insert(
            "vulnerabilities", org_id=org, identifier=identifier or "CVE-%d" % self.serial(), title="Finding",
            severity=severity, status=status, discovered_at=at(discovered), origin=origin,
            created_at=at(discovered), updated_at=at(1),
        )

    def test_no_data_without_an_open_finding(self):
        self.finding(self.org_a, "critical", 400, status="verified")
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_every_open_finding_is_inside_its_window(self):
        self.finding(self.org_a, "critical", 6)
        self.finding(self.org_a, "high", 29)
        self.finding(self.org_a, "low", 179, status="in_progress")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 3)

    def test_a_finding_past_the_window_its_severity_implies_fails(self):
        late = self.finding(self.org_a, "critical", 10, identifier="CVE-LATE")
        self.finding(self.org_a, "high", 10)                                   # the same age, a longer window
        self.finding(self.org_a, "medium", 120, status="resolved")             # closed findings are not counted
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 2, 1)
        item = result["failing"][0]
        self.assertEqual((item["kind"], item["id"]), ("vulnerability", str(late)))
        self.assertIn("CVE-LATE", item["label"])
        self.assertIn("3 days past its 7 day window", item["reason"])

    def test_it_agrees_with_the_register_about_what_is_past_its_window(self):
        """One definition of "breached": `vulnerabilities.sla`, which reads the wall clock."""
        wall = datetime.now(timezone.utc)
        shift = (wall - NOW).total_seconds() / 86400  # ages are measured from the wall clock here
        ids = {}
        for severity, days in (("critical", 8), ("critical", 6), ("high", 31), ("high", 29), ("medium", 91), ("low", 181), ("low", 100)):
            ids[self.finding(self.org_a, severity, days - shift, identifier="CVE-%s-%d" % (severity, days))] = (severity, days)
        with self.store.read(org_id=self.org_a) as connection:
            rows = connection.execute("SELECT * FROM vulnerabilities WHERE org_id = %s", (self.org_a,)).fetchall()
            expected = {str(row["id"]) for row in rows if vulnerabilities.sla(row)["sla_state"] == "breached"}
            result = monitors.MONITORS_BY_ID[self.MONITOR].evaluate(connection, self.org_a, wall)
        self.assertEqual({item["id"] for item in result["failing"]}, expected)
        self.assertEqual(len(expected), 4)

    def test_a_sample_finding_is_sample_based(self):
        self.finding(self.org_a, "high", 3, origin="sample")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)


class AssetOwnerTests(MonitorTestCase):
    MONITOR = "assets_have_owners"

    def asset(self, org, name, owner=None, in_scope=1, origin="user"):
        return self.insert(
            "assets", org_id=org, name=name, owner_user_id=owner, in_scope=in_scope, origin=origin,
            created_at=at(100), updated_at=at(1),
        )

    def test_no_data_without_an_in_scope_asset(self):
        self.asset(self.org_a, "Out of scope", in_scope=0)
        self.assert_result(self.run_monitor(self.MONITOR), "no_data", 0)

    def test_passing_when_every_in_scope_asset_has_an_active_owner(self):
        owner = self.user(self.org_a, "Olive")
        self.asset(self.org_a, "API", owner=owner)
        self.asset(self.org_a, "Database", owner=owner)
        self.asset(self.org_a, "Old laptop", in_scope=0)                      # out of scope needs no owner
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 2)

    def test_an_unowned_asset_or_one_owned_by_someone_inactive_fails(self):
        owner = self.user(self.org_a, "Olive")
        gone = self.user(self.org_a, "Gone", active=0, employment_status="offboarded")
        self.asset(self.org_a, "Owned", owner=owner)
        orphan = self.asset(self.org_a, "Orphan")
        left = self.asset(self.org_a, "Abandoned", owner=gone)
        result = self.run_monitor(self.MONITOR)
        self.assert_result(result, "failing", 3, 2)
        reasons = {item["id"]: item["reason"] for item in result["failing"]}
        self.assertEqual(reasons[str(orphan)], "No owner assigned")
        self.assertIn("no longer an active", reasons[str(left)])
        self.assertEqual({item["kind"] for item in result["failing"]}, {"asset"})

    def test_a_sample_asset_or_a_sample_owner_is_sample_based(self):
        owner = self.user(self.org_a, "Olive")
        self.asset(self.org_a, "Sample asset", owner=owner, origin="sample")
        self.assert_result(self.run_monitor(self.MONITOR), "passing", 1, 0, sample=True)
        sample_owner = self.user(self.org_b, "Sam", origin="sample")
        self.asset(self.org_b, "Real asset", owner=sample_owner)
        self.assert_result(self.run_monitor(self.MONITOR, self.org_b), "passing", 1, 0, sample=True)

    def test_the_failing_list_is_capped_and_still_counts_every_failure(self):
        for index in range(monitors.MAX_FAILING + 10):
            self.asset(self.org_a, "Asset %03d" % index)
        result = self.run_monitor(self.MONITOR)
        self.assertEqual((result["status"], result["population"]), ("failing", monitors.MAX_FAILING + 10))
        self.assertEqual(len(result["failing"]), monitors.MAX_FAILING)
        self.assertEqual(result["failing_count"], monitors.MAX_FAILING + 10)


class ControlOwnerTests(MonitorTestCase):
    MONITOR = "controls_have_owners"

    def setUp(self):
        super().setUp()
        self.owner = self.user(self.org_a, "Olive")
        seed_compliance.sync_catalogs(self.admin, utc_now(), self.org_a)

    def own_everything(self, org, owner):
        self.run_sql("UPDATE controls SET owner_user_id = %s WHERE org_id = %s", (owner, org))

    def test_no_data_without_controls(self):
        self.assert_result(self.run_monitor(self.MONITOR, self.org_b), "no_data", 0)

    def test_passing_when_every_applicable_control_has_an_active_owner(self):
        self.own_everything(self.org_a, self.owner)
        result = self.run_monitor(self.MONITOR)
        self.assertEqual((result["status"], result["failing_count"]), ("passing", 0))
        self.assertGreater(result["population"], 100)
        self.assertFalse(result["sample_based"])

    def test_an_unowned_control_fails_and_names_its_framework_and_code(self):
        self.own_everything(self.org_a, self.owner)
        self.run_sql(
            "UPDATE controls SET owner_user_id = NULL WHERE org_id = %s AND code = 'CC1.3'", (self.org_a,)
        )
        result = self.run_monitor(self.MONITOR)
        self.assertEqual((result["status"], result["failing_count"]), ("failing", 1))
        item = result["failing"][0]
        self.assertEqual((item["kind"], item["framework"], item["code"]), ("control", "soc2", "CC1.3"))
        self.assertTrue(item["label"].startswith("SOC 2 CC1.3"))
        self.assertEqual(item["reason"], "No owner assigned")

    def test_a_not_applicable_control_needs_no_owner_and_an_inactive_owner_fails(self):
        gone = self.user(self.org_a, "Gone", active=0, employment_status="offboarded")
        self.own_everything(self.org_a, self.owner)
        before = self.run_monitor(self.MONITOR)["population"]
        self.run_sql(
            "UPDATE controls SET owner_user_id = NULL, implementation_status = 'not_applicable', "
            "exception_note = 'out of scope' WHERE org_id = %s AND code = 'CC1.3'", (self.org_a,),
        )
        self.run_sql("UPDATE controls SET owner_user_id = %s WHERE org_id = %s AND code = 'CC1.4'", (gone, self.org_a))
        result = self.run_monitor(self.MONITOR)
        self.assertEqual(result["population"], before - 1)
        self.assertEqual([item["code"] for item in result["failing"]], ["CC1.4"])
        self.assertIn("no longer an active", result["failing"][0]["reason"])

    def test_catalog_rows_are_not_sample_data_but_a_sample_owner_is(self):
        """Every catalog control row is created by the catalog sync (origin `catalog`), so that stamp says nothing
        about ownership: only the owner's own record can make the verdict sample based."""
        self.own_everything(self.org_a, self.owner)
        self.assertFalse(self.run_monitor(self.MONITOR)["sample_based"])
        sample = self.user(self.org_a, "Sam", origin="sample")
        self.run_sql("UPDATE controls SET owner_user_id = %s WHERE org_id = %s AND code = 'CC1.3'", (sample, self.org_a))
        self.assertTrue(self.run_monitor(self.MONITOR)["sample_based"])


class RegisterMonitorTests(MonitorTestCase):
    """Monitors over the incident, continuity and access review registers."""

    def incident(self, org, status="closed", severity="high", classification="security_incident", review="", detected=5,
                 origin="user", seq=None):
        user = self.user(org, "Reporter %d" % self.serial())
        n = seq or self.serial()
        return self.insert(
            "incidents", org_id=org, seq=n, title="Incident %d" % n, severity=severity, classification=classification,
            status=status, detected_at=at(detected), reported_at=at(detected), reported_by=user,
            post_incident_review=review, origin=origin, created_at=at(detected), updated_at=at(1),
        )

    def exercise(self, org, kind, performed=None, status="completed", origin="user"):
        n = self.serial()
        columns = dict(id="ex-%d" % n, org_id=org, title="Exercise %d" % n, kind=kind, status=status, origin=origin,
                       created_at=at(400), updated_at=at(1))
        if status == "completed":
            columns.update(performed_at=(NOW - timedelta(days=performed)).date(), outcome="passed", summary="Done")
        elif status == "cancelled":
            columns.update(cancelled_reason="No time", cancelled_at=at(1))
        self.insert("continuity_exercises", **columns)

    def review(self, org, system="Okta", status="completed", completed=10, origin="user"):
        user = self.user(org, "Reviewer %d" % self.serial())
        columns = dict(
            org_id=org, title="Review %s" % system, system_name=system, source="csv_import", reviewer_user_id=user,
            due_on=(NOW + timedelta(days=5)).date(), status=status, origin=origin, created_at=at(100), updated_at=at(1),
        )
        if status in ("in_progress", "completed"):
            columns.update(started_at=at(50))
        if status == "completed":
            columns.update(completed_at=at(completed), completed_by_user_id=user)
        if status == "cancelled":
            columns.update(cancelled_at=at(2), cancelled_reason="Not needed")
        return self.insert("access_reviews", **columns)

    def item(self, org, review_id, decision="revoke", confirmed=False):
        n = self.serial()
        user = self.user(org, "Decider %d" % n)
        columns = dict(
            org_id=org, review_id=review_id, subject_name="Person %d" % n, account_identifier="acct%d" % n,
            decision=decision, created_at=at(60),
        )
        if decision != "pending":
            columns.update(decided_at=at(20), decided_by_user_id=user)
        if decision in ("revoke", "modify"):
            columns["decision_reason"] = "Left the team"
        if confirmed:
            columns["remediation_confirmed_at"] = at(5)
        return self.insert("access_review_items", **columns)

    def test_incident_reviews(self):
        self.assert_result(self.run_monitor("incident_reviews"), "no_data", 0)
        self.incident(self.org_a, review="Lessons learned")
        self.incident(self.org_a, classification="security_event")
        self.incident(self.org_a, status="triaged")
        self.assert_result(self.run_monitor("incident_reviews"), "passing", 1)
        self.incident(self.org_a)
        result = self.run_monitor("incident_reviews")
        self.assert_result(result, "failing", 2, 1)
        self.assertEqual(result["failing"][0]["kind"], "incident")
        self.assert_result(self.run_monitor("incident_reviews", self.org_b), "no_data", 0)

    def test_incident_reviews_are_sample_based_for_sample_rows(self):
        self.incident(self.org_a, review="x", origin="sample")
        self.assert_result(self.run_monitor("incident_reviews"), "passing", 1, 0, True)

    def test_incidents_not_stuck(self):
        self.incident(self.org_a, status="resolved", detected=200)
        self.incident(self.org_a, status="triaged", severity="low", detected=200)
        self.assert_result(self.run_monitor("incidents_not_stuck"), "no_data", 0)
        self.incident(self.org_a, status="contained", severity="critical", detected=10)
        self.assert_result(self.run_monitor("incidents_not_stuck"), "passing", 1)
        self.incident(self.org_a, status="triaged", severity="high", detected=monitors.INCIDENT_STUCK_DAYS + 5)
        result = self.run_monitor("incidents_not_stuck")
        self.assert_result(result, "failing", 2, 1)
        self.assertIn("35 days", result["failing"][0]["reason"])

    def test_each_exercise_kind_is_checked_on_its_own(self):
        kind = "backup_restore_test"
        monitor = "exercise_" + kind
        self.assert_result(self.run_monitor(monitor), "no_data", 0)
        #  Another kind in the register means the register is in use, so a missing one fails.
        self.exercise(self.org_a, "disaster_recovery_test", performed=30)
        result = self.run_monitor(monitor)
        self.assert_result(result, "failing", 1, 1)
        self.assertEqual(result["failing"][0]["reason"], "Never performed")
        self.assert_result(self.run_monitor("exercise_disaster_recovery_test"), "passing", 1)
        #  Cancelled and planned exercises do not count, and an old one is stale.
        self.exercise(self.org_a, kind, status="cancelled")
        self.exercise(self.org_a, kind, status="planned")
        self.exercise(self.org_a, kind, performed=400)
        result = self.run_monitor(monitor)
        self.assert_result(result, "failing", 1, 1)
        self.assertIn("more than 12 months", result["failing"][0]["reason"])
        self.exercise(self.org_a, kind, performed=100)
        self.assert_result(self.run_monitor(monitor), "passing", 1)

    def test_an_exercise_that_is_only_sample_data_is_sample_based(self):
        self.exercise(self.org_a, "disaster_recovery_test", performed=30, origin="sample")
        self.assert_result(self.run_monitor("exercise_disaster_recovery_test"), "passing", 1, 0, True)
        self.exercise(self.org_a, "disaster_recovery_test", performed=40)
        self.assert_result(self.run_monitor("exercise_disaster_recovery_test"), "passing", 1, 0, False)

    def test_access_reviews_are_current_per_system(self):
        self.assert_result(self.run_monitor("access_reviews_current"), "no_data", 0)
        self.review(self.org_a, "Okta", completed=30)
        self.review(self.org_a, "GitHub", completed=120)
        self.review(self.org_a, "Cancelled only", status="cancelled")
        result = self.run_monitor("access_reviews_current")
        self.assert_result(result, "failing", 2, 1)
        self.assertEqual([item["label"] for item in result["failing"]], ["GitHub"])
        self.review(self.org_a, "github", completed=5)
        self.assert_result(self.run_monitor("access_reviews_current"), "passing", 2)

    def test_access_reviews_current_respects_sample_data(self):
        self.review(self.org_a, "Okta", completed=3, origin="sample")
        self.assert_result(self.run_monitor("access_reviews_current"), "passing", 1, 0, True)

    def test_completed_campaigns_leave_no_revoke_unconfirmed(self):
        monitor = "access_review_remediation"
        done = self.review(self.org_a, "Okta", completed=3)
        open_review = self.review(self.org_a, "AWS", status="in_progress")
        self.item(self.org_a, done, "keep")
        self.item(self.org_a, open_review, "revoke")
        self.assert_result(self.run_monitor(monitor), "no_data", 0)
        self.item(self.org_a, done, "revoke", confirmed=True)
        self.assert_result(self.run_monitor(monitor), "passing", 1)
        self.item(self.org_a, done, "modify")
        result = self.run_monitor(monitor)
        self.assert_result(result, "failing", 2, 1)
        self.assertIn("no confirmed remediation", result["failing"][0]["reason"])
        self.assert_result(self.run_monitor(monitor, self.org_b), "no_data", 0)


# ------------------------------------------------------------ the proof rule


class ProofRuleTests(MonitorTestCase):
    """A monitor is proof for the controls it maps to: passing, populated, and not sample based."""

    def setUp(self):
        super().setUp()
        self.owner = self.user(self.org_a, "Olive")
        self.insert(
            "users", id="admin-a", org_id=self.org_a, name="Admin A", email="admin-a@example.test", role="admin",
            origin="user", created_at=at(400),
        )
        seed_compliance.sync_catalogs(self.admin, utc_now(), self.org_a)
        self.actor = self.store.actor_from_user_id(self.org_a, "admin-a")
        #  CC6.1 is mapped to `assets_have_owners` and has no other proof in these tests.
        self.control = self.control_row("soc2", "CC6.1")["id"]

    def control_row(self, framework, code):
        return next(
            item for item in control_api.list_controls(self.store, self.actor, self.org_a)
            if item["framework_id"].startswith(framework + "::") and item["code"] == code
        )

    def get(self):
        return control_api.get_control(self.store, self.actor, self.org_a, self.control)

    def asset(self, owner, origin="user", name="API"):
        return self.insert(
            "assets", org_id=self.org_a, name=name, owner_user_id=owner, in_scope=1, origin=origin,
            created_at=at(100), updated_at=at(1),
        )

    def mark_implemented(self):
        return control_api.update_control(
            self.store, self.actor, self.org_a, self.control, {"implementation_status": "implemented"}
        )

    def force_implemented(self):
        self.run_sql("UPDATE controls SET implementation_status = 'implemented' WHERE id = %s", (self.control,))

    def test_a_control_object_lists_the_monitors_mapped_to_it(self):
        control = self.get()
        self.assertEqual(
            [item for item in control["monitors"] if item["id"] == "assets_have_owners"],
            [{"id": "assets_have_owners", "title": "Assets have owners", "status": "no_data", "sample_based": False}],
        )
        self.assertEqual(
            {item["id"] for item in control["monitors"]},
            {"assets_have_owners", "access_reviews_current"},
        )
        cc62 = self.control_row("soc2", "CC6.2")
        self.assertEqual(
            {item["id"] for item in cc62["monitors"]},
            {"offboarding_completed", "access_grants_within_expiry", "access_reviews_current", "access_review_remediation"},
        )
        pci = self.control_row("pci-dss-4", "12.6.3")
        self.assertEqual([item["id"] for item in pci["monitors"]], ["security_training_current"])
        self.assertEqual(self.control_row("soc2", "CC6.7")["monitors"], [])

    def test_a_passing_real_monitor_allows_mark_implemented_and_gives_ready(self):
        self.asset(self.owner)
        before = self.get()
        self.assertEqual(before["monitors"][0]["status"], "passing")
        self.assertTrue(before["can"]["mark_implemented"]["allowed"])
        updated = self.mark_implemented()
        self.assertEqual((updated["implementation_status"], updated["readiness"]), ("implemented", "ready"))
        self.assertEqual(updated["evidence_count"] + updated["policy_count"], 0)

    def test_the_readiness_label_and_the_write_gate_agree_in_every_case(self):
        cases = {
            "no_data": None,
            "failing": lambda: self.asset(None),
            "sample": lambda: self.asset(self.owner, origin="sample"),
            "passing": lambda: self.asset(self.owner),
        }
        for name, arrange in cases.items():
            with self.subTest(name):
                self.run_sql("DELETE FROM assets WHERE org_id = %s", (self.org_a,))
                self.run_sql("UPDATE controls SET implementation_status = 'not_started' WHERE id = %s", (self.control,))
                if arrange:
                    arrange()
                allowed = self.get()["can"]["mark_implemented"]["allowed"]
                try:
                    self.mark_implemented()
                    wrote = True
                except ConflictError:
                    wrote = False
                self.assertEqual(allowed, wrote)
                self.assertEqual(wrote, name == "passing")
                if not wrote:
                    self.force_implemented()
                    self.assertEqual(self.get()["readiness"], "unproven")

    def test_a_sample_based_monitor_proves_nothing(self):
        self.asset(self.owner, origin="sample")
        control = self.get()
        self.assertEqual(control["monitors"], [
            {"id": "assets_have_owners", "title": "Assets have owners", "status": "passing", "sample_based": True},
            {"id": "access_reviews_current", "title": "Access reviews completed in the last 90 days",
             "status": "no_data", "sample_based": False},
        ])
        self.assertFalse(control["can"]["mark_implemented"]["allowed"])
        self.assertIn("passing control monitor over real records", control["can"]["mark_implemented"]["reason"])
        with self.assertRaises(ConflictError) as raised:
            self.mark_implemented()
        self.assertIn("passing registered check", str(raised.exception))
        self.assertIs(raised.exception.detail["monitor_proof"], False)

    def test_an_empty_or_failing_monitor_proves_nothing(self):
        self.assertFalse(self.get()["can"]["mark_implemented"]["allowed"])      # no data
        self.asset(None)
        self.assertFalse(self.get()["can"]["mark_implemented"]["allowed"])      # failing
        with self.assertRaises(ConflictError):
            self.mark_implemented()

    def test_a_monitor_that_stops_passing_turns_ready_into_unproven(self):
        asset = self.asset(self.owner)
        self.mark_implemented()
        self.assertEqual(self.get()["readiness"], "ready")
        self.run_sql("UPDATE assets SET owner_user_id = NULL WHERE id = %s", (asset,))
        self.assertEqual(self.get()["readiness"], "unproven")

    def test_removing_other_proof_keeps_a_control_a_monitor_still_proves(self):
        self.asset(self.owner)
        document = self.insert(
            "documents", id="doc-1", org_id=self.org_a, title="Evidence", status="current", origin="user",
            created_at=at(10), updated_at=at(1),
        )
        control_api.link_document(self.store, self.actor, self.org_a, self.control, document)
        self.mark_implemented()
        after = control_api.unlink_document(self.store, self.actor, self.org_a, self.control, document)
        self.assertEqual((after["implementation_status"], after["readiness"]), ("implemented", "ready"))

    def test_removing_the_last_proof_demotes_when_the_monitor_is_sample_based(self):
        self.asset(self.owner, origin="sample")
        document = self.insert(
            "documents", id="doc-1", org_id=self.org_a, title="Evidence", status="current", origin="user",
            created_at=at(10), updated_at=at(1),
        )
        control_api.link_document(self.store, self.actor, self.org_a, self.control, document)
        self.mark_implemented()
        after = control_api.unlink_document(self.store, self.actor, self.org_a, self.control, document)
        self.assertEqual((after["implementation_status"], after["readiness"]), ("in_progress", "partial"))

    def test_framework_readiness_counts_a_control_a_monitor_proves(self):
        def soc2_ready():
            return next(
                item for item in control_api.framework_summary(self.store, self.actor, self.org_a)
                if item["id"].startswith("soc2::")
            )["control_ready"]

        self.asset(self.owner)
        self.force_implemented()
        self.assertEqual(soc2_ready(), 1)
        self.run_sql("UPDATE assets SET origin = 'sample' WHERE org_id = %s", (self.org_a,))
        self.assertEqual(soc2_ready(), 0)


class EvaluatedOncePerRequestTests(MonitorTestCase):
    def setUp(self):
        super().setUp()
        self.insert(
            "users", id="admin-a", org_id=self.org_a, name="Admin A", email="admin-a@example.test", role="admin",
            origin="user", created_at=at(400),
        )
        seed_compliance.sync_catalogs(self.admin, utc_now(), self.org_a)
        self.actor = self.store.actor_from_user_id(self.org_a, "admin-a")

    def counting(self):
        real = monitors.Monitor.evaluate
        calls = []

        def counted(monitor, connection, org_id, now):
            calls.append(monitor.id)
            return real(monitor, connection, org_id, now)

        return calls, mock.patch.object(monitors.Monitor, "evaluate", counted)

    def test_listing_every_control_evaluates_each_monitor_once_not_once_per_control(self):
        calls, patched = self.counting()
        with patched:
            controls = control_api.list_controls(self.store, self.actor, self.org_a)
        self.assertGreater(len(controls), 150)
        self.assertEqual(sorted(calls), sorted(monitor.id for monitor in monitors.MONITORS))

    def test_the_framework_summary_evaluates_each_monitor_once(self):
        calls, patched = self.counting()
        with patched:
            control_api.framework_summary(self.store, self.actor, self.org_a)
        self.assertEqual(sorted(calls), sorted(monitor.id for monitor in monitors.MONITORS))

    def test_one_control_evaluates_only_the_monitors_mapped_to_it(self):
        control = next(item for item in control_api.list_controls(self.store, self.actor, self.org_a) if item["code"] == "CC6.2")
        calls, patched = self.counting()
        with patched:
            control_api.get_control(self.store, self.actor, self.org_a, control["id"])
        self.assertEqual(sorted(calls), [
            "access_grants_within_expiry", "access_review_remediation", "access_reviews_current", "offboarding_completed",
        ])

    def test_the_monitors_route_evaluates_each_monitor_once(self):
        calls, patched = self.counting()
        with patched:
            self.call("GET", "/api/v1/monitors")
        self.assertEqual(sorted(calls), sorted(monitor.id for monitor in monitors.MONITORS))

    def call(self, method, path, actor=None):
        router = build_router()
        handler, params = router.resolve(method, path)
        return handler(Request(method, path, params, {}, {}, actor or self.actor, self.store,
                               {"registered": [], "config": {}}))


# ------------------------------------------------------------- org isolation


class OrgIsolationTests(MonitorTestCase):
    def test_each_org_sees_only_its_own_records_under_row_level_security(self):
        for org, names in ((self.org_a, ("Alice", "Anna")), (self.org_b, ("Bob",))):
            for name in names:
                self.insert(
                    "assets", org_id=org, name="%s's asset" % name, owner_user_id=None, in_scope=1, origin="user",
                    created_at=at(10), updated_at=at(1),
                )
                self.user(org, name, background_check_status="pending")
        a = self.run_monitor("assets_have_owners", self.org_a)
        b = self.run_monitor("assets_have_owners", self.org_b)
        self.assertEqual((a["population"], b["population"]), (2, 1))
        self.assertEqual({item["label"] for item in b["failing"]}, {"Bob's asset"})
        self.assertEqual(self.run_monitor("background_checks_cleared", self.org_b)["population"], 1)

    def test_a_query_for_another_org_returns_nothing_even_with_the_filter_in_place(self):
        """The connection is scoped to org A. Asking it about org B finds no rows: RLS, not the filter, holds the line."""
        self.insert(
            "assets", org_id=self.org_b, name="B only", owner_user_id=None, in_scope=1, origin="user",
            created_at=at(10), updated_at=at(1),
        )
        with self.store.read(org_id=self.org_a) as connection:
            across = monitors.evaluate_all(connection, self.org_b, NOW)
            unfiltered = connection.execute("SELECT count(*) AS n FROM assets").fetchone()["n"]
        self.assertEqual(unfiltered, 0)
        self.assertTrue(all(result["population"] == 0 for result in across.values()), across)

    def test_a_control_object_carries_only_its_own_orgs_monitor_result(self):
        for org, user_id in ((self.org_a, "admin-a"), (self.org_b, "admin-b")):
            self.insert(
                "users", id=user_id, org_id=org, name="Admin", email="%s@example.test" % user_id,
                role="admin", origin="user", created_at=at(400),
            )
            seed_compliance.sync_catalogs(self.admin, utc_now(), org)
        self.insert(
            "assets", org_id=self.org_b, name="B asset", owner_user_id="admin-b", in_scope=1,
            origin="user", created_at=at(10), updated_at=at(1),
        )
        actor_a = self.store.actor_from_user_id(self.org_a, "admin-a")
        actor_b = self.store.actor_from_user_id(self.org_b, "admin-b")

        def status(actor, org):
            control = next(
                item for item in control_api.list_controls(self.store, actor, org)
                if item["code"] == "CC6.1" and item["framework_id"].startswith("soc2::")
            )
            return control["monitors"][0]["status"]

        self.assertEqual((status(actor_a, self.org_a), status(actor_b, self.org_b)), ("no_data", "passing"))


# --------------------------------------------------------------------- routes


class RouteTests(MonitorTestCase):
    def setUp(self):
        super().setUp()
        self.actors = {}
        for role in ("admin", "owner", "approver", "auditor", "employee"):
            self.insert(
                "users", id="%s-a" % role, org_id=self.org_a, name=role.title(), email="%s-a@example.test" % role,
                role=role, origin="user", created_at=at(400),
            )
            self.actors[role] = self.store.actor_from_user_id(self.org_a, "%s-a" % role)
        self.insert(
            "assets", org_id=self.org_a, name="Orphan", owner_user_id=None, in_scope=1, origin="user",
            created_at=at(10), updated_at=at(1),
        )

    def call(self, role, method, path):
        router = build_router()
        resolved = router.resolve(method, path)
        self.assertIsNotNone(resolved, "%s %s is not routed" % (method, path))
        handler, params = resolved
        return handler(Request(method, path, params, {}, {}, self.actors[role], self.store, {"registered": [], "config": {}}))

    def test_the_routes_are_declared_with_monitors_read(self):
        from src.api.features import monitors as feature
        from src.api.route_permissions import ROUTE_PERMISSIONS

        self.assertEqual(set(feature.ROUTE_PERMISSIONS.values()), {"monitors:read"})
        for route in (("GET", "/api/v1/monitors"), ("GET", "/api/v1/monitors/{monitor_id}")):
            self.assertEqual(ROUTE_PERMISSIONS[route], "monitors:read")

    def test_employees_cannot_read_monitors_and_everyone_else_can(self):
        for path in ("/api/v1/monitors", "/api/v1/monitors/assets_have_owners"):
            with self.assertRaises(PermissionError_):
                self.call("employee", "GET", path)
            for role in ("admin", "owner", "approver", "auditor"):
                self.assertEqual(self.call(role, "GET", path)[0], 200, (role, path))

    def test_the_module_refuses_a_caller_without_the_permission_too(self):
        with self.assertRaises(PermissionError_):
            monitors.list_monitors(self.store, self.actors["employee"], self.org_a)
        with self.assertRaises(PermissionError_):
            monitors.get_monitor(self.store, self.actors["employee"], self.org_a, "assets_have_owners")

    def test_the_list_returns_every_definition_with_its_result(self):
        status, body = self.call("auditor", "GET", "/api/v1/monitors")
        self.assertEqual(status, 200)
        self.assertEqual([item["id"] for item in body["monitors"]], [monitor.id for monitor in monitors.MONITORS])
        self.assertEqual(body["evaluated_at"], body["monitors"][0]["evaluated_at"])
        for item in body["monitors"]:
            self.assertEqual(
                set(item),
                {"id", "title", "description", "rationale", "criteria", "status", "population", "failing",
                 "failing_count", "sample_based", "evaluated_at"},
            )
            self.assertIn(item["status"], {"passing", "failing", "no_data"})
        owners = next(item for item in body["monitors"] if item["id"] == "assets_have_owners")
        self.assertEqual((owners["status"], owners["population"], owners["failing"][0]["label"]), ("failing", 1, "Orphan"))
        self.assertEqual(owners["criteria"], {"soc2": ["CC6.1"]})

    def test_one_monitor_by_id_and_an_unknown_id_is_not_found(self):
        status, body = self.call("approver", "GET", "/api/v1/monitors/assets_have_owners")
        self.assertEqual((status, body["monitor"]["id"]), (200, "assets_have_owners"))
        with self.assertRaises(NotFoundError):
            self.call("admin", "GET", "/api/v1/monitors/not_a_monitor")


if __name__ == "__main__":
    unittest.main()
