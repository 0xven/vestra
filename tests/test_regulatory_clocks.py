"""Regulator clocks (India pack, first slice): derivation, facts, filings, access.

Every derivation runs against a fixed clock (`NOW` and offsets from it passed as
`now=`), never wall time. The application runs as the non-superuser
`nullexpert_app` role, so row-level security and the append-only grants are
really enforced; the superuser store only arranges incidents the application
would not produce (one detected in the future of the wall clock).
"""

import itertools
import unittest
from datetime import datetime, timedelta, timezone

import psycopg.errors

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import incidents as incident_api
from src.appstore import regulatory_clocks as api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

# After the DPDP rules take effect (2027-05-13), so those clocks are in force.
NOW = datetime(2027, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
DETECTED = NOW - timedelta(hours=2)


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class ClockTestCase(unittest.TestCase):
    sequence = itertools.count(1000)

    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.super = AppStore(test_dsn())
        cls.super.migrate()
        with cls.super.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            cls.other_org = str(
                connection.execute("INSERT INTO org (name) VALUES ('Other') RETURNING id").fetchone()["id"]
            )
            connection.commit()
        seeder.seed(cls.super, org_id=cls.org)
        cls.store = AppStore(test_app_dsn())
        admin = cls.store.actor_from_user_id(cls.org, "venkatesh")
        cls.auditor_id = admin_api.create_user(
            cls.store, admin, cls.org, {"name": "Clock Auditor", "email": "clock-auditor@example.test", "role": "auditor"}
        )["id"]

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org, "alex-kennedy")
        self.owner = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")
        self.auditor = self.store.actor_from_user_id(self.org, self.auditor_id)
        self.outsider = Actor("venkatesh", "Outsider Admin", "admin", self.other_org)
        # Each test starts from the default profile.
        with self.super.read(org_id=None) as connection:
            connection.execute("DELETE FROM org_regulatory_profiles WHERE org_id = %s", (self.org,))
            connection.commit()

    # ------------------------------------------------------------------ helpers

    def incident(self, detected=DETECTED, org=None):
        """An incident detected at `detected`, inserted directly so it can sit
        in the future of the wall clock."""
        seq = next(self.sequence)
        with self.super.read(org_id=None) as connection:
            incident_id = connection.execute(
                "INSERT INTO incidents (org_id, seq, title, description, status, detected_at, reported_at, "
                "reported_by, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, 'Probe', 'reported', %s, %s, 'venkatesh', 'user', %s, %s) RETURNING id",
                (org or self.org, seq, "Clock probe %d" % seq, stamp(detected), stamp(detected), stamp(detected),
                 stamp(detected)),
            ).fetchone()["id"]
            connection.commit()
        return incident_id

    def facts(self, incident_id, now=NOW, actor=None, **fields):
        return api.set_facts(self.store, actor or self.owner, self.org, incident_id, fields, now=now)

    def clocks(self, incident_id, now=NOW, actor=None):
        payload = api.incident_clocks(self.store, actor or self.owner, self.org, incident_id, now=now)
        return {clock["rule_code"]: clock for clock in payload["clocks"]}

    def file(self, incident_id, rule, now=NOW, actor=None, **fields):
        return api.add_filing(self.store, actor or self.owner, self.org, incident_id, rule, fields, now=now)

    def cert_in_incident(self, noticed=None):
        noticed = noticed or NOW - timedelta(hours=1)
        incident_id = self.incident(detected=min(DETECTED, noticed - timedelta(hours=1)))
        self.facts(incident_id, noticed_at=stamp(noticed), cert_in_category="data_breach")
        return incident_id


class RuleTests(ClockTestCase):
    def test_the_seeded_rules_are_all_unverified(self):
        rules = api.list_rules(self.store, self.owner, self.org)["rules"]
        self.assertEqual(
            [rule["code"] for rule in rules],
            ["cert_in_6h", "dpdp_notify_dp", "dpdp_notify_board", "dpdp_report_72h", "rbi_incident", "sebi_incident",
             "sebi_portal_24h"],
        )
        for rule in rules:
            self.assertIsNone(rule["verified_on"], rule["code"])
            self.assertFalse(rule["rule_verified"], rule["code"])
            self.assertTrue(rule["source_ref"])
        # SEBI rows were read from exchange copies only, so they stay placeholders.
        self.assertEqual({rule["code"] for rule in rules if rule["placeholder"]}, {"sebi_incident", "sebi_portal_24h"})
        by_code = {rule["code"]: rule for rule in rules}
        self.assertEqual(by_code["rbi_incident"]["effective_from"], "2026-07-31")
        self.assertEqual(by_code["cert_in_6h"]["deadline_hours"], 6)
        self.assertEqual(by_code["cert_in_6h"]["trigger_basis"], "noticed_at")
        self.assertIsNone(by_code["dpdp_notify_dp"]["deadline_hours"])
        self.assertEqual(by_code["dpdp_report_72h"]["deadline_hours"], 72)
        self.assertEqual(by_code["dpdp_report_72h"]["effective_from"], "2027-05-13")

    def test_the_runtime_role_cannot_change_a_rule(self):
        for statement in (
            "UPDATE regulatory_clock_rules SET verified_on = '2026-11-23'",
            "DELETE FROM regulatory_clock_rules",
            "INSERT INTO regulatory_clock_rules (code, framework_code, regulator, audience, trigger_basis, "
            "applies_when, source_ref) VALUES ('x', 'x', 'x', 'regulator', 'noticed_at', 'rbi_regulated', 'x')",
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege, msg=statement):
                with self.store.read(org_id=self.org) as connection:
                    connection.execute(statement)


class DerivationTests(ClockTestCase):
    def test_an_incident_with_no_facts_has_no_clocks(self):
        incident_id = self.incident()
        payload = api.incident_clocks(self.store, self.owner, self.org, incident_id, now=NOW)
        self.assertEqual(payload["clocks"], [])
        self.assertEqual(payload["incident_id"], incident_id)
        self.assertEqual(payload["facts"], {
            "noticed_at": None, "aware_at": None, "detected_at": stamp(DETECTED),
            "cert_in_category": None, "personal_data_involved": False,
        })

    def test_cert_in_runs_then_asks_to_file_now_then_is_overdue(self):
        noticed = NOW - timedelta(hours=1)
        incident_id = self.cert_in_incident(noticed)
        clock = self.clocks(incident_id, NOW)["cert_in_6h"]
        self.assertEqual(clock["state"], "running")
        self.assertEqual(clock["starts_at"], stamp(noticed))
        self.assertEqual(clock["due_at"], stamp(noticed + timedelta(hours=6)))
        self.assertEqual(clock["deadline_hours"], 6)
        self.assertEqual(clock["regulator"], "CERT-In")
        self.assertEqual(clock["audience"], "regulator")
        self.assertEqual(clock["trigger_basis"], "noticed_at")
        self.assertAlmostEqual(clock["elapsed_fraction"], 0.167, places=3)
        self.assertFalse(clock["rule_verified"])
        self.assertFalse(clock["placeholder"])
        self.assertEqual(clock["filings"], [])
        # 4h50m of 6h is 80.5 percent.
        self.assertEqual(self.clocks(incident_id, noticed + timedelta(hours=4, minutes=50))["cert_in_6h"]["state"], "file_now")
        self.assertEqual(self.clocks(incident_id, noticed + timedelta(hours=4, minutes=47))["cert_in_6h"]["state"], "running")
        self.assertEqual(self.clocks(incident_id, noticed + timedelta(hours=6))["cert_in_6h"]["state"], "file_now")
        overdue = self.clocks(incident_id, noticed + timedelta(hours=6, minutes=1))["cert_in_6h"]
        self.assertEqual(overdue["state"], "overdue")
        self.assertEqual(self.clocks(incident_id, noticed + timedelta(hours=6, seconds=1))["cert_in_6h"]["state"], "overdue")
        self.assertGreater(overdue["elapsed_fraction"], 1.0)

    def test_a_category_without_a_noticed_time_waits_for_its_trigger(self):
        incident_id = self.incident()
        self.facts(incident_id, cert_in_category="phishing_spoofing")
        clock = self.clocks(incident_id)["cert_in_6h"]
        self.assertEqual(clock["state"], "waiting_for_trigger")
        self.assertIsNone(clock["starts_at"])
        self.assertIsNone(clock["due_at"])
        self.assertIsNone(clock["elapsed_fraction"])

    def test_dpdp_has_a_without_delay_clock_and_a_72_hour_clock(self):
        incident_id = self.incident()
        aware = NOW - timedelta(hours=10)
        self.facts(incident_id, aware_at=stamp(aware), personal_data_involved=True)
        clocks = self.clocks(incident_id)
        self.assertEqual(set(clocks), {"dpdp_notify_dp", "dpdp_notify_board", "dpdp_report_72h"})
        for code in ("dpdp_notify_dp", "dpdp_notify_board"):
            self.assertEqual(clocks[code]["state"], "without_delay", code)
            self.assertEqual(clocks[code]["starts_at"], stamp(aware))
            self.assertIsNone(clocks[code]["due_at"])
            self.assertIsNone(clocks[code]["deadline_hours"])
        self.assertEqual(clocks["dpdp_notify_dp"]["audience"], "data_principal")
        self.assertEqual(clocks["dpdp_report_72h"]["state"], "running")
        self.assertEqual(clocks["dpdp_report_72h"]["due_at"], stamp(aware + timedelta(hours=72)))
        # No CERT-In clock without a category.
        self.assertNotIn("cert_in_6h", clocks)

    def test_a_rule_not_yet_in_force_reports_not_in_force(self):
        incident_id = self.incident(detected=datetime(2027, 1, 1, tzinfo=timezone.utc))
        self.facts(
            incident_id, now=datetime(2027, 1, 2, tzinfo=timezone.utc), aware_at="2027-01-01T09:00:00Z",
            personal_data_involved=True,
        )
        clocks = self.clocks(incident_id, datetime(2027, 1, 2, tzinfo=timezone.utc))
        for code in ("dpdp_notify_dp", "dpdp_notify_board", "dpdp_report_72h"):
            self.assertEqual(clocks[code]["state"], "not_in_force", code)
        # The same awareness date after the rules take effect is a live clock.
        late = self.incident(detected=datetime(2027, 6, 1, tzinfo=timezone.utc))
        self.facts(late, aware_at="2027-06-01T09:00:00Z", personal_data_involved=True)
        self.assertEqual(self.clocks(late)["dpdp_report_72h"]["state"], "running")

    def test_a_rule_with_no_start_uses_today_to_decide_whether_it_is_in_force(self):
        incident_id = self.incident(detected=datetime(2027, 1, 1, tzinfo=timezone.utc))
        self.facts(
            incident_id, now=datetime(2027, 1, 2, tzinfo=timezone.utc), aware_at="2027-01-01T09:00:00Z",
            personal_data_involved=True,
        )
        # Clear nothing, but read it as of a day before the rules apply and after.
        self.assertEqual(self.clocks(incident_id, datetime(2027, 5, 12, tzinfo=timezone.utc))["dpdp_report_72h"]["state"], "not_in_force")

    def test_sector_rules_follow_the_profile(self):
        incident_id = self.incident()
        self.assertEqual(self.clocks(incident_id), {})
        api.set_profile(self.store, self.owner, self.org, {"rbi_entity_type": "bank", "sebi_entity_type": "mii"})
        clocks = self.clocks(incident_id)
        self.assertEqual(set(clocks), {"rbi_incident", "sebi_incident", "sebi_portal_24h"})
        for clock in clocks.values():
            self.assertFalse(clock["rule_verified"])
        rbi = clocks["rbi_incident"]
        self.assertFalse(rbi["placeholder"])
        self.assertEqual(rbi["trigger_basis"], "detected_at")
        self.assertEqual(rbi["starts_at"], stamp(DETECTED))
        self.assertEqual(rbi["state"], "running")
        # SEBI counts from when the incident was noticed, which is not recorded yet.
        for code in ("sebi_incident", "sebi_portal_24h"):
            self.assertTrue(clocks[code]["placeholder"])
            self.assertEqual(clocks[code]["trigger_basis"], "noticed_at")
            self.assertEqual(clocks[code]["state"], "waiting_for_trigger")
        api.set_profile(self.store, self.owner, self.org, {"rbi_entity_type": None})
        self.assertEqual(set(self.clocks(incident_id)), {"sebi_incident", "sebi_portal_24h"})

    def test_cert_in_can_be_switched_off_in_the_profile(self):
        incident_id = self.cert_in_incident()
        self.assertIn("cert_in_6h", self.clocks(incident_id))
        api.set_profile(self.store, self.owner, self.org, {"cert_in_applicable": False})
        self.assertNotIn("cert_in_6h", self.clocks(incident_id))

    def test_filing_before_the_deadline_is_filed_on_time(self):
        noticed = NOW - timedelta(hours=1)
        incident_id = self.cert_in_incident(noticed)
        payload = self.file(incident_id, "cert_in_6h", kind="filed", reference="CERT-IN-123", note="Portal submission")
        clock = {item["rule_code"]: item for item in payload["clocks"]}["cert_in_6h"]
        self.assertEqual(clock["state"], "filed_on_time")
        self.assertEqual(len(clock["filings"]), 1)
        filing = clock["filings"][0]
        self.assertEqual(filing["kind"], "filed")
        self.assertEqual(filing["filed_at"], stamp(NOW))
        self.assertEqual(filing["reference"], "CERT-IN-123")
        self.assertEqual(filing["recorded_by"], self.owner.user_id)
        self.assertIsNone(filing["extended_due_at"])
        # A settled clock stays settled as time passes.
        self.assertEqual(self.clocks(incident_id, NOW + timedelta(days=3))["cert_in_6h"]["state"], "filed_on_time")

    def test_filing_after_the_deadline_is_filed_late(self):
        noticed = NOW - timedelta(hours=9)
        incident_id = self.cert_in_incident(noticed)
        self.assertEqual(self.clocks(incident_id)["cert_in_6h"]["state"], "overdue")
        self.file(incident_id, "cert_in_6h", kind="filed", filed_at=stamp(NOW - timedelta(minutes=30)))
        self.assertEqual(self.clocks(incident_id)["cert_in_6h"]["state"], "filed_late")

    def test_a_without_delay_clock_is_filed_on_time_once_filed(self):
        incident_id = self.incident()
        self.facts(incident_id, aware_at=stamp(NOW - timedelta(hours=1)), personal_data_involved=True)
        self.file(incident_id, "dpdp_notify_board", kind="filed", reference="DPB-1")
        clocks = self.clocks(incident_id)
        self.assertEqual(clocks["dpdp_notify_board"]["state"], "filed_on_time")
        self.assertEqual(clocks["dpdp_notify_dp"]["state"], "without_delay")

    def test_an_extension_moves_the_due_time(self):
        noticed = NOW - timedelta(hours=1)
        incident_id = self.cert_in_incident(noticed)
        original = self.clocks(incident_id)["cert_in_6h"]["due_at"]
        self.assertEqual(original, stamp(noticed + timedelta(hours=6)))
        extended = noticed + timedelta(hours=10)
        payload = self.file(incident_id, "cert_in_6h", kind="extension", extended_due_at=stamp(extended), note="CERT-In agreed")
        clock = {item["rule_code"]: item for item in payload["clocks"]}["cert_in_6h"]
        self.assertEqual(clock["due_at"], stamp(extended))
        self.assertEqual(clock["state"], "running")
        self.assertEqual(clock["filings"][0]["kind"], "extension")
        self.assertEqual(clock["filings"][0]["extended_due_at"], stamp(extended))
        # Seven hours in was overdue before the extension and is not now.
        seven = self.clocks(incident_id, noticed + timedelta(hours=7))["cert_in_6h"]
        self.assertEqual(seven["state"], "running")
        self.assertAlmostEqual(seven["elapsed_fraction"], 0.7, places=3)
        self.assertEqual(self.clocks(incident_id, noticed + timedelta(hours=10, seconds=1))["cert_in_6h"]["state"], "overdue")
        # A filing between the old and the new due time is on time.
        self.file(incident_id, "cert_in_6h", now=noticed + timedelta(hours=8), kind="filed")
        self.assertEqual(self.clocks(incident_id, noticed + timedelta(hours=8))["cert_in_6h"]["state"], "filed_on_time")

    def test_the_latest_extension_wins(self):
        noticed = NOW - timedelta(hours=1)
        incident_id = self.cert_in_incident(noticed)
        self.file(incident_id, "cert_in_6h", kind="extension", extended_due_at=stamp(noticed + timedelta(hours=12)))
        self.file(incident_id, "cert_in_6h", kind="extension", extended_due_at=stamp(noticed + timedelta(hours=8)))
        self.assertEqual(self.clocks(incident_id)["cert_in_6h"]["due_at"], stamp(noticed + timedelta(hours=8)))

    def test_an_extension_gives_a_without_delay_clock_a_date(self):
        incident_id = self.incident()
        aware = NOW - timedelta(hours=1)
        self.facts(incident_id, aware_at=stamp(aware), personal_data_involved=True)
        self.file(incident_id, "dpdp_notify_dp", kind="extension", extended_due_at=stamp(aware + timedelta(hours=24)))
        clock = self.clocks(incident_id)["dpdp_notify_dp"]
        self.assertEqual(clock["state"], "running")
        self.assertEqual(clock["due_at"], stamp(aware + timedelta(hours=24)))

    def test_not_required_settles_a_clock(self):
        incident_id = self.cert_in_incident()
        with self.assertRaises(ValidationError):
            self.file(incident_id, "cert_in_6h", kind="not_required")
        self.file(incident_id, "cert_in_6h", kind="not_required", note="Not a listed incident type after review.")
        self.assertEqual(self.clocks(incident_id, NOW + timedelta(days=2))["cert_in_6h"]["state"], "not_required")
        with self.assertRaises(ConflictError):
            self.file(
                incident_id, "cert_in_6h", kind="extension", extended_due_at=stamp(NOW + timedelta(days=1)),
            )

    def test_the_board_lists_clocks_across_incidents_and_filters_by_state(self):
        late = self.cert_in_incident(NOW - timedelta(hours=8))
        soon = self.cert_in_incident(NOW - timedelta(hours=5))
        fresh = self.cert_in_incident(NOW - timedelta(minutes=10))
        everything = api.board(self.store, self.owner, self.org, now=NOW)["clocks"]
        cert = [item for item in everything if item["rule_code"] == "cert_in_6h" and item["incident_id"] in (late, soon, fresh)]
        # Most urgent first: the earliest due date leads.
        self.assertEqual([item["incident_id"] for item in cert], [late, soon, fresh])
        self.assertEqual([item["state"] for item in cert], ["overdue", "file_now", "running"])
        first = cert[0]
        self.assertRegex(first["incident_ref"], r"^INC-\d{4}$")
        self.assertTrue(first["incident_title"].startswith("Clock probe"))
        self.assertIn("filings", first)
        only = api.board(self.store, self.owner, self.org, states=["overdue", "file_now"], now=NOW)["clocks"]
        self.assertTrue(only)
        self.assertTrue(all(item["state"] in ("overdue", "file_now") for item in only))
        self.assertNotIn(fresh, {item["incident_id"] for item in only if item["rule_code"] == "cert_in_6h"})
        with self.assertRaises(ValidationError):
            api.board(self.store, self.owner, self.org, states=["soon"], now=NOW)


class FactValidationTests(ClockTestCase):
    def test_noticed_at_cannot_be_before_detection(self):
        incident_id = self.incident()
        with self.assertRaises(ValidationError) as caught:
            self.facts(incident_id, noticed_at=stamp(DETECTED - timedelta(minutes=1)))
        self.assertEqual(caught.exception.detail["field"], "noticed_at")
        self.facts(incident_id, noticed_at=stamp(DETECTED))

    def test_noticed_at_cannot_be_in_the_future(self):
        incident_id = self.incident()
        with self.assertRaises(ValidationError):
            self.facts(incident_id, noticed_at=stamp(NOW + timedelta(hours=1)))

    def test_personal_data_needs_an_aware_time(self):
        incident_id = self.incident()
        with self.assertRaises(ValidationError) as caught:
            self.facts(incident_id, personal_data_involved=True)
        self.assertEqual(caught.exception.detail["field"], "aware_at")
        self.facts(incident_id, aware_at=stamp(NOW - timedelta(hours=1)), personal_data_involved=True)
        # The awareness time cannot be removed while personal data is involved.
        with self.assertRaises(ValidationError):
            self.facts(incident_id, aware_at=None)
        self.facts(incident_id, personal_data_involved=False)
        self.facts(incident_id, aware_at=None)
        self.assertEqual(
            api.incident_clocks(self.store, self.owner, self.org, incident_id, now=NOW)["facts"]["aware_at"], None
        )

    def test_the_category_must_be_a_listed_code_and_can_be_cleared(self):
        incident_id = self.incident()
        with self.assertRaises(ValidationError):
            self.facts(incident_id, cert_in_category="made_up")
        self.facts(incident_id, cert_in_category="other_listed")
        self.assertEqual(
            api.incident_clocks(self.store, self.owner, self.org, incident_id, now=NOW)["facts"]["cert_in_category"],
            "other_listed",
        )
        self.facts(incident_id, cert_in_category=None)
        self.assertIsNone(
            api.incident_clocks(self.store, self.owner, self.org, incident_id, now=NOW)["facts"]["cert_in_category"]
        )

    def test_types_and_empty_bodies_are_refused(self):
        incident_id = self.incident()
        with self.assertRaises(ValidationError):
            self.facts(incident_id, personal_data_involved="yes")
        with self.assertRaises(ValidationError):
            self.facts(incident_id, noticed_at="yesterday")
        with self.assertRaises(ValidationError):
            self.facts(incident_id)

    def test_the_database_refuses_personal_data_without_an_aware_time(self):
        incident_id = self.incident()
        with self.assertRaises(psycopg.errors.CheckViolation):
            with self.store.write(self.admin, "test.check", "incident", "x", org_id=self.org) as connection:
                connection.execute(
                    "UPDATE incidents SET personal_data_involved = 1 WHERE id = %s AND org_id = %s",
                    (incident_id, self.org),
                )

    def test_filings_need_an_applicable_clock_and_valid_values(self):
        incident_id = self.incident()
        with self.assertRaises(NotFoundError):
            self.file(incident_id, "no_such_rule", kind="filed")
        with self.assertRaises(ConflictError):
            self.file(incident_id, "cert_in_6h", kind="filed")
        incident_id = self.cert_in_incident()
        with self.assertRaises(ValidationError):
            self.file(incident_id, "cert_in_6h", kind="withdrawn")
        with self.assertRaises(ValidationError):
            self.file(incident_id, "cert_in_6h", kind="filed", filed_at=stamp(NOW + timedelta(hours=1)))
        with self.assertRaises(ValidationError):
            self.file(incident_id, "cert_in_6h", kind="filed", filed_at=stamp(DETECTED - timedelta(hours=1)))
        with self.assertRaises(ValidationError):
            self.file(incident_id, "cert_in_6h", kind="extension")
        with self.assertRaises(ValidationError):
            self.file(
                incident_id, "cert_in_6h", kind="extension", extended_due_at=stamp(DETECTED - timedelta(hours=1)),
            )
        with self.assertRaises(ValidationError):
            self.file(incident_id, "cert_in_6h", kind="filed", reference="x" * 201)
        self.assertEqual(self.clocks(incident_id)["cert_in_6h"]["filings"], [])

    def test_a_clock_that_has_not_started_cannot_be_extended(self):
        incident_id = self.incident()
        self.facts(incident_id, cert_in_category="data_leak")
        with self.assertRaises(ConflictError):
            self.file(incident_id, "cert_in_6h", kind="extension", extended_due_at=stamp(NOW + timedelta(hours=1)))

    def test_editing_detection_after_the_noticed_time_is_refused(self):
        wall = datetime.now(timezone.utc).replace(microsecond=0)
        reported = incident_api.report_incident(self.store, self.employee, self.org, {
            "title": "Detection edit", "description": "Checks the noticed guard.",
            "detected_at": stamp(wall - timedelta(days=3)),
        })
        api.set_facts(
            self.store, self.owner, self.org, reported["id"], {"noticed_at": stamp(wall - timedelta(days=2))}, now=wall
        )
        with self.assertRaises(ValidationError):
            incident_api.update_incident(
                self.store, self.owner, self.org, reported["id"], {"detected_at": stamp(wall - timedelta(days=1))}
            )


class ProfileTests(ClockTestCase):
    def test_an_org_with_no_profile_gets_the_defaults(self):
        self.assertEqual(api.get_profile(self.store, self.owner, self.org)["profile"], {
            "cert_in_applicable": True, "is_data_fiduciary": True, "is_significant_fiduciary": False,
            "rbi_entity_type": None, "sebi_entity_type": None, "primary_data_region": "ap-south-1",
            "updated_at": None,
        })

    def test_the_profile_is_saved_and_merged(self):
        saved = api.set_profile(
            self.store, self.owner, self.org,
            {"is_significant_fiduciary": True, "rbi_entity_type": "nbfc", "primary_data_region": "ap-south-2"},
            now=NOW,
        )["profile"]
        self.assertTrue(saved["is_significant_fiduciary"])
        self.assertEqual(saved["rbi_entity_type"], "nbfc")
        self.assertEqual(saved["primary_data_region"], "ap-south-2")
        self.assertEqual(saved["updated_at"], stamp(NOW))
        again = api.set_profile(self.store, self.owner, self.org, {"sebi_entity_type": "qualified_re"})["profile"]
        self.assertEqual(again["rbi_entity_type"], "nbfc")
        self.assertEqual(again["sebi_entity_type"], "qualified_re")
        self.assertTrue(again["is_significant_fiduciary"])

    def test_bad_profile_values_are_refused(self):
        for body in (
            {"rbi_entity_type": "casino"}, {"sebi_entity_type": "casino"}, {"cert_in_applicable": "yes"},
            {"primary_data_region": ""},
        ):
            with self.assertRaises(ValidationError, msg=str(body)):
                api.set_profile(self.store, self.owner, self.org, body)

    def test_each_org_has_its_own_profile(self):
        api.set_profile(self.store, self.owner, self.org, {"rbi_entity_type": "bank"})
        theirs = api.get_profile(self.store, self.outsider, self.other_org)["profile"]
        self.assertIsNone(theirs["rbi_entity_type"])
        self.assertIsNone(theirs["updated_at"])


class AccessTests(ClockTestCase):
    def test_the_permission_catalog_and_roles(self):
        self.assertTrue(self.admin.can("regulatory:read") and self.admin.can("regulatory:manage"))
        self.assertTrue(self.approver.can("regulatory:manage"))
        self.assertTrue(self.owner.can("regulatory:manage"))
        self.assertTrue(self.auditor.can("regulatory:read"))
        self.assertFalse(self.auditor.can("regulatory:manage"))
        self.assertFalse(self.employee.can("regulatory:read"))
        self.assertFalse(self.employee.can("regulatory:manage"))

    def test_an_employee_can_neither_read_nor_manage(self):
        incident_id = self.cert_in_incident()
        calls = (
            lambda: api.get_profile(self.store, self.employee, self.org),
            lambda: api.set_profile(self.store, self.employee, self.org, {"cert_in_applicable": False}),
            lambda: api.list_rules(self.store, self.employee, self.org),
            lambda: api.board(self.store, self.employee, self.org, now=NOW),
            lambda: api.incident_clocks(self.store, self.employee, self.org, incident_id, now=NOW),
            lambda: api.set_facts(self.store, self.employee, self.org, incident_id, {"cert_in_category": "data_leak"}),
            lambda: api.add_filing(self.store, self.employee, self.org, incident_id, "cert_in_6h", {"kind": "filed"}),
        )
        for call in calls:
            with self.assertRaises(PermissionError_):
                call()

    def test_an_auditor_reads_but_cannot_write(self):
        incident_id = self.cert_in_incident()
        self.assertIn("cert_in_6h", self.clocks(incident_id, actor=self.auditor))
        api.list_rules(self.store, self.auditor, self.org)
        api.board(self.store, self.auditor, self.org, now=NOW)
        api.get_profile(self.store, self.auditor, self.org)
        with self.assertRaises(PermissionError_):
            api.set_profile(self.store, self.auditor, self.org, {"cert_in_applicable": False})
        with self.assertRaises(PermissionError_):
            api.set_facts(self.store, self.auditor, self.org, incident_id, {"cert_in_category": "data_leak"})
        with self.assertRaises(PermissionError_):
            api.add_filing(self.store, self.auditor, self.org, incident_id, "cert_in_6h", {"kind": "filed"})

    def test_a_custom_role_with_only_read_cannot_manage(self):
        incident_id = self.cert_in_incident()
        reader = Actor(self.owner.user_id, "Reader", "custom_probe", self.org, permissions=frozenset({"regulatory:read"}))
        self.assertIn("cert_in_6h", self.clocks(incident_id, actor=reader))
        with self.assertRaises(PermissionError_):
            api.add_filing(self.store, reader, self.org, incident_id, "cert_in_6h", {"kind": "filed"})
        manager = Actor(self.owner.user_id, "Manager", "custom_probe", self.org, permissions=frozenset({"regulatory:manage"}))
        with self.assertRaises(PermissionError_):
            api.incident_clocks(self.store, manager, self.org, incident_id, now=NOW)

    def test_an_incident_in_another_org_does_not_exist(self):
        incident_id = self.cert_in_incident()
        with self.assertRaises(NotFoundError):
            api.incident_clocks(self.store, self.outsider, self.other_org, incident_id, now=NOW)
        with self.assertRaises(NotFoundError):
            api.set_facts(self.store, self.outsider, self.other_org, incident_id, {"cert_in_category": "data_leak"})
        with self.assertRaises(NotFoundError):
            api.add_filing(self.store, self.outsider, self.other_org, incident_id, "cert_in_6h", {"kind": "filed"})
        self.assertEqual(api.board(self.store, self.outsider, self.other_org, now=NOW)["clocks"], [])

    def test_the_board_and_filings_are_isolated_by_org(self):
        theirs = self.incident(org=self.other_org)
        with self.super.read(org_id=None) as connection:
            connection.execute(
                "UPDATE incidents SET noticed_at = %s, cert_in_category = 'data_leak' WHERE id = %s",
                (stamp(NOW - timedelta(hours=1)), theirs),
            )
            connection.commit()
        mine = self.cert_in_incident()
        self.file(mine, "cert_in_6h", kind="filed")
        seen = {item["incident_id"] for item in api.board(self.store, self.owner, self.org, now=NOW)["clocks"]}
        self.assertIn(mine, seen)
        self.assertNotIn(theirs, seen)
        # Row-level security hides the other org's rows from this org's session.
        with self.store.read(org_id=self.other_org) as connection:
            count = connection.execute("SELECT COUNT(*) AS n FROM regulatory_filings").fetchone()["n"]
        self.assertEqual(count, 0)
        with self.store.read(org_id=self.org) as connection:
            count = connection.execute("SELECT COUNT(*) AS n FROM regulatory_filings").fetchone()["n"]
        self.assertGreaterEqual(count, 1)

    def test_a_filing_cannot_be_written_into_another_org(self):
        incident_id = self.cert_in_incident()
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with self.store.write(Actor.system(), "test.rls", "incident", "x", org_id=self.other_org) as connection:
                connection.execute(
                    "INSERT INTO regulatory_filings (org_id, incident_id, rule_code, kind, filed_at, recorded_by, "
                    "created_at) VALUES (%s, %s, 'cert_in_6h', 'filed', 'x', 'venkatesh', 'x')",
                    (self.org, incident_id),
                )

    def test_filings_are_append_only_for_the_runtime_role(self):
        incident_id = self.cert_in_incident()
        self.file(incident_id, "cert_in_6h", kind="filed", reference="KEEP")
        for statement, params in (
            ("UPDATE regulatory_filings SET reference = 'changed' WHERE org_id = %s", (self.org,)),
            ("DELETE FROM regulatory_filings WHERE org_id = %s", (self.org,)),
            ("TRUNCATE regulatory_filings", ()),
        ):
            with self.assertRaises(psycopg.errors.InsufficientPrivilege, msg=statement):
                with self.store.read(org_id=self.org) as connection:
                    connection.execute(statement, params)
        self.assertEqual(len(self.clocks(incident_id)["cert_in_6h"]["filings"]), 1)

    def test_a_purged_sample_incident_takes_its_filings_with_it(self):
        # Purging removes sample people too, so it runs in an org of its own.
        with self.super.read(org_id=None) as connection:
            scratch = str(connection.execute("INSERT INTO org (name) VALUES ('Purge') RETURNING id").fetchone()["id"])
            connection.commit()
        incident_id = self.incident(org=scratch)
        with self.super.read(org_id=None) as connection:
            connection.execute(
                "UPDATE incidents SET origin = 'sample', noticed_at = %s, cert_in_category = 'data_leak' WHERE id = %s",
                (stamp(NOW), incident_id),
            )
            connection.execute(
                "INSERT INTO regulatory_filings (org_id, incident_id, rule_code, kind, filed_at, recorded_by, created_at) "
                "VALUES (%s, %s, 'cert_in_6h', 'filed', %s, 'venkatesh', %s)",
                (scratch, incident_id, stamp(NOW), stamp(NOW)),
            )
            connection.commit()
        seeder.purge_samples(self.super, scratch)
        with self.super.read(org_id=None) as connection:
            left = connection.execute(
                "SELECT COUNT(*) AS n FROM regulatory_filings WHERE incident_id = %s", (incident_id,)
            ).fetchone()["n"]
        self.assertEqual(left, 0)

    def test_every_write_leaves_an_audit_event(self):
        incident_id = self.cert_in_incident()
        self.file(incident_id, "cert_in_6h", kind="filed", reference="AUDIT-1")
        api.set_profile(self.store, self.owner, self.org, {"rbi_entity_type": "bank"})
        reference = incident_api.reference(next(
            row["seq"] for row in [self._incident_row(incident_id)]
        ))
        actions = [event["action"] for event in self.store.audit_events(self.org, "incident", reference, limit=50)]
        self.assertIn("regulatory.facts", actions)
        self.assertIn("regulatory.filing", actions)
        profile = [event["action"] for event in self.store.audit_events(self.org, "regulatory_profile", "profile")]
        self.assertIn("regulatory.profile", profile)

    def _incident_row(self, incident_id):
        with self.super.read(org_id=None) as connection:
            return connection.execute("SELECT seq FROM incidents WHERE id = %s", (incident_id,)).fetchone()


class RouteTests(ClockTestCase):
    def call(self, actor, method, path, body=None, query=None):
        router = build_router()
        handler, params = router.resolve(method, path)
        return handler(Request(
            method, path, params, query or {}, body or {}, actor, self.store, {"registered": [], "config": {}}
        ))

    def test_the_routes_are_registered_with_their_permissions(self):
        from src.api.route_permissions import ROUTE_PERMISSIONS

        expected = {
            ("GET", "/api/v1/regulatory-profile"): "regulatory:read",
            ("PUT", "/api/v1/regulatory-profile"): "regulatory:manage",
            ("GET", "/api/v1/regulatory-rules"): "regulatory:read",
            ("GET", "/api/v1/regulatory-clocks"): "regulatory:read",
            ("GET", "/api/v1/incidents/{incident_id}/clocks"): "regulatory:read",
            ("PUT", "/api/v1/incidents/{incident_id}/regulatory-facts"): "regulatory:manage",
            ("POST", "/api/v1/incidents/{incident_id}/clocks/{rule_code}/filings"): "regulatory:manage",
        }
        for route, permission in expected.items():
            self.assertEqual(ROUTE_PERMISSIONS.get(route), permission, route)

    def test_an_incident_flows_from_facts_to_a_filed_clock_over_the_routes(self):
        incident_id = self.incident(detected=datetime.now(timezone.utc) - timedelta(hours=3))
        noticed = stamp(datetime.now(timezone.utc) - timedelta(hours=2))
        status, payload = self.call(self.owner, "PUT", "/api/v1/incidents/%d/regulatory-facts" % incident_id, {
            "noticed_at": noticed, "cert_in_category": "data_breach", "ignored": "x",
        })
        self.assertEqual(status, 200)
        self.assertEqual(payload["incident_id"], incident_id)
        self.assertEqual(payload["facts"]["cert_in_category"], "data_breach")
        self.assertEqual([clock["rule_code"] for clock in payload["clocks"]], ["cert_in_6h"])
        status, payload = self.call(self.owner, "GET", "/api/v1/incidents/%d/clocks" % incident_id)
        self.assertEqual(payload["clocks"][0]["state"], "running")
        status, payload = self.call(
            self.owner, "POST", "/api/v1/incidents/%d/clocks/cert_in_6h/filings" % incident_id,
            {"kind": "filed", "reference": "ROUTE-1"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(payload["clocks"][0]["state"], "filed_on_time")
        _status, board = self.call(
            self.auditor, "GET", "/api/v1/regulatory-clocks", query={"state": ["filed_on_time,overdue"]}
        )
        self.assertIn(incident_id, {item["incident_id"] for item in board["clocks"]})
        _status, board = self.call(self.auditor, "GET", "/api/v1/regulatory-clocks", query={"state": ["running"]})
        self.assertNotIn(incident_id, {item["incident_id"] for item in board["clocks"]})
        with self.assertRaises(ValidationError):
            self.call(self.auditor, "GET", "/api/v1/regulatory-clocks", query={"state": ["bogus"]})

    def test_profile_and_rules_routes(self):
        _status, profile = self.call(self.owner, "GET", "/api/v1/regulatory-profile")
        self.assertTrue(profile["profile"]["cert_in_applicable"])
        status, profile = self.call(
            self.owner, "PUT", "/api/v1/regulatory-profile", {"rbi_entity_type": "bank", "unknown": 1}
        )
        self.assertEqual(status, 200)
        self.assertEqual(profile["profile"]["rbi_entity_type"], "bank")
        _status, rules = self.call(self.auditor, "GET", "/api/v1/regulatory-rules")
        self.assertEqual(len(rules["rules"]), 7)
        for rule in rules["rules"]:
            self.assertFalse(rule["rule_verified"])

    def test_a_non_numeric_incident_id_is_a_validation_error(self):
        with self.assertRaises(ValidationError):
            self.call(self.owner, "GET", "/api/v1/incidents/abc/clocks")


if __name__ == "__main__":
    unittest.main()
