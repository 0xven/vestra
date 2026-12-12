"""Risk register tests.

vulnerabilities.py and vendors.py are not org-scoped yet (Tasks 14-16), and
still speak sqlite-style "?" placeholders, so they cannot run against the
Postgres test database. The VulnerabilitySlaTests/VulnerabilityTransitionTests/
VendorTests classes that used to live in this file belonged to those modules
and are dropped here; they should be restored once vulnerabilities.py and
vendors.py are ported. This file now covers only risks.py.
"""

import unittest
from datetime import datetime, timedelta, timezone

from src.appstore import risks as risk_api
from src.appstore import seed_compliance
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from tests.pg_helper import migrated_database, test_dsn

SAMPLE_USERS = [
    ("venkatesh", "Venkatesh C", "venkatesh@example.test", "admin"),
    ("alex-kennedy", "Alex Kennedy", "alex.kennedy@example.test", "approver"),
    ("priya-raman", "Priya Raman", "priya.raman@example.test", "owner"),
    ("ben-aldridge", "Ben Aldridge", "ben.aldridge@example.test", "employee"),
]


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")


class RiskTestCase(unittest.TestCase):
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
        self.admin = self.store.actor_from_user_id(self.org_id, "venkatesh")
        self.approver = self.store.actor_from_user_id(self.org_id, "alex-kennedy")
        self.owner = self.store.actor_from_user_id(self.org_id, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org_id, "ben-aldridge")


class RiskRegisterTests(RiskTestCase):
    def risk(self, code):
        return next(
            item for item in risk_api.list_risks(self.store, self.admin, self.org_id, include_closed=True)
            if item["code"] == code
        )

    def new_risk(self, actor=None, **overrides):
        payload = {"scenario": "Test scenario"}
        payload.update(overrides)
        return risk_api.create_risk(self.store, actor or self.admin, self.org_id, payload)

    def test_scores_are_the_product_of_likelihood_and_impact(self):
        risk = self.new_risk(code="R-001")
        risk = risk_api.update_risk(self.store, self.admin, self.org_id, risk["id"], {
            "inherent_likelihood": 4, "inherent_impact": 5,
            "residual_likelihood": 2, "residual_impact": 5,
        })
        self.assertEqual(risk["inherent_score"], 20)
        self.assertEqual(risk["inherent_band"], "critical")
        self.assertEqual(risk["residual_score"], 10)
        self.assertEqual(risk["residual_band"], "medium")
        self.assertEqual(risk["reduction"], 10)

    def test_an_unscored_risk_reports_no_band(self):
        risk = risk_api.create_risk(self.store, self.admin, self.org_id, {"scenario": "Unscored scenario"})
        self.assertIsNone(risk["inherent_score"])
        self.assertEqual(risk["inherent_band"], "unscored")

    def test_submission_requires_a_score_treatment_and_plan(self):
        risk = risk_api.create_risk(self.store, self.owner, self.org_id, {"scenario": "Incomplete scenario"})
        self.assertFalse(risk["can"]["submit"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        self.assertIn("Score the inherent", str(caught.exception))

        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"],
                              {"inherent_likelihood": 3, "inherent_impact": 3})
        with self.assertRaises(ConflictError) as caught:
            risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        self.assertIn("treatment", str(caught.exception))

        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"], {"treatment": "mitigate"})
        with self.assertRaises(ConflictError) as caught:
            risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        self.assertIn("treatment plan", str(caught.exception))

        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"],
                              {"treatment_plan": "Add compensating controls."})
        submitted = risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        self.assertEqual(submitted["status"], "in_review")

    def test_the_owner_cannot_approve_their_own_risk(self):
        risk = risk_api.create_risk(self.store, self.approver, self.org_id, {
            "scenario": "Self approved risk", "owner_user_id": self.approver.user_id,
        })
        risk_api.update_risk(self.store, self.approver, self.org_id, risk["id"], {
            "inherent_likelihood": 2, "inherent_impact": 2, "treatment": "mitigate", "treatment_plan": "Plan.",
        })
        risk_api.submit(self.store, self.approver, self.org_id, risk["id"])
        with self.assertRaises(PermissionError_) as caught:
            risk_api.approve(self.store, self.approver, self.org_id, risk["id"])
        self.assertIn("Segregation of duties", str(caught.exception))
        approved = risk_api.approve(self.store, self.admin, self.org_id, risk["id"])
        self.assertEqual(approved["approved_by_name"], "Venkatesh C")

    def test_accepting_a_high_residual_risk_needs_a_written_acceptance(self):
        risk = risk_api.create_risk(self.store, self.owner, self.org_id, {"scenario": "Accepted high risk"})
        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"], {
            "inherent_likelihood": 4, "inherent_impact": 4,
            "residual_likelihood": 4, "residual_impact": 4,
            "treatment": "accept", "treatment_plan": "Accept and monitor.",
        })
        risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        pending = risk_api.get_risk(self.store, self.approver, self.org_id, risk["id"])
        self.assertTrue(pending["needs_written_acceptance"])
        self.assertFalse(pending["can"]["approve"]["allowed"])
        with self.assertRaises(ConflictError) as caught:
            risk_api.approve(self.store, self.approver, self.org_id, risk["id"])
        self.assertIn("written acceptance", str(caught.exception))

        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"], {
            "acceptance_note": "Accepted by the risk committee for two quarters with quarterly review.",
        })
        approved = risk_api.approve(self.store, self.approver, self.org_id, risk["id"])
        self.assertEqual(approved["status"], "approved")
        self.assertIsNotNone(approved["next_review_at"])

    def test_a_low_residual_acceptance_needs_no_note(self):
        risk = risk_api.create_risk(self.store, self.owner, self.org_id, {"scenario": "Accepted low risk"})
        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"], {
            "inherent_likelihood": 2, "inherent_impact": 2,
            "residual_likelihood": 2, "residual_impact": 2,
            "treatment": "accept", "treatment_plan": "Tolerate.",
        })
        risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        risk_api.approve(self.store, self.approver, self.org_id, risk["id"])

    def test_scores_are_validated(self):
        risk = risk_api.create_risk(self.store, self.admin, self.org_id, {"scenario": "Bad scores"})
        for value in (0, 6, "high"):
            with self.assertRaises(ValidationError):
                risk_api.update_risk(self.store, self.admin, self.org_id, risk["id"], {"inherent_likelihood": value})

    def test_closing_requires_approval_first(self):
        risk = risk_api.create_risk(self.store, self.admin, self.org_id, {"scenario": "Still a draft"})
        self.assertEqual(risk["status"], "draft")
        with self.assertRaises(ConflictError):
            risk_api.close_risk(self.store, self.admin, self.org_id, risk["id"])

    def test_reopening_clears_the_approval(self):
        risk = risk_api.create_risk(self.store, self.owner, self.org_id, {"scenario": "Approved then reopened"})
        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"], {
            "inherent_likelihood": 4, "inherent_impact": 5, "residual_likelihood": 2, "residual_impact": 5,
            "treatment": "mitigate", "treatment_plan": "Mitigate it.",
        })
        risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        risk_api.approve(self.store, self.admin, self.org_id, risk["id"])
        risk = self.risk(risk["code"])
        self.assertEqual(risk["status"], "approved")
        reopened = risk_api.reopen(self.store, self.admin, self.org_id, risk["id"])
        self.assertEqual(reopened["status"], "draft")
        self.assertIsNone(reopened["approved_by_name"])

    def test_linked_controls_and_vendors_come_back_shaped(self):
        seed_compliance.sync_catalogs(self.store, utc_now(), self.org_id)
        with self.store.read(org_id=self.org_id) as connection:
            control_id = connection.execute(
                "SELECT id FROM controls WHERE code = %s AND org_id = %s", ("12.10.1", self.org_id)
            ).fetchone()["id"]
        with self.store.write(
            Actor.system(), "test.seed_vendor", "vendor", "amazon-web-services", org_id=self.org_id,
            summary="test setup",
        ) as connection:
            now = utc_now()
            connection.execute(
                "INSERT INTO vendors (id, org_id, name, category, criticality, status, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                ("amazon-web-services", self.org_id, "Amazon Web Services", "Cloud provider", "critical",
                 "active", "sample", now, now),
            )

        risk = risk_api.create_risk(self.store, self.admin, self.org_id, {"scenario": "Region outage"})
        risk_api.link_control(self.store, self.admin, self.org_id, risk["id"], control_id)
        risk_api.link_vendor(self.store, self.admin, self.org_id, risk["id"], "amazon-web-services")

        risk = risk_api.get_risk(self.store, self.admin, self.org_id, risk["id"])
        self.assertEqual(risk["control_count"], 1)
        self.assertEqual(risk["vendors"][0]["name"], "Amazon Web Services")

    def test_closed_risks_are_hidden_by_default(self):
        risk = risk_api.create_risk(self.store, self.owner, self.org_id, {"scenario": "Closable risk"})
        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"], {
            "inherent_likelihood": 4, "inherent_impact": 5, "residual_likelihood": 2, "residual_impact": 5,
            "treatment": "mitigate", "treatment_plan": "Mitigate it.",
        })
        risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        risk_api.approve(self.store, self.admin, self.org_id, risk["id"])
        risk_api.close_risk(self.store, self.admin, self.org_id, risk["id"])
        visible = {item["id"] for item in risk_api.list_risks(self.store, self.admin, self.org_id)}
        self.assertNotIn(risk["id"], visible)


class AuditTrailTests(RiskTestCase):
    def test_risk_operations_are_recorded(self):
        risk = risk_api.create_risk(self.store, self.owner, self.org_id, {"scenario": "Audited risk"})
        risk_api.update_risk(self.store, self.owner, self.org_id, risk["id"], {
            "inherent_likelihood": 4, "inherent_impact": 5, "residual_likelihood": 2, "residual_impact": 5,
            "treatment": "mitigate", "treatment_plan": "Mitigate it.",
        })
        risk_api.submit(self.store, self.owner, self.org_id, risk["id"])
        risk_api.approve(self.store, self.admin, self.org_id, risk["id"])
        events = self.store.audit_events(self.org_id, "risk", risk["id"], limit=400)
        actions = [event["action"] for event in events]
        for expected in ("risk.create", "risk.submit", "risk.approve"):
            self.assertIn(expected, actions)


class OrgIsolationTests(RiskTestCase):
    def setUp(self):
        super().setUp()
        now = utc_now()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, 1, 'sample', %s)",
                    ("admin-b", self.org_b, "Org B Admin", "admin-b@example.test", "admin", now),
                )
            connection.commit()
        self.admin_b = self.store.actor_from_user_id(self.org_b, "admin-b")

    def test_risks_are_isolated_per_org(self):
        risk_api.create_risk(self.store, self.admin, self.org_id, {"scenario": "Org A only risk"})
        risks_a = risk_api.list_risks(self.store, self.admin, self.org_id, include_closed=True)
        risks_b = risk_api.list_risks(self.store, self.admin_b, self.org_b, include_closed=True)
        self.assertEqual(len(risks_a), 1)
        self.assertEqual(risks_b, [])


if __name__ == "__main__":
    unittest.main()
