"""Notification center and email digest (src/appstore/notifications.py).

Every expectation here is read back from the owning module's own list
function, so a test fails if the bell ever derives a state differently from
the page it links to.
"""

import io
import json
import unittest
from contextlib import redirect_stderr
from unittest.mock import MagicMock, patch

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import access as access_api
from src.appstore import admin as admin_api
from src.appstore import audits as audit_api
from src.appstore import auth as auth_api
from src.appstore import cli
from src.appstore import documents as document_api
from src.appstore import mail
from src.appstore import notifications as api
from src.appstore import people as people_api
from src.appstore import risks as risk_api
from src.appstore import seed as seeder
from src.appstore import vendors as vendor_api
from src.appstore import vulnerabilities as vuln_api
from src.appstore.store import Actor, AppStore, utc_now
from tests.register_fixtures import make_register_org
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

PAST = "2026-01-05T09:00:00Z"
FUTURE = "2099-01-05T09:00:00Z"


class NotificationsTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner_store = AppStore(test_dsn())
        cls.owner_store.migrate()
        with cls.owner_store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
            cls.other = str(connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.owner_store, org_id=cls.org)
        # Org B: one admin with one overdue task of their own, nothing else.
        with cls.owner_store.write(Actor.system(), "test.org_b", "user", "org-b-admin", org_id=cls.other) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES ('org-b-admin', %s, 'Org B Admin', 'org-b-admin@example.test', 'admin', 1, 'user', %s)",
                (cls.other, utc_now()),
            )
        # Everything under test runs as the runtime role, so RLS is enforced.
        cls.store = AppStore(test_app_dsn())
        admin_b = cls.store.actor_from_user_id(cls.other, "org-b-admin")
        people_api.create_task(cls.store, admin_b, cls.other, {
            "user_id": "org-b-admin", "title": "Org B only task", "due_at": PAST,
        })
        cls.router = build_router()

    def actor(self, user_id, org=None):
        return self.store.actor_from_user_id(org or self.org, user_id)

    def items(self, user_id, kind=None):
        found = api.for_actor(self.store, self.actor(user_id), self.org)
        return [item for item in found if kind is None or item["kind"] == kind]

    def call(self, actor):
        handler, params = self.router.resolve("GET", "/api/v1/notifications")
        request = Request("GET", "/api/v1/notifications", params, {}, {}, actor, self.store, {"registered": [], "config": {}})
        return handler(request)


class RegisterItemTests(NotificationsTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.reg_org, cls.reg_admin = make_register_org(cls.owner_store, "Notification Registers")

    def mine(self, kind, permissions=None):
        actor = self.store.actor_from_user_id(self.reg_org, self.reg_admin)
        if permissions is not None:
            actor = Actor(self.reg_admin, "Probe", "custom_probe", self.reg_org, permissions=frozenset(permissions))
        return [i for i in api.for_actor(self.store, actor, self.reg_org) if i["kind"] == kind]

    def test_open_high_and_critical_incidents_owned_or_unowned(self):
        items = self.mine("incident")
        self.assertEqual(len(items), 2)
        self.assertEqual({i["severity"] for i in items}, {"overdue"})
        self.assertTrue(any("no owner" in i["detail"] for i in items))
        self.assertTrue(all(i["href"] == "/incidents" for i in items))

    def test_exercises_due_or_overdue_but_not_far_off(self):
        items = {i["title"]: i["severity"] for i in self.mine("continuity_exercise")}
        self.assertEqual(items, {"Run Reg exercise late": "overdue", "Run Reg exercise soon": "due_soon"})

    def test_access_review_campaigns_only_when_overdue_or_due_soon(self):
        items = {i["title"]: i["severity"] for i in self.mine("access_review")}
        self.assertEqual(items, {"Complete Reg review late": "overdue"})

    def test_program_period_end_inside_the_window(self):
        items = self.mine("soc2_program")
        self.assertEqual([(i["title"], i["severity"], i["href"]) for i in items],
                         [("SOC 2 observation period ends", "due_soon", "/soc2")])

    def test_each_source_is_gated_by_its_permission(self):
        for kind, permission in (("incident", "incidents:read"), ("continuity_exercise", "continuity:read"),
                                 ("access_review", "access_reviews:read"), ("soc2_program", "soc2:read")):
            extra = {"soc2:write"} if kind == "soc2_program" else set()
            self.assertTrue(self.mine(kind, {permission} | extra), kind)
            self.assertEqual(self.mine(kind, {"policies:read"}), [], kind)
        self.assertEqual(self.mine("soc2_program", {"soc2:read"}), [])

    def test_other_orgs_see_nothing(self):
        admin_b = self.actor("org-b-admin", self.other)
        kinds = {i["kind"] for i in api.for_actor(self.store, admin_b, self.other)}
        self.assertFalse(kinds & {"incident", "continuity_exercise", "access_review", "soc2_program"})


class PermissionFilteringTests(NotificationsTestCase):
    def test_an_employee_gets_only_their_own_tasks_and_attestations(self):
        employee = self.actor("dana-reed")
        items = api.for_actor(self.store, employee, self.org)
        self.assertEqual({item["kind"] for item in items}, {"task", "attestation"})

        own_open = [task for task in people_api.list_tasks(self.store, employee, self.org, "dana-reed") if task["status"] == "open"]
        self.assertEqual(sorted(item["title"] for item in items if item["kind"] == "task"),
                         sorted(task["title"] for task in own_open))
        workload = people_api.person_tasks_and_policies(self.store, employee, self.org, "dana-reed")
        pending = [row for row in workload["policy_assignments"] if not row["acknowledged_at"]]
        self.assertEqual(len([item for item in items if item["kind"] == "attestation"]), len(pending))
        self.assertTrue(all(item["href"] == "/my-tasks" for item in items))

    def test_an_approver_also_gets_the_approvals_waiting_on_them(self):
        approver = self.actor("alex-kennedy")
        pending = [row for row in access_api.list_requests(self.store, approver, self.org) if row["effective_status"] == "pending"]
        self.assertGreater(len(pending), 0)
        self.assertEqual(sorted(item["title"] for item in self.items("alex-kennedy", "access_request")),
                         sorted("Decide access for %s" % row["requester_name"] for row in pending))

        # Risks in review that this approver is allowed to approve: not their own.
        awaiting = [risk for risk in risk_api.list_risks(self.store, approver, self.org)
                    if risk["status"] == "in_review" and risk["owner_user_id"] != "alex-kennedy"]
        self.assertEqual(len(self.items("alex-kennedy", "risk_approval")), len(awaiting))
        for risk in awaiting:
            self.assertTrue(risk["can"]["approve"]["allowed"] or risk["needs_written_acceptance"], risk["code"])

    def test_an_owner_who_cannot_decide_sees_no_approvals(self):
        kinds = {item["kind"] for item in self.items("priya-raman")}
        self.assertNotIn("access_request", kinds)
        self.assertNotIn("risk_approval", kinds)

    def test_each_source_checks_its_own_permission(self):
        dana = self.store.actor_from_user_id(self.org, "dana-reed")
        nothing = Actor(dana.user_id, dana.name, "custom_probe", self.org, permissions=frozenset())
        self.assertEqual(api.for_actor(self.store, nothing, self.org), [])

        tasks_only = Actor(dana.user_id, dana.name, "custom_probe", self.org, permissions=frozenset({"tasks:read_own"}))
        self.assertEqual({item["kind"] for item in api.for_actor(self.store, tasks_only, self.org)}, {"task"})

        # approve without read is not enough: the item would link to a page they cannot open.
        approve_only = Actor("alex-kennedy", "Alex", "custom_probe", self.org, permissions=frozenset({"access:approve"}))
        self.assertEqual(api.for_actor(self.store, approve_only, self.org), [])

    def test_the_system_actor_has_nothing_waiting(self):
        self.assertEqual(api.for_actor(self.store, Actor.system(), self.org), [])


class DerivedStateTests(NotificationsTestCase):
    def test_task_overdue_agrees_with_the_task_register(self):
        employee = self.actor("dana-reed")
        tasks = {task["title"]: task for task in people_api.list_tasks(self.store, employee, self.org, "dana-reed")}
        items = self.items("dana-reed", "task")
        self.assertTrue(any(item["severity"] == "overdue" for item in items), "the seed gives Dana an overdue task")
        for item in items:
            self.assertEqual(item["severity"] == "overdue", tasks[item["title"]]["is_overdue"], item["title"])

    def test_overdue_items_come_first_then_by_due_date(self):
        admin = self.actor("venkatesh")
        people_api.create_task(self.store, admin, self.org, {"user_id": "ben-aldridge", "title": "Later task", "due_at": FUTURE})
        people_api.create_task(self.store, admin, self.org, {"user_id": "ben-aldridge", "title": "Late task", "due_at": PAST})
        items = self.items("ben-aldridge")
        ranks = [api.SEVERITIES.index(item["severity"]) for item in items]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(items[0]["severity"], "overdue")
        titles = [item["title"] for item in items]
        self.assertLess(titles.index("Late task"), titles.index("Later task"))
        dated = [item["due_at"] for item in items if item["severity"] == "open" and item["due_at"]]
        self.assertEqual(dated, sorted(dated))

    def test_documents_follow_the_documents_page(self):
        owner = self.actor("security")
        document = document_api.create_document(self.store, owner, self.org, {"title": "Expiring evidence", "owner_user_id": "security"})
        with self.owner_store.read(org_id=self.org) as connection:
            connection.execute("UPDATE documents SET status = 'current', expires_at = %s WHERE id = %s",
                               (_days_from_now(10), document["id"]))
            connection.commit()
        page = [row for row in document_api.list_documents(self.store, owner, self.org)
                if row["owner_user_id"] == "security" and (row["effective_status"] == "expired" or row["is_expiring"])]
        items = self.items("security", "document")
        self.assertEqual(sorted(item["title"] for item in items), sorted("Renew %s" % row["title"] for row in page))
        expiring = next(item for item in items if item["title"] == "Renew Expiring evidence")
        self.assertEqual(expiring["severity"], "due_soon")
        self.assertIn("expires in", expiring["detail"])

    def test_vendor_reviews_past_due_reach_their_owner(self):
        viewer = self.actor("priya-raman")
        vendor = next(row for row in vendor_api.list_vendors(self.store, viewer, self.org)
                      if "priya-raman" in (row["security_owner_user_id"], row["business_owner_user_id"]))
        with self.owner_store.read(org_id=self.org) as connection:
            connection.execute("UPDATE vendors SET next_review_at = %s WHERE id = %s", (PAST, vendor["id"]))
            connection.commit()
        page = [row for row in vendor_api.list_vendors(self.store, viewer, self.org)
                if row["review_overdue"] and "priya-raman" in (row["security_owner_user_id"], row["business_owner_user_id"])]
        items = self.items("priya-raman", "vendor_review")
        self.assertEqual(sorted(item["title"] for item in items), sorted("Review vendor %s" % row["name"] for row in page))
        self.assertTrue(all(item["severity"] == "overdue" and item["href"] == "/vendors" for item in items))

    def test_vulnerabilities_past_their_window_reach_the_assignee_only(self):
        admin = self.actor("venkatesh")
        findings = vuln_api.list_findings(self.store, admin, self.org, include_closed=False)
        breached = [finding for finding in findings if finding["is_breached"]]
        self.assertGreater(len(breached), 0)
        for owner in {finding["owner_user_id"] for finding in findings if finding["owner_user_id"]}:
            expected = sorted("Remediate %s" % f["identifier"] for f in breached if f["owner_user_id"] == owner)
            self.assertEqual(sorted(item["title"] for item in self.items(owner, "vulnerability")), expected, owner)

    def test_policies_in_review_due_reach_their_owner(self):
        from src.appstore import policies as policy_api
        due = [row for row in policy_api.list_policies(self.store, self.org)
               if row["status"] == "needs_review" and row["owner_user_id"] == "security"]
        self.assertGreater(len(due), 0)
        items = self.items("security", "policy_review")
        self.assertEqual(sorted(item["title"] for item in items), sorted("Review %s" % row["title"] for row in due))
        self.assertTrue(all(item["severity"] == "overdue" and item["due_at"] is None for item in items))

    def test_information_requests_waiting_on_their_owner_and_on_a_decider(self):
        admin = self.actor("venkatesh")
        audit = audit_api.list_audits(self.store, admin, self.org)[0]
        owned = [row for row in audit["requests"]
                 if row["owner_user_id"] == "venkatesh" and row["status"] in audit_api.OPEN_REQUEST_STATES]
        titles = [item["title"] for item in self.items("venkatesh", "information_request")]
        for row in owned:
            self.assertIn("%s %s" % (row["code"], row["title"]), titles)
        submitted = [row for row in audit["requests"] if row["status"] == "submitted"]
        self.assertGreater(len(submitted), 0)
        decider_titles = [item["title"] for item in self.items("alex-kennedy", "information_request")]
        for row in submitted:
            self.assertIn("Decide %s %s" % (row["code"], row["title"]), decider_titles)
        # An employee cannot read audits, so none of this reaches them.
        self.assertEqual(self.items("dana-reed", "information_request"), [])


class RouteTests(NotificationsTestCase):
    def test_counts_match_the_items(self):
        status, payload = self.call(self.actor("dana-reed"))
        self.assertEqual(status, 200)
        items = payload["items"]
        self.assertEqual(payload["counts"], {
            "total": len(items), "overdue": len([item for item in items if item["severity"] == "overdue"]),
        })
        self.assertGreaterEqual(payload["counts"]["overdue"], 1)
        for item in items:
            self.assertEqual(set(item), {"id", "kind", "title", "detail", "href", "due_at", "severity"})
            self.assertTrue(item["href"].startswith("/") and not item["href"].startswith("//"))
            self.assertNotIn("—", item["title"] + item["detail"])

    def test_every_signed_in_role_may_call_it(self):
        admin = self.actor("venkatesh")
        auditor = admin_api.create_user(self.store, admin, self.org,
                                        {"name": "Route Auditor", "email": "route.auditor@example.test", "role": "auditor"})
        for user_id in ("venkatesh", "alex-kennedy", "priya-raman", "dana-reed", auditor["id"]):
            status, payload = self.call(self.actor(user_id))
            self.assertEqual(status, 200, user_id)
            self.assertEqual(payload["counts"]["total"], len(payload["items"]))


class OrgIsolationTests(NotificationsTestCase):
    def test_another_orgs_records_never_appear(self):
        admin_b = self.actor("org-b-admin", self.other)
        items_b = api.for_actor(self.store, admin_b, self.other)
        self.assertEqual([item["title"] for item in items_b], ["Org B only task"])
        self.assertEqual(items_b[0]["severity"], "overdue")
        for user_id in ("venkatesh", "alex-kennedy", "dana-reed"):
            self.assertNotIn("Org B only task", [item["title"] for item in self.items(user_id)])

    def test_a_digest_run_only_reaches_its_own_org(self):
        out = io.StringIO()
        summary = api.send_digests(self.store, {}, self.other, dry_run=True, out=out)
        self.assertEqual(summary["recipients"], 1)
        recipients = [line for line in out.getvalue().splitlines() if line.startswith("To: ")]
        self.assertEqual(recipients, ["To: org-b-admin@example.test"])
        self.assertIn("Org B only task [Overdue]", out.getvalue())


class DigestTests(NotificationsTestCase):
    def audit_rows(self, org):
        with self.owner_store.read(org_id=org) as connection:
            return connection.execute(
                "SELECT * FROM audit_events WHERE org_id = %s AND action = 'notifications.digest_sent' ORDER BY id", (org,)
            ).fetchall()

    def test_a_dry_run_prints_each_digest_and_sends_nothing(self):
        admin = self.actor("venkatesh")
        quiet = admin_api.create_user(self.store, admin, self.org,
                                      {"name": "Quiet Person", "email": "quiet.person@example.test", "role": "employee"})
        self.assertEqual(api.for_actor(self.store, self.actor(quiet["id"]), self.org), [])
        before = len(self.audit_rows(self.org))

        out = io.StringIO()
        with patch("smtplib.SMTP") as smtp, patch("smtplib.SMTP_SSL") as smtp_ssl:
            summary = api.send_digests(self.store, {"smtp": {"host": "smtp.example.test"}}, self.org,
                                       dry_run=True, base_url="https://nullexpert.example.test/", out=out)
        smtp.assert_not_called()
        smtp_ssl.assert_not_called()

        text = out.getvalue()
        self.assertIn("Dry run; printing digests instead of sending them", text)
        self.assertIn("To: dana.reed@example.test", text)
        self.assertIn("Subject: Your Vestra digest:", text)
        self.assertIn("Enable full disk encryption on your workstation [Overdue]", text)
        self.assertIn("https://nullexpert.example.test/my-tasks", text)
        self.assertNotIn("quiet.person@example.test", text, "nobody is mailed an empty digest")
        self.assertNotIn("—", text)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(summary["printed"], summary["recipients"])
        self.assertEqual(text.count("\nSubject: "), summary["recipients"])
        self.assertEqual(summary["delivery"], "stdout")

        rows = self.audit_rows(self.org)
        self.assertEqual(len(rows), before + 1, "one audit event per run")
        detail = rows[-1]["detail"] if isinstance(rows[-1]["detail"], dict) else json.loads(rows[-1]["detail"])
        self.assertEqual(detail["recipients"], summary["recipients"])
        self.assertTrue(detail["dry_run"])
        flattened = json.dumps(detail)
        self.assertNotIn("@example.test", flattened)
        self.assertNotIn("Enable full disk encryption", flattened)

    def test_no_smtp_prints_instead_of_sending(self):
        out = io.StringIO()
        summary = api.send_digests(self.store, {}, self.org, out=out)
        self.assertIn("SMTP is not configured; printing digests instead of sending them", out.getvalue())
        self.assertEqual(summary["delivery"], "stdout")
        self.assertFalse(summary["dry_run"])
        self.assertGreater(summary["printed"], 0)

    def test_with_smtp_each_recipient_gets_one_message(self):
        sent = []
        with patch("src.appstore.mail.send_mail", side_effect=lambda config, to, subject, body: sent.append((to, subject, body))):
            summary = api.send_digests(self.store, {"smtp": {"host": "smtp.example.test"}}, self.org, out=io.StringIO())
        self.assertEqual(summary["delivery"], "smtp")
        self.assertEqual(summary["sent"], len(sent))
        self.assertEqual(summary["sent"], summary["recipients"])
        self.assertEqual(len({to for to, _subject, _body in sent}), len(sent))
        detail = self.audit_rows(self.org)[-1]["detail"]
        flattened = detail if isinstance(detail, str) else json.dumps(detail)
        for _to, _subject, body in sent:
            self.assertNotIn(body.splitlines()[0], flattened)

    def test_a_failed_send_is_counted_not_raised(self):
        with patch("src.appstore.mail.send_mail", side_effect=OSError("connection refused")), \
                redirect_stderr(io.StringIO()) as err:
            summary = api.send_digests(self.store, {"smtp": {"host": "smtp.example.test"}}, self.org, out=io.StringIO())
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(summary["failed"], summary["recipients"])
        self.assertIn("Could not send the digest", err.getvalue())

    def test_the_cli_command(self):
        with patch("src.appstore.cli.build_store", return_value=self.store), \
                patch("src.appstore.cli.load_config", return_value={}), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["send-digests"]), 2)
            with patch("sys.stdout", new_callable=io.StringIO) as stdout:
                self.assertEqual(cli.main(["send-digests", "--org", self.org, "--dry-run",
                                           "--base-url", "https://nullexpert.example.test"]), 0)
        self.assertIn("Subject: Your Vestra digest:", stdout.getvalue())
        self.assertIn("https://nullexpert.example.test/my-tasks", stdout.getvalue())
        self.assertIn('"dry_run": true', stdout.getvalue())


class MailHelperTests(unittest.TestCase):
    def test_is_configured_needs_a_host(self):
        self.assertFalse(mail.is_configured({}))
        self.assertFalse(mail.is_configured({"smtp": None}))
        self.assertFalse(mail.is_configured({"smtp": {"host": "  "}}))
        self.assertTrue(mail.is_configured({"smtp": {"host": "smtp.example.test"}}))
        with self.assertRaises(ValueError):
            mail.send_mail({}, "a@example.test", "Subject", "Body")

    def test_the_password_reset_still_sends_the_same_message(self):
        server = MagicMock()
        with patch("smtplib.SMTP", return_value=server) as smtp:
            auth_api._send_password_reset_email(
                None, {"smtp": {"host": "smtp.example.test", "port": 2525, "from_address": "nullexpert@example.test"}},
                "org", "person@example.test", "Person", "https://nullexpert.example.test/reset-password?token=t",
            )
        smtp.assert_called_once_with("smtp.example.test", 2525)
        server.starttls.assert_called_once()
        message = server.send_message.call_args[0][0]
        self.assertEqual(message["Subject"], "Reset your Vestra password")
        self.assertEqual(message["From"], "nullexpert@example.test")
        self.assertEqual(message["To"], "person@example.test")
        self.assertIn("https://nullexpert.example.test/reset-password?token=t", message.get_content())

    def test_the_password_reset_prints_the_link_without_smtp(self):
        with patch("sys.stdout", new_callable=io.StringIO) as stdout, patch("smtplib.SMTP") as smtp:
            auth_api._send_password_reset_email(None, {}, "org", "person@example.test", "Person", "https://x/reset?token=t")
        smtp.assert_not_called()
        self.assertIn("reset link for person@example.test: https://x/reset?token=t", stdout.getvalue())


def _days_from_now(days):
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=12)).isoformat(timespec="seconds").replace("+00:00", "Z")


if __name__ == "__main__":
    unittest.main()
