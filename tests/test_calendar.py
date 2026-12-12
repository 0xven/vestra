"""Compliance calendar (src/appstore/calendar.py): every dated obligation the
actor may read, derived on read.

Expectations are read back from each owning module's own list function where
one exists, so a test fails if the calendar ever places or grades a date
differently from the page it links to. Everything runs as the runtime role, so
row-level security is enforced.
"""

import re
import unittest
from datetime import datetime, timedelta, timezone

from src.api.route_permissions import AUTHENTICATED
from src.api.router import FileResponse, Request
from src.api.routes import build_router
from src.appstore import access as access_api
from src.appstore import admin as admin_api
from src.appstore import audits as audit_api
from src.appstore import calendar as api
from src.appstore import documents as document_api
from src.appstore import people as people_api
from src.appstore import roadmap as roadmap_api
from src.appstore import seed as seeder
from src.appstore import vendors as vendor_api
from src.appstore import vulnerabilities as vuln_api
from src.appstore.errors import ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from tests.register_fixtures import make_register_org
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

TODAY = datetime.now(timezone.utc).date()
START = TODAY - timedelta(days=200)
END = START + timedelta(days=api.MAX_RANGE_DAYS - 1)
EM_DASH = "\u2014"

# Which kinds each built-in role may see. Employees read policies and their own
# tasks; auditors read assessment evidence but not vendors, people, access, or
# the roadmap (KLR-080 phase 3).
EXPECTED_KINDS = {
    "admin": list(api.KINDS),
    "approver": list(api.KINDS),
    "owner": list(api.KINDS),
    "employee": ["policy_review", "task"],
    "auditor": ["policy_review", "document_expiry", "audit", "information_request", "vulnerability",
                "incident", "continuity_exercise", "access_review", "soc2_program"],
}

# The one permission that opens each source.
SOURCE_PERMISSION = {
    "policy_review": "policies:read",
    "document_expiry": "documents:read",
    "vendor_review": "vendors:read",
    "task": "tasks:read",
    "audit": "audits:read",
    "information_request": "audits:read",
    "access_expiry": "access:read",
    "vulnerability": "vulnerabilities:read",
    "milestone": "roadmap:read",
    "incident": "incidents:read",
    "continuity_exercise": "continuity:read",
    "access_review": "access_reviews:read",
    "soc2_program": "soc2:read",
}


def _stamp(days):
    """A timestamp `days` from now, at a fixed hour so it never straddles midnight in a test run."""
    moment = datetime.now(timezone.utc) + timedelta(days=days)
    return moment.replace(hour=12, minute=0, second=0, microsecond=0).isoformat(timespec="seconds").replace("+00:00", "Z")


def _day(days):
    return (TODAY + timedelta(days=days)).isoformat()


def _in_range(stamp):
    return stamp is not None and START.isoformat() <= str(stamp)[:10] <= END.isoformat()


class CalendarTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.owner_store = AppStore(test_dsn())
        cls.owner_store.migrate()
        with cls.owner_store.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Calendar A') RETURNING id").fetchone()["id"])
            cls.other = str(connection.execute("INSERT INTO org (name) VALUES ('Calendar B') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(cls.owner_store, org_id=cls.org)
        with cls.owner_store.write(Actor.system(), "test.org_b", "user", "cal-b-admin", org_id=cls.other) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                "VALUES ('cal-b-admin', %s, 'Org B Admin', 'cal-b-admin@example.test', 'admin', 1, 'user', %s)",
                (cls.other, utc_now()),
            )

        cls.store = AppStore(test_app_dsn())
        admin = cls.store.actor_from_user_id(cls.org, "venkatesh")
        cls.auditor_id = admin_api.create_user(cls.store, admin, cls.org, {
            "name": "Calendar Auditor", "email": "calendar.auditor@example.test", "role": "auditor",
        })["id"]
        admin_b = cls.store.actor_from_user_id(cls.other, "cal-b-admin")
        people_api.create_task(cls.store, admin_b, cls.other, {
            "user_id": "cal-b-admin", "title": "Org B calendar task", "due_at": _stamp(3),
        })

        # Tasks: two of Dana's, one of Ben's, and one completed that must not show.
        for user_id, title, days in (("dana-reed", "Calendar task for Dana", 10), ("dana-reed", "Calendar late task for Dana", -5),
                                     ("ben-aldridge", "Calendar task for Ben", 12), ("ben-aldridge", "Calendar done task", 4)):
            people_api.create_task(cls.store, admin, cls.org, {"user_id": user_id, "title": title, "due_at": _stamp(days)})
        # A task title that needs escaping in iCalendar.
        people_api.create_task(cls.store, admin, cls.org, {
            "user_id": "dana-reed", "title": "Rotate keys, then; check \\ backups", "due_at": _stamp(6),
        })

        framework = cls.sql("SELECT id FROM frameworks WHERE org_id = %s ORDER BY id LIMIT 1", (cls.org,))[0]["id"]
        cls.audit = audit_api.create_audit(cls.store, admin, cls.org, {
            "name": "Calendar audit", "framework_id": framework, "lead_user_id": "alex-kennedy",
            "period_start": _stamp(-10), "period_end": _stamp(80),
        })
        audit_api.add_request(cls.store, admin, cls.org, cls.audit["id"], {
            "code": "CAL-1", "title": "Calendar open request", "owner_user_id": "priya-raman", "due_at": _stamp(7),
        })
        audit_api.add_request(cls.store, admin, cls.org, cls.audit["id"], {
            "code": "CAL-2", "title": "Calendar accepted request", "due_at": _stamp(8),
        })
        roadmap_api.create_milestone(cls.store, admin, cls.org, {"title": "Calendar milestone soon", "due_date": _day(5)})
        roadmap_api.create_milestone(cls.store, admin, cls.org, {"title": "Calendar milestone later", "due_date": _day(60)})
        roadmap_api.create_milestone(cls.store, admin, cls.org, {"title": "Calendar milestone late", "due_date": _day(-2)})
        roadmap_api.create_milestone(cls.store, admin, cls.org, {"title": "Calendar milestone done", "due_date": _day(9)})

        now = utc_now()
        with cls.owner_store.read(org_id=cls.org) as connection:
            org = cls.org
            connection.execute("UPDATE security_tasks SET status = 'completed', completed_at = %s "
                               "WHERE org_id = %s AND title = 'Calendar done task'", (now, org))
            connection.execute("UPDATE information_requests SET status = 'accepted' WHERE org_id = %s AND code = 'CAL-2'", (org,))
            connection.execute("UPDATE roadmap_milestones SET status = 'complete', completed_at = %s "
                               "WHERE org_id = %s AND title = 'Calendar milestone done'", (now, org))
            for doc_id, title, status, days in (
                ("cal-doc-soon", "Calendar evidence soon", "current", 10),
                ("cal-doc-lapsed", "Calendar evidence lapsed", "current", -3),
                ("cal-doc-later", "Calendar evidence later", "current", 90),
                ("cal-doc-draft", "Calendar evidence draft", "draft", 5),
                ("cal-doc-archived", "Calendar evidence archived", "archived", 6),
            ):
                connection.execute(
                    "INSERT INTO documents (id, org_id, title, owner_user_id, status, expires_at, created_at, updated_at) "
                    "VALUES (%s, %s, %s, 'security', %s, %s, %s, %s)", (doc_id, org, title, status, _stamp(days), now, now))
            for vendor_id, name, status, days in (
                ("cal-vendor-late", "Calendar Vendor Late", "active", -3),
                ("cal-vendor-later", "Calendar Vendor Later", "active", 40),
                ("cal-vendor-gone", "Calendar Vendor Gone", "terminated", 20),
            ):
                connection.execute(
                    "INSERT INTO vendors (id, org_id, name, status, security_owner_user_id, next_review_at, created_at, updated_at) "
                    "VALUES (%s, %s, %s, %s, 'priya-raman', %s, %s, %s)", (vendor_id, org, name, status, _stamp(days), now, now))
            for requester, status, days in (("Calendar Soon Co", "approved", 3), ("Calendar Lapsed Co", "approved", -3),
                                            ("Calendar Later Co", "approved", 30), ("Calendar Revoked Co", "revoked", 5)):
                connection.execute(
                    "INSERT INTO access_requests (org_id, requester_name, resource, status, requested_at, expires_at, "
                    "created_at, updated_at) VALUES (%s, %s, 'SOC 2 report', %s, %s, %s, %s, %s)",
                    (org, requester, status, now, _stamp(days), now, now))
            for policy_id, title, status, days in (("cal-policy-published", "Calendar Published Policy", "published", 20),
                                                   ("cal-policy-due", "Calendar Due Policy", "needs_review", 30),
                                                   ("cal-policy-archived", "Calendar Archived Policy", "archived", 15)):
                connection.execute(
                    "INSERT INTO policies (id, org_id, slug, title, owner_user_id, status, next_review_at, created_at, updated_at) "
                    "VALUES (%s, %s, %s, %s, 'security', %s, %s, %s, %s)",
                    (policy_id, org, policy_id, title, status, _stamp(days), now, now))
            # High severity has a 30 day window: discovered 25 days ago it falls due in five.
            for identifier, status in (("CAL-VULN-OPEN", "open"), ("CAL-VULN-FIXED", "resolved")):
                connection.execute(
                    "INSERT INTO vulnerabilities (org_id, identifier, title, severity, status, owner_user_id, discovered_at, "
                    "created_at, updated_at) VALUES (%s, %s, 'Calendar finding', 'high', %s, 'security', %s, %s, %s)",
                    (org, identifier, status, _stamp(-25), now, now))
            connection.commit()
        cls.router = build_router()

    @classmethod
    def sql(cls, query, params):
        with cls.owner_store.read(org_id=cls.org) as connection:
            return connection.execute(query, params).fetchall()

    def actor(self, user_id, org=None):
        return self.store.actor_from_user_id(org or self.org, user_id)

    def role_actor(self, role):
        return self.actor({"admin": "venkatesh", "approver": "alex-kennedy", "owner": "priya-raman",
                           "employee": "dana-reed", "auditor": self.auditor_id}[role])

    def calendar(self, actor, org=None, start=START, end=END):
        return api.events(self.store, actor, org or self.org, start, end)

    def of_kind(self, actor, kind):
        return [event for event in self.calendar(actor)["events"] if event["kind"] == kind]

    def by_title(self, actor):
        return {event["title"]: event for event in self.calendar(actor)["events"]}

    def call(self, actor, path, query):
        handler, params = self.router.resolve("GET", path)
        request = Request("GET", path, params, {key: [value] for key, value in query.items()}, {}, actor, self.store,
                          {"registered": [], "config": {}})
        return handler(request)

    def range_query(self, start=START, end=END):
        return {"from": start.isoformat(), "to": end.isoformat()}


class RangeTests(CalendarTestCase):
    def test_a_missing_or_malformed_range_is_a_readable_422(self):
        admin = self.actor("venkatesh")
        cases = [
            ({}, "'from' is required"),
            ({"from": "2026-10-01"}, "'to' is required"),
            ({"from": "2026-13-01", "to": "2026-10-31"}, "'from' is not a real calendar date"),
            ({"from": "2026-02-30", "to": "2026-03-31"}, "'from' is not a real calendar date"),
            ({"from": "10/01/2026", "to": "2026-10-31"}, "'from' must be a date like 2026-10-01"),
            ({"from": "2026-10-01", "to": "2026-10-01T00:00:00Z"}, "'to' must be a date like 2026-10-01"),
            ({"from": "2026-10-31", "to": "2026-10-01"}, "'to' must be on or after 'from'"),
            ({"from": "2026-01-01", "to": "2027-02-05"}, "at most 400 days"),
        ]
        for path in ("/api/v1/calendar", "/api/v1/calendar.ics"):
            for query, message in cases:
                with self.assertRaises(ValidationError, msg="%s %s" % (path, query)) as caught:
                    self.call(admin, path, query)
                self.assertEqual(caught.exception.status, 422)
                self.assertIn(message, caught.exception.message)
                self.assertNotIn(EM_DASH, caught.exception.message)
                self.assertIn(caught.exception.detail["field"], ("from", "to"))

    def test_the_range_may_cover_exactly_400_days(self):
        status, payload = self.call(self.actor("venkatesh"), "/api/v1/calendar", {"from": "2026-01-01", "to": "2027-02-04"})
        self.assertEqual(status, 200)
        self.assertEqual(payload["kinds"], list(api.KINDS))

    def test_only_events_inside_the_range_are_returned(self):
        admin = self.actor("venkatesh")
        narrow = self.calendar(admin, start=TODAY + timedelta(days=5), end=TODAY + timedelta(days=10))
        self.assertTrue(narrow["events"])
        for event in narrow["events"]:
            self.assertTrue(_day(5) <= event["date"] <= _day(10), event)
        titles = {event["title"] for event in narrow["events"]}
        self.assertIn("Calendar task for Dana", titles)          # due in 10 days
        self.assertIn("Calendar milestone soon", titles)         # due in 5 days
        self.assertNotIn("Calendar task for Ben", titles)        # due in 12 days


class GatingTests(CalendarTestCase):
    def test_each_role_sees_only_the_registers_it_may_read(self):
        for role, kinds in EXPECTED_KINDS.items():
            payload = self.calendar(self.role_actor(role))
            self.assertEqual(payload["kinds"], kinds, role)
            self.assertLessEqual({event["kind"] for event in payload["events"]}, set(kinds), role)

    def test_the_auditor_sees_no_vendor_task_access_or_roadmap_dates(self):
        titles = set(self.by_title(self.role_actor("auditor")))
        self.assertIn("Calendar evidence soon expires", titles)
        self.assertIn("Calendar audit period begins", titles)
        for hidden in ("Review vendor Calendar Vendor Late", "Calendar task for Dana", "Calendar milestone soon"):
            self.assertNotIn(hidden, titles)
        self.assertFalse(any(title.startswith("Access for") for title in titles))

    def test_each_source_checks_its_own_permission(self):
        dana = self.actor("dana-reed")
        nothing = Actor(dana.user_id, dana.name, "custom_probe", self.org, permissions=frozenset())
        self.assertEqual(self.calendar(nothing), {"events": [], "kinds": []})

        admin_view = self.calendar(self.actor("venkatesh"))["events"]
        for kind, permission in SOURCE_PERMISSION.items():
            probe = Actor("venkatesh", "Probe", "custom_probe", self.org, permissions=frozenset({permission}))
            payload = self.calendar(probe)
            expected_kinds = [k for k in api.KINDS if SOURCE_PERMISSION[k] == permission]
            self.assertEqual(payload["kinds"], expected_kinds, permission)
            self.assertEqual(
                sorted(event["id"] for event in payload["events"]),
                sorted(event["id"] for event in admin_view if event["kind"] in expected_kinds),
                permission,
            )

    def test_every_signed_in_role_may_call_the_route(self):
        self.assertIn(("GET", "/api/v1/calendar"), AUTHENTICATED)
        self.assertIn(("GET", "/api/v1/calendar.ics"), AUTHENTICATED)
        for role in EXPECTED_KINDS:
            status, payload = self.call(self.role_actor(role), "/api/v1/calendar", self.range_query())
            self.assertEqual(status, 200, role)
            self.assertEqual(payload["kinds"], EXPECTED_KINDS[role], role)


class ReadOwnTests(CalendarTestCase):
    def test_read_own_sees_only_the_actors_own_tasks(self):
        tasks = self.of_kind(self.actor("dana-reed"), "task")
        titles = {event["title"] for event in tasks}
        self.assertIn("Calendar task for Dana", titles)
        self.assertNotIn("Calendar task for Ben", titles)
        self.assertTrue(all(event["owner_name"] == "Dana Reed" and event["href"] == "/my-tasks" for event in tasks))

        own = [task for task in people_api.list_tasks(self.store, self.actor("dana-reed"), self.org, "dana-reed")
               if task["status"] == "open" and _in_range(task["due_at"])]
        self.assertEqual(sorted(event["id"] for event in tasks), sorted("task:%s" % task["id"] for task in own))

    def test_read_own_alone_is_scoped_even_with_no_other_permission(self):
        probe = Actor("ben-aldridge", "Ben", "custom_probe", self.org, permissions=frozenset({"tasks:read_own"}))
        payload = self.calendar(probe)
        self.assertEqual(payload["kinds"], ["task"])
        self.assertEqual({event["owner_name"] for event in payload["events"]}, {"Ben Aldridge"})
        self.assertNotIn("Calendar done task", {event["title"] for event in payload["events"]})

    def test_full_task_read_sees_the_whole_org_and_links_others_to_personnel(self):
        events = self.of_kind(self.actor("venkatesh"), "task")
        tasks = {event["title"]: event for event in events}
        self.assertEqual(tasks["Calendar task for Ben"]["href"], "/personnel")
        self.assertEqual(tasks["Calendar task for Ben"]["owner_name"], "Ben Aldridge")
        self.assertIn("Calendar task for Dana", tasks)
        self.assertNotIn("Calendar done task", tasks, "a completed task has nothing left to fall due")
        every_open = [task for task in people_api.list_tasks(self.store, self.actor("venkatesh"), self.org)
                      if task["status"] == "open" and _in_range(task["due_at"])]
        self.assertEqual(sorted(event["id"] for event in events), sorted("task:%s" % task["id"] for task in every_open))
        self.assertTrue(all(event["href"] == ("/my-tasks" if task["user_id"] == "venkatesh" else "/personnel")
                            for event, task in zip(sorted(events, key=lambda e: int(e["id"].split(":")[1])),
                                                   sorted(every_open, key=lambda t: t["id"]))))


class DerivedStateTests(CalendarTestCase):
    def test_tasks_and_requests_are_overdue_exactly_when_the_register_says(self):
        admin = self.actor("venkatesh")
        tasks = {task["id"]: task for task in people_api.list_tasks(self.store, admin, self.org)}
        for event in self.of_kind(admin, "task"):
            task = tasks[int(event["id"].split(":")[1])]
            self.assertEqual(event["status"] == "overdue", task["is_overdue"], event["title"])
        self.assertEqual(self.by_title(admin)["Calendar late task for Dana"]["status"], "overdue")

        requests = self.of_kind(admin, "information_request")
        titles = {event["title"]: event for event in requests}
        self.assertEqual(titles["CAL-1 Calendar open request"]["status"], "upcoming")
        self.assertEqual(titles["CAL-1 Calendar open request"]["owner_name"], "Priya Raman")
        self.assertNotIn("CAL-2 Calendar accepted request", titles)

    def test_vulnerability_dates_are_the_registers_remediation_window(self):
        admin = self.actor("venkatesh")
        open_findings = [finding for finding in vuln_api.list_findings(self.store, admin, self.org, include_closed=False)
                         if _in_range(finding["sla_due_at"])]
        self.assertTrue(any(finding["is_breached"] for finding in open_findings), "the seed has a breached finding")
        events = {event["id"]: event for event in self.of_kind(admin, "vulnerability")}
        self.assertEqual(set(events), {"vulnerability:%s" % finding["id"] for finding in open_findings})
        for finding in open_findings:
            event = events["vulnerability:%s" % finding["id"]]
            self.assertEqual(event["date"], finding["sla_due_at"][:10])
            expected = {"breached": "overdue", "due_soon": "due_soon", "on_track": "upcoming"}[finding["sla_state"]]
            self.assertEqual(event["status"], expected, finding["identifier"])
        self.assertNotIn("CAL-VULN-FIXED", " ".join(event["title"] for event in events.values()))
        mine = next(event for event in events.values() if "CAL-VULN-OPEN" in event["title"])
        self.assertEqual(mine["status"], "due_soon")

    def test_documents_follow_the_documents_page(self):
        owner = self.actor("priya-raman")
        page = [row for row in document_api.list_documents(self.store, owner, self.org)
                if row["status"] in ("current", "expired") and _in_range(row["expires_at"])]
        events = {event["id"]: event for event in self.of_kind(owner, "document_expiry")}
        self.assertEqual(set(events), {"document_expiry:%s" % row["id"] for row in page})
        for row in page:
            event = events["document_expiry:%s" % row["id"]]
            expected = "overdue" if row["effective_status"] == "expired" else "due_soon" if row["is_expiring"] else "upcoming"
            self.assertEqual(event["status"], expected, row["title"])
        self.assertEqual(events["document_expiry:cal-doc-soon"]["status"], "due_soon")
        self.assertEqual(events["document_expiry:cal-doc-lapsed"]["status"], "overdue")
        self.assertEqual(events["document_expiry:cal-doc-later"]["status"], "upcoming")
        self.assertEqual(events["document_expiry:cal-doc-soon"]["owner_name"], "Security Team")
        self.assertNotIn("document_expiry:cal-doc-draft", events)
        self.assertNotIn("document_expiry:cal-doc-archived", events)

    def test_vendor_reviews_follow_the_vendors_page(self):
        owner = self.actor("priya-raman")
        page = {row["id"]: row for row in vendor_api.list_vendors(self.store, owner, self.org) if _in_range(row["next_review_at"])}
        events = {event["id"]: event for event in self.of_kind(owner, "vendor_review")}
        self.assertEqual(set(events), {"vendor_review:%s" % vendor_id for vendor_id in page})
        for vendor_id, row in page.items():
            self.assertEqual(events["vendor_review:%s" % vendor_id]["status"] == "overdue", row["review_overdue"], row["name"])
        self.assertEqual(events["vendor_review:cal-vendor-late"]["status"], "overdue")
        self.assertEqual(events["vendor_review:cal-vendor-later"]["status"], "upcoming")
        self.assertEqual(events["vendor_review:cal-vendor-late"]["owner_name"], "Priya Raman")
        self.assertNotIn("vendor_review:cal-vendor-gone", events, "a terminated vendor has no review ahead")

    def test_access_grants_follow_the_access_requests_page(self):
        admin = self.actor("venkatesh")
        page = {row["id"]: row for row in access_api.list_requests(self.store, admin, self.org)
                if row["status"] == "approved" and _in_range(row["expires_at"])}
        events = {event["id"]: event for event in self.of_kind(admin, "access_expiry")}
        self.assertEqual(set(events), {"access_expiry:%s" % request_id for request_id in page})
        for request_id, row in page.items():
            expected = "past" if row["effective_status"] == "expired" else "due_soon" if row["is_expiring"] else "upcoming"
            self.assertEqual(events["access_expiry:%s" % request_id]["status"], expected, row["requester_name"])
        by_requester = {event["title"]: event for event in events.values()}
        self.assertEqual(by_requester["Access for Calendar Soon Co ends (SOC 2 report)"]["status"], "due_soon")
        self.assertEqual(by_requester["Access for Calendar Lapsed Co ends (SOC 2 report)"]["status"], "past")
        self.assertEqual(by_requester["Access for Calendar Later Co ends (SOC 2 report)"]["status"], "upcoming")
        self.assertNotIn("Access for Calendar Revoked Co ends (SOC 2 report)", by_requester)
        self.assertTrue(all(event["owner_name"] is None for event in events.values()))

    def test_milestones_follow_the_roadmap(self):
        admin = self.actor("venkatesh")
        page = {row["id"]: row for row in roadmap_api.list_milestones(self.store, admin, self.org)
                if row["status"] != "complete" and _in_range(row["due_date"])}
        events = {event["id"]: event for event in self.of_kind(admin, "milestone")}
        self.assertEqual(set(events), {"milestone:%s" % milestone_id for milestone_id in page})
        for milestone_id, row in page.items():
            if row["schedule_state"] in ("overdue", "due_soon"):
                self.assertEqual(events["milestone:%s" % milestone_id]["status"], row["schedule_state"], row["title"])
        titles = {event["title"]: event["status"] for event in events.values()}
        self.assertEqual(titles["Calendar milestone soon"], "due_soon")
        self.assertEqual(titles["Calendar milestone later"], "upcoming")
        self.assertEqual(titles["Calendar milestone late"], "overdue")
        self.assertNotIn("Calendar milestone done", titles)

    def test_audit_periods_and_policy_reviews(self):
        admin = self.actor("venkatesh")
        titles = self.by_title(admin)
        begins, ends = titles["Calendar audit period begins"], titles["Calendar audit period ends"]
        self.assertEqual((begins["date"], begins["status"]), (_day(-10), "past"))
        self.assertEqual((ends["date"], ends["status"]), (_day(80), "upcoming"))
        self.assertEqual(begins["owner_name"], "Alex Kennedy")
        self.assertNotEqual(begins["id"], ends["id"])

        self.assertEqual(titles["Review Calendar Published Policy"]["status"], "upcoming")
        # The Policies page calls `needs_review` "Review due" even ahead of the date.
        self.assertEqual(titles["Review Calendar Due Policy"]["status"], "overdue")
        self.assertNotIn("Review Calendar Archived Policy", titles)


class ShapeTests(CalendarTestCase):
    def test_events_are_sorted_well_formed_and_link_in_app(self):
        status, payload = self.call(self.actor("venkatesh"), "/api/v1/calendar", self.range_query())
        self.assertEqual(status, 200)
        self.assertEqual(set(payload), {"events", "kinds"})
        events = payload["events"]
        self.assertGreater(len(events), 20)
        self.assertEqual([event["date"] for event in events], sorted(event["date"] for event in events))
        self.assertEqual(len({event["id"] for event in events}), len(events))
        for event in events:
            self.assertEqual(set(event), {"id", "kind", "title", "date", "href", "status", "owner_name"})
            self.assertIn(event["kind"], api.KINDS)
            self.assertIn(event["status"], api.STATUSES)
            self.assertRegex(event["date"], r"^\d{4}-\d{2}-\d{2}$")
            self.assertTrue(START.isoformat() <= event["date"] <= END.isoformat())
            self.assertRegex(event["href"], r"^/(?!/)[A-Za-z0-9/_-]*$")
            self.assertNotIn(EM_DASH, event["title"])
        self.assertEqual(payload, self.calendar(self.actor("venkatesh")))

    def test_every_kind_has_a_label_and_a_source(self):
        self.assertEqual(set(api.KIND_LABELS), set(api.KINDS))
        self.assertEqual(set(SOURCE_PERMISSION), set(api.KINDS))


class RegisterEventTests(CalendarTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.reg_org, cls.reg_admin = make_register_org(cls.owner_store, "Calendar Registers")

    def events_of(self, actor, kind):
        found = api.events(self.store, actor, self.reg_org, TODAY - timedelta(days=200), TODAY + timedelta(days=200))
        return [event for event in found["events"] if event["kind"] == kind]

    def test_open_high_and_critical_incidents_are_placed_on_their_limit(self):
        events = self.events_of(self.store.actor_from_user_id(self.reg_org, self.reg_admin), "incident")
        self.assertEqual(sorted(e["title"][:6] for e in events), ["INC-00", "INC-00"])
        self.assertEqual({e["status"] for e in events}, {"overdue"})
        self.assertTrue(all(e["href"] == "/incidents" for e in events))

    def test_exercises_reviews_and_program_dates(self):
        admin = self.store.actor_from_user_id(self.reg_org, self.reg_admin)
        exercises = {e["title"]: e["status"] for e in self.events_of(admin, "continuity_exercise")}
        self.assertEqual(exercises, {
            "Reg exercise late": "overdue", "Reg exercise soon": "upcoming", "Reg exercise far": "upcoming",
        })
        reviews = {e["title"].split(" due")[0]: e["status"] for e in self.events_of(admin, "access_review")}
        self.assertEqual(reviews, {"Reg review late": "overdue", "Reg review far": "upcoming"})
        program = self.events_of(admin, "soc2_program")
        self.assertEqual([(e["title"], e["status"], e["href"]) for e in program],
                         [("SOC 2 observation period ends", "upcoming", "/soc2")])

    def test_each_new_source_needs_its_own_read_permission(self):
        for permission, kind in (("incidents:read", "incident"), ("continuity:read", "continuity_exercise"),
                                 ("access_reviews:read", "access_review"), ("soc2:read", "soc2_program")):
            allowed = Actor(self.reg_admin, "Probe", "custom_probe", self.reg_org, permissions=frozenset({permission}))
            others = Actor(self.reg_admin, "Probe", "custom_probe", self.reg_org, permissions=frozenset({"policies:read"}))
            self.assertTrue(self.events_of(allowed, kind), kind)
            self.assertEqual(self.events_of(others, kind), [], kind)


class OrgIsolationTests(CalendarTestCase):
    def test_another_orgs_records_never_appear(self):
        admin_b = self.actor("cal-b-admin", self.other)
        payload = self.calendar(admin_b, org=self.other)
        self.assertEqual([event["title"] for event in payload["events"]], ["Org B calendar task"])
        status, routed = self.call(admin_b, "/api/v1/calendar", self.range_query())
        self.assertEqual(status, 200)
        self.assertEqual([event["title"] for event in routed["events"]], ["Org B calendar task"])
        for role in EXPECTED_KINDS:
            titles = {event["title"] for event in self.calendar(self.role_actor(role))["events"]}
            self.assertNotIn("Org B calendar task", titles, role)

    def test_row_level_security_hides_the_other_org_even_when_asked_for_it(self):
        # The route always passes the actor's own org; this proves the database
        # itself refuses a mismatched read rather than trusting that call site.
        admin_a = self.actor("venkatesh")
        with self.store.read(org_id=self.org) as connection:
            leaked = connection.execute(
                "SELECT COUNT(*) AS n FROM security_tasks WHERE org_id = %s", (self.other,)
            ).fetchone()["n"]
        self.assertEqual(leaked, 0)
        self.assertNotIn("Org B calendar task", {event["title"] for event in self.calendar(admin_a)["events"]})


class IcsTests(CalendarTestCase):
    def download(self, actor, start=START, end=END):
        status, response = self.call(actor, "/api/v1/calendar.ics", self.range_query(start, end))
        self.assertEqual(status, 200)
        self.assertIsInstance(response, FileResponse)
        return response

    def unfold(self, body):
        return body.replace("\r\n ", "").split("\r\n")

    def test_the_download_is_a_valid_all_day_icalendar_file(self):
        admin = self.actor("venkatesh")
        response = self.download(admin)
        self.assertEqual(response.content_type, "text/calendar; charset=utf-8")
        self.assertEqual(response.filename, "vestra-calendar-%s-to-%s.ics" % (START.isoformat(), END.isoformat()))
        self.assertIn("attachment;", response.content_disposition())

        body = response.body.decode("utf-8")
        self.assertTrue(body.startswith("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"))
        self.assertTrue(body.endswith("END:VCALENDAR\r\n"))
        self.assertNotIn("\n", body.replace("\r\n", ""), "every line ends in CRLF")
        for line in response.body.split(b"\r\n"):
            self.assertLessEqual(len(line), 75, line)

        events = self.calendar(admin)["events"]
        lines = self.unfold(body)
        self.assertEqual(lines.count("BEGIN:VEVENT"), len(events))
        uids = [line for line in lines if line.startswith("UID:")]
        self.assertEqual(len(set(uids)), len(events))

        milestone = next(event for event in events if event["title"] == "Calendar milestone soon")
        start_day = milestone["date"].replace("-", "")
        end_day = (datetime.strptime(milestone["date"], "%Y-%m-%d") + timedelta(days=1)).strftime("%Y%m%d")
        index = lines.index("SUMMARY:Calendar milestone soon")
        block = lines[index - 4: index + 3]
        self.assertIn("DTSTART;VALUE=DATE:%s" % start_day, block)
        self.assertIn("DTEND;VALUE=DATE:%s" % end_day, block)
        self.assertIn("DESCRIPTION:Roadmap milestone. Due soon. In Vestra: /roadmap.", block)

    def test_text_is_escaped_and_long_lines_fold(self):
        body = self.download(self.actor("dana-reed")).body.decode("utf-8")
        self.assertIn("SUMMARY:Rotate keys\\, then\\; check \\\\ backups", self.unfold(body))

        long_title = "Calendar " + "é" * 80
        folded = api.to_ics([{
            "id": "task:1", "kind": "task", "title": long_title, "date": "2026-10-12",
            "href": "/my-tasks", "status": "upcoming", "owner_name": None,
        }], self.org)
        self.assertIn(b"\r\n ", folded)
        for line in folded.split(b"\r\n"):
            self.assertLessEqual(len(line), 75)
            line.decode("utf-8")  # never split inside a character
        self.assertIn("SUMMARY:" + long_title, self.unfold(folded.decode("utf-8")))

    def test_the_download_is_gated_like_the_calendar(self):
        employee = self.actor("dana-reed")
        body = self.download(employee).body.decode("utf-8")
        summaries = [line[len("SUMMARY:"):] for line in self.unfold(body) if line.startswith("SUMMARY:")]
        expected = [re.sub(r"([,;\\])", r"\\\1", event["title"]) for event in self.calendar(employee)["events"]]
        self.assertEqual(summaries, expected)
        self.assertNotIn("Calendar task for Ben", body)
        self.assertNotIn("Calendar Vendor", body)


if __name__ == "__main__":
    unittest.main()
