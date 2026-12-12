"""System description (src/appstore/system_description.py, migration 0037): sections,
segregation of duties, registers, derived DC8, export, permissions, and isolation."""

import datetime
import unittest

import psycopg

from src.api.router import FileResponse, Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import system_description as sd
from src.appstore import vendors as vendor_api
from src.appstore.admin import bootstrap_admin
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

PASSWORD = "system-description-test-password"


class SystemDescriptionTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.store = AppStore(test_dsn())
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Sysdesc A') RETURNING id").fetchone()["id"])
            cls.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Sysdesc B') RETURNING id").fetchone()["id"])
            connection.commit()
        admin_a = bootstrap_admin(cls.store, "Sysdesc Admin A", "sysdesc-admin-a@example.test", PASSWORD, org_id=cls.org_a)
        admin_b = bootstrap_admin(cls.store, "Sysdesc Admin B", "sysdesc-admin-b@example.test", PASSWORD, org_id=cls.org_b)
        cls.admin = cls.store.actor_from_user_id(cls.org_a, admin_a["id"])
        cls.admin_b = cls.store.actor_from_user_id(cls.org_b, admin_b["id"])
        cls.people = {}
        for role in ("employee", "auditor", "owner", "approver"):
            user = admin_api.create_user(cls.store, cls.admin, cls.org_a, {
                "name": "Sysdesc %s" % role.title(), "email": "sysdesc-%s@example.test" % role, "role": role,
            })
            cls.people[role] = cls.store.actor_from_user_id(cls.org_a, user["id"])
        cls.router = build_router()
        cls.vendors = 0

    def call(self, method, path, actor, body=None):
        handler, params = self.router.resolve(method, path)
        request = Request(method, path, params, {}, body or {}, actor, self.store, {"registered": [], "config": {}})
        return handler(request)

    def vendor(self, actor=None, org=None):
        type(self).vendors += 1
        return vendor_api.create_vendor(
            self.store, actor or self.admin, org or self.org_a, {"name": "Sysdesc Vendor %d" % type(self).vendors, "criticality": "low"},
        )["id"]


class SectionTests(SystemDescriptionTestCase):
    def test_nine_sections_with_original_titles(self):
        data = sd.get_description(self.store, self.admin, self.org_a)
        self.assertEqual([s["id"] for s in data["sections"]], ["DC%d" % n for n in range(1, 10)])
        self.assertTrue(all(s["title"] and "." not in s["title"][-1:] for s in data["sections"]))
        self.assertEqual(data["dc4"], {"incidents": [], "total": 0, "source": "none"})
        self.assertEqual(data["dc8"]["out_of_scope_categories"], [])

    def test_lifecycle_and_segregation_of_duties(self):
        author, approver = self.people["owner"], self.people["approver"]
        sd.save_section(self.store, author, self.org_a, "DC1", "We host an invoicing service.")
        sd.submit_section(self.store, author, self.org_a, "DC1")
        with self.assertRaises(PermissionError_):  # owner has no approve permission
            sd.approve_section(self.store, author, self.org_a, "DC1")
        approved = sd.approve_section(self.store, approver, self.org_a, "DC1")
        self.assertEqual(approved["status"], "approved")
        # The approver edits: back to draft, and as last editor cannot approve their own text.
        edited = sd.save_section(self.store, approver, self.org_a, "DC1", "Changed text.")
        self.assertEqual(edited["status"], "draft")
        sd.submit_section(self.store, approver, self.org_a, "DC1")
        with self.assertRaises(PermissionError_) as raised:
            sd.approve_section(self.store, approver, self.org_a, "DC1")
        self.assertEqual(raised.exception.detail["last_edited_by"], approver.user_id)
        self.assertFalse(sd.get_section(self.store, approver, self.org_a, "DC1")["can"]["approve"]["allowed"])
        self.assertEqual(sd.approve_section(self.store, self.admin, self.org_a, "DC1")["status"], "approved")

    def test_segregation_cannot_be_laundered_by_a_second_editor(self):
        approver, writer = self.people["approver"], self.people["owner"]
        sd.save_section(self.store, approver, self.org_a, "DC6", "Approver wrote this.")
        # A second person adds a CUEC, becoming the last editor of the section.
        sd.create_cuec(self.store, writer, self.org_a, {"description": "Launder CUEC."})
        sd.submit_section(self.store, writer, self.org_a, "DC6")
        section = sd.get_section(self.store, approver, self.org_a, "DC6")
        self.assertEqual(section["last_edited_by_user_id"], writer.user_id)
        self.assertFalse(section["can"]["approve"]["allowed"])
        with self.assertRaises(PermissionError_):
            sd.approve_section(self.store, approver, self.org_a, "DC6")
        self.assertEqual(sd.approve_section(self.store, self.admin, self.org_a, "DC6")["status"], "approved")
        # After approval the editor set starts over.
        sd.save_section(self.store, writer, self.org_a, "DC6", "Writer rewrites.")
        sd.submit_section(self.store, writer, self.org_a, "DC6")
        self.assertEqual(sd.approve_section(self.store, approver, self.org_a, "DC6")["status"], "approved")

    def test_validation(self):
        with self.assertRaises(NotFoundError):
            sd.save_section(self.store, self.admin, self.org_a, "DC10", "x")
        with self.assertRaises(ValidationError):
            sd.save_section(self.store, self.admin, self.org_a, "DC2", "x" * 20001)
        with self.assertRaises(ConflictError):
            sd.submit_section(self.store, self.admin_b, self.org_b, "DC3")
        with self.assertRaises(ConflictError):
            sd.approve_section(self.store, self.people["approver"], self.org_a, "DC3")  # never submitted

    def test_permissions_on_routes(self):
        base = "/api/v1/soc2/system-description"
        self.assertEqual(self.call("GET", base, self.people["auditor"])[0], 200)
        with self.assertRaises(PermissionError_):
            self.call("PUT", base + "/sections/DC1", self.people["auditor"], {"content": "x"})
        with self.assertRaises(PermissionError_):
            self.call("GET", base, self.people["employee"])


class RegisterTests(SystemDescriptionTestCase):
    def test_cuec_crud_and_validation(self):
        cuec = sd.create_cuec(self.store, self.people["owner"], self.org_a, {"description": "Customers protect keys.", "criteria": ["CC6.1"]})
        self.assertTrue(cuec["code"].startswith("CUEC-"))
        with self.assertRaises(ValidationError):
            sd.create_cuec(self.store, self.admin, self.org_a, {"description": "x", "criteria": ["ZZ9.9"]})
        with self.assertRaises(ValidationError):
            sd.create_cuec(self.store, self.admin, self.org_a, {"description": ""})
        updated = sd.update_cuec(self.store, self.admin, self.org_a, cuec["id"], {"description": "Changed."})
        self.assertEqual(updated["description"], "Changed.")
        self.assertEqual(sd.archive_cuec(self.store, self.admin, self.org_a, cuec["id"])["status"], "archived")
        with self.assertRaises(NotFoundError):
            sd.get_cuec(self.store, self.admin_b, self.org_b, cuec["id"])

    def test_register_change_returns_section_to_draft(self):
        sd.save_section(self.store, self.people["owner"], self.org_a, "DC6", "CUEC text.")
        sd.submit_section(self.store, self.people["owner"], self.org_a, "DC6")
        sd.create_cuec(self.store, self.admin, self.org_a, {"description": "New CUEC."})
        self.assertEqual(sd.get_section(self.store, self.admin, self.org_a, "DC6")["status"], "draft")

    def test_subservice_orgs_and_csocs(self):
        vendor_id = self.vendor()
        sub = sd.create_subservice_org(self.store, self.admin, self.org_a, {
            "vendor_id": vendor_id, "services_provided": "Hosting", "method": "carve_out", "criteria": ["CC6.4"],
        })
        self.assertEqual(sub["method"], "carve_out")
        self.assertIn("vendor_name", sub)
        with self.assertRaises(ConflictError):
            sd.create_subservice_org(self.store, self.admin, self.org_a, {"vendor_id": vendor_id, "services_provided": "Again"})
        with self.assertRaises(ValidationError):
            sd.create_subservice_org(self.store, self.admin, self.org_a, {"vendor_id": self.vendor(), "services_provided": "x", "method": "bogus"})
        # A vendor of another org cannot be linked.
        with self.assertRaises((NotFoundError, ValidationError)):
            sd.create_subservice_org(self.store, self.admin, self.org_a, {"vendor_id": self.vendor(self.admin_b, self.org_b), "services_provided": "x"})
        withcsoc = sd.add_csoc(self.store, self.admin, self.org_a, sub["id"], {"description": "Physical access is restricted.", "criteria": ["CC6.4"]})
        self.assertEqual(len(withcsoc["csocs"]), 1)
        after = sd.remove_csoc(self.store, self.admin, self.org_a, sub["id"], withcsoc["csocs"][0]["id"])
        self.assertEqual(after["csocs"], [])

    def test_changes_log(self):
        change = sd.create_change(self.store, self.admin, self.org_a, {"changed_on": "2026-03-01", "title": "Moved clusters", "criteria": ["CC8.1"]})
        self.assertEqual(change["changed_on"], "2026-03-01")
        for bad in ({"changed_on": "03/01/2026", "title": "x"}, {"changed_on": "2026-03-01", "title": ""}):
            with self.assertRaises(ValidationError):
                sd.create_change(self.store, self.admin, self.org_a, bad)
        sd.delete_change(self.store, self.admin, self.org_a, change["id"])
        with self.assertRaises(NotFoundError):
            sd.get_change(self.store, self.admin, self.org_a, change["id"])


class DerivedAndExportTests(SystemDescriptionTestCase):
    def test_dc8_hook_defaults_to_none_and_marks_categories(self):
        with self.store.read(org_id=self.org_a) as connection:
            default = sd._dc8(connection, self.org_a)
            hooked = sd._dc8(connection, self.org_a, ["availability"])
        self.assertEqual(default["out_of_scope_categories"], [])
        self.assertEqual(hooked["out_of_scope_categories"], ["availability"])

    def test_dc8_hook_lists_criteria_and_not_applicable_controls(self):
        framework = "soc2::%s" % self.org_a
        with self.store.read(org_id=self.org_a) as connection:
            connection.execute(
                "INSERT INTO frameworks (id, org_id, name, created_at, updated_at) VALUES (%s, %s, 'SOC 2', 'n', 'n') "
                "ON CONFLICT DO NOTHING", (framework, self.org_a),
            )
            for code, status, note in (("A1.1", "not_started", ""), ("CC1.1", "not_applicable", "Handled by the parent company")):
                connection.execute(
                    "INSERT INTO controls (id, org_id, framework_id, code, title, implementation_status, exception_note, "
                    "created_at, updated_at) VALUES (%s, %s, %s, %s, 'T', %s, %s, 'n', 'n') ON CONFLICT DO NOTHING",
                    ("%s-%s" % (framework, code), self.org_a, framework, code, status, note),
                )
            connection.commit()
            plain = {c["id"]: c["reason"] for c in sd._dc8(connection, self.org_a)["criteria"]}
            hooked = {c["id"]: c["reason"] for c in sd._dc8(connection, self.org_a, ["availability"])["criteria"]}
        self.assertEqual(list(plain), ["CC1.1"])
        self.assertEqual(plain["CC1.1"], "Handled by the parent company")
        self.assertEqual(sorted(hooked), ["A1.1", "CC1.1"])
        self.assertIn("availability", hooked["A1.1"])

    def test_dc4_hook(self):
        data = sd.get_description(self.store, self.admin, self.org_a, significant_incidents=[
            {"title": "Outage", "occurred_on": "2026-02-01", "summary": "Two hours down."},
        ])
        self.assertEqual(data["dc4"]["source"], "incident_register")
        self.assertEqual(data["dc4"]["incidents"][0]["title"], "Outage")

    def test_routes_supply_incidents_and_scope_from_the_program(self):
        from src.appstore import soc2_program
        with self.store.read(org_id=None) as connection:
            org = str(connection.execute("INSERT INTO org (name) VALUES ('Sysdesc C') RETURNING id").fetchone()["id"])
            connection.commit()
        user = bootstrap_admin(self.store, "Sysdesc Admin C", "sysdesc-admin-c@example.test", PASSWORD, org_id=org)
        admin = self.store.actor_from_user_id(org, user["id"])
        #  No program: nothing is supplied.
        _, body = self.call("GET", "/api/v1/soc2/system-description", admin)
        self.assertEqual((body["dc4"]["source"], body["dc8"]["out_of_scope_categories"]), ("none", []))
        soc2_program.upsert_program(self.store, admin, org, {
            "report_type": "type_2", "period_start": "2026-01-01", "period_end": "2026-07-01",
            "categories": ["security", "availability"],
        }, today=datetime.date(2026, 3, 1))
        with self.store.read(org_id=org) as connection:
            for seq, detected, significant in ((1, "2026-02-03T10:00:00Z", 1), (2, "2025-12-03T10:00:00Z", 1),
                                               (3, "2026-03-03T10:00:00Z", 0)):
                connection.execute(
                    "INSERT INTO incidents (org_id, seq, title, status, detected_at, reported_at, reported_by, significant, "
                    "customer_impact, created_at, updated_at) VALUES (%s, %s, %s, 'reported', %s, %s, %s, %s, "
                    "'Customers could not sign in', 'n', 'n')",
                    (org, seq, "Incident %d" % seq, detected, detected, user["id"], significant),
                )
            connection.commit()
        _, body = self.call("GET", "/api/v1/soc2/system-description", admin)
        self.assertEqual(body["dc4"]["source"], "incident_register")
        self.assertEqual(
            [(i["title"], i["occurred_on"], i["summary"]) for i in body["dc4"]["incidents"]],
            [("INC-0001: Incident 1", "2026-02-03", "Customers could not sign in")],
        )
        self.assertEqual(
            body["dc8"]["out_of_scope_categories"], ["confidentiality", "privacy", "processing_integrity"],
        )
        _, export = self.call("GET", "/api/v1/soc2/system-description/export", admin)
        self.assertIn("INC-0001: Incident 1", export.body.decode("utf-8"))
        # A viewer who can read the description but not incidents sees a count, never titles or impact.
        from src.appstore.permissions import permissions_for_role
        from src.appstore.store import Actor
        limited = Actor(None, "Limited", "auditor", org, permissions_for_role("auditor") - {"incidents:read"})
        _, hidden = self.call("GET", "/api/v1/soc2/system-description", limited)
        self.assertEqual(len(hidden["dc4"]["incidents"]), 1)
        self.assertIn("1 significant incident", hidden["dc4"]["incidents"][0]["title"])
        self.assertNotIn("Incident 1", repr(hidden["dc4"]))
        self.assertNotIn("could not sign in", repr(hidden["dc4"]))
        _, hidden_export = self.call("GET", "/api/v1/soc2/system-description/export", limited)
        self.assertNotIn("Incident 1", hidden_export.body.decode("utf-8"))

    def test_export_has_all_nine_sections(self):
        sd.save_section(self.store, self.admin, self.org_a, "DC2", "Commitments | with pipe.")
        status, response = self.call("GET", "/api/v1/soc2/system-description/export", self.people["auditor"])
        self.assertEqual(status, 200)
        self.assertIsInstance(response, FileResponse)
        text = response.body.decode("utf-8")
        for number in range(1, 10):
            self.assertIn("## DC%d. " % number, text)
        self.assertNotIn("—", text)
        self.assertIn("Draft", text)
        with self.assertRaises(PermissionError_):
            self.call("GET", "/api/v1/soc2/system-description/export", self.people["employee"])


class HardeningTests(SystemDescriptionTestCase):
    def test_dc8_reason_and_dc4_summary_fit_client_limits(self):
        class Rows:
            def execute(self, *args):
                return self

            def fetchall(self):
                return [{"code": "CC1.1", "title": "T" * 900, "exception_note": "n" * 3000, "implementation_status": "not_applicable"}]

        reason = sd._dc8(Rows(), self.org_a)["criteria"][0]
        self.assertLessEqual(len(reason["reason"]), 1000)
        self.assertLessEqual(len(reason["title"]), 400)
        self.assertEqual(sd._fit("x" * 5000, 1000)[-1], "\u2026")
        self.assertEqual(len(sd._fit("x" * 5000, 1000)), 1000)
        incidents = [{"title": "t" * 900, "occurred_on": "2026-01-01", "summary": "s" * 9000} for _ in range(250)]
        dc4 = sd._dc4(incidents)
        self.assertEqual(len(dc4["incidents"]), 200)
        self.assertEqual(dc4["total"], 250)
        self.assertLessEqual(len(dc4["incidents"][0]["summary"]), 2000)
        self.assertLessEqual(len(dc4["incidents"][0]["title"]), 300)

    def test_dc5_excludes_out_of_scope_categories(self):
        with self.store.read(org_id=self.org_a) as connection:
            everything = sd._dc5(connection, self.org_a)
            without = sd._dc5(connection, self.org_a, ["availability", "privacy"])
        self.assertLessEqual(without["criteria_total"], everything["criteria_total"])
        self.assertEqual(without["criteria_total"] + without["out_of_scope"], everything["criteria_total"])

    def test_type_1_window_is_bounded_by_as_of_date(self):
        from src.api.features.system_description import _window

        self.assertEqual(
            _window({"report_type": "type_1", "as_of_date": "2026-06-30"}), ("2025-06-30", "2026-06-30"),
        )
        self.assertEqual(
            _window({"report_type": "type_2", "period_start": "2026-01-01", "period_end": "2026-06-30"}),
            ("2026-01-01", "2026-06-30"),
        )

    def test_markdown_neutralises_headings_html_and_escapes(self):
        sd.save_section(self.store, self.admin, self.org_a, "DC1", "# Injected heading\n<script>x</script>\nok")
        sd.create_cuec(self.store, self.admin, self.org_a, {"description": "a\\|b <b>bold</b>"})
        _, data = sd.export_markdown(self.store, self.admin, self.org_a)
        text = data.decode("utf-8")
        self.assertNotIn("\n# Injected heading", text)
        self.assertIn("\\# Injected heading", text)
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script>", text)
        self.assertIn("a\\\\\\|b &lt;b>bold", text)
        self.assertEqual(sd._heading_text("a [b] `c`"), "a \\[b\\] \\`c\\`")

    def test_deleting_a_change_archives_it(self):
        change = sd.create_change(self.store, self.admin, self.org_a, {"changed_on": "2026-03-02", "title": "Archive me"})
        sd.delete_change(self.store, self.admin, self.org_a, change["id"])
        self.assertNotIn(change["id"], [c["id"] for c in sd.list_changes(self.store, self.admin, self.org_a)])
        with self.store.read(org_id=self.org_a) as connection:
            row = connection.execute("SELECT archived_at FROM soc2_system_changes WHERE id = %s", (change["id"],)).fetchone()
        self.assertIsNotNone(row["archived_at"])


class IsolationTests(SystemDescriptionTestCase):
    def test_other_org_sees_nothing(self):
        sd.save_section(self.store, self.admin, self.org_a, "DC5", "Org A text.")
        sd.create_cuec(self.store, self.admin, self.org_a, {"description": "Org A only."})
        self.assertEqual(sd.list_cuecs(self.store, self.admin_b, self.org_b), [])
        self.assertEqual(sd.get_section(self.store, self.admin_b, self.org_b, "DC5")["content"], "")

    def test_row_level_security_as_the_app_role(self):
        sd.save_section(self.store, self.admin, self.org_a, "DC5", "Org A text.")
        app_store = AppStore(test_app_dsn())
        for table in ("system_description_sections", "soc2_cuecs", "soc2_subservice_orgs", "soc2_csocs", "soc2_system_changes"):
            with app_store.read(org_id=self.org_b) as connection:
                n = connection.execute("SELECT COUNT(*) AS n FROM %s WHERE org_id = %%s" % table, (self.org_a,)).fetchone()["n"]
                self.assertEqual(n, 0, table)
        with app_store.read(org_id=self.org_b) as connection:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "INSERT INTO system_description_sections (org_id, section_id, created_at, updated_at) VALUES (%s, 'DC9', 'n', 'n')",
                    (self.org_a,),
                )


if __name__ == "__main__":
    unittest.main()


class SeedTests(unittest.TestCase):
    def test_sample_seed_is_labeled_idempotent_and_purged(self):
        from src.appstore import seed as seeder
        from src.appstore import seed_system_description as seed_sd

        dsn = test_dsn()
        migrated_database(dsn)
        store = AppStore(dsn)
        store.migrate()
        with store.read(org_id=None) as connection:
            org = str(connection.execute("INSERT INTO org (name) VALUES ('Sysdesc seed') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(store, org_id=org)
        again = seed_sd.seed(store, org)
        self.assertEqual(sum(again.values()), 0)
        actor = store.actor_from_user_id(org, "alex-kennedy")
        data = sd.get_description(store, actor, org)
        statuses = {s["id"]: s["status"] for s in data["sections"]}
        self.assertEqual(statuses["DC1"], "approved")
        self.assertEqual(statuses["DC3"], "in_review")
        self.assertTrue(all(s["origin"] == "sample" for s in data["sections"] if s["content"]))
        subs = sd.list_subservice_orgs(store, actor, org)
        self.assertEqual(len(subs), 2)
        self.assertTrue(all(item["origin"] == "sample" for item in subs))
        seeder.purge_samples(store, org_id=org)
        self.assertEqual(sd.list_cuecs(store, actor, org), [])
