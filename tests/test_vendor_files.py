"""Vendor documents (src/appstore/vendor_files.py, migration 0031): storage,
validity, assurance, permissions, audit, notifications, and isolation.

Every test writes into its own temporary `files_dir`, never into `data/`.
"""

import base64
import hashlib
import json
import tempfile
import unittest
from datetime import date, timedelta
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import psycopg

from src.api.router import FileResponse, Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import notifications as notification_api
from src.appstore import vendor_files
from src.appstore import vendors as vendor_api
from src.appstore.admin import bootstrap_admin
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.file_store import LocalFileStore
from src.appstore.store import AppStore
from src.dashboard.app import DashboardHandler
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

PASSWORD = "vendor-files-test-password"
PDF = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 32
UPLOAD = "/api/v1/vendors/%s/files"
ONE = "/api/v1/vendors/%s/files/%d"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def pdf(tag: str) -> bytes:
    """A distinct valid PDF per call site, since one vendor refuses the same bytes twice."""
    return PDF + ("%% %s\n" % tag).encode("utf-8")


def in_days(days: int) -> str:
    return (vendor_files.today() + timedelta(days=days)).isoformat()


class VendorFilesTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.store = AppStore(test_dsn())
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Vendor files A') RETURNING id").fetchone()["id"])
            cls.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Vendor files B') RETURNING id").fetchone()["id"])
            connection.commit()
        admin_a = bootstrap_admin(cls.store, "Vendor Admin A", "vendor-admin-a@example.test", PASSWORD, org_id=cls.org_a)
        admin_b = bootstrap_admin(cls.store, "Vendor Admin B", "vendor-admin-b@example.test", PASSWORD, org_id=cls.org_b)
        cls.admin = cls.store.actor_from_user_id(cls.org_a, admin_a["id"])
        cls.admin_b = cls.store.actor_from_user_id(cls.org_b, admin_b["id"])
        cls.people = {}
        for role in ("employee", "auditor", "owner", "approver"):
            user = admin_api.create_user(cls.store, cls.admin, cls.org_a, {
                "name": "Vendor %s" % role.title(), "email": "vendor-%s@example.test" % role, "role": role,
            })
            admin_api.set_password(cls.store, cls.admin, cls.org_a, user["id"], PASSWORD)
            cls.people[role] = cls.store.actor_from_user_id(cls.org_a, user["id"])
        cls.router = build_router()
        cls.names = 0

    def setUp(self):
        self.base = tempfile.TemporaryDirectory()
        self.addCleanup(self.base.cleanup)
        self.files_dir = Path(self.base.name) / "files"
        self.config = {"sso": {}, "storage": {"files_dir": str(self.files_dir)}}
        self.files = LocalFileStore(self.files_dir)

    # ------------------------------------------------------------ helpers

    def call(self, method, path, actor, body=None):
        handler, params = self.router.resolve(method, path)
        request = Request(method, path, params, {}, body or {}, actor, self.store,
                          {"registered": [], "config": self.config})
        return handler(request)

    def vendor(self, name=None, actor=None, org=None, **extra):
        type(self).names += 1
        payload = {"name": name or "Vendor %d" % type(self).names, "criticality": "low", **extra}
        return vendor_api.create_vendor(self.store, actor or self.admin, org or self.org_a, payload)["id"]

    def upload(self, vendor_id, data=None, kind="contract", valid_until=None, title="", actor=None,
               content_type="application/pdf", filename="document.pdf"):
        body = {"kind": kind, "title": title, "filename": filename, "content_type": content_type,
                "data_base64": b64(data if data is not None else pdf("%s-%s" % (vendor_id, kind)))}
        if valid_until is not None:
            body["valid_until"] = valid_until
        return self.call("POST", UPLOAD % vendor_id, actor or self.admin, body)

    def audit_rows(self, vendor_id):
        with self.store.read(org_id=self.org_a) as connection:
            return connection.execute(
                "SELECT action, summary, detail FROM audit_events WHERE entity_type = 'vendor' AND entity_id = %s "
                "ORDER BY id", (vendor_id,),
            ).fetchall()

    def stored_paths(self):
        return sorted(str(path.relative_to(self.base.name)) for path in Path(self.base.name).rglob("*") if path.is_file())


class RoundTripTests(VendorFilesTestCase):
    def test_upload_appears_on_the_vendor_and_downloads_intact(self):
        vendor_id = self.vendor("Round Trip Cloud")
        data = pdf("round-trip")
        status, payload = self.upload(vendor_id, data, kind="soc2_type2", valid_until=in_days(200),
                                      title="  SOC 2   Type II 2026 ", filename="soc2-2026.pdf")
        self.assertEqual(status, 201)
        attached = payload["file"]
        self.assertEqual(attached["kind"], "soc2_type2")
        self.assertEqual(attached["title"], "SOC 2 Type II 2026")
        self.assertEqual(attached["filename"], "soc2-2026.pdf")
        self.assertEqual(attached["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(attached["size_bytes"], len(data))
        self.assertEqual(attached["valid_until"], in_days(200))
        self.assertEqual((attached["validity"], attached["days_until_expiry"]), ("current", 200))
        self.assertFalse(attached["superseded"])
        self.assertEqual(attached["uploaded_by_name"], "Vendor Admin A")
        self.assertEqual(set(attached), {
            "id", "vendor_id", "kind", "title", "filename", "content_type", "size_bytes", "sha256", "valid_until",
            "validity", "days_until_expiry", "superseded", "uploaded_by_user_id", "uploaded_by_name", "uploaded_at",
        })

        vendor = payload["vendor"]
        self.assertEqual([item["id"] for item in vendor["files"]], [attached["id"]])
        self.assertEqual(vendor["assurance"], {
            "status": "current", "file_id": attached["id"], "kind": "soc2_type2", "title": "SOC 2 Type II 2026",
            "valid_until": in_days(200), "days_until_expiry": 200,
        })
        # The linked evidence documents are a separate list and are untouched.
        self.assertEqual(vendor["documents"], [])

        # Never a filesystem path, in the detail or the list.
        _status, detail = self.call("GET", "/api/v1/vendors/%s" % vendor_id, self.admin)
        _status, listing = self.call("GET", "/api/v1/vendors", self.admin)
        for text in (json.dumps(detail, default=str), json.dumps(listing, default=str)):
            self.assertNotIn(str(self.files_dir), text)
            self.assertNotIn(self.base.name, text)
            self.assertNotIn("files_dir", text)

        status, response = self.call("GET", ONE % (vendor_id, attached["id"]), self.admin)
        self.assertEqual(status, 200)
        self.assertIsInstance(response, FileResponse)
        self.assertEqual(response.body, data)
        self.assertEqual(response.content_type, "application/pdf")
        self.assertTrue(response.content_disposition().startswith('attachment; filename="soc2-2026.pdf"'))
        digest = attached["sha256"]
        self.assertEqual(self.stored_paths(), ["files/%s/%s/%s" % (self.org_a, digest[:2], digest)])

    def test_a_title_defaults_to_the_file_name(self):
        vendor_id = self.vendor()
        _status, payload = self.upload(vendor_id, filename="Master services agreement.pdf", title="\x00 ")
        self.assertEqual(payload["file"]["title"], "Master services agreement.pdf")
        self.assertEqual(payload["file"]["validity"], "no_expiry")

    def test_the_same_bytes_twice_on_one_vendor_are_refused(self):
        first, second = self.vendor(), self.vendor()
        data = pdf("twice")
        self.upload(first, data)
        with self.assertRaises(ConflictError):
            self.upload(first, data, kind="dpa")
        status, _payload = self.upload(second, data)
        self.assertEqual(status, 201)

    def test_missing_or_altered_bytes_are_not_served(self):
        vendor_id = self.vendor()
        _status, payload = self.upload(vendor_id)
        digest = payload["file"]["sha256"]
        blob = self.files_dir / self.org_a / digest[:2] / digest
        blob.write_bytes(blob.read_bytes().replace(b"Catalog", b"Catalot"))
        with self.assertRaises(vendor_files.uploads.StoredFileUnavailable):
            self.call("GET", ONE % (vendor_id, payload["file"]["id"]), self.admin)
        blob.unlink()
        with self.assertRaises(vendor_files.uploads.StoredFileUnavailable):
            self.call("GET", ONE % (vendor_id, payload["file"]["id"]), self.admin)

    def test_a_document_on_another_vendor_is_not_found(self):
        first, second = self.vendor(), self.vendor()
        _status, payload = self.upload(first)
        for method in ("GET", "DELETE"):
            with self.assertRaises(NotFoundError, msg=method):
                self.call(method, ONE % (second, payload["file"]["id"]), self.admin)
        with self.assertRaises(NotFoundError):
            self.call("PATCH", ONE % (second, payload["file"]["id"]), self.admin, {"valid_until": in_days(5)})
        with self.assertRaises(NotFoundError):
            self.upload("no-such-vendor")


class ValidationTests(VendorFilesTestCase):
    def test_kind_is_required_and_known(self):
        vendor_id = self.vendor()
        for kind in ("", "soc3", None):
            with self.assertRaises(ValidationError, msg=kind) as caught:
                self.upload(vendor_id, kind=kind)
            self.assertEqual(caught.exception.detail["field"], "kind")

    def test_a_soc2_or_iso_report_needs_its_valid_until_date(self):
        vendor_id = self.vendor()
        for kind in vendor_files.ASSURANCE_KINDS:
            with self.assertRaises(ValidationError, msg=kind) as caught:
                self.upload(vendor_id, kind=kind)
            self.assertEqual(caught.exception.detail["field"], "valid_until")
        for kind in ("pen_test", "contract", "dpa", "insurance", "other"):
            status, payload = self.upload(vendor_id, kind=kind)
            self.assertEqual((status, payload["file"]["valid_until"]), (201, None), kind)
        self.assertEqual(payload["vendor"]["assurance"]["status"], "missing")

    def test_valid_until_must_be_a_real_calendar_date(self):
        vendor_id = self.vendor()
        for value in ("2027-02-30", "31/03/2027", "2027-3-1", "2027-03-31T00:00:00Z", "1999-12-31", "2100-01-01", 20270331):
            with self.assertRaises(ValidationError, msg=value):
                self.upload(vendor_id, kind="insurance", valid_until=value)
        status, _payload = self.upload(vendor_id, kind="insurance", valid_until="2028-02-29")
        self.assertEqual(status, 201)

    def test_the_shared_upload_rules_apply(self):
        vendor_id = self.vendor()
        with self.assertRaises(ValidationError):
            self.upload(vendor_id, b"<html><script>alert(1)</script></html>", content_type="text/html")
        with self.assertRaises(ValidationError) as caught:
            self.upload(vendor_id, PNG, content_type="application/pdf")
        self.assertIn("contents are not", caught.exception.message)
        with self.assertRaises(ValidationError):
            self.call("POST", UPLOAD % vendor_id, self.admin, {
                "kind": "other", "filename": "x.pdf", "content_type": "application/pdf", "data_base64": "%%%",
            })
        with self.assertRaises(ValidationError):
            self.upload(vendor_id, b"")
        _status, payload = self.upload(vendor_id, filename="../../../../etc/passwd.pdf")
        self.assertEqual(payload["file"]["filename"], "passwd.pdf")
        for relative in self.stored_paths():
            parts = Path(relative).parts
            self.assertEqual(parts[:2], ("files", self.org_a), relative)
            self.assertRegex(parts[-1], r"^[0-9a-f]{64}$")


class ValidityTests(VendorFilesTestCase):
    def test_expiry_state_boundaries(self):
        today = date(2026, 9, 30)
        cases = {
            None: ("no_expiry", None),
            date(2026, 9, 29): ("expired", -1),
            date(2026, 9, 30): ("expiring", 0),
            date(2026, 11, 29): ("expiring", 60),
            date(2026, 11, 30): ("current", 61),
        }
        for valid_until, expected in cases.items():
            self.assertEqual(vendor_files.expiry_state(valid_until, today), expected, valid_until)

    def test_assurance_follows_the_report_valid_the_longest(self):
        vendor_id = self.vendor()
        self.assertEqual(vendor_api.get_vendor(self.store, self.admin, self.org_a, vendor_id)["assurance"]["status"],
                         "missing")
        # A pen test letter is on file, but it is not a SOC 2 or ISO report.
        _status, payload = self.upload(vendor_id, kind="pen_test", valid_until=in_days(300))
        self.assertEqual(payload["vendor"]["assurance"]["status"], "missing")

        _status, payload = self.upload(vendor_id, pdf("old soc2"), kind="soc2_type2", valid_until=in_days(-20))
        old_id = payload["file"]["id"]
        self.assertEqual(payload["vendor"]["assurance"]["status"], "expired")
        self.assertEqual(payload["vendor"]["assurance"]["days_until_expiry"], -20)

        _status, payload = self.upload(vendor_id, pdf("iso"), kind="iso27001", valid_until=in_days(30))
        assurance = payload["vendor"]["assurance"]
        self.assertEqual((assurance["status"], assurance["kind"], assurance["days_until_expiry"]),
                         ("expiring", "iso27001", 30))

        _status, payload = self.upload(vendor_id, pdf("new soc2"), kind="soc2_type2", valid_until=in_days(365))
        new_id = payload["file"]["id"]
        assurance = payload["vendor"]["assurance"]
        self.assertEqual((assurance["status"], assurance["file_id"]), ("current", new_id))

        files = {item["id"]: item for item in payload["vendor"]["files"]}
        # Last year's report is kept, and marked as replaced by this year's.
        self.assertTrue(files[old_id]["superseded"])
        self.assertEqual(files[old_id]["validity"], "expired")
        self.assertFalse(files[new_id]["superseded"])
        # Listed by kind, the document valid the longest first.
        self.assertEqual([item["kind"] for item in payload["vendor"]["files"]],
                         ["soc2_type2", "soc2_type2", "iso27001", "pen_test"])
        self.assertEqual(payload["vendor"]["files"][0]["id"], new_id)

    def test_other_documents_never_supersede_each_other(self):
        vendor_id = self.vendor()
        self.upload(vendor_id, pdf("other 1"), kind="other", valid_until=in_days(-3))
        _status, payload = self.upload(vendor_id, pdf("other 2"), kind="other", valid_until=in_days(90))
        self.assertEqual([item["superseded"] for item in payload["vendor"]["files"]], [False, False])

    def test_the_validity_date_can_be_corrected_and_is_audited(self):
        vendor_id = self.vendor()
        _status, payload = self.upload(vendor_id, kind="soc2_type1", valid_until=in_days(10))
        file_id = payload["file"]["id"]
        status, updated = self.call("PATCH", ONE % (vendor_id, file_id), self.admin, {"valid_until": in_days(400)})
        self.assertEqual(status, 200)
        self.assertEqual((updated["file"]["valid_until"], updated["file"]["validity"]), (in_days(400), "current"))
        self.assertEqual(updated["vendor"]["assurance"]["status"], "current")
        # Nothing else about the document changed.
        for key in ("kind", "title", "filename", "sha256", "size_bytes", "uploaded_at", "uploaded_by_user_id"):
            self.assertEqual(updated["file"][key], payload["file"][key], key)

        # A report cannot lose its date; an unknown shape is refused; the same date is a no-op.
        with self.assertRaises(ValidationError):
            self.call("PATCH", ONE % (vendor_id, file_id), self.admin, {"valid_until": None})
        with self.assertRaises(ValidationError):
            self.call("PATCH", ONE % (vendor_id, file_id), self.admin, {})
        self.call("PATCH", ONE % (vendor_id, file_id), self.admin, {"valid_until": in_days(400)})

        rows = [row for row in self.audit_rows(vendor_id) if row["action"] == "vendor.file_update"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0]["detail"]), {
            "file_id": file_id, "field": "valid_until", "from": in_days(10), "to": in_days(400),
        })

        # A contract may drop its end date.
        _status, contract = self.upload(vendor_id, pdf("contract"), kind="contract", valid_until=in_days(20))
        _status, cleared = self.call("PATCH", ONE % (vendor_id, contract["file"]["id"]), self.admin, {"valid_until": ""})
        self.assertEqual((cleared["file"]["valid_until"], cleared["file"]["validity"]), (None, "no_expiry"))


class PermissionTests(VendorFilesTestCase):
    def test_employee_and_auditor_cannot_upload_and_owner_can(self):
        vendor_id = self.vendor()
        for role in ("employee", "auditor"):
            with self.assertRaises(PermissionError_, msg=role):
                self.upload(vendor_id, actor=self.people[role])
            # The module refuses too, not only the route table.
            with self.assertRaises(PermissionError_, msg=role):
                vendor_files.attach(self.store, self.files, self.people[role], self.org_a, vendor_id, {
                    "kind": "contract", "filename": "x.pdf", "content_type": "application/pdf", "data_base64": b64(PDF),
                })
        self.assertEqual(self.stored_paths(), [])
        status, _payload = self.upload(vendor_id, actor=self.people["owner"])
        self.assertEqual(status, 201)

    def test_download_needs_vendors_read_and_changes_need_vendors_write(self):
        vendor_id = self.vendor()
        _status, payload = self.upload(vendor_id)
        path = ONE % (vendor_id, payload["file"]["id"])
        status, response = self.call("GET", path, self.people["approver"])
        self.assertEqual((status, response.body[:5]), (200, b"%PDF-"))
        # Neither an employee nor an auditor holds vendors:read.
        for role in ("employee", "auditor"):
            with self.assertRaises(PermissionError_, msg=role):
                self.call("GET", path, self.people[role])
            with self.assertRaises(PermissionError_, msg=role):
                vendor_files.read(self.store, self.files, self.people[role], self.org_a, vendor_id, payload["file"]["id"])
            with self.assertRaises(PermissionError_, msg=role):
                self.call("PATCH", path, self.people[role], {"valid_until": in_days(3)})
            with self.assertRaises(PermissionError_, msg=role):
                self.call("DELETE", path, self.people[role])
            with self.assertRaises(PermissionError_, msg=role):
                vendor_files.remove(self.store, self.people[role], self.org_a, vendor_id, payload["file"]["id"])

    def test_the_can_gates_follow_role_and_status(self):
        vendor_id = self.vendor()
        vendor = vendor_api.get_vendor(self.store, self.admin, self.org_a, vendor_id)
        for gate in ("attach_file", "edit_file", "remove_file"):
            self.assertTrue(vendor["can"][gate]["allowed"], gate)
        # The shape is built for whoever asks; without vendors:write every file gate is closed.
        for role in ("employee", "auditor"):
            shaped = vendor_api.get_vendor(self.store, self.people[role], self.org_a, vendor_id)
            self.assertFalse(shaped["can"]["attach_file"]["allowed"], role)
            self.assertEqual(shaped["can"]["attach_file"]["reason"], "Your role cannot change vendor documents")


class TerminatedVendorTests(VendorFilesTestCase):
    def test_a_terminated_vendor_refuses_every_change_but_still_serves_its_documents(self):
        vendor_id = self.vendor()
        _status, payload = self.upload(vendor_id, kind="contract", valid_until=in_days(-1))
        file_id = payload["file"]["id"]
        vendor_api.activate(self.store, self.admin, self.org_a, vendor_id)
        vendor_api.start_offboarding(self.store, self.admin, self.org_a, vendor_id)
        terminated = vendor_api.terminate(self.store, self.admin, self.org_a, vendor_id)
        for gate in ("attach_file", "edit_file", "remove_file"):
            self.assertFalse(terminated["can"][gate]["allowed"], gate)
            self.assertIn("terminated", terminated["can"][gate]["reason"])

        with self.assertRaises(ConflictError):
            self.upload(vendor_id, pdf("late"), kind="dpa")
        with self.assertRaises(ConflictError):
            self.call("PATCH", ONE % (vendor_id, file_id), self.admin, {"valid_until": in_days(90)})
        with self.assertRaises(ConflictError):
            self.call("DELETE", ONE % (vendor_id, file_id), self.admin)
        status, response = self.call("GET", ONE % (vendor_id, file_id), self.admin)
        self.assertEqual((status, response.body[:5]), (200, b"%PDF-"))
        self.assertEqual(len(vendor_api.get_vendor(self.store, self.admin, self.org_a, vendor_id)["files"]), 1)


class RemovalAndAuditTests(VendorFilesTestCase):
    def test_removal_keeps_the_bytes_and_the_audit_trail_never_holds_them(self):
        vendor_id = self.vendor()
        data = pdf("audit") + b"UNIQUE-MARKER-BYTES"
        _status, payload = self.upload(vendor_id, data, kind="dpa", valid_until=in_days(100), title="DPA 2026")
        file_id = payload["file"]["id"]
        self.call("PATCH", ONE % (vendor_id, file_id), self.admin, {"valid_until": in_days(120)})
        status, removed = self.call("DELETE", ONE % (vendor_id, file_id), self.admin)
        self.assertEqual(status, 200)
        self.assertEqual(removed["deleted"], file_id)
        self.assertEqual(removed["vendor"]["files"], [])
        # The bytes stay: retention is not decided, and another row may share them.
        self.assertEqual(len(self.stored_paths()), 1)
        with self.assertRaises(NotFoundError):
            self.call("GET", ONE % (vendor_id, file_id), self.admin)

        rows = self.audit_rows(vendor_id)
        actions = [row["action"] for row in rows]
        self.assertEqual([action for action in actions if action.startswith("vendor.file_")],
                         ["vendor.file_attach", "vendor.file_update", "vendor.file_remove"])
        attach = json.loads(next(row["detail"] for row in rows if row["action"] == "vendor.file_attach"))
        self.assertEqual(attach, {
            "kind": "dpa", "title": "DPA 2026", "filename": "document.pdf", "content_type": "application/pdf",
            "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "valid_until": in_days(100),
        })
        everything = json.dumps([dict(row) for row in rows], default=str)
        self.assertNotIn(b64(data), everything)
        self.assertNotIn("UNIQUE-MARKER-BYTES", everything)
        self.assertNotIn(b64(data)[:40], everything)
        self.assertNotIn(str(self.files_dir), everything)


class AssessmentTests(VendorFilesTestCase):
    def test_a_current_uploaded_report_lets_the_assessment_complete_and_an_expired_one_does_not(self):
        vendor_id = self.vendor(criticality="high")
        vendor_api.start_assessment(self.store, self.admin, self.org_a, vendor_id)
        self.upload(vendor_id, pdf("expired soc2"), kind="soc2_type2", valid_until=in_days(-1))
        shaped = vendor_api.get_vendor(self.store, self.admin, self.org_a, vendor_id)
        self.assertFalse(shaped["can"]["complete_assessment"]["allowed"])
        self.assertIn("SOC 2 or ISO 27001", shaped["can"]["complete_assessment"]["reason"])
        with self.assertRaises(ConflictError):
            vendor_api.complete_assessment(self.store, self.admin, self.org_a, vendor_id)

        # A pen test letter is not independent assurance.
        _status, payload = self.upload(vendor_id, pdf("pen"), kind="pen_test", valid_until=in_days(200))
        self.assertFalse(payload["vendor"]["can"]["complete_assessment"]["allowed"])

        _status, payload = self.upload(vendor_id, pdf("iso"), kind="iso27001", valid_until=in_days(0))
        self.assertTrue(payload["vendor"]["can"]["complete_assessment"]["allowed"])
        completed = vendor_api.complete_assessment(self.store, self.admin, self.org_a, vendor_id)
        self.assertEqual(completed["assessment_status"], "complete")


class NotificationTests(VendorFilesTestCase):
    def items(self, actor):
        return [item for item in notification_api.for_actor(self.store, actor, self.org_a)
                if item["kind"] == "vendor_document"]

    def test_lapsing_documents_reach_the_vendor_owners_only(self):
        owner, approver = self.people["owner"], self.people["approver"]
        vendor_id = self.vendor("Bell Analytics", security_owner_user_id=owner.user_id,
                                business_owner_user_id=approver.user_id)
        _s, expired = self.upload(vendor_id, pdf("bell expired"), kind="insurance", valid_until=in_days(-4),
                                  title="Cyber insurance 2025")
        _s, expiring = self.upload(vendor_id, pdf("bell expiring"), kind="soc2_type2", valid_until=in_days(12),
                                   title="SOC 2 2026")
        self.upload(vendor_id, pdf("bell current"), kind="contract", valid_until=in_days(200))
        self.upload(vendor_id, pdf("bell undated"), kind="dpa")

        for actor in (owner, approver):
            items = {item["id"]: item for item in self.items(actor)}
            self.assertEqual(set(items), {"vendor_document:%d" % expired["file"]["id"],
                                          "vendor_document:%d" % expiring["file"]["id"]})
            late = items["vendor_document:%d" % expired["file"]["id"]]
            self.assertEqual(late["title"], "Renew Cyber insurance 2025 from Bell Analytics")
            self.assertEqual(late["detail"], "Insurance certificate for a vendor you own, expired 4 days ago")
            self.assertEqual((late["severity"], late["href"], late["due_at"]), ("overdue", "/vendors", in_days(-4)))
            soon = items["vendor_document:%d" % expiring["file"]["id"]]
            self.assertEqual(soon["detail"], "SOC 2 Type II report for a vendor you own, expires in 12 days")
            self.assertEqual(soon["severity"], "due_soon")
            self.assertNotIn(chr(0x2014), late["title"] + late["detail"] + soon["title"] + soon["detail"])

        # The admin owns other vendors, not this one; an employee cannot read vendors.
        self.assertNotIn("Bell Analytics", " ".join(item["title"] for item in self.items(self.admin)))
        self.assertEqual(self.items(self.people["employee"]), [])

        # The bell agrees with the page it links to.
        page = vendor_api.get_vendor(self.store, owner, self.org_a, vendor_id)["files"]
        lapsing = {item["id"] for item in page if item["validity"] in {"expired", "expiring"} and not item["superseded"]}
        self.assertEqual({int(item["id"].split(":")[1]) for item in self.items(owner)}, lapsing)

    def test_a_replaced_or_terminated_document_leaves_the_bell(self):
        owner = self.people["owner"]
        vendor_id = self.vendor("Bell Replaced", security_owner_user_id=owner.user_id)
        _s, old = self.upload(vendor_id, pdf("replaced old"), kind="soc2_type2", valid_until=in_days(-30))
        self.assertEqual([item["id"] for item in self.items(owner)], ["vendor_document:%d" % old["file"]["id"]])
        self.upload(vendor_id, pdf("replaced new"), kind="soc2_type2", valid_until=in_days(300))
        self.assertEqual(self.items(owner), [])

        other = self.vendor("Bell Terminated", security_owner_user_id=owner.user_id)
        self.upload(other, pdf("terminated"), kind="contract", valid_until=in_days(-2))
        self.assertEqual(len(self.items(owner)), 1)
        vendor_api.activate(self.store, self.admin, self.org_a, other)
        vendor_api.start_offboarding(self.store, self.admin, self.org_a, other)
        vendor_api.terminate(self.store, self.admin, self.org_a, other)
        self.assertEqual(self.items(owner), [])


class IsolationTests(VendorFilesTestCase):
    def test_another_org_cannot_see_read_change_or_attach(self):
        vendor_id = self.vendor("Org A Only Vendor")
        _status, payload = self.upload(vendor_id, kind="contract")
        file_id = payload["file"]["id"]
        with self.assertRaises(NotFoundError):
            self.call("GET", ONE % (vendor_id, file_id), self.admin_b)
        with self.assertRaises(NotFoundError):
            self.call("DELETE", ONE % (vendor_id, file_id), self.admin_b)
        with self.assertRaises(NotFoundError):
            self.call("PATCH", ONE % (vendor_id, file_id), self.admin_b, {"valid_until": in_days(9)})
        with self.assertRaises(NotFoundError):
            self.upload(vendor_id, pdf("intrude"), actor=self.admin_b)
        theirs = self.vendor("Org B Own Vendor", actor=self.admin_b, org=self.org_b)
        self.assertEqual(vendor_api.get_vendor(self.store, self.admin_b, self.org_b, theirs)["files"], [])

    def test_row_level_security_and_the_one_updatable_column_as_the_app_role(self):
        vendor_id = self.vendor("RLS Vendor")
        _status, payload = self.upload(vendor_id, kind="soc2_type2", valid_until=in_days(50))
        file_id = payload["file"]["id"]
        app_store = AppStore(test_app_dsn())
        count = "SELECT COUNT(*) AS n FROM vendor_files WHERE org_id = %s"
        # No WHERE on the session's own org: the policy alone hides the other org's rows.
        with app_store.read(org_id=self.org_b) as connection:
            self.assertEqual(connection.execute(count, (self.org_a,)).fetchone()["n"], 0)
        with app_store.read(org_id=None) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) AS n FROM vendor_files").fetchone()["n"], 0)
        with app_store.read(org_id=self.org_b) as connection:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "INSERT INTO vendor_files (org_id, vendor_id, kind, title, sha256, size_bytes, content_type, "
                    "filename, uploaded_at) VALUES (%s, %s, 'other', 'x', %s, 1, 'application/pdf', 'x.pdf', 'now')",
                    (self.org_a, vendor_id, "0" * 64),
                )
        # Only valid_until may change; every other column is refused, even in the same org.
        for column, value in (("title", "renamed"), ("kind", "other"), ("sha256", "1" * 64), ("filename", "y.pdf")):
            with app_store.read(org_id=self.org_a) as connection:
                with self.assertRaises(psycopg.errors.InsufficientPrivilege, msg=column):
                    connection.execute("UPDATE vendor_files SET %s = %%s WHERE id = %%s" % column, (value, file_id))
        with app_store.read(org_id=self.org_a) as connection:
            # The database also refuses a report without a date.
            with self.assertRaises(psycopg.errors.CheckViolation):
                connection.execute("UPDATE vendor_files SET valid_until = NULL WHERE id = %s", (file_id,))

        # The whole flow works as the app role, and org B still sees nothing.
        updated = vendor_files.update_validity(app_store, self.admin, self.org_a, vendor_id, file_id,
                                               {"valid_until": in_days(70)})
        self.assertEqual(updated["valid_until"], in_days(70))
        attached = vendor_files.attach(app_store, self.files, self.admin, self.org_a, vendor_id, {
            "kind": "other", "filename": "app-role.png", "content_type": "image/png", "data_base64": b64(PNG),
        })
        _record, data = vendor_files.read(app_store, self.files, self.admin, self.org_a, vendor_id, attached["id"])
        self.assertEqual(data, PNG)
        with self.assertRaises(NotFoundError):
            vendor_files.read(app_store, self.files, self.admin_b, self.org_b, vendor_id, attached["id"])
        self.assertEqual(vendor_files.remove(app_store, self.admin, self.org_a, vendor_id, attached["id"]),
                         {"deleted": attached["id"]})


class HttpTests(VendorFilesTestCase):
    def test_upload_and_download_through_the_http_handler(self):
        vendor_id = self.vendor("Over HTTP Vendor")
        admin = self.login("vendor-admin-a@example.test")
        data = pdf("http")
        status, _headers, body = self.http("POST", UPLOAD % vendor_id, admin, {
            "kind": "soc2_type2", "valid_until": in_days(90), "title": "SOC 2",
            "filename": "Vendor SOC 2.pdf", "content_type": "application/pdf", "data_base64": b64(data),
        })
        self.assertEqual(status, 201, body)
        file_id = json.loads(body)["file"]["id"]
        path = ONE % (vendor_id, file_id)

        status, headers, body = self.http("GET", path, admin)
        self.assertEqual(status, 200)
        self.assertEqual(body, data)
        self.assertEqual(headers["Content-Type"], ["application/pdf"])
        self.assertEqual(headers["X-Content-Type-Options"], ["nosniff"])
        self.assertEqual(headers["Cache-Control"], ["no-store"])
        self.assertEqual(headers["Content-Security-Policy"], ["default-src 'none'; sandbox"])
        self.assertEqual(headers["Content-Disposition"],
                         ["attachment; filename=\"Vendor SOC 2.pdf\"; filename*=UTF-8''Vendor%20SOC%202.pdf"])

        status, _headers, _body = self.http("GET", path, self.login("vendor-auditor@example.test"))
        self.assertEqual(status, 403)
        status, _headers, _body = self.http("GET", path, self.login("vendor-admin-b@example.test"))
        self.assertEqual(status, 404)
        status, _headers, _body = self.http("GET", path, {})
        self.assertEqual(status, 401)

    # ------------------------------------------------------ http plumbing

    def http(self, method, path, headers=None, body=None):
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.command = method
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = dict(headers or {})
        if raw:
            handler.headers["Content-Length"] = str(len(raw))
        handler.rfile = BytesIO(raw)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=SimpleNamespace(
            app_store=self.store, store=None, config=self.config, router=self.router))
        response = {"status": None, "headers": {}}
        handler.send_response = lambda status: response.update(status=status)
        handler.send_header = lambda key, value: response["headers"].setdefault(key, []).append(value)
        handler.end_headers = lambda: None
        handler.send_error = lambda status, *a, **k: response.update(status=status)
        getattr(handler, "do_%s" % method)()
        return response["status"], response["headers"], handler.wfile.getvalue()

    def login(self, email):
        status, headers, body = self.http("POST", "/api/v1/auth/login", {}, {"email": email, "password": PASSWORD})
        self.assertEqual(status, 200, body)
        return {"Cookie": headers["Set-Cookie"][0].split(";")[0]}


if __name__ == "__main__":
    unittest.main()
