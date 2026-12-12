"""Files attached to evidence documents: storage, limits, permissions, isolation.

Every test writes into its own temporary `files_dir`, never into `data/`.
"""

import base64
import hashlib
import json
import os
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import psycopg

from src.api.router import MAX_BODY_BYTES, MAX_UPLOAD_BODY_BYTES, FileResponse, Request
from src.api.routes import build_router
from src.appstore import admin as admin_api
from src.appstore import document_files
from src.appstore import documents as document_api
from src.appstore import people_import
from src.appstore.admin import bootstrap_admin
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.file_store import LocalFileStore, files_dir
from src.appstore.store import AppStore
from src.dashboard.app import DashboardHandler
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

PASSWORD = "files-test-password"
PDF = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 32
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"\x00" * 32
UPLOAD = "/api/v1/documents/{document_id}/files"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class DocumentFilesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.store = AppStore(test_dsn())
        cls.store.migrate()
        with cls.store.read(org_id=None) as connection:
            cls.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Files A') RETURNING id").fetchone()["id"])
            cls.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Files B') RETURNING id").fetchone()["id"])
            connection.commit()
        admin_a = bootstrap_admin(cls.store, "Files Admin A", "files-admin-a@example.test", PASSWORD, org_id=cls.org_a)
        admin_b = bootstrap_admin(cls.store, "Files Admin B", "files-admin-b@example.test", PASSWORD, org_id=cls.org_b)
        cls.admin = cls.store.actor_from_user_id(cls.org_a, admin_a["id"])
        cls.admin_b = cls.store.actor_from_user_id(cls.org_b, admin_b["id"])
        cls.people = {}
        for role in ("employee", "auditor", "owner"):
            user = admin_api.create_user(cls.store, cls.admin, cls.org_a, {
                "name": "Files %s" % role.title(), "email": "files-%s@example.test" % role, "role": role,
            })
            admin_api.set_password(cls.store, cls.admin, cls.org_a, user["id"], PASSWORD)
            cls.people[role] = cls.store.actor_from_user_id(cls.org_a, user["id"])
        cls.router = build_router()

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

    def document(self, title="Evidence", actor=None):
        return document_api.create_document(self.store, actor or self.admin, self.org_a, {"title": title})["id"]

    def upload(self, document_id, data=PDF, content_type="application/pdf", filename="evidence.pdf", actor=None):
        return self.call("POST", UPLOAD.format(document_id=document_id), actor or self.admin, {
            "filename": filename, "content_type": content_type, "data_base64": b64(data),
        })

    def stored_paths(self):
        return sorted(str(path.relative_to(self.base.name)) for path in Path(self.base.name).rglob("*") if path.is_file())

    # --------------------------------------------------------- round trip

    def test_upload_list_and_download_round_trip(self):
        document_id = self.document("Round trip")
        status, payload = self.upload(document_id)
        self.assertEqual(status, 201)
        attached = payload["file"]
        self.assertEqual(attached["sha256"], hashlib.sha256(PDF).hexdigest())
        self.assertEqual(attached["size_bytes"], len(PDF))
        self.assertEqual(attached["content_type"], "application/pdf")
        self.assertEqual(attached["filename"], "evidence.pdf")
        self.assertEqual(attached["uploaded_by_name"], "Files Admin A")
        self.assertEqual(payload["document"]["file_count"], 1)

        _status, detail = self.call("GET", "/api/v1/documents/%s" % document_id, self.admin)
        listed = detail["document"]["files"]
        self.assertEqual([item["id"] for item in listed], [attached["id"]])
        self.assertEqual(
            set(listed[0]),
            {"id", "document_id", "filename", "content_type", "size_bytes", "sha256",
             "uploaded_by_user_id", "uploaded_by_name", "uploaded_at"},
        )
        # Never a filesystem path, in the detail or the list.
        _status, listing = self.call("GET", "/api/v1/documents", self.admin)
        for text in (json.dumps(detail, default=str), json.dumps(listing, default=str)):
            self.assertNotIn(str(self.files_dir), text)
            self.assertNotIn(self.base.name, text)
            self.assertNotIn("files_dir", text)

        status, response = self.call("GET", "/api/v1/documents/%s/files/%d" % (document_id, attached["id"]), self.admin)
        self.assertEqual(status, 200)
        self.assertIsInstance(response, FileResponse)
        self.assertEqual(response.body, PDF)
        self.assertEqual(hashlib.sha256(response.body).hexdigest(), attached["sha256"])
        self.assertEqual(response.content_type, "application/pdf")
        self.assertTrue(response.content_disposition().startswith('attachment; filename="evidence.pdf"'))

    def test_bytes_are_content_addressed_under_the_org(self):
        document_id = self.document("Layout")
        _status, payload = self.upload(document_id)
        digest = payload["file"]["sha256"]
        self.assertEqual(self.stored_paths(), ["files/%s/%s/%s" % (self.org_a, digest[:2], digest)])
        self.assertEqual((self.files_dir / self.org_a / digest[:2] / digest).read_bytes(), PDF)

    def test_the_same_bytes_twice_on_one_document_are_refused(self):
        document_id = self.document("Twice")
        self.upload(document_id)
        with self.assertRaises(ConflictError):
            self.upload(document_id, filename="again.pdf")

    def test_a_draft_with_only_an_attached_file_can_be_made_current(self):
        document_id = self.document("Only a file")
        with self.assertRaises(ValidationError):
            document_api.activate(self.store, self.admin, self.org_a, document_id)
        self.upload(document_id)
        self.assertEqual(document_api.activate(self.store, self.admin, self.org_a, document_id)["status"], "current")

    # ---------------------------------------------------------- validation

    def test_the_size_limit(self):
        document_id = self.document("Size")
        exactly = b"a" * document_files.MAX_FILE_BYTES
        status, _payload = self.upload(document_id, exactly, "text/plain", "max.txt")
        self.assertEqual(status, 201)
        with self.assertRaises(ValidationError) as caught:
            self.upload(document_id, exactly + b"b", "text/plain", "over.txt")
        self.assertIn("at most 10 MiB", caught.exception.message)
        with self.assertRaises(ValidationError):
            self.upload(document_id, b"", "text/plain", "empty.txt")

    def test_the_type_allowlist(self):
        document_id = self.document("Types")
        for content_type in ("text/html", "image/svg+xml", "application/x-msdownload", "application/octet-stream", ""):
            with self.assertRaises(ValidationError, msg=content_type):
                self.upload(document_id, b"<html><script>alert(1)</script></html>", content_type, "page.html")
        # A parameter or capitals do not matter; the stored type is the bare one.
        _status, payload = self.upload(document_id, PDF, "Application/PDF; charset=binary")
        self.assertEqual(payload["file"]["content_type"], "application/pdf")

    def test_bytes_must_match_the_declared_type(self):
        document_id = self.document("Magic")
        for data, content_type in ((PNG, "application/pdf"), (b"<html></html>", "image/png"),
                                   (PDF, "image/jpeg"), (b"GIF89a", "image/png")):
            with self.assertRaises(ValidationError, msg=content_type) as caught:
                self.upload(document_id, data, content_type, "mismatch")
            self.assertIn("contents are not", caught.exception.message)
        self.assertEqual(self.stored_paths(), [])
        for data, content_type in ((PNG, "image/png"), (JPEG, "image/jpeg")):
            status, _payload = self.upload(document_id, data, content_type, "ok")
            self.assertEqual(status, 201)

    def test_malformed_base64_is_refused(self):
        document_id = self.document("Base64")
        with self.assertRaises(ValidationError):
            self.call("POST", UPLOAD.format(document_id=document_id), self.admin,
                      {"filename": "x.pdf", "content_type": "application/pdf", "data_base64": "%%%not base64%%%"})

    def test_a_filename_cannot_escape_the_files_dir(self):
        document_id = self.document("Traversal")
        cases = (("../../../../evil.pdf", "evil.pdf"), ("..\\..\\evil.pdf", "evil.pdf"),
                 ("/etc/passwd", "passwd"), ("..", "file"), ("a\r\nSet-Cookie: x=1.pdf", "aSet-Cookie_ x=1.pdf"))
        for index, (raw, expected) in enumerate(cases):
            _status, payload = self.upload(document_id, PDF + b"%" + str(index).encode(), filename=raw)
            self.assertEqual(payload["file"]["filename"], expected, raw)
            response = self.call("GET", "/api/v1/documents/%s/files/%d" % (document_id, payload["file"]["id"]),
                                 self.admin)[1]
            header = response.content_disposition()
            self.assertNotIn("\r", header)
            self.assertNotIn("\n", header)
            self.assertNotIn("/", header.split("filename*=")[0])
        for relative in self.stored_paths():
            parts = Path(relative).parts
            self.assertEqual(parts[:2], ("files", self.org_a), relative)
            self.assertRegex(parts[-1], r"^[0-9a-f]{64}$")

    def test_the_store_never_builds_a_path_from_anything_but_a_uuid_and_a_digest(self):
        with self.assertRaises(ValueError):
            self.files.put("../../etc", b"data")
        with self.assertRaises(ValueError):
            self.files.open(self.org_a, "../../../../etc/passwd")
        with self.assertRaises(ValueError):
            self.files.open(self.org_a, "A" * 64)

    # --------------------------------------------------------- permissions

    def test_employee_and_auditor_cannot_upload(self):
        document_id = self.document("Roles")
        for role in ("employee", "auditor"):
            with self.assertRaises(PermissionError_, msg=role):
                self.upload(document_id, actor=self.people[role])
            # The module refuses too, not only the route table.
            with self.assertRaises(PermissionError_, msg=role):
                document_files.attach(self.store, self.files, self.people[role], self.org_a, document_id, {
                    "filename": "x.pdf", "content_type": "application/pdf", "data_base64": b64(PDF),
                })
        self.assertEqual(self.stored_paths(), [])
        status, _payload = self.upload(document_id, actor=self.people["owner"])
        self.assertEqual(status, 201)

    def test_auditor_can_download_and_employee_cannot(self):
        document_id = self.document("Auditor")
        _status, payload = self.upload(document_id)
        path = "/api/v1/documents/%s/files/%d" % (document_id, payload["file"]["id"])
        status, response = self.call("GET", path, self.people["auditor"])
        self.assertEqual((status, response.body), (200, PDF))
        with self.assertRaises(PermissionError_):
            self.call("GET", path, self.people["employee"])
        with self.assertRaises(PermissionError_):
            document_files.read(self.store, self.files, self.people["employee"], self.org_a,
                                document_id, payload["file"]["id"])
        with self.assertRaises(PermissionError_):
            self.call("DELETE", path, self.people["auditor"])

    def test_a_file_can_be_removed_only_from_a_draft(self):
        document_id = self.document("Removal")
        _status, first = self.upload(document_id)
        _status, second = self.upload(document_id, PNG, "image/png", "shot.png")
        self.assertTrue(first["document"]["can"]["delete_file"]["allowed"])
        status, removed = self.call("DELETE", "/api/v1/documents/%s/files/%d" % (document_id, first["file"]["id"]),
                                    self.admin)
        self.assertEqual(status, 200)
        self.assertEqual(removed["deleted"], first["file"]["id"])
        self.assertEqual([item["id"] for item in removed["document"]["files"]], [second["file"]["id"]])

        current = document_api.activate(self.store, self.admin, self.org_a, document_id)
        self.assertFalse(current["can"]["delete_file"]["allowed"])
        with self.assertRaises(ConflictError):
            self.call("DELETE", "/api/v1/documents/%s/files/%d" % (document_id, second["file"]["id"]), self.admin)

        archived = document_api.archive(self.store, self.admin, self.org_a, document_id)
        self.assertFalse(archived["can"]["attach_file"]["allowed"])
        with self.assertRaises(ConflictError):
            self.call("DELETE", "/api/v1/documents/%s/files/%d" % (document_id, second["file"]["id"]), self.admin)
        with self.assertRaises(ConflictError):
            self.upload(document_id, JPEG, "image/jpeg", "late.jpg")

        with self.store.read(org_id=self.org_a) as connection:
            actions = [row["action"] for row in connection.execute(
                "SELECT action FROM audit_events WHERE entity_type = 'document' AND entity_id = %s ORDER BY id",
                (document_id,),
            ).fetchall()]
        self.assertEqual(actions.count("document.file_attach"), 2)
        self.assertEqual(actions.count("document.file_remove"), 1)

    def test_a_file_on_another_document_is_not_found(self):
        first, second = self.document("First"), self.document("Second")
        _status, payload = self.upload(first)
        with self.assertRaises(NotFoundError):
            self.call("GET", "/api/v1/documents/%s/files/%d" % (second, payload["file"]["id"]), self.admin)

    def test_missing_or_altered_bytes_are_not_served(self):
        document_id = self.document("Tamper")
        _status, payload = self.upload(document_id)
        digest = payload["file"]["sha256"]
        blob = self.files_dir / self.org_a / digest[:2] / digest
        blob.write_bytes(PDF.replace(b"Catalog", b"Catalot"))
        path = "/api/v1/documents/%s/files/%d" % (document_id, payload["file"]["id"])
        with self.assertRaises(document_files.StoredFileUnavailable):
            self.call("GET", path, self.admin)
        blob.unlink()
        with self.assertRaises(document_files.StoredFileUnavailable):
            self.call("GET", path, self.admin)

    # ------------------------------------------------------- org isolation

    def test_another_org_cannot_see_or_read_the_file(self):
        document_id = self.document("Org A only")
        _status, payload = self.upload(document_id)
        file_id = payload["file"]["id"]
        with self.assertRaises(NotFoundError):
            self.call("GET", "/api/v1/documents/%s/files/%d" % (document_id, file_id), self.admin_b)
        with self.assertRaises(NotFoundError):
            self.call("DELETE", "/api/v1/documents/%s/files/%d" % (document_id, file_id), self.admin_b)
        with self.assertRaises(NotFoundError):
            self.upload(document_id, PNG, "image/png", "intrude.png", actor=self.admin_b)
        # Org B's bytes would live under org B's folder, never beside org A's.
        other = document_api.create_document(self.store, self.admin_b, self.org_b, {"title": "Org B doc"})["id"]
        _status, theirs = self.upload(other, actor=self.admin_b)
        self.assertEqual(theirs["file"]["sha256"], payload["file"]["sha256"])
        self.assertIn("files/%s/" % self.org_b, "\n".join(self.stored_paths()))

    def test_row_level_security_as_the_app_role(self):
        document_id = self.document("RLS")
        _status, payload = self.upload(document_id)
        app_store = AppStore(test_app_dsn())
        count = "SELECT COUNT(*) AS n FROM document_files WHERE org_id = %s"
        # No WHERE on the session's own org: the policy alone hides the other org's rows.
        with app_store.read(org_id=self.org_b) as connection:
            self.assertEqual(connection.execute(count, (self.org_a,)).fetchone()["n"], 0)
            self.assertEqual(connection.execute(
                "SELECT COUNT(*) AS n FROM document_files WHERE id = %s", (payload["file"]["id"],)
            ).fetchone()["n"], 0)
        with app_store.read(org_id=self.org_a) as connection:
            self.assertGreaterEqual(connection.execute(count, (self.org_a,)).fetchone()["n"], 1)
        with app_store.read(org_id=None) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) AS n FROM document_files").fetchone()["n"], 0)
        # Writing a row for another org is refused by the policy.
        with app_store.read(org_id=self.org_b) as connection:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute(
                    "INSERT INTO document_files (org_id, document_id, sha256, size_bytes, content_type, filename, "
                    "uploaded_at) VALUES (%s, %s, %s, 1, 'application/pdf', 'x.pdf', 'now')",
                    (self.org_a, document_id, "0" * 64),
                )
        # Append-only: the runtime role cannot update a row, even in its own org.
        with app_store.read(org_id=self.org_a) as connection:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                connection.execute("UPDATE document_files SET filename = 'renamed.pdf' WHERE id = %s",
                                   (payload["file"]["id"],))
        # The whole flow works as the app role, and org B still sees nothing.
        _record, data = document_files.read(app_store, self.files, self.admin, self.org_a, document_id,
                                            payload["file"]["id"])
        self.assertEqual(data, PDF)
        with self.assertRaises(NotFoundError):
            document_files.read(app_store, self.files, self.admin_b, self.org_b, document_id, payload["file"]["id"])
        attached = document_files.attach(app_store, self.files, self.admin, self.org_a, document_id, {
            "filename": "app-role.png", "content_type": "image/png", "data_base64": b64(PNG),
        })
        self.assertEqual(attached["filename"], "app-role.png")
        self.assertEqual(document_api.get_document(app_store, self.admin_b, self.org_b, document_api.create_document(
            app_store, self.admin_b, self.org_b, {"title": "B via app role"})["id"])["files"], [])

    # ------------------------------------------------------- body limits

    def test_the_raised_body_limit_applies_only_to_the_upload_and_import_routes(self):
        # Evidence files here, vendor documents in tests/test_vendor_files.py,
        # the Personnel CSV import in tests/test_people_import.py, the access
        # review CSV import in tests/test_access_reviews.py.
        from src.appstore import access_reviews
        self.assertEqual(self.router.body_limits(), {
            ("POST", "/api/v1/access-reviews/{review_id}/import/preview"): access_reviews.MAX_REQUEST_BYTES,
            ("POST", "/api/v1/access-reviews/{review_id}/import"): access_reviews.MAX_REQUEST_BYTES,
            ("POST", UPLOAD): MAX_UPLOAD_BODY_BYTES,
            ("POST", "/api/v1/vendors/{vendor_id}/files"): MAX_UPLOAD_BODY_BYTES,
            ("POST", "/api/v1/people/import"): people_import.MAX_REQUEST_BYTES,
        })
        self.assertGreater(MAX_UPLOAD_BODY_BYTES, 4 * document_files.MAX_FILE_BYTES // 3)
        document_id = self.document("Body limits")
        headers = self.login("files-admin-a@example.test")
        big_file = b"x" * (MAX_BODY_BYTES // 4 * 3)  # over 512 KiB once base64-encoded
        status, _headers, body = self.http("POST", "/api/v1/documents/%s/files" % document_id, headers, {
            "filename": "big.txt", "content_type": "text/plain", "data_base64": b64(big_file),
        })
        self.assertEqual(status, 201, body)
        # The same size is refused on any other route.
        status, _headers, body = self.http("PATCH", "/api/v1/documents/%s" % document_id, headers,
                                           {"content": "y" * (MAX_BODY_BYTES + 10)})
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(body)["error"], "payload_too_large")
        status, _headers, _body = self.http("POST", "/api/v1/documents/%s/renew" % document_id, headers,
                                            {"content": "z" * (MAX_BODY_BYTES + 10)})
        self.assertEqual(status, 413)

    def test_a_declared_length_over_the_limit_is_refused_before_reading(self):
        document_id = self.document("Declared length")
        headers = self.login("files-admin-a@example.test")

        class Unreadable:
            def read(self, *_args):
                raise AssertionError("the body was read")

        for path, length in (("/api/v1/documents/%s/files" % document_id, MAX_UPLOAD_BODY_BYTES + 1),
                             ("/api/v1/documents/%s" % document_id, MAX_BODY_BYTES + 1)):
            method = "POST" if path.endswith("/files") else "PATCH"
            status, _headers, body = self.http(method, path, {**headers, "Content-Length": str(length)},
                                               rfile=Unreadable())
            self.assertEqual(status, 413, body)

    # --------------------------------------------------- the real handler

    def test_download_through_the_http_handler(self):
        document_id = self.document("Over HTTP")
        admin = self.login("files-admin-a@example.test")
        status, _headers, body = self.http("POST", "/api/v1/documents/%s/files" % document_id, admin, {
            "filename": "Q3 access review.pdf", "content_type": "application/pdf", "data_base64": b64(PDF),
        })
        self.assertEqual(status, 201, body)
        file_id = json.loads(body)["file"]["id"]
        path = "/api/v1/documents/%s/files/%d" % (document_id, file_id)

        status, headers, body = self.http("GET", path, admin)
        self.assertEqual(status, 200)
        self.assertEqual(body, PDF)
        self.assertEqual(hashlib.sha256(body).hexdigest(), hashlib.sha256(PDF).hexdigest())
        self.assertEqual(headers["Content-Type"], ["application/pdf"])
        self.assertEqual(headers["Content-Length"], [str(len(PDF))])
        self.assertEqual(headers["X-Content-Type-Options"], ["nosniff"])
        self.assertEqual(headers["Cache-Control"], ["no-store"])
        self.assertEqual(
            headers["Content-Disposition"],
            ["attachment; filename=\"Q3 access review.pdf\"; filename*=UTF-8''Q3%20access%20review.pdf"],
        )

        status, _headers, body = self.http("GET", path, self.login("files-auditor@example.test"))
        self.assertEqual((status, body), (200, PDF))
        status, _headers, _body = self.http("GET", path, self.login("files-employee@example.test"))
        self.assertEqual(status, 403)
        status, _headers, _body = self.http("POST", "/api/v1/documents/%s/files" % document_id,
                                            self.login("files-auditor@example.test"),
                                            {"filename": "a.png", "content_type": "image/png", "data_base64": b64(PNG)})
        self.assertEqual(status, 403)
        status, _headers, _body = self.http("GET", path, self.login("files-admin-b@example.test"))
        self.assertEqual(status, 404)
        status, _headers, _body = self.http("GET", path, {})
        self.assertEqual(status, 401)

    def test_a_relative_files_dir_is_under_the_project_root(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(files_dir({}), root / "data" / "files")
        self.assertEqual(files_dir({"storage": {"files_dir": "elsewhere/files"}}), root / "elsewhere" / "files")
        self.assertEqual(files_dir(self.config), self.files_dir)

    # ------------------------------------------------------ http plumbing

    def state(self):
        return SimpleNamespace(app_store=self.store, store=None, config=self.config, router=self.router)

    def http(self, method, path, headers=None, body=None, rfile=None):
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        handler = DashboardHandler.__new__(DashboardHandler)
        handler.path = path
        handler.command = method
        handler.client_address = ("127.0.0.1", 51234)
        handler.headers = dict(headers or {})
        if raw and "Content-Length" not in handler.headers:
            handler.headers["Content-Length"] = str(len(raw))
        handler.rfile = rfile if rfile is not None else BytesIO(raw)
        handler.wfile = BytesIO()
        handler.server = SimpleNamespace(state=self.state())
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
