"""Scoped auditor file downloads, PBC request seeding, and deterministic audit package ZIP export."""

import base64
import csv
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from src.api.features import audit_package as audit_package_feature
from src.api.router import FileResponse, Request, Router
from src.appstore import admin as admin_api
from src.appstore import audit_package as package_api
from src.appstore import audits as audit_api
from src.appstore import controls as control_api
from src.appstore import document_files
from src.appstore import documents as document_api
from src.appstore import evidence as evidence_api
from src.appstore import roles as roles_api
from src.appstore import system_description as sd_api
from src.appstore.admin import bootstrap_admin
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_
from src.appstore.file_store import LocalFileStore
from src.appstore.store import AppStore, utc_now
from src.appstore.uploads import StoredFileUnavailable
from src.checks.base import CheckResult
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

PASSWORD = "audit-package-test-password"
PDF_A = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Note (Real Evidence A) >>\nendobj\n%%EOF\n"
PDF_B = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Note (Unlinked Doc B) >>\nendobj\n%%EOF\n"
PDF_SAMPLE = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Note (Sample Evidence) >>\nendobj\n%%EOF\n"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class AuditPackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        cls.super_store = AppStore(test_dsn())
        cls.super_store.migrate()
        # Exercise real RLS enforcement using the non-superuser app role.
        cls.store = AppStore(test_app_dsn())
        with cls.super_store.read(org_id=None) as connection:
            cls.org_a = str(
                connection.execute("INSERT INTO org (name) VALUES ('AuditPkg Org A') RETURNING id").fetchone()["id"]
            )
            cls.org_b = str(
                connection.execute("INSERT INTO org (name) VALUES ('AuditPkg Org B') RETURNING id").fetchone()["id"]
            )
            connection.commit()

        admin_a = bootstrap_admin(cls.store, "Pkg Admin A", "pkg-admin-a@example.test", PASSWORD, org_id=cls.org_a)
        admin_b = bootstrap_admin(cls.store, "Pkg Admin B", "pkg-admin-b@example.test", PASSWORD, org_id=cls.org_b)
        cls.admin = cls.store.actor_from_user_id(cls.org_a, admin_a["id"])
        cls.admin_b = cls.store.actor_from_user_id(cls.org_b, admin_b["id"])

        emp_user = admin_api.create_user(cls.store, cls.admin, cls.org_a, {
            "name": "Pkg Employee", "email": "pkg-employee@example.test", "role": "employee",
        })
        cls.employee = cls.store.actor_from_user_id(cls.org_a, emp_user["id"])

        # Create a scoped reviewer role with ONLY `audits:review_assigned` (no documents:read, no audits:read).
        cls.reviewer_role = roles_api.create_role(cls.store, cls.admin, cls.org_a, {
            "name": "External Scoped Reviewer",
            "permissions": ["audits:review_assigned"],
        })
        rev_user = admin_api.create_user(cls.store, cls.admin, cls.org_a, {
            "name": "Assigned Reviewer",
            "email": "assigned-reviewer@example.test",
            "role": cls.reviewer_role["key"],
        })
        cls.reviewer = cls.store.actor_from_user_id(cls.org_a, rev_user["id"])
        cls.reviewer_email = rev_user["email"]

        other_rev_user = admin_api.create_user(cls.store, cls.admin, cls.org_a, {
            "name": "Other Reviewer",
            "email": "other-reviewer@example.test",
            "role": cls.reviewer_role["key"],
        })
        cls.other_reviewer = cls.store.actor_from_user_id(cls.org_a, other_rev_user["id"])

        # Create a role with audits:read only (no documents:read).
        audits_only_role = roles_api.create_role(cls.store, cls.admin, cls.org_a, {
            "name": "Audits Reader Only",
            "permissions": ["audits:read"],
        })
        audits_reader_user = admin_api.create_user(cls.store, cls.admin, cls.org_a, {
            "name": "Audits Reader",
            "email": "audits-reader@example.test",
            "role": audits_only_role["key"],
        })
        cls.audits_reader = cls.store.actor_from_user_id(cls.org_a, audits_reader_user["id"])

        # Seed two minimal frameworks + controls for Org A (PCI + SOC 2).
        now = utc_now()
        with cls.store.write(cls.admin, "test.setup", "framework", "pci-dss", org_id=cls.org_a) as conn:
            conn.execute(
                "INSERT INTO frameworks (id, org_id, name, version, status, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, 'in_scope', 'user', %s, %s)",
                ("pci-dss", cls.org_a, "PCI DSS", "4.0.1", now, now),
            )
            conn.execute(
                "INSERT INTO frameworks (id, org_id, name, version, status, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, 'in_scope', 'user', %s, %s)",
                ("soc2", cls.org_a, "SOC 2", "2017", now, now),
            )
            for cid, fw, code, title, status, check_mod, exc_note in (
                ("pci::4.2.1", "pci-dss", "4.2.1", "Strong cryptography in transit", "in_progress", "cloudflare_tls_minimum", ""),
                ("pci::8.4.2", "pci-dss", "8.4.2", "=HYPERLINK(\"http://evil\",\"MFA everywhere\")", "not_started", "entra_mfa_coverage", ""),
                ("pci::9.9.9", "pci-dss", "9.9.9", "Excluded physical control", "not_applicable", None, "Cloud hosted"),
                ("soc2::CC6.1", "soc2", "CC6.1", "Logical access controls", "in_progress", "entra_mfa_coverage", ""),
                ("soc2::CC6.7", "soc2", "CC6.7", "Transmission security", "not_started", "cloudflare_tls_minimum", ""),
            ):
                conn.execute(
                    "INSERT INTO controls (id, org_id, framework_id, code, title, implementation_status, "
                    "automation, check_module, check_modules, exception_note, origin, created_at, updated_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, 'hybrid', %s, %s, %s, 'user', %s, %s)",
                    (
                        cid, cls.org_a, fw, code, title, status, check_mod,
                        [check_mod] if check_mod else [], exc_note, now, now,
                    ),
                )

        # Build strict router with our feature module registered.
        cls.router = Router(
            strict=True,
            permissions=dict(audit_package_feature.ROUTE_PERMISSIONS),
            public_routes=audit_package_feature.PUBLIC_ROUTES,
            authenticated_routes=audit_package_feature.AUTHENTICATED_ROUTES,
        )
        audit_package_feature.register(cls.router)

    def setUp(self):
        self.base = tempfile.TemporaryDirectory()
        self.addCleanup(self.base.cleanup)
        self.files_dir = Path(self.base.name) / "files"
        self.config = {"storage": {"files_dir": str(self.files_dir)}}
        self.files = LocalFileStore(self.files_dir)

    def call(self, method: str, path: str, actor, body=None):
        resolved = self.router.resolve_route(method, path)
        self.assertIsNotNone(resolved, "Route not resolved: %s %s" % (method, path))
        request = Request(
            method,
            path,
            resolved.params,
            {},
            body or {},
            actor,
            self.store,
            {"registered": ["cloudflare_tls_minimum", "entra_mfa_coverage"], "config": self.config},
        )
        return resolved.handler(request)

    def _create_doc_with_file(self, title: str, data: bytes, filename: str, origin: str = "user"):
        doc = document_api.create_document(self.store, self.admin, self.org_a, {"title": title, "origin": origin})
        attached = document_files.attach(self.store, self.files, self.admin, self.org_a, doc["id"], {
            "filename": filename,
            "content_type": "application/pdf",
            "data_base64": _b64(data),
        })
        if origin != "sample":
            document_api.activate(self.store, self.admin, self.org_a, doc["id"])
        return doc, attached

    # ------------------------------------------------- 1. Scoped file download

    def test_scoped_reviewer_can_download_assigned_request_file_and_is_blocked_otherwise(self):
        assigned_audit = audit_api.create_audit(self.store, self.admin, self.org_a, {
            "name": "Scoped Download Assigned",
            "framework_id": "pci-dss",
            "period_start": "2026-01-01",
            "period_end": "2026-03-31",
            "reviewer_email": self.reviewer_email,
        })
        unassigned_audit = audit_api.create_audit(self.store, self.admin, self.org_a, {
            "name": "Scoped Download Unassigned",
            "framework_id": "pci-dss",
            "period_start": "2026-01-01",
            "period_end": "2026-03-31",
        })

        updated = audit_api.add_request(self.store, self.admin, self.org_a, assigned_audit["id"], {
            "title": "TLS evidence", "control_id": "pci::4.2.1",
        })
        req_id = updated["requests"][0]["id"]

        unassigned_upd = audit_api.add_request(self.store, self.admin, self.org_a, unassigned_audit["id"], {
            "title": "Unassigned TLS evidence", "control_id": "pci::4.2.1",
        })
        unassigned_req_id = unassigned_upd["requests"][0]["id"]

        linked_doc, linked_file = self._create_doc_with_file("Linked TLS Proof", PDF_A, "tls-proof.pdf")
        unlinked_doc, unlinked_file = self._create_doc_with_file("Unlinked Secret Doc", PDF_B, "secret.pdf")

        audit_api.attach_document(self.store, self.admin, self.org_a, req_id, linked_doc["id"])
        audit_api.submit_request(self.store, self.admin, self.org_a, req_id)
        audit_api.attach_document(self.store, self.admin, self.org_a, unassigned_req_id, unlinked_doc["id"])

        # Sanity check: scoped reviewer cannot read via generic documents endpoint.
        with self.assertRaises(PermissionError_):
            document_files.read(self.store, self.files, self.reviewer, self.org_a, linked_doc["id"], linked_file["id"])

        # Allowed: scoped reviewer downloads file linked to their assigned audit's request via route.
        status, resp = self.call(
            "GET",
            "/api/v1/audits/%s/requests/%d/files/%d" % (assigned_audit["id"], req_id, linked_file["id"]),
            self.reviewer,
        )
        self.assertEqual(status, 200)
        self.assertIsInstance(resp, FileResponse)
        self.assertEqual(resp.body, PDF_A)
        self.assertEqual(resp.content_type, "application/pdf")
        self.assertEqual(resp.filename, "tls-proof.pdf")

        # Allowed: audits:read actor without documents:read can also download linked file.
        meta, raw = document_files.download_for_audit_request(
            self.store, self.files, self.audits_reader, self.org_a, assigned_audit["id"], req_id, linked_file["id"],
        )
        self.assertEqual(raw, PDF_A)
        self.assertEqual(meta["sha256"], linked_file["sha256"])

        # 403: scoped reviewer tries to download from an unassigned audit.
        with self.assertRaises(PermissionError_):
            self.call(
                "GET",
                "/api/v1/audits/%s/requests/%d/files/%d" % (unassigned_audit["id"], unassigned_req_id, unlinked_file["id"]),
                self.reviewer,
            )

        # 403: another reviewer not assigned to this audit.
        with self.assertRaises(PermissionError_):
            document_files.download_for_audit_request(
                self.store, self.files, self.other_reviewer, self.org_a, assigned_audit["id"], req_id, linked_file["id"],
            )

        # 403: scoped reviewer tries to download an UNLINKED document's file on their assigned audit's request.
        with self.assertRaises(PermissionError_):
            self.call(
                "GET",
                "/api/v1/audits/%s/requests/%d/files/%d" % (assigned_audit["id"], req_id, unlinked_file["id"]),
                self.reviewer,
            )

        # 403: audits:read actor also cannot download an unlinked file via this route.
        with self.assertRaises(PermissionError_):
            document_files.download_for_audit_request(
                self.store, self.files, self.audits_reader, self.org_a, assigned_audit["id"], req_id, unlinked_file["id"],
            )

        # 403: employee lacks both audits:read and audits:review_assigned.
        with self.assertRaises(PermissionError_):
            self.call(
                "GET",
                "/api/v1/audits/%s/requests/%d/files/%d" % (assigned_audit["id"], req_id, linked_file["id"]),
                self.employee,
            )

        # Cross-org isolation: org B admin cannot see org A's audit.
        with self.assertRaises(NotFoundError):
            document_files.download_for_audit_request(
                self.store, self.files, self.admin_b, self.org_b, assigned_audit["id"], req_id, linked_file["id"],
            )

        # Integrity check: tampering with stored bytes refuses the download.
        blob_path = self.files_dir / self.org_a / linked_file["sha256"][:2] / linked_file["sha256"]
        blob_path.write_bytes(b"corrupted" + b"\x00" * (len(PDF_A) - len(b"corrupted")))
        with self.assertRaises(StoredFileUnavailable):
            document_files.download_for_audit_request(
                self.store, self.files, self.reviewer, self.org_a, assigned_audit["id"], req_id, linked_file["id"],
            )

    # ------------------------------------------------- 2. PBC request seeding

    def test_seed_pbc_requests_is_idempotent_and_skips_not_applicable(self):
        audit = audit_api.create_audit(self.store, self.admin, self.org_a, {
            "name": "Seed PBC Audit",
            "framework_id": "pci-dss",
            "period_start": "2026-01-01",
            "period_end": "2026-06-30",
        })

        # Unauthorized roles cannot seed.
        with self.assertRaises(PermissionError_):
            self.call("POST", "/api/v1/audits/%s/seed-requests" % audit["id"], self.reviewer)
        with self.assertRaises(PermissionError_):
            self.call("POST", "/api/v1/audits/%s/seed-requests" % audit["id"], self.employee)

        # First call seeds the 2 applicable PCI controls (4.2.1 and 8.4.2) and skips 9.9.9 (not_applicable).
        status, first = self.call("POST", "/api/v1/audits/%s/seed-requests" % audit["id"], self.admin)
        self.assertEqual(status, 200)
        self.assertEqual(first["created_count"], 2)
        self.assertEqual(first["skipped_count"], 0)
        reqs = first["audit"]["requests"]
        self.assertEqual(len(reqs), 2)
        self.assertEqual([r["control_id"] for r in reqs], ["pci::4.2.1", "pci::8.4.2"])
        self.assertEqual(reqs[0]["title"], "Evidence for 4.2.1: Strong cryptography in transit")
        self.assertEqual(reqs[0]["status"], "open")

        # Second call is idempotent: 0 created, 2 skipped, no duplicates.
        status2, second = self.call("POST", "/api/v1/audits/%s/seed-requests" % audit["id"], self.admin)
        self.assertEqual(status2, 200)
        self.assertEqual(second["created_count"], 0)
        self.assertEqual(second["skipped_count"], 2)
        self.assertEqual(len(second["audit"]["requests"]), 2)

        # Completed audit refuses seeding.
        done_audit = audit_api.create_audit(self.store, self.admin, self.org_a, {
            "name": "Completed Seed Audit",
            "framework_id": "pci-dss",
            "period_start": "2026-01-01",
            "period_end": "2026-02-01",
        })
        audit_api.advance_audit(self.store, self.admin, self.org_a, done_audit["id"])  # fieldwork
        audit_api.advance_audit(self.store, self.admin, self.org_a, done_audit["id"])  # remediation
        audit_api.advance_audit(self.store, self.admin, self.org_a, done_audit["id"])  # complete
        with self.assertRaises(ConflictError):
            package_api.seed_pbc_requests(self.store, self.admin, self.org_a, done_audit["id"])

    # ------------------------------------------------- 3. Audit package ZIP export

    def test_audit_package_zip_structure_checksums_and_truth_boundary(self):
        audit = audit_api.create_audit(self.store, self.admin, self.org_a, {
            "name": "PCI Q1 Package",
            "framework_id": "pci-dss",
            "period_start": "2026-01-01",
            "period_end": "2026-03-31",
            "reviewer_email": self.reviewer_email,
        })
        seeded = package_api.seed_pbc_requests(self.store, self.admin, self.org_a, audit["id"])
        req_tls = next(r for r in seeded["audit"]["requests"] if r["control_id"] == "pci::4.2.1")
        req_mfa = next(r for r in seeded["audit"]["requests"] if r["control_id"] == "pci::8.4.2")

        # Attach one real document and one sample document to req_tls.
        real_doc, real_file = self._create_doc_with_file("Real TLS Config", PDF_A, "tls-config.pdf", origin="user")
        sample_doc, sample_file = self._create_doc_with_file("Demo Sample Doc", PDF_SAMPLE, "sample-demo.pdf", origin="sample")
        audit_api.attach_document(self.store, self.admin, self.org_a, req_tls["id"], real_doc["id"])
        audit_api.attach_document(self.store, self.admin, self.org_a, req_tls["id"], sample_doc["id"])

        # Record a real manual observation and a demo observation.
        real_run = evidence_api.start_run(self.store, self.admin, self.org_a, "manual", 1)
        real_snap_id = evidence_api.record_result(
            self.store, self.admin, self.org_a, real_run,
            CheckResult("4.2.1", "cloudflare_tls_minimum", "pass", "2026-02-15T12:00:00Z", {}, summary="TLS 1.2+ enforced"),
            24, 48,
        )
        demo_run = evidence_api.start_run(self.store, self.admin, self.org_a, "demo", 1)
        demo_snap_id = evidence_api.record_result(
            self.store, self.admin, self.org_a, demo_run,
            CheckResult("8.4.2", "entra_mfa_coverage", "pass", "2026-02-15T12:00:00Z", {}, summary="Demo fiction"),
            24, 48,
        )

        # Submit req_tls with the real observation.
        audit_api.submit_request(self.store, self.admin, self.org_a, req_tls["id"], snapshot_id=real_snap_id)

        # Force req_mfa.sample_snapshot_id to the demo snapshot to prove export excludes demo observations.
        with self.store.write(self.admin, "test.force_demo_snap", "information_request", str(req_mfa["id"]), org_id=self.org_a) as conn:
            conn.execute(
                "UPDATE information_requests SET sample_snapshot_id = %s WHERE id = %s AND org_id = %s",
                (demo_snap_id, req_mfa["id"], self.org_a),
            )

        status, resp = self.call("GET", "/api/v1/audits/%s/export" % audit["id"], self.admin)
        self.assertEqual(status, 200)
        self.assertIsInstance(resp, FileResponse)
        self.assertEqual(resp.content_type, "application/zip")
        self.assertEqual(resp.filename, "vestra-audit-%s-package.zip" % audit["id"])

        with zipfile.ZipFile(io.BytesIO(resp.body), "r") as zf:
            names = zf.namelist()
            # Entries are sorted deterministically.
            self.assertEqual(names, sorted(names))
            self.assertIn("MANIFEST.json", names)
            self.assertIn("SHA256SUMS.txt", names)
            self.assertIn("control-matrix.csv", names)

            # Verify SHA256SUMS.txt matches every other file in the ZIP.
            sums_text = zf.read("SHA256SUMS.txt").decode("utf-8")
            self.assertNotIn("\u2014", sums_text)
            parsed_sums = {}
            for line in sums_text.strip().splitlines():
                digest, path = line.split("  ", 1)
                parsed_sums[path] = digest
            expected_paths = {n for n in names if n != "SHA256SUMS.txt"}
            self.assertEqual(set(parsed_sums.keys()), expected_paths)
            for path, digest in parsed_sums.items():
                self.assertEqual(hashlib.sha256(zf.read(path)).hexdigest(), digest, "Mismatch for %s" % path)

            # Verify MANIFEST.json.
            manifest_raw = zf.read("MANIFEST.json").decode("utf-8")
            self.assertNotIn("\u2014", manifest_raw)
            manifest = json.loads(manifest_raw)
            self.assertEqual(manifest["product"], "Vestra")
            self.assertEqual(manifest["audit"]["id"], audit["id"])
            self.assertEqual(manifest["audit"]["framework_id"], "pci-dss")
            self.assertEqual(manifest["audit"]["stage"], "planned")
            self.assertIn("demo", manifest["truth_boundary_note"].lower())
            self.assertIn("sample", manifest["truth_boundary_note"].lower())
            self.assertIsInstance(manifest["entity_exceptions"], list)
            manifest_files = {entry["path"]: entry for entry in manifest["files"]}
            for path in manifest_files:
                self.assertEqual(manifest_files[path]["sha256"], parsed_sums[path])
                self.assertEqual(manifest_files[path]["size_bytes"], len(zf.read(path)))

            # Verify control-matrix.csv is spreadsheet-safe.
            csv_text = zf.read("control-matrix.csv").decode("utf-8")
            self.assertNotIn("\u2014", csv_text)
            rows = list(csv.DictReader(io.StringIO(csv_text)))
            by_code = {r["Control"]: r for r in rows}
            self.assertEqual(set(by_code.keys()), {"4.2.1", "8.4.2", "9.9.9"})
            self.assertTrue(by_code["8.4.2"]["Title"].startswith("'=HYPERLINK("))

            # Real document file is bundled; sample document file is EXCLUDED.
            tls_doc_path = "requests/%s/documents/tls-config.pdf" % req_tls["code"]
            sample_doc_path = "requests/%s/documents/sample-demo.pdf" % req_tls["code"]
            self.assertIn(tls_doc_path, names)
            self.assertNotIn(sample_doc_path, names)
            self.assertEqual(zf.read(tls_doc_path), PDF_A)

            # Real observation is included; demo observation is EXCLUDED.
            tls_obs_path = "requests/%s/observation.json" % req_tls["code"]
            mfa_obs_path = "requests/%s/observation.json" % req_mfa["code"]
            self.assertIn(tls_obs_path, names)
            self.assertNotIn(mfa_obs_path, names)
            obs_data = json.loads(zf.read(tls_obs_path).decode("utf-8"))
            self.assertEqual(obs_data["id"], real_snap_id)
            self.assertEqual(obs_data["run_trigger"], "manual")

            tls_req_json = json.loads(zf.read("requests/%s/request.json" % req_tls["code"]).decode("utf-8"))
            self.assertEqual(tls_req_json["excluded_sample_document_count"], 1)
            self.assertTrue(tls_req_json["observation_included"])

        # Audit event `audit.package_exported` recorded with counts only (no raw bytes).
        events = self.store.audit_events(self.org_a, "audit", audit["id"])
        export_events = [e for e in events if e["action"] == "audit.package_exported"]
        self.assertGreaterEqual(len(export_events), 1)
        event_detail = json.loads(export_events[0]["detail"])
        self.assertEqual(event_detail["document_file_count"], 1)
        self.assertEqual(event_detail["observation_count"], 1)

        # Scoped reviewer can view the audit with uploaded file metadata on disclosed documents.
        r_audit = audit_api.get_audit(self.store, self.reviewer, self.org_a, audit["id"])
        disclosed_reqs = r_audit["requests"]
        self.assertEqual(len(disclosed_reqs), 1)
        real_doc_entry = next(d for d in disclosed_reqs[0]["documents"] if d["id"] == real_doc["id"])
        self.assertEqual([f["filename"] for f in real_doc_entry["files"]], ["tls-config.pdf"])

        # Internal viewers also see uploaded file metadata on attached documents.
        admin_audit = audit_api.get_audit(self.store, self.admin, self.org_a, audit["id"])
        admin_tls_req = next(r for r in admin_audit["requests"] if r["code"] == req_tls["code"])
        admin_real_doc = next(d for d in admin_tls_req["documents"] if d["id"] == real_doc["id"])
        self.assertEqual([f["filename"] for f in admin_real_doc["files"]], ["tls-config.pdf"])

        # Scoped reviewer can export assigned audit, and ONLY sees prepared/submitted requests (req_tls, NOT open req_mfa).
        r_status, r_resp = self.call("GET", "/api/v1/audits/%s/export" % audit["id"], self.reviewer)
        self.assertEqual(r_status, 200)
        with zipfile.ZipFile(io.BytesIO(r_resp.body), "r") as zf:
            r_names = zf.namelist()
            self.assertIn("requests/%s/request.json" % req_tls["code"], r_names)
            self.assertNotIn("requests/%s/request.json" % req_mfa["code"], r_names)

        # Scoped reviewer gets 403 exporting an unassigned audit.
        with self.assertRaises(PermissionError_):
            package_api.build_audit_package_zip(self.store, self.files, self.other_reviewer, self.org_a, audit["id"])

    def test_soc2_audit_package_includes_system_description(self):
        sd_api.save_section(self.store, self.admin, self.org_a, "DC1", "NullExpert provides compliance automation services.")
        soc2_audit = audit_api.create_audit(self.store, self.admin, self.org_a, {
            "name": "SOC 2 Type 2 Package",
            "framework_id": "soc2",
            "period_start": "2026-01-01",
            "period_end": "2026-06-30",
            "reviewer_email": self.reviewer_email,
        })
        # Even a scoped reviewer (who lacks soc2:read) can export the SOC 2 audit package with system-description.md.
        filename, zip_bytes = package_api.build_audit_package_zip(
            self.store, self.files, self.reviewer, self.org_a, soc2_audit["id"],
        )
        self.assertTrue(filename.startswith("vestra-audit-"))
        self.assertTrue(filename.endswith("-package.zip"))
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = zf.namelist()
            self.assertIn("soc2/system-description.md", names)
            sd_text = zf.read("soc2/system-description.md").decode("utf-8")
            self.assertIn("NullExpert provides compliance automation services.", sd_text)
            # SHA256SUMS.txt covers soc2/system-description.md too.
            sums = dict(line.split("  ", 1)[::-1] for line in zf.read("SHA256SUMS.txt").decode("utf-8").strip().splitlines())
            self.assertEqual(sums["soc2/system-description.md"], hashlib.sha256(zf.read("soc2/system-description.md")).hexdigest())


if __name__ == "__main__":
    unittest.main()
