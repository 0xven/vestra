"""Tests for Buyer Trust Center access requests, clickwrap NDA, and expiring share tokens.

Exercises the full flow under the non-superuser `nullexpert_app` role so Postgres
Row-Level Security policies and explicit privilege grants are verified for real.
"""

import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

from src.api.features import trust_access as trust_access_feature
from src.api.router import FileResponse, Request, Router
from src.appstore import document_files as document_files_api
from src.appstore import documents as document_api
from src.appstore import trust_access as trust_access_api
from src.appstore import trust_center as trust_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.file_store import LocalFileStore
from src.appstore.store import Actor, AppStore
from src.appstore.uploads import StoredFileUnavailable
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

SLUG_A = "acme-trust-access"
SLUG_B = "beta-trust-access"
SAMPLE_PDF = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
SECOND_PDF = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n%%EOF\n"


def _actor(user_id: str, name: str, role: str, org_id: str) -> Actor:
    return Actor(user_id, name, role, org_id=org_id)


def _visitor() -> Actor:
    return Actor(None, "Visitor", "visitor", org_id=None, permissions=frozenset())


def _upload_payload(filename: str, data: bytes) -> dict:
    return {
        "filename": filename,
        "content_type": "application/pdf",
        "data_base64": base64.b64encode(data).decode("ascii"),
    }


def _seed_user(store: AppStore, org_id: str, user_id: str, name: str, email: str, role: str) -> Actor:
    with store.write(
        Actor.system(), "test.seed_user", "user", user_id, org_id=org_id, summary="test setup"
    ) as connection:
        connection.execute(
            "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, 1, 'user', '2026-01-01T00:00:00Z')",
            (user_id, org_id, name, email, role, role.capitalize()),
        )
    return _actor(user_id, name, role, org_id)


class TrustAccessTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.admin_store = AppStore(self.dsn)
        self.app_store = AppStore(test_app_dsn())
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.file_store = LocalFileStore(Path(self.tempdir.name))

        with self.admin_store.read(org_id=None) as connection:
            self.org_a = str(connection.execute("INSERT INTO org (name) VALUES ('Acme Corp') RETURNING id").fetchone()["id"])
            self.org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Beta LLC') RETURNING id").fetchone()["id"])
            connection.commit()

        self.admin_a = _seed_user(self.admin_store, self.org_a, "admin-a", "Alice Admin", "alice@acme.test", "admin")
        self.approver_a = _seed_user(self.admin_store, self.org_a, "approver-a", "Aaron Approver", "aaron@acme.test", "approver")
        self.employee_a = _seed_user(self.admin_store, self.org_a, "emp-a", "Evan Employee", "evan@acme.test", "employee")
        self.admin_b = _seed_user(self.admin_store, self.org_b, "admin-b", "Bob Admin", "bob@beta.test", "admin")

        # Org A: two published documents with attached PDFs, one private document, one archived (withheld) document.
        self.doc_soc2 = document_api.create_document(self.app_store, self.admin_a, self.org_a, {
            "title": "SOC 2 Type II Report", "category": "Audit Report", "content": "Audited report.",
        })
        self.file_soc2 = document_files_api.attach(
            self.app_store, self.file_store, self.admin_a, self.org_a, self.doc_soc2["id"],
            _upload_payload("soc2-type2.pdf", SAMPLE_PDF),
        )
        document_api.activate(self.app_store, self.admin_a, self.org_a, self.doc_soc2["id"])

        self.doc_pentest = document_api.create_document(self.app_store, self.admin_a, self.org_a, {
            "title": "Annual Penetration Test", "category": "Assessment", "content": "Pentest summary.",
        })
        self.file_pentest = document_files_api.attach(
            self.app_store, self.file_store, self.admin_a, self.org_a, self.doc_pentest["id"],
            _upload_payload("pentest-2026.pdf", SECOND_PDF),
        )
        document_api.activate(self.app_store, self.admin_a, self.org_a, self.doc_pentest["id"])

        self.doc_private = document_api.create_document(self.app_store, self.admin_a, self.org_a, {
            "title": "Internal Architecture Notes", "category": "Internal", "content": "Private only.",
        })
        self.file_private = document_files_api.attach(
            self.app_store, self.file_store, self.admin_a, self.org_a, self.doc_private["id"],
            _upload_payload("internal.pdf", SAMPLE_PDF),
        )
        document_api.activate(self.app_store, self.admin_a, self.org_a, self.doc_private["id"])

        self.doc_withheld = document_api.create_document(self.app_store, self.admin_a, self.org_a, {
            "title": "Archived Old Report", "category": "Audit Report", "content": "Old.",
        })
        document_api.activate(self.app_store, self.admin_a, self.org_a, self.doc_withheld["id"])

        trust_api.select_item(self.app_store, self.admin_a, self.org_a, "document", self.doc_soc2["id"])
        trust_api.select_item(self.app_store, self.admin_a, self.org_a, "document", self.doc_pentest["id"])
        trust_api.select_item(self.app_store, self.admin_a, self.org_a, "document", self.doc_withheld["id"])
        trust_api.update_config(self.app_store, self.admin_a, self.org_a, {"slug": SLUG_A})
        trust_api.publish(self.app_store, self.approver_a, self.org_a)
        # Archive doc_withheld after publishing so it becomes withheld on the Trust Center.
        document_api.archive(self.app_store, self.admin_a, self.org_a, self.doc_withheld["id"])

        # Org B: configured with a slug, NOT published yet.
        self.doc_b = document_api.create_document(self.app_store, self.admin_b, self.org_b, {
            "title": "Beta Security Overview", "category": "Audit Report", "content": "Beta.",
        })
        document_api.activate(self.app_store, self.admin_b, self.org_b, self.doc_b["id"])
        trust_api.select_item(self.app_store, self.admin_b, self.org_b, "document", self.doc_b["id"])
        trust_api.update_config(self.app_store, self.admin_b, self.org_b, {"slug": SLUG_B})

    # ------------------------------------------------------------ schema, RLS & privileges

    def test_migration_rls_and_least_privilege_grants(self):
        tables = ("trust_center_ndas", "trust_access_requests", "trust_share_tokens")
        with self.admin_store.read(org_id=None) as connection:
            for table in tables:
                rls = connection.execute(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s",
                    (table,),
                ).fetchone()
                self.assertTrue(rls["relrowsecurity"], "%s missing ENABLE ROW LEVEL SECURITY" % table)
                self.assertTrue(rls["relforcerowsecurity"], "%s missing FORCE ROW LEVEL SECURITY" % table)

                privs = {
                    row["privilege_type"]
                    for row in connection.execute(
                        "SELECT privilege_type FROM information_schema.role_table_grants "
                        "WHERE grantee = 'nullexpert_app' AND table_schema = 'public' AND table_name = %s",
                        (table,),
                    ).fetchall()
                }
                self.assertEqual(privs, {"SELECT", "INSERT", "UPDATE"}, "Unexpected grants on %s: %s" % (table, privs))

        # trust_access_requests must have NO public org_id=None bypass.
        trust_access_api.submit_public_request(
            self.app_store, SLUG_A,
            requester_name="Jane Buyer", requester_email="jane@buyer.test", company="Buyer Inc",
            reason="Vendor review", requested_document_ids=[self.doc_soc2["id"]], nda_accepted=True,
        )
        with self.app_store.read(org_id=None) as connection:
            rows = connection.execute("SELECT * FROM trust_access_requests").fetchall()
            self.assertEqual(rows, [])

    # ------------------------------------------------------------ uniform 404 on unpublished/unknown slug

    def test_unpublished_and_unknown_slugs_return_uniform_404(self):
        for bad_slug in ("does-not-exist", SLUG_B, "BAD SLUG!", "a"):
            with self.assertRaises(NotFoundError) as ctx_nda:
                trust_access_api.public_nda(self.app_store, bad_slug)
            self.assertEqual(ctx_nda.exception.message, trust_api.PUBLIC_NOT_FOUND)

            with self.assertRaises(NotFoundError) as ctx_req:
                trust_access_api.submit_public_request(
                    self.app_store, bad_slug,
                    requester_name="Jane", requester_email="jane@buyer.test", company="Buyer",
                    requested_document_ids=[self.doc_soc2["id"]], nda_accepted=True,
                )
            self.assertEqual(ctx_req.exception.message, trust_api.PUBLIC_NOT_FOUND)

            with self.assertRaises(NotFoundError) as ctx_share:
                trust_access_api.redeem_share_token(self.app_store, bad_slug, "some-token")
            self.assertEqual(ctx_share.exception.message, trust_api.PUBLIC_NOT_FOUND)

            with self.assertRaises(NotFoundError) as ctx_dl:
                trust_access_api.download_shared_file(
                    self.app_store, self.file_store, bad_slug, "some-token", self.file_soc2["id"]
                )
            self.assertEqual(ctx_dl.exception.message, trust_api.PUBLIC_NOT_FOUND)

    # ------------------------------------------------------------ clickwrap NDA lifecycle

    def test_default_nda_and_versioned_upsert(self):
        default_nda = trust_access_api.public_nda(self.app_store, SLUG_A)
        self.assertTrue(default_nda["require_nda"])
        self.assertEqual(default_nda["version"], 0)
        self.assertEqual(default_nda["title"], trust_access_api.DEFAULT_NDA_TITLE)
        self.assertEqual(
            default_nda["body_sha256"],
            hashlib.sha256(default_nda["body"].encode("utf-8")).hexdigest(),
        )
        # No em dashes in product copy and no internal IDs leaked.
        self.assertNotIn("\u2014", default_nda["title"])
        self.assertNotIn("\u2014", default_nda["body"])
        self.assertEqual(set(default_nda.keys()), {"require_nda", "title", "version", "body", "body_sha256"})

        # Unauthorized role cannot update NDA.
        with self.assertRaises(PermissionError_):
            trust_access_api.upsert_nda(self.app_store, self.employee_a, self.org_a, "Custom", "Body", True)

        v1 = trust_access_api.upsert_nda(
            self.app_store, self.admin_a, self.org_a,
            "Acme Mutual NDA", "Strict confidentiality terms v1.", True,
        )
        self.assertEqual(v1["version"], 1)
        self.assertFalse(v1["is_default"])
        self.assertEqual(v1["body_sha256"], hashlib.sha256(b"Strict confidentiality terms v1.").hexdigest())

        v2 = trust_access_api.upsert_nda(
            self.app_store, self.admin_a, self.org_a,
            "Acme Mutual NDA v2", "Updated confidentiality terms v2.", False,
        )
        self.assertEqual(v2["version"], 2)
        self.assertFalse(v2["require_nda"])

        pub = trust_access_api.public_nda(self.app_store, SLUG_A)
        self.assertEqual(pub["version"], 2)
        self.assertFalse(pub["require_nda"])
        self.assertEqual(pub["title"], "Acme Mutual NDA v2")

        # Audit event recorded.
        events = self.app_store.audit_events(self.org_a, "trust_center_nda", v2["id"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["action"], "trust_center.nda_updated")

        # Org B still sees its own default NDA under RLS.
        nda_b = trust_access_api.get_nda(self.app_store, self.org_b)
        self.assertTrue(nda_b["is_default"])
        self.assertEqual(nda_b["version"], 0)

    # ------------------------------------------------------------ NDA & document validation on submit

    def test_submit_enforces_nda_and_published_documents(self):
        # Missing NDA acceptance when require_nda=True fails.
        with self.assertRaises(ValidationError):
            trust_access_api.submit_public_request(
                self.app_store, SLUG_A,
                requester_name="Jane Buyer", requester_email="jane@buyer.test", company="Buyer Inc",
                requested_document_ids=[self.doc_soc2["id"]], nda_accepted=False,
            )

        # Invalid email fails.
        with self.assertRaises(ValidationError):
            trust_access_api.submit_public_request(
                self.app_store, SLUG_A,
                requester_name="Jane Buyer", requester_email="not-an-email", company="Buyer Inc",
                requested_document_ids=[self.doc_soc2["id"]], nda_accepted=True,
            )

        # Private (unselected) document fails.
        with self.assertRaises(ValidationError):
            trust_access_api.submit_public_request(
                self.app_store, SLUG_A,
                requester_name="Jane Buyer", requester_email="jane@buyer.test", company="Buyer Inc",
                requested_document_ids=[self.doc_private["id"]], nda_accepted=True,
            )

        # Archived (withheld) Trust Center document fails.
        with self.assertRaises(ValidationError):
            trust_access_api.submit_public_request(
                self.app_store, SLUG_A,
                requester_name="Jane Buyer", requester_email="jane@buyer.test", company="Buyer Inc",
                requested_document_ids=[self.doc_withheld["id"]], nda_accepted=True,
            )

        # Other org's document fails.
        with self.assertRaises(ValidationError):
            trust_access_api.submit_public_request(
                self.app_store, SLUG_A,
                requester_name="Jane Buyer", requester_email="jane@buyer.test", company="Buyer Inc",
                requested_document_ids=[self.doc_b["id"]], nda_accepted=True,
            )

        # Turning require_nda off allows nda_accepted=False.
        trust_access_api.upsert_nda(
            self.app_store, self.admin_a, self.org_a, "Optional NDA", "Optional terms.", False,
        )
        confirmation = trust_access_api.submit_public_request(
            self.app_store, SLUG_A,
            requester_name="No NDA Buyer", requester_email="nonda@buyer.test", company="Open Co",
            requested_document_ids=[self.doc_soc2["id"]], nda_accepted=False,
        )
        self.assertEqual(set(confirmation.keys()), {"request_id", "status", "submitted_at"})
        self.assertEqual(confirmation["status"], "pending")

    # ------------------------------------------------------------ full end-to-end flow under RLS

    def test_complete_request_approve_redeem_download_and_revoke_flow(self):
        # 1. Buyer submits request after accepting clickwrap NDA.
        submitted = trust_access_api.submit_public_request(
            self.app_store, SLUG_A,
            requester_name="Maya Procurement", requester_email="Maya@Enterprise.Test",
            company="Enterprise Co", reason="Annual vendor assessment",
            requested_document_ids=[self.doc_soc2["id"]], nda_accepted=True,
        )
        req_id = submitted["request_id"]
        self.assertEqual(submitted["status"], "pending")

        # 2. Admin lists requests; employee without trust_center:read cannot.
        with self.assertRaises(PermissionError_):
            trust_access_api.list_access_requests(self.app_store, self.employee_a, self.org_a)

        pending = trust_access_api.list_access_requests(self.app_store, self.admin_a, self.org_a, status="pending")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["id"], req_id)
        self.assertEqual(pending[0]["requester_email"], "maya@enterprise.test")
        self.assertEqual(pending[0]["nda_sha256"], trust_access_api.DEFAULT_NDA_SHA256)
        self.assertIsNotNone(pending[0]["nda_accepted_at"])

        # Org B cannot see or approve Org A's request under RLS.
        self.assertEqual(trust_access_api.list_access_requests(self.app_store, self.admin_b, self.org_b), [])
        with self.assertRaises(NotFoundError):
            trust_access_api.approve_access_request(self.app_store, self.admin_b, self.org_b, req_id)

        # 3. Admin approves -> one-time share token returned.
        approved = trust_access_api.approve_access_request(
            self.app_store, self.admin_a, self.org_a, req_id,
            expires_days=7, note="Verified customer prospect", max_downloads=2,
        )
        raw_token = approved["share_token"]
        self.assertTrue(len(raw_token) >= 32)
        self.assertEqual(approved["share_path"], "/trust/%s?share=%s" % (SLUG_A, raw_token))
        self.assertEqual(approved["request"]["status"], "approved")
        self.assertEqual(approved["request"]["active_token_count"], 1)

        # Raw token is NEVER stored in DB or returned by GET list_access_requests or audit_events.
        expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        with self.app_store.read(org_id=self.org_a) as connection:
            tok_row = connection.execute(
                "SELECT token_sha256 FROM trust_share_tokens WHERE request_id = %s", (req_id,)
            ).fetchone()
            self.assertEqual(tok_row["token_sha256"], expected_hash)
        listed = trust_access_api.list_access_requests(self.app_store, self.admin_a, self.org_a)
        self.assertNotIn(raw_token, str(listed))
        self.assertNotIn(expected_hash, str(listed))
        events = self.app_store.audit_events(self.org_a, "trust_access_request", req_id)
        self.assertNotIn(raw_token, str(events))
        self.assertNotIn(expected_hash, str(events))
        self.assertIn("trust_center.access_approved", [e["action"] for e in events])

        # Re-approving or denying an approved request raises ConflictError.
        with self.assertRaises(ConflictError):
            trust_access_api.approve_access_request(self.app_store, self.admin_a, self.org_a, req_id)
        with self.assertRaises(ConflictError):
            trust_access_api.deny_access_request(self.app_store, self.admin_a, self.org_a, req_id)

        # 4. Buyer redeems share token -> sees only approved published document & safe file metadata.
        redeemed = trust_access_api.redeem_share_token(self.app_store, SLUG_A, raw_token)
        self.assertEqual(redeemed["company_name"], "Acme Corp")
        self.assertEqual(redeemed["download_count"], 0)
        self.assertEqual(redeemed["max_downloads"], 2)
        self.assertEqual(len(redeemed["documents"]), 1)
        doc_entry = redeemed["documents"][0]
        self.assertEqual(doc_entry["id"], self.doc_soc2["id"])
        self.assertEqual(len(doc_entry["files"]), 1)
        file_entry = doc_entry["files"][0]
        self.assertEqual(file_entry["file_id"], self.file_soc2["id"])
        self.assertEqual(file_entry["filename"], "soc2-type2.pdf")
        self.assertEqual(set(file_entry.keys()), {"file_id", "filename", "content_type", "size_bytes", "sha256"})

        # Cross-org: even if Org B publishes its Trust Center, Org A's token does not work on SLUG_B.
        trust_api.publish(self.app_store, self.admin_b, self.org_b)
        with self.assertRaises(NotFoundError):
            trust_access_api.redeem_share_token(self.app_store, SLUG_B, raw_token)

        # 5. Buyer downloads verified file bytes; unauthorized file IDs return 404.
        with self.assertRaises(NotFoundError):
            trust_access_api.download_shared_file(
                self.app_store, self.file_store, SLUG_A, raw_token, self.file_pentest["id"]
            )
        with self.assertRaises(NotFoundError):
            trust_access_api.download_shared_file(
                self.app_store, self.file_store, SLUG_A, raw_token, self.file_private["id"]
            )

        meta, data = trust_access_api.download_shared_file(
            self.app_store, self.file_store, SLUG_A, raw_token, self.file_soc2["id"]
        )
        self.assertEqual(data, SAMPLE_PDF)
        self.assertEqual(meta["filename"], "soc2-type2.pdf")
        self.assertEqual(meta["sha256"], hashlib.sha256(SAMPLE_PDF).hexdigest())

        redeemed_after = trust_access_api.redeem_share_token(self.app_store, SLUG_A, raw_token)
        self.assertEqual(redeemed_after["download_count"], 1)
        self.assertEqual(redeemed_after["remaining_downloads"], 1)

        # Second download hits max_downloads=2; third download is blocked with 403.
        _, data2 = trust_access_api.download_shared_file(
            self.app_store, self.file_store, SLUG_A, raw_token, self.file_soc2["id"]
        )
        self.assertEqual(data2, SAMPLE_PDF)
        with self.assertRaises(PermissionError_):
            trust_access_api.download_shared_file(
                self.app_store, self.file_store, SLUG_A, raw_token, self.file_soc2["id"]
            )

        # 6. Admin revokes request -> redeem & download immediately fail with 403.
        revoked = trust_access_api.revoke_access_request(
            self.app_store, self.admin_a, self.org_a, req_id, note="Deal closed lost",
        )
        self.assertEqual(revoked["status"], "revoked")
        self.assertEqual(revoked["active_token_count"], 0)
        with self.assertRaises(PermissionError_):
            trust_access_api.redeem_share_token(self.app_store, SLUG_A, raw_token)
        with self.assertRaises(PermissionError_):
            trust_access_api.download_shared_file(
                self.app_store, self.file_store, SLUG_A, raw_token, self.file_soc2["id"]
            )

    def test_withheld_document_and_expired_token_and_deny(self):
        # Deny flow.
        r_deny = trust_access_api.submit_public_request(
            self.app_store, SLUG_A,
            requester_name="Competitor", requester_email="comp@rival.test", company="Rival Inc",
            requested_document_ids=[self.doc_soc2["id"]], nda_accepted=True,
        )
        denied = trust_access_api.deny_access_request(
            self.app_store, self.admin_a, self.org_a, r_deny["request_id"], note="Competitor",
        )
        self.assertEqual(denied["status"], "denied")
        with self.assertRaises(ConflictError):
            trust_access_api.revoke_access_request(self.app_store, self.admin_a, self.org_a, r_deny["request_id"])

        # Approved document later archived -> disappears from redeem and 404s on download.
        r_live = trust_access_api.submit_public_request(
            self.app_store, SLUG_A,
            requester_name="Buyer Two", requester_email="b2@buyer.test", company="Buyer Two",
            requested_document_ids=[self.doc_soc2["id"], self.doc_pentest["id"]], nda_accepted=True,
        )
        approved = trust_access_api.approve_access_request(
            self.app_store, self.admin_a, self.org_a, r_live["request_id"]
        )
        token = approved["share_token"]
        document_api.archive(self.app_store, self.admin_a, self.org_a, self.doc_pentest["id"])

        redeemed = trust_access_api.redeem_share_token(self.app_store, SLUG_A, token)
        self.assertEqual([d["id"] for d in redeemed["documents"]], [self.doc_soc2["id"]])
        with self.assertRaises(NotFoundError):
            trust_access_api.download_shared_file(
                self.app_store, self.file_store, SLUG_A, token, self.file_pentest["id"]
            )

        # Corrupted stored file fails verification and does not consume a download.
        corrupt_path = self.file_store._path(self.org_a, self.file_soc2["sha256"])
        corrupt_path.write_bytes(b"corrupted")
        with self.assertRaises(StoredFileUnavailable):
            trust_access_api.download_shared_file(
                self.app_store, self.file_store, SLUG_A, token, self.file_soc2["id"]
            )
        self.assertEqual(trust_access_api.redeem_share_token(self.app_store, SLUG_A, token)["download_count"], 0)

        # Migration 0059 dropped the overly broad unauthenticated public UPDATE
        # policy on trust_share_tokens: an org_id=None UPDATE under nullexpert_app
        # must affect 0 rows.
        with self.app_store.read(org_id=None) as connection:
            blocked = connection.execute(
                "UPDATE trust_share_tokens SET expires_at = '2020-01-01T00:00:00Z' WHERE request_id = %s",
                (r_live["request_id"],),
            )
            connection.commit()
        self.assertEqual(blocked.rowcount, 0)

        # Expiring the token inside its owning org's RLS context succeeds, and
        # redeeming the expired token fails with 403.
        with self.app_store.read(org_id=self.org_a) as connection:
            updated = connection.execute(
                "UPDATE trust_share_tokens SET expires_at = '2020-01-01T00:00:00Z' "
                "WHERE request_id = %s AND org_id = %s",
                (r_live["request_id"], self.org_a),
            )
            connection.commit()
        self.assertEqual(updated.rowcount, 1)
        with self.assertRaises(PermissionError_):
            trust_access_api.redeem_share_token(self.app_store, SLUG_A, token)

    # ------------------------------------------------------------ API feature router tests

    def test_feature_module_routes_and_permissions(self):
        router = Router(
            strict=True,
            permissions=trust_access_feature.ROUTE_PERMISSIONS,
            public_routes=trust_access_feature.PUBLIC_ROUTES,
            authenticated_routes=trust_access_feature.AUTHENTICATED_ROUTES,
        )
        trust_access_feature.register(router)
        self.assertEqual(router.undeclared(), [])
        self.assertEqual(len(router.routes()), 10)
        self.assertEqual(
            trust_access_feature.HISTORY_RESOURCE,
            {"trust_access_request": "trust_center", "trust_center_nda": "trust_center"},
        )

        context = {"config": {"storage": {"files_dir": self.tempdir.name}}}

        def dispatch(method: str, path: str, actor: Actor, body=None, query=None):
            resolved = router.resolve_route(method, path)
            self.assertIsNotNone(resolved, "Unresolved route: %s %s" % (method, path))
            req = Request(
                method, path, resolved.params, query or {}, body or {}, actor, self.app_store, context=context
            )
            return resolved.handler(req)

        # Public NDA GET
        status, payload = dispatch("GET", "/api/v1/public/trust/%s/nda" % SLUG_A, _visitor())
        self.assertEqual(status, 200)
        self.assertIn("nda", payload)
        self.assertTrue(payload["nda"]["require_nda"])

        # Admin NDA PUT & GET
        with self.assertRaises(PermissionError_):
            dispatch("PUT", "/api/v1/trust-center/nda", self.employee_a, body={
                "title": "Nope", "body": "Nope", "require_nda": True,
            })
        status, payload = dispatch("PUT", "/api/v1/trust-center/nda", self.admin_a, body={
            "title": "Acme Clickwrap NDA", "body": "Do not share externally.", "require_nda": True,
        })
        self.assertEqual(status, 200)
        self.assertEqual(payload["nda"]["version"], 1)

        status, payload = dispatch("GET", "/api/v1/trust-center/nda", self.admin_a)
        self.assertEqual(status, 200)
        self.assertEqual(payload["nda"]["title"], "Acme Clickwrap NDA")

        # Public request submission
        status, payload = dispatch("POST", "/api/v1/public/trust/%s/requests" % SLUG_A, _visitor(), body={
            "requester_name": "Sam Security",
            "requester_email": "sam@customer.test",
            "company": "Customer Corp",
            "reason": "Due diligence",
            "requested_document_ids": [self.doc_soc2["id"]],
            "nda_accepted": True,
        })
        self.assertEqual(status, 201)
        req_id = payload["request_id"]

        # Admin list & approve
        status, payload = dispatch(
            "GET", "/api/v1/trust-center/access-requests", self.admin_a, query={"status": ["pending"]}
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["requests"]), 1)

        status, payload = dispatch(
            "POST", "/api/v1/trust-center/access-requests/%s/approve" % req_id, self.admin_a,
            body={"expires_days": 10, "note": "Approved via API"},
        )
        self.assertEqual(status, 200)
        token = payload["share_token"]

        # Public redeem & file download
        status, payload = dispatch("GET", "/api/v1/public/trust/%s/share/%s" % (SLUG_A, token), _visitor())
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["documents"]), 1)

        status, response = dispatch(
            "GET",
            "/api/v1/public/trust/%s/share/%s/files/%d" % (SLUG_A, token, self.file_soc2["id"]),
            _visitor(),
        )
        self.assertEqual(status, 200)
        self.assertIsInstance(response, FileResponse)
        self.assertEqual(response.body, SAMPLE_PDF)
        self.assertEqual(response.content_type, "application/pdf")
        self.assertEqual(response.filename, "soc2-type2.pdf")

        # Admin revoke -> public redeem now 403
        status, payload = dispatch(
            "POST", "/api/v1/trust-center/access-requests/%s/revoke" % req_id, self.admin_a,
            body={"note": "Revoked via API"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["request"]["status"], "revoked")

        with self.assertRaises(PermissionError_):
            dispatch("GET", "/api/v1/public/trust/%s/share/%s" % (SLUG_A, token), _visitor())


if __name__ == "__main__":
    unittest.main()
