"""User access reviews (workstream F): lifecycle, self-review refusal, completion gate, CSV, RLS."""

import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from src.appstore import access_reviews as api
from src.appstore.admin import bootstrap_admin, create_user
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests import pg_helper
from tests.pg_helper import migrated_database, test_dsn


def _due(days: int = 14) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


class AccessReviewsTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        migrated_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        admin = bootstrap_admin(self.store, "Ada Admin", "ada@example.test", "hunter2fooBar!", org_id=self.org_a)
        self.admin = self.store.actor_from_user_id(org_id=self.org_a, user_id=admin["id"])
        approver = create_user(self.store, self.admin, self.org_a, {"name": "Rae Reviewer", "email": "rae@example.test", "role": "approver"})
        self.approver = self.store.actor_from_user_id(org_id=self.org_a, user_id=approver["id"])
        employee = create_user(self.store, self.admin, self.org_a, {"name": "Eli Employee", "email": "eli@example.test", "role": "employee"})
        self.employee = self.store.actor_from_user_id(org_id=self.org_a, user_id=employee["id"])
        auditor = create_user(self.store, self.admin, self.org_a, {"name": "Aud Itor", "email": "aud@example.test", "role": "auditor"})
        self.auditor = self.store.actor_from_user_id(org_id=self.org_a, user_id=auditor["id"])
        admin_b = bootstrap_admin(self.store, "Bea Admin", "bea@example.test", "hunter2fooBar!", org_id=self.org_b)
        self.admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id=admin_b["id"])

    def _create(self, reviewer=None, source="nullexpert_users", system="NullExpert", org=None, actor=None):
        return api.create_review(self.store, actor or self.admin, org or self.org_a, {
            "title": "Q review", "system_name": system, "source": source,
            "reviewer_user_id": (reviewer or self.approver).user_id, "due_on": _due(),
        })

    def _started(self, reviewer=None):
        review = self._create(reviewer)
        api.populate(self.store, self.admin, self.org_a, review["id"])
        return api.start_review(self.store, self.admin, self.org_a, review["id"])

    def _item(self, review, email):
        return next(i for i in review["items"] if i["account_identifier"] == email)

    # ---- validation and lifecycle
    def test_create_validates_and_ignores_origin(self):
        with self.assertRaises(ValidationError):
            api.create_review(self.store, self.admin, self.org_a, {"title": "", "source": "csv_import", "reviewer_user_id": self.approver.user_id, "due_on": _due()})
        with self.assertRaises(ValidationError):
            api.create_review(self.store, self.admin, self.org_a, {"title": "x", "system_name": "S", "source": "csv_import", "reviewer_user_id": self.approver.user_id, "due_on": "2001-01-01"})
        with self.assertRaises(ValidationError):  # employee role cannot review
            self._create(reviewer=self.employee)
        review = self._create()
        self.assertEqual(review["status"], "draft")
        self.assertFalse(review["can"]["start"]["allowed"])  # no accounts yet

    def test_permissions(self):
        with self.assertRaises(PermissionError_):
            self._create(actor=self.employee)
        review = self._create()
        api.get_review(self.store, self.auditor, self.org_a, review["id"])  # auditor reads
        with self.assertRaises(PermissionError_):
            api.populate(self.store, self.auditor, self.org_a, review["id"])

    def test_populate_start_and_freeze(self):
        review = self._started()
        self.assertEqual(review["status"], "in_progress")
        self.assertEqual(review["progress"]["total"], 4)
        with self.assertRaises(ConflictError):
            api.populate(self.store, self.admin, self.org_a, review["id"])
        with self.assertRaises(ConflictError):
            api.update_review(self.store, self.admin, self.org_a, review["id"], {"title": "new"})

    # ---- self-review and decision rules
    def test_reviewer_cannot_decide_own_account(self):
        review = self._started()
        own = self._item(review, "rae@example.test")
        with self.assertRaises(PermissionError_):
            api.decide(self.store, self.approver, self.org_a, review["id"], own["id"], "keep", "")
        self.assertFalse(own["can"]["decide"]["allowed"] if own["is_self"] and self.approver.user_id == own["subject_user_id"] else False)
        # an admin (approve permission) can decide the reviewer's account
        done = api.decide(self.store, self.admin, self.org_a, review["id"], own["id"], "keep", "")
        self.assertEqual(done["item"]["decision"], "keep")
        # and the admin cannot decide their own
        mine = self._item(review, "ada@example.test")
        with self.assertRaises(PermissionError_):
            api.decide(self.store, self.admin, self.org_a, review["id"], mine["id"], "keep", "")

    def test_non_reviewer_without_approve_cannot_decide(self):
        owner = create_user(self.store, self.admin, self.org_a, {"name": "Olly Owner", "email": "olly@example.test", "role": "owner"})
        owner_actor = self.store.actor_from_user_id(org_id=self.org_a, user_id=owner["id"])
        review = self._started()
        item = self._item(review, "eli@example.test")
        with self.assertRaises(PermissionError_):
            api.decide(self.store, owner_actor, self.org_a, review["id"], item["id"], "keep", "")

    def test_reason_required_for_revoke_and_modify(self):
        review = self._started()
        item = self._item(review, "eli@example.test")
        for decision in ("revoke", "modify"):
            with self.assertRaises(ValidationError):
                api.decide(self.store, self.approver, self.org_a, review["id"], item["id"], decision, "  ")
        with self.assertRaises(ValidationError):
            api.decide(self.store, self.approver, self.org_a, review["id"], item["id"], "delete", "x")
        kept = api.decide(self.store, self.approver, self.org_a, review["id"], item["id"], "keep", "")
        self.assertEqual(kept["item"]["decision"], "keep")

    def test_decisions_blocked_before_start(self):
        review = self._create()
        api.populate(self.store, self.admin, self.org_a, review["id"])
        item = api.get_review(self.store, self.admin, self.org_a, review["id"])["items"][0]
        with self.assertRaises(ConflictError):
            api.decide(self.store, self.approver, self.org_a, review["id"], item["id"], "keep", "")

    # ---- completion gate
    def test_completion_gate_and_read_only_after(self):
        review = self._started()
        rid = review["id"]
        with self.assertRaises(ConflictError):  # everything pending
            api.complete_review(self.store, self.approver, self.org_a, rid)
        for item in review["items"]:
            actor = self.admin if item["account_identifier"] == "rae@example.test" else self.approver
            if item["account_identifier"] == "eli@example.test":
                api.decide(self.store, actor, self.org_a, rid, item["id"], "revoke", "Left the team")
            else:
                api.decide(self.store, actor, self.org_a, rid, item["id"], "keep", "")
        with self.assertRaises(ConflictError):  # revocation not confirmed
            api.complete_review(self.store, self.approver, self.org_a, rid)
        eli = self._item(api.get_review(self.store, self.admin, self.org_a, rid), "eli@example.test")
        with self.assertRaises(ValidationError):
            api.confirm_remediation(self.store, self.admin, self.org_a, rid, eli["id"], "")
        api.confirm_remediation(self.store, self.admin, self.org_a, rid, eli["id"], "Disabled in console, ticket 1")
        done = api.complete_review(self.store, self.approver, self.org_a, rid)
        self.assertEqual(done["status"], "completed")
        with self.assertRaises(ConflictError):
            api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "keep", "")
        with self.assertRaises(ConflictError):
            api.cancel_review(self.store, self.approver, self.org_a, rid, "why")

    def test_changing_decision_clears_remediation(self):
        review = self._started()
        rid = review["id"]
        eli = self._item(review, "eli@example.test")
        api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "revoke", "gone")
        api.confirm_remediation(self.store, self.admin, self.org_a, rid, eli["id"], "done")
        again = api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "modify", "downgrade")
        self.assertIsNone(again["item"]["remediation_confirmed_at"])
        self.assertTrue(again["item"]["awaiting_remediation"])

    def test_cancel_requires_reason(self):
        review = self._create()
        with self.assertRaises(ValidationError):
            api.cancel_review(self.store, self.admin, self.org_a, review["id"], " ")
        self.assertEqual(api.cancel_review(self.store, self.admin, self.org_a, review["id"], "Out of scope")["status"], "cancelled")

    # ---- CSV
    def _csv_review(self):
        return self._create(source="csv_import", system="Support desk")

    def _started_csv(self, text):
        review = self._csv_review()
        api.import_items(self.store, self.admin, self.org_a, review["id"], text, dry_run=False)
        return api.start_review(self.store, self.admin, self.org_a, review["id"])

    def test_csv_rows_without_an_email_still_match_the_actor_by_name_or_account(self):
        review = self._started_csv(
            "account,name,email,access_level\n"
            "ada,,,Admin\n"            # the account is the local part of Ada's email
            "svc-ada,ADA admin,,Agent\n"  # the name matches Ada's, any case
            "svc-other,Someone Else,,Agent\n"
        )
        rid = review["id"]
        by_account = {item["account_identifier"]: item for item in review["items"]}
        self.assertTrue(by_account["ada"]["is_self"])
        self.assertTrue(by_account["svc-ada"]["is_self"])
        self.assertFalse(by_account["svc-other"]["is_self"])
        for account in ("ada", "svc-ada"):
            with self.assertRaises(PermissionError_, msg=account):
                api.decide(self.store, self.admin, self.org_a, rid, by_account[account]["id"], "keep", "")
        self.assertEqual(
            api.decide(self.store, self.approver, self.org_a, rid, by_account["ada"]["id"], "keep", "")["item"]["decision"], "keep")

    def test_the_person_who_decided_cannot_confirm_the_remediation(self):
        review = self._started()
        rid = review["id"]
        eli = self._item(review, "eli@example.test")
        api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "revoke", "gone")
        with self.assertRaises(PermissionError_):
            api.confirm_remediation(self.store, self.approver, self.org_a, rid, eli["id"], "done by me")
        shown = self._item(api.get_review(self.store, self.approver, self.org_a, rid), "eli@example.test")
        self.assertFalse(shown["can"]["confirm_remediation"]["allowed"])
        self.assertIn("decision", shown["can"]["confirm_remediation"]["reason"])
        confirmed = api.confirm_remediation(self.store, self.admin, self.org_a, rid, eli["id"], "Disabled in console")
        self.assertIsNotNone(confirmed["item"]["remediation_confirmed_at"])

    def test_only_a_reviewer_or_approver_can_confirm_remediation(self):
        owner = create_user(self.store, self.admin, self.org_a, {"name": "Olly Owner", "email": "olly@example.test", "role": "owner"})
        owner_actor = self.store.actor_from_user_id(org_id=self.org_a, user_id=owner["id"])
        review = self._started()
        rid = review["id"]
        eli = self._item(review, "eli@example.test")
        api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "revoke", "gone")
        with self.assertRaises(PermissionError_):
            api.confirm_remediation(self.store, owner_actor, self.org_a, rid, eli["id"], "done")

    def test_changing_only_the_reason_clears_the_remediation(self):
        review = self._started()
        rid = review["id"]
        eli = self._item(review, "eli@example.test")
        api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "revoke", "gone")
        api.confirm_remediation(self.store, self.admin, self.org_a, rid, eli["id"], "done")
        same = api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "revoke", "gone")
        self.assertIsNotNone(same["item"]["remediation_confirmed_at"], "an identical decision keeps the confirmation")
        again = api.decide(self.store, self.approver, self.org_a, rid, eli["id"], "revoke", "a different reason")
        self.assertIsNone(again["item"]["remediation_confirmed_at"])
        self.assertTrue(again["item"]["awaiting_remediation"])

    def test_a_case_duplicate_is_a_row_error_not_a_server_error(self):
        review = self._csv_review()
        rid = review["id"]
        text = "account,name\nSVC-A,One\nsvc-a,Two\n"
        preview = api.import_items(self.store, self.admin, self.org_a, rid, text, dry_run=True)
        self.assertEqual(preview["totals"]["error"], 1)
        # If the planner's duplicate check ever disagrees with the database index, the unique
        # violation is still a validation error and nothing is saved.
        with mock.patch.object(api, "_db_lower", lambda connection, values: {value: value for value in values}):
            with self.assertRaises(ValidationError):
                api.import_items(self.store, self.admin, self.org_a, rid, text, dry_run=False)
        self.assertEqual(api.get_review(self.store, self.admin, self.org_a, rid)["progress"]["total"], 0)

    def test_csv_validation(self):
        review = self._csv_review()
        rid = review["id"]
        bad = [
            ("", "empty"),
            ("name,email\nA,a@x.test\n", "missing account column"),
            ("account\n", "header only"),
            ("account\x00,name\nx,y\n", "binary"),
            ("account,account\nx,y\n", "duplicate column"),
            ("x" * (api.MAX_BYTES + 1), "too large"),
        ]
        for text, label in bad:
            with self.subTest(label):
                with self.assertRaises(ValidationError):
                    api.import_items(self.store, self.admin, self.org_a, rid, text, dry_run=True)
        with self.assertRaises(ValidationError):
            api.import_items(self.store, self.admin, self.org_a, rid, 123, dry_run=True)

    def test_csv_preview_then_commit_is_all_or_nothing(self):
        review = self._csv_review()
        rid = review["id"]
        text = "Account,Name,Email,Access Level,Extra\nsvc-a,Svc A,,Admin,zz\neli@example.test,Eli,eli@example.test,Agent,\nsvc-a,Dup,,Agent,\n,NoAcct,,,\n"
        preview = api.import_items(self.store, self.admin, self.org_a, rid, text, dry_run=True)
        self.assertEqual(preview["totals"]["error"], 2)
        self.assertEqual(preview["totals"]["add"], 2)
        self.assertEqual(preview["ignored_columns"], ["Extra"])
        self.assertEqual(api.get_review(self.store, self.admin, self.org_a, rid)["progress"]["total"], 0)  # preview wrote nothing
        with self.assertRaises(ValidationError):
            api.import_items(self.store, self.admin, self.org_a, rid, text, dry_run=False)
        self.assertEqual(api.get_review(self.store, self.admin, self.org_a, rid)["progress"]["total"], 0)
        good = "account,name,email,access_level\nsvc-a,Svc A,,Admin\neli@example.test,Eli,eli@example.test,Agent\n"
        result = api.import_items(self.store, self.admin, self.org_a, rid, good, dry_run=False)
        self.assertTrue(result["applied"])
        self.assertEqual(result["totals"]["matched"], 1)
        self.assertEqual(api.get_review(self.store, self.admin, self.org_a, rid)["progress"]["total"], 2)

    def test_import_refused_for_other_source(self):
        review = self._create()
        with self.assertRaises(ConflictError):
            api.import_items(self.store, self.admin, self.org_a, review["id"], "account\nx\n", dry_run=True)

    def test_export_neutralizes_formulas(self):
        review = self._csv_review()
        rid = review["id"]
        api.import_items(self.store, self.admin, self.org_a, rid,
                         "account,name,email,access_level\n=cmd|' /C calc'!A0,+Evil,,@SUM(1)\n", dry_run=False)
        exported = api.export_review(self.store, self.auditor, self.org_a, rid)
        lines = exported["content"].splitlines()
        self.assertEqual(len(lines), 2)
        for cell in ("=cmd", "+Evil", "@SUM"):
            self.assertNotIn("," + cell, exported["content"])
            self.assertNotIn("\r\n" + cell, exported["content"])
        self.assertIn("'=cmd", exported["content"])
        with self.assertRaises(ValidationError):
            api.export_review(self.store, self.auditor, self.org_a, rid, "xlsx")

    # ---- grants and leaver finding
    def test_grants_source_needs_grants(self):
        review = self._create(source="access_grants", system="GitHub")
        with self.assertRaises(ValidationError):
            api.populate(self.store, self.admin, self.org_a, review["id"])

    def test_leaver_marked_keep_is_flagged(self):
        with self.store.write(self.admin, "test.offboard", "user", self.employee.user_id, org_id=self.org_a) as connection:
            connection.execute("UPDATE users SET employment_status = 'offboarded', active = 0 WHERE id = %s AND org_id = %s",
                               (self.employee.user_id, self.org_a))
        review = self._started()
        eli = self._item(review, "eli@example.test")
        self.assertEqual(eli["leaver_status"], "terminated")
        after = api.decide(self.store, self.approver, self.org_a, review["id"], eli["id"], "keep", "")
        self.assertTrue(after["item"]["flagged"])

    # ---- isolation
    def test_isolated_per_org(self):
        review = self._create()
        self.assertEqual(api.list_reviews(self.store, self.admin_b, self.org_b), [])
        from src.appstore.errors import NotFoundError
        with self.assertRaises(NotFoundError):
            api.get_review(self.store, self.admin_b, self.org_b, review["id"])
        with self.assertRaises(NotFoundError):
            api.start_review(self.store, self.admin_b, self.org_b, review["id"])


class AccessReviewsRlsTestCase(unittest.TestCase):
    """The runtime role sees only its org's rows, and a cross-org insert is refused."""

    def test_rls_isolation(self):
        dsn = test_dsn()
        migrated_database(dsn)
        seed = AppStore(dsn)
        seed.migrate()
        app = AppStore(pg_helper.test_app_dsn())
        with seed.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                org_b = str(cur.fetchone()["id"])
            connection.commit()
        a = bootstrap_admin(seed, "Ada", "ada@example.test", "hunter2fooBar!", org_id=org_a)
        actor_a = app.actor_from_user_id(org_id=org_a, user_id=a["id"])
        bootstrap_admin(seed, "Bea", "bea@example.test", "hunter2fooBar!", org_id=org_b)
        created = api.create_review(app, actor_a, org_a, {
            "title": "T", "system_name": "S", "source": "csv_import", "reviewer_user_id": a["id"], "due_on": _due(),
        })
        with app.read(org_id=org_b) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) AS n FROM access_reviews").fetchone()["n"], 0)
        with app.read(org_id=org_a) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) AS n FROM access_reviews").fetchone()["n"], 1)
        with self.assertRaises(Exception):
            with app.write(actor_a, "t", "access_review", "x", org_id=org_b) as connection:
                connection.execute(
                    "INSERT INTO access_reviews (org_id, title, system_name, source, reviewer_user_id, due_on, created_at, updated_at) "
                    "VALUES (%s, 't', 's', 'csv_import', %s, '2030-01-01', 'n', 'n')", (org_a, a["id"]))
        self.assertTrue(created["id"])


if __name__ == "__main__":
    unittest.main()
