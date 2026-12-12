"""Questionnaire CSV import and CSV/JSON export (questionnaires.py)."""

import csv
import io
import json
import unittest

from src.api.routes import build_router
from src.api.router import Request
from src.appstore import questionnaires as api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import seeded_database, test_dsn


class QuestionnaireImportExportTestCase(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        self.org_a = seeded_database(self.dsn)
        self.store = AppStore(self.dsn)
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()
        self.admin = self.store.actor_from_user_id(org_id=self.org_a, user_id="venkatesh")
        self.approver = self.store.actor_from_user_id(org_id=self.org_a, user_id="alex-kennedy")
        self.employee = self.store.actor_from_user_id(org_id=self.org_a, user_id="ben-aldridge")
        # Sample user ids are global, so org B's admin is inserted directly.
        with self.store.write(
            Actor.system(), "test.seed_user", "user", "admin-b", org_id=self.org_b, summary="test setup",
        ) as connection:
            connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, 1, 'user', %s)",
                ("admin-b", self.org_b, "Org B Admin", "admin-b@example.test", "admin", "Admin", "2024-01-01T00:00:00Z"),
            )
        self.admin_b = self.store.actor_from_user_id(org_id=self.org_b, user_id="admin-b")
        self.questionnaire = api.create_questionnaire(self.store, self.admin, self.org_a, {
            "title": "Acme Security Review", "prompts": ["Do you encrypt data at rest?"],
        })
        self.qid = self.questionnaire["id"]

    def prompts(self, actor=None, org_id=None, qid=None):
        record = api.get_questionnaire(self.store, actor or self.admin, org_id or self.org_a, qid or self.qid)
        return [item["prompt"] for item in record["items"]]

    def audit_events(self, action):
        with self.store.read(org_id=self.org_a) as connection:
            return connection.execute(
                "SELECT summary, detail FROM audit_events WHERE org_id = %s AND action = %s AND entity_id = %s",
                (self.org_a, action, self.qid),
            ).fetchall()

    # ------------------------------------------------------------------ import

    def test_takes_the_column_named_question(self):
        text = "ID,Question,Answer\n1,Is MFA required for administrators?,\n2,Do you run penetration tests?,Yes\n"
        result = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(2, result["added"])
        self.assertEqual(0, result["skipped_duplicates"])
        self.assertEqual(0, result["skipped_blank"])
        self.assertEqual(
            ["Do you encrypt data at rest?", "Is MFA required for administrators?", "Do you run penetration tests?"],
            self.prompts(),
        )
        self.assertEqual(3, result["questionnaire"]["item_total"])
        # Appended after the existing question, in file order, unanswered.
        items = result["questionnaire"]["items"]
        self.assertEqual([0, 1, 2], [item["position"] for item in items])
        self.assertEqual({"unanswered"}, {item["status"] for item in items})

    def test_header_matching_ignores_case_and_prefers_the_question_text_over_its_id(self):
        text = "Question ID,QUESTION TEXT\nQ1,Is data backed up daily?\n"
        result = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(1, result["added"])
        self.assertIn("Is data backed up daily?", self.prompts())
        self.assertNotIn("Q1", self.prompts())

    def test_headerless_file_uses_the_first_column(self):
        text = "Is MFA required for administrators?,ignored\nDo you run penetration tests?,also ignored\n"
        result = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(2, result["added"])
        self.assertEqual(
            ["Do you encrypt data at rest?", "Is MFA required for administrators?", "Do you run penetration tests?"],
            self.prompts(),
        )

    def test_a_question_mentioning_questions_is_not_mistaken_for_a_header(self):
        text = "How do you handle customer questions about security?\nDo you run penetration tests?\n"
        result = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(2, result["added"])

    def test_blank_cells_are_skipped_and_counted_and_text_is_trimmed(self):
        text = '﻿Question\n  Is MFA required?  \n\n"   "\n,extra\nDo you log access?\n'
        result = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(2, result["added"])
        self.assertEqual(3, result["skipped_blank"])
        self.assertEqual(["Do you encrypt data at rest?", "Is MFA required?", "Do you log access?"], self.prompts())

    def test_duplicates_of_held_questions_and_within_the_file_are_skipped(self):
        text = (
            "Question\n"
            "DO YOU ENCRYPT DATA AT REST?\n"       # already held, different case
            "Is MFA required?\n"
            "is mfa   required?\n"                 # repeated in the file, different case and spacing
            "Do you log access?\n"
        )
        result = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(2, result["added"])
        self.assertEqual(2, result["skipped_duplicates"])
        self.assertEqual(["Do you encrypt data at rest?", "Is MFA required?", "Do you log access?"], self.prompts())

        again = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(0, again["added"])
        self.assertEqual(4, again["skipped_duplicates"])
        self.assertEqual(3, len(self.prompts()))

    def test_one_import_adds_at_most_500_and_reports_the_rest(self):
        text = "Question\n" + "".join("Question number %d?\n" % n for n in range(api.IMPORT_LIMIT + 20))
        result = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(api.IMPORT_LIMIT, result["added"])
        self.assertEqual(20, result["skipped_over_limit"])
        self.assertEqual(api.IMPORT_LIMIT + 1, result["questionnaire"]["item_total"])

        # Importing the same file again carries on where the first stopped.
        rest = api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(20, rest["added"])
        self.assertEqual(api.IMPORT_LIMIT, rest["skipped_duplicates"])
        self.assertEqual(0, rest["skipped_over_limit"])

    def test_the_whole_file_lands_in_one_audited_transaction(self):
        api.import_items(self.store, self.admin, self.org_a, self.qid, "Question\nA?\nB?\nA?\n\n")
        events = self.audit_events("questionnaire.import_items")
        self.assertEqual(1, len(events))
        detail = events[0]["detail"]
        detail = json.loads(detail) if isinstance(detail, str) else detail
        self.assertEqual(
            {"added": 2, "skipped_duplicates": 1, "skipped_blank": 1, "skipped_over_limit": 0}, detail,
        )

    def test_a_question_too_long_to_show_refuses_the_file_and_adds_nothing(self):
        text = "Question\nShort one?\n%s\n" % ("x" * (api.MAX_PROMPT_LENGTH + 1))
        with self.assertRaises(ValidationError):
            api.import_items(self.store, self.admin, self.org_a, self.qid, text)
        self.assertEqual(["Do you encrypt data at rest?"], self.prompts())

    def test_the_csv_field_must_be_text(self):
        with self.assertRaises(ValidationError):
            api.import_items(self.store, self.admin, self.org_a, self.qid, ["Is MFA required?"])

    def test_refused_on_a_submitted_questionnaire_like_adding_one_question(self):
        record = api.get_questionnaire(self.store, self.admin, self.org_a, self.qid)
        item_id = record["items"][0]["id"]
        api.answer_item(self.store, self.admin, self.org_a, item_id, "Yes, AES-256.")
        api.approve_item(self.store, self.approver, self.org_a, item_id)
        api.submit(self.store, self.approver, self.org_a, self.qid)

        with self.assertRaises(ConflictError):
            api.add_item(self.store, self.admin, self.org_a, self.qid, "Is MFA required?")
        with self.assertRaises(ConflictError):
            api.import_items(self.store, self.admin, self.org_a, self.qid, "Question\nIs MFA required?\n")
        self.assertEqual(["Do you encrypt data at rest?"], self.prompts())
        self.assertEqual([], self.audit_events("questionnaire.import_items"))

    def test_refused_for_a_role_without_write(self):
        with self.assertRaises(PermissionError_):
            api.import_items(self.store, self.employee, self.org_a, self.qid, "Question\nIs MFA required?\n")
        self.assertEqual(["Do you encrypt data at rest?"], self.prompts())

    def test_add_item_still_appends_one_question(self):
        record = api.add_item(self.store, self.admin, self.org_a, self.qid, "  Is MFA required?  ")
        self.assertEqual(["Do you encrypt data at rest?", "Is MFA required?"], [i["prompt"] for i in record["items"]])
        self.assertEqual([0, 1], [i["position"] for i in record["items"]])
        with self.assertRaises(ValidationError):
            api.add_item(self.store, self.admin, self.org_a, self.qid, "   ")

    def test_route_wiring_and_permissions(self):
        router = build_router()
        path = "/api/v1/questionnaires/%s/import" % self.qid
        handler, params = router.resolve("POST", path)
        request = Request("POST", path, params, {}, {"csv": "Question\nIs MFA required?\n"}, self.admin, self.store)
        status, payload = handler(request)
        self.assertEqual(200, status)
        self.assertEqual(1, payload["added"])

        denied = Request("POST", path, params, {}, {"csv": "Question\nX?\n"}, self.employee, self.store)
        with self.assertRaises(PermissionError_):
            handler(denied)

        export_path = "/api/v1/questionnaires/%s/export" % self.qid
        handler, params = router.resolve("GET", export_path)
        status, payload = handler(Request("GET", export_path, params, {"format": ["json"]}, {}, self.admin, self.store))
        self.assertEqual(200, status)
        self.assertEqual("json", payload["format"])
        with self.assertRaises(PermissionError_):
            handler(Request("GET", export_path, params, {"format": ["csv"]}, {}, self.employee, self.store))

    # ------------------------------------------------------------------ export

    def answered(self):
        """One approved library answer, one freehand draft, one unanswered."""
        from src.appstore import answers as answer_api
        library = answer_api.list_answers(self.store, self.admin, self.org_a)
        approved = next(answer for answer in library if answer["status"] == "approved")
        api.import_items(self.store, self.admin, self.org_a, self.qid, "Question\nIs MFA required?\nDo you log access?\n")
        items = api.get_questionnaire(self.store, self.admin, self.org_a, self.qid)["items"]
        api.answer_item(self.store, self.admin, self.org_a, items[0]["id"], approved["answer"], approved["id"])
        api.approve_item(self.store, self.approver, self.org_a, items[0]["id"])
        api.answer_item(self.store, self.admin, self.org_a, items[1]["id"], "=HYPERLINK(\"http://x\")")
        return approved

    def test_csv_export_has_the_columns_and_every_question(self):
        approved = self.answered()
        result = api.export_questionnaire(self.store, self.admin, self.org_a, self.qid, "csv")
        self.assertEqual("csv", result["format"])
        self.assertTrue(result["filename"].startswith("nullexpert-questionnaire-%s-" % self.qid))
        self.assertTrue(result["filename"].endswith(".csv"))
        rows = list(csv.reader(io.StringIO(result["content"])))
        self.assertEqual(["Question", "Answer", "Status", "Approved by", "Approved at", "Library answer"], rows[0])
        self.assertEqual(4, len(rows))
        first, second, third = rows[1:]
        self.assertEqual(["Do you encrypt data at rest?", approved["answer"], "approved", "Alex Kennedy"], first[:4])
        self.assertTrue(first[4])
        self.assertEqual(approved["id"], first[5])
        self.assertEqual(["Do you log access?", "", "unanswered", "", "", ""], third)
        self.assertEqual(["Is MFA required?", "drafted"], [second[0], second[2]])
        self.assertEqual(3, result["meta"]["row_count"])
        self.assertEqual(1, result["meta"]["approved_count"])

    def test_csv_export_escapes_cells_a_spreadsheet_would_run_as_formulas(self):
        self.answered()
        for prompt in ("+SUM(A1:A9)", "-2+3", "@cmd", "\tTabbed"):
            api.add_item(self.store, self.admin, self.org_a, self.qid, "Safe " + prompt)
        record = api.get_questionnaire(self.store, self.admin, self.org_a, self.qid)
        with self.store.write(self.admin, "test.raw", "questionnaire", self.qid, org_id=self.org_a) as connection:
            # add_item trims, so write leading formula characters directly.
            for item in record["items"]:
                if item["prompt"].startswith("Safe "):
                    connection.execute(
                        "UPDATE questionnaire_items SET prompt = %s WHERE id = %s AND org_id = %s",
                        (item["prompt"][5:], item["id"], self.org_a),
                    )
        content = api.export_questionnaire(self.store, self.admin, self.org_a, self.qid, "csv")["content"]
        rows = list(csv.reader(io.StringIO(content)))
        cells = [cell for row in rows[1:] for cell in row]
        self.assertIn("'=HYPERLINK(\"http://x\")", cells)
        for prompt in ("+SUM(A1:A9)", "-2+3", "@cmd", "\tTabbed"):
            self.assertIn("'" + prompt, cells)
        self.assertFalse([cell for cell in cells if cell[:1] in ("=", "+", "-", "@", "\t")])

    def test_json_export_carries_the_rows_unescaped_and_says_what_it_is(self):
        approved = self.answered()
        result = api.export_questionnaire(self.store, self.admin, self.org_a, self.qid, "json")
        self.assertTrue(result["filename"].endswith(".json"))
        document = json.loads(result["content"])
        self.assertEqual(self.qid, document["questionnaire"]["questionnaire_id"])
        self.assertEqual("user", document["questionnaire"]["origin"])
        self.assertEqual(3, len(document["rows"]))
        first = document["rows"][0]
        self.assertEqual("Do you encrypt data at rest?", first["Question"])
        self.assertEqual("approved", first["Status"])
        self.assertEqual("Alex Kennedy", first["Approved by"])
        self.assertEqual(approved["id"], first["Library answer"])
        # JSON is not opened by a spreadsheet, so the answer is exactly what was written.
        self.assertEqual("=HYPERLINK(\"http://x\")", document["rows"][1]["Answer"])
        self.assertIsNone(document["rows"][2]["Library answer"])

    def test_a_sample_questionnaire_export_says_it_is_sample_data(self):
        sample = next(
            record for record in api.list_questionnaires(self.store, self.admin, self.org_a)
            if record["origin"] == "sample"
        )
        meta = api.export_questionnaire(self.store, self.admin, self.org_a, sample["id"], "json")["meta"]
        self.assertEqual("sample", meta["origin"])
        self.assertIn("not a reply to a customer", meta["note"])

    def test_export_refuses_an_unknown_format_and_a_role_without_read(self):
        with self.assertRaises(ValidationError):
            api.export_questionnaire(self.store, self.admin, self.org_a, self.qid, "pdf")
        with self.assertRaises(PermissionError_):
            api.export_questionnaire(self.store, self.employee, self.org_a, self.qid, "csv")

    def test_a_submitted_questionnaire_can_still_be_exported(self):
        item_id = api.get_questionnaire(self.store, self.admin, self.org_a, self.qid)["items"][0]["id"]
        api.answer_item(self.store, self.admin, self.org_a, item_id, "Yes, AES-256.")
        api.approve_item(self.store, self.approver, self.org_a, item_id)
        api.submit(self.store, self.approver, self.org_a, self.qid)
        result = api.export_questionnaire(self.store, self.admin, self.org_a, self.qid, "csv")
        self.assertIn("Yes, AES-256.", result["content"])

    # ------------------------------------------------------------ org isolation

    def test_another_org_cannot_import_into_or_export_this_questionnaire(self):
        with self.assertRaises(NotFoundError):
            api.import_items(self.store, self.admin_b, self.org_b, self.qid, "Question\nPlanted?\n")
        with self.assertRaises(NotFoundError):
            api.export_questionnaire(self.store, self.admin_b, self.org_b, self.qid, "csv")
        self.assertNotIn("Planted?", self.prompts())

    def test_each_org_imports_and_exports_only_its_own_questions(self):
        other = api.create_questionnaire(self.store, self.admin_b, self.org_b, {"title": "Globex Vendor Review"})
        result = api.import_items(
            self.store, self.admin_b, self.org_b, other["id"], "Question\nDo you encrypt data at rest?\nOrg B only?\n",
        )
        self.assertEqual(2, result["added"])
        self.assertEqual(0, result["skipped_duplicates"])
        self.assertEqual(["Do you encrypt data at rest?"], self.prompts())
        exported = json.loads(api.export_questionnaire(self.store, self.admin_b, self.org_b, other["id"], "json")["content"])
        self.assertEqual(["Do you encrypt data at rest?", "Org B only?"], [row["Question"] for row in exported["rows"]])
        with self.assertRaises(NotFoundError):
            api.export_questionnaire(self.store, self.admin, self.org_a, other["id"], "csv")


if __name__ == "__main__":
    unittest.main()
