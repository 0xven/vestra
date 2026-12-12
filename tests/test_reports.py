import csv
import io
import json
import unittest

from src.appstore import reports as api
from src.appstore import seed as seeder
from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class ReportsTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrated_database(test_dsn())
        owner = AppStore(test_dsn())
        owner.migrate()
        with owner.read(org_id=None) as connection:
            cls.org = str(connection.execute("INSERT INTO org (name) VALUES ('Org') RETURNING id").fetchone()["id"])
            connection.commit()
        seeder.seed(owner, org_id=cls.org)
        cls.store = AppStore(test_app_dsn())

    def setUp(self):
        self.admin = self.store.actor_from_user_id(self.org, "venkatesh")
        self.author = self.store.actor_from_user_id(self.org, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org, "dana-reed")

    def test_a_formula_looking_cell_is_exported_as_text(self):
        from src.appstore import risks as risk_api
        from src.appstore.spreadsheet import spreadsheet_safe

        self.assertEqual(spreadsheet_safe("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")")
        self.assertEqual(spreadsheet_safe(-4), -4)
        self.assertEqual(spreadsheet_safe(None), "")
        scenario = "=HYPERLINK(\"https://example.test\",\"open\")"
        risk_api.create_risk(self.store, self.admin, self.org, {"scenario": scenario})
        result = api.generate(self.store, self.admin, self.org, "risk-register", "csv")
        rows = list(csv.DictReader(io.StringIO(result["content"])))
        cells = [row["Scenario"] for row in rows]
        self.assertIn("'" + scenario, cells)
        self.assertNotIn(scenario, cells)

    def test_every_report_generates_from_live_records(self):
        for report in api.REPORTS:
            period = "year" if report["periodic"] else None
            result = api.generate(self.store, self.admin, self.org, report["key"], "csv", period)
            parsed = list(csv.reader(io.StringIO(result["content"])))
            self.assertEqual(parsed[0], [name for name, _ in report["columns"]], report["key"])
            self.assertEqual(len(parsed) - 1, result["run"]["row_count"], report["key"])

    def test_csv_rows_match_the_register(self):
        from src.appstore import vulnerabilities as vuln_api
        open_findings = vuln_api.list_findings(self.store, self.admin, self.org, include_closed=False)
        result = api.generate(self.store, self.author, self.org, "vulnerability-sla", "csv")
        identifiers = [row["Identifier"] for row in csv.DictReader(io.StringIO(result["content"]))]
        self.assertEqual(sorted(identifiers), sorted(item["identifier"] for item in open_findings))

    def test_json_output_flags_sample_rows(self):
        result = api.generate(self.store, self.author, self.org, "ai-inventory", "json")
        payload = json.loads(result["content"])
        self.assertEqual(payload["report"]["period"], "snapshot")
        self.assertGreater(payload["report"]["sample_rows"], 0)
        self.assertIn("not audit evidence", payload["report"]["note"])

    def test_periodic_reports_need_a_period(self):
        with self.assertRaises(ValidationError):
            api.generate(self.store, self.admin, self.org, "access-decisions", "csv")
        with self.assertRaises(ValidationError):
            api.generate(self.store, self.admin, self.org, "control-readiness", "pdf")
        with self.assertRaises(NotFoundError):
            api.generate(self.store, self.admin, self.org, "made-up", "csv")

    def test_roles_gate_generation_and_the_audit_trail(self):
        with self.assertRaises(PermissionError_):
            api.generate(self.store, self.employee, self.org, "risk-register", "csv")
        with self.assertRaises(PermissionError_):
            api.generate(self.store, self.author, self.org, "audit-trail", "csv", "last_30")
        listed = {item["key"]: item for item in api.list_reports(self.store, self.author, self.org)}
        self.assertFalse(listed["audit-trail"]["can_run"]["allowed"])
        self.assertTrue(listed["risk-register"]["can_run"]["allowed"])

    def test_runs_are_kept_and_can_be_downloaded_again(self):
        result = api.generate(self.store, self.author, self.org, "asset-inventory", "csv")
        run = api.get_run(self.store, self.author, self.org, result["run"]["id"])
        self.assertEqual(run["content"], result["content"])
        self.assertEqual(run["generated_by_name"], "Priya Raman")
        recent = api.list_runs(self.store, self.author, self.org)
        self.assertEqual(recent[0]["id"], result["run"]["id"])
        self.assertNotIn("content", recent[0])
        listed = {item["key"]: item for item in api.list_reports(self.store, self.author, self.org)}
        self.assertEqual(listed["asset-inventory"]["last_run"]["id"], result["run"]["id"])

    def test_an_author_cannot_read_an_audit_trail_run(self):
        run = api.generate(self.store, self.admin, self.org, "audit-trail", "csv", "last_30")["run"]
        with self.assertRaises(PermissionError_):
            api.get_run(self.store, self.author, self.org, run["id"])
        self.assertNotIn(run["id"], [item["id"] for item in api.list_runs(self.store, self.author, self.org)])


if __name__ == "__main__":
    unittest.main()
