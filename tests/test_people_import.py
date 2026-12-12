"""Personnel CSV import (people_import.py): parsing, per-row plans, dry run, commit."""

import json
import unittest

from src.api.router import Request
from src.api.routes import build_router
from src.appstore import people as people_api
from src.appstore import people_import as api
from src.appstore import roles as roles_api
from src.appstore import seed as seeder
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn

HEADER = "name,email,title,department,manager_email,employment_type,started_at,role\n"
ROUTE = "/api/v1/people/import"


def csv_text(*rows: str, header: str = HEADER) -> str:
    return header + "".join(row + "\n" for row in rows)


def fresh_org():
    """A migrated database with one seeded org, the sample people included."""
    dsn = test_dsn()
    migrated_database(dsn)
    store = AppStore(dsn)
    store.migrate()
    with store.read(org_id=None) as connection:
        org_id = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
        connection.commit()
    seeder.seed(store, org_id=org_id)
    return store, org_id


class ImportTestCase(unittest.TestCase):
    def actors(self):
        self.admin = self.store.actor_from_user_id(self.org_id, "venkatesh")
        self.owner = self.store.actor_from_user_id(self.org_id, "priya-raman")
        self.employee = self.store.actor_from_user_id(self.org_id, "ben-aldridge")

    def preview(self, text, actor=None, update_existing=False):
        return api.import_people(self.store, actor or self.admin, self.org_id, text,
                                 dry_run=True, update_existing=update_existing)

    def commit(self, text, actor=None, update_existing=False, store=None):
        return api.import_people(store or self.store, actor or self.admin, self.org_id, text,
                                 dry_run=False, update_existing=update_existing)

    def by_row(self, result):
        return {entry["row"]: entry for entry in result["results"]}

    def user(self, email):
        with self.store.read(org_id=self.org_id) as connection:
            return connection.execute(
                "SELECT * FROM users WHERE org_id = %s AND email = %s", (self.org_id, email)
            ).fetchone()

    def counts(self):
        with self.store.read(org_id=self.org_id) as connection:
            return (
                connection.execute("SELECT COUNT(*) AS n FROM users WHERE org_id = %s", (self.org_id,)).fetchone()["n"],
                connection.execute("SELECT COUNT(*) AS n FROM audit_events WHERE org_id = %s",
                                   (self.org_id,)).fetchone()["n"],
            )

    def import_events(self):
        with self.store.read(org_id=self.org_id) as connection:
            return connection.execute(
                "SELECT * FROM audit_events WHERE org_id = %s AND action = 'person.import'", (self.org_id,)
            ).fetchall()


class PreviewTests(ImportTestCase):
    """Every test here previews or is refused, so nothing is written and the
    class shares one seeded org (checked by `test_a_dry_run_writes_nothing`)."""

    @classmethod
    def setUpClass(cls):
        cls.store, cls.org_id = fresh_org()

    def setUp(self):
        self.actors()

    def test_a_dry_run_writes_nothing_and_returns_the_full_shape(self):
        before = self.counts()
        result = self.preview(csv_text("Casey Lin,casey.lin@example.test,Analyst,Finance,,,,"))
        self.assertEqual(before, self.counts())
        self.assertEqual(
            {"dry_run", "update_existing", "applied", "columns", "ignored_columns", "results", "totals"}, set(result),
        )
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["applied"])
        self.assertEqual(
            [{"row": 2, "email": "casey.lin@example.test", "name": "Casey Lin", "action": "create", "messages": []}],
            result["results"],
        )
        self.assertEqual({"rows": 1, "create": 1, "update": 0, "skip": 0, "error": 0, "blank": 0}, result["totals"])

    def test_headers_match_without_case_or_spaces_and_unknown_columns_are_ignored(self):
        text = " Name ,EMAIL,Manager Email,Favourite colour\nCasey Lin,Casey.Lin@Example.test,venkatesh@example.test,Blue\n"
        result = self.preview(text)
        self.assertEqual(["name", "email", "manager_email"], result["columns"])
        self.assertEqual(["Favourite colour"], result["ignored_columns"])
        [row] = result["results"]
        self.assertEqual(("create", "casey.lin@example.test"), (row["action"], row["email"]))

    def test_a_known_email_is_skipped_unless_updating_is_asked_for(self):
        result = self.preview(csv_text("Casey Lin,casey.lin@example.test", "Ben Aldridge,BEN.ALDRIDGE@example.test"))
        rows = self.by_row(result)
        self.assertEqual("create", rows[2]["action"])
        self.assertEqual("skip", rows[3]["action"])
        self.assertIn("Already in Personnel", rows[3]["messages"][0])

    def test_updating_names_the_profile_fields_and_says_the_role_and_name_stay(self):
        text = csv_text(
            "Benjamin Aldridge,ben.aldridge@example.test,Senior Account Manager,Sales,,,,admin",
            # Every profile cell blank or already held: nothing to change.
            "Alex Kennedy,alex.kennedy@example.test,,,,,,",
        )
        rows = self.by_row(self.preview(text, update_existing=True))
        self.assertEqual("update", rows[2]["action"])
        self.assertEqual([
            "Updates title and department",
            "Role stays Employee. An import never changes a role.",
            "Name stays Ben Aldridge. An import never changes a name.",
        ], rows[2]["messages"])
        self.assertEqual(("skip", ["Already up to date"]), (rows[3]["action"], rows[3]["messages"]))

    def test_a_duplicate_email_in_the_file_is_an_error_on_the_later_row(self):
        rows = self.by_row(self.preview(csv_text("Casey Lin,casey@example.test", "Casey Again,Casey@Example.test")))
        self.assertEqual("create", rows[2]["action"])
        self.assertEqual(("error", ["Row 2 already has this email address"]), (rows[3]["action"], rows[3]["messages"]))

    def test_manager_email_resolves_against_people_and_earlier_rows_only(self):
        text = csv_text(
            "Casey Lin,casey@example.test,,,venkatesh@example.test",
            "Dev Patel,dev@example.test,,,casey@example.test",
            "Eli Stone,eli@example.test,,,finn@example.test",
            "Finn Wu,finn@example.test",
            "Gia Park,gia@example.test,,,nobody@example.test",
            "Hal Ito,hal@example.test,,,HAL@example.test",
        )
        rows = self.by_row(self.preview(text))
        self.assertEqual(["create", "create", "error", "create", "error", "error"],
                         [rows[number]["action"] for number in range(2, 8)])
        self.assertIn("added on row 5, later in the file", rows[4]["messages"][0])
        self.assertIn("No one in Personnel or earlier in the file", rows[6]["messages"][0])
        self.assertEqual(["A person cannot manage themselves"], rows[7]["messages"])

    def test_a_role_the_actor_cannot_assign_is_a_row_error_not_a_refusal(self):
        text = csv_text("Casey Lin,casey@example.test,,,,,,Admin", "Dev Patel,dev@example.test,,,,,,owner",
                        "Eli Stone,eli@example.test,,,,,,wizard")
        rows = self.by_row(self.preview(text, actor=self.owner))
        self.assertEqual("error", rows[2]["action"])
        self.assertIn("You cannot assign the role 'Admin'", rows[2]["messages"][0])
        self.assertEqual("create", rows[3]["action"])
        self.assertEqual(["Unknown role 'wizard'"], rows[4]["messages"])
        # The admin holds every permission, so the same file only trips on the unknown role.
        self.assertEqual(["create", "create", "error"],
                         [entry["action"] for entry in self.preview(text)["results"]])

    def test_row_rules_are_the_add_person_rules(self):
        long_name = "N" * 161
        text = csv_text(
            ",nameless@example.test",
            "No Email,not-an-address",
            "%s,long@example.test" % long_name,
            "Fran Kim,fran@example.test,,,,freelance",
            "Gus Roe,gus@example.test,,,,Contractor,2024-03-01",
            "Ida Moss,ida@example.test,,,,,2024-13-01",
            "Jo Lee,jo@example.test,,,,,1/5/2024",
        )
        rows = self.by_row(self.preview(text))
        self.assertEqual(["A person needs a name"], rows[2]["messages"])
        self.assertEqual(["A person needs a valid email address"], rows[3]["messages"])
        self.assertEqual(["A name is at most 160 characters"], rows[4]["messages"])
        self.assertIn("Employment type must be one of employee, contractor, intern, service", rows[5]["messages"][0])
        self.assertEqual("create", rows[6]["action"])
        self.assertEqual(["Start date '2024-13-01' is not a real date"], rows[7]["messages"])
        self.assertEqual(["Start date must be written YYYY-MM-DD, not '1/5/2024'"], rows[8]["messages"])
        # The form refuses the same name with the same words.
        with self.assertRaises(ValidationError) as caught:
            people_api.create_person(self.store, self.admin, self.org_id, {"name": long_name, "email": "l@example.test"})
        self.assertEqual("A name is at most 160 characters", caught.exception.message)

    def test_an_unquoted_comma_and_blank_rows(self):
        text = HEADER + "\n" + "Smith, John,john@example.test,,,,,,,extra\n" + ",,,\n" + "Casey Lin,casey@example.test\n"
        result = self.preview(text)
        self.assertEqual(2, result["totals"]["blank"])  # the line after the header and the ",,," line
        rows = self.by_row(result)
        self.assertIn("more cells than the header", rows[3]["messages"][0])
        self.assertEqual("create", rows[5]["action"])

    def test_file_level_refusals_are_readable(self):
        cases = {
            "not text": (None, "'csv' must be the text of the file"),
            "too large": ("a" * (api.MAX_BYTES + 1), "larger than 1 MB"),
            "too many rows": (csv_text(*["P%d,p%d@example.test" % (n, n) for n in range(api.MAX_ROWS + 1)]),
                              "more than 1000 people"),
            "empty": ("\n\n", "The file is empty"),
            "header only": (HEADER, "no people in it"),
            "no email column": ("name,title\nCasey,Analyst\n", "needs an email column"),
            "no header": ("Casey Lin,casey@example.test\n", "needs name and email columns"),
            "repeated column": ("name,email,Email\nA,a@example.test,b@example.test\n", "appears more than once"),
            "binary": ("name,email\nA\x00,a@example.test\n", "binary data"),
        }
        for label, (text, expected) in cases.items():
            with self.subTest(label):
                with self.assertRaises(ValidationError) as caught:
                    self.preview(text)
                self.assertIn(expected, caught.exception.message)
                self.assertEqual(422, caught.exception.status)
        # Exactly the limits pass.
        at_limit = csv_text(*["P%d,p%d@example.test" % (n, n) for n in range(api.MAX_ROWS)])
        self.assertEqual(api.MAX_ROWS, self.preview(at_limit)["totals"]["create"])

    def test_a_role_without_people_write_cannot_import(self):
        with self.assertRaises(PermissionError_):
            self.preview(csv_text("Casey Lin,casey@example.test"), actor=self.employee)

    def test_a_commit_with_any_error_imports_nothing(self):
        before = self.counts()
        with self.assertRaises(ValidationError) as caught:
            self.commit(csv_text("Casey Lin,casey@example.test", "No Email,nope"))
        self.assertEqual("1 row has an error. Nothing was imported.", caught.exception.message)
        detail = caught.exception.detail["import"]
        self.assertEqual((1, 1, False), (detail["totals"]["create"], detail["totals"]["error"], detail["applied"]))
        self.assertEqual(before, self.counts())
        self.assertIsNone(self.user("casey@example.test"))

    def test_a_commit_with_nothing_to_change_is_refused(self):
        with self.assertRaises(ValidationError) as caught:
            self.commit(csv_text("Ben Aldridge,ben.aldridge@example.test"))
        self.assertIn("Nothing to import", caught.exception.message)
        self.assertEqual([], self.import_events())

    def test_the_route_needs_people_write_takes_booleans_and_defaults_to_a_preview(self):
        router = build_router()
        [permission] = [permission for method, pattern, permission, _public in router.routes()
                        if (method, pattern) == ("POST", ROUTE)]
        self.assertEqual("people:write", permission)
        self.assertEqual(api.MAX_REQUEST_BYTES, router.body_limits()[("POST", ROUTE)])

        def call(actor, body):
            handler, params = router.resolve("POST", ROUTE)
            return handler(Request("POST", ROUTE, params, {}, body, actor, self.store, {"registered": [], "config": {}}))

        with self.assertRaises(PermissionError_):
            call(self.employee, {"csv": csv_text("Casey Lin,casey@example.test")})
        with self.assertRaises(ValidationError):
            call(self.admin, {"csv": csv_text("Casey Lin,casey@example.test"), "dry_run": "no"})
        before = self.counts()
        status, payload = call(self.admin, {"csv": csv_text("Casey Lin,casey@example.test")})
        self.assertEqual((200, True, False), (status, payload["dry_run"], payload["applied"]))
        self.assertEqual(before, self.counts())


class CommitTests(ImportTestCase):
    def setUp(self):
        self.store, self.org_id = fresh_org()
        self.actors()

    def test_a_commit_adds_candidates_as_the_form_would_with_one_count_only_audit_event(self):
        text = csv_text(
            "Casey Lin,casey.lin@example.test,Analyst,Finance,venkatesh@example.test,contractor,2024-03-01,owner",
            "Build Bot,build.bot@example.test,,Engineering,casey.lin@example.test,service,,",
        )
        preview = self.preview(text)
        result = self.commit(text)
        self.assertTrue(result["applied"])
        self.assertEqual(preview["results"], result["results"])
        self.assertEqual(2, result["totals"]["create"])

        casey = self.user("casey.lin@example.test")
        self.assertEqual(
            ("casey-lin", "Casey Lin", "owner", "Analyst", "Finance", "venkatesh", "contractor", "2024-03-01"),
            (casey["id"], casey["name"], casey["role"], casey["title"], casey["department"],
             casey["manager_user_id"], casey["employment_type"], casey["started_at"]),
        )
        self.assertEqual(("candidate", 0, "user", "pending"),
                         (casey["employment_status"], casey["active"], casey["origin"], casey["background_check_status"]))
        bot = self.user("build.bot@example.test")
        self.assertEqual(("employee", "casey-lin", "not_required", None),
                         (bot["role"], bot["manager_user_id"], bot["background_check_status"], bot["started_at"]))
        # The Personnel page reads them like anyone else.
        self.assertEqual("Casey Lin", people_api.get_person(self.store, self.admin, self.org_id, bot["id"])["manager_name"])

        [event] = self.import_events()
        self.assertEqual({"rows": 2, "created": 2, "updated": 0, "skipped": 0, "blank_rows": 0, "update_existing": False},
                         json.loads(event["detail"]))
        text_of_event = json.dumps({key: event[key] for key in ("summary", "detail", "entity_id")}).lower()
        for personal in ("casey", "lin@", "build", "bot@", "example.test"):
            self.assertNotIn(personal, text_of_event)
        with self.store.read(org_id=self.org_id) as connection:
            self.assertEqual(0, connection.execute(
                "SELECT COUNT(*) AS n FROM audit_events WHERE org_id = %s AND action = 'person.create' "
                "AND entity_id IN ('casey-lin', 'build-bot')", (self.org_id,)
            ).fetchone()["n"])

    def test_updating_changes_profile_fields_and_never_role_status_or_active(self):
        before = self.user("ben.aldridge@example.test")
        result = self.commit(csv_text(
            "Ben Aldridge,ben.aldridge@example.test,Senior Account Manager,,priya.raman@example.test,"
            "contractor,2022-05-02,admin",
            "Casey Lin,casey.lin@example.test",
        ), update_existing=True)
        self.assertEqual(["update", "create"], [entry["action"] for entry in result["results"]])
        self.assertEqual("Updates title, manager, employment type and start date", result["results"][0]["messages"][0])
        after = self.user("ben.aldridge@example.test")
        self.assertEqual(("Senior Account Manager", "priya-raman", "contractor", "2022-05-02"),
                         (after["title"], after["manager_user_id"], after["employment_type"], after["started_at"]))
        for column in ("role", "employment_status", "active", "name", "department", "email"):
            self.assertEqual(before[column], after[column], column)
        [event] = self.import_events()
        detail = json.loads(event["detail"])
        self.assertEqual((1, 1, True), (detail["created"], detail["updated"], detail["update_existing"]))

    def test_the_last_admin_keeps_admin_whatever_the_file_says(self):
        result = self.commit(csv_text("Venkatesh C,venkatesh@example.test,Chief Security Officer,,,,,employee"),
                             update_existing=True)
        self.assertEqual("Role stays Admin. An import never changes a role.", result["results"][0]["messages"][1])
        admin = self.user("venkatesh@example.test")
        self.assertEqual(("admin", 1, "Chief Security Officer"), (admin["role"], admin["active"], admin["title"]))

    def test_a_custom_role_key_is_accepted(self):
        key = roles_api.create_role(self.store, self.admin, self.org_id,
                                    {"name": "Vendor manager", "permissions": ["vendors:read"]})["key"]
        self.commit(csv_text("Casey Lin,casey@example.test,,,,,,%s" % key.title()))
        self.assertEqual(key, self.user("casey@example.test")["role"])

    def test_ids_and_emails_another_org_holds_under_row_level_security(self):
        with self.store.read(org_id=None) as connection:
            org_b = str(connection.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id").fetchone()["id"])
            connection.commit()
        # Ids and emails are unique across orgs, and RLS hides org B from org A.
        with self.store.write(Actor.system(), "test.seed_user", "user", "casey-lin", org_id=org_b) as connection:
            for user_id, email in (("casey-lin", "casey.b@example.test"), ("dev-patel", "shared@example.test")):
                connection.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at) "
                    "VALUES (%s, %s, %s, %s, 'employee', 1, 'user', '2026-09-30T00:00:00Z')",
                    (user_id, org_b, user_id, email),
                )
        app_store = AppStore(test_app_dsn())

        self.commit(csv_text("Casey Lin,casey.lin@example.test"), store=app_store)
        self.assertEqual("casey-lin-2", self.user("casey.lin@example.test")["id"])
        # The Add person form takes the same path.
        form = people_api.create_person(app_store, self.admin, self.org_id,
                                        {"name": "Casey Lin", "email": "casey.second@example.test"})
        self.assertEqual("casey-lin-3", form["id"])

        text = csv_text("Eli Stone,eli@example.test", "Shared Person,shared@example.test")
        self.assertEqual(2, api.import_people(app_store, self.admin, self.org_id, text)["totals"]["create"])
        with self.assertRaises(ConflictError) as caught:
            self.commit(text, store=app_store)
        self.assertEqual("Row 3: That email address is already in use by another account. Nothing was imported.",
                         caught.exception.message)
        self.assertIsNone(self.user("eli@example.test"))
        self.assertEqual(1, len(self.import_events()))


if __name__ == "__main__":
    unittest.main()
