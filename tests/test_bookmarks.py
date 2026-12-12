import unittest

from src.appstore import bookmarks as api
from src.appstore import seed as seeder
from src.appstore.errors import ValidationError
from src.appstore.store import AppStore
from tests.pg_helper import migrated_database, test_app_dsn, test_dsn


class BookmarkTests(unittest.TestCase):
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

    def test_bookmarks_belong_to_one_person(self):
        admin = self.store.actor_from_user_id(self.org, "venkatesh")
        employee = self.store.actor_from_user_id(self.org, "dana-reed")
        api.add_bookmark(self.store, admin, self.org, "okta")
        self.assertEqual(api.add_bookmark(self.store, employee, self.org, "github")["bookmarks"], ["github"])
        self.assertEqual(api.list_bookmarks(self.store, admin, self.org), ["okta"])
        self.assertEqual(api.remove_bookmark(self.store, admin, self.org, "okta")["bookmarks"], [])

    def test_ids_must_look_like_directory_slugs(self):
        admin = self.store.actor_from_user_id(self.org, "venkatesh")
        with self.assertRaises(ValidationError):
            api.add_bookmark(self.store, admin, self.org, "../../etc")


if __name__ == "__main__":
    unittest.main()
