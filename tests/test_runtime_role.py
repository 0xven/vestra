"""Guards the class of bug where the app silently runs as a Postgres
superuser, which bypasses Row-Level Security unconditionally regardless of
policy correctness. See src/config.py's postgres_app_dsn / postgres_dsn split.
"""

import unittest

from src.appstore.store import AppStore
from tests import pg_helper


class RuntimeRoleTests(unittest.TestCase):
    def setUp(self) -> None:
        pg_helper.migrated_database(pg_helper.test_dsn())
        AppStore(pg_helper.test_dsn()).migrate()

    def test_runtime_dsn_connects_as_non_superuser(self) -> None:
        store = AppStore(pg_helper.test_app_dsn())
        with store.read(org_id=None) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user")
                row = cursor.fetchone()
        self.assertEqual(row["current_user"], "nullexpert_app")
        self.assertFalse(row["rolsuper"])


if __name__ == "__main__":
    unittest.main()
