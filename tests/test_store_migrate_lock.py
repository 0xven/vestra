"""Two processes starting at once must not race each other's migrations."""

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import psycopg

from src.appstore.store import MIGRATION_LOCK_KEY, MIGRATIONS_DIR, AppStore
from tests.pg_helper import fresh_database, migrated_database, test_dsn


def lock_is_free(dsn: str) -> bool:
    """True when this session can take the migration lock (and so nobody holds it)."""
    with psycopg.connect(dsn, autocommit=True) as connection:
        got = connection.execute("SELECT pg_try_advisory_lock(%s)", (MIGRATION_LOCK_KEY,)).fetchone()[0]
        if got:
            connection.execute("SELECT pg_advisory_unlock(%s)", (MIGRATION_LOCK_KEY,))
        return got


class MigrationLockTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.addCleanup(migrated_database, self.dsn)
        self.expected = sorted(path.name for path in MIGRATIONS_DIR.glob("*.sql"))

    def test_the_lock_key_is_a_valid_postgres_bigint(self):
        self.assertTrue(0 < MIGRATION_LOCK_KEY < 2 ** 63)

    def test_migrate_waits_while_another_session_holds_the_lock(self):
        holder = psycopg.connect(self.dsn, autocommit=True)
        self.addCleanup(holder.close)
        holder.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))

        result = {}
        thread = threading.Thread(target=lambda: result.update(applied=AppStore(self.dsn).migrate()))
        thread.start()
        time.sleep(1.0)
        self.assertTrue(thread.is_alive(), "migrate() must wait for the lock")
        with psycopg.connect(self.dsn, autocommit=True) as probe:
            self.assertIsNone(
                probe.execute("SELECT to_regclass('public.schema_migrations')").fetchone()[0],
                "nothing may be created while the lock is held elsewhere",
            )

        holder.execute("SELECT pg_advisory_unlock(%s)", (MIGRATION_LOCK_KEY,))
        thread.join(timeout=60)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["applied"], self.expected)

    def test_concurrent_starts_apply_every_migration_exactly_once(self):
        workers = 4
        barrier = threading.Barrier(workers)
        applied, errors = [], []

        def start():
            try:
                barrier.wait(timeout=10)
                applied.append(AppStore(self.dsn).migrate())
            except Exception as exc:  # reported below, with the type
                errors.append(repr(exc))

        threads = [threading.Thread(target=start) for _ in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        self.assertEqual(errors, [])
        everything = sorted(name for batch in applied for name in batch)
        self.assertEqual(everything, self.expected, "each migration is applied by exactly one process")
        self.assertEqual(sum(1 for batch in applied if batch), 1, "only one process had anything to do")
        self.assertEqual(AppStore(self.dsn).applied_migrations(), self.expected)

    def test_the_lock_is_released_after_a_successful_migrate(self):
        AppStore(self.dsn).migrate()
        self.assertTrue(lock_is_free(self.dsn))

    def test_the_lock_is_released_when_a_migration_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "0001_bad.sql").write_text("SELECT 1/0;", encoding="utf-8")
            with patch("src.appstore.store.MIGRATIONS_DIR", Path(directory)):
                with self.assertRaises(psycopg.Error):
                    AppStore(self.dsn).migrate()
        self.assertTrue(lock_is_free(self.dsn))

    def test_a_second_migrate_after_the_first_is_a_no_op(self):
        store = AppStore(self.dsn)
        self.assertEqual(store.migrate(), self.expected)
        self.assertEqual(store.migrate(), [])


if __name__ == "__main__":
    unittest.main()
