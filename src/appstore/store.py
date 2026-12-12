"""Connection handling, migrations, and the audited write path.

Every mutation goes through `write()`, which opens one transaction, sets the
caller's org as the active Row-Level Security context for that transaction,
and records an audit event alongside the change. Callers cannot mutate
without producing an audit trail, because the audit row is written by the
same helper that commits.
"""

import hashlib
import json
import weakref
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Union

import psycopg
import psycopg.pq
import psycopg.rows
from psycopg import sql

from src.appstore.errors import PermissionError_
from src.appstore.permissions import PERMISSIONS, is_system_role, permissions_for_role, resolve
from src.appstore.pool import (
    DEFAULT_MAX_LIFETIME,
    DEFAULT_MAX_SIZE,
    ConnectionPool,
    acquire_store_ref,
    get_pool,
    release_store_ref,
)

MIGRATIONS_DIR = Path(__file__).with_name("migrations")
# The advisory-lock key `AppStore.migrate()` holds while it applies migrations
# (a stable 63-bit value, so every NullExpert process takes the same lock).
MIGRATION_LOCK_KEY = int.from_bytes(hashlib.sha256(b"nullexpert:migrate").digest()[:8], "big") >> 1


# Credential material and sign-in lockout state. Never returned by the API:
# every user row that can reach a response goes through `public_user`.
USER_SECRET_COLUMNS = frozenset({"password_hash", "sso_subject", "failed_login_count", "locked_until"})


def public_user(row: Any) -> Optional[Dict[str, Any]]:
    """A user row without its credential columns, or None for no row."""
    if row is None:
        return None
    return {key: value for key, value in dict(row).items() if key not in USER_SECRET_COLUMNS}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Actor:
    """Who is performing an action. Pre-authentication: identity is asserted, not proven."""

    def __init__(
        self,
        user_id: Optional[str],
        name: str,
        role: str,
        org_id: Optional[str] = None,
        permissions: Optional[FrozenSet[str]] = None,
    ) -> None:
        self.user_id = user_id
        self.name = name
        self.role = role
        self.org_id = org_id
        # Defaults to the role's set; a stored per-org role will pass its own (KLR-080).
        self.permissions = frozenset(permissions) if permissions is not None else permissions_for_role(role)

    def can(self, permission: str) -> bool:
        if permission not in PERMISSIONS:
            raise ValueError("Unknown permission '%s'" % permission)
        return permission in self.permissions

    def can_any(self, *permissions: str) -> bool:
        return any(self.can(permission) for permission in permissions)

    def require_any(self, *permissions: str) -> None:
        if not self.can_any(*permissions):
            raise PermissionError_(
                "Role '%s' lacks permission '%s'" % (self.role, permissions[0]),
                detail={"permission": permissions[0]},
            )

    def require(self, permission: str) -> None:
        if not self.can(permission):
            raise PermissionError_(
                "Role '%s' lacks permission '%s'" % (self.role, permission),
                detail={"permission": permission},
            )

    @classmethod
    def system(cls) -> "Actor":
        return cls(None, "System", "admin")


class AppStore:
    def __init__(
        self,
        dsn: str,
        *,
        max_pool_size: int = DEFAULT_MAX_SIZE,
        max_lifetime: float = DEFAULT_MAX_LIFETIME,
    ) -> None:
        self.dsn = dsn
        self._max_pool_size = max_pool_size
        self._max_lifetime = max_lifetime
        acquire_store_ref(self.dsn)
        self._finalizer = weakref.finalize(self, release_store_ref, self.dsn)

    # ------------------------------------------------------------------ plumbing

    def _pool(self) -> ConnectionPool:
        return get_pool(self.dsn, max_size=self._max_pool_size, max_lifetime=self._max_lifetime)

    def close(self) -> None:
        """Releases this store's pool reference, closing the pool when none remain."""
        if self._finalizer.detach() is not None:
            release_store_ref(self.dsn)

    @contextmanager
    def read(self, org_id: Optional[str]) -> Iterator[psycopg.Connection]:
        pool = self._pool()
        connection = pool.checkout()
        try:
            if org_id is not None:
                connection.execute("SELECT set_config('app.current_org', %s, true)", (org_id,))
            yield connection
        finally:
            if not connection.closed and connection.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                try:
                    connection.rollback()
                except Exception:
                    pass
            pool.checkin(connection)

    @contextmanager
    def write(
        self,
        actor: Actor,
        action: str,
        entity_type: str,
        entity_id: Union[str, Callable[[], str]],
        org_id: Optional[str],
        summary: Union[str, Callable[[], str]] = "",
        detail: Optional[Dict[str, Any]] = None,
    ) -> Iterator[psycopg.Connection]:
        """One transaction covering the change and its audit event.

        If the body raises, the transaction rolls back and no audit row is left
        claiming something happened that did not. `entity_id` and `summary` may
        be zero-arg callables resolved after the body runs so callers that
        allocate sequence numbers inside the transaction can record them in the
        same commit.
        """
        pool = self._pool()
        connection = pool.checkout()
        try:
            if org_id is not None:
                connection.execute("SELECT set_config('app.current_org', %s, true)", (org_id,))
            yield connection
            if org_id is not None:
                resolved_entity_id = entity_id() if callable(entity_id) else entity_id
                resolved_summary = summary() if callable(summary) else summary
                connection.execute(
                    "INSERT INTO audit_events "
                    "(at, actor_user_id, actor_name, action, entity_type, entity_id, summary, detail, org_id) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        utc_now(),
                        actor.user_id,
                        actor.name,
                        action,
                        entity_type,
                        resolved_entity_id,
                        resolved_summary,
                        json.dumps(detail or {}, ensure_ascii=False),
                        org_id,
                    ),
                )
            connection.commit()
        except BaseException:
            if not connection.closed:
                try:
                    connection.rollback()
                except Exception:
                    pass
            raise
        finally:
            pool.checkin(connection)

    # ---------------------------------------------------------------- migrations

    def migrate(self) -> List[str]:
        """Applies pending migrations in filename order. Returns what was applied.

        Runs under a Postgres advisory lock, so two processes starting at once
        (two containers, or a CLI `migrate` beside the server) take turns: the
        second one waits, then finds everything applied and returns an empty
        list. The lock is held for the connection's life and released when it
        closes, even if a migration fails.
        """
        applied: List[str] = []
        connection = psycopg.connect(self.dsn, autocommit=True)
        try:
            connection.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))
            try:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS schema_migrations ("
                    "version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
                )
                with connection.cursor() as cursor:
                    cursor.execute("SELECT version FROM schema_migrations")
                    done = {row[0] for row in cursor.fetchall()}
                for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
                    if path.name in done:
                        continue
                    connection.execute(path.read_text(encoding="utf-8"))
                    connection.execute(
                        "INSERT INTO schema_migrations (version, applied_at) VALUES (%s, %s)",
                        (path.name, utc_now()),
                    )
                    applied.append(path.name)
            finally:
                connection.execute("SELECT pg_advisory_unlock(%s)", (MIGRATION_LOCK_KEY,))
        finally:
            connection.close()
        return applied

    def applied_migrations(self) -> List[str]:
        """schema_migrations has no org_id and no RLS policy, so a plain
        connection (no org context) is fine here."""
        connection = psycopg.connect(self.dsn)
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT version FROM schema_migrations ORDER BY version")
                return [row[0] for row in cursor.fetchall()]
        finally:
            connection.close()

    # --------------------------------------------------------- query helpers

    def users(self, org_id: str, active_only: bool = False) -> List[Dict[str, Any]]:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                query = "SELECT * FROM users WHERE org_id = %s"
                params: List[Any] = [org_id]
                if active_only:
                    query += " AND active = 1"
                query += " ORDER BY name"
                cur.execute(query, params)
                return [public_user(row) for row in cur.fetchall()]

    def role_permissions(self, org_id: Optional[str], role: str) -> FrozenSet[str]:
        """A system role's set from code, or a custom role's stored set. Only a
        custom role costs a query; an unknown role resolves to nothing."""
        if is_system_role(role) or org_id is None:
            return permissions_for_role(role)
        with self.read(org_id=org_id) as connection:
            row = connection.execute(
                "SELECT permissions FROM roles WHERE org_id = %s AND key = %s", (org_id, role)
            ).fetchone()
        return resolve(role, row["permissions"] if row else None)

    def build_actor(self, user_id: Optional[str], name: str, role: str, org_id: Optional[str]) -> Actor:
        """The one way a signed-in user becomes an Actor, so a custom role's
        permissions are read on every request and an edit applies at once."""
        return Actor(user_id, name, role, org_id=org_id, permissions=self.role_permissions(org_id, role))

    def actor_from_user_id(self, org_id: str, user_id: str) -> Actor:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "SELECT id, name, role FROM users WHERE id = %s AND org_id = %s",
                    (user_id, org_id),
                )
                row = cur.fetchone()
        if row is None:
            raise ValueError("No such user: %s" % user_id)
        return self.build_actor(row["id"], row["name"], row["role"], org_id)

    def audit_events(self, org_id: str, entity_type: str, entity_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "SELECT * FROM audit_events WHERE org_id = %s AND entity_type = %s AND entity_id = %s "
                    "ORDER BY id DESC LIMIT %s",
                    (org_id, entity_type, entity_id, limit),
                )
                return cur.fetchall()

    def sample_counts(self, org_id: str) -> Dict[str, int]:
        """Counts origin='sample' rows per table, scoped to one org.

        Derives the table list from Postgres's own catalog rather than a
        hardcoded list, so a new table with an `origin` column is picked up
        automatically. Tables without an `origin` or `org_id` column are
        silently skipped, not errored on.
        """
        counts: Dict[str, int] = {}
        with self.read(org_id=org_id) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "SELECT c.table_name FROM information_schema.columns c "
                    "WHERE c.table_schema = 'public' AND c.column_name = 'origin' "
                    "AND EXISTS ("
                    "  SELECT 1 FROM information_schema.columns c2 "
                    "  WHERE c2.table_schema = 'public' AND c2.table_name = c.table_name AND c2.column_name = 'org_id'"
                    ") ORDER BY c.table_name"
                )
                tables = [row["table_name"] for row in cur.fetchall()]
                if not tables:
                    return counts
                parts = [
                    sql.SQL("SELECT {} AS table_name, count(*) AS n FROM {} WHERE origin = 'sample' AND org_id = %s").format(
                        sql.Literal(table), sql.Identifier(table)
                    )
                    for table in tables
                ]
                cur.execute(sql.SQL(" UNION ALL ").join(parts), [org_id] * len(tables))
                for row in cur.fetchall():
                    counts[row["table_name"]] = row["n"]
        return counts
