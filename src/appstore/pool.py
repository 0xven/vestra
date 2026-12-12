"""Thread-safe, zero-dependency Postgres connection pool over psycopg.

Uses only the Python standard library (queue.LifoQueue, threading, atexit) and
psycopg. Connections are checked out cleanly, verified before use so forced
database drops or idle disconnects recover transparently, and reset via
RESET ALL on checkin so session GUC state (including app.current_org) never
leaks across requests while preserving psycopg 3 prepared statements.
"""

import atexit
import queue
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple

import psycopg
import psycopg.pq
import psycopg.rows

DEFAULT_MAX_SIZE = 16
DEFAULT_MAX_LIFETIME = 1800.0
DEFAULT_ACQUIRE_TIMEOUT = 30.0


def _safe_close(connection: psycopg.Connection) -> None:
    try:
        if not connection.closed:
            connection.close()
    except Exception:
        pass


class ConnectionPool:
    """Bounded, thread-safe LIFO connection pool for one Postgres DSN."""

    def __init__(
        self,
        dsn: str,
        max_size: int = DEFAULT_MAX_SIZE,
        max_lifetime: float = DEFAULT_MAX_LIFETIME,
        row_factory: Any = psycopg.rows.dict_row,
        acquire_timeout: float = DEFAULT_ACQUIRE_TIMEOUT,
    ) -> None:
        self.dsn = dsn
        self.max_size = max(1, int(max_size))
        self.max_lifetime = float(max_lifetime)
        self.row_factory = row_factory
        self._acquire_timeout = float(acquire_timeout)
        self._idle: "queue.LifoQueue[Tuple[psycopg.Connection, float]]" = queue.LifoQueue(maxsize=self.max_size)
        self._slots = threading.BoundedSemaphore(self.max_size)
        self._lock = threading.Lock()
        self._checked_out: Dict[int, float] = {}
        self._closed = False

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    @property
    def idle_count(self) -> int:
        return self._idle.qsize()

    @property
    def in_use_count(self) -> int:
        with self._lock:
            return len(self._checked_out)

    def _is_expired(self, created_at: float) -> bool:
        return (time.monotonic() - created_at) >= self.max_lifetime

    def _prepare_idle(self, connection: psycopg.Connection) -> bool:
        """Verifies a pooled connection is alive and in a clean IDLE state.

        Returns False if the connection is closed, broken, or terminated by
        the server (for example, DROP DATABASE ... WITH (FORCE) in tests).
        """
        if connection.closed or connection.broken:
            return False
        try:
            if connection.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                connection.rollback()
            connection.autocommit = True
            connection.execute("SELECT 1")
            connection.autocommit = False
            connection.row_factory = self.row_factory
            return True
        except Exception:
            return False

    def _reset_for_pool(self, connection: psycopg.Connection) -> bool:
        """Rolls back any open transaction and resets session GUC state.

        Uses RESET ALL rather than DISCARD ALL so psycopg 3's server-side
        prepared statement cache stays synchronized with the backend.
        """
        if connection.closed or connection.broken:
            return False
        try:
            if connection.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
                connection.rollback()
            connection.autocommit = True
            connection.execute("RESET ALL")
            connection.autocommit = False
            connection.row_factory = self.row_factory
            return True
        except Exception:
            return False

    def checkout(self) -> psycopg.Connection:
        with self._lock:
            if self._closed:
                raise RuntimeError("Connection pool is closed")

        acquired = self._slots.acquire(timeout=self._acquire_timeout)
        if not acquired:
            raise TimeoutError("Timed out waiting for a database connection from the pool")

        try:
            while True:
                try:
                    connection, created_at = self._idle.get_nowait()
                except queue.Empty:
                    break
                if self._is_expired(created_at) or not self._prepare_idle(connection):
                    _safe_close(connection)
                    continue
                with self._lock:
                    if self._closed:
                        _safe_close(connection)
                        raise RuntimeError("Connection pool is closed")
                    self._checked_out[id(connection)] = created_at
                return connection

            with self._lock:
                if self._closed:
                    raise RuntimeError("Connection pool is closed")

            connection = psycopg.connect(self.dsn, row_factory=self.row_factory)
            created_at = time.monotonic()
            with self._lock:
                if self._closed:
                    _safe_close(connection)
                    raise RuntimeError("Connection pool is closed")
                self._checked_out[id(connection)] = created_at
            return connection
        except BaseException:
            self._slots.release()
            raise

    def checkin(self, connection: psycopg.Connection) -> None:
        with self._lock:
            created_at = self._checked_out.pop(id(connection), None)
        if created_at is None:
            # Connection was already returned or did not belong to this pool.
            _safe_close(connection)
            return

        try:
            if self.closed or self._is_expired(created_at) or not self._reset_for_pool(connection):
                _safe_close(connection)
                return

            with self._lock:
                if self._closed:
                    _safe_close(connection)
                    return
                try:
                    self._idle.put_nowait((connection, created_at))
                except queue.Full:
                    _safe_close(connection)
        finally:
            self._slots.release()

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection]:
        conn = self.checkout()
        try:
            yield conn
        finally:
            self.checkin(conn)

    def close(self) -> None:
        with self._lock:
            self._closed = True
        while True:
            try:
                connection, _created_at = self._idle.get_nowait()
            except queue.Empty:
                break
            _safe_close(connection)


# ------------------------------------------------------------ process registry

_REGISTRY_LOCK = threading.Lock()
_POOLS: Dict[str, ConnectionPool] = {}
_STORE_REFS: Dict[str, int] = {}


def get_pool(
    dsn: str,
    *,
    max_size: int = DEFAULT_MAX_SIZE,
    max_lifetime: float = DEFAULT_MAX_LIFETIME,
) -> ConnectionPool:
    """Returns the shared pool for `dsn`, creating one lazily if needed."""
    with _REGISTRY_LOCK:
        pool = _POOLS.get(dsn)
        if pool is None or pool.closed:
            pool = ConnectionPool(dsn, max_size=max_size, max_lifetime=max_lifetime)
            _POOLS[dsn] = pool
        return pool


def close_pool(dsn: str) -> None:
    """Closes and removes the pooled connections for one DSN."""
    with _REGISTRY_LOCK:
        pool = _POOLS.pop(dsn, None)
    if pool is not None:
        pool.close()


def close_all_pools() -> None:
    """Closes every pool in the process-wide registry."""
    with _REGISTRY_LOCK:
        pools = list(_POOLS.values())
        _POOLS.clear()
    for pool in pools:
        pool.close()


def acquire_store_ref(dsn: str) -> None:
    """Tracks a live AppStore referencing `dsn`."""
    with _REGISTRY_LOCK:
        _STORE_REFS[dsn] = _STORE_REFS.get(dsn, 0) + 1


def release_store_ref(dsn: str) -> None:
    """Drops one AppStore reference and closes the pool when none remain.

    Keeps short-lived template database stores (such as test helpers seeding a
    Postgres template database before CREATE DATABASE ... TEMPLATE) from
    leaving idle sockets open against the template database.
    """
    pool_to_close: Optional[ConnectionPool] = None
    with _REGISTRY_LOCK:
        count = _STORE_REFS.get(dsn, 0)
        if count <= 1:
            _STORE_REFS.pop(dsn, None)
            pool_to_close = _POOLS.pop(dsn, None)
        else:
            _STORE_REFS[dsn] = count - 1
    if pool_to_close is not None:
        pool_to_close.close()


atexit.register(close_all_pools)
