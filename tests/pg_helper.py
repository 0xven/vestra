"""Shared helpers for tests that need a real Postgres database.

Every test module that touches the database calls migrated_database() (or
fresh_database() for an empty schema) in setUp() so tests never depend on leftover state from a previous run.
"""

import hashlib
import os
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from src.appstore.store import AppStore


def test_dsn() -> str:
    return os.environ.get(
        "NULLEXPERT_TEST_POSTGRES_DSN", "postgresql://nullexpert:nullexpert@127.0.0.1:5433/nullexpert_test"
    )


def test_app_dsn() -> str:
    """DSN authenticated as the non-superuser `nullexpert_app` role (created by
    0011_tenancy_rls.sql), so tests exercise real Row-Level Security
    enforcement instead of the superuser bypass. Migrations and seed data
    still need `test_dsn()` (superuser) - only the behavior under test
    should connect as nullexpert_app.
    """
    return os.environ.get(
        "NULLEXPERT_TEST_POSTGRES_APP_DSN",
        "postgresql://nullexpert_app:nullexpert_app_dev_password@127.0.0.1:5433/nullexpert_test",
    )


def fresh_database(dsn: str) -> None:
    """Drops every table in the public schema so each test run starts clean."""
    with psycopg.connect(dsn, autocommit=True) as connection:
        with connection.cursor() as cursor:
            cursor.execute("DROP SCHEMA public CASCADE")
            cursor.execute("CREATE SCHEMA public")


# ---------------------------------------------------------------- fast path
#
# Replaying every migration costs about 0.65s, and the suite did it hundreds of
# times. migrated_database() instead clones one migrated template database
# (CREATE DATABASE ... TEMPLATE), which takes about 0.05-0.1s.

_MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "src" / "appstore" / "migrations"
_template_ready: set = set()


def _migrations_fingerprint() -> str:
    digest = hashlib.sha256()
    for path in sorted(_MIGRATIONS_DIR.glob("*.sql")):
        digest.update(path.name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return "nullexpert-migrations:" + digest.hexdigest()


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _ensure_template(dsn: str) -> str:
    """Returns the template database name, (re)building it when it is missing
    or its stored migrations fingerprint is stale. Named after the test
    database so parallel worktrees on different databases never collide."""
    dbname = conninfo_to_dict(dsn)["dbname"]
    template = dbname + "_template"
    key = (dsn, template)
    if key in _template_ready:
        return template
    fingerprint = _migrations_fingerprint()
    admin_dsn = make_conninfo(dsn, dbname="postgres")
    with psycopg.connect(admin_dsn, autocommit=True) as admin:
        # Serialise concurrent first-time builds (e.g. two test processes).
        admin.execute("SELECT pg_advisory_lock(727001)")
        try:
            row = admin.execute(
                "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = %s",
                (template,),
            ).fetchone()
            if row is None or row[0] != fingerprint:
                if row is not None:
                    admin.execute("ALTER DATABASE %s IS_TEMPLATE false ALLOW_CONNECTIONS true" % _quote(template))
                    admin.execute("DROP DATABASE %s WITH (FORCE)" % _quote(template))
                admin.execute("CREATE DATABASE %s" % _quote(template))
                try:
                    AppStore(make_conninfo(dsn, dbname=template)).migrate()
                    admin.execute("COMMENT ON DATABASE %s IS %s" % (_quote(template), _literal(admin, fingerprint)))
                    # Nothing may connect to the template while it is cloned.
                    admin.execute("ALTER DATABASE %s IS_TEMPLATE true ALLOW_CONNECTIONS false" % _quote(template))
                except Exception:
                    admin.execute("DROP DATABASE IF EXISTS %s WITH (FORCE)" % _quote(template))
                    raise
        finally:
            admin.execute("SELECT pg_advisory_unlock(727001)")
    _template_ready.add(key)
    return template


def _literal(connection, value: str) -> str:
    from psycopg import sql

    return sql.Literal(value).as_string(connection)


def migrated_database(dsn: str) -> None:
    """Gives the test database a fully migrated, data-free schema by cloning
    the migrated template. Replaces `fresh_database(dsn); AppStore(dsn).migrate()`;
    a following migrate() is then a no-op because schema_migrations is cloned
    too. Open connections to the test database are terminated. Tests that
    exercise migrate() itself or need an empty schema keep fresh_database()."""
    template = _ensure_template(dsn)
    dbname = conninfo_to_dict(dsn)["dbname"]
    with psycopg.connect(make_conninfo(dsn, dbname="postgres"), autocommit=True) as admin:
        admin.execute("DROP DATABASE IF EXISTS %s WITH (FORCE)" % _quote(dbname))
        admin.execute("CREATE DATABASE %s TEMPLATE %s" % (_quote(dbname), _quote(template)))


# ------------------------------------------------------------ seeded template
#
# seeder.seed() takes several seconds and most backend tests ran it in every
# setUp(). seeded_database() clones a pre-seeded template instead.

_seeded_org_ids: dict = {}


def _ensure_seeded_template(dsn: str) -> tuple:
    """Returns (template name, org id), rebuilding the seeded template once per
    process. It is deliberately not fingerprinted and kept across runs: the seed
    stamps dates relative to now, so a long-lived template would go stale and
    make date-sensitive tests flaky."""
    from src.appstore import seed as seeder

    dbname = conninfo_to_dict(dsn)["dbname"]
    template = dbname + "_seeded_template"
    key = (dsn, template)
    if key in _seeded_org_ids:
        return template, _seeded_org_ids[key]
    base = _ensure_template(dsn)
    with psycopg.connect(make_conninfo(dsn, dbname="postgres"), autocommit=True) as admin:
        # Same lock as the migrated template: serialises two processes on one DB name.
        admin.execute("SELECT pg_advisory_lock(727001)")
        try:
            exists = admin.execute("SELECT 1 FROM pg_database WHERE datname = %s", (template,)).fetchone()
            if exists:
                admin.execute("ALTER DATABASE %s IS_TEMPLATE false ALLOW_CONNECTIONS true" % _quote(template))
                admin.execute("DROP DATABASE %s WITH (FORCE)" % _quote(template))
            admin.execute("CREATE DATABASE %s TEMPLATE %s" % (_quote(template), _quote(base)))
            try:
                store = AppStore(make_conninfo(dsn, dbname=template))
                with store.read(org_id=None) as connection:
                    org_id = str(connection.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id").fetchone()["id"])
                    connection.commit()
                seeder.seed(store, org_id=org_id)
                # AppStore opens a connection per call and closes it, so none remain.
                admin.execute("ALTER DATABASE %s IS_TEMPLATE true ALLOW_CONNECTIONS false" % _quote(template))
            except Exception:
                admin.execute("DROP DATABASE IF EXISTS %s WITH (FORCE)" % _quote(template))
                raise
        finally:
            admin.execute("SELECT pg_advisory_unlock(727001)")
    _seeded_org_ids[key] = org_id
    return template, org_id


def seeded_database(dsn: str) -> str:
    """Gives the test database the migrated schema plus the full demo seed for
    one org named 'Org A', by cloning the seeded template (about 0.02s versus
    several seconds for seeder.seed()). Returns that org's id. The template is
    rebuilt once per process because the seed stamps dates relative to now.
    Replaces `migrated_database(dsn)` + org insert + `seeder.seed(...)`; extra
    orgs or users can be added after the call. Open connections to the test
    database are terminated."""
    template, org_id = _ensure_seeded_template(dsn)
    dbname = conninfo_to_dict(dsn)["dbname"]
    with psycopg.connect(make_conninfo(dsn, dbname="postgres"), autocommit=True) as admin:
        admin.execute("DROP DATABASE IF EXISTS %s WITH (FORCE)" % _quote(dbname))
        admin.execute("CREATE DATABASE %s TEMPLATE %s" % (_quote(dbname), _quote(template)))
    return org_id
