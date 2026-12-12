"""Command line entry point for Vestra application datastore and worker operations.

    python3 -m src.appstore.cli migrate
    python3 -m src.appstore.cli seed
    python3 -m src.appstore.cli sync-catalog --org <id>
    python3 -m src.appstore.cli snapshot-readiness --org <id>
    python3 -m src.appstore.cli send-digests --org <id> [--dry-run] [--base-url https://vestra.example]
    python3 -m src.appstore.cli purge
    python3 -m src.appstore.cli status
    python3 -m src.appstore.cli passwd <email> [--password-stdin]
    python3 -m src.appstore.cli create-admin <email> <name> --org <id> [--password-stdin]
    python3 -m src.appstore.cli connector-status <provider_id> --org <id>
    python3 -m src.appstore.cli connector-set <provider_id> --org <id> [--set-config '{"...": "..."}']
    python3 -m src.appstore.cli connector-clear <provider_id> --org <id>
    python3 -m src.appstore.cli run-worker [--once] [--interval 5.0] [--org <id>]
    python3 -m src.appstore.cli mcp-stdio [--org <id>] [--scope read_only] [--token-env VESTRA_MCP_TOKEN]

Deployment commands (every one honors the NULLEXPERT_* environment overrides,
see src/config.py, and uses the owner DSN except mcp-stdio which runs as the
runtime app role):

    NULLEXPERT_APP_DB_PASSWORD=... python3 -m src.appstore.cli provision-app-role
    NULLEXPERT_BOOTSTRAP_ADMIN_PASSWORD=... python3 -m src.appstore.cli bootstrap \\
        --org-name "Acme" --admin-email admin@acme.com --admin-name "Ada Admin"
    python3 -m src.appstore.cli run-daily
"""

import argparse
import getpass
import io
import json
import os
import signal
import sys
import threading
from typing import Any, Dict, List, Optional

import psycopg
from psycopg import sql

from src.appstore import auth as auth_api
from src.appstore.admin import bootstrap_admin, bootstrap_first_org
from src.appstore.errors import AppError
from src.appstore.seed import purge_samples, seed
from src.appstore.seed_compliance import sync_catalogs
from src.appstore.store import Actor, AppStore, utc_now
from src.brand import PRODUCT_NAME
from src.config import ConfigError, is_production, load_config, mask_dsn, public_base_url

APP_ROLE = "nullexpert_app"
APP_ROLE_PASSWORD_ENV = "NULLEXPERT_APP_DB_PASSWORD"
APP_ROLE_MIN_PASSWORD = 16
BOOTSTRAP_PASSWORD_ENV = "NULLEXPERT_BOOTSTRAP_ADMIN_PASSWORD"


def build_store(config_path=None) -> AppStore:
    # Deliberately uses postgres_dsn (the owner), not postgres_app_dsn: this CLI
    # is operator/bootstrap tooling (migrate, seed, create-admin) that needs
    # elevated/DDL access, not a tenant-scoped request path like
    # src/dashboard/app.py's runtime store, which must run as nullexpert_app.
    config = load_config(config_path)
    return AppStore(str(config["storage"]["postgres_dsn"]))


def _read_password(args, prompt: str, confirm: bool = True) -> Optional[str]:
    """A password from one line of stdin (`--password-stdin`, so it never sits
    in a process list or shell history), else an interactive prompt. None, after
    saying why on stderr, when none was given or the two entries differ."""
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
        if not password:
            print("--password-stdin read no password", file=sys.stderr)
            return None
        return password
    password = getpass.getpass(prompt)
    if confirm and password != getpass.getpass("Confirm password: "):
        print("Passwords did not match", file=sys.stderr)
        return None
    return password


def _provision_app_role(owner_dsn: str, password: str, role: Optional[str] = None) -> str:
    """Creates the runtime role, or resets its password, and returns what it did.

    The role is the one the running server connects as, so it must never be a
    superuser (a superuser bypasses row-level security). The password goes to
    the server as a SCRAM-SHA-256 verifier computed here, so the plaintext is
    neither printed nor visible in the server's statement log.
    """
    role = role or APP_ROLE
    with psycopg.connect(owner_dsn, autocommit=True) as connection:
        verifier = connection.pgconn.encrypt_password(
            password.encode("utf-8"), role.encode("ascii"), b"scram-sha-256"
        ).decode("ascii")
        exists = connection.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
        verb = "ALTER" if exists else "CREATE"
        statement = sql.SQL(
            verb + " ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD {password}"
        ).format(role=sql.Identifier(role), password=sql.Literal(verifier))
        connection.execute(statement)
    return "updated" if exists else "created"


def _active_admin_exists(store: AppStore) -> bool:
    with store.read(org_id=None) as connection:
        return connection.execute(
            "SELECT 1 FROM users WHERE role = 'admin' AND active = 1 LIMIT 1"
        ).fetchone() is not None


def _bootstrap(store: AppStore, args) -> int:
    missing = [flag for flag, value in (
        ("--org-name", args.org_name), ("--admin-email", args.admin_email), ("--admin-name", args.admin_name),
    ) if not (value or "").strip()]
    if missing:
        print("bootstrap requires %s" % ", ".join(missing), file=sys.stderr)
        return 2
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = os.environ.get(BOOTSTRAP_PASSWORD_ENV, "")
    if len(password) < auth_api.MIN_PASSWORD_LENGTH:
        print(
            "bootstrap needs the admin password from %s or --password-stdin, at least %d characters"
            % (BOOTSTRAP_PASSWORD_ENV, auth_api.MIN_PASSWORD_LENGTH),
            file=sys.stderr,
        )
        return 2
    email = args.admin_email.strip().lower()
    if "@" not in email:
        print("--admin-email must be an email address", file=sys.stderr)
        return 2

    store.migrate()
    if _active_admin_exists(store):
        print(
            "Refusing to bootstrap: an active admin already exists. Use create-admin, or sign in and add people.",
            file=sys.stderr,
        )
        return 1

    try:
        created = bootstrap_first_org(store, args.org_name, args.admin_name, email, password)
    except AppError as exc:
        print("Failed: %s" % exc, file=sys.stderr)
        return 1
    org_id = created["org_id"]
    try:
        synced = sync_catalogs(store, utc_now(), org_id=org_id)
    except Exception as exc:
        # The org and its admin exist and can sign in; only the framework
        # catalogs are missing, and the sync is idempotent.
        print(
            "Created org %s and its admin, but the catalog sync failed (%s). "
            "Run: python3 -m src.appstore.cli sync-catalog --org %s" % (org_id, type(exc).__name__, org_id),
            file=sys.stderr,
        )
        return 1
    print(json.dumps({
        "org_id": org_id, "org_name": created["org_name"], "admin_email": created["email"], "catalog": synced,
    }, indent=2))
    return 0


# ----------------------------------------------------------------------- run-daily

# Expired-row clean-up: (table, label, extra WHERE). `expires_at` is an ISO
# timestamp text, so comparing it with utc_now() orders by time.
_PURGE_PER_ORG = (("sessions", "sessions"), ("password_reset_tokens", "reset_tokens"))


def _can_delete(connection, table: str) -> bool:
    return bool(connection.execute(
        "SELECT has_table_privilege(current_user, %s, 'DELETE') AS allowed", (table,)
    ).fetchone()["allowed"])


def _purge_org(store: AppStore, org_id: str) -> Dict[str, Any]:
    """Deletes this org's expired sessions and password reset tokens. A table
    the connecting role may not DELETE from is skipped and reported as such."""
    result: Dict[str, Any] = {}
    now = utc_now()
    with store.read(org_id=org_id) as connection:
        for table, label in _PURGE_PER_ORG:
            if not _can_delete(connection, table):
                result[label] = "skipped"
                continue
            result[label] = connection.execute(
                "DELETE FROM %s WHERE org_id = %%s AND expires_at < %%s" % table, (org_id, now)
            ).rowcount
        connection.commit()
    removed = sum(value for value in result.values() if isinstance(value, int))
    if removed:
        with store.write(
            Actor.system(), "maintenance.purge_expired", "maintenance", "sessions", org_id=org_id,
            summary="Removed %d expired session and password reset records" % removed, detail=dict(result),
        ):
            pass
    return result


def _purge_sso_states(store: AppStore) -> Any:
    with store.read(org_id=None) as connection:
        if not _can_delete(connection, "sso_login_states"):
            return "skipped"
        removed = connection.execute(
            "DELETE FROM sso_login_states WHERE expires_at < %s", (utc_now(),)
        ).rowcount
        connection.commit()
    return removed


def _collect_daily(store, config, org_id):
    from src.runner import run_checks

    with store.read(org_id=org_id) as connection:
        settings = connection.execute(
            "SELECT collection_cadence FROM org_settings WHERE org_id = %s", (org_id,),
        ).fetchone()
        if not settings or settings["collection_cadence"] != "daily":
            return "manual"
        locked = connection.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS acquired",
            ("collection:" + org_id,),
        ).fetchone()["acquired"]
        if not locked:
            return "running"
        done = connection.execute(
            "SELECT 1 FROM check_runs WHERE org_id = %s AND trigger = 'scheduled' "
            "AND left(started_at, 10) = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD') "
            "AND status IN ('completed', 'completed_with_errors') LIMIT 1", (org_id,),
        ).fetchone()
        if done:
            return "already-run"
        providers = connection.execute(
            "SELECT provider_id FROM connector_credentials WHERE org_id = %s AND secret IS NOT NULL", (org_id,),
        ).fetchall()
        if not providers:
            return "no-connectors"
        outcome = run_checks(config, store, org_id, trigger="scheduled", providers=[item["provider_id"] for item in providers])
        return "check-errors" if outcome["has_errors"] else "completed"


def _run_daily(store: AppStore, config: Dict[str, Any], base_url: str) -> int:
    """For every org: run collection, due schedules, readiness snapshot, digests, and purge.

    One line per org, and one for the cluster-wide SSO states. Each step is
    isolated, so one org's failure never stops the rest; the exit code is 1 when
    anything failed.
    """
    from src.appstore import notifications, readiness_history
    from src.jobs import worker as job_worker

    failures = 0
    with store.read(org_id=None) as connection:
        orgs = connection.execute("SELECT id, name FROM org ORDER BY created_at, id").fetchall()
    if not orgs:
        print("run-daily: no organizations yet")
    for org in orgs:
        org_id = str(org["id"])
        parts: List[str] = []
        try:
            collection = _collect_daily(store, config, org_id)
            parts.append("collection=" + collection)
            failures += int(collection == "check-errors")
        except Exception as exc:
            failures += 1
            parts.append("collection=FAILED(%s)" % type(exc).__name__)
        try:
            sched = job_worker.run_due_schedules(config, store, org_id=org_id)
            sched_failed = bool(sched.get("errors") or sched.get("check_errors"))
            if sched_failed:
                failures += 1
            parts.append(
                "schedules=%s(due=%d,ran=%d)"
                % ("FAILED" if sched_failed else "ok", int(sched.get("due", 0)), int(sched.get("executed", 0)))
            )
        except Exception as exc:
            failures += 1
            parts.append("schedules=FAILED(%s)" % type(exc).__name__)
        try:
            rows = readiness_history.record(store, org_id, "scheduled")
            parts.append("readiness=ok(%d frameworks)" % len(rows))
        except Exception as exc:
            failures += 1
            parts.append("readiness=FAILED(%s)" % type(exc).__name__)
        try:
            # Digest text is not wanted in the log: send_digests prints it when
            # SMTP is not configured, so that output goes to a throwaway buffer.
            summary = notifications.send_digests(
                store, config, org_id, dry_run=False, base_url=base_url, out=io.StringIO(),
            )
            if summary["failed"]:
                failures += 1
            parts.append("digests=%s(recipients=%d sent=%d failed=%d)" % (
                "ok" if not summary["failed"] else "FAILED", summary["recipients"], summary["sent"], summary["failed"],
            ) + ("" if summary["delivery"] == "smtp" else " smtp-not-configured"))
        except Exception as exc:
            failures += 1
            parts.append("digests=FAILED(%s)" % type(exc).__name__)
        try:
            purged = _purge_org(store, org_id)
            parts.append("purged=" + ",".join("%s:%s" % (key, value) for key, value in purged.items()))
        except Exception as exc:
            failures += 1
            parts.append("purged=FAILED(%s)" % type(exc).__name__)
        print("org %s (%s): %s" % (org_id, str(org["name"])[:60], " ".join(parts)))
    try:
        print("global: purged sso_states:%s" % _purge_sso_states(store))
    except Exception as exc:
        failures += 1
        print("global: purged sso_states=FAILED(%s)" % type(exc).__name__)
    return 1 if failures else 0


def _run_worker(store: AppStore, config: Dict[str, Any], args) -> int:
    """Run the background job queue and scheduled connector sync worker loop."""
    from src.jobs import worker as job_worker

    if args.interval is None or args.interval <= 0:
        print("run-worker requires --interval to be greater than 0", file=sys.stderr)
        return 2

    stop_event = threading.Event()
    installed_handlers: Dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        def _handle_signal(_signum: int, _frame: Any) -> None:
            stop_event.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                installed_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_signal)
            except (OSError, ValueError):
                pass

    try:
        summary = job_worker.run_worker_loop(
            config,
            store,
            once=bool(args.once),
            poll_interval=float(args.interval),
            org_id=args.org,
            stop_event=stop_event,
        )
    finally:
        for sig, previous in installed_handlers.items():
            try:
                signal.signal(sig, previous)
            except (OSError, ValueError):
                pass

    print(json.dumps(summary, indent=2))
    return 1 if summary.get("errors") else 0


def _run_mcp_stdio(args) -> int:
    """Delegate `mcp-stdio` to the runtime-role MCP stdio server."""
    from src.mcp_server import stdio as mcp_stdio

    forwarded: List[str] = []
    if args.config:
        forwarded.extend(["--config", args.config])
    if args.org:
        forwarded.extend(["--org", args.org])
    if args.scope:
        forwarded.extend(["--scope", args.scope])
    if args.token_env:
        forwarded.extend(["--token-env", args.token_env])
    return int(mcp_stdio.main(forwarded))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="%s application datastore operations" % PRODUCT_NAME)
    parser.add_argument(
        "command",
        choices=(
            "migrate", "seed", "sync-catalog", "purge", "status", "passwd", "create-admin", "create-org",
            "connector-status", "connector-set", "connector-clear", "snapshot-readiness", "send-digests",
            "provision-app-role", "bootstrap", "run-daily", "run-worker", "mcp-stdio",
        ),
    )
    parser.add_argument("target", nargs="?", help="Email, org name, or search target depending on command")
    parser.add_argument("name", nargs="?", help="Full name, for 'create-admin'")
    parser.add_argument("--config", help="Path to config.yaml")
    parser.add_argument("--org", help="Org id to scope this command to (required for seed, purge, create-admin, sync-catalog, snapshot-readiness, send-digests)")
    parser.add_argument("--set-config", help="JSON object of non-secret provider config, for 'connector-set'")
    parser.add_argument("--dry-run", action="store_true", help="For 'send-digests': print every digest instead of sending it")
    parser.add_argument("--base-url", help="For 'send-digests' and 'run-daily': where digest links point (default: dashboard.public_url, else the local server's address)")
    parser.add_argument("--org-name", help="For 'bootstrap': the new organization's name")
    parser.add_argument("--admin-email", help="For 'bootstrap': the first admin's email address")
    parser.add_argument("--admin-name", help="For 'bootstrap': the first admin's full name")
    parser.add_argument("--password-stdin", action="store_true", help="For 'bootstrap', 'create-admin', and 'passwd': read the password from one line of stdin instead of prompting")
    parser.add_argument("--once", action="store_true", help="For 'run-worker': execute a single reclaim/poll/schedule tick and exit")
    parser.add_argument("--interval", type=float, default=5.0, help="For 'run-worker': seconds between poll iterations (default: 5.0)")
    parser.add_argument("--scope", default="read_only", help="For 'mcp-stdio': MCP permission scope when not using --token-env (default: read_only)")
    parser.add_argument("--token-env", default="", help="For 'mcp-stdio': environment variable name holding a vst_mcp_ Bearer token")
    args = parser.parse_args(argv)

    if args.command == "mcp-stdio":
        return _run_mcp_stdio(args)

    try:
        config = load_config(args.config)
    except (ConfigError, ValueError) as exc:
        print("Configuration error: %s" % exc, file=sys.stderr)
        return 2
    store = build_store(args.config)

    if args.command == "run-worker":
        return _run_worker(store, config, args)

    if args.command == "provision-app-role":
        # Run this before the first migration on a fresh database: migration 0033
        # creates the role with the development password when it is missing.
        password = os.environ.get(APP_ROLE_PASSWORD_ENV, "")
        if len(password) < APP_ROLE_MIN_PASSWORD:
            print(
                "provision-app-role needs %s set to a password of at least %d characters"
                % (APP_ROLE_PASSWORD_ENV, APP_ROLE_MIN_PASSWORD),
                file=sys.stderr,
            )
            return 2
        try:
            outcome = _provision_app_role(store.dsn, password)
        except psycopg.Error as exc:
            print("Could not provision %s: %s" % (APP_ROLE, (str(exc).strip().splitlines() or [type(exc).__name__])[0]), file=sys.stderr)
            return 1
        print("Role %s %s" % (APP_ROLE, outcome))
        return 0

    if args.command == "bootstrap":
        return _bootstrap(store, args)

    if args.command == "run-daily":
        return _run_daily(store, config, args.base_url or public_base_url(config))

    if args.command == "create-org":
        if not args.target:
            print("Usage: python3 -m src.appstore.cli create-org <name>", file=sys.stderr)
            return 2
        with store.write(Actor.system(), "org.create", "org", args.target, org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES (%s) RETURNING id", (args.target,))
                org_id = cur.fetchone()["id"]
        print("Created org %s (%s)" % (org_id, args.target))
        return 0

    if args.command in ("connector-status", "connector-set", "connector-clear"):
        if not args.target:
            print("Usage: python3 -m src.appstore.cli %s <provider_id> --org <id>" % args.command, file=sys.stderr)
            return 2
        if not args.org:
            print("%s requires --org <id>" % args.command, file=sys.stderr)
            return 2
        from src.appstore import connectors as connectors_api
        from src.config import resolve_connector_passphrase
        passphrase = resolve_connector_passphrase(config)
        actor = Actor(None, "System", "admin", org_id=args.org)

        if args.command == "connector-status":
            print(json.dumps(connectors_api.get_status(store, actor, args.org, passphrase), indent=2))
            return 0

        if args.command == "connector-set":
            provider_config = json.loads(args.set_config) if args.set_config else {}
            # Deliberately only "leave alone" (blank) or "set" (a value) here -
            # clearing a secret only (keeping its config) goes through
            # `connector-clear` instead, which deletes the whole row.
            secret = getpass.getpass("Secret (leave blank to keep the existing one): ")
            connectors_api.set_credentials(
                store, actor, args.org, args.target, provider_config, passphrase,
                secret=secret if secret else None,
            )
            print("Credentials updated for %s" % args.target)
            return 0

        if args.command == "connector-clear":
            connectors_api.clear_credentials(store, actor, args.org, args.target)
            print("Credentials cleared for %s" % args.target)
            return 0

    if args.command == "create-admin":
        if not args.target or not args.name:
            print("Usage: python3 -m src.appstore.cli create-admin <email> <name> --org <id>", file=sys.stderr)
            return 2
        if not args.org:
            print("create-admin requires --org <id> (an existing org's id)", file=sys.stderr)
            return 2
        password = _read_password(args, "Password: ")
        if password is None:
            return 2
        try:
            bootstrap_admin(store, args.name, args.target, password, org_id=args.org)
        except AppError as exc:
            print("Failed: %s" % exc, file=sys.stderr)
            return 1
        print("Created admin %s in org %s" % (args.target, args.org))
        return 0

    if args.command == "passwd":
        if not args.target:
            print("Usage: python3 -m src.appstore.cli passwd <email>", file=sys.stderr)
            return 2
        email = args.target.strip().lower()
        with store.read(org_id=None) as connection:
            row = connection.execute("SELECT id, org_id FROM users WHERE email = %s", (email,)).fetchone()
        if row is None:
            print("No user with email '%s'" % email, file=sys.stderr)
            return 1
        password = _read_password(args, "New password: ")
        if password is None:
            return 2
        with store.write(
            Actor.system(), "auth.password_set", "user", row["id"], org_id=str(row["org_id"]),
            summary="Password set via CLI",
        ) as connection:
            connection.execute(
                "UPDATE users SET password_hash = %s, failed_login_count = 0, locked_until = NULL WHERE id = %s",
                (auth_api.hash_password(password), row["id"]),
            )
        print("Password updated for %s" % email)
        return 0

    if args.command == "migrate":
        applied = store.migrate()
        print(json.dumps({"applied": applied, "all": store.applied_migrations()}, indent=2))
        return 0

    if args.command == "seed":
        # Seeding writes fictional people and records. A production database is
        # real, so it is never seeded: bootstrap the first admin instead.
        if is_production(config):
            print("seed is disabled when NULLEXPERT_ENV=production; use bootstrap or create-admin", file=sys.stderr)
            return 1
        if not args.org:
            print("seed requires --org <id>", file=sys.stderr)
            return 2
        store.migrate()
        counts = seed(store, org_id=args.org)
        print("Seeded: %s" % counts)
        return 0

    if args.command == "sync-catalog":
        # The PCI framework and its controls, without any sample records.
        # The catalog content is global, but controls/frameworks rows carry
        # per-org implementation status, so this must be scoped to an org.
        if not args.org:
            print("sync-catalog requires --org <id>", file=sys.stderr)
            return 2
        store.migrate()
        print(json.dumps(sync_catalogs(store, utc_now(), org_id=args.org), indent=2))
        return 0

    if args.command == "snapshot-readiness":
        # Today's readiness row per framework, for a daily cron. Check runs
        # record one too; this gives the chart a point on days nothing ran.
        if not args.org:
            print("snapshot-readiness requires --org <id>", file=sys.stderr)
            return 2
        from src.appstore import readiness_history
        rows = readiness_history.record(store, args.org, "scheduled")
        print(json.dumps({"recorded": rows}, indent=2))
        return 0

    if args.command == "send-digests":
        # One plain-text digest per active user with something waiting on
        # them, for a daily cron. No smtp: host, or --dry-run, prints instead.
        if not args.org:
            print("send-digests requires --org <id>", file=sys.stderr)
            return 2
        from src.appstore import notifications
        summary = notifications.send_digests(
            store, config, args.org, dry_run=args.dry_run,
            base_url=args.base_url or public_base_url(config),
        )
        print(json.dumps(summary, indent=2))
        return 1 if summary["failed"] else 0

    if args.command == "purge":
        if not args.org:
            print("purge requires --org <id>", file=sys.stderr)
            return 2
        counts = purge_samples(store, org_id=args.org)
        print("Purged: %s" % counts)
        return 0

    # users/sample_counts are now per-org since Row-Level Security was added;
    # a global count needs superuser access across all orgs, out of scope
    # for this sub-project. This ops CLI has no org context to scope by.
    # The connection string is printed with its password masked.
    print(json.dumps({
        "database": mask_dsn(store.dsn),
        "migrations": store.applied_migrations(),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
