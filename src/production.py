"""Startup checks for production mode (NULLEXPERT_ENV=production).

A deployment that would run with development defaults must refuse to start,
and say everything that is wrong at once. Nothing here ever prints a secret
value: problems name the setting and the rule, never the DSN or the key.
"""

import os
import sys
from typing import Any, List, Mapping, Optional, TextIO

import psycopg
from psycopg.conninfo import conninfo_to_dict

from src.appstore.file_store import DEFAULT_STORAGE_BACKEND, build_file_store
from src.brand import PRODUCT_NAME
from src.config import (
    DEFAULT_POSTGRES_APP_DSN,
    DEFAULT_POSTGRES_DSN,
    allowed_networks,
    is_production,
    resolve_connector_passphrase,
)

# Passwords this project's dev defaults and seed scripts use. A production DSN
# carrying one of them is the shipped credential, not a secret.
KNOWN_DEV_PASSWORDS = frozenset({
    "nullexpert", "nullexpert_app_dev_password", "fides", "fides_app_dev_password",
})
MIN_CONNECTOR_KEY_LENGTH = 32
_LOOPBACK_ONLY = frozenset({"127.0.0.1/32", "::1/128"})


def _dsn_password(dsn: str) -> Optional[str]:
    return conninfo_to_dict(dsn).get("password")


def _check_dsn(label: str, setting: str, dsn: Any, code_default: str, problems: List[str]) -> bool:
    """Whether `dsn` is usable for the database checks that follow."""
    text = str(dsn or "").strip()
    if not text or text == code_default:
        problems.append("%s must be set explicitly (%s); the built-in development default is not allowed" % (setting, label))
        return False
    try:
        password = _dsn_password(text)
    except psycopg.Error:
        problems.append("%s is not a valid PostgreSQL connection string" % setting)
        return False
    if password is not None and password in KNOWN_DEV_PASSWORDS:
        problems.append("%s uses a known development password; set a strong, unique one" % setting)
    return True


def _check_runtime_role(dsn: str, setting: str, problems: List[str]) -> None:
    """The runtime role must not be able to bypass Row-Level Security."""
    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            row = connection.execute(
                "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
            ).fetchone()
    except psycopg.Error as exc:
        first_line = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
        problems.append("%s could not connect (%s)" % (setting, first_line[:200]))
        return
    if row is None:
        problems.append("%s: the connected role could not be inspected" % setting)
        return
    if row[0]:
        problems.append("%s connects as a superuser, which bypasses row-level security; use the nullexpert_app role" % setting)
    if row[1]:
        problems.append("%s connects as a role with BYPASSRLS; use the nullexpert_app role" % setting)


def production_problems(config: Mapping[str, Any], check_database: bool = True) -> List[str]:
    """Every reason this configuration is unfit for production, empty when none."""
    problems: List[str] = []
    dashboard = config.get("dashboard") or {}
    storage = config.get("storage") or {}

    public_url = str(dashboard.get("public_url") or "").strip()
    if not public_url:
        problems.append("NULLEXPERT_PUBLIC_URL (dashboard.public_url) must be set to the https address people use")
    elif not public_url.lower().startswith("https://"):
        problems.append("NULLEXPERT_PUBLIC_URL (dashboard.public_url) must start with https://")

    _check_dsn(
        "the migration owner", "NULLEXPERT_DATABASE_URL (storage.postgres_dsn)",
        storage.get("postgres_dsn"), DEFAULT_POSTGRES_DSN, problems,
    )
    app_dsn = storage.get("postgres_app_dsn")
    app_ok = _check_dsn(
        "the runtime role", "NULLEXPERT_APP_DATABASE_URL (storage.postgres_app_dsn)",
        app_dsn, DEFAULT_POSTGRES_APP_DSN, problems,
    )
    if check_database and app_ok:
        _check_runtime_role(str(app_dsn), "NULLEXPERT_APP_DATABASE_URL (storage.postgres_app_dsn)", problems)

    env_var = str(storage.get("connector_secret_key_env_var", "NULLEXPERT_CONNECTOR_SECRET_KEY"))
    passphrase = resolve_connector_passphrase(dict(config))
    if not passphrase:
        problems.append("%s must be set to a random secret of at least %d characters" % (env_var, MIN_CONNECTOR_KEY_LENGTH))
    elif len(passphrase) < MIN_CONNECTOR_KEY_LENGTH:
        problems.append("%s must be at least %d characters long" % (env_var, MIN_CONNECTOR_KEY_LENGTH))

    backend = (
        os.environ.get("NULLEXPERT_STORAGE_BACKEND", "").strip()
        or str(storage.get("backend") or DEFAULT_STORAGE_BACKEND).strip()
    ).lower()
    if backend != "local":
        try:
            build_file_store(dict(config))
        except ValueError as exc:
            problems.append("Object storage configuration (NULLEXPERT_STORAGE_BACKEND=%s) is invalid: %s" % (backend, exc))
    return problems


def production_warnings(config: Mapping[str, Any]) -> List[str]:
    """Settings that are legal but probably not what a deployment wants."""
    warnings: List[str] = []
    try:
        networks = {str(network) for network in allowed_networks(config)}
    except ValueError:
        networks = set()
    if networks and networks <= _LOOPBACK_ONLY:
        warnings.append(
            "NULLEXPERT_API_ALLOWED_NETWORKS is loopback only, so requests that arrive through a reverse "
            "proxy are refused; list the proxy's network (for example the Docker network range)"
        )
    return warnings


def enforce_production(config: Mapping[str, Any], out: Optional[TextIO] = None) -> None:
    """Exits non-zero with every problem listed when production mode is unfit.

    Does nothing outside production. Warnings are printed but never fatal.
    """
    if not is_production(config):
        return
    stream = out if out is not None else sys.stderr
    problems = production_problems(config)
    for warning in production_warnings(config):
        print("[startup] warning: %s" % warning, file=stream)
    if problems:
        print("%s cannot start in production mode:" % PRODUCT_NAME, file=stream)
        for problem in problems:
            print("  - %s" % problem, file=stream)
        raise SystemExit(1)


def refuse_in_production(config: Mapping[str, Any], what: str) -> Optional[str]:
    """A refusal message when `what` must not run in production, else None."""
    if is_production(config):
        return "%s is disabled when NULLEXPERT_ENV=production" % what
    return None
