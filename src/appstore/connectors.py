"""Per-org connector credentials: non-secret provider config plus one
encrypted secret per (org, provider). See
docs/design/specs/2026-09-06-connector-credentials-design.md.

Every write is admin-only. A secret is never returned once set - only a
last-4-character hint - and `set_credentials` leaves the stored secret
untouched when the caller omits it, so an admin can edit non-secret config
(e.g. a GitHub org name) without re-entering a token. Encryption is
Postgres's own pgcrypto (`pgp_sym_encrypt`/`pgp_sym_decrypt`), keyed by a
passphrase the caller supplies (resolved from `config.yaml`'s
`storage.connector_secret_key_env_var` by `src.config.resolve_connector_passphrase`,
Task 4) - this module never reads config.yaml itself, matching how
`admin.py` never does either.
"""

import json
from typing import Any, Dict, List, Optional

import psycopg

from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from src.integrations.registry import declared_providers


def _require_admin(actor: Actor) -> None:
    if not actor.can("connectors:manage"):
        raise PermissionError_("Role '%s' cannot manage connector credentials" % actor.role)


def _declared_provider_ids() -> List[str]:
    return [provider["id"] for provider in declared_providers()]


def get_status(store: AppStore, actor: Actor, org_id: str, passphrase: Optional[str] = None) -> List[Dict[str, Any]]:
    """Readable by any authenticated role - the Integrations page's
    'configured' state depends on it, not just Administration. `secret_hint`
    (last 4 characters) is only computed when `passphrase` is supplied;
    `secret_set` never needs it."""
    with store.read(org_id=org_id) as connection:
        with connection.cursor() as cur:
            if passphrase is not None:
                try:
                    cur.execute(
                        "SELECT provider_id, config, (secret IS NOT NULL) AS secret_set, "
                        "RIGHT(pgp_sym_decrypt(secret, %s), 4) AS secret_hint, "
                        "last_tested_at, last_test_ok, last_test_error, last_sync_at, key_version "
                        "FROM connector_credentials WHERE org_id = %s",
                        (passphrase, org_id),
                    )
                    stored = {row["provider_id"]: row for row in cur.fetchall()}
                except psycopg.errors.ExternalRoutineInvocationException:
                    # A wrong/rotated passphrase makes pgp_sym_decrypt raise for
                    # any row that needs decrypting, which would otherwise take
                    # down the whole page for every provider's status, not just
                    # the mismatched one. Retry without hints so `secret_set`
                    # (which needs no decryption) still comes back correctly.
                    connection.rollback()
                    passphrase = None
            if passphrase is None:
                cur.execute(
                    "SELECT provider_id, config, (secret IS NOT NULL) AS secret_set, NULL AS secret_hint, "
                    "last_tested_at, last_test_ok, last_test_error, last_sync_at, key_version "
                    "FROM connector_credentials WHERE org_id = %s",
                    (org_id,),
                )
                stored = {row["provider_id"]: row for row in cur.fetchall()}
    results = []
    for provider_id in _declared_provider_ids():
        row = stored.get(provider_id)
        results.append({
            "provider_id": provider_id,
            "config": dict(row["config"]) if row else {},
            "secret_set": bool(row and row["secret_set"]),
            "secret_hint": row["secret_hint"] if row and row["secret_set"] else None,
            "last_tested_at": row["last_tested_at"] if row else None,
            "last_test_ok": row["last_test_ok"] if row else None,
            "last_test_error": row["last_test_error"] if row else None,
            "last_sync_at": row["last_sync_at"] if row else None,
            "key_version": int(row["key_version"]) if row and row["key_version"] is not None else 1,
        })
    return results


def set_credentials(
    store: AppStore,
    actor: Actor,
    org_id: str,
    provider_id: str,
    config: Dict[str, Any],
    passphrase: str,
    secret: Optional[str] = None,
) -> Dict[str, Any]:
    _require_admin(actor)
    if provider_id not in _declared_provider_ids():
        raise ValidationError("Unknown provider '%s'" % provider_id, detail={"field": "provider_id"})
    if secret and not passphrase:
        raise ValidationError(
            "A connector encryption passphrase is required (set NULLEXPERT_CONNECTOR_SECRET_KEY or the configured env var)"
        )
    now = utc_now()
    with store.write(
        actor, "connectors.set_credentials", "connector_credentials", provider_id, org_id=org_id,
        summary="Updated %s connector credentials" % provider_id,
    ) as connection:
        with connection.cursor() as cur:
            if secret is None:
                # Leave the stored secret untouched.
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at, updated_by_user_id) "
                    "VALUES (%s, %s, %s, %s, %s) "
                    "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                    "config = EXCLUDED.config, updated_at = EXCLUDED.updated_at, updated_by_user_id = EXCLUDED.updated_by_user_id",
                    (org_id, provider_id, json.dumps(config), now, actor.user_id),
                )
            elif secret == "":
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, secret, updated_at, updated_by_user_id) "
                    "VALUES (%s, %s, %s, NULL, %s, %s) "
                    "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                    "config = EXCLUDED.config, secret = NULL, updated_at = EXCLUDED.updated_at, updated_by_user_id = EXCLUDED.updated_by_user_id",
                    (org_id, provider_id, json.dumps(config), now, actor.user_id),
                )
            else:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, secret, updated_at, updated_by_user_id) "
                    "VALUES (%s, %s, %s, pgp_sym_encrypt(%s, %s), %s, %s) "
                    "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                    "config = EXCLUDED.config, secret = EXCLUDED.secret, updated_at = EXCLUDED.updated_at, "
                    "updated_by_user_id = EXCLUDED.updated_by_user_id",
                    (org_id, provider_id, json.dumps(config), secret, passphrase, now, actor.user_id),
                )
    return next(row for row in get_status(store, actor, org_id, passphrase) if row["provider_id"] == provider_id)


def clear_credentials(store: AppStore, actor: Actor, org_id: str, provider_id: str) -> None:
    _require_admin(actor)
    with store.write(
        actor, "connectors.clear_credentials", "connector_credentials", provider_id, org_id=org_id,
        summary="Cleared %s connector credentials" % provider_id,
    ) as connection:
        result = connection.execute(
            "DELETE FROM connector_credentials WHERE org_id = %s AND provider_id = %s",
            (org_id, provider_id),
        )
        if result.rowcount == 0:
            raise NotFoundError("No stored credentials for provider '%s'" % provider_id)


def record_test_result(
    store: AppStore,
    actor: Actor,
    org_id: str,
    provider: str,
    ok: bool,
    error_message: Optional[str] = None,
) -> Dict[str, Any]:
    _require_admin(actor)
    if provider not in _declared_provider_ids():
        raise ValidationError("Unknown provider '%s'" % provider, detail={"field": "provider_id"})
    ok_bool = bool(ok)
    bounded_error = None if ok_bool else (str(error_message).strip()[:400] if error_message else None)
    now = utc_now()
    with store.write(
        actor,
        "connector.tested",
        "connector_credentials",
        provider,
        org_id=org_id,
        summary="Tested %s connector (%s)" % (provider, "ok" if ok_bool else "failed"),
        detail={"provider": provider, "ok": ok_bool},
    ) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "INSERT INTO connector_credentials "
                "(org_id, provider_id, config, updated_at, updated_by_user_id, last_tested_at, last_test_ok, last_test_error) "
                "VALUES (%s, %s, '{}'::jsonb, %s, %s, %s, %s, %s) "
                "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                "last_tested_at = EXCLUDED.last_tested_at, "
                "last_test_ok = EXCLUDED.last_test_ok, "
                "last_test_error = EXCLUDED.last_test_error",
                (org_id, provider, now, actor.user_id, now, ok_bool, bounded_error),
            )
    return next(row for row in get_status(store, actor, org_id) if row["provider_id"] == provider)


def record_sync_time(
    store: AppStore,
    actor: Actor,
    org_id: str,
    provider: str,
) -> Dict[str, Any]:
    _require_admin(actor)
    if provider not in _declared_provider_ids():
        raise ValidationError("Unknown provider '%s'" % provider, detail={"field": "provider_id"})
    now = utc_now()
    with store.write(
        actor,
        "connector.synced",
        "connector_credentials",
        provider,
        org_id=org_id,
        summary="Synced %s connector" % provider,
        detail={"provider": provider, "synced_at": now},
    ) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "INSERT INTO connector_credentials "
                "(org_id, provider_id, config, updated_at, updated_by_user_id, last_sync_at) "
                "VALUES (%s, %s, '{}'::jsonb, %s, %s, %s) "
                "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                "last_sync_at = EXCLUDED.last_sync_at",
                (org_id, provider, now, actor.user_id, now),
            )
    return next(row for row in get_status(store, actor, org_id) if row["provider_id"] == provider)


def get_credentials_for_check(
    store: AppStore, org_id: str, provider_id: str, passphrase: str
) -> Optional[Dict[str, Any]]:
    """Internal: used only by `src.integrations.registry.build_client`.

    Returns a dict shaped like the corresponding block of the legacy
    `config.yaml` (e.g. `{"tenant_id": ..., "client_id": ...}`), plus
    `_secret_value` holding the decrypted secret (`None` if not set, or if
    `passphrase` cannot decrypt a secret that IS set - a wrong/rotated
    passphrase must surface as "unconfigured" to `build_client`'s caller,
    not as a raw decrypt exception; `build_client` already raises
    `ProviderNotConfiguredError` whenever `_secret_value` is falsy).
    `None` overall means this org has no row at all for this provider.
    """
    with store.read(org_id=org_id) as connection:
        with connection.cursor() as cur:
            try:
                cur.execute(
                    "SELECT config, pgp_sym_decrypt(secret, %s) AS secret_value "
                    "FROM connector_credentials WHERE org_id = %s AND provider_id = %s",
                    (passphrase, org_id, provider_id),
                )
                row = cur.fetchone()
            except psycopg.errors.ExternalRoutineInvocationException:
                connection.rollback()
                cur.execute(
                    "SELECT config, NULL AS secret_value "
                    "FROM connector_credentials WHERE org_id = %s AND provider_id = %s",
                    (org_id, provider_id),
                )
                row = cur.fetchone()
    if row is None:
        return None
    settings = dict(row["config"])
    settings["_secret_value"] = row["secret_value"]
    return settings
