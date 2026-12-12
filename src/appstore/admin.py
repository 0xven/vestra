"""Administration: user management, organization profile, and read-only SSO visibility.

Every write here is admin-only. Role changes and deactivation refuse to leave
the workspace with zero active admins, because that is a lockout nobody could
recover from without direct database access. SSO configuration itself stays in
`config.yaml` (see `RUNBOOK.md`) since there is no runtime config writer and
secrets must never reach the frontend; this module only reads it back for
display.
"""

import re
from typing import Any, Callable, Dict, List, Optional, Set

import psycopg
from psycopg.types.json import Jsonb

from src.appstore.auth import MIN_PASSWORD_LENGTH, hash_password, role_mapping_plan
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.roles import require_assignable, require_manageable
from src.appstore.store import Actor, AppStore, public_user, utc_now

_ORG_FIELDS = ("company_name", "legal_entity", "primary_domain", "support_email", "timezone")
POLICY_PROFILE_FIELDS = (
    "company_name",
    "legal_entity",
    "owner_name",
    "owner_title",
    "security_email",
    "jurisdiction",
    "review_cadence",
    "effective_date",
)
_POLICY_PROFILE_MAX_LENGTH = 200
_USER_ID_ATTEMPTS = 50


def user_id_base(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "person"


def insert_user_with_unique_id(
    connection,
    org_id: Optional[str],
    name: str,
    insert_fn: Callable[[str], None],
    *,
    taken: Optional[Set[str]] = None,
    attempts: int = _USER_ID_ATTEMPTS,
) -> str:
    """Allocate a globally unique `users.id` and run `insert_fn(user_id)` in a savepoint.

    `users.id` and `users.email` are unique across every org, while Row-Level
    Security hides other orgs' rows from this transaction. A cross-org id clash
    raises `users_pkey` inside the savepoint and retries with the next suffix;
    a cross-org email clash raises `users_email_key` and becomes a readable
    `ConflictError` instead of a 500 or raw database error.
    """
    base = user_id_base(name)
    seen = set() if taken is None else taken
    user_id, suffix = base, 2
    for _attempt in range(attempts):
        while user_id in seen or (
            connection.execute("SELECT 1 FROM users WHERE id = %s", (user_id,)).fetchone()
            if org_id is None
            else connection.execute(
                "SELECT 1 FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)
            ).fetchone()
        ):
            user_id, suffix = "%s-%d" % (base, suffix), suffix + 1
        try:
            with connection.transaction():
                insert_fn(user_id)
        except psycopg.errors.UniqueViolation as exc:
            constraint = getattr(getattr(exc, "diag", None), "constraint_name", None)
            if constraint == "users_pkey":
                seen.add(user_id)
                continue
            if constraint == "users_email_key":
                raise ConflictError(
                    "That email address is already in use by another account",
                    detail={"field": "email"},
                ) from None
            raise
        seen.add(user_id)
        return user_id
    raise ConflictError("Could not choose an id for this user. Try again.")


def _require(actor: Actor, permission: str) -> None:
    if not actor.can(permission):
        raise PermissionError_(
            "Role '%s' cannot manage administration" % actor.role, detail={"permission": permission}
        )


def active_admin_count(connection, org_id: str, exclude_user_id: Optional[str] = None) -> int:
    """Active admins in the org, other than `exclude_user_id`.

    The last-active-admin guard for every path that can demote or deactivate
    an admin (this module and SSO role mapping in `auth.py`). It locks every
    active admin row, in id order, until the caller's transaction ends, so two
    concurrent demotions queue instead of each counting the other as the admin
    who remains.
    """
    rows = connection.execute(
        "SELECT id FROM users WHERE role = 'admin' AND active = 1 AND org_id = %s ORDER BY id FOR UPDATE",
        (org_id,),
    ).fetchall()
    return sum(1 for row in rows if row["id"] != exclude_user_id)


def _get_user(store: AppStore, org_id: str, user_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        with connection.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE id = %s AND org_id = %s", (user_id, org_id))
            return public_user(cur.fetchone())


# --------------------------------------------------------------------- users


def bootstrap_admin(store: AppStore, name: str, email: str, password: str, org_id: str) -> Dict[str, Any]:
    """Create the first admin for an org that has none yet.

    CLI-only (see `cli.py`'s `create-admin`): takes no `Actor` and does not
    call `_require`, because the point is to create the very first one.
    Refuses once an active admin already exists in this org, so it cannot be
    used to add more users; use `create_user` (over the admin API) or
    `passwd` for that. Only checks admin count within `org_id`, not across
    other orgs.
    """
    name = name.strip()
    email = email.strip().lower()
    if not name:
        raise ValidationError("A user needs a name", detail={"field": "name"})
    if "@" not in email:
        raise ValidationError("A user needs a valid email address", detail={"field": "email"})
    if not password:
        raise ValidationError("A password is required", detail={"field": "password"})

    base = user_id_base(name)
    now = utc_now()
    password_hash = hash_password(password)
    with store.write(
        Actor.system(), "admin.bootstrap_admin", "user", base, org_id=org_id,
        summary="Bootstrapped first admin %s" % name,
    ) as connection:
        if not connection.execute("SELECT 1 FROM org WHERE id = %s", (org_id,)).fetchone():
            raise NotFoundError("No org with id '%s'" % org_id)
        if active_admin_count(connection, org_id) > 0:
            raise ConflictError("An active admin already exists; use the admin API or 'passwd' instead")
        if connection.execute("SELECT 1 FROM users WHERE lower(email) = %s AND org_id = %s", (email, org_id)).fetchone():
            raise ValidationError("A user with that email already exists", detail={"field": "email"})
        user_id = insert_user_with_unique_id(
            connection,
            org_id,
            name,
            lambda candidate_id: connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at, employment_status, password_hash) "
                "VALUES (%s, %s, %s, %s, 'admin', 1, 'user', %s, 'active', %s)",
                (candidate_id, org_id, name, email, now, password_hash),
            ),
        )
    return _get_user(store, org_id, user_id)


def bootstrap_first_org(store: AppStore, org_name: str, name: str, email: str, password: str) -> Dict[str, Any]:
    """The first org and its first admin, created together in one transaction.

    CLI-only (`bootstrap`). Either both exist afterwards or neither does, so a
    failure never leaves an org with nobody able to sign in. Refuses when an
    active admin exists in any org, which is what keeps it a first-run command:
    it cannot be used to add a second org later. Ids and emails are unique
    across the whole database, so they are checked that way.
    """
    org_name = org_name.strip()
    name = name.strip()
    email = email.strip().lower()
    if not org_name:
        raise ValidationError("An organization needs a name", detail={"field": "org_name"})
    if not name:
        raise ValidationError("A user needs a name", detail={"field": "name"})
    if "@" not in email:
        raise ValidationError("A user needs a valid email address", detail={"field": "email"})
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            "Password must be at least %d characters" % MIN_PASSWORD_LENGTH, detail={"field": "password"}
        )

    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "person"
    now = utc_now()
    password_hash = hash_password(password)
    # org_id=None: the org does not exist yet. The audit rows that need it follow below.
    with store.write(Actor.system(), "admin.bootstrap_org", "org", org_name, org_id=None) as connection:
        if connection.execute("SELECT 1 FROM users WHERE role = 'admin' AND active = 1 LIMIT 1").fetchone():
            raise ConflictError("An active admin already exists; use the admin API, 'create-admin', or 'passwd' instead")
        if connection.execute("SELECT 1 FROM users WHERE lower(email) = %s", (email,)).fetchone():
            raise ValidationError("A user with that email already exists", detail={"field": "email"})
        org_id = str(connection.execute("INSERT INTO org (name) VALUES (%s) RETURNING id", (org_name,)).fetchone()["id"])
        user_id = insert_user_with_unique_id(
            connection,
            None,
            name,
            lambda candidate_id: connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, active, origin, created_at, employment_status, password_hash) "
                "VALUES (%s, %s, %s, %s, 'admin', 1, 'user', %s, 'active', %s)",
                (candidate_id, org_id, name, email, now, password_hash),
            ),
        )
    system = Actor.system()
    with store.write(system, "org.create", "org", org_id, org_id=org_id, summary="Created organization %s" % org_name):
        pass
    with store.write(
        system, "admin.bootstrap_admin", "user", user_id, org_id=org_id, summary="Bootstrapped first admin %s" % name,
    ):
        pass
    return {"org_id": org_id, "org_name": org_name, "user_id": user_id, "email": email}


def create_user(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "users:manage")
    name = str(payload.get("name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    role = str(payload.get("role", "employee"))
    if not name:
        raise ValidationError("A user needs a name", detail={"field": "name"})
    if "@" not in email:
        raise ValidationError("A user needs a valid email address", detail={"field": "email"})

    base = user_id_base(name)
    now = utc_now()
    title = str(payload.get("title", ""))
    with store.write(actor, "admin.user_create", "user", base, org_id=org_id, summary="Added %s" % name) as connection:
        require_assignable(connection, actor, org_id, role)
        if connection.execute("SELECT 1 FROM users WHERE lower(email) = %s AND org_id = %s", (email, org_id)).fetchone():
            raise ValidationError("A user with that email already exists", detail={"field": "email"})
        user_id = insert_user_with_unique_id(
            connection,
            org_id,
            name,
            lambda candidate_id: connection.execute(
                "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at, employment_status) "
                "VALUES (%s, %s, %s, %s, %s, %s, 1, 'user', %s, 'active')",
                (candidate_id, org_id, name, email, role, title, now),
            ),
        )
    return _get_user(store, org_id, user_id)


def update_user(store: AppStore, actor: Actor, org_id: str, user_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "users:manage")
    allowed = ("name", "title", "role", "active")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    if "active" in fields:
        fields["active"] = 1 if fields["active"] else 0

    with store.write(
        actor, "admin.user_update", "user", user_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": fields},
    ) as connection:
        row = connection.execute("SELECT * FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone()
        if row is None:
            raise NotFoundError("No user with id '%s'" % user_id)
        # Any change to a user needs their current role to be within the actor's
        # own permissions; a role change also needs the new one to be.
        require_assignable(connection, actor, org_id, fields.get("role"), row["role"])
        demoting_admin = row["role"] == "admin" and fields.get("role", "admin") != "admin"
        deactivating_admin = row["role"] == "admin" and fields.get("active", 1) == 0
        if (demoting_admin or deactivating_admin) and active_admin_count(connection, org_id, exclude_user_id=user_id) == 0:
            raise ConflictError("This is the last active admin. Promote another admin first.")
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE users SET %s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [user_id, org_id],
        )
    return _get_user(store, org_id, user_id)


def set_password(store: AppStore, actor: Actor, org_id: str, user_id: str, new_password: str) -> Dict[str, Any]:
    _require(actor, "users:manage")
    if len(new_password) < MIN_PASSWORD_LENGTH:
        raise ValidationError("Password must be at least %d characters" % MIN_PASSWORD_LENGTH, detail={"field": "password"})
    with store.write(
        actor, "admin.user_password_set", "user", user_id, org_id=org_id,
        summary="Set a password for %s" % user_id,
    ) as connection:
        target = connection.execute("SELECT role FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone()
        if target is None:
            raise NotFoundError("No user with id '%s'" % user_id)
        # Setting a stronger user's password would be a way to become them.
        require_manageable(connection, actor, org_id, target["role"])
        connection.execute(
            "UPDATE users SET password_hash = %s, failed_login_count = 0, locked_until = NULL WHERE id = %s AND org_id = %s",
            (hash_password(new_password), user_id, org_id),
        )
        # As with a password reset: sessions that trusted the old password end.
        connection.execute("DELETE FROM sessions WHERE user_id = %s AND org_id = %s", (user_id, org_id))
    return _get_user(store, org_id, user_id)


# ------------------------------------------------------------------ org settings


def _normalize_policy_profile(raw: Any) -> Dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {
        key: value
        for key, value in raw.items()
        if key in POLICY_PROFILE_FIELDS and isinstance(value, str)
    }


def _validate_policy_profile(raw: Any) -> Dict[str, str]:
    if not isinstance(raw, dict):
        raise ValidationError("policy_profile must be a JSON object", detail={"field": "policy_profile"})
    unknown = sorted(set(raw.keys()) - set(POLICY_PROFILE_FIELDS))
    if unknown:
        raise ValidationError(
            "Unsupported policy_profile fields: %s" % ", ".join(unknown),
            detail={"field": "policy_profile", "unknown": unknown},
        )
    validated: Dict[str, str] = {}
    for key, value in raw.items():
        if value is None:
            cleaned = ""
        elif isinstance(value, str):
            cleaned = value.strip()
        else:
            raise ValidationError(
                "policy_profile.%s must be a string" % key,
                detail={"field": "policy_profile.%s" % key},
            )
        if len(cleaned) > _POLICY_PROFILE_MAX_LENGTH:
            raise ValidationError(
                "policy_profile.%s must be at most %d characters" % (key, _POLICY_PROFILE_MAX_LENGTH),
                detail={"field": "policy_profile.%s" % key},
            )
        validated[key] = cleaned
    return validated


def get_org_settings(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    _require(actor, "org_settings:manage")
    with store.read(org_id=org_id) as connection:
        with connection.cursor() as cur:
            cur.execute("SELECT * FROM org_settings WHERE org_id = %s", (org_id,))
            row = cur.fetchone()
    if row:
        data = dict(row)
        data["policy_profile"] = _normalize_policy_profile(data.get("policy_profile"))
        data["onboarding_dismissed_at"] = data.get("onboarding_dismissed_at")
        return data
    return {
        **{field: "" for field in _ORG_FIELDS},
        "collection_cadence": "manual",
        "observation_review_window": "none",
        "policy_profile": {},
        "onboarding_dismissed_at": None,
    }


def update_org_settings(store: AppStore, actor: Actor, org_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "org_settings:manage")
    fields: Dict[str, Any] = {key: str(patch[key]).strip() for key in _ORG_FIELDS if key in patch}
    if "observation_review_window" in patch:
        if patch["observation_review_window"] not in ("none", "24h", "72h"):
            raise ValidationError("Choose an available observation review window")
        fields["observation_review_window"] = patch["observation_review_window"]
    if "collection_cadence" in patch:
        if patch["collection_cadence"] not in ("manual", "daily"):
            raise ValidationError("Collection cadence must be manual or daily")
        fields["collection_cadence"] = patch["collection_cadence"]
    policy_profile_patch: Optional[Dict[str, str]] = None
    if "policy_profile" in patch:
        policy_profile_patch = _validate_policy_profile(patch["policy_profile"])
        fields["policy_profile"] = policy_profile_patch
    if not fields:
        raise ValidationError("No supported fields to update")
    now = utc_now()
    with store.write(
        actor, "admin.org_settings_update", "org_settings", org_id, org_id=org_id,
        summary="Updated organization profile", detail={"fields": fields},
    ) as connection:
        existing = connection.execute(
            "SELECT policy_profile FROM org_settings WHERE org_id = %s", (org_id,)
        ).fetchone()
        db_fields: Dict[str, Any] = dict(fields)
        if policy_profile_patch is not None:
            base_profile = _normalize_policy_profile(existing["policy_profile"]) if existing else {}
            db_fields["policy_profile"] = Jsonb({**base_profile, **policy_profile_patch})
        if existing:
            assignments = ", ".join("%s = %%s" % key for key in db_fields)
            connection.execute(
                "UPDATE org_settings SET %s, updated_at = %%s, updated_by_user_id = %%s WHERE org_id = %%s" % assignments,
                list(db_fields.values()) + [now, actor.user_id, org_id],
            )
        else:
            columns = ["org_id"] + list(db_fields.keys()) + ["updated_at", "updated_by_user_id"]
            values: List[Any] = [org_id] + list(db_fields.values()) + [now, actor.user_id]
            connection.execute(
                "INSERT INTO org_settings (%s) VALUES (%s)" % (", ".join(columns), ", ".join("%s" for _ in values)),
                values,
            )
    return get_org_settings(store, actor, org_id)


# ------------------------------------------------------------------------- sso


def list_sso_providers(store: AppStore, actor: Actor, org_id: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Read-only. Secrets resolve server-side from environment variables (see
    RUNBOOK.md) and never appear here; changing a provider means editing
    config.yaml and restarting, there is no runtime config writer.

    `role_mapping` is the provider's group-to-role mapping checked against this
    org's roles (`auth.role_mapping_plan`, the same check a sign-in runs), so a
    rule naming a role this org does not have shows as skipped."""
    _require(actor, "org_settings:manage")
    providers = []
    with store.read(org_id=org_id) as connection:
        for provider_id, provider in config.get("sso", {}).items():
            provider_org = provider.get("org_id")
            if provider_org and str(provider_org).strip() != str(org_id):
                continue
            providers.append({
                "id": provider_id,
                "label": str(provider.get("label", provider_id)),
                "authorize_endpoint": provider.get("authorize_endpoint", ""),
                "token_endpoint": provider.get("token_endpoint", ""),
                "userinfo_endpoint": provider.get("userinfo_endpoint", ""),
                "redirect_uri": provider.get("redirect_uri", ""),
                "allow_signup": bool(provider.get("allow_signup", False)),
                "role_mapping": role_mapping_plan(connection, org_id, provider),
            })
    return providers
