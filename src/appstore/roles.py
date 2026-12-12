"""Roles: the five system roles from code plus per-org custom roles (KLR-080).

System roles are read-only here; duplicating one is how an org tailors it.
Custom roles are named permission sets stored in `roles` (migration 0027).

No escalation: an actor may only create, edit, delete, or assign a role whose
permissions they hold themselves, and may only manage a user whose current role
they could have assigned. Admin holds every permission, so this only ever
limits custom roles that carry `roles:manage`, `users:manage`, or
`people:write`.
"""

import re
from typing import Any, Dict, FrozenSet, Iterable, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.permissions import (
    PERMISSIONS, ROLE_PERMISSIONS, SYSTEM_ROLE_INFO, SYSTEM_ROLES, catalog, is_system_role, resolve,
)
from src.appstore.store import Actor, AppStore, utc_now

MAX_NAME = 60
MAX_DESCRIPTION = 400


# ------------------------------------------------------------------ lookups


def role_permissions(connection, org_id: str, key: str) -> Optional[FrozenSet[str]]:
    """The role's set, or None when no such role exists in this org."""
    if is_system_role(key):
        return ROLE_PERMISSIONS[key]
    row = connection.execute("SELECT permissions FROM roles WHERE org_id = %s AND key = %s", (org_id, key)).fetchone()
    return resolve(key, row["permissions"]) if row else None


def system_role_name(key: str) -> Optional[str]:
    return SYSTEM_ROLE_INFO[key][0] if is_system_role(key) else None


def role_name(connection, org_id: str, key: str) -> str:
    if is_system_role(key):
        return SYSTEM_ROLE_INFO[key][0]
    row = connection.execute("SELECT name FROM roles WHERE org_id = %s AND key = %s", (org_id, key)).fetchone()
    return row["name"] if row else key


def _missing(actor: Actor, permissions: Iterable[str]) -> List[str]:
    return sorted(set(permissions) - actor.permissions)


def _refuse_escalation(actor: Actor, permissions: Iterable[str], doing: str) -> None:
    missing = _missing(actor, permissions)
    if missing:
        raise PermissionError_(
            "You cannot %s, because it grants permissions you do not hold: %s" % (doing, ", ".join(missing[:8])),
            detail={"permission": missing[0], "missing": missing},
        )


def require_assignable(
    connection, actor: Actor, org_id: str, new_role: Optional[str], current_role: Optional[str] = None
) -> None:
    """Validates a role for assignment and applies the no-escalation rule to
    both the role being given and the role being taken away."""
    if new_role is not None:
        granted = role_permissions(connection, org_id, new_role)
        if granted is None:
            raise ValidationError("Unknown role '%s'" % new_role[:60], detail={"field": "role"})
        _refuse_escalation(actor, granted, "assign the role '%s'" % role_name(connection, org_id, new_role))
    if current_role is not None:
        require_manageable(connection, actor, org_id, current_role)


def require_manageable(connection, actor: Actor, org_id: str, current_role: str) -> None:
    """A user whose role grants more than the actor holds cannot be managed by
    that actor: changing their role, password, or status would be a way up."""
    held = role_permissions(connection, org_id, current_role) or frozenset()
    _refuse_escalation(actor, held, "manage someone whose role is '%s'" % role_name(connection, org_id, current_role))


# -------------------------------------------------------------------- reads


def permission_catalog() -> List[Dict[str, Any]]:
    return catalog()


def list_roles(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        counts = {
            row["role"]: row["n"] for row in connection.execute(
                "SELECT role, COUNT(*) AS n FROM users WHERE org_id = %s GROUP BY role", (org_id,)
            ).fetchall()
        }
        custom = connection.execute(
            "SELECT * FROM roles WHERE org_id = %s ORDER BY lower(name)", (org_id,)
        ).fetchall()
    shaped = [
        _shape(actor, key, SYSTEM_ROLE_INFO[key][0], SYSTEM_ROLE_INFO[key][1], ROLE_PERMISSIONS[key], True,
               counts.get(key, 0), None, None)
        for key in SYSTEM_ROLES
    ]
    shaped += [
        _shape(actor, row["key"], row["name"], row["description"], resolve(row["key"], row["permissions"]), False,
               counts.get(row["key"], 0), row["created_at"], row["updated_at"])
        for row in custom
    ]
    return shaped


def _shape(
    actor: Actor, key: str, name: str, description: str, permissions: FrozenSet[str], system: bool,
    members: int, created_at: Optional[str], updated_at: Optional[str],
) -> Dict[str, Any]:
    beyond = bool(_missing(actor, permissions))

    def gate(*checks: Any) -> Dict[str, Any]:
        """The first failing (condition, reason) pair wins."""
        for failed, reason in checks:
            if failed:
                return {"allowed": False, "reason": reason}
        return {"allowed": True, "reason": ""}

    no_manage = (not actor.can("roles:manage"), "Your role cannot manage roles")
    too_strong = (beyond, "It grants permissions you do not hold")
    return {
        "key": key, "name": name, "description": description, "permissions": sorted(permissions),
        "is_system": system, "member_count": members, "created_at": created_at, "updated_at": updated_at,
        "can": {
            "assign": gate(too_strong),
            "edit": gate(no_manage, (system, "System roles cannot be changed. Duplicate it instead."), too_strong),
            "delete": gate(
                no_manage, (system, "System roles cannot be deleted"), too_strong,
                (members > 0, "Held by %d %s. Move them to another role first."
                 % (members, "person" if members == 1 else "people")),
            ),
            "duplicate": gate(no_manage, too_strong),
        },
    }


def _allow(allowed: bool, reason: str) -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _get(store: AppStore, actor: Actor, org_id: str, key: str) -> Dict[str, Any]:
    for role in list_roles(store, actor, org_id):
        if role["key"] == key:
            return role
    raise NotFoundError("No role '%s'" % key[:60])


# ---------------------------------------------------------------- mutations


def _clean_name(value: Any) -> str:
    name = " ".join(str(value or "").split())
    if not name:
        raise ValidationError("A role needs a name", detail={"field": "name"})
    if len(name) > MAX_NAME:
        raise ValidationError("A role name is at most %d characters" % MAX_NAME, detail={"field": "name"})
    if name.lower() in {info[0].lower() for info in SYSTEM_ROLE_INFO.values()} | set(SYSTEM_ROLES):
        raise ValidationError("'%s' is a built-in role. Choose another name." % name, detail={"field": "name"})
    return name


def _clean_description(value: Any) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > MAX_DESCRIPTION:
        raise ValidationError("A description is at most %d characters" % MAX_DESCRIPTION, detail={"field": "description"})
    return text


def _clean_permissions(value: Any) -> List[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValidationError("Permissions must be a list of permission keys", detail={"field": "permissions"})
    unknown = sorted(set(value) - PERMISSIONS)
    if unknown:
        raise ValidationError("Unknown permission: %s" % ", ".join(item[:60] for item in unknown[:5]),
                              detail={"field": "permissions", "unknown": unknown[:20]})
    return sorted(set(value))


def _name_taken(connection, org_id: str, name: str, except_key: Optional[str] = None) -> bool:
    query = "SELECT 1 FROM roles WHERE org_id = %s AND lower(name) = lower(%s)"
    params: List[Any] = [org_id, name]
    if except_key:
        query += " AND key != %s"
        params.append(except_key)
    return connection.execute(query, params).fetchone() is not None


def _new_key(connection, org_id: str, name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    if not base or not base[0].isalpha():
        base = "role_" + base
    base = base[:34].rstrip("_")
    if len(base) < 2 or base in SYSTEM_ROLES:
        base = (base + "_role")[:40]
    key, suffix = base, 2
    while connection.execute("SELECT 1 FROM roles WHERE org_id = %s AND key = %s", (org_id, key)).fetchone():
        key, suffix = "%s_%d" % (base, suffix), suffix + 1
    return key


def create_role(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    actor.require("roles:manage")
    name = _clean_name(payload.get("name"))
    description = _clean_description(payload.get("description"))
    permissions = _clean_permissions(payload.get("permissions", []))
    _refuse_escalation(actor, permissions, "create this role")
    now = utc_now()
    with store.write(
        actor, "role.create", "role", name, org_id=org_id, summary="Created role %s" % name,
        detail={"permissions": permissions},
    ) as connection:
        if _name_taken(connection, org_id, name):
            raise ValidationError("A role named '%s' already exists" % name, detail={"field": "name"})
        key = _new_key(connection, org_id, name)
        connection.execute(
            "INSERT INTO roles (org_id, key, name, description, permissions, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (org_id, key, name, description, permissions, now, now),
        )
    return _get(store, actor, org_id, key)


def update_role(store: AppStore, actor: Actor, org_id: str, key: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    actor.require("roles:manage")
    if is_system_role(key):
        raise ConflictError("System roles cannot be changed. Duplicate it as a custom role instead.")
    fields: Dict[str, Any] = {}
    if "name" in patch:
        fields["name"] = _clean_name(patch["name"])
    if "description" in patch:
        fields["description"] = _clean_description(patch["description"])
    if "permissions" in patch:
        fields["permissions"] = _clean_permissions(patch["permissions"])
    if not fields:
        raise ValidationError("No supported fields to update")
    current = frozenset(_get(store, actor, org_id, key)["permissions"])
    _refuse_escalation(actor, current, "edit this role")
    if "permissions" in fields:
        _refuse_escalation(actor, fields["permissions"], "give this role those permissions")
    proposed = set(fields.get("permissions", current))
    with store.write(
        actor, "role.update", "role", key, org_id=org_id, summary="Updated role %s" % key,
        # What changed, not the whole new list.
        detail={"fields": sorted(fields), "added": sorted(proposed - current), "removed": sorted(current - proposed)},
    ) as connection:
        if connection.execute("SELECT 1 FROM roles WHERE org_id = %s AND key = %s", (org_id, key)).fetchone() is None:
            raise NotFoundError("No role '%s'" % key[:60])
        if "name" in fields and _name_taken(connection, org_id, fields["name"], except_key=key):
            raise ValidationError("A role named '%s' already exists" % fields["name"], detail={"field": "name"})
        assignments = ", ".join("%s = %%s" % column for column in fields)
        connection.execute(
            "UPDATE roles SET %s, updated_at = %%s WHERE org_id = %%s AND key = %%s" % assignments,
            list(fields.values()) + [utc_now(), org_id, key],
        )
    return _get(store, actor, org_id, key)


def delete_role(store: AppStore, actor: Actor, org_id: str, key: str) -> Dict[str, Any]:
    actor.require("roles:manage")
    if is_system_role(key):
        raise ConflictError("System roles cannot be deleted")
    with store.write(actor, "role.delete", "role", key, org_id=org_id, summary="Deleted role %s" % key) as connection:
        row = connection.execute("SELECT * FROM roles WHERE org_id = %s AND key = %s", (org_id, key)).fetchone()
        if row is None:
            raise NotFoundError("No role '%s'" % key[:60])
        _refuse_escalation(actor, resolve(key, row["permissions"]), "delete this role")
        members = connection.execute(
            "SELECT COUNT(*) AS n FROM users WHERE org_id = %s AND role = %s", (org_id, key)
        ).fetchone()["n"]
        if members:
            raise ConflictError(
                "Role '%s' is held by %d %s. Move them to another role first."
                % (row["name"], members, "person" if members == 1 else "people"),
                detail={"member_count": members},
            )
        connection.execute("DELETE FROM roles WHERE org_id = %s AND key = %s", (org_id, key))
    return {"deleted": key}


def duplicate_role(store: AppStore, actor: Actor, org_id: str, key: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    actor.require("roles:manage")
    source = _get(store, actor, org_id, key)
    return create_role(store, actor, org_id, {
        "name": payload.get("name") or "%s (custom)" % source["name"],
        "description": payload.get("description", source["description"]),
        "permissions": source["permissions"],
    })
