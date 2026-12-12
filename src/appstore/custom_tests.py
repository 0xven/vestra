"""Custom test definitions.

A definition records what someone wants evaluated. Nothing executes it: only a
check module registered in `src/runner.py` produces evidence. So a definition
has no result and never reports a pass, and the API says why on every read.
"""

from typing import Any, Dict, List, Optional

from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

CATEGORIES = ("Access", "Infrastructure", "Logging", "Network", "Devices", "Code")
EDITABLE_FIELDS = ("name", "description", "category", "source", "owner_user_id", "framework_id", "control_id")

NOT_RUN_REASON = (
    "No check module implements this definition, so nothing evaluates it. "
    "It stays a definition until a check is registered for it."
)


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _row(connection, org_id: str, test_id: int):
    row = connection.execute("SELECT * FROM custom_tests WHERE id = %s AND org_id = %s", (test_id, org_id)).fetchone()
    if row is None:
        raise NotFoundError("No custom test with id %s" % test_id)
    return row


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    test = dict(row)

    def lookup(query: str, value: Optional[str]):
        return connection.execute(query, (value, org_id)).fetchone() if value else None

    owner = lookup("SELECT name FROM users WHERE id = %s AND org_id = %s", row["owner_user_id"])
    author = lookup("SELECT name FROM users WHERE id = %s AND org_id = %s", row["created_by_user_id"])
    framework = lookup("SELECT name FROM frameworks WHERE id = %s AND org_id = %s", row["framework_id"])
    control = lookup("SELECT code, title FROM controls WHERE id = %s AND org_id = %s", row["control_id"])
    may_edit = actor.can("custom_tests:write")
    test["owner_name"] = owner["name"] if owner else None
    test["created_by_name"] = author["name"] if author else None
    test["framework_name"] = framework["name"] if framework else None
    test["control_code"] = control["code"] if control else None
    test["control_title"] = control["title"] if control else None
    test["result"] = "not_run"
    test["result_reason"] = NOT_RUN_REASON
    test["can"] = {
        "edit": _allow(may_edit, "Your role cannot edit tests"),
        "run": _allow(False, NOT_RUN_REASON),
        "delete": _allow(may_edit, "Your role cannot delete tests"),
    }
    return test


def list_tests(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute("SELECT * FROM custom_tests WHERE org_id = %s ORDER BY name", (org_id,)).fetchall()
        return [_shape(connection, org_id, row, actor) for row in rows]


def get_test(store: AppStore, actor: Actor, org_id: str, test_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, test_id), actor)


def _clean(connection, org_id: str, fields: Dict[str, Any]) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    for key, value in fields.items():
        if key not in EDITABLE_FIELDS:
            continue
        if key == "name":
            text = str(value or "").strip()
            if not text:
                raise ValidationError("A test needs a name", detail={"field": "name"})
            clean[key] = text[:200]
        elif key == "category":
            if value not in CATEGORIES:
                raise ValidationError("Category must be one of %s" % ", ".join(CATEGORIES), detail={"field": "category"})
            clean[key] = value
        elif key in {"owner_user_id", "framework_id", "control_id"}:
            table = {"owner_user_id": "users", "framework_id": "frameworks", "control_id": "controls"}[key]
            if not value:
                clean[key] = None
            elif not connection.execute(
                "SELECT 1 FROM %s WHERE id = %%s AND org_id = %%s" % table, (str(value), org_id)
            ).fetchone():
                raise ValidationError("Unknown %s" % key.replace("_user_id", "").replace("_id", ""), detail={"field": key})
            else:
                clean[key] = str(value)
        else:
            clean[key] = str(value or "").strip()[:2000]
    return clean


def _unique(connection, org_id: str, name: str, test_id: Optional[int] = None) -> None:
    query = "SELECT 1 FROM custom_tests WHERE org_id = %s AND lower(name) = lower(%s)"
    params: List[Any] = [org_id, name]
    if test_id is not None:
        query += " AND id <> %s"
        params.append(test_id)
    if connection.execute(query, params).fetchone():
        raise ValidationError("A test named %s already exists" % name, detail={"field": "name"})


def create_test(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("custom_tests:write"):
        raise PermissionError_("Role '%s' cannot define tests" % actor.role)
    now = utc_now()
    name = str(payload.get("name", "")).strip()[:200]
    origin = "sample" if payload.get("origin") == "sample" else "user"
    with store.write(actor, "custom_test.create", "custom_test", name or "unnamed", org_id=org_id,
                     summary="Defined test %s" % name) as connection:
        fields = _clean(connection, org_id, {key: payload[key] for key in EDITABLE_FIELDS if key in payload})
        if "name" not in fields:
            raise ValidationError("A test needs a name", detail={"field": "name"})
        _unique(connection, org_id, fields["name"])
        columns = list(fields) + ["org_id", "created_by_user_id", "origin", "created_at", "updated_at"]
        values = list(fields.values()) + [org_id, actor.user_id, origin, now, now]
        test_id = connection.execute(
            "INSERT INTO custom_tests (%s) VALUES (%s) RETURNING id" % (", ".join(columns), ", ".join(["%s"] * len(columns))),
            values,
        ).fetchone()["id"]
    return get_test(store, actor, org_id, test_id)


def update_test(store: AppStore, actor: Actor, org_id: str, test_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("custom_tests:write"):
        raise PermissionError_("Role '%s' cannot edit tests" % actor.role)
    with store.write(actor, "custom_test.update", "custom_test", str(test_id), org_id=org_id,
                     summary="Updated %s" % ", ".join(sorted(key for key in patch if key in EDITABLE_FIELDS))) as connection:
        _row(connection, org_id, test_id)
        fields = _clean(connection, org_id, patch)
        if not fields:
            raise ValidationError("No supported fields to update")
        if "name" in fields:
            _unique(connection, org_id, fields["name"], test_id)
        connection.execute(
            "UPDATE custom_tests SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s"
            % ", ".join("%s = %%s" % key for key in fields),
            list(fields.values()) + [utc_now(), test_id, org_id],
        )
    return get_test(store, actor, org_id, test_id)


def delete_test(store: AppStore, actor: Actor, org_id: str, test_id: int) -> Dict[str, Any]:
    """A definition has never produced evidence, so deleting it loses no audit history."""
    if not actor.can("custom_tests:write"):
        raise PermissionError_("Role '%s' cannot delete tests" % actor.role)
    with store.write(actor, "custom_test.delete", "custom_test", str(test_id), org_id=org_id,
                     summary="Deleted test definition") as connection:
        _row(connection, org_id, test_id)
        connection.execute("DELETE FROM custom_tests WHERE id = %s AND org_id = %s", (test_id, org_id))
    return {"deleted": str(test_id)}
