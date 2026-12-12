"""Asset inventory.

Every fact here was recorded by a person. No connector discovers or syncs
assets yet, so nothing claims live coverage. What needs attention is derived
from the record on every read, never stored. Taking an asset out of scope
shrinks what an audit covers, so it needs an approver and a written reason.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

KINDS = ("cloud_account", "database", "repository", "endpoint", "domain", "network", "application", "saas")
ENVIRONMENTS = ("production", "staging", "corporate")
CRITICALITIES = ("critical", "high", "medium", "low")

#  Review windows in days. Defaults, not a standard: confirm with the GRC owner.
REVIEW_DAYS = {"critical": 90, "high": 180, "medium": 365, "low": 365}
EXPOSED_REVIEW_DAYS = 90

EDITABLE_FIELDS = (
    "name", "kind", "environment", "source", "description", "owner_user_id", "criticality",
    "internet_facing", "encryption_confirmed",
)


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _row(connection, org_id: str, asset_id: int):
    row = connection.execute("SELECT * FROM assets WHERE id = %s AND org_id = %s", (asset_id, org_id)).fetchone()
    if row is None:
        raise NotFoundError("No asset with id %s" % asset_id)
    return row


def _days_since(stamp: Optional[str]) -> Optional[int]:
    if not stamp:
        return None
    try:
        parsed = datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - parsed).days


def attention_reasons(row) -> List[str]:
    """Why this asset needs someone to look at it. Empty means nothing is outstanding."""
    if not row["in_scope"]:
        return []
    reasons: List[str] = []
    if not row["owner_user_id"]:
        reasons.append("No owner assigned")
    if not row["encryption_confirmed"]:
        reasons.append("Encryption not confirmed")
    age = _days_since(row["last_reviewed_at"])
    window = REVIEW_DAYS[row["criticality"]]
    if row["internet_facing"]:
        window = min(window, EXPOSED_REVIEW_DAYS)
    if age is None:
        reasons.append("Never reviewed")
    elif age > window:
        reasons.append("Review overdue (last %d days ago, window %d)" % (age, window))
    return reasons


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    asset = dict(row)

    def name_of(user_id: Optional[str]) -> Optional[str]:
        if not user_id:
            return None
        found = connection.execute("SELECT name FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone()
        return found["name"] if found else None

    controls = [dict(item) for item in connection.execute(
        "SELECT c.id, c.code, c.title, c.implementation_status FROM asset_controls l "
        "JOIN controls c ON c.id = l.control_id AND c.org_id = l.org_id "
        "WHERE l.asset_id = %s AND l.org_id = %s ORDER BY c.code",
        (row["id"], org_id),
    ).fetchall()]
    # Vulnerabilities name their asset in free text ("payments-api (prod)"), so a
    # finding counts when its asset starts with this asset's name.
    findings = [dict(item) for item in connection.execute(
        "SELECT id, identifier, title, severity, status FROM vulnerabilities "
        "WHERE org_id = %s AND status IN ('open', 'in_progress') "
        "AND (lower(asset) = lower(%s) OR lower(asset) LIKE lower(%s) || ' %%') ORDER BY id",
        (org_id, row["name"], row["name"]),
    ).fetchall()]
    history = [dict(item) for item in connection.execute(
        "SELECT at, actor_name, action, summary FROM audit_events "
        "WHERE org_id = %s AND entity_type = 'asset' AND entity_id = %s ORDER BY id DESC LIMIT 8",
        (org_id, str(row["id"])),
    ).fetchall()]

    reasons = attention_reasons(row)
    if not row["in_scope"]:
        state = "out_of_scope"
    elif reasons:
        state = "needs_attention"
    else:
        state = "healthy"
    may_edit = actor.can("assets:write")
    may_decide = actor.can("assets:approve")

    asset["internet_facing"] = bool(row["internet_facing"])
    asset["encryption_confirmed"] = bool(row["encryption_confirmed"])
    asset["in_scope"] = bool(row["in_scope"])
    asset["owner_name"] = name_of(row["owner_user_id"])
    asset["reviewed_by_name"] = name_of(row["reviewed_by_user_id"])
    asset["scope_decided_by_name"] = name_of(row["scope_decided_by_user_id"])
    asset["review_age_days"] = _days_since(row["last_reviewed_at"])
    asset["attention_reasons"] = reasons
    asset["state"] = state
    asset["controls"] = controls
    asset["open_findings"] = findings
    asset["history"] = history
    asset["can"] = {
        "edit": _allow(may_edit, "Your role cannot edit assets"),
        "review": _allow(
            may_edit and bool(row["owner_user_id"]),
            "Your role cannot review assets" if not may_edit else "Assign an owner before recording a review",
        ),
        "remove_from_scope": _allow(
            may_decide and bool(row["in_scope"]),
            "An approver or admin must take an asset out of scope" if not may_decide else "Already out of scope",
        ),
        "add_to_scope": _allow(may_edit and not row["in_scope"], "Already in scope"),
        "delete": _allow(
            may_edit and row["last_reviewed_at"] is None and not controls,
            "Only an asset that was never reviewed and links no controls can be deleted. Take it out of scope instead.",
        ),
    }
    return asset


# ------------------------------------------------------------------------ reads


def list_assets(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM assets WHERE org_id = %s "
            "ORDER BY CASE criticality WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, name",
            (org_id,),
        ).fetchall()
        return [_shape(connection, org_id, row, actor) for row in rows]


def get_asset(store: AppStore, actor: Actor, org_id: str, asset_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, asset_id), actor)


# --------------------------------------------------------------------- mutations


def _clean(connection, org_id: str, fields: Dict[str, Any]) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    for key, value in fields.items():
        if key not in EDITABLE_FIELDS:
            continue
        if key == "name":
            text = str(value or "").strip()
            if not text:
                raise ValidationError("An asset needs a name", detail={"field": "name"})
            clean[key] = text[:200]
        elif key in {"kind", "environment", "criticality"}:
            allowed = {"kind": KINDS, "environment": ENVIRONMENTS, "criticality": CRITICALITIES}[key]
            text = str(value or "").strip().lower()
            if text not in allowed:
                raise ValidationError("%s must be one of %s" % (key.capitalize(), ", ".join(allowed)), detail={"field": key})
            clean[key] = text
        elif key in {"internet_facing", "encryption_confirmed"}:
            if not isinstance(value, bool):
                raise ValidationError("'%s' must be true or false" % key, detail={"field": key})
            clean[key] = 1 if value else 0
        elif key == "owner_user_id":
            if not value:
                clean[key] = None
            elif not connection.execute(
                "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1", (str(value), org_id)
            ).fetchone():
                raise ValidationError("The owner must be an active person in this workspace", detail={"field": "owner_user_id"})
            else:
                clean[key] = str(value)
        else:
            clean[key] = str(value or "").strip()[:2000]
    return clean


def _unique(connection, org_id: str, name: str, asset_id: Optional[int] = None) -> None:
    query = "SELECT 1 FROM assets WHERE org_id = %s AND lower(name) = lower(%s)"
    params: List[Any] = [org_id, name]
    if asset_id is not None:
        query += " AND id <> %s"
        params.append(asset_id)
    if connection.execute(query, params).fetchone():
        raise ValidationError("%s is already in the inventory" % name, detail={"field": "name"})


def create_asset(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("assets:write"):
        raise PermissionError_("Role '%s' cannot add assets" % actor.role)
    origin = "sample" if payload.get("origin") == "sample" else "user"
    now = utc_now()
    name = str(payload.get("name", "")).strip()[:200]
    with store.write(actor, "asset.create", "asset", name or "unnamed", org_id=org_id, summary="Added asset %s" % name) as connection:
        fields = _clean(connection, org_id, {key: payload[key] for key in EDITABLE_FIELDS if key in payload})
        if "name" not in fields:
            raise ValidationError("An asset needs a name", detail={"field": "name"})
        _unique(connection, org_id, fields["name"])
        columns = list(fields) + ["org_id", "origin", "created_at", "updated_at"]
        values = list(fields.values()) + [org_id, origin, now, now]
        asset_id = connection.execute(
            "INSERT INTO assets (%s) VALUES (%s) RETURNING id" % (", ".join(columns), ", ".join(["%s"] * len(columns))),
            values,
        ).fetchone()["id"]
    return get_asset(store, actor, org_id, asset_id)


def update_asset(store: AppStore, actor: Actor, org_id: str, asset_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("assets:write"):
        raise PermissionError_("Role '%s' cannot edit assets" % actor.role)
    with store.write(
        actor, "asset.update", "asset", str(asset_id), org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(key for key in patch if key in EDITABLE_FIELDS)),
    ) as connection:
        _row(connection, org_id, asset_id)
        fields = _clean(connection, org_id, patch)
        if not fields:
            raise ValidationError("No supported fields to update")
        if "name" in fields:
            _unique(connection, org_id, fields["name"], asset_id)
        connection.execute(
            "UPDATE assets SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s"
            % ", ".join("%s = %%s" % key for key in fields),
            list(fields.values()) + [utc_now(), asset_id, org_id],
        )
    return get_asset(store, actor, org_id, asset_id)


def record_review(store: AppStore, actor: Actor, org_id: str, asset_id: int, note: str = "") -> Dict[str, Any]:
    if not actor.can("assets:write"):
        raise PermissionError_("Role '%s' cannot review assets" % actor.role)
    with store.write(
        actor, "asset.review", "asset", str(asset_id), org_id=org_id,
        summary="Reviewed by %s%s" % (actor.name, (": " + note.strip()[:160]) if note.strip() else ""),
    ) as connection:
        row = _row(connection, org_id, asset_id)
        if not row["owner_user_id"]:
            raise ConflictError("Assign an owner to %s before recording a review" % row["name"])
        now = utc_now()
        connection.execute(
            "UPDATE assets SET last_reviewed_at = %s, reviewed_by_user_id = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, now, asset_id, org_id),
        )
    return get_asset(store, actor, org_id, asset_id)


def set_scope(store: AppStore, actor: Actor, org_id: str, asset_id: int, in_scope: bool, note: str = "") -> Dict[str, Any]:
    if not in_scope and not actor.can("assets:approve"):
        raise PermissionError_("Role '%s' cannot take assets out of scope. An approver or admin must." % actor.role)
    if in_scope and not actor.can("assets:write"):
        raise PermissionError_("Role '%s' cannot change scope" % actor.role)
    if not in_scope and not note.strip():
        raise ValidationError("Say why this asset is leaving scope", detail={"field": "note"})
    with store.write(
        actor, "asset.scope_out" if not in_scope else "asset.scope_in", "asset", str(asset_id), org_id=org_id,
        summary=("Taken out of scope: %s" % note.strip()[:160]) if not in_scope else "Returned to scope",
    ) as connection:
        row = _row(connection, org_id, asset_id)
        if bool(row["in_scope"]) == in_scope:
            raise ConflictError("%s is already %s" % (row["name"], "in scope" if in_scope else "out of scope"))
        connection.execute(
            "UPDATE assets SET in_scope = %s, scope_note = %s, scope_decided_by_user_id = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (1 if in_scope else 0, "" if in_scope else note.strip()[:1000], actor.user_id, utc_now(), asset_id, org_id),
        )
    return get_asset(store, actor, org_id, asset_id)


def delete_asset(store: AppStore, actor: Actor, org_id: str, asset_id: int) -> Dict[str, Any]:
    if not actor.can("assets:write"):
        raise PermissionError_("Role '%s' cannot delete assets" % actor.role)
    with store.write(actor, "asset.delete", "asset", str(asset_id), org_id=org_id, summary="Deleted asset") as connection:
        row = _row(connection, org_id, asset_id)
        linked = connection.execute(
            "SELECT 1 FROM asset_controls WHERE asset_id = %s AND org_id = %s", (asset_id, org_id)
        ).fetchone()
        if row["last_reviewed_at"] is not None or linked:
            raise ConflictError("%s has review history or linked controls. Take it out of scope instead." % row["name"])
        connection.execute("DELETE FROM assets WHERE id = %s AND org_id = %s", (asset_id, org_id))
    return {"deleted": str(asset_id)}


def link_control(store: AppStore, actor: Actor, org_id: str, asset_id: int, control_ref: str) -> Dict[str, Any]:
    from src.appstore.controls import resolve_control_ref

    if not actor.can("assets:write"):
        raise PermissionError_("Role '%s' cannot link controls" % actor.role)
    with store.write(
        actor, "asset.link_control", "asset", str(asset_id), org_id=org_id,
        summary="Linked control %s" % str(control_ref)[:60],
    ) as connection:
        _row(connection, org_id, asset_id)
        control_id = resolve_control_ref(connection, org_id, control_ref)
        connection.execute(
            "INSERT INTO asset_controls (asset_id, control_id, org_id, linked_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (asset_id, control_id, org_id, utc_now()),
        )
    return get_asset(store, actor, org_id, asset_id)


def unlink_control(store: AppStore, actor: Actor, org_id: str, asset_id: int, control_id: str) -> Dict[str, Any]:
    if not actor.can("assets:write"):
        raise PermissionError_("Role '%s' cannot unlink controls" % actor.role)
    with store.write(
        actor, "asset.unlink_control", "asset", str(asset_id), org_id=org_id,
        summary="Unlinked control %s" % control_id[:60],
    ) as connection:
        _row(connection, org_id, asset_id)
        connection.execute(
            "DELETE FROM asset_controls WHERE asset_id = %s AND control_id = %s AND org_id = %s",
            (asset_id, control_id, org_id),
        )
    return get_asset(store, actor, org_id, asset_id)
