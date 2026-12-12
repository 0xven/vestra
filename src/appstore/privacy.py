"""Privacy processing activities.

An activity is active only when the record says what is processed, why, on what
lawful basis, about whom, where, for how long, and who owns it. Special category
data and legitimate interests both need a current assessment document linked.
The gaps are derived on every read, so the list and the activate action agree.
If an edit to an active activity opens a gap, it returns to draft.

    draft -> active (approver) -> archived (approver, with a reason) -> draft
"""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

LAWFUL_BASES = ("consent", "contract", "legal_obligation", "vital_interests", "public_task", "legitimate_interests")
LIST_FIELDS = ("data_subjects", "data_categories", "locations")
EDITABLE_FIELDS = (
    "name", "description", "purpose", "lawful_basis", "data_subjects", "data_categories", "special_categories",
    "locations", "retention", "responsible_group", "owner_user_id", "assessment_document_id",
)

#  Default review cadence for an active record. Confirm with the privacy owner.
REVIEW_DAYS = 365


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _row(connection, org_id: str, activity_id: int):
    row = connection.execute(
        "SELECT * FROM processing_activities WHERE id = %s AND org_id = %s", (activity_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No processing activity with id %s" % activity_id)
    return row


def _list(raw: Any) -> List[str]:
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return []
    return [str(item)[:120] for item in value[:40]] if isinstance(value, list) else []


def _days_since(stamp: Optional[str]) -> Optional[int]:
    if not stamp:
        return None
    try:
        parsed = datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - parsed).days


def _assessment(connection, org_id: str, document_id: Optional[str]) -> Optional[Dict[str, Any]]:
    if not document_id:
        return None
    row = connection.execute(
        "SELECT id, title, status, expires_at FROM documents WHERE id = %s AND org_id = %s", (document_id, org_id)
    ).fetchone()
    if row is None:
        return None
    document = dict(row)
    expired = False
    if document["expires_at"]:
        expired = str(document["expires_at"])[:10] < datetime.now(timezone.utc).strftime("%Y-%m-%d")
    document["is_current"] = document["status"] == "current" and not expired
    return document


def activation_gaps(connection, org_id: str, row) -> List[str]:
    gaps: List[str] = []
    if not str(row["purpose"] or "").strip():
        gaps.append("Document the purpose")
    if not row["lawful_basis"]:
        gaps.append("Choose a lawful basis")
    if not _list(row["data_subjects"]):
        gaps.append("Record whose data is processed")
    if not _list(row["data_categories"]):
        gaps.append("Record the data categories")
    if not _list(row["locations"]):
        gaps.append("Record where the data is stored")
    if not str(row["retention"] or "").strip():
        gaps.append("State the retention period")
    if not row["owner_user_id"]:
        gaps.append("Assign an owner")
    needs_assessment = bool(row["special_categories"]) or row["lawful_basis"] == "legitimate_interests"
    if needs_assessment:
        assessment = _assessment(connection, org_id, row["assessment_document_id"])
        why = "special category data" if row["special_categories"] else "legitimate interests"
        if assessment is None:
            gaps.append("Link an assessment document for %s" % why)
        elif not assessment["is_current"]:
            gaps.append("The linked assessment is not current")
    return gaps


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    activity = dict(row)

    def name_of(user_id: Optional[str]) -> Optional[str]:
        if not user_id:
            return None
        found = connection.execute("SELECT name FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone()
        return found["name"] if found else None

    assets = [dict(item) for item in connection.execute(
        "SELECT a.id, a.name, a.kind, a.in_scope FROM processing_activity_assets l "
        "JOIN assets a ON a.id = l.asset_id AND a.org_id = l.org_id WHERE l.activity_id = %s AND l.org_id = %s ORDER BY a.name",
        (row["id"], org_id),
    ).fetchall()]
    vendors = [dict(item) for item in connection.execute(
        "SELECT v.id, v.name, v.status, v.is_subprocessor FROM processing_activity_vendors l "
        "JOIN vendors v ON v.id = l.vendor_id AND v.org_id = l.org_id WHERE l.activity_id = %s AND l.org_id = %s ORDER BY v.name",
        (row["id"], org_id),
    ).fetchall()]
    for vendor in vendors:
        vendor["is_subprocessor"] = bool(vendor["is_subprocessor"])
    for asset in assets:
        asset["in_scope"] = bool(asset["in_scope"])

    gaps = activation_gaps(connection, org_id, row)
    status = row["status"]
    review_age = _days_since(row["last_reviewed_at"])
    may_edit = actor.can("privacy:write")
    may_decide = actor.can("privacy:approve")

    if not may_decide:
        activate = _allow(False, "An approver or admin must activate a processing record")
    elif status != "draft":
        activate = _allow(False, "Only a draft can be activated")
    elif gaps:
        activate = _allow(False, gaps[0])
    else:
        activate = _allow(True)

    for key in LIST_FIELDS:
        activity[key] = _list(row[key])
    activity["special_categories"] = bool(row["special_categories"])
    activity["owner_name"] = name_of(row["owner_user_id"])
    activity["activated_by_name"] = name_of(row["activated_by_user_id"])
    activity["reviewed_by_name"] = name_of(row["reviewed_by_user_id"])
    activity["assessment"] = _assessment(connection, org_id, row["assessment_document_id"])
    activity["assessment_required"] = bool(row["special_categories"]) or row["lawful_basis"] == "legitimate_interests"
    activity["assets"] = assets
    activity["vendors"] = vendors
    activity["activation_gaps"] = gaps
    activity["review_age_days"] = review_age
    activity["review_due"] = status == "active" and (review_age is None or review_age > REVIEW_DAYS)
    activity["can"] = {
        "edit": _allow(may_edit and status != "archived", "Your role cannot edit processing records" if not may_edit else "Restore it to edit"),
        "activate": activate,
        "review": _allow(may_edit and status == "active", "Only an active record can be reviewed" if may_edit else "Your role cannot record reviews"),
        "archive": _allow(may_decide and status != "archived", "An approver or admin must archive a record" if not may_decide else "Already archived"),
        "restore": _allow(may_edit and status == "archived", "Only an archived record can be restored"),
    }
    return activity


# ------------------------------------------------------------------------ reads


def list_activities(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM processing_activities WHERE org_id = %s ORDER BY name", (org_id,)
        ).fetchall()
        return [_shape(connection, org_id, row, actor) for row in rows]


def get_activity(store: AppStore, actor: Actor, org_id: str, activity_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, activity_id), actor)


# --------------------------------------------------------------------- mutations


def _clean(connection, org_id: str, fields: Dict[str, Any]) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    for key, value in fields.items():
        if key not in EDITABLE_FIELDS:
            continue
        if key == "name":
            text = str(value or "").strip()
            if not text:
                raise ValidationError("A processing activity needs a name", detail={"field": "name"})
            clean[key] = text[:200]
        elif key == "lawful_basis":
            if value in (None, ""):
                clean[key] = None
            elif value not in LAWFUL_BASES:
                raise ValidationError("Lawful basis must be one of %s" % ", ".join(LAWFUL_BASES), detail={"field": key})
            else:
                clean[key] = value
        elif key in LIST_FIELDS:
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValidationError("'%s' must be a list of strings" % key, detail={"field": key})
            unique: List[str] = []
            for item in value:
                text = item.strip()[:120]
                if text and text not in unique:
                    unique.append(text)
            clean[key] = json.dumps(unique[:40], ensure_ascii=False)
        elif key == "special_categories":
            if not isinstance(value, bool):
                raise ValidationError("'special_categories' must be true or false", detail={"field": key})
            clean[key] = 1 if value else 0
        elif key == "owner_user_id":
            if not value:
                clean[key] = None
            elif not connection.execute(
                "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1", (str(value), org_id)
            ).fetchone():
                raise ValidationError("The owner must be an active person in this workspace", detail={"field": key})
            else:
                clean[key] = str(value)
        elif key == "assessment_document_id":
            if not value:
                clean[key] = None
            elif not connection.execute(
                "SELECT 1 FROM documents WHERE id = %s AND org_id = %s", (str(value), org_id)
            ).fetchone():
                raise ValidationError("Unknown document", detail={"field": key})
            else:
                clean[key] = str(value)
        else:
            clean[key] = str(value or "").strip()[:2000]
    return clean


def _unique(connection, org_id: str, name: str, activity_id: Optional[int] = None) -> None:
    query = "SELECT 1 FROM processing_activities WHERE org_id = %s AND lower(name) = lower(%s)"
    params: List[Any] = [org_id, name]
    if activity_id is not None:
        query += " AND id <> %s"
        params.append(activity_id)
    if connection.execute(query, params).fetchone():
        raise ValidationError("%s is already recorded" % name, detail={"field": "name"})


def create_activity(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("privacy:write"):
        raise PermissionError_("Role '%s' cannot record processing activities" % actor.role)
    origin = "sample" if payload.get("origin") == "sample" else "user"
    now = utc_now()
    name = str(payload.get("name", "")).strip()[:200]
    with store.write(actor, "processing.create", "processing_activity", name or "unnamed", org_id=org_id,
                     summary="Recorded processing activity %s" % name) as connection:
        fields = _clean(connection, org_id, {key: payload[key] for key in EDITABLE_FIELDS if key in payload})
        if "name" not in fields:
            raise ValidationError("A processing activity needs a name", detail={"field": "name"})
        _unique(connection, org_id, fields["name"])
        columns = list(fields) + ["org_id", "status", "origin", "created_at", "updated_at"]
        values = list(fields.values()) + [org_id, "draft", origin, now, now]
        activity_id = connection.execute(
            "INSERT INTO processing_activities (%s) VALUES (%s) RETURNING id"
            % (", ".join(columns), ", ".join(["%s"] * len(columns))),
            values,
        ).fetchone()["id"]
    return get_activity(store, actor, org_id, activity_id)


def update_activity(store: AppStore, actor: Actor, org_id: str, activity_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("privacy:write"):
        raise PermissionError_("Role '%s' cannot edit processing activities" % actor.role)
    with store.write(actor, "processing.update", "processing_activity", str(activity_id), org_id=org_id,
                     summary="Updated %s" % ", ".join(sorted(key for key in patch if key in EDITABLE_FIELDS))) as connection:
        row = _row(connection, org_id, activity_id)
        if row["status"] == "archived":
            raise ConflictError("Restore %s before editing it" % row["name"])
        fields = _clean(connection, org_id, patch)
        if not fields:
            raise ValidationError("No supported fields to update")
        if "name" in fields:
            _unique(connection, org_id, fields["name"], activity_id)
        connection.execute(
            "UPDATE processing_activities SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s"
            % ", ".join("%s = %%s" % key for key in fields),
            list(fields.values()) + [utc_now(), activity_id, org_id],
        )
        if row["status"] == "active" and activation_gaps(connection, org_id, _row(connection, org_id, activity_id)):
            # The edit removed a fact the activation depended on.
            connection.execute(
                "UPDATE processing_activities SET status = 'draft', activated_by_user_id = NULL WHERE id = %s AND org_id = %s",
                (activity_id, org_id),
            )
    return get_activity(store, actor, org_id, activity_id)


def activate(store: AppStore, actor: Actor, org_id: str, activity_id: int) -> Dict[str, Any]:
    if not actor.can("privacy:approve"):
        raise PermissionError_("Role '%s' cannot activate processing records. An approver or admin must." % actor.role)
    with store.write(actor, "processing.activate", "processing_activity", str(activity_id), org_id=org_id,
                     summary="Activated by %s" % actor.name) as connection:
        row = _row(connection, org_id, activity_id)
        if row["status"] != "draft":
            raise ConflictError("Only a draft can be activated", detail={"status": row["status"]})
        gaps = activation_gaps(connection, org_id, row)
        if gaps:
            raise ConflictError("%s cannot be activated yet: %s" % (row["name"], "; ".join(gaps)), detail={"gaps": gaps})
        now = utc_now()
        connection.execute(
            "UPDATE processing_activities SET status = 'active', activated_by_user_id = %s, last_reviewed_at = %s, "
            "reviewed_by_user_id = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (actor.user_id, now, actor.user_id, now, activity_id, org_id),
        )
    return get_activity(store, actor, org_id, activity_id)


def record_review(store: AppStore, actor: Actor, org_id: str, activity_id: int) -> Dict[str, Any]:
    if not actor.can("privacy:write"):
        raise PermissionError_("Role '%s' cannot record reviews" % actor.role)
    with store.write(actor, "processing.review", "processing_activity", str(activity_id), org_id=org_id,
                     summary="Reviewed by %s" % actor.name) as connection:
        row = _row(connection, org_id, activity_id)
        if row["status"] != "active":
            raise ConflictError("Only an active record can be reviewed")
        now = utc_now()
        connection.execute(
            "UPDATE processing_activities SET last_reviewed_at = %s, reviewed_by_user_id = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (now, actor.user_id, now, activity_id, org_id),
        )
    return get_activity(store, actor, org_id, activity_id)


def archive(store: AppStore, actor: Actor, org_id: str, activity_id: int, reason: str) -> Dict[str, Any]:
    if not actor.can("privacy:approve"):
        raise PermissionError_("Role '%s' cannot archive processing records. An approver or admin must." % actor.role)
    if not reason.strip():
        raise ValidationError("Say why this processing stopped", detail={"field": "reason"})
    with store.write(actor, "processing.archive", "processing_activity", str(activity_id), org_id=org_id,
                     summary="Archived: %s" % reason.strip()[:160]) as connection:
        row = _row(connection, org_id, activity_id)
        if row["status"] == "archived":
            raise ConflictError("%s is already archived" % row["name"])
        connection.execute(
            "UPDATE processing_activities SET status = 'archived', archive_reason = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (reason.strip()[:1000], utc_now(), activity_id, org_id),
        )
    return get_activity(store, actor, org_id, activity_id)


def restore(store: AppStore, actor: Actor, org_id: str, activity_id: int) -> Dict[str, Any]:
    if not actor.can("privacy:write"):
        raise PermissionError_("Role '%s' cannot restore processing records" % actor.role)
    with store.write(actor, "processing.restore", "processing_activity", str(activity_id), org_id=org_id,
                     summary="Restored to draft") as connection:
        row = _row(connection, org_id, activity_id)
        if row["status"] != "archived":
            raise ConflictError("Only an archived record can be restored")
        connection.execute(
            "UPDATE processing_activities SET status = 'draft', archive_reason = '', activated_by_user_id = NULL, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), activity_id, org_id),
        )
    return get_activity(store, actor, org_id, activity_id)


def _link(store: AppStore, actor: Actor, org_id: str, activity_id: int, kind: str, ref: str, remove: bool) -> Dict[str, Any]:
    if not actor.can("privacy:write"):
        raise PermissionError_("Role '%s' cannot change processing records" % actor.role)
    table, column, target = {
        "asset": ("processing_activity_assets", "asset_id", "assets"),
        "vendor": ("processing_activity_vendors", "vendor_id", "vendors"),
    }[kind]
    with store.write(actor, "processing.%s_%s" % ("unlink" if remove else "link", kind), "processing_activity",
                     str(activity_id), org_id=org_id,
                     summary="%s %s %s" % ("Unlinked" if remove else "Linked", kind, str(ref)[:60])) as connection:
        _row(connection, org_id, activity_id)
        if remove:
            connection.execute(
                "DELETE FROM %s WHERE activity_id = %%s AND %s = %%s AND org_id = %%s" % (table, column),
                (activity_id, ref, org_id),
            )
        else:
            if not connection.execute("SELECT 1 FROM %s WHERE id = %%s AND org_id = %%s" % target, (ref, org_id)).fetchone():
                raise ValidationError("Unknown %s" % kind, detail={"field": column})
            connection.execute(
                "INSERT INTO %s (activity_id, %s, org_id) VALUES (%%s, %%s, %%s) ON CONFLICT DO NOTHING" % (table, column),
                (activity_id, ref, org_id),
            )
    return get_activity(store, actor, org_id, activity_id)


def link_asset(store, actor, org_id, activity_id: int, asset_id: int, remove: bool = False) -> Dict[str, Any]:
    return _link(store, actor, org_id, activity_id, "asset", asset_id, remove)  # type: ignore[arg-type]


def link_vendor(store, actor, org_id, activity_id: int, vendor_id: str, remove: bool = False) -> Dict[str, Any]:
    return _link(store, actor, org_id, activity_id, "vendor", vendor_id, remove)
