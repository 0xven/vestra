"""AI system inventory.

An AI system is approved for use only as a recorded decision, by an approver
who does not own it, once the facts that decision rests on are written down.
Changing any of those facts afterwards withdraws the approval, so an approval
always describes the system as it is now.

    not_reviewed -> in_review -> approved
    any state other than restricted -> restricted
    approved | restricted -> in_review (re-review)
"""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

RISKS = ("critical", "high", "medium", "low")
HOSTING = ("vendor_hosted", "self_hosted")
STATUSES = ("not_reviewed", "in_review", "approved", "restricted")

#  An approval older than this is still an approval, but it is shown as due for
#  re-review. Confirm the cadence with the GRC owner; it is a default, not a rule.
REVIEW_CADENCE_DAYS = 365

#  Editing any of these on an approved system withdraws the approval, because the
#  approval was a judgement about exactly these facts.
GOVERNED_FIELDS = (
    "purpose", "hosting", "data_classes", "risk", "human_review",
    "trains_on_customer_data", "training_justification", "owner_user_id",
)
EDITABLE_FIELDS = ("name", "vendor") + GOVERNED_FIELDS


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _row(connection, org_id: str, system_id: int):
    row = connection.execute(
        "SELECT * FROM ai_systems WHERE id = %s AND org_id = %s", (system_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No AI system with id %s" % system_id)
    return row


def _classes(raw: Any) -> List[str]:
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return []
    if not isinstance(value, list):
        return []
    return [str(item)[:120] for item in value[:40]]


def _days_since(stamp: Optional[str]) -> Optional[int]:
    if not stamp:
        return None
    try:
        parsed = datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - parsed).days


def approval_gaps(row, data_classes: List[str]) -> List[str]:
    """What still has to be written down before this system can be approved.

    Derived on every read, so the list and the approve action can never disagree.
    """
    gaps: List[str] = []
    if not row["owner_user_id"]:
        gaps.append("Assign an owner")
    if not str(row["purpose"] or "").strip():
        gaps.append("Document the purpose")
    if not data_classes:
        gaps.append("Record the data classes it touches")
    if row["risk"] in {"critical", "high"} and not row["human_review"]:
        gaps.append("A %s risk system needs a human review step" % row["risk"])
    if row["trains_on_customer_data"] and not str(row["training_justification"] or "").strip():
        gaps.append("Justify training on customer data")
    return gaps


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    system = dict(row)
    data_classes = _classes(row["data_classes"])
    owner = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["owner_user_id"], org_id)
    ).fetchone() if row["owner_user_id"] else None
    decided = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["decided_by_user_id"], org_id)
    ).fetchone() if row["decided_by_user_id"] else None
    controls = connection.execute(
        "SELECT c.id, c.code, c.title, c.implementation_status FROM ai_system_controls l "
        "JOIN controls c ON c.id = l.control_id AND c.org_id = l.org_id "
        "WHERE l.ai_system_id = %s AND l.org_id = %s ORDER BY c.code",
        (row["id"], org_id),
    ).fetchall()

    gaps = approval_gaps(row, data_classes)
    status = row["status"]
    review_age = _days_since(row["reviewed_at"]) if status == "approved" else None
    may_edit = actor.can("ai_systems:write")
    may_decide = actor.can("ai_systems:approve")
    owns = bool(actor.user_id) and actor.user_id == row["owner_user_id"]

    if not may_decide:
        approve = _allow(False, "An approver or admin must approve AI use")
    elif status != "in_review":
        approve = _allow(False, "Start a review before approving")
    elif owns:
        approve = _allow(False, "The owner of a system cannot approve it")
    elif gaps:
        approve = _allow(False, gaps[0])
    else:
        approve = _allow(True)

    system["data_classes"] = data_classes
    system["human_review"] = bool(row["human_review"])
    system["trains_on_customer_data"] = bool(row["trains_on_customer_data"])
    system["owner_name"] = owner["name"] if owner else None
    system["decided_by_name"] = decided["name"] if decided else None
    system["controls"] = [dict(control) for control in controls]
    system["approval_gaps"] = gaps
    system["review_age_days"] = review_age
    system["review_overdue"] = review_age is not None and review_age > REVIEW_CADENCE_DAYS
    system["can"] = {
        "edit": _allow(may_edit, "Your role cannot edit the AI inventory"),
        "start_review": _allow(
            may_edit and status != "in_review",
            "Your role cannot start reviews" if not may_edit else "A review is already open",
        ),
        "approve": approve,
        "restrict": _allow(
            may_decide and status != "restricted",
            "An approver or admin must restrict use" if not may_decide else "Use is already restricted",
        ),
        "delete": _allow(
            may_edit and status == "not_reviewed",
            "Your role cannot delete records" if not may_edit
            else "Only a system that was never reviewed can be deleted. Restrict it instead.",
        ),
    }
    return system


# ------------------------------------------------------------------------ reads


def list_systems(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM ai_systems WHERE org_id = %s "
            "ORDER BY CASE risk WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, name",
            (org_id,),
        ).fetchall()
        return [_shape(connection, org_id, row, actor) for row in rows]


def get_system(store: AppStore, actor: Actor, org_id: str, system_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, system_id), actor)


# --------------------------------------------------------------------- mutations


def _clean(fields: Dict[str, Any]) -> Dict[str, Any]:
    """Validates and normalises a set of editable fields. Unknown keys are dropped."""
    clean: Dict[str, Any] = {}
    for key, value in fields.items():
        if key not in EDITABLE_FIELDS:
            continue
        if key == "name":
            text = str(value or "").strip()
            if not text:
                raise ValidationError("An AI system needs a name", detail={"field": "name"})
            clean[key] = text[:200]
        elif key == "risk":
            text = str(value or "").strip().lower()
            if text not in RISKS:
                raise ValidationError("Risk must be one of %s" % ", ".join(RISKS), detail={"field": "risk"})
            clean[key] = text
        elif key == "hosting":
            text = str(value or "").strip().lower()
            if text not in HOSTING:
                raise ValidationError("Hosting must be vendor_hosted or self_hosted", detail={"field": "hosting"})
            clean[key] = text
        elif key == "data_classes":
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValidationError("Data classes must be a list of strings", detail={"field": "data_classes"})
            unique: List[str] = []
            for item in value:
                text = item.strip()[:120]
                if text and text not in unique:
                    unique.append(text)
            clean[key] = json.dumps(unique[:40], ensure_ascii=False)
        elif key in {"human_review", "trains_on_customer_data"}:
            if not isinstance(value, bool):
                raise ValidationError("'%s' must be true or false" % key, detail={"field": key})
            clean[key] = 1 if value else 0
        elif key == "owner_user_id":
            clean[key] = str(value).strip() if value else None
        else:
            clean[key] = str(value or "").strip()[:2000]
    return clean


def _check_owner(connection, org_id: str, owner_user_id: Optional[str]) -> None:
    if owner_user_id and not connection.execute(
        "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1", (owner_user_id, org_id)
    ).fetchone():
        raise ValidationError("The owner must be an active person in this workspace", detail={"field": "owner_user_id"})


def create_system(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("ai_systems:write"):
        raise PermissionError_("Role '%s' cannot add AI systems" % actor.role)
    fields = _clean({key: payload[key] for key in EDITABLE_FIELDS if key in payload})
    if "name" not in fields:
        raise ValidationError("An AI system needs a name", detail={"field": "name"})
    origin = "sample" if payload.get("origin") == "sample" else "user"
    now = utc_now()
    with store.write(
        actor, "ai_system.create", "ai_system", fields["name"], org_id=org_id,
        summary="Added %s to the AI inventory" % fields["name"],
    ) as connection:
        _check_owner(connection, org_id, fields.get("owner_user_id"))
        if connection.execute(
            "SELECT 1 FROM ai_systems WHERE org_id = %s AND lower(name) = lower(%s)", (org_id, fields["name"])
        ).fetchone():
            raise ValidationError("%s is already in the inventory" % fields["name"], detail={"field": "name"})
        columns = list(fields) + ["org_id", "status", "origin", "created_at", "updated_at"]
        values = list(fields.values()) + [org_id, "not_reviewed", origin, now, now]
        system_id = connection.execute(
            "INSERT INTO ai_systems (%s) VALUES (%s) RETURNING id"
            % (", ".join(columns), ", ".join(["%s"] * len(columns))),
            values,
        ).fetchone()["id"]
    return get_system(store, actor, org_id, system_id)


def update_system(store: AppStore, actor: Actor, org_id: str, system_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("ai_systems:write"):
        raise PermissionError_("Role '%s' cannot edit the AI inventory" % actor.role)
    fields = _clean(patch)
    if not fields:
        raise ValidationError("No supported fields to update")
    with store.read(org_id=org_id) as connection:
        before = _row(connection, org_id, system_id)
    changed_governed = [
        key for key in GOVERNED_FIELDS
        if key in fields and fields[key] != before[key]
    ]
    withdraws = before["status"] == "approved" and bool(changed_governed)
    summary = "Updated %s" % ", ".join(sorted(fields))
    if withdraws:
        summary += ". Approval withdrawn because %s changed." % ", ".join(changed_governed)
    with store.write(
        actor, "ai_system.update", "ai_system", str(system_id), org_id=org_id,
        summary=summary, detail={"fields": sorted(fields), "approval_withdrawn": withdraws},
    ) as connection:
        _row(connection, org_id, system_id)
        _check_owner(connection, org_id, fields.get("owner_user_id"))
        if "name" in fields and connection.execute(
            "SELECT 1 FROM ai_systems WHERE org_id = %s AND lower(name) = lower(%s) AND id <> %s",
            (org_id, fields["name"], system_id),
        ).fetchone():
            raise ValidationError("%s is already in the inventory" % fields["name"], detail={"field": "name"})
        sets = ["%s = %%s" % key for key in fields]
        values: List[Any] = list(fields.values())
        if withdraws:
            sets += ["status = 'in_review'", "decision_reason = ''", "decided_by_user_id = NULL"]
        sets.append("updated_at = %s")
        values.append(utc_now())
        connection.execute(
            "UPDATE ai_systems SET %s WHERE id = %%s AND org_id = %%s" % ", ".join(sets),
            values + [system_id, org_id],
        )
    return get_system(store, actor, org_id, system_id)


def start_review(store: AppStore, actor: Actor, org_id: str, system_id: int) -> Dict[str, Any]:
    if not actor.can("ai_systems:write"):
        raise PermissionError_("Role '%s' cannot start reviews" % actor.role)
    with store.write(
        actor, "ai_system.start_review", "ai_system", str(system_id), org_id=org_id,
        summary="Review started by %s" % actor.name,
    ) as connection:
        row = _row(connection, org_id, system_id)
        if row["status"] == "in_review":
            raise ConflictError("A review is already open for %s" % row["name"])
        connection.execute(
            "UPDATE ai_systems SET status = 'in_review', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), system_id, org_id),
        )
    return get_system(store, actor, org_id, system_id)


def approve(store: AppStore, actor: Actor, org_id: str, system_id: int, note: str = "") -> Dict[str, Any]:
    if not actor.can("ai_systems:approve"):
        raise PermissionError_("Role '%s' cannot approve AI use. An approver or admin must." % actor.role)
    with store.write(
        actor, "ai_system.approve", "ai_system", str(system_id), org_id=org_id,
        summary="Approved for use by %s" % actor.name, detail={"note": note[:200]} if note else None,
    ) as connection:
        row = _row(connection, org_id, system_id)
        if row["status"] != "in_review":
            raise ConflictError("Start a review of %s before approving it" % row["name"], detail={"status": row["status"]})
        if actor.user_id and actor.user_id == row["owner_user_id"]:
            raise PermissionError_("The owner of %s cannot approve it. Ask another approver." % row["name"])
        gaps = approval_gaps(row, _classes(row["data_classes"]))
        if gaps:
            raise ConflictError("%s cannot be approved yet: %s" % (row["name"], "; ".join(gaps)), detail={"gaps": gaps})
        now = utc_now()
        connection.execute(
            "UPDATE ai_systems SET status = 'approved', decision_reason = %s, decided_by_user_id = %s, "
            "reviewed_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (note.strip()[:1000], actor.user_id, now, now, system_id, org_id),
        )
    return get_system(store, actor, org_id, system_id)


def restrict(store: AppStore, actor: Actor, org_id: str, system_id: int, reason: str) -> Dict[str, Any]:
    if not actor.can("ai_systems:approve"):
        raise PermissionError_("Role '%s' cannot restrict AI use. An approver or admin must." % actor.role)
    if not reason.strip():
        raise ValidationError("Record why use is being restricted", detail={"field": "reason"})
    with store.write(
        actor, "ai_system.restrict", "ai_system", str(system_id), org_id=org_id,
        summary="Restricted by %s" % actor.name, detail={"reason": reason[:200]},
    ) as connection:
        row = _row(connection, org_id, system_id)
        if row["status"] == "restricted":
            raise ConflictError("Use of %s is already restricted" % row["name"])
        now = utc_now()
        connection.execute(
            "UPDATE ai_systems SET status = 'restricted', decision_reason = %s, decided_by_user_id = %s, "
            "reviewed_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (reason.strip()[:1000], actor.user_id, now, now, system_id, org_id),
        )
    return get_system(store, actor, org_id, system_id)


def delete_system(store: AppStore, actor: Actor, org_id: str, system_id: int) -> Dict[str, Any]:
    if not actor.can("ai_systems:write"):
        raise PermissionError_("Role '%s' cannot delete records" % actor.role)
    with store.write(
        actor, "ai_system.delete", "ai_system", str(system_id), org_id=org_id,
        summary="Deleted from the AI inventory",
    ) as connection:
        row = _row(connection, org_id, system_id)
        if row["status"] != "not_reviewed":
            raise ConflictError(
                "%s has review history. Restrict it instead of deleting it." % row["name"],
                detail={"status": row["status"]},
            )
        connection.execute("DELETE FROM ai_systems WHERE id = %s AND org_id = %s", (system_id, org_id))
    return {"deleted": str(system_id)}


def link_control(store: AppStore, actor: Actor, org_id: str, system_id: int, control_ref: str) -> Dict[str, Any]:
    from src.appstore.controls import resolve_control_ref

    if not actor.can("ai_systems:write"):
        raise PermissionError_("Role '%s' cannot link controls" % actor.role)
    with store.write(
        actor, "ai_system.link_control", "ai_system", str(system_id), org_id=org_id,
        summary="Linked control %s" % str(control_ref)[:60],
    ) as connection:
        _row(connection, org_id, system_id)
        control_id = resolve_control_ref(connection, org_id, control_ref)
        connection.execute(
            "INSERT INTO ai_system_controls (ai_system_id, control_id, org_id, linked_at) "
            "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (system_id, control_id, org_id, utc_now()),
        )
    return get_system(store, actor, org_id, system_id)


def unlink_control(store: AppStore, actor: Actor, org_id: str, system_id: int, control_id: str) -> Dict[str, Any]:
    if not actor.can("ai_systems:write"):
        raise PermissionError_("Role '%s' cannot unlink controls" % actor.role)
    with store.write(
        actor, "ai_system.unlink_control", "ai_system", str(system_id), org_id=org_id,
        summary="Unlinked control %s" % control_id[:60],
    ) as connection:
        _row(connection, org_id, system_id)
        connection.execute(
            "DELETE FROM ai_system_controls WHERE ai_system_id = %s AND control_id = %s AND org_id = %s",
            (system_id, control_id, org_id),
        )
    return get_system(store, actor, org_id, system_id)
