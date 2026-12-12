"""Program roadmap.

Progress is derived from the controls a milestone links, never typed in, so a
milestone cannot claim to be further along than the control register says.
Schedule state is derived from the due date. A milestone completes only when
everything it depends on is complete and every linked control is implemented.

    planned -> in_progress -> complete
    planned | in_progress -> blocked (with a note) -> in_progress
    complete -> in_progress (reopen)
"""

from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

PHASES = ("scope", "implement", "collect_evidence", "readiness_review", "audit")
OPEN_STATES = {"planned", "in_progress", "blocked"}
DONE_CONTROL_STATES = {"implemented", "not_applicable"}

#  Inside this many days of the due date an open milestone is shown as due soon.
DUE_SOON_DAYS = 14

EDITABLE_FIELDS = ("title", "detail", "framework_id", "phase", "owner_user_id", "due_date")


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _row(connection, org_id: str, milestone_id: int):
    row = connection.execute(
        "SELECT * FROM roadmap_milestones WHERE id = %s AND org_id = %s", (milestone_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No milestone with id %s" % milestone_id)
    return row


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _parse_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    try:
        return datetime.strptime(str(value)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def due_state(row) -> Optional[str]:
    """`overdue`, `due_soon`, or `on_track` from one milestone row's due date
    alone, or None when it has no valid date. The date part of the schedule the
    Roadmap page shows, shared with the compliance calendar so both agree on
    when a milestone is late."""
    return _date_state(_parse_date(row["due_date"]))


def _date_state(due: Optional[date]) -> Optional[str]:
    if due is None:
        return None
    if due < _today():
        return "overdue"
    return "due_soon" if (due - _today()).days <= DUE_SOON_DAYS else "on_track"


def _schedule(status: str, due: Optional[date], waiting: int) -> Dict[str, Any]:
    if status == "complete":
        return {"state": "complete", "days_until_due": None}
    dated = _date_state(due)
    if status == "blocked":
        state = "blocked"
    elif dated is None:
        state = "unscheduled"
    elif dated == "overdue":
        state = "overdue"
    elif waiting > 0 and status == "planned":
        state = "waiting"
    else:
        state = dated
    return {"state": state, "days_until_due": (due - _today()).days if due else None}


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    milestone = dict(row)
    owner = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["owner_user_id"], org_id)
    ).fetchone() if row["owner_user_id"] else None
    framework = connection.execute(
        "SELECT name FROM frameworks WHERE id = %s AND org_id = %s", (row["framework_id"], org_id)
    ).fetchone() if row["framework_id"] else None
    controls = [dict(item) for item in connection.execute(
        "SELECT c.id, c.code, c.title, c.implementation_status FROM milestone_controls l "
        "JOIN controls c ON c.id = l.control_id AND c.org_id = l.org_id "
        "WHERE l.milestone_id = %s AND l.org_id = %s ORDER BY c.code",
        (row["id"], org_id),
    ).fetchall()]
    dependencies = [dict(item) for item in connection.execute(
        "SELECT m.id, m.title, m.status FROM milestone_dependencies d "
        "JOIN roadmap_milestones m ON m.id = d.depends_on_id AND m.org_id = d.org_id "
        "WHERE d.milestone_id = %s AND d.org_id = %s ORDER BY m.id",
        (row["id"], org_id),
    ).fetchall()]
    dependents = connection.execute(
        "SELECT COUNT(*) AS n FROM milestone_dependencies WHERE depends_on_id = %s AND org_id = %s",
        (row["id"], org_id),
    ).fetchone()["n"]

    done = sum(1 for control in controls if control["implementation_status"] in DONE_CONTROL_STATES)
    if controls:
        progress: Optional[int] = round(done * 100 / len(controls))
    else:
        progress = 100 if row["status"] == "complete" else None
    waiting = [item for item in dependencies if item["status"] != "complete"]
    unfinished_controls = [control["code"] for control in controls if control["implementation_status"] not in DONE_CONTROL_STATES]
    schedule = _schedule(row["status"], _parse_date(row["due_date"]), len(waiting))

    may_edit = actor.can("roadmap:write")
    status = row["status"]
    if not may_edit:
        complete = _allow(False, "Your role cannot change milestones")
    elif status != "in_progress":
        complete = _allow(False, "Only a milestone in progress can be completed")
    elif waiting:
        complete = _allow(False, "Waiting on %s" % waiting[0]["title"])
    elif unfinished_controls:
        complete = _allow(False, "Control %s is not implemented yet" % unfinished_controls[0])
    else:
        complete = _allow(True)

    milestone["owner_name"] = owner["name"] if owner else None
    milestone["framework_name"] = framework["name"] if framework else None
    milestone["controls"] = controls
    milestone["dependencies"] = dependencies
    milestone["dependent_count"] = dependents
    milestone["progress"] = progress
    milestone["controls_done"] = done
    milestone["open_dependencies"] = len(waiting)
    milestone["schedule_state"] = schedule["state"]
    milestone["days_until_due"] = schedule["days_until_due"]
    milestone["can"] = {
        "edit": _allow(may_edit, "Your role cannot edit milestones"),
        "start": _allow(may_edit and status == "planned", "Only a planned milestone can be started"),
        "block": _allow(may_edit and status in {"planned", "in_progress"}, "Only an open milestone can be blocked"),
        "unblock": _allow(may_edit and status == "blocked", "This milestone is not blocked"),
        "complete": complete,
        "reopen": _allow(may_edit and status == "complete", "Only a completed milestone can be reopened"),
        "delete": _allow(
            may_edit and status == "planned" and dependents == 0,
            "Only a planned milestone nothing depends on can be deleted",
        ),
    }
    return milestone


# ------------------------------------------------------------------------ reads


def list_milestones(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    order = "CASE phase %s END" % " ".join(
        "WHEN '%s' THEN %d" % (phase, index) for index, phase in enumerate(PHASES)
    )
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM roadmap_milestones WHERE org_id = %%s ORDER BY %s, due_date NULLS LAST, id" % order,
            (org_id,),
        ).fetchall()
        return [_shape(connection, org_id, row, actor) for row in rows]


def get_milestone(store: AppStore, actor: Actor, org_id: str, milestone_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, milestone_id), actor)


# --------------------------------------------------------------------- mutations


def _clean(connection, org_id: str, fields: Dict[str, Any]) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    for key, value in fields.items():
        if key not in EDITABLE_FIELDS:
            continue
        if key == "title":
            text = str(value or "").strip()
            if not text:
                raise ValidationError("A milestone needs a title", detail={"field": "title"})
            clean[key] = text[:200]
        elif key == "phase":
            text = str(value or "").strip()
            if text not in PHASES:
                raise ValidationError("Phase must be one of %s" % ", ".join(PHASES), detail={"field": "phase"})
            clean[key] = text
        elif key == "due_date":
            if value in (None, ""):
                clean[key] = None
            elif _parse_date(str(value)) is None or len(str(value)) != 10:
                raise ValidationError("Due date must be a date like 2026-10-31", detail={"field": "due_date"})
            else:
                clean[key] = str(value)
        elif key == "framework_id":
            if not value:
                clean[key] = None
            elif not connection.execute(
                "SELECT 1 FROM frameworks WHERE id = %s AND org_id = %s", (str(value), org_id)
            ).fetchone():
                raise ValidationError("Unknown framework", detail={"field": "framework_id"})
            else:
                clean[key] = str(value)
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
            clean[key] = str(value or "").strip()[:4000]
    return clean


def create_milestone(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot add milestones" % actor.role)
    origin = "sample" if payload.get("origin") == "sample" else "user"
    now = utc_now()
    title = str(payload.get("title", "")).strip()[:200]
    with store.write(
        actor, "milestone.create", "milestone", title or "untitled", org_id=org_id,
        summary="Added milestone %s" % title,
    ) as connection:
        fields = _clean(connection, org_id, {key: payload[key] for key in EDITABLE_FIELDS if key in payload})
        if "title" not in fields:
            raise ValidationError("A milestone needs a title", detail={"field": "title"})
        columns = list(fields) + ["org_id", "status", "origin", "created_at", "updated_at"]
        values = list(fields.values()) + [org_id, "planned", origin, now, now]
        milestone_id = connection.execute(
            "INSERT INTO roadmap_milestones (%s) VALUES (%s) RETURNING id"
            % (", ".join(columns), ", ".join(["%s"] * len(columns))),
            values,
        ).fetchone()["id"]
    return get_milestone(store, actor, org_id, milestone_id)


def update_milestone(store: AppStore, actor: Actor, org_id: str, milestone_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot edit milestones" % actor.role)
    with store.write(
        actor, "milestone.update", "milestone", str(milestone_id), org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(key for key in patch if key in EDITABLE_FIELDS)),
    ) as connection:
        _row(connection, org_id, milestone_id)
        fields = _clean(connection, org_id, patch)
        if not fields:
            raise ValidationError("No supported fields to update")
        connection.execute(
            "UPDATE roadmap_milestones SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s"
            % ", ".join("%s = %%s" % key for key in fields),
            list(fields.values()) + [utc_now(), milestone_id, org_id],
        )
    return get_milestone(store, actor, org_id, milestone_id)


def _transition(
    store: AppStore, actor: Actor, org_id: str, milestone_id: int, action: str, target: str,
    allowed_from: set, note: str = "",
) -> Dict[str, Any]:
    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot change milestones" % actor.role)
    if target == "blocked" and not note.strip():
        raise ValidationError("Say what is blocking this milestone", detail={"field": "note"})
    with store.write(
        actor, "milestone.%s" % action, "milestone", str(milestone_id), org_id=org_id,
        summary="%s by %s" % (action.capitalize(), actor.name), detail={"note": note[:200]} if note else None,
    ) as connection:
        row = _row(connection, org_id, milestone_id)
        if row["status"] not in allowed_from:
            raise ConflictError(
                "Cannot %s a milestone that is %s" % (action, row["status"].replace("_", " ")),
                detail={"status": row["status"]},
            )
        if target == "complete":
            shaped = _shape(connection, org_id, row, actor)
            if not shaped["can"]["complete"]["allowed"]:
                raise ConflictError(shaped["can"]["complete"]["reason"])
        now = utc_now()
        sets = ["status = %s", "updated_at = %s"]
        values: List[Any] = [target, now]
        if target == "blocked":
            sets.append("blocker_note = %s")
            values.append(note.strip()[:1000])
        if action == "unblock":
            sets.append("blocker_note = ''")
        if target == "complete":
            sets.append("completed_at = %s")
            values.append(now)
        if action == "reopen":
            sets.append("completed_at = NULL")
        connection.execute(
            "UPDATE roadmap_milestones SET %s WHERE id = %%s AND org_id = %%s" % ", ".join(sets),
            values + [milestone_id, org_id],
        )
    return get_milestone(store, actor, org_id, milestone_id)


def start(store: AppStore, actor: Actor, org_id: str, milestone_id: int) -> Dict[str, Any]:
    return _transition(store, actor, org_id, milestone_id, "start", "in_progress", {"planned"})


def block(store: AppStore, actor: Actor, org_id: str, milestone_id: int, note: str) -> Dict[str, Any]:
    return _transition(store, actor, org_id, milestone_id, "block", "blocked", {"planned", "in_progress"}, note)


def unblock(store: AppStore, actor: Actor, org_id: str, milestone_id: int) -> Dict[str, Any]:
    return _transition(store, actor, org_id, milestone_id, "unblock", "in_progress", {"blocked"})


def complete(store: AppStore, actor: Actor, org_id: str, milestone_id: int) -> Dict[str, Any]:
    return _transition(store, actor, org_id, milestone_id, "complete", "complete", {"in_progress"})


def reopen(store: AppStore, actor: Actor, org_id: str, milestone_id: int) -> Dict[str, Any]:
    return _transition(store, actor, org_id, milestone_id, "reopen", "in_progress", {"complete"})


def delete_milestone(store: AppStore, actor: Actor, org_id: str, milestone_id: int) -> Dict[str, Any]:
    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot delete milestones" % actor.role)
    with store.write(
        actor, "milestone.delete", "milestone", str(milestone_id), org_id=org_id, summary="Deleted milestone",
    ) as connection:
        row = _row(connection, org_id, milestone_id)
        if row["status"] != "planned":
            raise ConflictError("Only a planned milestone can be deleted", detail={"status": row["status"]})
        if connection.execute(
            "SELECT 1 FROM milestone_dependencies WHERE depends_on_id = %s AND org_id = %s", (milestone_id, org_id)
        ).fetchone():
            raise ConflictError("Other milestones depend on this one. Remove those dependencies first.")
        connection.execute("DELETE FROM roadmap_milestones WHERE id = %s AND org_id = %s", (milestone_id, org_id))
    return {"deleted": str(milestone_id)}


def _reaches(connection, org_id: str, start_id: int, target_id: int) -> bool:
    """True if `start_id` already depends, directly or not, on `target_id`."""
    seen = set()
    frontier = [start_id]
    while frontier:
        current = frontier.pop()
        if current == target_id:
            return True
        if current in seen:
            continue
        seen.add(current)
        frontier.extend(row["depends_on_id"] for row in connection.execute(
            "SELECT depends_on_id FROM milestone_dependencies WHERE milestone_id = %s AND org_id = %s",
            (current, org_id),
        ).fetchall())
    return False


def add_dependency(store: AppStore, actor: Actor, org_id: str, milestone_id: int, depends_on_id: int) -> Dict[str, Any]:
    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot change dependencies" % actor.role)
    if milestone_id == depends_on_id:
        raise ValidationError("A milestone cannot depend on itself", detail={"field": "depends_on_id"})
    with store.write(
        actor, "milestone.add_dependency", "milestone", str(milestone_id), org_id=org_id,
        summary="Now depends on milestone %s" % depends_on_id,
    ) as connection:
        _row(connection, org_id, milestone_id)
        _row(connection, org_id, depends_on_id)
        if _reaches(connection, org_id, depends_on_id, milestone_id):
            raise ConflictError("That would create a cycle: the other milestone already depends on this one")
        connection.execute(
            "INSERT INTO milestone_dependencies (milestone_id, depends_on_id, org_id) VALUES (%s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (milestone_id, depends_on_id, org_id),
        )
    return get_milestone(store, actor, org_id, milestone_id)


def remove_dependency(store: AppStore, actor: Actor, org_id: str, milestone_id: int, depends_on_id: int) -> Dict[str, Any]:
    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot change dependencies" % actor.role)
    with store.write(
        actor, "milestone.remove_dependency", "milestone", str(milestone_id), org_id=org_id,
        summary="No longer depends on milestone %s" % depends_on_id,
    ) as connection:
        _row(connection, org_id, milestone_id)
        connection.execute(
            "DELETE FROM milestone_dependencies WHERE milestone_id = %s AND depends_on_id = %s AND org_id = %s",
            (milestone_id, depends_on_id, org_id),
        )
    return get_milestone(store, actor, org_id, milestone_id)


def link_control(store: AppStore, actor: Actor, org_id: str, milestone_id: int, control_ref: str) -> Dict[str, Any]:
    from src.appstore.controls import resolve_control_ref

    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot link controls" % actor.role)
    with store.write(
        actor, "milestone.link_control", "milestone", str(milestone_id), org_id=org_id,
        summary="Linked control %s" % str(control_ref)[:60],
    ) as connection:
        _row(connection, org_id, milestone_id)
        control_id = resolve_control_ref(connection, org_id, control_ref)
        connection.execute(
            "INSERT INTO milestone_controls (milestone_id, control_id, org_id, linked_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (milestone_id, control_id, org_id, utc_now()),
        )
    return get_milestone(store, actor, org_id, milestone_id)


def unlink_control(store: AppStore, actor: Actor, org_id: str, milestone_id: int, control_id: str) -> Dict[str, Any]:
    if not actor.can("roadmap:write"):
        raise PermissionError_("Role '%s' cannot unlink controls" % actor.role)
    with store.write(
        actor, "milestone.unlink_control", "milestone", str(milestone_id), org_id=org_id,
        summary="Unlinked control %s" % control_id[:60],
    ) as connection:
        _row(connection, org_id, milestone_id)
        connection.execute(
            "DELETE FROM milestone_controls WHERE milestone_id = %s AND control_id = %s AND org_id = %s",
            (milestone_id, control_id, org_id),
        )
    return get_milestone(store, actor, org_id, milestone_id)
