"""Personnel lifecycle and security tasks.

Personnel are `users` with richer attributes, not a parallel table. Onboarding and
offboarding generate task sets, and the lifecycle cannot advance while its tasks
are unresolved. Offboarding additionally refuses to finish while the person still
owns a control, a policy, or a framework, because that is how orphaned ownership
gets into a control register.

    candidate -> onboarding -> active -> offboarding -> offboarded
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import psycopg

from src.appstore.admin import active_admin_count, insert_user_with_unique_id, user_id_base
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.roles import require_assignable, require_manageable
from src.appstore.store import Actor, AppStore, public_user, utc_now

LIFECYCLE = ("candidate", "onboarding", "active", "offboarding", "offboarded")

# The `users.employment_type` CHECK constraint (migration 0003).
EMPLOYMENT_TYPES = ("employee", "contractor", "intern", "service")

# The longest values the Personnel page accepts (`personSchema` in
# frontend/src/lib/appApi.ts). One longer value would make the whole
# directory fail validation in the browser, so a new person is refused instead.
MAX_NAME = 160
MAX_EMAIL = 200
MAX_TITLE = 160
MAX_DEPARTMENT = 120

# Tries at a free id when other orgs already hold the obvious ones (see `insert_candidate`).
_ID_ATTEMPTS = 50

ONBOARDING_TASKS = [
    {"title": "Accept the Acceptable Use Policy", "category": "policy", "requires_evidence": 0, "days": 3},
    {"title": "Complete security awareness training", "category": "training", "requires_evidence": 1, "days": 14},
    {"title": "Enable multi-factor authentication", "category": "access", "requires_evidence": 0, "days": 1},
    {"title": "Confirm device encryption and endpoint agent", "category": "device", "requires_evidence": 1, "days": 5},
    {"title": "Background check cleared", "category": "background_check", "requires_evidence": 1, "days": 10},
]

OFFBOARDING_TASKS = [
    {"title": "Revoke all system access", "category": "access", "requires_evidence": 1, "days": 1},
    {"title": "Return or wipe company devices", "category": "device", "requires_evidence": 1, "days": 5},
    {"title": "Transfer ownership of controls and documents", "category": "evidence", "requires_evidence": 0, "days": 3},
    {"title": "Confirm final access review", "category": "access", "requires_evidence": 1, "days": 7},
]


def _due(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")


def is_overdue(due_at: Optional[str]) -> bool:
    """Past its due date. The rule a task's `is_overdue` uses, shared with the
    notification center so the bell and the task page cannot disagree."""
    if not due_at:
        return False
    try:
        return datetime.strptime(due_at[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)
    except ValueError:
        return False


def _person_row(connection, org_id: str, user_id: str):
    row = connection.execute("SELECT * FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone()
    if row is None:
        raise NotFoundError("No person with id '%s'" % user_id)
    return row


def _ownership(connection, org_id: str, user_id: str) -> Dict[str, int]:
    """What this person is still accountable for. Blocks offboarding completion."""
    return {
        "controls": connection.execute(
            "SELECT COUNT(*) AS n FROM controls WHERE owner_user_id = %s AND org_id = %s", (user_id, org_id)
        ).fetchone()["n"],
        "policies": connection.execute(
            "SELECT COUNT(*) AS n FROM policies WHERE owner_user_id = %s AND status != 'archived' AND org_id = %s",
            (user_id, org_id),
        ).fetchone()["n"],
        "frameworks": connection.execute(
            "SELECT COUNT(*) AS n FROM frameworks WHERE owner_user_id = %s AND org_id = %s", (user_id, org_id)
        ).fetchone()["n"],
        "documents": connection.execute(
            "SELECT COUNT(*) AS n FROM documents WHERE owner_user_id = %s AND status != 'archived' AND org_id = %s",
            (user_id, org_id),
        ).fetchone()["n"],
    }


def _shape_task(connection, org_id: str, row) -> Dict[str, Any]:
    task = dict(row)
    person = connection.execute("SELECT name FROM users WHERE id = %s AND org_id = %s", (row["user_id"], org_id)).fetchone()
    document = connection.execute(
        "SELECT id, title, status FROM documents WHERE id = %s AND org_id = %s", (row["evidence_document_id"], org_id)
    ).fetchone() if row["evidence_document_id"] else None
    waiver = connection.execute("SELECT name FROM users WHERE id = %s AND org_id = %s", (row["waived_by_user_id"], org_id)).fetchone() \
        if row["waived_by_user_id"] else None

    open_state = row["status"] == "open"
    needs_evidence = bool(row["requires_evidence"]) and document is None
    task["user_name"] = person["name"] if person else "Unknown"
    task["evidence_document"] = dict(document) if document else None
    task["waived_by_name"] = waiver["name"] if waiver else None
    task["is_overdue"] = open_state and is_overdue(row["due_at"])
    task["can"] = {
        "complete": (
            {"allowed": True, "reason": ""} if open_state and not needs_evidence
            else {"allowed": False,
                  "reason": "Attach evidence before completing this task" if needs_evidence
                  else "Task is already %s" % row["status"]}
        ),
        "attach": {"allowed": open_state and bool(row["requires_evidence"]),
                   "reason": "" if open_state else "Task is already %s" % row["status"]},
        "waive": {"allowed": open_state, "reason": "" if open_state else "Task is already %s" % row["status"]},
    }
    return task


def _shape_person(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    person = public_user(row)
    tasks = connection.execute("SELECT * FROM security_tasks WHERE user_id = %s AND org_id = %s", (row["id"], org_id)).fetchall()
    shaped = [_shape_task(connection, org_id, task) for task in tasks]
    open_tasks = [task for task in shaped if task["status"] == "open"]
    manager = connection.execute("SELECT name FROM users WHERE id = %s AND org_id = %s", (row["manager_user_id"], org_id)).fetchone() \
        if row["manager_user_id"] else None

    pending_policies = connection.execute(
        "SELECT COUNT(*) AS n FROM policy_assignments WHERE user_id = %s AND acknowledged_at IS NULL AND org_id = %s",
        (row["id"], org_id),
    ).fetchone()["n"]
    total_policies = connection.execute(
        "SELECT COUNT(*) AS n FROM policy_assignments WHERE user_id = %s AND org_id = %s", (row["id"], org_id)
    ).fetchone()["n"]

    status = row["employment_status"]
    ownership = _ownership(connection, org_id, row["id"])
    owns = sum(ownership.values())
    onboarding_open = [task for task in open_tasks if task["source"] == "onboarding"]
    offboarding_open = [task for task in open_tasks if task["source"] == "offboarding"]
    may = actor.can("people:write")

    person["manager_name"] = manager["name"] if manager else None
    person["task_total"] = len(shaped)
    person["task_open"] = len(open_tasks)
    person["task_overdue"] = len([task for task in open_tasks if task["is_overdue"]])
    person["policy_pending"] = pending_policies
    person["policy_total"] = total_policies
    person["attestation_percent"] = int(round((total_policies - pending_policies) / total_policies * 100)) \
        if total_policies else 100
    person["ownership"] = ownership
    person["owns_total"] = owns
    person["onboarding_open"] = len(onboarding_open)
    person["offboarding_open"] = len(offboarding_open)
    person["can"] = {
        "edit": {"allowed": may, "reason": "" if may else "Your role cannot edit personnel"},
        "start_onboarding": (
            {"allowed": True, "reason": ""} if may and status == "candidate"
            else {"allowed": False, "reason": "Only a candidate can start onboarding" if may else "Your role cannot edit personnel"}
        ),
        "activate": (
            {"allowed": True, "reason": ""} if may and status == "onboarding" and not onboarding_open
            else {"allowed": False,
                  "reason": ("%d onboarding task(s) still open" % len(onboarding_open)) if status == "onboarding"
                  else "Only a person in onboarding can be activated"}
        ),
        "start_offboarding": (
            {"allowed": True, "reason": ""} if may and status in {"active", "onboarding"}
            else {"allowed": False, "reason": "Already %s" % status}
        ),
        "cancel_offboarding": (
            {"allowed": True, "reason": ""} if may and status == "offboarding"
            else {"allowed": False, "reason": "Nothing to cancel"}
        ),
        "complete_offboarding": (
            {"allowed": True, "reason": ""} if may and status == "offboarding" and not offboarding_open and owns == 0
            else {"allowed": False,
                  "reason": ("%d offboarding task(s) still open" % len(offboarding_open)) if offboarding_open
                  else ("Still owns %d record(s). Reassign before offboarding." % owns) if owns
                  else "Only a person in offboarding can be completed"}
        ),
    }
    if may and not _manageable(connection, actor, org_id, row["role"]):
        for key in ("start_offboarding", "complete_offboarding"):
            if person["can"][key]["allowed"]:
                person["can"][key] = {"allowed": False, "reason": "Their role grants permissions yours does not"}
    return person


def _manageable(connection, actor: Actor, org_id: str, role: str) -> bool:
    try:
        require_manageable(connection, actor, org_id, role)
    except PermissionError_:
        return False
    return True


# ------------------------------------------------------------------------ reads


def list_people(
    store: AppStore, actor: Actor, org_id: str, include_offboarded: bool = False, only_user_id: Optional[str] = None
) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM users WHERE org_id = %s"
        params: List[Any] = [org_id]
        if only_user_id is not None:
            query += " AND id = %s"
            params.append(only_user_id)
        if not include_offboarded:
            query += " AND employment_status != 'offboarded'"
        query += " ORDER BY name"
        return [_shape_person(connection, org_id, row, actor) for row in connection.execute(query, params).fetchall()]


def get_person(store: AppStore, actor: Actor, org_id: str, user_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape_person(connection, org_id, _person_row(connection, org_id, user_id), actor)


def list_tasks(
    store: AppStore, actor: Actor, org_id: str, user_id: Optional[str] = None, include_resolved: bool = True
) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM security_tasks"
        clauses, params = ["org_id = %s"], [org_id]
        if user_id:
            clauses.append("user_id = %s")
            params.append(user_id)
        if not include_resolved:
            clauses.append("status = 'open'")
        query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END, due_at"
        return [_shape_task(connection, org_id, row) for row in connection.execute(query, params).fetchall()]


def person_tasks_and_policies(store: AppStore, actor: Actor, org_id: str, user_id: str) -> Dict[str, Any]:
    """Everything one person owes: tasks plus unacknowledged policy assignments."""
    with store.read(org_id=org_id) as connection:
        person = _shape_person(connection, org_id, _person_row(connection, org_id, user_id), actor)
        assignments = connection.execute(
            "SELECT a.id, a.policy_id, a.due_at, a.acknowledged_at, p.title, v.version "
            "FROM policy_assignments a JOIN policies p ON p.id = a.policy_id "
            "JOIN policy_versions v ON v.id = a.policy_version_id "
            "WHERE a.user_id = %s AND a.org_id = %s ORDER BY a.acknowledged_at IS NOT NULL, p.title",
            (user_id, org_id),
        ).fetchall()
    return {
        "person": person,
        "tasks": list_tasks(store, actor, org_id, user_id),
        "policy_assignments": [dict(row) for row in assignments],
    }


# --------------------------------------------------------------------- mutations


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def new_person_fields(payload: Dict[str, Any]) -> Dict[str, str]:
    """A new person's identity and profile, trimmed, with the email lowercased."""
    return {
        "name": _text(payload.get("name")),
        "email": _text(payload.get("email")).lower(),
        "title": _text(payload.get("title")),
        "department": _text(payload.get("department")),
        "employment_type": _text(payload.get("employment_type")) or "employee",
    }


def profile_problems(fields: Dict[str, str]) -> List[Tuple[str, str]]:
    """(field, message) for each profile value a person may not hold."""
    problems: List[Tuple[str, str]] = []
    if len(fields.get("title", "")) > MAX_TITLE:
        problems.append(("title", "A job title is at most %d characters" % MAX_TITLE))
    if len(fields.get("department", "")) > MAX_DEPARTMENT:
        problems.append(("department", "A department is at most %d characters" % MAX_DEPARTMENT))
    employment_type = fields.get("employment_type")
    if employment_type is not None and employment_type not in EMPLOYMENT_TYPES:
        problems.append((
            "employment_type",
            "Employment type must be one of %s, not '%s'" % (", ".join(EMPLOYMENT_TYPES), employment_type[:40]),
        ))
    return problems


def new_person_problems(fields: Dict[str, str]) -> List[Tuple[str, str]]:
    """Every rule a new person's fields must meet, whether they arrive from the
    Add person form or a CSV import. The role is checked separately, inside the
    write, because it needs the org's roles (`require_assignable`)."""
    problems: List[Tuple[str, str]] = []
    if not fields["name"]:
        problems.append(("name", "A person needs a name"))
    elif len(fields["name"]) > MAX_NAME:
        problems.append(("name", "A name is at most %d characters" % MAX_NAME))
    if "@" not in fields["email"]:
        problems.append(("email", "A person needs a valid email address"))
    elif len(fields["email"]) > MAX_EMAIL:
        problems.append(("email", "An email address is at most %d characters" % MAX_EMAIL))
    return problems + profile_problems(fields)


def person_id_base(name: str) -> str:
    return user_id_base(name)


def email_in_use(connection, org_id: str, email: str) -> bool:
    return connection.execute(
        "SELECT 1 FROM users WHERE lower(email) = %s AND org_id = %s", (email.lower(), org_id)
    ).fetchone() is not None


def insert_candidate(
    connection, org_id: str, fields: Dict[str, str], role: str, manager_user_id: Optional[str],
    origin: str = "user", started_at: Optional[str] = None, taken: Optional[Set[str]] = None,
) -> str:
    """Inserts one new inactive candidate and returns its id.

    Delegates savepoint-based unique-id allocation and cross-org constraint
    handling to `admin.insert_user_with_unique_id`.
    """
    now = utc_now()
    bg_status = "not_required" if fields["employment_type"] == "service" else "pending"
    return insert_user_with_unique_id(
        connection,
        org_id,
        fields["name"],
        lambda person_id: connection.execute(
            "INSERT INTO users (id, org_id, name, email, role, title, active, origin, created_at, "
            "employment_type, employment_status, department, manager_user_id, background_check_status, "
            "started_at) VALUES (%s, %s, %s, %s, %s, %s, 0, %s, %s, %s, 'candidate', %s, %s, %s, %s)",
            (
                person_id, org_id, fields["name"], fields["email"], role, fields["title"], origin,
                now, fields["employment_type"], fields["department"], manager_user_id,
                bg_status, started_at,
            ),
        ),
        taken=taken,
        attempts=_ID_ATTEMPTS,
    )


def create_person(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot add personnel" % actor.role)
    fields = new_person_fields(payload)
    problems = new_person_problems(fields)
    if problems:
        field, message = problems[0]
        raise ValidationError(message, detail={"field": field})
    role = str(payload.get("role", "employee"))

    base = person_id_base(fields["name"])
    with store.write(actor, "person.create", "person", base, org_id=org_id, summary="Added %s" % fields["name"]) as connection:
        require_assignable(connection, actor, org_id, role)
        if email_in_use(connection, org_id, fields["email"]):
            raise ValidationError("A person with that email already exists", detail={"field": "email"})
        person_id = insert_candidate(
            connection, org_id, fields, role, payload.get("manager_user_id"), str(payload.get("origin", "user")),
        )
    return get_person(store, actor, org_id, person_id)


def _other_active_admins(connection, org_id: str, user_id: str) -> int:
    return active_admin_count(connection, org_id, exclude_user_id=user_id)


def update_person(store: AppStore, actor: Actor, org_id: str, user_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot edit personnel" % actor.role)
    allowed = ("name", "title", "role", "department", "manager_user_id", "employment_type",
               "background_check_status", "started_at")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    if "background_check_status" in fields and fields["background_check_status"] not in \
            {"not_required", "pending", "cleared", "failed"}:
        raise ValidationError("Unknown background check status", detail={"field": "background_check_status"})

    with store.write(
        actor, "person.update", "person", user_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": fields},
    ) as connection:
        person = _person_row(connection, org_id, user_id)
        if "role" in fields:
            # No escalation: an owner cannot promote anyone, themselves included,
            # past what the owner role itself may do.
            require_assignable(connection, actor, org_id, fields["role"], person["role"])
            if person["role"] == "admin" and fields["role"] != "admin" and person["active"] \
                    and _other_active_admins(connection, org_id, user_id) == 0:
                raise ConflictError("This is the last active admin. Promote another admin first.")
        if fields.get("manager_user_id") == user_id:
            raise ValidationError("A person cannot manage themselves", detail={"field": "manager_user_id"})
        if "background_check_status" in fields:
            fields["background_check_at"] = utc_now()
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE users SET %s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [user_id, org_id],
        )
    return get_person(store, actor, org_id, user_id)


def _create_task_set(connection, actor: Actor, org_id: str, user_id: str, template, source: str) -> int:
    now = utc_now()
    created = 0
    for item in template:
        exists = connection.execute(
            "SELECT 1 FROM security_tasks WHERE user_id = %s AND title = %s AND source = %s AND status = 'open' "
            "AND org_id = %s",
            (user_id, item["title"], source, org_id),
        ).fetchone()
        if exists:
            continue
        connection.execute(
            "INSERT INTO security_tasks (user_id, org_id, title, category, source, status, requires_evidence, due_at, "
            "created_by_user_id, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, 'open', %s, %s, %s, %s, %s)",
            (user_id, org_id, item["title"], item["category"], source, item["requires_evidence"],
             _due(int(item["days"])), actor.user_id, now, now),
        )
        created += 1
    return created


def start_onboarding(store: AppStore, actor: Actor, org_id: str, user_id: str) -> Dict[str, Any]:
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot start onboarding" % actor.role)
    with store.write(actor, "person.onboard", "person", user_id, org_id=org_id, summary="Started onboarding") as connection:
        row = _person_row(connection, org_id, user_id)
        if row["employment_status"] != "candidate":
            raise ConflictError(
                "Only a candidate can start onboarding. '%s' is %s." % (user_id, row["employment_status"]),
                detail={"status": row["employment_status"]},
            )
        _create_task_set(connection, actor, org_id, user_id, ONBOARDING_TASKS, "onboarding")
        connection.execute(
            "UPDATE users SET employment_status = 'onboarding', started_at = COALESCE(started_at, %s) "
            "WHERE id = %s AND org_id = %s",
            (utc_now(), user_id, org_id),
        )
    return get_person(store, actor, org_id, user_id)


def activate_person(store: AppStore, actor: Actor, org_id: str, user_id: str) -> Dict[str, Any]:
    """Only once every onboarding task is resolved. That is the point of the list."""
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot activate personnel" % actor.role)
    with store.write(actor, "person.activate", "person", user_id, org_id=org_id, summary="Activated") as connection:
        row = _person_row(connection, org_id, user_id)
        if row["employment_status"] != "onboarding":
            raise ConflictError(
                "Only a person in onboarding can be activated. '%s' is %s." % (user_id, row["employment_status"]),
                detail={"status": row["employment_status"]},
            )
        open_count = connection.execute(
            "SELECT COUNT(*) AS n FROM security_tasks WHERE user_id = %s AND source = 'onboarding' "
            "AND status = 'open' AND org_id = %s",
            (user_id, org_id),
        ).fetchone()["n"]
        if open_count:
            raise ConflictError(
                "%d onboarding task(s) are still open for '%s'." % (open_count, user_id),
                detail={"open_tasks": open_count},
            )
        connection.execute(
            "UPDATE users SET employment_status = 'active', active = 1 WHERE id = %s AND org_id = %s",
            (user_id, org_id),
        )
    return get_person(store, actor, org_id, user_id)


def start_offboarding(store: AppStore, actor: Actor, org_id: str, user_id: str) -> Dict[str, Any]:
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot start offboarding" % actor.role)
    with store.write(actor, "person.offboard_start", "person", user_id, org_id=org_id, summary="Started offboarding") as connection:
        row = _person_row(connection, org_id, user_id)
        require_manageable(connection, actor, org_id, row["role"])
        if row["employment_status"] not in {"active", "onboarding"}:
            raise ConflictError(
                "'%s' is %s and cannot start offboarding." % (user_id, row["employment_status"]),
                detail={"status": row["employment_status"]},
            )
        _create_task_set(connection, actor, org_id, user_id, OFFBOARDING_TASKS, "offboarding")
        connection.execute(
            "UPDATE users SET employment_status = 'offboarding' WHERE id = %s AND org_id = %s", (user_id, org_id)
        )
    return get_person(store, actor, org_id, user_id)


def cancel_offboarding(store: AppStore, actor: Actor, org_id: str, user_id: str) -> Dict[str, Any]:
    """Returns someone to active. Generated offboarding tasks that were never
    actioned are removed, because they no longer describe anything real. Tasks
    already completed or waived stay as history."""
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot cancel offboarding" % actor.role)
    with store.write(actor, "person.offboard_cancel", "person", user_id, org_id=org_id, summary="Cancelled offboarding") as connection:
        row = _person_row(connection, org_id, user_id)
        if row["employment_status"] != "offboarding":
            raise ConflictError(
                "'%s' is %s, so there is no offboarding to cancel." % (user_id, row["employment_status"]),
                detail={"status": row["employment_status"]},
            )
        connection.execute(
            "DELETE FROM security_tasks WHERE user_id = %s AND source = 'offboarding' AND status = 'open' "
            "AND org_id = %s",
            (user_id, org_id),
        )
        connection.execute(
            "UPDATE users SET employment_status = 'active', active = 1, ended_at = NULL WHERE id = %s AND org_id = %s",
            (user_id, org_id),
        )
    return get_person(store, actor, org_id, user_id)


def complete_offboarding(store: AppStore, actor: Actor, org_id: str, user_id: str) -> Dict[str, Any]:
    """Refuses while tasks are open or while the person still owns anything."""
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot complete offboarding" % actor.role)
    with store.write(actor, "person.offboard_complete", "person", user_id, org_id=org_id, summary="Offboarded") as connection:
        row = _person_row(connection, org_id, user_id)
        # Completing offboarding sets `active = 0`, so it has the same bounds as
        # any other status change: no managing someone whose role outranks
        # yours, and never the last active admin.
        require_manageable(connection, actor, org_id, row["role"])
        if row["role"] == "admin" and row["active"] and _other_active_admins(connection, org_id, user_id) == 0:
            raise ConflictError("This is the last active admin. Promote another admin before offboarding them.")
        if row["employment_status"] != "offboarding":
            raise ConflictError(
                "Only a person in offboarding can be completed. '%s' is %s." % (user_id, row["employment_status"]),
                detail={"status": row["employment_status"]},
            )
        open_count = connection.execute(
            "SELECT COUNT(*) AS n FROM security_tasks WHERE user_id = %s AND source = 'offboarding' "
            "AND status = 'open' AND org_id = %s",
            (user_id, org_id),
        ).fetchone()["n"]
        if open_count:
            raise ConflictError(
                "%d offboarding task(s) are still open for '%s'." % (open_count, user_id),
                detail={"open_tasks": open_count},
            )
        ownership = _ownership(connection, org_id, user_id)
        owns = sum(ownership.values())
        if owns:
            raise ConflictError(
                "'%s' still owns %d record(s). Reassign them before offboarding." % (user_id, owns),
                detail=ownership,
            )
        connection.execute(
            "UPDATE users SET employment_status = 'offboarded', active = 0, ended_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), user_id, org_id),
        )
    return get_person(store, actor, org_id, user_id)


# ---------------------------------------------------------------------- tasks


def create_task(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("tasks:write"):
        raise PermissionError_("Role '%s' cannot assign tasks" % actor.role)
    title = str(payload.get("title", "")).strip()
    user_id = str(payload.get("user_id", "")).strip()
    if not title:
        raise ValidationError("A task needs a title", detail={"field": "title"})
    category = str(payload.get("category", "evidence"))
    if category not in {"training", "policy", "device", "access", "background_check", "evidence", "offboarding"}:
        raise ValidationError("Unknown task category '%s'" % category, detail={"field": "category"})
    now = utc_now()
    with store.write(actor, "task.create", "security_task", user_id, org_id=org_id, summary="Assigned '%s'" % title) as connection:
        if not connection.execute("SELECT 1 FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone():
            raise ValidationError("Unknown assignee '%s'" % user_id, detail={"field": "user_id"})
        connection.execute(
            "INSERT INTO security_tasks (user_id, org_id, title, description, category, source, status, "
            "requires_evidence, due_at, created_by_user_id, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, 'manual', 'open', %s, %s, %s, %s, %s, %s)",
            (
                user_id, org_id, title, str(payload.get("description", "")), category,
                1 if payload.get("requires_evidence") else 0,
                payload.get("due_at") or _due(int(payload.get("due_days", 14) or 14)),
                actor.user_id, str(payload.get("origin", "user")), now, now,
            ),
        )
    return get_person(store, actor, org_id, user_id)


def _require_task_actor(actor: Actor, row: Any) -> None:
    """`tasks:complete` is self-service: it covers the actor's own tasks. Closing
    someone else's (an onboarding step, a background check) needs `tasks:write`."""
    if row["user_id"] != actor.user_id and not actor.can("tasks:write"):
        raise PermissionError_("You can complete only your own tasks")


def attach_task_evidence(store: AppStore, actor: Actor, org_id: str, task_id: int, document_id: str) -> Dict[str, Any]:
    with store.write(
        actor, "task.attach", "security_task", str(task_id), org_id=org_id,
        summary="Attached document %s" % document_id, detail={"document_id": document_id},
    ) as connection:
        row = connection.execute("SELECT * FROM security_tasks WHERE id = %s AND org_id = %s", (task_id, org_id)).fetchone()
        if row is None:
            raise NotFoundError("No task with id %s" % task_id)
        _require_task_actor(actor, row)
        if row["status"] != "open":
            raise ConflictError("Task %s is already %s" % (task_id, row["status"]))
        document = connection.execute(
            "SELECT owner_user_id FROM documents WHERE id = %s AND org_id = %s", (document_id, org_id)
        ).fetchone()
        # Attaching names a document as proof, so the actor must be able to read
        # it: through documents:read, or because it is their own upload.
        if document is None or not (actor.can("documents:read") or document["owner_user_id"] == actor.user_id):
            raise NotFoundError("No document with id '%s'" % document_id)
        connection.execute(
            "UPDATE security_tasks SET evidence_document_id = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (document_id, utc_now(), task_id, org_id),
        )
        user_id = row["user_id"]
    return get_person(store, actor, org_id, user_id)


def complete_task(store: AppStore, actor: Actor, org_id: str, task_id: int) -> Dict[str, Any]:
    with store.write(actor, "task.complete", "security_task", str(task_id), org_id=org_id, summary="Completed by %s" % actor.name) as connection:
        row = connection.execute("SELECT * FROM security_tasks WHERE id = %s AND org_id = %s", (task_id, org_id)).fetchone()
        if row is None:
            raise NotFoundError("No task with id %s" % task_id)
        _require_task_actor(actor, row)
        if row["status"] != "open":
            raise ConflictError("Task %s is already %s" % (task_id, row["status"]))
        if row["requires_evidence"] and not row["evidence_document_id"]:
            raise ConflictError(
                "'%s' requires evidence. Attach a document before completing it." % row["title"],
                detail={"requires_evidence": True},
            )
        now = utc_now()
        connection.execute(
            "UPDATE security_tasks SET status = 'completed', completed_at = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (now, now, task_id, org_id),
        )
        user_id = row["user_id"]
    return get_person(store, actor, org_id, user_id)


def waive_task(store: AppStore, actor: Actor, org_id: str, task_id: int, reason: str) -> Dict[str, Any]:
    """Waiving skips a requirement, so it needs an approver and a written reason."""
    if not actor.can("tasks:approve"):
        raise PermissionError_(
            "Role '%s' cannot waive a security task. An approver or admin must accept the risk." % actor.role
        )
    if not reason.strip():
        raise ValidationError("Explain why this task is being waived", detail={"field": "reason"})
    with store.write(
        actor, "task.waive", "security_task", str(task_id), org_id=org_id,
        summary="Waived by %s" % actor.name, detail={"reason": reason[:200]},
    ) as connection:
        row = connection.execute("SELECT * FROM security_tasks WHERE id = %s AND org_id = %s", (task_id, org_id)).fetchone()
        if row is None:
            raise NotFoundError("No task with id %s" % task_id)
        if row["status"] != "open":
            raise ConflictError("Task %s is already %s" % (task_id, row["status"]))
        now = utc_now()
        connection.execute(
            "UPDATE security_tasks SET status = 'waived', waived_reason = %s, waived_by_user_id = %s, "
            "completed_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (reason[:600], actor.user_id, now, now, task_id, org_id),
        )
        user_id = row["user_id"]
    return get_person(store, actor, org_id, user_id)
