"""Business continuity and resilience exercises (SOC 2 CC7.5, CC9.1, A1.2, A1.3).

An exercise is planned, then either completed or cancelled. A completed
exercise is a record, so it cannot be edited; the only change it accepts is
linking (or unlinking) its report document and its follow-up risk, and each
link is audited with the old and new value.

    planned -> completed (a result: date, outcome, summary)
    planned -> cancelled (with a reason)

Recording a result has gates the database also checks:

- the exercise date is not in the future (UTC), and an outcome and a summary
  are given;
- a disaster recovery or backup restore exercise that has an RTO or RPO target
  records the matching actual;
- a missed RTO or RPO is never recorded as a clean pass;
- any outcome other than a pass records its findings and a follow-up.

What is derived on every read and never stored: whether the RTO and RPO were
met, each kind's last completed exercise, its next due date (12 months after
that exercise, safe across leap days), and its state.
"""

import calendar
import re
import uuid
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

# Each kind, in the order the coverage strip shows them, with the SOC 2
# criteria it evidences (our own mapping, not the standard's wording).
KINDS: Dict[str, Dict[str, Any]] = {
    "incident_response_tabletop": {"title": "Incident response tabletop", "criteria": ["CC7.4", "CC7.5"]},
    "disaster_recovery_test": {"title": "Disaster recovery test", "criteria": ["A1.3", "CC7.5"]},
    "backup_restore_test": {"title": "Backup restore test", "criteria": ["A1.2", "A1.3"]},
    "business_continuity_walkthrough": {"title": "Business continuity walkthrough", "criteria": ["CC9.1"]},
}
OUTCOMES = ("passed", "passed_with_findings", "failed")

# Recovery objectives are measured by these kinds, so a target on one needs an actual.
MEASURED_KINDS = ("disaster_recovery_test", "backup_restore_test")

#  Every kind is expected once a year. Confirm the cadence with the auditor.
CADENCE_MONTHS = 12
#  Inside this many days of its due date a kind is shown as due soon.
DUE_SOON_DAYS = 30

PLAN_FIELDS = (
    "title", "kind", "scope", "scenario", "scheduled_for", "facilitator_user_id", "participants",
    "rto_target_minutes", "rpo_target_minutes",
)
RESULT_FIELDS = (
    "performed_at", "outcome", "summary", "findings", "follow_up", "rto_actual_minutes", "rpo_actual_minutes",
    "participants", "follow_up_risk_id", "report_document_id",
)

_MAX_MINUTES = 525600  # one year
_EARLIEST_DATE = date(2000, 1, 1)
_DATE_TEXT = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TEXT_LIMITS = {
    "title": 200, "scope": 1000, "scenario": 4000, "participants": 1000,
    "summary": 4000, "findings": 4000, "follow_up": 4000, "reason": 1000,
}


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _row(connection, org_id: str, exercise_id: str):
    row = connection.execute(
        "SELECT * FROM continuity_exercises WHERE id = %s AND org_id = %s", (exercise_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No continuity exercise with id %s" % exercise_id)
    return row


def _iso(value: Optional[date]) -> Optional[str]:
    return value.isoformat() if value else None


# ----------------------------------------------------------------- derivations


def add_months(start: date, months: int) -> date:
    """`start` plus whole calendar months, clamped to the last day of the
    resulting month. 29 February plus 12 months is 28 February, never a crash
    and never 1 March, so a leap-day exercise is not due a day late."""
    index = start.month - 1 + months
    year, month = start.year + index // 12, index % 12 + 1
    return date(year, month, min(start.day, calendar.monthrange(year, month)[1]))


def next_due(last_performed: Optional[date]) -> Optional[date]:
    return add_months(last_performed, CADENCE_MONTHS) if last_performed else None


def coverage_state(last_performed: Optional[date], today: Optional[date] = None) -> Tuple[str, Optional[date], Optional[int]]:
    """(state, next due date, days until due) for one kind from its last
    completed exercise. States: `never_performed`, `overdue`, `due_soon`
    (due within `DUE_SOON_DAYS`), and `current`. `kind_state` adds `retest_needed`."""
    due = next_due(last_performed)
    if due is None:
        return "never_performed", None, None
    days = (due - (today or _today())).days
    if days < 0:
        return "overdue", due, days
    return ("due_soon" if days <= DUE_SOON_DAYS else "current"), due, days


def latest_completed(rows: List[Any]) -> Optional[Any]:
    """The most recent completed exercise among `rows` (any kind the caller
    already filtered to). The monitor, the coverage strip and the calendar all
    decide from this one row so they cannot disagree."""
    done = [row for row in rows if row["status"] == "completed" and row["performed_at"]]
    return max(done, key=lambda row: (row["performed_at"], row["completed_at"] or "", row["id"])) if done else None


def kind_state(last: Optional[Any], today: Optional[date] = None) -> Tuple[str, Optional[date], Optional[int]]:
    """Coverage for one kind from its latest completed exercise. A failed
    exercise does not satisfy the annual cadence: the kind shows
    `retest_needed` (no due date) until a later exercise does not fail."""
    if last is not None and last["outcome"] == "failed":
        return "retest_needed", None, None
    return coverage_state(last["performed_at"] if last else None, today)


def objective_met(target: Optional[int], actual: Optional[int]) -> Optional[bool]:
    """True when the actual time is at or under the target; None when either is missing."""
    if target is None or actual is None:
        return None
    return actual <= target


def _schedule_state(row, today: date) -> Optional[str]:
    if row["status"] != "planned":
        return None
    if row["scheduled_for"] is None:
        return "unscheduled"
    days = (row["scheduled_for"] - today).days
    if days < 0:
        return "overdue"
    return "due_soon" if days <= DUE_SOON_DAYS else "scheduled"


# ----------------------------------------------------------------------- shape


def _shape(connection, org_id: str, row, actor: Actor, today: Optional[date] = None) -> Dict[str, Any]:
    today = today or _today()
    kind = KINDS[row["kind"]]

    def name_of(user_id: Optional[str]) -> Optional[str]:
        if not user_id:
            return None
        found = connection.execute("SELECT name FROM users WHERE id = %s AND org_id = %s", (user_id, org_id)).fetchone()
        return found["name"] if found else None

    document = None
    if row["report_document_id"]:
        found = connection.execute(
            "SELECT id, title, category, status, expires_at FROM documents WHERE id = %s AND org_id = %s",
            (row["report_document_id"], org_id),
        ).fetchone()
        if found:
            from src.appstore.documents import expiry_state

            document = {
                "id": found["id"], "title": found["title"], "category": found["category"],
                "status": expiry_state(found)[0],
            }
    risk = None
    if row["follow_up_risk_id"]:
        found = connection.execute(
            "SELECT id, code, scenario, status FROM risks WHERE id = %s AND org_id = %s",
            (row["follow_up_risk_id"], org_id),
        ).fetchone()
        if found:
            risk = {"id": found["id"], "code": found["code"], "scenario": found["scenario"], "status": found["status"]}

    status = row["status"]
    may_write = actor.can("continuity:write")
    may_approve = actor.can("continuity:approve")
    planned = status == "planned"
    reason_not_planned = (
        "A completed exercise is a record and cannot be changed" if status == "completed"
        else "A cancelled exercise cannot be changed"
    )
    link_reason = "Your role cannot change exercises" if not may_write else "A cancelled exercise cannot be linked"
    days_until = (row["scheduled_for"] - today).days if planned and row["scheduled_for"] else None

    return {
        "id": row["id"],
        "title": row["title"],
        "kind": row["kind"],
        "kind_title": kind["title"],
        "criteria": list(kind["criteria"]),
        "scope": row["scope"],
        "scenario": row["scenario"],
        "scheduled_for": _iso(row["scheduled_for"]),
        "performed_at": _iso(row["performed_at"]),
        "facilitator_user_id": row["facilitator_user_id"],
        "facilitator_name": name_of(row["facilitator_user_id"]),
        "participants": row["participants"],
        "status": status,
        "outcome": row["outcome"],
        "rto_target_minutes": row["rto_target_minutes"],
        "rto_actual_minutes": row["rto_actual_minutes"],
        "rpo_target_minutes": row["rpo_target_minutes"],
        "rpo_actual_minutes": row["rpo_actual_minutes"],
        "met_rto": objective_met(row["rto_target_minutes"], row["rto_actual_minutes"]),
        "met_rpo": objective_met(row["rpo_target_minutes"], row["rpo_actual_minutes"]),
        "requires_actuals": {
            "rto": row["kind"] in MEASURED_KINDS and row["rto_target_minutes"] is not None,
            "rpo": row["kind"] in MEASURED_KINDS and row["rpo_target_minutes"] is not None,
        },
        "summary": row["summary"],
        "findings": row["findings"],
        "follow_up": row["follow_up"],
        "follow_up_risk_id": row["follow_up_risk_id"],
        "follow_up_risk": risk,
        "report_document_id": row["report_document_id"],
        "report_document": document,
        "cancelled_reason": row["cancelled_reason"],
        "cancelled_at": row["cancelled_at"],
        "completed_by_user_id": row["completed_by_user_id"],
        "completed_by_name": name_of(row["completed_by_user_id"]),
        "completed_at": row["completed_at"],
        "schedule_state": _schedule_state(row, today),
        "days_until_scheduled": days_until,
        "origin": row["origin"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "can": {
            "edit": _allow(may_write and planned, "Your role cannot change exercises" if not may_write else reason_not_planned),
            "complete": _allow(may_approve and planned, "Your role cannot record exercise results" if not may_approve else
                               "Only a planned exercise can be completed"),
            "cancel": _allow(may_write and planned, "Your role cannot change exercises" if not may_write else
                             "Only a planned exercise can be cancelled"),
            "link_document": _allow(may_write and status != "cancelled", link_reason),
            "link_risk": _allow(may_write and status != "cancelled", link_reason),
        },
    }


# ------------------------------------------------------------------------ reads


def list_exercises(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    """Planned exercises first (soonest date first), then completed (latest first), then cancelled."""
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM continuity_exercises WHERE org_id = %s ORDER BY "
            "CASE status WHEN 'planned' THEN 0 WHEN 'completed' THEN 1 ELSE 2 END, "
            "CASE WHEN status = 'planned' THEN scheduled_for END ASC NULLS LAST, "
            "performed_at DESC NULLS LAST, created_at DESC, id",
            (org_id,),
        ).fetchall()
        today = _today()
        return [_shape(connection, org_id, row, actor, today) for row in rows]


def get_exercise(store: AppStore, actor: Actor, org_id: str, exercise_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, exercise_id), actor)


def coverage(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    """One entry per kind: its state, last completed exercise, next due date, and
    next planned exercise, plus how many of each status it has. All derived."""
    today = _today()
    with store.read(org_id=org_id) as connection:
        rows = connection.execute("SELECT * FROM continuity_exercises WHERE org_id = %s", (org_id,)).fetchall()
    entries: List[Dict[str, Any]] = []
    for key, meta in KINDS.items():
        mine = [row for row in rows if row["kind"] == key]
        completed = [row for row in mine if row["status"] == "completed"]
        planned = [row for row in mine if row["status"] == "planned"]
        last = latest_completed(completed)
        upcoming = min(planned, key=lambda row: (row["scheduled_for"] or date.max, row["created_at"], row["id"])) if planned else None
        state, due, days = kind_state(last, today)
        entries.append({
            "kind": key,
            "title": meta["title"],
            "criteria": list(meta["criteria"]),
            "state": state,
            "next_due": _iso(due),
            "days_until_due": days,
            "last_completed": None if last is None else {
                "id": last["id"], "title": last["title"], "performed_at": _iso(last["performed_at"]),
                "outcome": last["outcome"], "origin": last["origin"],
                "met_rto": objective_met(last["rto_target_minutes"], last["rto_actual_minutes"]),
                "met_rpo": objective_met(last["rpo_target_minutes"], last["rpo_actual_minutes"]),
            },
            # A sample exercise is demonstration data, so it proves nothing about the organization.
            "sample_based": last is not None and last["origin"] == "sample",
            "next_planned": None if upcoming is None else {
                "id": upcoming["id"], "title": upcoming["title"], "scheduled_for": _iso(upcoming["scheduled_for"]),
            },
            "counts": {
                "planned": len(planned), "completed": len(completed),
                "cancelled": sum(1 for row in mine if row["status"] == "cancelled"),
            },
        })
    return {
        "today": today.isoformat(),
        "cadence_months": CADENCE_MONTHS,
        "due_soon_days": DUE_SOON_DAYS,
        "kinds": entries,
        "totals": {state: sum(1 for entry in entries if entry["state"] == state)
                   for state in ("current", "due_soon", "overdue", "retest_needed", "never_performed")},
        "can": {"plan": _allow(actor.can("continuity:write"), "Your role cannot plan exercises")},
    }


# ------------------------------------------------------------------ validation


def _text(value: Any, field: str, limit: int, required: bool = False, label: Optional[str] = None) -> str:
    if value is not None and not isinstance(value, str):
        raise ValidationError("'%s' must be text" % field, detail={"field": field})
    text = (value or "").strip()
    if required and not text:
        raise ValidationError("%s is required" % (label or field.replace("_", " ").capitalize()), detail={"field": field})
    return text[:limit]


def _date(value: Any, field: str, label: str) -> Optional[date]:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not _DATE_TEXT.match(value):
        raise ValidationError("%s must be a date like 2026-10-31" % label, detail={"field": field})
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        raise ValidationError("%s must be a real date like 2026-10-31" % label, detail={"field": field})
    if parsed < _EARLIEST_DATE:
        raise ValidationError("%s is too far in the past" % label, detail={"field": field})
    return parsed


def _minutes(value: Any, field: str, label: str, minimum: int) -> Optional[int]:
    if value in (None, ""):
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("%s must be a whole number of minutes" % label, detail={"field": field})
    if not minimum <= value <= _MAX_MINUTES:
        raise ValidationError("%s must be between %d and %d minutes" % (label, minimum, _MAX_MINUTES), detail={"field": field})
    return value


def _user(connection, org_id: str, value: Any, field: str, label: str) -> Optional[str]:
    if not value:
        return None
    if not isinstance(value, str) or not connection.execute(
        "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1", (value, org_id)
    ).fetchone():
        raise ValidationError("%s must be an active person in this workspace" % label, detail={"field": field})
    return value


def _document(connection, org_id: str, value: Any) -> Optional[str]:
    if not value:
        return None
    row = connection.execute(
        "SELECT status FROM documents WHERE id = %s AND org_id = %s", (value, org_id)
    ).fetchone() if isinstance(value, str) else None
    if row is None:
        raise ValidationError("Choose a document from this workspace", detail={"field": "report_document_id"})
    if row["status"] == "archived":
        raise ValidationError("An archived document cannot be the report", detail={"field": "report_document_id"})
    return value


def _risk(connection, org_id: str, value: Any) -> Optional[str]:
    if not value:
        return None
    if not isinstance(value, str) or not connection.execute(
        "SELECT 1 FROM risks WHERE id = %s AND org_id = %s", (value, org_id)
    ).fetchone():
        raise ValidationError("Choose a risk from this workspace", detail={"field": "follow_up_risk_id"})
    return value


def _clean_plan(connection, org_id: str, fields: Dict[str, Any]) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    for key, value in fields.items():
        if key == "title":
            clean[key] = _text(value, key, _TEXT_LIMITS["title"], required=True, label="A title")
        elif key == "kind":
            if value not in KINDS:
                raise ValidationError("Kind must be one of %s" % ", ".join(KINDS), detail={"field": key})
            clean[key] = value
        elif key in ("scope", "scenario", "participants"):
            clean[key] = _text(value, key, _TEXT_LIMITS[key])
        elif key == "scheduled_for":
            when = _date(value, key, "The planned date")
            if when is None:
                raise ValidationError("A planned exercise needs a date", detail={"field": key})
            clean[key] = when
        elif key == "facilitator_user_id":
            clean[key] = _user(connection, org_id, value, key, "The facilitator")
        elif key == "rto_target_minutes":
            clean[key] = _minutes(value, key, "The RTO target", 1)
        elif key == "rpo_target_minutes":
            clean[key] = _minutes(value, key, "The RPO target", 1)
    return clean


# ------------------------------------------------------------------- mutations


def create_exercise(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("continuity:write"):
        raise PermissionError_("Role '%s' cannot plan continuity exercises" % actor.role)
    origin = "sample" if payload.get("origin") == "sample" else "user"
    now = utc_now()
    title = str(payload.get("title") or "").strip()[:200]
    exercise_id = str(uuid.uuid4())
    with store.write(actor, "continuity.create", "continuity_exercise", exercise_id, org_id=org_id,
                     summary="Planned %s" % (title or "an exercise")) as connection:
        for required in ("title", "kind", "scheduled_for"):
            if payload.get(required) in (None, ""):
                raise ValidationError(
                    "%s is required" % {"title": "A title", "kind": "The kind", "scheduled_for": "The planned date"}[required],
                    detail={"field": required},
                )
        fields = _clean_plan(connection, org_id, {key: payload[key] for key in PLAN_FIELDS if key in payload})
        columns = ["id"] + list(fields) + ["org_id", "status", "origin", "created_at", "updated_at"]
        values = [exercise_id] + list(fields.values()) + [org_id, "planned", origin, now, now]
        connection.execute(
            "INSERT INTO continuity_exercises (%s) VALUES (%s)" % (", ".join(columns), ", ".join(["%s"] * len(columns))),
            values,
        )
    return get_exercise(store, actor, org_id, exercise_id)


def update_exercise(store: AppStore, actor: Actor, org_id: str, exercise_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("continuity:write"):
        raise PermissionError_("Role '%s' cannot change continuity exercises" % actor.role)
    changed = sorted(key for key in patch if key in PLAN_FIELDS)
    with store.write(actor, "continuity.update", "continuity_exercise", str(exercise_id), org_id=org_id,
                     summary="Updated %s" % (", ".join(changed) or "nothing"), detail={"fields": changed}) as connection:
        row = _row(connection, org_id, exercise_id)
        if row["status"] != "planned":
            raise ConflictError(
                "A %s exercise cannot be edited. Only linking a report document or a follow-up risk is allowed on a completed one."
                % row["status"], detail={"status": row["status"]},
            )
        fields = _clean_plan(connection, org_id, {key: patch[key] for key in PLAN_FIELDS if key in patch})
        if not fields:
            raise ValidationError("No supported fields to update")
        connection.execute(
            "UPDATE continuity_exercises SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s"
            % ", ".join("%s = %%s" % key for key in fields),
            list(fields.values()) + [utc_now(), exercise_id, org_id],
        )
    return get_exercise(store, actor, org_id, exercise_id)


def complete(store: AppStore, actor: Actor, org_id: str, exercise_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Records the result of a planned exercise. See the module docstring for the gates."""
    if not actor.can("continuity:approve"):
        raise PermissionError_("Role '%s' cannot record exercise results (needs continuity:approve)" % actor.role)
    hint = payload.get("outcome") if payload.get("outcome") in OUTCOMES else None
    detail: Dict[str, Any] = {}
    with store.write(actor, "continuity.complete", "continuity_exercise", str(exercise_id), org_id=org_id,
                     summary="Recorded the result%s" % (": %s" % hint.replace("_", " ") if hint else ""),
                     detail=detail) as connection:
        row = _row(connection, org_id, exercise_id)
        if row["status"] != "planned":
            raise ConflictError("Only a planned exercise can be completed", detail={"status": row["status"]})

        performed = _date(payload.get("performed_at"), "performed_at", "The date performed")
        if performed is None:
            raise ValidationError("Record the date the exercise was performed", detail={"field": "performed_at"})
        if performed > _today():
            raise ValidationError(
                "The date performed cannot be in the future (dates are in UTC)", detail={"field": "performed_at"}
            )
        outcome = payload.get("outcome")
        if outcome not in OUTCOMES:
            raise ValidationError("Choose an outcome: %s" % ", ".join(OUTCOMES), detail={"field": "outcome"})
        summary = _text(payload.get("summary"), "summary", _TEXT_LIMITS["summary"], required=True, label="A summary of the result")
        findings = _text(payload.get("findings"), "findings", _TEXT_LIMITS["findings"])
        follow_up = _text(payload.get("follow_up"), "follow_up", _TEXT_LIMITS["follow_up"])
        rto_actual = _minutes(payload.get("rto_actual_minutes"), "rto_actual_minutes", "The actual RTO", 0)
        rpo_actual = _minutes(payload.get("rpo_actual_minutes"), "rpo_actual_minutes", "The actual RPO", 0)
        participants = _text(payload.get("participants", row["participants"]), "participants", _TEXT_LIMITS["participants"])

        if row["kind"] in MEASURED_KINDS:
            if row["rto_target_minutes"] is not None and rto_actual is None:
                raise ValidationError(
                    "Record the actual recovery time to compare with the %d minute RTO target" % row["rto_target_minutes"],
                    detail={"field": "rto_actual_minutes"},
                )
            if row["rpo_target_minutes"] is not None and rpo_actual is None:
                raise ValidationError(
                    "Record the actual data loss window to compare with the %d minute RPO target" % row["rpo_target_minutes"],
                    detail={"field": "rpo_actual_minutes"},
                )
        met_rto = objective_met(row["rto_target_minutes"], rto_actual)
        met_rpo = objective_met(row["rpo_target_minutes"], rpo_actual)
        if outcome == "passed" and (met_rto is False or met_rpo is False):
            missed = " and ".join(name for name, met in (("RTO", met_rto), ("RPO", met_rpo)) if met is False)
            raise ValidationError(
                "The %s target was missed, so the exercise cannot be recorded as passed. "
                "Choose passed with findings or failed." % missed, detail={"field": "outcome"},
            )
        if outcome != "passed":
            if not findings:
                raise ValidationError("Record what was found", detail={"field": "findings"})
            if not follow_up:
                raise ValidationError("Record the follow-up action that will remediate the findings", detail={"field": "follow_up"})
        document_id = _document(connection, org_id, payload.get("report_document_id"))
        risk_id = _risk(connection, org_id, payload.get("follow_up_risk_id"))

        now = utc_now()
        connection.execute(
            "UPDATE continuity_exercises SET status = 'completed', performed_at = %s, outcome = %s, summary = %s, "
            "findings = %s, follow_up = %s, rto_actual_minutes = %s, rpo_actual_minutes = %s, participants = %s, "
            "report_document_id = %s, follow_up_risk_id = %s, completed_by_user_id = %s, completed_at = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (performed, outcome, summary, findings, follow_up, rto_actual, rpo_actual, participants,
             document_id, risk_id, actor.user_id, now, now, exercise_id, org_id),
        )
        detail.update({"outcome": outcome, "performed_at": performed.isoformat(), "met_rto": met_rto, "met_rpo": met_rpo})
    return get_exercise(store, actor, org_id, exercise_id)


def cancel(store: AppStore, actor: Actor, org_id: str, exercise_id: str, reason: str) -> Dict[str, Any]:
    if not actor.can("continuity:write"):
        raise PermissionError_("Role '%s' cannot cancel continuity exercises" % actor.role)
    text = _text(reason, "reason", _TEXT_LIMITS["reason"], required=True, label="A reason for cancelling")
    with store.write(actor, "continuity.cancel", "continuity_exercise", str(exercise_id), org_id=org_id,
                     summary="Cancelled: %s" % text[:160]) as connection:
        row = _row(connection, org_id, exercise_id)
        if row["status"] != "planned":
            raise ConflictError("Only a planned exercise can be cancelled", detail={"status": row["status"]})
        now = utc_now()
        connection.execute(
            "UPDATE continuity_exercises SET status = 'cancelled', cancelled_reason = %s, cancelled_at = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (text, now, now, exercise_id, org_id),
        )
    return get_exercise(store, actor, org_id, exercise_id)


def _relink(store: AppStore, actor: Actor, org_id: str, exercise_id: str, column: str, ref: Optional[str]) -> Dict[str, Any]:
    """Sets or clears one link on a planned or completed exercise. The only
    change a completed exercise accepts, audited with the old and new value."""
    if not actor.can("continuity:write"):
        raise PermissionError_("Role '%s' cannot change continuity exercises" % actor.role)
    noun = "report document" if column == "report_document_id" else "follow-up risk"
    detail: Dict[str, Any] = {}
    with store.write(actor, "continuity.%s_%s" % ("link" if ref else "unlink", "document" if column == "report_document_id" else "risk"),
                     "continuity_exercise", str(exercise_id), org_id=org_id,
                     summary="%s %s" % ("Linked" if ref else "Unlinked", noun), detail=detail) as connection:
        row = _row(connection, org_id, exercise_id)
        if row["status"] == "cancelled":
            raise ConflictError("A cancelled exercise cannot be linked", detail={"status": row["status"]})
        checked = _document(connection, org_id, ref) if column == "report_document_id" else _risk(connection, org_id, ref)
        connection.execute(
            "UPDATE continuity_exercises SET %s = %%s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % column,
            (checked, utc_now(), exercise_id, org_id),
        )
        detail.update({"from": row[column], "to": checked})
    return get_exercise(store, actor, org_id, exercise_id)


def link_document(store: AppStore, actor: Actor, org_id: str, exercise_id: str, document_id: Any) -> Dict[str, Any]:
    if not document_id or not isinstance(document_id, str):
        raise ValidationError("Choose a document", detail={"field": "document_id"})
    return _relink(store, actor, org_id, exercise_id, "report_document_id", document_id)


def unlink_document(store: AppStore, actor: Actor, org_id: str, exercise_id: str) -> Dict[str, Any]:
    return _relink(store, actor, org_id, exercise_id, "report_document_id", None)


def link_risk(store: AppStore, actor: Actor, org_id: str, exercise_id: str, risk_id: Any) -> Dict[str, Any]:
    if not risk_id or not isinstance(risk_id, str):
        raise ValidationError("Choose a risk", detail={"field": "risk_id"})
    return _relink(store, actor, org_id, exercise_id, "follow_up_risk_id", risk_id)


def unlink_risk(store: AppStore, actor: Actor, org_id: str, exercise_id: str) -> Dict[str, Any]:
    return _relink(store, actor, org_id, exercise_id, "follow_up_risk_id", None)
