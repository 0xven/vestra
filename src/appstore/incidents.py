"""Incident register (SOC 2 CC7.3 to CC7.5, DC4).

Anyone may report an incident; people who manage incidents triage, contain,
resolve, and close them. The lifecycle is linear and every step has a gate that
is enforced here, so the API cannot permit what the register forbids:

    reported -> triaged -> contained -> resolved -> closed
    resolved | closed -> triaged  (reopen, with a reason)

    triage   needs a severity, a classification (security incident or security
             event) with its rationale, and an owner
    contain  needs a containment summary
    resolve  needs a root cause and a resolution summary
    close    needs, for a security incident, a post-incident review, and the
             date every notification marked required was sent; a critical or
             high incident also needs `incidents:approve`

Nothing derived is stored. Hours to triage, contain, and resolve, the open age,
and whether triage is overdue are computed from the timestamps on every read.
Hours to triage run from the report; hours to contain and resolve run from
detection, because that is when the organization's exposure began.

People who hold only `incidents:report` see only the incidents they reported,
and only a reduced view of each (title, description, status), so a reporter can
follow what happened to their report without reading the investigation.

Every mutation goes through `AppStore.write()`, so each one leaves an audit
event. Audit events name the incident by its reference (`INC-0001`).
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore

SEVERITIES = ("critical", "high", "medium", "low")
CATEGORIES = ("security", "availability", "processing_integrity", "confidentiality", "privacy")
CLASSIFICATIONS = ("security_incident", "security_event")
STATUSES = ("reported", "triaged", "contained", "resolved", "closed")
# Still being worked: not yet resolved. A resolved incident waits for its review
# and notifications before it can be closed, and is counted separately.
OPEN_STATES = ("reported", "triaged", "contained")
# Closing one of these needs `incidents:approve`.
APPROVAL_SEVERITIES = ("critical", "high")

#  Confirm these with the security owner before relying on them for an audit;
#  they are a common default, not a standard.
TRIAGE_TARGET_HOURS = 24
MEAN_WINDOW_DAYS = 90

# A browser clock a little ahead of the server's must not make "now" invalid.
FUTURE_TOLERANCE = timedelta(minutes=1)
REFERENCE_PREFIX = "INC-"

# Fields a PATCH may change while an incident is not closed. Lifecycle
# timestamps (triaged, contained, resolved, closed) move only through actions.
EDITABLE_FIELDS = (
    "title", "description", "category", "severity", "classification", "classification_rationale",
    "owner_user_id", "detected_at", "containment_summary", "root_cause", "resolution_summary",
    "customer_impact", "customer_notification_required", "customers_notified_at",
    "regulators_notification_required", "regulators_notified_at", "post_incident_review",
    "post_incident_review_at", "significant", "affected_systems", "related_vendor_id",
)
BOOLEAN_FIELDS = ("customer_notification_required", "regulators_notification_required", "significant")
STAMP_FIELDS = ("detected_at", "customers_notified_at", "regulators_notified_at", "post_incident_review_at")
TEXT_LIMITS = {
    "title": 200, "description": 4000, "classification_rationale": 2000, "containment_summary": 4000,
    "root_cause": 4000, "resolution_summary": 4000, "customer_impact": 4000, "post_incident_review": 8000,
    "affected_systems": 1000,
}
LABELS = {
    "title": "The title", "description": "The description", "classification_rationale": "The rationale",
    "containment_summary": "The containment summary", "root_cause": "The root cause",
    "resolution_summary": "The resolution summary", "customer_impact": "The customer impact",
    "post_incident_review": "The post-incident review", "affected_systems": "Affected systems",
}


def reference(seq: int) -> str:
    return "%s%04d" % (REFERENCE_PREFIX, seq)


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _fmt(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_STAMP = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?)?\s*(Z|[+-]\d{2}(?::?\d{2})?)?$"
)


def parse_stamp(value: Any) -> Optional[datetime]:
    """A UTC datetime from stored or submitted text, or None when it is not a
    date. Accepts `YYYY-MM-DD` and `YYYY-MM-DDTHH:MM[:SS][.fff][Z|+hh:mm]`; a
    stamp with no zone is read as UTC."""
    if value is None:
        return None
    match = _STAMP.match(str(value).strip())
    if not match:
        return None
    year, month, day, hour, minute, second, zone = match.groups()
    try:
        moment = datetime(
            int(year), int(month), int(day), int(hour or 0), int(minute or 0), int(second or 0), tzinfo=timezone.utc
        )
    except ValueError:
        return None
    if zone and zone != "Z":
        digits = zone[1:].replace(":", "")
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0))
        moment = moment - offset if zone[0] == "+" else moment + offset
    return moment


def _hours(start: Optional[datetime], end: Optional[datetime]) -> Optional[float]:
    if start is None or end is None:
        return None
    return round(max(0.0, (end - start).total_seconds() / 3600), 1)


# ------------------------------------------------------------------ validation


def _text(payload: Dict[str, Any], key: str, required: bool = False, message: str = "") -> str:
    value = payload.get(key)
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError("'%s' must be text" % key, detail={"field": key})
    text = value.strip()
    label = LABELS.get(key, key.replace("_", " ").capitalize())
    if required and not text:
        raise ValidationError(message or "%s is required" % label, detail={"field": key})
    if len(text) > TEXT_LIMITS.get(key, 4000):
        raise ValidationError(
            "%s must be %d characters or fewer" % (label, TEXT_LIMITS.get(key, 4000)), detail={"field": key}
        )
    return text


def _choice(value: Any, options: Tuple[str, ...], key: str, label: str) -> str:
    if value not in options:
        raise ValidationError("%s must be one of %s" % (label, ", ".join(options)), detail={"field": key})
    return str(value)


def _flag(value: Any, key: str) -> int:
    if not isinstance(value, bool):
        raise ValidationError("'%s' must be true or false" % key, detail={"field": key})
    return 1 if value else 0


def _moment(
    value: Any, key: str, label: str, now: datetime,
    floor: Optional[datetime] = None, floor_label: str = "",
) -> datetime:
    """A submitted time: a real date, not in the future, and not before `floor`."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("%s must be a date and time" % label, detail={"field": key})
    moment = parse_stamp(value)
    if moment is None:
        raise ValidationError("%s is not a valid date and time" % label, detail={"field": key})
    if moment > now + FUTURE_TOLERANCE:
        raise ValidationError("%s cannot be in the future" % label, detail={"field": key})
    moment = min(moment, now)
    if floor is not None and moment < floor:
        raise ValidationError("%s cannot be before %s" % (label, floor_label), detail={"field": key})
    return moment


def _given(payload: Dict[str, Any], key: str, saved: Any) -> Any:
    """What the action was sent, else what the record already holds."""
    value = payload.get(key)
    return saved if value is None else value


def _active_user(connection, org_id: str, user_id: Any, key: str) -> str:
    if not isinstance(user_id, str) or not connection.execute(
        "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1", (user_id, org_id)
    ).fetchone():
        raise ValidationError("The owner must be an active person in this workspace", detail={"field": key})
    return user_id


def _audit_value(value: Any) -> Any:
    return value[:200] if isinstance(value, str) else value


# ---------------------------------------------------------------------- reads


def _row(connection, org_id: str, incident_id: int, lock: bool = False):
    row = connection.execute(
        "SELECT * FROM incidents WHERE id = %s AND org_id = %s" + (" FOR UPDATE" if lock else ""),
        (incident_id, org_id),
    ).fetchone()
    if row is None:
        raise NotFoundError("No incident with id %s" % incident_id)
    return row


def _names(connection, org_id: str) -> Dict[str, str]:
    return {
        row["id"]: row["name"]
        for row in connection.execute("SELECT id, name FROM users WHERE org_id = %s", (org_id,)).fetchall()
    }


def _vendor_names(connection, org_id: str) -> Dict[str, str]:
    return {
        row["id"]: row["name"]
        for row in connection.execute("SELECT id, name FROM vendors WHERE org_id = %s", (org_id,)).fetchall()
    }


def closure_items(row) -> List[Dict[str, Any]]:
    """What closing needs, derived from the record: the review (a security
    incident only) and each notification marked required. `done` and `required`
    are both on every item so the page can show what does not apply."""
    review_required = row["classification"] == "security_incident"
    return [
        {
            "id": "review", "label": "Post-incident review", "required": review_required,
            "done": bool(str(row["post_incident_review"] or "").strip()), "at": row["post_incident_review_at"],
            "gap": "Write the post-incident review",
        },
        {
            "id": "customers", "label": "Customers notified", "required": bool(row["customer_notification_required"]),
            "done": bool(row["customers_notified_at"]), "at": row["customers_notified_at"],
            "gap": "Record when customers were notified",
        },
        {
            "id": "regulators", "label": "Regulators notified", "required": bool(row["regulators_notification_required"]),
            "done": bool(row["regulators_notified_at"]), "at": row["regulators_notified_at"],
            "gap": "Record when regulators were notified",
        },
    ]


def close_gaps(row) -> List[str]:
    return [item["gap"] for item in closure_items(row) if item["required"] and not item["done"]]


def _timings(row, now: datetime) -> Dict[str, Any]:
    detected = parse_stamp(row["detected_at"])
    reported = parse_stamp(row["reported_at"])
    hours_to_triage = _hours(reported, parse_stamp(row["triaged_at"]))
    is_open = row["status"] in OPEN_STATES
    return {
        "hours_to_triage": hours_to_triage,
        "hours_to_contain": _hours(detected, parse_stamp(row["contained_at"])),
        "hours_to_resolve": _hours(detected, parse_stamp(row["resolved_at"])),
        "open_age_hours": _hours(detected, now) if is_open else None,
        "is_open": is_open,
        "triage_overdue": row["status"] == "reported" and reported is not None
        and now - reported > timedelta(hours=TRIAGE_TARGET_HOURS),
        "triaged_late": hours_to_triage is not None and hours_to_triage > TRIAGE_TARGET_HOURS,
    }


def _can(row, actor: Actor, gaps: List[str]) -> Dict[str, Any]:
    status = row["status"]
    may_write = actor.can("incidents:write")
    may_approve = actor.can("incidents:approve")
    no_role = "Your role cannot change incidents"

    def step(wanted: str, wrong_state: str) -> Dict[str, Any]:
        if not may_write:
            return _allow(False, no_role)
        return _allow(status == wanted, wrong_state)

    close = step("resolved", "Only a resolved incident can be closed")
    if close["allowed"]:
        if row["severity"] in APPROVAL_SEVERITIES and not may_approve:
            close = _allow(False, "An approver or admin must close a %s severity incident" % row["severity"])
        elif gaps:
            close = _allow(False, gaps[0])
    reopen = (
        _allow(False, no_role) if not may_write
        else _allow(status in ("resolved", "closed"), "Only a resolved or closed incident can be reopened")
    )
    if reopen["allowed"] and status == "closed" and row["severity"] in APPROVAL_SEVERITIES and not may_approve:
        reopen = _allow(False, "An approver or admin must reopen a closed %s severity incident" % row["severity"])
    edit = (
        _allow(False, no_role) if not may_write
        else _allow(status != "closed", "Reopen a closed incident to edit it")
    )
    return {
        "edit": edit,
        "triage": step("reported", "Only a reported incident can be triaged"),
        "contain": step("triaged", "Triage the incident before containing it" if status == "reported"
                        else "Only a triaged incident can be contained"),
        "resolve": step("contained", "Contain the incident before resolving it" if status in ("reported", "triaged")
                        else "Only a contained incident can be resolved"),
        "close": close,
        "reopen": reopen,
        "add_update": _allow(may_write, no_role),
    }


def _shape(
    row, actor: Actor, names: Dict[str, str], vendors: Dict[str, str], now: datetime,
    updates: Optional[List[Dict[str, Any]]] = None, update_count: int = 0,
) -> Dict[str, Any]:
    incident = dict(row)
    incident.pop("org_id", None)
    gaps = close_gaps(row)
    for key in BOOLEAN_FIELDS:
        incident[key] = bool(row[key])
    incident["seq"] = int(row["seq"])
    incident["reference"] = reference(row["seq"])
    incident["view"] = "full"
    incident["reported_by_name"] = names.get(row["reported_by"])
    incident["owner_name"] = names.get(row["owner_user_id"]) if row["owner_user_id"] else None
    incident["closed_by_name"] = names.get(row["closed_by"]) if row["closed_by"] else None
    incident["related_vendor_name"] = vendors.get(row["related_vendor_id"]) if row["related_vendor_id"] else None
    incident.update(_timings(row, now))
    incident["closure_checklist"] = [{key: value for key, value in item.items() if key != "gap"}
                                     for item in closure_items(row)]
    incident["close_gaps"] = gaps
    incident["approval_required_to_close"] = row["severity"] in APPROVAL_SEVERITIES
    incident["update_count"] = len(updates) if updates is not None else update_count
    if updates is not None:
        incident["updates"] = updates
    incident["can"] = _can(row, actor, gaps)
    return incident


def _reporter_shape(row) -> Dict[str, Any]:
    """What the person who reported an incident may see of it: their own words,
    and where it stands. Not the investigation, the owner, or any notification."""
    return {
        "view": "reporter",
        "id": row["id"],
        "seq": int(row["seq"]),
        "reference": reference(row["seq"]),
        "title": row["title"],
        "description": row["description"],
        "suggested_severity": row["suggested_severity"],
        "status": row["status"],
        "detected_at": row["detected_at"],
        "reported_at": row["reported_at"],
        "origin": row["origin"],
    }


def view_for(actor: Actor) -> str:
    """`full` for anyone who may read the register, else `reporter`."""
    return "full" if actor.can("incidents:read") else "reporter"


def _require_viewer(actor: Actor) -> None:
    if not actor.can_any("incidents:read", "incidents:report"):
        raise PermissionError_("Role '%s' cannot read incidents" % actor.role, detail={"permission": "incidents:read"})


def _updates(connection, org_id: str, incident_id: int, names: Dict[str, str]) -> List[Dict[str, Any]]:
    rows = connection.execute(
        "SELECT id, incident_id, author_user_id, kind, note, created_at FROM incident_updates "
        "WHERE org_id = %s AND incident_id = %s ORDER BY id",
        (org_id, incident_id),
    ).fetchall()
    return [
        {**dict(item), "author_name": names.get(item["author_user_id"]) if item["author_user_id"] else None}
        for item in rows
    ]


def list_incidents(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    """The register, newest first. A role that may only report sees only what
    that person reported, in the reduced `reporter` view."""
    _require_viewer(actor)
    full = actor.can("incidents:read")
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM incidents WHERE org_id = %s"
        params: List[Any] = [org_id]
        if not full:
            query += " AND reported_by = %s"
            params.append(actor.user_id)
        rows = connection.execute(query + " ORDER BY seq DESC", params).fetchall()
        if not full:
            return [_reporter_shape(row) for row in rows]
        names = _names(connection, org_id)
        vendors = _vendor_names(connection, org_id)
        counts = {
            item["incident_id"]: item["notes"] for item in connection.execute(
                "SELECT incident_id, COUNT(*) AS notes FROM incident_updates WHERE org_id = %s GROUP BY incident_id",
                (org_id,),
            ).fetchall()
        }
        now = _now()
        return [_shape(row, actor, names, vendors, now, update_count=counts.get(row["id"], 0)) for row in rows]


def get_incident(store: AppStore, actor: Actor, org_id: str, incident_id: int) -> Dict[str, Any]:
    """One incident. For a report-only role another person's incident does not
    exist, so ids cannot be probed."""
    _require_viewer(actor)
    full = actor.can("incidents:read")
    with store.read(org_id=org_id) as connection:
        row = _row(connection, org_id, incident_id)
        if not full:
            if row["reported_by"] != actor.user_id:
                raise NotFoundError("No incident with id %s" % incident_id)
            return _reporter_shape(row)
        names = _names(connection, org_id)
        return _shape(
            row, actor, names, _vendor_names(connection, org_id), _now(),
            updates=_updates(connection, org_id, incident_id, names),
        )


def summary(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    """Counts for the register's header, all derived from the records."""
    if not actor.can("incidents:read"):
        raise PermissionError_("Role '%s' cannot read incidents" % actor.role, detail={"permission": "incidents:read"})
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT status, severity, reported_at, detected_at, contained_at, significant, origin "
            "FROM incidents WHERE org_id = %s",
            (org_id,),
        ).fetchall()
    now = _now()
    window_start = now - timedelta(days=MEAN_WINDOW_DAYS)
    open_rows = [row for row in rows if row["status"] in OPEN_STATES]
    by_severity: Dict[str, int] = {severity: 0 for severity in SEVERITIES}
    unrated = 0
    for row in open_rows:
        if row["severity"] in by_severity:
            by_severity[row["severity"]] += 1
        else:
            unrated += 1
    to_contain: List[float] = []
    for row in rows:
        contained = parse_stamp(row["contained_at"])
        hours = _hours(parse_stamp(row["detected_at"]), contained)
        if contained is not None and contained >= window_start and hours is not None:
            to_contain.append(hours)
    awaiting = [row for row in rows if row["status"] == "reported"]
    overdue = [
        row for row in awaiting
        if (parse_stamp(row["reported_at"]) or now) < now - timedelta(hours=TRIAGE_TARGET_HOURS)
    ]
    return {
        "total": len(rows),
        "open": len(open_rows),
        "open_by_severity": by_severity,
        "open_unrated": unrated,
        "critical_high_open": by_severity["critical"] + by_severity["high"],
        "awaiting_triage": len(awaiting),
        "triage_overdue": len(overdue),
        "awaiting_closure": sum(1 for row in rows if row["status"] == "resolved"),
        "significant": sum(1 for row in rows if row["significant"]),
        "mean_hours_to_contain": round(sum(to_contain) / len(to_contain), 1) if to_contain else None,
        "contained_in_window": len(to_contain),
        "window_days": MEAN_WINDOW_DAYS,
        "triage_target_hours": TRIAGE_TARGET_HOURS,
        "includes_sample": any(row["origin"] == "sample" for row in rows),
    }


def significant_incidents(store: AppStore, org_id: str) -> List[Dict[str, Any]]:
    """Incidents flagged as a significant failure to meet service commitments,
    oldest first, for the system description's DC4. A system-level read with no
    actor: the caller (the description) decides who may see the section."""
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT id, seq, title, category, status, detected_at, resolved_at, customer_impact, affected_systems, "
            "origin FROM incidents WHERE org_id = %s AND significant = 1 ORDER BY detected_at, seq",
            (org_id,),
        ).fetchall()
    return [{**dict(row), "reference": reference(row["seq"])} for row in rows]


# ------------------------------------------------------------------- mutations


def _require_write(actor: Actor, what: str) -> None:
    if not actor.can("incidents:write"):
        raise PermissionError_("Role '%s' cannot %s" % (actor.role, what), detail={"permission": "incidents:write"})


def _reference_of(store: AppStore, org_id: str, incident_id: int) -> str:
    """The audit entity id, read before the write opens so a missing incident is
    a 404 and the history follows one name from the report onward."""
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT seq FROM incidents WHERE id = %s AND org_id = %s", (incident_id, org_id)
        ).fetchone()
    if row is None:
        raise NotFoundError("No incident with id %s" % incident_id)
    return reference(row["seq"])


def next_seq(connection, org_id: str) -> int:
    """The next reference number for this org. The counter row is bumped in the
    caller's transaction and never goes backwards, so a purged incident's number
    is not handed out again; the row lock serializes concurrent reports."""
    return int(connection.execute(
        "INSERT INTO incident_counters (org_id, last_seq) VALUES (%s, "
        "(SELECT COALESCE(MAX(seq), 0) FROM incidents WHERE org_id = %s) + 1) "
        "ON CONFLICT (org_id) DO UPDATE SET last_seq = incident_counters.last_seq + 1 RETURNING last_seq",
        (org_id, org_id),
    ).fetchone()["last_seq"])


def report_incident(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Anyone holding `incidents:report` may report. The report records what the
    person saw and when; severity, classification, and owner are the triage
    decision, so a suggested severity is kept apart from the real one."""
    if not actor.can("incidents:report"):
        raise PermissionError_("Role '%s' cannot report incidents" % actor.role, detail={"permission": "incidents:report"})
    now = _now()
    title = _text(payload, "title", required=True, message="Give the incident a short title")
    description = _text(payload, "description", required=True, message="Describe what happened")
    suggested = payload.get("suggested_severity")
    if suggested in (None, ""):
        suggested = None
    else:
        suggested = _choice(suggested, SEVERITIES, "suggested_severity", "Severity")
    if payload.get("detected_at") in (None, ""):
        detected = now
    else:
        detected = _moment(payload.get("detected_at"), "detected_at", "The detection time", now)

    # The audit event is named by the reference, so the number is taken first,
    # in its own transaction. A report that then fails leaves a gap in the
    # numbering, never a reused number.
    with store.read(org_id=org_id) as connection:
        seq = next_seq(connection, org_id)
        connection.commit()
    detail: Dict[str, Any] = {"suggested_severity": suggested}
    with store.write(
        actor, "incident.report", "incident", reference(seq), org_id=org_id,
        summary="Reported %s: %s" % (reference(seq), title[:120]), detail=detail,
    ) as connection:
        incident_id = connection.execute(
            "INSERT INTO incidents (org_id, seq, title, description, suggested_severity, status, detected_at, "
            "reported_at, reported_by, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, 'reported', %s, %s, %s, 'user', %s, %s) RETURNING id",
            (org_id, seq, title, description, suggested, _fmt(detected), _fmt(now), actor.user_id,
             _fmt(now), _fmt(now)),
        ).fetchone()["id"]
        detail["incident_id"] = incident_id
    return get_incident(store, actor, org_id, incident_id)


def _clean_patch(connection, org_id: str, row, fields: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    clean: Dict[str, Any] = {}
    for key, value in fields.items():
        if key in TEXT_LIMITS:
            clean[key] = _text(
                fields, key, required=key in ("title", "description"),
                message={"title": "An incident needs a title", "description": "An incident needs a description"}.get(key, ""),
            )
        elif key == "category":
            clean[key] = _choice(value, CATEGORIES, key, "Category")
        elif key == "severity":
            clean[key] = None if value in (None, "") else _choice(value, SEVERITIES, key, "Severity")
        elif key == "classification":
            clean[key] = None if value in (None, "") else _choice(value, CLASSIFICATIONS, key, "Classification")
        elif key == "owner_user_id":
            clean[key] = None if value in (None, "") else _active_user(connection, org_id, value, key)
        elif key in BOOLEAN_FIELDS:
            clean[key] = _flag(value, key)
        elif key == "related_vendor_id":
            if value in (None, ""):
                clean[key] = None
            elif not isinstance(value, str) or not connection.execute(
                "SELECT 1 FROM vendors WHERE id = %s AND org_id = %s", (value, org_id)
            ).fetchone():
                raise ValidationError("Unknown vendor", detail={"field": key})
            else:
                clean[key] = value
        elif key in STAMP_FIELDS:
            if value in (None, "") and key != "detected_at":
                clean[key] = None
            else:
                clean[key] = _fmt(_moment(value, key, {
                    "detected_at": "The detection time", "customers_notified_at": "The customer notification time",
                    "regulators_notified_at": "The regulator notification time",
                    "post_incident_review_at": "The review date",
                }[key], now))
    return clean


def _check_merged(row, clean: Dict[str, Any], now: datetime) -> None:
    """Cross-field rules on the record as it would be after the edit."""
    merged = {**dict(row), **clean}
    status = merged["status"]
    detected = parse_stamp(merged["detected_at"])
    reported = parse_stamp(merged["reported_at"])
    if detected is not None and reported is not None and detected > reported:
        raise ValidationError("The detection time cannot be after the report time", detail={"field": "detected_at"})
    noticed = parse_stamp(merged.get("noticed_at"))
    if detected is not None and noticed is not None and noticed < detected:
        raise ValidationError(
            "The time it was noticed cannot be before the detection time", detail={"field": "detected_at"}
        )
    for key, label in (
        ("contained_at", "Containment"), ("resolved_at", "Resolution"),
        ("customers_notified_at", "The customer notification"), ("regulators_notified_at", "The regulator notification"),
        ("post_incident_review_at", "The review"),
    ):
        moment = parse_stamp(merged[key])
        if moment is not None and detected is not None and moment < detected:
            raise ValidationError(
                "%s cannot be before the incident was detected" % label,
                detail={"field": "detected_at" if "detected_at" in clean else key},
            )
    # An edit must not undo a gate the incident already passed.
    if status != "reported":
        for key, message in (
            ("severity", "A triaged incident keeps its severity"),
            ("classification", "A triaged incident keeps its classification"),
            ("classification_rationale", "A triaged incident keeps the rationale for its classification"),
            ("owner_user_id", "A triaged incident keeps an owner"),
        ):
            if not str(merged[key] or "").strip():
                raise ValidationError(message, detail={"field": key})
    if status in ("contained", "resolved", "closed") and not str(merged["containment_summary"] or "").strip():
        raise ValidationError("A contained incident keeps its containment summary", detail={"field": "containment_summary"})
    if status in ("resolved", "closed"):
        for key, message in (
            ("root_cause", "A resolved incident keeps its root cause"),
            ("resolution_summary", "A resolved incident keeps its resolution summary"),
        ):
            if not str(merged[key] or "").strip():
                raise ValidationError(message, detail={"field": key})


def _approval_changes(row, clean: Dict[str, Any]) -> List[str]:
    """Edits to a triaged incident that weaken what the triage decided: a lower
    severity, a security incident reclassified as an event, a notification no
    longer required. Raising a severity or adding a duty only tightens the gates."""
    if row["status"] == "reported":
        return []
    changes: List[str] = []
    if "severity" in clean and clean["severity"] != row["severity"]:
        old, new = row["severity"], clean["severity"]
        if old in SEVERITIES and (new not in SEVERITIES or SEVERITIES.index(new) > SEVERITIES.index(old)):
            changes.append("severity %s to %s" % (old, new))
    if "classification" in clean and clean["classification"] != row["classification"]:
        if row["classification"] == "security_incident":
            changes.append("classification %s to %s" % (row["classification"], clean["classification"]))
    for key, label in (
        ("customer_notification_required", "customer notification"),
        ("regulators_notification_required", "regulator notification"),
    ):
        if key in clean and row[key] and not clean[key]:
            changes.append("%s no longer required" % label)
    return changes


def update_incident(store: AppStore, actor: Actor, org_id: str, incident_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    _require_write(actor, "edit incidents")
    fields = {key: patch[key] for key in EDITABLE_FIELDS if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    entity = _reference_of(store, org_id, incident_id)
    now = _now()
    detail: Dict[str, Any] = {"fields": {key: _audit_value(value) for key, value in fields.items()}}
    with store.write(
        actor, "incident.update", "incident", entity, org_id=org_id,
        summary="Updated %s on %s" % (", ".join(sorted(fields)), entity), detail=detail,
    ) as connection:
        row = _row(connection, org_id, incident_id, lock=True)
        if row["status"] == "closed":
            raise ConflictError("%s is closed. Reopen it to edit it." % entity, detail={"status": row["status"]})
        clean = _clean_patch(connection, org_id, row, fields, now)
        if "post_incident_review" in clean and "post_incident_review_at" not in clean:
            # Writing the review stamps its date; clearing it clears the date.
            if not clean["post_incident_review"]:
                clean["post_incident_review_at"] = None
            elif not row["post_incident_review_at"]:
                clean["post_incident_review_at"] = _fmt(now)
        _check_merged(row, clean, now)
        weakened = _approval_changes(row, clean)
        if weakened:
            if not actor.can("incidents:approve"):
                raise PermissionError_(
                    "Role '%s' cannot weaken a triaged incident (%s). An approver or admin must."
                    % (actor.role, "; ".join(weakened)),
                    detail={"permission": "incidents:approve"},
                )
            connection.execute(
                "INSERT INTO incident_updates (org_id, incident_id, author_user_id, kind, note, created_at) "
                "VALUES (%s, %s, %s, 'note', %s, %s)",
                (org_id, incident_id, actor.user_id, "Approved change: %s" % "; ".join(weakened), _fmt(now)),
            )
            detail["approved_changes"] = weakened
        assignments = ", ".join("%s = %%s" % key for key in clean)
        connection.execute(
            "UPDATE incidents SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(clean.values()) + [_fmt(now), incident_id, org_id],
        )
    return get_incident(store, actor, org_id, incident_id)


def _transition(
    store: AppStore, actor: Actor, org_id: str, incident_id: int, action: str, verb: str,
    allowed_from: Tuple[str, ...], apply, summary_text: str,
) -> Dict[str, Any]:
    """The shared frame of a lifecycle step: who may, from which states, under a
    row lock so two people cannot take the same step at once. `apply` validates
    the step's gate against the locked row and returns (columns, audit detail)."""
    _require_write(actor, "change incidents")
    entity = _reference_of(store, org_id, incident_id)
    now = _now()
    detail: Dict[str, Any] = {}
    with store.write(
        actor, "incident.%s" % action, "incident", entity, org_id=org_id,
        summary="%s %s" % (summary_text, entity), detail=detail,
    ) as connection:
        row = _row(connection, org_id, incident_id, lock=True)
        if row["status"] not in allowed_from:
            raise ConflictError(
                "%s is %s and cannot be %s" % (entity, row["status"], verb), detail={"status": row["status"]}
            )
        columns, extra = apply(connection, row, now)
        detail.update(extra)
        columns = {**columns, "updated_at": _fmt(now)}
        connection.execute(
            "UPDATE incidents SET %s WHERE id = %%s AND org_id = %%s" % ", ".join("%s = %%s" % key for key in columns),
            list(columns.values()) + [incident_id, org_id],
        )
    return get_incident(store, actor, org_id, incident_id)


def triage(store: AppStore, actor: Actor, org_id: str, incident_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Decide what this is: severity, security incident or security event with
    the reason, and who owns it. What the body omits is taken from the record."""

    def apply(connection, row, now: datetime):
        severity = _given(payload, "severity", row["severity"])
        if severity in (None, ""):
            raise ValidationError("Choose a severity before triaging", detail={"field": "severity"})
        severity = _choice(severity, SEVERITIES, "severity", "Severity")
        classification = _given(payload, "classification", row["classification"])
        if classification in (None, ""):
            raise ValidationError(
                "Decide whether this is a security incident or a security event", detail={"field": "classification"}
            )
        classification = _choice(classification, CLASSIFICATIONS, "classification", "Classification")
        rationale = _text(
            {"classification_rationale": _given(payload, "classification_rationale", row["classification_rationale"])},
            "classification_rationale", required=True, message="Explain why it is classified this way",
        )
        owner = _given(payload, "owner_user_id", row["owner_user_id"])
        if owner in (None, ""):
            raise ValidationError("Assign an owner before triaging", detail={"field": "owner_user_id"})
        owner = _active_user(connection, org_id, owner, "owner_user_id")
        category = _choice(_given(payload, "category", row["category"]), CATEGORIES, "category", "Category")
        columns = {
            "status": "triaged", "triaged_at": _fmt(now), "severity": severity, "classification": classification,
            "classification_rationale": rationale, "owner_user_id": owner, "category": category,
        }
        return columns, {"severity": severity, "classification": classification, "owner_user_id": owner, "category": category}

    return _transition(store, actor, org_id, incident_id, "triage", "triaged", ("reported",), apply, "Triaged")


def contain(store: AppStore, actor: Actor, org_id: str, incident_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
    """The incident is contained: what was done to stop it spreading or recurring."""

    def apply(connection, row, now: datetime):
        text = _text(
            {"containment_summary": _given(payload, "containment_summary", row["containment_summary"])},
            "containment_summary", required=True, message="Describe how the incident was contained",
        )
        detected = parse_stamp(row["detected_at"])
        when = now if payload.get("contained_at") in (None, "") else _moment(
            payload.get("contained_at"), "contained_at", "The containment time", now, detected, "the incident was detected"
        )
        return {"status": "contained", "contained_at": _fmt(when), "containment_summary": text}, {
            "contained_at": _fmt(when),
        }

    return _transition(store, actor, org_id, incident_id, "contain", "contained", ("triaged",), apply, "Contained")


def resolve(store: AppStore, actor: Actor, org_id: str, incident_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
    """The cause is understood and the incident is fixed."""

    def apply(connection, row, now: datetime):
        cause = _text(
            {"root_cause": _given(payload, "root_cause", row["root_cause"])},
            "root_cause", required=True, message="State the root cause",
        )
        resolution = _text(
            {"resolution_summary": _given(payload, "resolution_summary", row["resolution_summary"])},
            "resolution_summary", required=True, message="Describe how it was resolved",
        )
        floor = parse_stamp(row["contained_at"]) or parse_stamp(row["detected_at"])
        when = now if payload.get("resolved_at") in (None, "") else _moment(
            payload.get("resolved_at"), "resolved_at", "The resolution time", now, floor,
            "the incident was contained",
        )
        return {
            "status": "resolved", "resolved_at": _fmt(when), "root_cause": cause, "resolution_summary": resolution,
        }, {"resolved_at": _fmt(when)}

    return _transition(store, actor, org_id, incident_id, "resolve", "resolved", ("contained",), apply, "Resolved")


def close(store: AppStore, actor: Actor, org_id: str, incident_id: int) -> Dict[str, Any]:
    """Closes a resolved incident once its paperwork is done. A critical or high
    incident needs an approver: closing it is an acceptance of the outcome."""

    def apply(connection, row, now: datetime):
        if row["severity"] in APPROVAL_SEVERITIES and not actor.can("incidents:approve"):
            raise PermissionError_(
                "Role '%s' cannot close a %s severity incident. An approver or admin must." % (actor.role, row["severity"]),
                detail={"permission": "incidents:approve"},
            )
        gaps = close_gaps(row)
        if gaps:
            raise ConflictError(
                "%s cannot be closed yet: %s" % (reference(row["seq"]), "; ".join(gaps)), detail={"gaps": gaps}
            )
        return {"status": "closed", "closed_at": _fmt(now), "closed_by": actor.user_id}, {"severity": row["severity"]}

    return _transition(store, actor, org_id, incident_id, "close", "closed", ("resolved",), apply, "Closed")


def reopen(store: AppStore, actor: Actor, org_id: str, incident_id: int, payload: Dict[str, Any]) -> Dict[str, Any]:
    """A resolved or closed incident was not finished. It returns to triaged and
    must be contained, resolved, and closed again. The reason joins the timeline;
    what was written (summary, cause, resolution) stays as a draft to correct."""
    _require_write(actor, "change incidents")
    reason = _text(payload, "reason", required=True, message="Say why this incident is being reopened")

    def apply(connection, row, now: datetime):
        if row["status"] == "closed" and row["severity"] in APPROVAL_SEVERITIES and not actor.can("incidents:approve"):
            raise PermissionError_(
                "Role '%s' cannot reopen a closed %s severity incident. An approver or admin must."
                % (actor.role, row["severity"]),
                detail={"permission": "incidents:approve"},
            )
        previous = {key: row[key] for key in ("contained_at", "resolved_at", "closed_at") if row[key]}
        connection.execute(
            "INSERT INTO incident_updates (org_id, incident_id, author_user_id, kind, note, created_at) "
            "VALUES (%s, %s, %s, 'reopened', %s, %s)",
            (org_id, row["id"], actor.user_id, reason, _fmt(now)),
        )
        columns = {
            "status": "triaged", "contained_at": None, "resolved_at": None, "closed_at": None, "closed_by": None,
        }
        return columns, {"reason": reason[:200], "from": row["status"], "cleared": previous}

    return _transition(
        store, actor, org_id, incident_id, "reopen", "reopened", ("resolved", "closed"), apply, "Reopened"
    )


def add_update(store: AppStore, actor: Actor, org_id: str, incident_id: int, note: Any) -> Dict[str, Any]:
    """A note on the timeline. Notes are never edited or removed."""
    _require_write(actor, "add notes to incidents")
    text = _text({"note": note}, "note", required=True, message="Write the note first")
    entity = _reference_of(store, org_id, incident_id)
    now = _fmt(_now())
    with store.write(
        actor, "incident.note", "incident", entity, org_id=org_id,
        summary="Added a note to %s" % entity, detail={"note": text[:200]},
    ) as connection:
        _row(connection, org_id, incident_id, lock=True)
        connection.execute(
            "INSERT INTO incident_updates (org_id, incident_id, author_user_id, kind, note, created_at) "
            "VALUES (%s, %s, %s, 'note', %s, %s)",
            (org_id, incident_id, actor.user_id, text, now),
        )
        connection.execute(
            "UPDATE incidents SET updated_at = %s WHERE id = %s AND org_id = %s", (now, incident_id, org_id)
        )
    return get_incident(store, actor, org_id, incident_id)
