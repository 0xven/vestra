"""Every dated obligation in the program, derived on read. No table, no cache.

The org-wide sibling of `notifications.py`. The bell asks "what needs me"; the
calendar asks "what falls due, and when", across every register the actor may
read. `events` asks each register one question, only when the actor holds that
register's read permission, and shapes the dated rows it finds into one shape:

    {id, kind, title, date, href, status, owner_name}

`date` is the UTC calendar day (YYYY-MM-DD) of a stored date, or of the one
date an owning module derives (a vulnerability's remediation window). Nothing
here invents a date: a record without one is left out, never put on today.

`status` is one of:

    overdue   the date has passed and the obligation is still open
    due_soon  still open, and inside the owning module's own warning window
    upcoming  still open, and further out than that
    past      the date has passed and nothing is owed (an audit period that
              began, an access grant that lapsed on its date)

Only open obligations are listed: a completed task, an accepted request, a
closed finding, a finished milestone, or a terminated vendor drops off. Each
state comes from the owning module's helper (`documents.expiry_state`,
`vendors.review_state`, `vulnerabilities.sla`, `people.is_overdue`,
`access.expiry_state`, `roadmap.due_state`), so the calendar cannot disagree
with the page an event links to. Each source costs one query.

`to_ics` renders the same events as an iCalendar file of all-day events. It is
a one-time download behind the session cookie, not a subscription feed.

This module shares its name with the standard library's `calendar`. Every
entry point runs with `python3 -m`, so `src/appstore` is never on `sys.path`
and the standard module is never shadowed.
"""

import hashlib
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.appstore import access as access_api
from src.appstore import audits as audit_api
from src.appstore import continuity as continuity_api
from src.appstore import documents as document_api
from src.appstore import incidents as incident_api
from src.appstore import monitors as monitor_api
from src.appstore import people as people_api
from src.appstore import roadmap as roadmap_api
from src.appstore import vendors as vendor_api
from src.appstore import vulnerabilities as vuln_api
from src.appstore.errors import ValidationError
from src.appstore.store import Actor, AppStore
from src.brand import ICAL_PRODID, PRODUCT_NAME, PRODUCT_SLUG

# The widest range one request may cover, counting both ends.
MAX_RANGE_DAYS = 400

KINDS: Tuple[str, ...] = (
    "policy_review", "document_expiry", "vendor_review", "task", "audit",
    "information_request", "access_expiry", "vulnerability", "milestone",
    "incident", "continuity_exercise", "access_review", "soc2_program",
)
KIND_LABELS: Dict[str, str] = {
    "policy_review": "Policy review",
    "document_expiry": "Evidence expiry",
    "vendor_review": "Vendor review",
    "task": "Security task",
    "audit": "Audit period",
    "information_request": "Audit request",
    "access_expiry": "Access grant expiry",
    "vulnerability": "Remediation window",
    "milestone": "Roadmap milestone",
    "incident": "Open incident",
    "continuity_exercise": "Continuity exercise",
    "access_review": "Access review",
    "soc2_program": "SOC 2 program date",
}
STATUSES: Tuple[str, ...] = ("overdue", "due_soon", "upcoming", "past")
STATUS_LABELS: Dict[str, str] = {
    "overdue": "Overdue", "due_soon": "Due soon", "upcoming": "Upcoming", "past": "Past",
}

_KIND_RANK = {kind: index for index, kind in enumerate(KINDS)}
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_TEXT_LIMIT = 240
# Where each register's records are read. A task that belongs to someone else
# is only visible on their Personnel record.
_HREF = {
    "policy_review": "/policies", "document_expiry": "/documents", "vendor_review": "/vendors",
    "audit": "/audits", "information_request": "/audits", "access_expiry": "/access-requests",
    "vulnerability": "/vulnerabilities", "milestone": "/roadmap",
    "incident": "/incidents", "continuity_exercise": "/continuity", "access_review": "/access-reviews",
    "soc2_program": "/soc2",
}

Event = Dict[str, Any]


# ------------------------------------------------------------------ range


def _bound(name: str, raw: Optional[str]) -> date:
    text = str(raw or "").strip()
    if not text:
        raise ValidationError("'%s' is required, as a date like 2026-10-01" % name, detail={"field": name})
    if not _DATE.match(text):
        raise ValidationError("'%s' must be a date like 2026-10-01" % name, detail={"field": name})
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise ValidationError("'%s' is not a real calendar date" % name, detail={"field": name})


def parse_range(raw_from: Optional[str], raw_to: Optional[str]) -> Tuple[date, date]:
    """(from, to) as dates, both inclusive. Refuses a missing or malformed
    bound, a range that ends before it starts, and one longer than
    `MAX_RANGE_DAYS`."""
    start = _bound("from", raw_from)
    end = _bound("to", raw_to)
    if end < start:
        raise ValidationError("'to' must be on or after 'from'", detail={"field": "to"})
    span = (end - start).days + 1
    if span > MAX_RANGE_DAYS:
        raise ValidationError(
            "A range can cover at most %d days, counting both ends. This one covers %d." % (MAX_RANGE_DAYS, span),
            detail={"field": "to", "max_days": MAX_RANGE_DAYS},
        )
    return start, end


# ---------------------------------------------------------------- helpers


def _clip(text: Any) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= _TEXT_LIMIT else value[: _TEXT_LIMIT - 3].rstrip() + "..."


def _day(stamp: Any) -> Optional[str]:
    """The YYYY-MM-DD day a stored date or timestamp falls on, or None."""
    text = str(stamp or "")[:10]
    if not _DATE.match(text):
        return None
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError:
        return None


def _event(kind: str, record_id: Any, title: str, day: str, href: str, status: str,
           owner_name: Optional[str], part: str = "") -> Event:
    return {
        "id": "%s:%s%s" % (kind, record_id, ":" + part if part else ""),
        "kind": kind,
        "title": _clip(title),
        "date": day,
        "href": href,
        "status": status,
        "owner_name": _clip(owner_name) if owner_name else None,
    }


def _in_range(day: Optional[str], lo: str, hi: str) -> bool:
    return day is not None and lo <= day <= hi


# ---------------------------------------------------------------- sources
#
# Each source returns None when the actor may not read its register (so its
# kind is not offered at all), otherwise the events it found in [lo, hi].
# Stored dates are pre-filtered in SQL on their first ten characters, which is
# exact for the ISO dates and timestamps every register writes.


def _policy_reviews(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Each live policy's next review date, set when a revision is published."""
    if not actor.can("policies:read"):
        return None
    rows = connection.execute(
        "SELECT p.id, p.title, p.status, p.next_review_at, u.name AS owner_name FROM policies p "
        "LEFT JOIN users u ON u.id = p.owner_user_id AND u.org_id = p.org_id "
        "WHERE p.org_id = %s AND p.status != 'archived' AND p.next_review_at IS NOT NULL "
        "AND LEFT(p.next_review_at, 10) BETWEEN %s AND %s",
        (org_id, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = _day(row["next_review_at"])
        if not _in_range(day, lo, hi):
            continue
        # The Policies page calls a policy in `needs_review` "Review due", even
        # when someone set that status by hand ahead of the date.
        late = row["status"] == "needs_review" or people_api.is_overdue(row["next_review_at"])
        events.append(_event("policy_review", row["id"], "Review %s" % row["title"], day, _HREF["policy_review"],
                             "overdue" if late else "upcoming", row["owner_name"]))
    return events


def _document_expiry(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Evidence in force (current, or already expired) and the day it stops being
    current. A draft is not evidence yet, so its planned date is left out."""
    if not actor.can("documents:read"):
        return None
    rows = connection.execute(
        "SELECT d.id, d.title, d.status, d.expires_at, u.name AS owner_name FROM documents d "
        "LEFT JOIN users u ON u.id = d.owner_user_id AND u.org_id = d.org_id "
        "WHERE d.org_id = %s AND d.status IN ('current', 'expired') AND d.expires_at IS NOT NULL "
        "AND LEFT(d.expires_at, 10) BETWEEN %s AND %s",
        (org_id, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = _day(row["expires_at"])
        if not _in_range(day, lo, hi):
            continue
        effective, _days, expiring = document_api.expiry_state(row)
        status = "overdue" if effective == "expired" else "due_soon" if expiring else "upcoming"
        events.append(_event("document_expiry", row["id"], "%s expires" % row["title"], day,
                             _HREF["document_expiry"], status, row["owner_name"]))
    return events


def _vendor_reviews(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Each vendor's next review date, unless the vendor is terminated."""
    if not actor.can("vendors:read"):
        return None
    rows = connection.execute(
        "SELECT v.id, v.name, v.next_review_at, COALESCE(s.name, b.name) AS owner_name FROM vendors v "
        "LEFT JOIN users s ON s.id = v.security_owner_user_id AND s.org_id = v.org_id "
        "LEFT JOIN users b ON b.id = v.business_owner_user_id AND b.org_id = v.org_id "
        "WHERE v.org_id = %s AND v.status != 'terminated' AND v.next_review_at IS NOT NULL "
        "AND LEFT(v.next_review_at, 10) BETWEEN %s AND %s",
        (org_id, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = _day(row["next_review_at"])
        if not _in_range(day, lo, hi):
            continue
        _days, overdue = vendor_api.review_state(row)
        events.append(_event("vendor_review", row["id"], "Review vendor %s" % row["name"], day,
                             _HREF["vendor_review"], "overdue" if overdue else "upcoming", row["owner_name"]))
    return events


def _tasks(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Open security tasks by due date. `tasks:read` sees the whole org;
    `tasks:read_own` sees only the actor's own tasks."""
    if actor.can("tasks:read"):
        only: Optional[str] = None
    elif actor.can("tasks:read_own") and actor.user_id:
        only = actor.user_id
    else:
        return None
    query = (
        "SELECT t.id, t.title, t.user_id, t.due_at, u.name AS owner_name FROM security_tasks t "
        "LEFT JOIN users u ON u.id = t.user_id AND u.org_id = t.org_id "
        "WHERE t.org_id = %s AND t.status = 'open' AND t.due_at IS NOT NULL "
        "AND LEFT(t.due_at, 10) BETWEEN %s AND %s"
    )
    params: List[Any] = [org_id, lo, hi]
    if only is not None:
        query += " AND t.user_id = %s"
        params.append(only)
    events = []
    for row in connection.execute(query, params).fetchall():
        day = _day(row["due_at"])
        if not _in_range(day, lo, hi):
            continue
        own = row["user_id"] == actor.user_id
        events.append(_event("task", row["id"], row["title"], day, "/my-tasks" if own else "/personnel",
                             "overdue" if people_api.is_overdue(row["due_at"]) else "upcoming", row["owner_name"]))
    return events


def _audits(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """The first and last day of each audit's period. The schema stores a period,
    not separate fieldwork dates, so fieldwork is not placed on the calendar."""
    if not actor.can("audits:read"):
        return None
    rows = connection.execute(
        "SELECT a.id, a.name, a.period_start, a.period_end, u.name AS owner_name FROM audits a "
        "LEFT JOIN users u ON u.id = a.lead_user_id AND u.org_id = a.org_id "
        "WHERE a.org_id = %s AND ((a.period_start IS NOT NULL AND LEFT(a.period_start, 10) BETWEEN %s AND %s) "
        "OR (a.period_end IS NOT NULL AND LEFT(a.period_end, 10) BETWEEN %s AND %s))",
        (org_id, lo, hi, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        for part, column, wording in (("start", "period_start", "begins"), ("end", "period_end", "ends")):
            day = _day(row[column])
            if not _in_range(day, lo, hi):
                continue
            events.append(_event("audit", row["id"], "%s period %s" % (row["name"], wording), day, _HREF["audit"],
                                 "past" if day < today else "upcoming", row["owner_name"], part))
    return events


def _information_requests(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Audit requests that still need evidence, by due date. A submitted request
    has had its evidence and waits on a decision, not a date."""
    if not actor.can("audits:read"):
        return None
    rows = connection.execute(
        "SELECT r.id, r.code, r.title, r.due_at, u.name AS owner_name FROM information_requests r "
        "JOIN audits a ON a.id = r.audit_id AND a.org_id = r.org_id "
        "LEFT JOIN users u ON u.id = r.owner_user_id AND u.org_id = r.org_id "
        "WHERE r.org_id = %s AND r.status = ANY(%s) AND r.due_at IS NOT NULL "
        "AND LEFT(r.due_at, 10) BETWEEN %s AND %s",
        (org_id, list(audit_api.OPEN_REQUEST_STATES), lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = _day(row["due_at"])
        if not _in_range(day, lo, hi):
            continue
        events.append(_event("information_request", row["id"], "%s %s" % (row["code"], row["title"]), day,
                             _HREF["information_request"],
                             "overdue" if people_api.is_overdue(row["due_at"]) else "upcoming", row["owner_name"]))
    return events


def _access_expiry(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """The day each approved grant lapses. A revoked grant ended early and a
    denied request never started, so neither has an expiry to show. Requests
    come from outside the workspace, so there is no internal owner."""
    if not actor.can("access:read"):
        return None
    rows = connection.execute(
        "SELECT id, requester_name, resource, status, expires_at FROM access_requests "
        "WHERE org_id = %s AND status = 'approved' AND expires_at IS NOT NULL "
        "AND LEFT(expires_at, 10) BETWEEN %s AND %s",
        (org_id, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = _day(row["expires_at"])
        if not _in_range(day, lo, hi):
            continue
        effective, _days, expiring = access_api.expiry_state(row)
        status = "past" if effective == "expired" else "due_soon" if expiring else "upcoming"
        events.append(_event("access_expiry", row["id"], "Access for %s ends (%s)" % (row["requester_name"], row["resource"]),
                             day, _HREF["access_expiry"], status, None))
    return events


def _vulnerabilities(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Open findings on the last day of their remediation window. The window is
    derived from severity and discovery (`vulnerabilities.sla`), never stored,
    so this source reads every open finding and places each one in Python."""
    if not actor.can("vulnerabilities:read"):
        return None
    rows = connection.execute(
        "SELECT v.id, v.identifier, v.title, v.severity, v.status, v.discovered_at, u.name AS owner_name "
        "FROM vulnerabilities v LEFT JOIN users u ON u.id = v.owner_user_id AND u.org_id = v.org_id "
        "WHERE v.org_id = %s AND v.status IN ('open', 'in_progress')",
        (org_id,),
    ).fetchall()
    events = []
    for row in rows:
        window = vuln_api.sla(row)
        day = _day(window["sla_due_at"])
        if not _in_range(day, lo, hi):
            continue
        status = {"breached": "overdue", "due_soon": "due_soon", "on_track": "upcoming"}.get(window["sla_state"])
        if status is None:
            continue
        events.append(_event("vulnerability", row["id"], "Remediate %s, %s" % (row["identifier"], row["title"]), day,
                             _HREF["vulnerability"], status, row["owner_name"]))
    return events


def _milestones(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Unfinished roadmap milestones on their due date."""
    if not actor.can("roadmap:read"):
        return None
    rows = connection.execute(
        "SELECT m.id, m.title, m.due_date, u.name AS owner_name FROM roadmap_milestones m "
        "LEFT JOIN users u ON u.id = m.owner_user_id AND u.org_id = m.org_id "
        "WHERE m.org_id = %s AND m.status != 'complete' AND m.due_date IS NOT NULL "
        "AND LEFT(m.due_date, 10) BETWEEN %s AND %s",
        (org_id, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = _day(row["due_date"])
        state = roadmap_api.due_state(row)
        if not _in_range(day, lo, hi) or state is None:
            continue
        status = {"overdue": "overdue", "due_soon": "due_soon"}.get(state, "upcoming")
        events.append(_event("milestone", row["id"], row["title"], day, _HREF["milestone"], status, row["owner_name"]))
    return events


def _incidents(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """High and critical incidents still open, on the day the stuck limit
    (`monitors.INCIDENT_STUCK_DAYS` after detection) falls."""
    if not actor.can("incidents:read"):
        return None
    rows = connection.execute(
        "SELECT i.id, i.seq, i.title, i.status, i.detected_at, i.reported_at, i.suggested_severity, "
        "u.name AS owner_name FROM incidents i "
        "LEFT JOIN users u ON u.id = i.owner_user_id AND u.org_id = i.org_id "
        "WHERE i.org_id = %s AND i.status = ANY(%s) AND (i.severity IN ('critical', 'high') "
        "OR (i.status = 'reported' AND i.severity IS NULL))",
        (org_id, list(incident_api.OPEN_STATES)),
    ).fetchall()
    events = []
    for row in rows:
        if row["status"] == "reported":
            # Untriaged: the date that matters is when triage falls due.
            reported = incident_api.parse_stamp(row["reported_at"])
            if reported is None:
                continue
            due = reported + timedelta(hours=incident_api.TRIAGE_TARGET_HOURS)
            day = due.date().isoformat()
            late = due < datetime.now(timezone.utc)
            if not (late or row["suggested_severity"] in incident_api.APPROVAL_SEVERITIES) or not _in_range(day, lo, hi):
                continue
            events.append(_event(
                "incident", row["id"], "%s: %s, triage due" % (incident_api.reference(row["seq"]), row["title"]),
                day, _HREF["incident"], "overdue" if late else "upcoming", row["owner_name"]))
            continue
        detected = incident_api.parse_stamp(row["detected_at"])
        if detected is None:
            continue
        day = (detected.date() + timedelta(days=monitor_api.INCIDENT_STUCK_DAYS)).isoformat()
        if not _in_range(day, lo, hi):
            continue
        events.append(_event(
            "incident", row["id"], "%s: %s, %d day limit for open incidents" % (
                incident_api.reference(row["seq"]), row["title"], monitor_api.INCIDENT_STUCK_DAYS), day,
            _HREF["incident"], "overdue" if day < today else "upcoming", row["owner_name"]))
    return events


def _continuity_exercises(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Planned exercises on their scheduled day, and the day each kind's annual
    cadence falls due (twelve months after the last completed one)."""
    if not actor.can("continuity:read"):
        return None
    rows = connection.execute(
        "SELECT e.id, e.title, e.scheduled_for, u.name AS owner_name FROM continuity_exercises e "
        "LEFT JOIN users u ON u.id = e.facilitator_user_id AND u.org_id = e.org_id "
        "WHERE e.org_id = %s AND e.status = 'planned' AND e.scheduled_for IS NOT NULL "
        "AND e.scheduled_for BETWEEN %s AND %s",
        (org_id, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = row["scheduled_for"].isoformat()
        events.append(_event("continuity_exercise", row["id"], row["title"], day, _HREF["continuity_exercise"],
                             "overdue" if day < today else "upcoming", row["owner_name"]))
    completed = connection.execute(
        "SELECT id, kind, status, performed_at, completed_at, outcome FROM continuity_exercises "
        "WHERE org_id = %s AND status = 'completed'",
        (org_id,),
    ).fetchall()
    planned_kinds = {row["kind"] for row in connection.execute(
        "SELECT kind FROM continuity_exercises WHERE org_id = %s AND status = 'planned'", (org_id,)
    ).fetchall()}
    for kind in continuity_api.KINDS:
        last = continuity_api.latest_completed([row for row in completed if row["kind"] == kind])
        # A failed latest exercise needs a retest rather than a due date, and a
        # planned exercise of the kind already shows on its own day.
        if last is None or last["outcome"] == "failed" or kind in planned_kinds:
            continue
        due = continuity_api.next_due(last["performed_at"])
        if due is None or not _in_range(due.isoformat(), lo, hi):
            continue
        day = due.isoformat()
        events.append(_event(
            "continuity_exercise", kind, "%s due again" % continuity_api.KINDS[kind]["title"], day,
            _HREF["continuity_exercise"], "overdue" if day < today else "upcoming", None, "cadence"))
    return events


def _access_reviews(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """Access review campaigns that are not finished, on their due date."""
    if not actor.can("access_reviews:read"):
        return None
    rows = connection.execute(
        "SELECT r.id, r.title, r.system_name, r.due_on, u.name AS owner_name FROM access_reviews r "
        "LEFT JOIN users u ON u.id = r.reviewer_user_id AND u.org_id = r.org_id "
        "WHERE r.org_id = %s AND r.status IN ('draft', 'in_progress') AND r.due_on BETWEEN %s AND %s",
        (org_id, lo, hi),
    ).fetchall()
    events = []
    for row in rows:
        day = row["due_on"].isoformat()
        events.append(_event("access_review", row["id"], "%s due (%s)" % (row["title"], row["system_name"]), day,
                             _HREF["access_review"], "overdue" if day < today else "upcoming", row["owner_name"]))
    return events


def _soc2_program(connection, actor: Actor, org_id: str, lo: str, hi: str, today: str) -> Optional[List[Event]]:
    """The SOC 2 observation period end and the as-of date, from the program."""
    if not actor.can("soc2:read"):
        return None
    row = connection.execute(
        "SELECT id, as_of_date, period_end FROM soc2_programs WHERE org_id = %s", (org_id,)
    ).fetchone()
    events = []
    if row is not None:
        for part, column, title in (("period_end", "period_end", "SOC 2 observation period ends"),
                                    ("as_of", "as_of_date", "SOC 2 as-of date")):
            if row[column] is None:
                continue
            day = row[column].isoformat()
            if _in_range(day, lo, hi):
                events.append(_event("soc2_program", row["id"], title, day, _HREF["soc2_program"],
                                     "past" if day < today else "upcoming", None, part))
    return events


_SOURCES = (
    ("policy_review", _policy_reviews),
    ("document_expiry", _document_expiry),
    ("vendor_review", _vendor_reviews),
    ("task", _tasks),
    ("audit", _audits),
    ("information_request", _information_requests),
    ("access_expiry", _access_expiry),
    ("vulnerability", _vulnerabilities),
    ("milestone", _milestones),
    ("incident", _incidents),
    ("continuity_exercise", _continuity_exercises),
    ("access_review", _access_reviews),
    ("soc2_program", _soc2_program),
)


def _order(event: Event) -> Tuple[Any, ...]:
    return (event["date"], _KIND_RANK[event["kind"]], event["title"], event["id"])


# ------------------------------------------------------------------- reads


def events(store: AppStore, actor: Actor, org_id: str, start: date, end: date) -> Dict[str, Any]:
    """`{events, kinds}` for [start, end], both inclusive, sorted by date.

    `kinds` lists every kind this actor may read, whether or not any event of
    that kind falls in the range, so a filter can offer it with a zero count.
    """
    if not org_id:
        return {"events": [], "kinds": []}
    lo, hi = start.isoformat(), end.isoformat()
    today = datetime.now(timezone.utc).date().isoformat()
    found: List[Event] = []
    kinds: List[str] = []
    with store.read(org_id=org_id) as connection:
        for kind, source in _SOURCES:
            rows = source(connection, actor, org_id, lo, hi, today)
            if rows is None:
                continue
            kinds.append(kind)
            found.extend(rows)
    found.sort(key=_order)
    return {"events": found, "kinds": kinds}


# -------------------------------------------------------------- iCalendar


def _ics_text(value: Any) -> str:
    """An RFC 5545 TEXT value: backslash, semicolon, comma, and line breaks
    escaped, other control characters dropped."""
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", "\\n")
    return _CONTROL.sub("", text)


def _fold(line: str) -> str:
    """Folds a content line to 75 octets (RFC 5545 section 3.1), never inside
    a UTF-8 character. Continuation lines start with one space."""
    if len(line.encode("utf-8")) <= 75:
        return line
    parts: List[str] = []
    current: List[str] = []
    size, limit = 0, 75
    for char in line:
        width = len(char.encode("utf-8"))
        if size + width > limit:
            parts.append("".join(current))
            current, size, limit = [], 0, 74
        current.append(char)
        size += width
    parts.append("".join(current))
    return "\r\n ".join(parts)


def ics_filename(start: date, end: date) -> str:
    return "%s-calendar-%s-to-%s.ics" % (PRODUCT_SLUG, start.isoformat(), end.isoformat())


def to_ics(items: Sequence[Event], org_id: str, now: Optional[datetime] = None) -> bytes:
    """The events as all-day VEVENTs. Each UID is a stable hash of the org and
    the event id, so re-importing the same range updates rather than duplicates."""
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:%s" % ICAL_PRODID,
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        "X-WR-CALNAME:%s" % _ics_text("%s compliance calendar" % PRODUCT_NAME),
    ]
    for item in items:
        day = date.fromisoformat(item["date"])
        uid = hashlib.sha256(("%s|%s" % (org_id, item["id"])).encode("utf-8")).hexdigest()[:32]
        details = [KIND_LABELS[item["kind"]], STATUS_LABELS[item["status"]]]
        if item.get("owner_name"):
            details.append("Owner: %s" % item["owner_name"])
        details.append("In %s: %s" % (PRODUCT_NAME, item["href"]))
        lines.extend([
            "BEGIN:VEVENT",
            "UID:%s@%s" % (uid, PRODUCT_SLUG),
            "DTSTAMP:%s" % stamp,
            "DTSTART;VALUE=DATE:%s" % day.strftime("%Y%m%d"),
            "DTEND;VALUE=DATE:%s" % (day + timedelta(days=1)).strftime("%Y%m%d"),
            "SUMMARY:%s" % _ics_text(item["title"]),
            "DESCRIPTION:%s" % _ics_text(". ".join(details) + "."),
            "CATEGORIES:%s" % _ics_text(KIND_LABELS[item["kind"]]),
            "TRANSP:TRANSPARENT",
            "END:VEVENT",
        ])
    lines.append("END:VCALENDAR")
    return "".join(_fold(line) + "\r\n" for line in lines).encode("utf-8")
