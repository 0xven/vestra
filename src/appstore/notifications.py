"""What needs the signed-in person, derived on read. No table, no cache.

`for_actor` asks each register one question, and only when the actor may read
that register, then shapes the matching rows into one item shape:

    {id, kind, title, detail, href, due_at, severity}

`severity` is `overdue`, `due_soon`, or `open`. Every item is a live row the
person may read, and it leaves the list as soon as that record is resolved.
Each source costs one query. Each derived state (a task past due, a document's
expiry, a vendor's review date, a vendor document's validity, a
vulnerability's remediation window) comes
from the owning module's own helper, so the bell cannot disagree with the page
it links to.

`send_digests` mails the same list as a plain-text daily digest (see `cli.py`
`send-digests`).
"""

import smtplib
import sys
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, IO, List, Optional, Tuple

from src.appstore import audits as audit_api
from src.appstore import continuity as continuity_api
from src.appstore import documents as document_api
from src.appstore import incidents as incident_api
from src.appstore import mail
from src.appstore import monitors as monitor_api
from src.appstore import people as people_api
from src.appstore import vendor_files as vendor_file_api
from src.appstore import vendors as vendor_api
from src.appstore import vulnerabilities as vuln_api
from src.appstore.store import Actor, AppStore
from src.brand import PRODUCT_NAME

SEVERITIES = ("overdue", "due_soon", "open")
_RANK = {name: index for index, name in enumerate(SEVERITIES)}
_TEXT_LIMIT = 240
# Where digest links point when the operator does not say. It is the one-server
# local build from RUNBOOK.md; a real deployment passes `--base-url`.
DEFAULT_BASE_URL = "http://127.0.0.1:5001"

Item = Dict[str, Any]


def _clip(text: Any) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= _TEXT_LIMIT else value[: _TEXT_LIMIT - 3].rstrip() + "..."


def _plural(count: int, word: str) -> str:
    return "%d %s%s" % (count, word, "" if count == 1 else "s")


def _item(kind: str, record_id: Any, title: str, detail: str, href: str, due_at: Optional[str], severity: str) -> Item:
    return {
        "id": "%s:%s" % (kind, record_id),
        "kind": kind,
        "title": _clip(title),
        "detail": _clip(detail),
        "href": href,
        "due_at": due_at or None,
        "severity": severity,
    }


# ----------------------------------------------------------------- sources


def _tasks(connection, actor: Actor, org_id: str) -> List[Item]:
    """Their own open security tasks (the My tasks page)."""
    if not actor.can_any("tasks:read", "tasks:read_own"):
        return []
    rows = connection.execute(
        "SELECT id, title, category, due_at FROM security_tasks "
        "WHERE org_id = %s AND user_id = %s AND status = 'open' ORDER BY due_at, id",
        (org_id, actor.user_id),
    ).fetchall()
    return [
        _item("task", row["id"], row["title"], "Security task, %s" % str(row["category"]).replace("_", " "),
              "/my-tasks", row["due_at"], "overdue" if people_api.is_overdue(row["due_at"]) else "open")
        for row in rows
    ]


def _attestations(connection, actor: Actor, org_id: str) -> List[Item]:
    """Policy assignments they have not acknowledged (the My tasks page)."""
    if not actor.can("policies:acknowledge"):
        return []
    rows = connection.execute(
        "SELECT a.id, a.due_at, p.title, v.version FROM policy_assignments a "
        "JOIN policies p ON p.id = a.policy_id AND p.org_id = a.org_id "
        "JOIN policy_versions v ON v.id = a.policy_version_id AND v.org_id = a.org_id "
        "WHERE a.org_id = %s AND a.user_id = %s AND a.acknowledged_at IS NULL ORDER BY a.due_at, p.title",
        (org_id, actor.user_id),
    ).fetchall()
    return [
        _item("attestation", row["id"], "Accept %s" % row["title"],
              "Policy assigned to you, version %s" % row["version"], "/my-tasks", row["due_at"],
              "overdue" if people_api.is_overdue(row["due_at"]) else "open")
        for row in rows
    ]


def _policy_reviews(connection, actor: Actor, org_id: str) -> List[Item]:
    """Policies they own whose status is "Review due", as the Policies page labels it."""
    if not actor.can("policies:read"):
        return []
    rows = connection.execute(
        "SELECT id, title FROM policies WHERE org_id = %s AND owner_user_id = %s AND status = 'needs_review' "
        "ORDER BY title",
        (org_id, actor.user_id),
    ).fetchall()
    # No due date: the status says the review is due, and `next_review_at` can
    # still sit in the future when someone set the status by hand.
    return [
        _item("policy_review", row["id"], "Review %s" % row["title"], "Policy you own, review due",
              "/policies", None, "overdue")
        for row in rows
    ]


def _documents(connection, actor: Actor, org_id: str) -> List[Item]:
    """Documents they own that are expired or expire within the warning window."""
    if not actor.can("documents:read"):
        return []
    rows = connection.execute(
        "SELECT id, title, status, expires_at FROM documents WHERE org_id = %s AND owner_user_id = %s "
        "AND status != 'archived' AND (status = 'expired' OR expires_at IS NOT NULL) ORDER BY expires_at, title",
        (org_id, actor.user_id),
    ).fetchall()
    items = []
    for row in rows:
        effective, days, expiring = document_api.expiry_state(row)
        if effective == "expired":
            ago = " %s ago" % _plural(-days, "day") if days is not None and days < 0 else ""
            items.append(_item("document", row["id"], "Renew %s" % row["title"], "Evidence you own, expired%s" % ago,
                               "/documents", row["expires_at"], "overdue"))
        elif expiring:
            when = "in %s" % _plural(days, "day") if days else "today"
            items.append(_item("document", row["id"], "Renew %s" % row["title"], "Evidence you own, expires %s" % when,
                               "/documents", row["expires_at"], "due_soon"))
    return items


def _vendor_reviews(connection, actor: Actor, org_id: str) -> List[Item]:
    """Vendors they own (security or business owner) whose review date has passed."""
    if not actor.can("vendors:read"):
        return []
    rows = connection.execute(
        "SELECT id, name, next_review_at FROM vendors WHERE org_id = %s AND status != 'terminated' "
        "AND next_review_at IS NOT NULL AND (security_owner_user_id = %s OR business_owner_user_id = %s) "
        "ORDER BY next_review_at, name",
        (org_id, actor.user_id, actor.user_id),
    ).fetchall()
    items = []
    for row in rows:
        days, overdue = vendor_api.review_state(row)
        if overdue:
            items.append(_item("vendor_review", row["id"], "Review vendor %s" % row["name"],
                               "Vendor you own, review overdue by %s" % _plural(-days, "day"),
                               "/vendors", row["next_review_at"], "overdue"))
    return items


def _vendor_documents(connection, actor: Actor, org_id: str) -> List[Item]:
    """Documents on vendors they own (security or business owner) that are
    expired or expire within the warning window, unless a newer document of the
    same kind has replaced them."""
    if not actor.can("vendors:read"):
        return []
    # Every dated document on those vendors, not only the lapsing ones: whether
    # one is superseded depends on its siblings.
    rows = connection.execute(
        "SELECT f.id, f.vendor_id, f.kind, f.title, f.valid_until, v.name AS vendor_name FROM vendor_files f "
        "JOIN vendors v ON v.id = f.vendor_id AND v.org_id = f.org_id "
        "WHERE f.org_id = %s AND v.status != 'terminated' AND f.valid_until IS NOT NULL "
        "AND (v.security_owner_user_id = %s OR v.business_owner_user_id = %s) ORDER BY f.valid_until, f.id",
        (org_id, actor.user_id, actor.user_id),
    ).fetchall()
    items = []
    for row, validity, days in vendor_file_api.needing_renewal(rows):
        kind = vendor_file_api.KINDS.get(row["kind"], "Document")
        if validity == "expired":
            state, severity = "expired %s ago" % _plural(-days, "day"), "overdue"
        else:
            state, severity = ("expires in %s" % _plural(days, "day") if days else "expires today"), "due_soon"
        items.append(_item("vendor_document", row["id"], "Renew %s from %s" % (row["title"], row["vendor_name"]),
                           "%s for a vendor you own, %s" % (kind, state), "/vendors",
                           row["valid_until"].isoformat(), severity))
    return items


def _risk_approvals(connection, actor: Actor, org_id: str) -> List[Item]:
    """Risks in review they could approve. Their own are left out: segregation
    of duties means someone else must approve those (`risks._shape`)."""
    if not (actor.can("risks:read") and actor.can("risks:approve")):
        return []
    rows = connection.execute(
        "SELECT id, code, scenario FROM risks WHERE org_id = %s AND status = 'in_review' "
        "AND (owner_user_id IS NULL OR owner_user_id != %s) ORDER BY code",
        (org_id, actor.user_id),
    ).fetchall()
    return [
        _item("risk_approval", row["id"], "%s awaiting your approval" % row["code"], row["scenario"],
              "/risks", None, "open")
        for row in rows
    ]


def _access_requests(connection, actor: Actor, org_id: str) -> List[Item]:
    """Pending access requests, for someone who may decide them."""
    if not (actor.can("access:read") and actor.can("access:approve")):
        return []
    rows = connection.execute(
        "SELECT id, requester_name, organization, resource FROM access_requests "
        "WHERE org_id = %s AND status = 'pending' ORDER BY requested_at, id",
        (org_id,),
    ).fetchall()
    return [
        _item("access_request", row["id"], "Decide access for %s" % row["requester_name"],
              "%s, %s" % (row["resource"], row["organization"] or "no organization given"),
              "/access-requests", None, "open")
        for row in rows
    ]


def _information_requests(connection, actor: Actor, org_id: str) -> List[Item]:
    """Audit requests they own that still need evidence, plus submitted ones
    waiting on a decision when they may decide."""
    if not actor.can("audits:read"):
        return []
    rows = connection.execute(
        "SELECT r.id, r.code, r.title, r.status, r.due_at, a.name AS audit_name FROM information_requests r "
        "JOIN audits a ON a.id = r.audit_id AND a.org_id = r.org_id "
        "WHERE r.org_id = %s AND ((r.owner_user_id = %s AND r.status = ANY(%s)) OR (%s AND r.status = 'submitted')) "
        "ORDER BY r.due_at, r.code",
        (org_id, actor.user_id, list(audit_api.OPEN_REQUEST_STATES), actor.can("requests:approve")),
    ).fetchall()
    items = []
    for row in rows:
        if row["status"] == "submitted":
            items.append(_item("information_request", row["id"], "Decide %s %s" % (row["code"], row["title"]),
                               "%s, evidence submitted for a decision" % row["audit_name"], "/audits", None, "open"))
            continue
        state = "evidence rejected, attach new evidence" if row["status"] == "rejected" else "needs evidence"
        items.append(_item("information_request", row["id"], "%s %s" % (row["code"], row["title"]),
                           "%s, %s" % (row["audit_name"], state), "/audits", row["due_at"],
                           "overdue" if people_api.is_overdue(row["due_at"]) else "open"))
    return items


def _vulnerabilities(connection, actor: Actor, org_id: str) -> List[Item]:
    """Open findings assigned to them that are past their remediation window."""
    if not actor.can("vulnerabilities:read"):
        return []
    rows = connection.execute(
        "SELECT id, identifier, title, severity, status, discovered_at FROM vulnerabilities "
        "WHERE org_id = %s AND owner_user_id = %s AND status IN ('open', 'in_progress') ORDER BY discovered_at, id",
        (org_id, actor.user_id),
    ).fetchall()
    items = []
    for row in rows:
        window = vuln_api.sla(row)
        if window["sla_state"] != "breached":
            continue
        items.append(_item(
            "vulnerability", row["id"], "Remediate %s" % row["identifier"],
            "%s, %s severity, %s past its %d day window"
            % (row["title"], row["severity"], _plural(-window["days_remaining"], "day"), window["sla_days"]),
            "/vulnerabilities", window["sla_due_at"], "overdue",
        ))
    return items


#  Inside this many days of its due date an access review campaign or the SOC 2
#  period end is shown as due soon.
REVIEW_DUE_SOON_DAYS = 14
PROGRAM_DUE_SOON_DAYS = 30


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _open_incidents(connection, actor: Actor, org_id: str) -> List[Item]:
    """High and critical incidents still open that are theirs, or that nobody owns yet."""
    if not actor.can("incidents:read"):
        return []
    rows = connection.execute(
        "SELECT id, seq, title, severity, suggested_severity, status, detected_at, reported_at, owner_user_id "
        "FROM incidents WHERE org_id = %s AND status = ANY(%s) "
        "AND (owner_user_id = %s OR owner_user_id IS NULL) ORDER BY detected_at, seq",
        (org_id, list(incident_api.OPEN_STATES), actor.user_id),
    ).fetchall()
    now = datetime.now(timezone.utc)
    items = []
    for row in rows:
        if row["status"] == "reported":
            # Not triaged yet, so no severity: surface it when triage is late or
            # the reporter thought it serious.
            reported = incident_api.parse_stamp(row["reported_at"])
            late = reported is not None and now - reported > timedelta(hours=incident_api.TRIAGE_TARGET_HOURS)
            if not (late or row["suggested_severity"] in incident_api.APPROVAL_SEVERITIES):
                continue
            items.append(_item(
                "incident", row["id"], "%s: %s" % (incident_api.reference(row["seq"]), row["title"]),
                "Reported, not triaged yet, has no owner%s" % (
                    ", triage is overdue" if late else ", reported as %s" % row["suggested_severity"]),
                "/incidents", None, "overdue" if late else "open"))
            continue
        if row["severity"] not in incident_api.APPROVAL_SEVERITIES:
            continue
        detected = incident_api.parse_stamp(row["detected_at"])
        stuck = detected is not None and now - detected > timedelta(days=monitor_api.INCIDENT_STUCK_DAYS)
        who = "yours" if row["owner_user_id"] else "has no owner"
        items.append(_item(
            "incident", row["id"], "%s: %s" % (incident_api.reference(row["seq"]), row["title"]),
            "%s incident, %s, %s%s" % (row["severity"].capitalize(), row["status"], who,
                                       ", open more than %d days" % monitor_api.INCIDENT_STUCK_DAYS if stuck else ""),
            "/incidents", None, "overdue" if stuck else "open"))
    return items


def _continuity_exercises(connection, actor: Actor, org_id: str) -> List[Item]:
    """Planned exercises they facilitate (or nobody does) that are overdue or due within the warning window."""
    if not actor.can("continuity:read"):
        return []
    rows = connection.execute(
        "SELECT id, title, kind, status, scheduled_for FROM continuity_exercises "
        "WHERE org_id = %s AND status = 'planned' AND scheduled_for IS NOT NULL "
        "AND (facilitator_user_id = %s OR facilitator_user_id IS NULL) ORDER BY scheduled_for, id",
        (org_id, actor.user_id),
    ).fetchall()
    today = _today()
    items = []
    for row in rows:
        days = (row["scheduled_for"] - today).days
        if days > continuity_api.DUE_SOON_DAYS:
            continue
        label = continuity_api.KINDS[row["kind"]]["title"]
        when_ = "overdue by %s" % _plural(-days, "day") if days < 0 else (
            "due in %s" % _plural(days, "day") if days else "due today")
        items.append(_item("continuity_exercise", row["id"], "Run %s" % row["title"], "%s, %s" % (label, when_),
                           "/continuity", row["scheduled_for"].isoformat(), "overdue" if days < 0 else "due_soon"))
    return items


def _access_review_campaigns(connection, actor: Actor, org_id: str) -> List[Item]:
    """Access review campaigns they are the reviewer of that are overdue or due soon."""
    if not actor.can("access_reviews:read"):
        return []
    rows = connection.execute(
        "SELECT id, title, system_name, status, due_on FROM access_reviews "
        "WHERE org_id = %s AND reviewer_user_id = %s AND status IN ('draft', 'in_progress') ORDER BY due_on, id",
        (org_id, actor.user_id),
    ).fetchall()
    today = _today()
    items = []
    for row in rows:
        days = (row["due_on"] - today).days
        if days > REVIEW_DUE_SOON_DAYS:
            continue
        when_ = "overdue by %s" % _plural(-days, "day") if days < 0 else (
            "due in %s" % _plural(days, "day") if days else "due today")
        items.append(_item("access_review", row["id"], "Complete %s" % row["title"],
                           "Access review of %s, %s" % (row["system_name"], when_),
                           "/access-reviews", row["due_on"].isoformat(), "overdue" if days < 0 else "due_soon"))
    return items


def _soc2_program(connection, actor: Actor, org_id: str) -> List[Item]:
    """The SOC 2 period end and as-of date, for someone who may edit the program, until the report is issued."""
    if not (actor.can("soc2:read") and actor.can("soc2:write")):
        return []
    row = connection.execute(
        "SELECT status, as_of_date, period_end FROM soc2_programs WHERE org_id = %s", (org_id,)
    ).fetchone()
    if row is None or row["status"] == "report_issued":
        return []
    today = _today()
    items = []
    for column, title in (("period_end", "SOC 2 observation period ends"), ("as_of_date", "SOC 2 as-of date")):
        due = row[column]
        if due is None:
            continue
        days = (due - today).days
        if days > PROGRAM_DUE_SOON_DAYS:
            continue
        when_ = "passed %s ago" % _plural(-days, "day") if days < 0 else (
            "in %s" % _plural(days, "day") if days else "today")
        items.append(_item("soc2_program", column, title, "%s, %s" % (due.isoformat(), when_), "/soc2",
                           due.isoformat(), "overdue" if days < 0 else "due_soon"))
    return items


_SOURCES = (
    _tasks, _attestations, _policy_reviews, _documents, _vendor_reviews, _vendor_documents,
    _risk_approvals, _access_requests, _information_requests, _vulnerabilities,
    _open_incidents, _continuity_exercises, _access_review_campaigns, _soc2_program,
)


def _order(item: Item) -> Tuple[Any, ...]:
    return (_RANK[item["severity"]], item["due_at"] is None, item["due_at"] or "", item["kind"], item["title"])


# ------------------------------------------------------------------- reads


def for_actor(store: AppStore, actor: Actor, org_id: str) -> List[Item]:
    """Everything waiting on this actor, overdue first, then by due date."""
    if actor.user_id is None or not org_id:
        return []
    items: List[Item] = []
    with store.read(org_id=org_id) as connection:
        for source in _SOURCES:
            items.extend(source(connection, actor, org_id))
    items.sort(key=_order)
    return items


def counts(items: List[Item]) -> Dict[str, int]:
    return {"total": len(items), "overdue": sum(1 for item in items if item["severity"] == "overdue")}


# ------------------------------------------------------------------ digest


def when(item: Item) -> str:
    """The short due label the bell shows too."""
    if item["severity"] == "overdue":
        return "Overdue"
    if item["due_at"]:
        return "Due %s" % str(item["due_at"])[:10]
    return "Waiting on you"


def compose_digest(name: str, items: List[Item], base_url: str = DEFAULT_BASE_URL) -> Tuple[str, str]:
    """(subject, plain-text body) for one person's digest."""
    tally = counts(items)
    overdue = tally["overdue"]
    subject = "Your %s digest: %s%s" % (
        PRODUCT_NAME,
        _plural(tally["total"], "item"),
        ", %d overdue" % overdue if overdue else "",
    )
    base = base_url.rstrip("/")
    lines = [
        "Hi %s," % (name or "there"),
        "",
        "%s in %s %s you.%s" % (
            _plural(tally["total"], "item"),
            PRODUCT_NAME,
            "needs" if tally["total"] == 1 else "need",
            (" %d %s overdue." % (overdue, "is" if overdue == 1 else "are")) if overdue else "",
        ),
        "",
    ]
    for index, item in enumerate(items, start=1):
        lines.append("%d. %s [%s]" % (index, item["title"], when(item)))
        lines.append("   %s" % item["detail"])
        lines.append("   %s%s" % (base, item["href"]))
        lines.append("")
    lines.append(
        "Each item comes from a live record in %s and leaves this list once that record is resolved." % PRODUCT_NAME
    )
    return subject, "\n".join(lines)


def send_digests(
    store: AppStore,
    config: Dict[str, Any],
    org_id: str,
    dry_run: bool = False,
    base_url: str = DEFAULT_BASE_URL,
    out: Optional[IO[str]] = None,
) -> Dict[str, Any]:
    """Mails each active user with at least one item their digest.

    With no `smtp:` host, or with `dry_run`, every digest is printed to `out`
    (stdout by default) instead, the way a reset link falls back to the log.
    One `notifications.digest_sent` audit event records the run's counts, never
    an address or a body.
    """
    stream = out if out is not None else sys.stdout
    deliver = mail.is_configured(config) and not dry_run
    with store.read(org_id=org_id) as connection:
        users = connection.execute(
            "SELECT id, name, email, role FROM users WHERE org_id = %s AND active = 1 ORDER BY name, id", (org_id,)
        ).fetchall()

    summary: Dict[str, Any] = {
        "users": len(users), "recipients": 0, "items": 0, "overdue": 0, "sent": 0, "printed": 0, "failed": 0,
    }
    if not deliver:
        reason = "Dry run" if dry_run else "SMTP is not configured"
        stream.write("[notifications] %s; printing digests instead of sending them.\n\n" % reason)
    for user in users:
        actor = store.build_actor(user["id"], user["name"], user["role"], org_id)
        items = for_actor(store, actor, org_id)
        if not items:
            continue
        tally = counts(items)
        summary["recipients"] += 1
        summary["items"] += tally["total"]
        summary["overdue"] += tally["overdue"]
        subject, body = compose_digest(user["name"], items, base_url)
        if not deliver:
            stream.write("To: %s\nSubject: %s\n\n%s\n\n" % (user["email"], subject, body))
            summary["printed"] += 1
            continue
        try:
            mail.send_mail(config, user["email"], subject, body)
            summary["sent"] += 1
        except (smtplib.SMTPException, OSError) as exc:
            summary["failed"] += 1
            print("[notifications] Could not send the digest to %s: %s" % (user["email"], exc), file=sys.stderr)

    summary["delivery"] = "smtp" if deliver else "stdout"
    summary["dry_run"] = bool(dry_run)
    with store.write(
        Actor.system(), "notifications.digest_sent", "notifications", "digest", org_id=org_id,
        summary="Digest run: %d sent, %d printed, %d failed" % (summary["sent"], summary["printed"], summary["failed"]),
        detail=dict(summary),
    ):
        pass
    return summary
