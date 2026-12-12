"""User access reviews (SOC 2 CC6.1, CC6.2, CC6.3).

A campaign reviews who holds access to one system. The population comes from
NullExpert's own accounts, from the active access grants for a named system,
or from a CSV an administrator exports from that system. A reviewer decides
keep, revoke, or modify for every account and gives a reason for every revoke
or modify; someone then confirms each of those changes was made; only then can
the campaign be completed. A completed campaign is read-only, the evidence an
auditor samples.

    draft -> in_progress -> completed
    draft | in_progress -> cancelled (with a reason)

Rules enforced here, not by the screen:

- the population is built only while the campaign is a draft, and starting the
  campaign freezes it
- only the reviewer or a holder of `access_reviews:approve` decides, and
  nobody decides or confirms remediation for an item about their own account
  (matched by user id, by email, by the person's name, or by the account
  being the local part of their email), the person who confirms remediation is
  the reviewer or an approver and is not the person who decided the item
- revoke and modify carry a reason; changing a decision or its reason clears its remediation
- completion needs every item decided and every revoke or modify remediated

Progress, overdue state, and the finding for people who left but are marked
keep are derived on every read and never stored.
"""

import csv
import io
import json
import re
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

import psycopg

from src.appstore import access as access_api
from src.appstore import roles as roles_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.spreadsheet import spreadsheet_safe
from src.appstore.store import Actor, AppStore, utc_now
from src.brand import PRODUCT_NAME, PRODUCT_SLUG

SOURCES = ("nullexpert_users", "access_grants", "csv_import")
STATUSES = ("draft", "in_progress", "completed", "cancelled")
DECISIONS = ("keep", "revoke", "modify")
HINTS = ("active", "offboarding", "terminated", "unknown")
EDITABLE_FIELDS = ("title", "system_name", "reviewer_user_id", "due_on", "notes")
EXPORT_FORMATS = ("csv",)

MAX_ITEMS = 5000
MAX_TITLE = 200
MAX_SYSTEM = 160
MAX_NOTES = 4000
MAX_REASON = 1000
MAX_FIELD = 200
MAX_ACCESS_LEVEL = 300
DEFAULT_SYSTEM = PRODUCT_NAME

# CSV import: the columns, the size limits, and the request body limit (the
# file travels as one JSON string, and escaping can double a quote-heavy file).
CSV_COLUMNS = ("account", "name", "email", "access_level")
CSV_REQUIRED = ("account",)
MAX_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 2 * MAX_BYTES + 64 * 1024
IMPORT_ACTIONS = ("add", "error")
_ECHO = 200

_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SOURCE_LABELS = {
    "nullexpert_users": "%s accounts" % PRODUCT_NAME,
    "access_grants": "Access grants",
    "csv_import": "CSV import",
}
_CLOSED = {
    "completed": "This review is completed and read-only.",
    "cancelled": "This review was cancelled and is read-only.",
}


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _plural(count: int, one: str, many: str) -> str:
    return "%d %s" % (count, one if count == 1 else many)


def _today() -> date:
    return datetime.now(timezone.utc).date()


# ------------------------------------------------------------------- loading


def _review_row(connection, org_id: str, review_id: int, lock: bool = False):
    row = connection.execute(
        "SELECT * FROM access_reviews WHERE id = %s AND org_id = %s" + (" FOR UPDATE" if lock else ""),
        (review_id, org_id),
    ).fetchone()
    if row is None:
        raise NotFoundError("No access review with id %s" % review_id)
    return row


def _names(connection, org_id: str) -> Dict[str, str]:
    return {row["id"]: row["name"] for row in connection.execute(
        "SELECT id, name FROM users WHERE org_id = %s", (org_id,)
    ).fetchall()}


def _actor_email(connection, org_id: str, actor: Actor) -> str:
    if not actor.user_id:
        return ""
    row = connection.execute(
        "SELECT email FROM users WHERE id = %s AND org_id = %s", (actor.user_id, org_id)
    ).fetchone()
    return str(row["email"]).strip().lower() if row else ""


def person_status(employment_status: Optional[str], active: Any) -> str:
    """What Personnel says about an account, as one of `HINTS`.

    Someone who finished offboarding is `terminated`. A person in offboarding
    is `offboarding`. An active or onboarding person with a live account is
    `active`. A candidate or a deactivated account that was never offboarded
    is `unknown`: nothing says they left, and nothing says they are current.
    """
    if employment_status == "offboarded":
        return "terminated"
    if employment_status == "offboarding":
        return "offboarding"
    if employment_status in ("active", "onboarding") and active:
        return "active"
    return "unknown"


def _leaver(hint: str, live: Optional[str]) -> Optional[str]:
    """`terminated` or `offboarding` when either what was captured or what
    Personnel says now says the person left, else None. The worse one wins, so
    a person who started offboarding after the population was built still
    shows."""
    if "terminated" in (hint, live):
        return "terminated"
    if "offboarding" in (hint, live):
        return "offboarding"
    return None


def _item_rows(connection, org_id: str, review_id: int) -> List[Any]:
    return connection.execute(
        "SELECT i.*, u.employment_status AS person_employment_status, u.active AS person_active "
        "FROM access_review_items i LEFT JOIN users u ON u.id = i.subject_user_id AND u.org_id = i.org_id "
        "WHERE i.review_id = %s AND i.org_id = %s ORDER BY lower(i.subject_name), i.id",
        (review_id, org_id),
    ).fetchall()


def _live_status(row) -> Optional[str]:
    if row["subject_user_id"] is None or row["person_employment_status"] is None:
        return None
    return person_status(row["person_employment_status"], row["person_active"])


def _stats(rows: Sequence[Any]) -> Dict[str, Any]:
    """Counts for a campaign, from its items, in one place so the list, the
    detail, and the completion gate cannot disagree."""
    counts = {"pending": 0, "keep": 0, "revoke": 0, "modify": 0}
    awaiting = flagged = leavers = 0
    for row in rows:
        counts[row["decision"]] += 1
        if row["decision"] in ("revoke", "modify") and row["remediation_confirmed_at"] is None:
            awaiting += 1
        if _leaver(row["subject_status_hint"], _live_status(row)):
            leavers += 1
            if row["decision"] == "keep":
                flagged += 1
    total = len(rows)
    decided = total - counts["pending"]
    return {
        "progress": {
            "total": total, "decided": decided, "percent": int(round(decided / total * 100)) if total else 0, **counts,
        },
        "awaiting_remediation": awaiting,
        "flagged_count": flagged,
        "leaver_count": leavers,
    }


def _blockers(stats: Dict[str, Any]) -> List[str]:
    """Why a campaign cannot be completed yet, in the order to work through them."""
    blockers: List[str] = []
    pending = stats["progress"]["pending"]
    if pending:
        blockers.append("%s still undecided" % _plural(pending, "account is", "accounts are"))
    if stats["awaiting_remediation"]:
        blockers.append("%s still need remediation confirmed" % _plural(
            stats["awaiting_remediation"], "revoke or modify decision", "revoke or modify decisions"))
    return blockers


# --------------------------------------------------------------- permissions


def _may_decide(actor: Actor, review) -> bool:
    """The reviewer, or a holder of the approve permission."""
    return (actor.user_id is not None and actor.user_id == review["reviewer_user_id"]) \
        or actor.can("access_reviews:approve")


def _is_subject(item, actor: Actor, actor_email: str) -> bool:
    """The item is about the acting person's own account: the same user id, or
    the same email (case-insensitive) as the account or its owner's address.
    A CSV row may carry no email, so the subject name is also compared with the
    actor's name (casefolded) and the account with the local part of the
    actor's email."""
    if item["subject_user_id"] and item["subject_user_id"] == actor.user_id:
        return True
    account = str(item["account_identifier"]).strip().casefold()
    name = str(actor.name or "").strip().casefold()
    if name and name == str(item["subject_name"]).strip().casefold():
        return True
    if not actor_email:
        return False
    if actor_email in (str(item["subject_email"]).strip().lower(), account):
        return True
    local = actor_email.split("@", 1)[0].casefold()
    return bool(local) and local == account


def _who_can_decide(review, reviewer_name: str, actor: Actor) -> str:
    if review["reviewer_user_id"] != actor.user_id:
        return "The reviewer (%s) or another approver can decide this item." % reviewer_name
    return "Another approver or admin can decide this item."


def _refuse_self(review, reviewer_name: str, actor: Actor, doing: str) -> PermissionError_:
    return PermissionError_(
        "You cannot %s an item about your own account. %s" % (doing, _who_can_decide(review, reviewer_name, actor)),
        detail={"permission": "access_reviews:approve", "reviewer": reviewer_name},
    )


def _require_person(actor: Actor) -> None:
    if not actor.user_id:
        raise PermissionError_("Decisions are recorded against a named person, not the system")


def _state_error(review, doing: str) -> ConflictError:
    status = review["status"]
    return ConflictError(
        _CLOSED.get(status) or "Only a draft review can %s. This one is %s." % (doing, status.replace("_", " ")),
        detail={"status": status},
    )


# -------------------------------------------------------------------- shaping


def _shape_item(row, review, actor: Actor, actor_email: str, names: Dict[str, str], reviewer_name: str) -> Dict[str, Any]:
    live = _live_status(row)
    leaver = _leaver(row["subject_status_hint"], live)
    decision = row["decision"]
    remediation_needed = decision in ("revoke", "modify")
    confirmed = row["remediation_confirmed_at"] is not None
    is_self = _is_subject(row, actor, actor_email)
    status = review["status"]

    if status != "in_progress":
        reason = "Start the review before recording decisions." if status == "draft" else _CLOSED[status]
        decide = _allow(False, reason)
        confirm = _allow(False, reason)
    else:
        if not actor.can("access_reviews:write"):
            decide = confirm = _allow(False, "Your role cannot record access review decisions")
        else:
            if not _may_decide(actor, review):
                decide = _allow(False, "Only the reviewer (%s) or an approver can decide" % reviewer_name)
            elif is_self:
                decide = _allow(False, "Nobody decides on their own access. %s" % _who_can_decide(review, reviewer_name, actor))
            else:
                decide = _allow(True)
            if not remediation_needed:
                confirm = _allow(False, "Only a revoke or modify decision needs remediation")
            elif not _may_decide(actor, review):
                confirm = _allow(False, "Only the reviewer (%s) or an approver can confirm remediation" % reviewer_name)
            elif is_self:
                confirm = _allow(False, "Nobody confirms changes to their own access. Another reviewer can.")
            elif row["decided_by_user_id"] and row["decided_by_user_id"] == actor.user_id:
                confirm = _allow(False, "You made this decision, so someone else confirms the remediation")
            else:
                confirm = _allow(True)

    return {
        "id": row["id"],
        "subject_user_id": row["subject_user_id"],
        "subject_name": row["subject_name"],
        "subject_email": row["subject_email"],
        "account_identifier": row["account_identifier"],
        "access_level": row["access_level"],
        "subject_status_hint": row["subject_status_hint"],
        "person_status": live,
        "leaver_status": leaver,
        "decision": decision,
        "decision_reason": row["decision_reason"],
        "decided_by_user_id": row["decided_by_user_id"],
        "decided_by_name": names.get(row["decided_by_user_id"]) if row["decided_by_user_id"] else None,
        "decided_at": row["decided_at"],
        "remediation_required": remediation_needed,
        "awaiting_remediation": remediation_needed and not confirmed,
        "remediation_confirmed_at": row["remediation_confirmed_at"],
        "remediation_confirmed_by_name": names.get(row["remediation_confirmed_by_user_id"])
        if row["remediation_confirmed_by_user_id"] else None,
        "remediation_note": row["remediation_note"],
        "flagged": leaver is not None and decision == "keep",
        "is_self": is_self,
        "can": {"decide": decide, "confirm_remediation": confirm},
    }


def _shape_review(
    review, rows: Sequence[Any], actor: Actor, names: Dict[str, str], actor_email: str = "", include_items: bool = False,
) -> Dict[str, Any]:
    stats = _stats(rows)
    blockers = _blockers(stats)
    status = review["status"]
    due = review["due_on"]
    today = _today()
    open_state = status in ("draft", "in_progress")
    reviewer_name = names.get(review["reviewer_user_id"], "the reviewer")
    may_write = actor.can("access_reviews:write")
    is_reviewer = _may_decide(actor, review)
    total = stats["progress"]["total"]
    closed = _CLOSED.get(status)
    no_write = "Your role cannot change access reviews"

    def on_draft(ok: bool, why: str = "") -> Dict[str, Any]:
        """An action only a draft offers: edit, build or import the population, start."""
        if status != "draft":
            return _allow(False, closed or "Only a draft can be changed")
        return _allow(False, no_write) if not may_write else _allow(ok, why)

    def under_way(ok: bool, why: str, verb: str) -> Dict[str, Any]:
        """An action only the reviewer or an approver takes once the review has started."""
        if status == "draft":
            return _allow(False, "Start the review before recording decisions.")
        if status != "in_progress":
            return _allow(False, closed or "")
        if not may_write:
            return _allow(False, no_write)
        if not is_reviewer:
            return _allow(False, "Only the reviewer (%s) or an approver can %s" % (reviewer_name, verb))
        return _allow(ok, why)

    source = review["source"]
    cancel = _allow(may_write, no_write) if status == "draft" else under_way(True, "", "cancel a review in progress")
    shaped: Dict[str, Any] = {
        "id": review["id"],
        "title": review["title"],
        "system_name": review["system_name"],
        "source": review["source"],
        "reviewer_user_id": review["reviewer_user_id"],
        "reviewer_name": reviewer_name,
        "due_on": review["due_on"].isoformat(),
        "status": status,
        "started_at": review["started_at"],
        "started_by_name": names.get(review["started_by_user_id"]) if review["started_by_user_id"] else None,
        "completed_at": review["completed_at"],
        "completed_by_name": names.get(review["completed_by_user_id"]) if review["completed_by_user_id"] else None,
        "cancelled_at": review["cancelled_at"],
        "cancelled_by_name": names.get(review["cancelled_by_user_id"]) if review["cancelled_by_user_id"] else None,
        "cancelled_reason": review["cancelled_reason"],
        "notes": review["notes"],
        "origin": review["origin"],
        "created_by_name": names.get(review["created_by_user_id"]) if review["created_by_user_id"] else None,
        "created_at": review["created_at"],
        "updated_at": review["updated_at"],
        **stats,
        "overdue": open_state and due < today,
        "days_until_due": (due - today).days if open_state else None,
        "blockers": blockers if status == "in_progress" else [],
        "can": {
            "edit": on_draft(True),
            "populate": on_draft(source != "csv_import", "This review takes a CSV file. Use Import accounts instead."),
            "import": on_draft(
                source == "csv_import",
                "This review is populated from %s. Use Populate instead." % _SOURCE_LABELS[source].lower()),
            "start": on_draft(total > 0, "Add the accounts to review before starting"),
            "decide": under_way(True, "", "decide"),
            "complete": under_way(not blockers, blockers[0][0].upper() + blockers[0][1:] if blockers else "",
                                  "complete this review"),
            "cancel": cancel,
        },
    }
    if include_items:
        shaped["items"] = [_shape_item(row, review, actor, actor_email, names, reviewer_name) for row in rows]
    return shaped


# ---------------------------------------------------------------------- reads


def list_reviews(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        reviews = connection.execute(
            "SELECT * FROM access_reviews WHERE org_id = %s ORDER BY "
            "CASE status WHEN 'in_progress' THEN 0 WHEN 'draft' THEN 1 WHEN 'completed' THEN 2 ELSE 3 END, "
            "due_on, id DESC",
            (org_id,),
        ).fetchall()
        grouped: Dict[int, List[Any]] = {}
        for row in connection.execute(
            "SELECT i.review_id, i.decision, i.remediation_confirmed_at, i.subject_status_hint, i.subject_user_id, "
            "u.employment_status AS person_employment_status, u.active AS person_active "
            "FROM access_review_items i LEFT JOIN users u ON u.id = i.subject_user_id AND u.org_id = i.org_id "
            "WHERE i.org_id = %s",
            (org_id,),
        ).fetchall():
            grouped.setdefault(row["review_id"], []).append(row)
        names = _names(connection, org_id)
        return [_shape_review(review, grouped.get(review["id"], []), actor, names) for review in reviews]


def get_review(store: AppStore, actor: Actor, org_id: str, review_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        review = _review_row(connection, org_id, review_id)
        names = _names(connection, org_id)
        return _shape_review(
            review, _item_rows(connection, org_id, review_id), actor, names,
            _actor_email(connection, org_id, actor), include_items=True,
        )


def get_summary(store: AppStore, actor: Actor, org_id: str, review_id: int) -> Dict[str, Any]:
    """A campaign without its item list, for a response that only needs the counts."""
    with store.read(org_id=org_id) as connection:
        review = _review_row(connection, org_id, review_id)
        return _shape_review(review, _item_rows(connection, org_id, review_id), actor, _names(connection, org_id))


def get_item(store: AppStore, actor: Actor, org_id: str, review_id: int, item_id: int) -> Dict[str, Any]:
    """One item with its review's summary (no item list), for the response to a
    decision or a remediation confirmation."""
    with store.read(org_id=org_id) as connection:
        review = _review_row(connection, org_id, review_id)
        rows = _item_rows(connection, org_id, review_id)
        found = next((row for row in rows if row["id"] == item_id), None)
        if found is None:
            raise NotFoundError("No item %s in access review %s" % (item_id, review_id))
        names = _names(connection, org_id)
        summary = _shape_review(review, rows, actor, names)
        item = _shape_item(
            found, review, actor, _actor_email(connection, org_id, actor), names,
            names.get(review["reviewer_user_id"], "the reviewer"),
        )
        return {"review": summary, "item": item}


def list_reviewers(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    """Active people who may record decisions, for the reviewer picker. A
    reviewer the role cannot write for could never act on the campaign."""
    with store.read(org_id=org_id) as connection:
        return _eligible_reviewers(connection, org_id)


def _eligible_reviewers(connection, org_id: str) -> List[Dict[str, Any]]:
    cache: Dict[str, bool] = {}
    result: List[Dict[str, Any]] = []
    for row in connection.execute(
        "SELECT id, name, email, role FROM users WHERE org_id = %s AND active = 1 ORDER BY lower(name), id", (org_id,)
    ).fetchall():
        if row["role"] not in cache:
            cache[row["role"]] = "access_reviews:write" in (roles_api.role_permissions(connection, org_id, row["role"]) or ())
        if cache[row["role"]]:
            result.append({
                "user_id": row["id"], "name": row["name"], "email": row["email"],
                "role_name": roles_api.role_name(connection, org_id, row["role"]),
            })
    return result


def grant_systems(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    """Systems that have at least one active access grant, with how many, so a
    campaign can be started from grants that exist."""
    with store.read(org_id=org_id) as connection:
        return _grant_systems(connection, org_id)


def _grant_systems(connection, org_id: str) -> List[Dict[str, Any]]:
    seen: Dict[str, Dict[str, Any]] = {}
    for row in _active_grants(connection, org_id):
        key = str(row["resource"]).strip().lower()
        entry = seen.setdefault(key, {"name": str(row["resource"]).strip(), "grants": 0})
        entry["grants"] += 1
    return sorted(seen.values(), key=lambda entry: entry["name"].lower())


def _active_grants(connection, org_id: str) -> List[Any]:
    rows = connection.execute(
        "SELECT * FROM access_requests WHERE org_id = %s AND status = 'approved' ORDER BY requested_at, id", (org_id,)
    ).fetchall()
    return [row for row in rows if access_api.expiry_state(row)[0] == "approved"]


# ----------------------------------------------------------------- validation


def _text(value: Any, field: str, label: str, limit: int, required: bool = True) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError("%s must be text" % label, detail={"field": field})
    text = value.strip()
    if required and not text:
        raise ValidationError("%s is required" % label, detail={"field": field})
    if len(text) > limit:
        raise ValidationError("%s is longer than %d characters" % (label, limit), detail={"field": field})
    return text


def _parse_due(value: Any, require_future: bool) -> date:
    if not isinstance(value, str) or not _DATE.match(value.strip()):
        raise ValidationError("Due date must be a date like 2026-12-31", detail={"field": "due_on"})
    try:
        parsed = datetime.strptime(value.strip(), "%Y-%m-%d").date()
    except ValueError:
        raise ValidationError("Due date must be a real date like 2026-12-31", detail={"field": "due_on"}) from None
    if require_future and parsed < _today():
        raise ValidationError("Choose a due date that has not passed", detail={"field": "due_on"})
    return parsed


def _check_reviewer(connection, org_id: str, user_id: Any) -> None:
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValidationError("Choose a reviewer", detail={"field": "reviewer_user_id"})
    if user_id.strip() not in {entry["user_id"] for entry in _eligible_reviewers(connection, org_id)}:
        raise ValidationError(
            "The reviewer must be an active person whose role can create and edit access reviews",
            detail={"field": "reviewer_user_id"},
        )


# ------------------------------------------------------------------ mutations


def create_review(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    actor.require("access_reviews:write")
    source = payload.get("source")
    if source not in SOURCES:
        raise ValidationError("Source must be one of %s" % ", ".join(SOURCES), detail={"field": "source"})
    title = _text(payload.get("title"), "title", "Title", MAX_TITLE)
    system = _text(payload.get("system_name"), "system_name", "System", MAX_SYSTEM, required=source != "nullexpert_users")
    if source == "nullexpert_users":
        system = system or DEFAULT_SYSTEM
    notes = _text(payload.get("notes"), "notes", "Notes", MAX_NOTES, required=False)
    due = _parse_due(payload.get("due_on"), require_future=True)
    origin = "sample" if payload.get("origin") == "sample" else "user"
    now = utc_now()

    with store.write(
        actor, "access_review.create", "access_review", "new", org_id=org_id,
        summary="Created access review '%s'" % title[:80],
    ) as connection:
        _check_reviewer(connection, org_id, payload.get("reviewer_user_id"))
        review_id = connection.execute(
            "INSERT INTO access_reviews (org_id, title, system_name, source, reviewer_user_id, due_on, notes, origin, "
            "created_by_user_id, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (org_id, title, system, source, payload["reviewer_user_id"].strip(), due, notes, origin, actor.user_id, now, now),
        ).fetchone()["id"]
    return get_review(store, actor, org_id, review_id)


def update_review(store: AppStore, actor: Actor, org_id: str, review_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    actor.require("access_reviews:write")
    fields = {key: patch[key] for key in EDITABLE_FIELDS if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    with store.write(
        actor, "access_review.update", "access_review", str(review_id), org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": sorted(fields)},
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        if review["status"] != "draft":
            raise _state_error(review, "be edited")
        clean: Dict[str, Any] = {}
        if "title" in fields:
            clean["title"] = _text(fields["title"], "title", "Title", MAX_TITLE)
        if "system_name" in fields:
            clean["system_name"] = _text(fields["system_name"], "system_name", "System", MAX_SYSTEM)
        if "notes" in fields:
            clean["notes"] = _text(fields["notes"], "notes", "Notes", MAX_NOTES, required=False)
        if "due_on" in fields:
            parsed = _parse_due(fields["due_on"], require_future=False)
            if parsed != review["due_on"] and parsed < _today():
                raise ValidationError("Choose a due date that has not passed", detail={"field": "due_on"})
            clean["due_on"] = parsed
        if "reviewer_user_id" in fields:
            _check_reviewer(connection, org_id, fields["reviewer_user_id"])
            clean["reviewer_user_id"] = fields["reviewer_user_id"].strip()
        clean["updated_at"] = utc_now()
        connection.execute(
            "UPDATE access_reviews SET %s WHERE id = %%s AND org_id = %%s" % ", ".join("%s = %%s" % key for key in clean),
            list(clean.values()) + [review_id, org_id],
        )
    return get_review(store, actor, org_id, review_id)


def _replace_items(connection, org_id: str, review_id: int, items: Sequence[Dict[str, Any]]) -> None:
    """The draft's population is whatever the latest build or import found."""
    connection.execute("DELETE FROM access_review_items WHERE review_id = %s AND org_id = %s", (review_id, org_id))
    now = utc_now()
    try:
        with connection.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO access_review_items (org_id, review_id, subject_user_id, subject_name, subject_email, "
                "account_identifier, access_level, subject_status_hint, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                [
                    (org_id, review_id, item["subject_user_id"], item["subject_name"], item["subject_email"],
                     item["account_identifier"], item["access_level"], item["subject_status_hint"], now)
                    for item in items
                ],
            )
    except psycopg.errors.UniqueViolation:
        # The database folds case with its own lower(); a backstop for any pair of accounts it treats as one.
        raise ValidationError("Two accounts in this list are the same account once case is ignored. Nothing was saved.")
    connection.execute(
        "UPDATE access_reviews SET updated_at = %s WHERE id = %s AND org_id = %s", (now, review_id, org_id)
    )


def _sign_in_method(has_password: bool, has_sso: bool) -> str:
    if has_password and has_sso:
        return "password and SSO"
    return "password" if has_password else "SSO" if has_sso else "no sign-in method"


def _users_population(connection, org_id: str) -> List[Dict[str, Any]]:
    """Every NullExpert account, active or not, with its role and how it signs in."""
    roles: Dict[str, str] = {}
    items: List[Dict[str, Any]] = []
    for row in connection.execute(
        "SELECT id, name, email, role, active, employment_status, password_hash IS NOT NULL AS has_password, "
        "sso_provider IS NOT NULL AS has_sso FROM users WHERE org_id = %s ORDER BY lower(name), id",
        (org_id,),
    ).fetchall():
        if row["role"] not in roles:
            roles[row["role"]] = roles_api.role_name(connection, org_id, row["role"])
        method = _sign_in_method(row["has_password"], row["has_sso"])
        level = "%s, signs in with %s" % (roles[row["role"]], method) if method != "no sign-in method" \
            else "%s, %s" % (roles[row["role"]], method)
        if not row["active"]:
            level += ", account inactive"
        items.append({
            "subject_user_id": row["id"], "subject_name": row["name"], "subject_email": row["email"],
            "account_identifier": row["email"], "access_level": level[:MAX_ACCESS_LEVEL],
            "subject_status_hint": person_status(row["employment_status"], row["active"]),
        })
    return items


def _user_index(connection, org_id: str) -> Dict[str, Any]:
    return {str(row["email"]).strip().lower(): row for row in connection.execute(
        "SELECT id, name, email, employment_status, active FROM users WHERE org_id = %s", (org_id,)
    ).fetchall()}


def _grants_population(connection, org_id: str, system_name: str) -> List[Dict[str, Any]]:
    """The active grants whose resource is this system (case-insensitive), one
    account per requester email, with the grants' scopes merged."""
    wanted = system_name.strip().lower()
    index = _user_index(connection, org_id)
    merged: Dict[str, Dict[str, Any]] = {}
    for row in _active_grants(connection, org_id):
        if str(row["resource"]).strip().lower() != wanted:
            continue
        email = str(row["email"]).strip().lower()
        account = email or str(row["requester_name"]).strip().lower()
        try:
            scope = [str(entry) for entry in json.loads(row["scope"]) if str(entry).strip()]
        except (TypeError, ValueError):
            scope = []
        entry = merged.get(account)
        if entry is None:
            person = index.get(email)
            entry = merged[account] = {
                "subject_user_id": person["id"] if person else None,
                "subject_name": str(row["requester_name"]).strip() or account,
                "subject_email": email,
                "account_identifier": account,
                "scopes": [],
                "expires": [],
                "subject_status_hint": person_status(person["employment_status"], person["active"]) if person else "unknown",
            }
        entry["scopes"].extend(item for item in scope if item not in entry["scopes"])
        if row["expires_at"]:
            entry["expires"].append(str(row["expires_at"])[:10])
    items = []
    for entry in merged.values():
        level = ", ".join(entry["scopes"]) or "Access granted"
        if entry["expires"]:
            level += " (expires %s)" % min(entry["expires"])
        items.append({**{key: value for key, value in entry.items() if key not in ("scopes", "expires")},
                      "access_level": level[:MAX_ACCESS_LEVEL]})
    return sorted(items, key=lambda entry: entry["subject_name"].lower())


def populate(store: AppStore, actor: Actor, org_id: str, review_id: int) -> Dict[str, Any]:
    """Builds the draft's population from NullExpert's own data: its accounts,
    or the active grants for the campaign's system. A draft can be populated
    again; the new result replaces the old one."""
    actor.require("access_reviews:write")
    outcome: Dict[str, Any] = {}
    with store.write(
        actor, "access_review.populate", "access_review", str(review_id), org_id=org_id,
        summary="Populated the review", detail=outcome,
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        if review["status"] != "draft":
            raise _state_error(review, "be populated")
        if review["source"] == "csv_import":
            raise ConflictError("This review takes a CSV file. Use Import accounts instead.",
                                detail={"source": review["source"]})
        if review["source"] == "nullexpert_users":
            items = _users_population(connection, org_id)
        else:
            items = _grants_population(connection, org_id, review["system_name"])
            if not items:
                raise ValidationError(
                    "No active access grants for '%s'. Grants are matched by their resource name, ignoring case." %
                    review["system_name"], detail={"field": "system_name"},
                )
        if len(items) > MAX_ITEMS:
            raise ValidationError(
                "This population has more than %d accounts. Split the system into smaller reviews." % MAX_ITEMS,
                detail={"max_items": MAX_ITEMS},
            )
        _replace_items(connection, org_id, review_id, items)
        leavers = sum(1 for item in items if item["subject_status_hint"] in ("offboarding", "terminated"))
        outcome.update({"source": review["source"], "accounts": len(items), "leavers": leavers})
    return get_review(store, actor, org_id, review_id)


# ----------------------------------------------------------------- CSV import


def _clip(value: str, limit: int = 80) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _header_key(cell: str) -> str:
    """Case-insensitive, trimmed; "Access Level" and "access-level" read as
    `access_level`, since admin consoles title-case their exports."""
    return re.sub(r"[\s-]+", "_", cell.strip().lower())


class _File:
    def __init__(self, width: int, index: Dict[str, int], ignored: List[str],
                 records: List[Tuple[int, List[str]]], blank: int) -> None:
        self.width = width
        self.index = index
        self.ignored = ignored
        self.records = records
        self.blank = blank

    def value(self, cells: Sequence[str], column: str) -> str:
        position = self.index.get(column)
        return cells[position].strip() if position is not None and position < len(cells) else ""


def _read_csv(text: Any) -> _File:
    if not isinstance(text, str):
        raise ValidationError("'csv' must be the text of the file", detail={"field": "csv"})
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValidationError("The file is not readable text. Save it as CSV (UTF-8) and try again.",
                              detail={"field": "csv"}) from None
    if size > MAX_BYTES:
        raise ValidationError("The file is larger than 1 MB. Split it into smaller files.",
                              detail={"field": "csv", "max_bytes": MAX_BYTES})
    if "\x00" in text:
        raise ValidationError("The file is not a CSV: it contains binary data.", detail={"field": "csv"})
    if text.startswith("﻿"):
        text = text[1:]  # the byte order mark a spreadsheet writes first

    header: Optional[List[str]] = None
    header_row = 0
    records: List[Tuple[int, List[str]]] = []
    blank = 0
    try:
        for number, cells in enumerate(csv.reader(io.StringIO(text, newline="")), start=1):
            if not any(cell.strip() for cell in cells):
                if header is not None:
                    blank += 1
                continue
            if header is None:
                header, header_row = cells, number
                continue
            records.append((number, cells))
            if len(records) > MAX_ITEMS:
                raise ValidationError(
                    "The file has more than %d accounts. Split the system into smaller reviews." % MAX_ITEMS,
                    detail={"field": "csv", "max_rows": MAX_ITEMS},
                )
    except csv.Error as exc:
        raise ValidationError("The file is not a readable CSV: %s" % exc, detail={"field": "csv"}) from None
    if header is None:
        raise ValidationError("The file is empty. Download the template to see the expected columns.",
                              detail={"field": "csv"})

    index: Dict[str, int] = {}
    ignored: List[str] = []
    for position, cell in enumerate(header):
        label = cell.strip()
        if not label:
            continue
        key = _header_key(label)
        if key in CSV_COLUMNS:
            if key in index:
                raise ValidationError("The column '%s' appears more than once in the header." % key,
                                      detail={"field": "csv", "column": key})
            index[key] = position
        elif len(ignored) < 50:
            ignored.append(_clip(label, 60))
    if "account" not in index:
        raise ValidationError(
            "The header row (row %d) needs an account column. Download the template to see the expected columns."
            % header_row, detail={"field": "csv", "missing": ["account"]},
        )
    if not records:
        raise ValidationError("The file has a header row but no accounts in it.", detail={"field": "csv"})
    return _File(len(header), index, ignored, records, blank)


def _db_lower(connection, values: Sequence[str]) -> Dict[str, str]:
    """Each value folded the way the database's unique index folds it, so the
    duplicate check agrees with the index (Python's lower() differs on some
    characters)."""
    distinct = sorted(set(values))
    if not distinct:
        return {}
    rows = connection.execute(
        "SELECT v, lower(v) AS folded FROM unnest(%s::text[]) AS t(v)", (distinct,)
    ).fetchall()
    return {row["v"]: row["folded"] for row in rows}


def _plan_import(connection, org_id: str, parsed: _File) -> List[Dict[str, Any]]:
    """One result per data row: `add` with the item to store, or `error` with
    why. Reads only. Rows that name someone in Personnel (by email, or an
    account that is an email) carry that person's id and status."""
    index = _user_index(connection, org_id)
    first_row: Dict[str, int] = {}
    folded = _db_lower(connection, [parsed.value(cells, "account") for _, cells in parsed.records])
    for number, cells in parsed.records:
        account = folded.get(parsed.value(cells, "account"), "")
        if account and account not in first_row:
            first_row[account] = number

    results: List[Dict[str, Any]] = []
    for number, cells in parsed.records:
        account = parsed.value(cells, "account")
        name = parsed.value(cells, "name")
        email = parsed.value(cells, "email").lower()
        level = parsed.value(cells, "access_level")
        result: Dict[str, Any] = {
            "row": number, "account": account[:_ECHO], "name": name[:_ECHO], "email": email[:_ECHO],
            "access_level": level[:_ECHO], "action": "error", "status_hint": "unknown", "matched": False,
            "messages": [],
        }
        errors: List[str] = result["messages"]
        results.append(result)

        if any(cell.strip() for cell in cells[parsed.width:]):
            errors.append("This row has more cells than the header. Put quotes around any value that contains a comma.")
        if not account:
            errors.append("Every row needs an account")
        elif len(account) > MAX_FIELD:
            errors.append("The account is longer than %d characters" % MAX_FIELD)
        elif first_row.get(folded.get(account, ""), number) < number:
            errors.append("Row %d already has this account" % first_row[folded[account]])
        if len(name) > MAX_FIELD:
            errors.append("The name is longer than %d characters" % MAX_FIELD)
        if email and (len(email) > MAX_FIELD or "@" not in email or re.search(r"\s", email)):
            errors.append("The email '%s' is not a usable address" % _clip(email, 40))
        if len(level) > MAX_ACCESS_LEVEL:
            errors.append("The access level is longer than %d characters" % MAX_ACCESS_LEVEL)
        if errors:
            continue

        person = index.get(email) or index.get(account.lower())
        hint = person_status(person["employment_status"], person["active"]) if person else "unknown"
        result["action"] = "add"
        result["matched"] = person is not None
        result["status_hint"] = hint
        result["_item"] = {
            "subject_user_id": person["id"] if person else None,
            "subject_name": name or (person["name"] if person else "") or email or account,
            "subject_email": email or (str(person["email"]).lower() if person else ""),
            "account_identifier": account,
            "access_level": level,
            "subject_status_hint": hint,
        }
    return results


def _import_totals(results: Sequence[Dict[str, Any]], blank: int) -> Dict[str, int]:
    added = [result for result in results if result["action"] == "add"]
    return {
        "rows": len(results),
        "add": len(added),
        "error": len(results) - len(added),
        "blank": blank,
        "matched": sum(1 for result in added if result["matched"]),
        "unmatched": sum(1 for result in added if not result["matched"]),
        "leavers": sum(1 for result in added if result["status_hint"] in ("offboarding", "terminated")),
    }


def _import_response(results: Sequence[Dict[str, Any]], parsed: _File, dry_run: bool, applied: bool) -> Dict[str, Any]:
    return {
        "dry_run": dry_run,
        "applied": applied,
        "columns": [column for column in CSV_COLUMNS if column in parsed.index],
        "ignored_columns": parsed.ignored,
        "results": [{key: value for key, value in result.items() if key != "_item"} for result in results],
        "totals": _import_totals(results, parsed.blank),
    }


def _import_target(review) -> None:
    if review["status"] != "draft":
        raise _state_error(review, "take an import")
    if review["source"] != "csv_import":
        raise ConflictError(
            "This review is populated from %s. Use Populate instead." % _SOURCE_LABELS[review["source"]].lower(),
            detail={"source": review["source"]},
        )


def import_items(
    store: AppStore, actor: Actor, org_id: str, review_id: int, text: Any, dry_run: bool = True,
) -> Dict[str, Any]:
    """Previews (`dry_run`) or applies a CSV of accounts. A preview only reads.
    A commit plans every row again inside one transaction and applies all of
    them or none: one row with an error refuses the whole file, and a file
    replaces whatever the draft held. The audit event carries counts only."""
    actor.require("access_reviews:write")
    parsed = _read_csv(text)
    if dry_run:
        with store.read(org_id=org_id) as connection:
            _import_target(_review_row(connection, org_id, review_id))
            results = _plan_import(connection, org_id, parsed)
        return _import_response(results, parsed, True, applied=False)

    outcome: Dict[str, Any] = {}
    with store.write(
        actor, "access_review.import", "access_review", str(review_id), org_id=org_id,
        summary="Imported accounts from a CSV file", detail=outcome,
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        _import_target(review)
        results = _plan_import(connection, org_id, parsed)
        totals = _import_totals(results, parsed.blank)
        if totals["error"]:
            raise ValidationError(
                "%s an error. Nothing was imported." % _plural(totals["error"], "row has", "rows have"),
                detail={"import": _import_response(results, parsed, False, applied=False)},
            )
        _replace_items(connection, org_id, review_id, [result["_item"] for result in results])
        outcome.update({
            "rows": totals["rows"], "accounts": totals["add"], "matched": totals["matched"],
            "leavers": totals["leavers"], "blank_rows": totals["blank"],
        })
    return _import_response(results, parsed, False, applied=True)


# -------------------------------------------------------------- the lifecycle


def start_review(store: AppStore, actor: Actor, org_id: str, review_id: int) -> Dict[str, Any]:
    """Freezes the population and opens the campaign for decisions."""
    actor.require("access_reviews:write")
    with store.write(
        actor, "access_review.start", "access_review", str(review_id), org_id=org_id, summary="Started the review",
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        if review["status"] != "draft":
            raise _state_error(review, "be started")
        count = connection.execute(
            "SELECT COUNT(*) AS n FROM access_review_items WHERE review_id = %s AND org_id = %s", (review_id, org_id)
        ).fetchone()["n"]
        if count == 0:
            raise ConflictError("Add the accounts to review before starting. A review with no accounts proves nothing.")
        _check_reviewer(connection, org_id, review["reviewer_user_id"])
        now = utc_now()
        connection.execute(
            "UPDATE access_reviews SET status = 'in_progress', started_at = %s, started_by_user_id = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, now, review_id, org_id),
        )
    return get_review(store, actor, org_id, review_id)


def _require_in_progress(review, doing: str) -> None:
    if review["status"] == "draft":
        raise ConflictError("Start the review before %s." % doing, detail={"status": "draft"})
    if review["status"] != "in_progress":
        raise _state_error(review, doing)


def _item_row(connection, org_id: str, review_id: int, item_id: int):
    row = connection.execute(
        "SELECT * FROM access_review_items WHERE id = %s AND review_id = %s AND org_id = %s FOR UPDATE",
        (item_id, review_id, org_id),
    ).fetchone()
    if row is None:
        raise NotFoundError("No item %s in access review %s" % (item_id, review_id))
    return row


def decide(
    store: AppStore, actor: Actor, org_id: str, review_id: int, item_id: int, decision: Any, reason: Any = "",
) -> Dict[str, Any]:
    """Records keep, revoke, or modify for one account. A decision can change
    until the review completes; changing it clears any remediation confirmed
    for the old one."""
    actor.require("access_reviews:write")
    if decision not in DECISIONS:
        raise ValidationError("Decision must be one of %s" % ", ".join(DECISIONS), detail={"field": "decision"})
    text = _text(reason, "reason", "Reason", MAX_REASON, required=decision in ("revoke", "modify"))
    if decision in ("revoke", "modify") and not text:
        raise ValidationError("Record why access is being %s" % ("revoked" if decision == "revoke" else "changed"),
                              detail={"field": "reason"})
    _require_person(actor)
    with store.write(
        actor, "access_review.decide", "access_review", str(review_id), org_id=org_id,
        summary="Decided %s on item %d" % (decision, item_id),
        detail={"item_id": item_id, "decision": decision, "reason": text[:300]},
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        names = _names(connection, org_id)
        reviewer_name = names.get(review["reviewer_user_id"], "the reviewer")
        if not _may_decide(actor, review):
            raise PermissionError_(
                "Only the reviewer (%s) or someone who can approve access reviews can decide. Role '%s' cannot." %
                (reviewer_name, actor.role), detail={"permission": "access_reviews:approve", "reviewer": reviewer_name},
            )
        _require_in_progress(review, "recording decisions")
        item = _item_row(connection, org_id, review_id, item_id)
        if _is_subject(item, actor, _actor_email(connection, org_id, actor)):
            raise _refuse_self(review, reviewer_name, actor, "decide")
        now = utc_now()
        # A new decision or a new reason is a new judgement, so an earlier confirmation no longer applies.
        changed = item["decision"] != decision or (item["decision_reason"] or "") != text
        connection.execute(
            "UPDATE access_review_items SET decision = %s, decision_reason = %s, decided_by_user_id = %s, "
            "decided_at = %s" + (
                ", remediation_confirmed_at = NULL, remediation_confirmed_by_user_id = NULL, remediation_note = ''"
                if changed else ""
            ) + " WHERE id = %s AND org_id = %s",
            (decision, text, actor.user_id, now, item_id, org_id),
        )
        connection.execute("UPDATE access_reviews SET updated_at = %s WHERE id = %s AND org_id = %s", (now, review_id, org_id))
    return get_item(store, actor, org_id, review_id, item_id)


def confirm_remediation(
    store: AppStore, actor: Actor, org_id: str, review_id: int, item_id: int, note: Any,
) -> Dict[str, Any]:
    """Confirms a revoke or modify was carried out in the system. Needs a note
    saying what was done (a ticket, a console change). Confirming again before
    the review completes replaces the earlier confirmation."""
    actor.require("access_reviews:write")
    text = _text(note, "note", "Remediation note", MAX_REASON)
    _require_person(actor)
    with store.write(
        actor, "access_review.remediate", "access_review", str(review_id), org_id=org_id,
        summary="Confirmed remediation on item %d" % item_id, detail={"item_id": item_id, "note": text[:300]},
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        _require_in_progress(review, "confirming remediation")
        item = _item_row(connection, org_id, review_id, item_id)
        if item["decision"] not in ("revoke", "modify"):
            raise ConflictError("Only a revoke or modify decision needs remediation.",
                                detail={"decision": item["decision"]})
        names = _names(connection, org_id)
        reviewer_name = names.get(review["reviewer_user_id"], "the reviewer")
        if not _may_decide(actor, review):
            raise PermissionError_(
                "Only the reviewer (%s) or someone who can approve access reviews can confirm remediation. Role '%s' cannot." %
                (reviewer_name, actor.role), detail={"permission": "access_reviews:approve", "reviewer": reviewer_name},
            )
        if _is_subject(item, actor, _actor_email(connection, org_id, actor)):
            raise PermissionError_(
                "You cannot confirm a change to your own account. Another reviewer can confirm it.",
                detail={"permission": "access_reviews:write", "reviewer": names.get(review["reviewer_user_id"], "")},
            )
        if item["decided_by_user_id"] and item["decided_by_user_id"] == actor.user_id:
            raise PermissionError_(
                "You made this decision, so someone else must confirm the remediation. %s" % _who_can_decide(review, reviewer_name, actor),
                detail={"permission": "access_reviews:approve", "reviewer": reviewer_name},
            )
        now = utc_now()
        connection.execute(
            "UPDATE access_review_items SET remediation_confirmed_at = %s, remediation_confirmed_by_user_id = %s, "
            "remediation_note = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, text, item_id, org_id),
        )
        connection.execute("UPDATE access_reviews SET updated_at = %s WHERE id = %s AND org_id = %s", (now, review_id, org_id))
    return get_item(store, actor, org_id, review_id, item_id)


def complete_review(store: AppStore, actor: Actor, org_id: str, review_id: int) -> Dict[str, Any]:
    """Completes the review once every account is decided and every revoke or
    modify is remediated. From then on it is read-only."""
    actor.require("access_reviews:write")
    _require_person(actor)
    with store.write(
        actor, "access_review.complete", "access_review", str(review_id), org_id=org_id,
        summary="Completed the review",
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        names = _names(connection, org_id)
        reviewer_name = names.get(review["reviewer_user_id"], "the reviewer")
        if not _may_decide(actor, review):
            raise PermissionError_(
                "Only the reviewer (%s) or someone who can approve access reviews can complete this review." % reviewer_name,
                detail={"permission": "access_reviews:approve", "reviewer": reviewer_name},
            )
        _require_in_progress(review, "completing it")
        rows = _item_rows(connection, org_id, review_id)
        stats = _stats(rows)
        blockers = _blockers(stats)
        if blockers:
            raise ConflictError(
                "The review cannot be completed yet: %s." % "; ".join(blockers),
                detail={"pending": stats["progress"]["pending"], "awaiting_remediation": stats["awaiting_remediation"]},
            )
        now = utc_now()
        connection.execute(
            "UPDATE access_reviews SET status = 'completed', completed_at = %s, completed_by_user_id = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, now, review_id, org_id),
        )
    return get_review(store, actor, org_id, review_id)


def cancel_review(store: AppStore, actor: Actor, org_id: str, review_id: int, reason: Any) -> Dict[str, Any]:
    """Cancels a draft, or a review in progress. A reason is required, and a
    review already under way can be cancelled only by its reviewer or an
    approver, so the person authoring it cannot quietly discard decisions."""
    actor.require("access_reviews:write")
    text = _text(reason, "reason", "Reason", MAX_REASON)
    with store.write(
        actor, "access_review.cancel", "access_review", str(review_id), org_id=org_id,
        summary="Cancelled the review", detail={"reason": text[:300]},
    ) as connection:
        review = _review_row(connection, org_id, review_id, lock=True)
        if review["status"] not in ("draft", "in_progress"):
            raise _state_error(review, "be cancelled")
        if review["status"] == "in_progress" and not _may_decide(actor, review):
            reviewer_name = _names(connection, org_id).get(review["reviewer_user_id"], "the reviewer")
            raise PermissionError_(
                "Only the reviewer (%s) or someone who can approve access reviews can cancel a review in progress."
                % reviewer_name, detail={"permission": "access_reviews:approve", "reviewer": reviewer_name},
            )
        now = utc_now()
        connection.execute(
            "UPDATE access_reviews SET status = 'cancelled', cancelled_at = %s, cancelled_by_user_id = %s, "
            "cancelled_reason = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, text, now, review_id, org_id),
        )
    return get_review(store, actor, org_id, review_id)


# --------------------------------------------------------------------- export

EXPORT_COLUMNS: Tuple[Tuple[str, Any], ...] = (
    ("review_id", lambda ctx, item: ctx["review"]["id"]),
    ("review_title", lambda ctx, item: ctx["review"]["title"]),
    ("system", lambda ctx, item: ctx["review"]["system_name"]),
    ("population_source", lambda ctx, item: _SOURCE_LABELS[ctx["review"]["source"]]),
    ("reviewer", lambda ctx, item: ctx["review"]["reviewer_name"]),
    ("review_status", lambda ctx, item: ctx["review"]["status"]),
    ("due_on", lambda ctx, item: ctx["review"]["due_on"]),
    ("completed_at", lambda ctx, item: ctx["review"]["completed_at"]),
    ("account", lambda ctx, item: item["account_identifier"]),
    ("name", lambda ctx, item: item["subject_name"]),
    ("email", lambda ctx, item: item["subject_email"]),
    ("access_level", lambda ctx, item: item["access_level"]),
    ("status_when_captured", lambda ctx, item: item["subject_status_hint"]),
    ("status_now", lambda ctx, item: item["person_status"] or "not in personnel"),
    ("decision", lambda ctx, item: item["decision"]),
    ("reason", lambda ctx, item: item["decision_reason"]),
    ("decided_by", lambda ctx, item: item["decided_by_name"]),
    ("decided_at", lambda ctx, item: item["decided_at"]),
    ("remediation_confirmed_at", lambda ctx, item: item["remediation_confirmed_at"]),
    ("remediation_confirmed_by", lambda ctx, item: item["remediation_confirmed_by_name"]),
    ("remediation_note", lambda ctx, item: item["remediation_note"]),
    ("finding", lambda ctx, item: "Marked keep for someone who has left (%s)" % item["leaver_status"]
     if item["flagged"] else ""),
)


def export_review(store: AppStore, actor: Actor, org_id: str, review_id: int, fmt: str = "csv") -> Dict[str, Any]:
    """The review's items, decisions, reasons, deciders, and remediation as a
    spreadsheet-safe CSV, built from live records, as audit evidence."""
    actor.require("access_reviews:read")
    if fmt not in EXPORT_FORMATS:
        raise ValidationError("Format must be csv", detail={"field": "format"})
    review = get_review(store, actor, org_id, review_id)
    context = {"review": review}
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([name for name, _getter in EXPORT_COLUMNS])
    for item in review["items"]:
        writer.writerow([spreadsheet_safe(getter(context, item)) for _name, getter in EXPORT_COLUMNS])
    now = utc_now()
    if review["origin"] == "sample":
        note = "Sample review. Demonstration data, not audit evidence."
    elif review["status"] != "completed":
        note = "This review is %s. Decisions can still change." % review["status"].replace("_", " ")
    else:
        note = "Generated from live review records. The review is completed and read-only."
    return {
        "content": buffer.getvalue(),
        "format": fmt,
        "filename": "%s-access-review-%s-%s.%s" % (PRODUCT_SLUG, review["id"], now[:10], fmt),
        "meta": {
            "review_id": review["id"], "title": review["title"], "system_name": review["system_name"],
            "status": review["status"], "generated_at": now, "generated_by": actor.name,
            "row_count": len(review["items"]), "origin": review["origin"], "note": note,
        },
    }
