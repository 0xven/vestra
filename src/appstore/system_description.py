"""System description for a SOC 2 report (AICPA DC 200, DC1 to DC9) and the registers behind it.

A system description is management's account of the system, and the auditor
evaluates it against the nine description criteria. This module holds:

    - the nine sections, each with text and a review state
    - the complementary user entity controls (CUECs) the customer is expected to
      operate, behind DC6
    - the subservice organizations the system relies on, with the method used
      (carve-out or inclusive) and the complementary subservice organization
      controls (CSOCs) the design assumes, behind DC7
    - the significant changes log, behind DC9

A section moves through

    draft -> in_review -> approved

Editing a section in any state returns it to draft, because the approval was
for the text that was reviewed. So does a change to the register behind it
(a CUEC for DC6, a subservice organization or CSOC for DC7, a change for DC9).
Approving needs `soc2:approve`, and the approver may not be the last person who
edited the section (segregation of duties). Every rule is enforced here, not in
the UI, and every mutation runs inside `AppStore.write()`, so it cannot succeed
without an audit event.

Derived on read, never stored:
    - DC5: how many SOC 2 criteria the workspace models and how many are
      excluded, from the controls register
    - DC7: each subservice organization's vendor name and status, and the state
      of its latest SOC 2 or ISO 27001 report (`current`, `expiring` within 60
      days, `expired`, or `none`), from the vendors register and the vendor
      files register (`vendor_files.py`), so a carve-out that relies on a lapsed
      report shows it
    - DC8: the SOC 2 criteria whose control is marked not applicable, with the
      control's exception note as the reason
DC4 is the manual narrative plus an optional list the incident register supplies through
`significant_incidents`; DC8 also takes `out_of_scope_categories` from the SOC 2 program.
"""

import re
import uuid
from datetime import date, datetime, timezone
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.brand import PRODUCT_NAME

import psycopg

from src.appstore import vendor_files
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from src.catalog import load_catalogs

# The nine description criteria of DC 200, in order. The titles are short
# original labels, not the standard's wording.
SECTIONS: Tuple[Tuple[str, str], ...] = (
    ("DC1", "Types of services provided"),
    ("DC2", "Principal service commitments and system requirements"),
    ("DC3", "System components and boundaries"),
    ("DC4", "Incidents that caused a significant failure to meet commitments"),
    ("DC5", "Applicable trust services criteria and related controls"),
    ("DC6", "Complementary user entity controls"),
    ("DC7", "Subservice organizations and complementary subservice organization controls"),
    ("DC8", "Criteria that are not relevant to the system"),
    ("DC9", "Significant changes to the system and controls during the period"),
)
SECTION_TITLES: Dict[str, str] = dict(SECTIONS)
STATUSES = ("draft", "in_review", "approved")
METHODS = ("carve_out", "inclusive")
METHOD_LABELS = {"carve_out": "Carve-out", "inclusive": "Inclusive"}
REPORT_STATES = ("current", "expiring", "expired", "none")

# The section each register feeds. A change to a register is a change to the
# section's content, so it returns that section to draft.
CUEC_SECTION, SUBSERVICE_SECTION, CHANGE_SECTION = "DC6", "DC7", "DC9"

MAX_CONTENT = 20000
MAX_TEXT = 2000
MAX_TITLE = 200
MAX_CHANGE_TEXT = 4000
MAX_CSOCS = 100
MAX_DC4_INCIDENTS = 200
MAX_DC4_TITLE = 300
MAX_DC4_SUMMARY = 2000
MAX_DC8_TITLE = 400
MAX_DC8_REASON = 1000

SEGREGATION_REASON = (
    "You edited this section since it was last approved. Segregation of duties requires a different approver."
)
# Appends the actor (one %s) to the section's editors since its last approval, once.
_ADD_EDITOR = (
    "(CASE WHEN %s::text = ANY(editors_since_approval) THEN editors_since_approval "
    "ELSE array_append(editors_since_approval, %s::text) END)"
)
_CODE = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,39}")
_AUTO_CODE = re.compile(r"CUEC-(\d+)")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


def _require(actor: Actor, permission: str, what: str, hint: str = "") -> None:
    if not actor.can(permission):
        raise PermissionError_(
            "Role '%s' cannot %s%s" % (actor.role, what, hint), detail={"permission": permission},
        )


# ------------------------------------------------------------ criteria


@lru_cache(maxsize=1)
def _soc2_criteria() -> Tuple[Tuple[str, str], ...]:
    """(criterion id, short summary) in catalog order, from the SOC 2 catalog."""
    catalog = load_catalogs().get("soc2")
    if catalog is None:
        return ()
    return tuple(
        (str(control["control_id"]), str(control.get("summary", "")))
        for family in catalog["requirement_families"]
        for control in family.get("controls", [])
    )


_PREFIX_CATEGORIES = (
    ("CC", "security"), ("PI", "processing_integrity"), ("A", "availability"), ("C", "confidentiality"), ("P", "privacy"),
)


def _category_of(criterion: str) -> str:
    """The trust services category id of a criterion: the catalog's `category` when it
    has one, else from the criterion id's prefix (CC, A, C, PI, P)."""
    for family_control in _catalog_categories().items():
        if family_control[0] == criterion and family_control[1]:
            return family_control[1]
    for prefix, category in _PREFIX_CATEGORIES:
        rest = criterion[len(prefix):]
        if criterion.startswith(prefix) and rest[:1].isdigit():
            return category
    return ""


@lru_cache(maxsize=1)
def _catalog_categories() -> Dict[str, str]:
    catalog = load_catalogs().get("soc2")
    if catalog is None:
        return {}
    return {
        str(control["control_id"]): str(control.get("category") or "")
        for family in catalog["requirement_families"]
        for control in family.get("controls", [])
    }


def criteria_options() -> List[Dict[str, str]]:
    """The SOC 2 criteria a record can be linked to, for a picker."""
    return [{"id": criterion, "title": title} for criterion, title in _soc2_criteria()]


def _criteria_order() -> Dict[str, int]:
    return {criterion: index for index, (criterion, _title) in enumerate(_soc2_criteria())}


def _clean_criteria(raw: Any, field: str = "criteria") -> List[str]:
    """Criterion ids, checked against the SOC 2 catalog, without repeats, in catalog order."""
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValidationError("'%s' must be a list of SOC 2 criterion ids" % field, detail={"field": field})
    order = _criteria_order()
    found: List[str] = []
    unknown: List[str] = []
    for item in raw:
        criterion = item.strip().upper()
        if not criterion:
            continue
        if criterion not in order:
            if criterion not in unknown:
                unknown.append(criterion)
        elif criterion not in found:
            found.append(criterion)
    if unknown:
        raise ValidationError(
            "Not a SOC 2 criterion: %s" % ", ".join(unknown[:8]), detail={"field": field, "unknown": unknown[:20]},
        )
    return sorted(found, key=lambda criterion: order[criterion])


# ----------------------------------------------------------- validation


def _text(raw: Any, field: str, label: str, limit: int, required: bool = False) -> str:
    if raw is not None and not isinstance(raw, str):
        raise ValidationError("%s must be text" % label, detail={"field": field})
    text = (raw or "").strip()
    if required and not text:
        raise ValidationError("%s is required" % label, detail={"field": field})
    if len(text) > limit:
        raise ValidationError("%s must be %d characters or fewer" % (label, limit), detail={"field": field})
    return text


def _section_id(raw: Any) -> str:
    section_id = str(raw or "").strip().upper()
    if section_id not in SECTION_TITLES:
        raise NotFoundError("No description section '%s'. The sections are DC1 to DC9." % str(raw)[:20])
    return section_id


def _uuid(raw: Any, label: str) -> str:
    try:
        return str(uuid.UUID(str(raw)))
    except ValueError:
        raise NotFoundError("No %s with id '%s'" % (label, str(raw)[:60]))


def _parse_date(raw: Any, field: str, label: str) -> date:
    text = raw.strip() if isinstance(raw, str) else ""
    if not _DATE.fullmatch(text):
        raise ValidationError("%s must be a date such as 2026-03-31" % label, detail={"field": field})
    try:
        value = date.fromisoformat(text)
    except ValueError:
        raise ValidationError("%s is not a real date" % label, detail={"field": field})
    if not date(2000, 1, 1) <= value <= date(2099, 12, 31):
        raise ValidationError("%s must fall between 2000 and 2099" % label, detail={"field": field})
    return value


def _names(connection, org_id: str) -> Dict[str, str]:
    return {
        row["id"]: row["name"]
        for row in connection.execute("SELECT id, name FROM users WHERE org_id = %s", (org_id,)).fetchall()
    }


def _stamp(value: Any) -> Optional[str]:
    return str(value) if value else None


def _natural(code: str) -> Tuple[Any, ...]:
    return tuple(int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", code))


# ------------------------------------------------------------- sections


def _section_can(
    actor: Actor, status: str, content: str, last_edited_by: Optional[str], editors: Iterable[str] = (),
) -> Dict[str, Any]:
    may_write = actor.can("soc2:write")
    may_approve = actor.can("soc2:approve")
    edit = _allow(may_write, "Your role cannot edit the system description")
    if not may_write:
        submit = _allow(False, "Your role cannot submit a section for review")
    elif status == "in_review":
        submit = _allow(False, "This section is already in review")
    elif status == "approved":
        submit = _allow(False, "This section is approved. Edit it to start a new review.")
    elif not content.strip():
        submit = _allow(False, "Write the section before submitting it for review")
    else:
        submit = _allow(True)
    if not may_approve:
        approve = _allow(False, "An approver or admin must approve a section")
    elif status == "draft":
        approve = _allow(False, "Submit the section for review before it can be approved")
    elif status == "approved":
        approve = _allow(False, "This section is already approved")
    elif actor.user_id in set(editors) or (last_edited_by and last_edited_by == actor.user_id):
        approve = _allow(False, SEGREGATION_REASON)
    else:
        approve = _allow(True)
    return {"edit": edit, "submit": submit, "approve": approve}


def _section_shape(row: Any, section_id: str, names: Dict[str, str], actor: Actor) -> Dict[str, Any]:
    """One section. A section nobody has written yet reads as an empty draft."""
    stored = row is not None
    status = row["status"] if stored else "draft"
    content = row["content"] if stored else ""
    last_edited_by = row["last_edited_by"] if stored else None
    return {
        "id": section_id,
        "number": int(section_id[2:]),
        "title": SECTION_TITLES[section_id],
        "content": content,
        "status": status,
        "last_edited_by_user_id": last_edited_by,
        "last_edited_by_name": names.get(last_edited_by) if last_edited_by else None,
        "last_edited_at": _stamp(row["last_edited_at"]) if stored else None,
        "submitted_by_name": names.get(row["submitted_by"]) if stored and row["submitted_by"] else None,
        "submitted_at": _stamp(row["submitted_at"]) if stored else None,
        "approved_by_name": names.get(row["approved_by"]) if stored and row["approved_by"] else None,
        "approved_at": _stamp(row["approved_at"]) if stored else None,
        "origin": row["origin"] if stored else "user",
        "updated_at": _stamp(row["updated_at"]) if stored else None,
        "can": _section_can(actor, status, content, last_edited_by, row["editors_since_approval"] if stored else ()),
    }


def _soc2_framework_id(org_id: str) -> str:
    return "soc2::%s" % org_id


def _dc5(
    connection, org_id: str, out_of_scope_categories: Optional[Iterable[str]] = None,
) -> Dict[str, int]:
    """Criteria in scope for the description. Criteria in a category the program
    leaves out of scope are not counted here (DC8 lists them as not relevant)."""
    out_of_scope = {str(item) for item in (out_of_scope_categories or ())}
    rows = connection.execute(
        "SELECT code, implementation_status FROM controls WHERE org_id = %s AND framework_id = %s",
        (org_id, _soc2_framework_id(org_id)),
    ).fetchall()
    in_scope = [row for row in rows if _category_of(row["code"]) not in out_of_scope]
    total = len(in_scope)
    excluded = sum(1 for row in in_scope if row["implementation_status"] == "not_applicable")
    return {
        "criteria_total": total, "not_applicable": excluded, "applicable": total - excluded,
        "out_of_scope": len(rows) - total,
    }


def _dc8(
    connection, org_id: str, out_of_scope_categories: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """DC8: criteria not relevant to the system, derived on read.

    Two sources: criteria whose control is marked not applicable (with the
    control's exception note as the reason), and every criterion in a category
    the caller says is out of scope. `out_of_scope_categories` is the hook the
    SOC 2 program feeds; when it is not supplied, no category is treated as
    out of scope ("none supplied"), so nothing is claimed that is not known.
    """
    order = _criteria_order()
    out_of_scope = {str(item) for item in (out_of_scope_categories or ())}
    rows = connection.execute(
        "SELECT code, title, exception_note, implementation_status FROM controls "
        "WHERE org_id = %s AND framework_id = %s",
        (org_id, _soc2_framework_id(org_id)),
    ).fetchall()
    criteria = []
    for row in rows:
        category = _category_of(row["code"])
        if category and category in out_of_scope:
            reason = "The %s category is out of scope for this report" % category.replace("_", " ")
            note = (row["exception_note"] or "").strip()
            if note:
                reason += ". " + note
        elif row["implementation_status"] == "not_applicable":
            reason = (row["exception_note"] or "").strip() or "No exception note is recorded"
        else:
            continue
        criteria.append({
            "id": row["code"], "title": _fit(row["title"], MAX_DC8_TITLE), "reason": _fit(reason, MAX_DC8_REASON),
        })
    criteria.sort(key=lambda item: (order.get(item["id"], len(order)), item["id"]))
    return {"criteria": criteria, "out_of_scope_categories": sorted(out_of_scope)}


def _fit(text: Any, limit: int) -> str:
    """The text, cut to `limit` characters with an ellipsis, so a derived field
    never exceeds the limit the client validates."""
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def _dc4(significant_incidents: Optional[Iterable[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """DC4 incident list. The incident register feeds `significant_incidents`
    (each with `title`, `occurred_on`, `summary`) after it lands; until then the
    list is empty and `source` says so. Text is cut to the client's limits and the
    list to the most recent MAX_DC4_INCIDENTS; `total` is the full count."""
    items = [
        {"title": _fit(item.get("title", ""), MAX_DC4_TITLE), "occurred_on": str(item.get("occurred_on", ""))[:40],
         "summary": _fit(item.get("summary", ""), MAX_DC4_SUMMARY)}
        for item in (significant_incidents or ())
    ]
    return {
        "incidents": items[-MAX_DC4_INCIDENTS:], "total": len(items),
        "source": "incident_register" if significant_incidents is not None else "none",
    }


def get_description(
    store: AppStore, actor: Actor, org_id: str,
    out_of_scope_categories: Optional[Iterable[str]] = None,
    significant_incidents: Optional[Iterable[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """The nine sections with their review state, and the derived DC4, DC5 and DC8 content.

    Integration hooks, wired by the SOC 2 program and the incident register:
    `out_of_scope_categories` (category ids) and `significant_incidents`."""
    _require(actor, "soc2:read", "read the system description")
    if significant_incidents is not None:
        significant_incidents = list(significant_incidents)
    with store.read(org_id=org_id) as connection:
        rows = {
            row["section_id"]: row
            for row in connection.execute(
                "SELECT * FROM system_description_sections WHERE org_id = %s", (org_id,)
            ).fetchall()
        }
        names = _names(connection, org_id)
        return {
            "sections": [_section_shape(rows.get(section_id), section_id, names, actor) for section_id, _ in SECTIONS],
            "dc4": _dc4(significant_incidents),
            "dc5": _dc5(connection, org_id, out_of_scope_categories),
            "dc8": _dc8(connection, org_id, out_of_scope_categories),
            "criteria_options": criteria_options(),
        }


def get_section(store: AppStore, actor: Actor, org_id: str, section_id: str) -> Dict[str, Any]:
    section_id = _section_id(section_id)
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT * FROM system_description_sections WHERE org_id = %s AND section_id = %s", (org_id, section_id)
        ).fetchone()
        return _section_shape(row, section_id, _names(connection, org_id), actor)


def _lock_section(connection, org_id: str, section_id: str) -> Any:
    return connection.execute(
        "SELECT * FROM system_description_sections WHERE org_id = %s AND section_id = %s FOR UPDATE",
        (org_id, section_id),
    ).fetchone()


def save_section(
    store: AppStore, actor: Actor, org_id: str, section_id: str, content: Any, origin: str = "user",
) -> Dict[str, Any]:
    """Replaces a section's text. Whatever state it was in, it is a draft afterwards,
    and the actor becomes its last editor. Saving the text it already has changes nothing."""
    _require(actor, "soc2:write", "edit the system description")
    section_id = _section_id(section_id)
    if not isinstance(content, str):
        raise ValidationError("Section text must be text", detail={"field": "content"})
    text = content.strip()
    if len(text) > MAX_CONTENT:
        raise ValidationError(
            "Section text must be %d characters or fewer" % MAX_CONTENT, detail={"field": "content"},
        )
    with store.read(org_id=org_id) as connection:
        current = connection.execute(
            "SELECT content FROM system_description_sections WHERE org_id = %s AND section_id = %s",
            (org_id, section_id),
        ).fetchone()
    if (current["content"] if current else "") == text:
        return get_section(store, actor, org_id, section_id)

    stored_origin = "sample" if origin == "sample" else "user"
    detail: Dict[str, Any] = {"section": section_id}
    with store.write(
        actor, "soc2.description_edit", "soc2_description_section", section_id, org_id=org_id,
        summary="Edited %s, %s" % (section_id, SECTION_TITLES[section_id]), detail=detail,
    ) as connection:
        now = utc_now()
        connection.execute(
            "INSERT INTO system_description_sections (org_id, section_id, content, status, origin, created_at, updated_at) "
            "VALUES (%s, %s, '', 'draft', %s, %s, %s) ON CONFLICT DO NOTHING",
            (org_id, section_id, stored_origin, now, now),
        )
        row = _lock_section(connection, org_id, section_id)
        detail.update({
            "from_status": row["status"], "to_status": "draft",
            "characters": len(text), "previous_characters": len(row["content"]),
        })
        # An edit by a person makes the text theirs, so a sample section they
        # change is no longer removed with the sample data.
        connection.execute(
            "UPDATE system_description_sections SET content = %s, status = 'draft', last_edited_by = %s, "
            "last_edited_at = %s, submitted_by = NULL, submitted_at = NULL, approved_by = NULL, approved_at = NULL, "
            "origin = %s, updated_at = %s, editors_since_approval = " + _ADD_EDITOR + " "
            "WHERE org_id = %s AND section_id = %s",
            (text, actor.user_id, now, stored_origin, now, actor.user_id, actor.user_id, org_id, section_id),
        )
    return get_section(store, actor, org_id, section_id)


def submit_section(store: AppStore, actor: Actor, org_id: str, section_id: str) -> Dict[str, Any]:
    _require(actor, "soc2:write", "submit a section for review")
    section_id = _section_id(section_id)
    with store.write(
        actor, "soc2.description_submit", "soc2_description_section", section_id, org_id=org_id,
        summary="Submitted %s for review" % section_id,
    ) as connection:
        row = _lock_section(connection, org_id, section_id)
        if row is None or not row["content"].strip():
            raise ConflictError("Write %s before submitting it for review" % section_id, detail={"section": section_id})
        if row["status"] != "draft":
            raise ConflictError(
                "%s is %s. Only a draft can be submitted for review." % (
                    section_id, "already in review" if row["status"] == "in_review" else "approved",
                ),
                detail={"status": row["status"], "section": section_id},
            )
        now = utc_now()
        connection.execute(
            "UPDATE system_description_sections SET status = 'in_review', submitted_by = %s, submitted_at = %s, "
            "approved_by = NULL, approved_at = NULL, updated_at = %s WHERE org_id = %s AND section_id = %s",
            (actor.user_id, now, now, org_id, section_id),
        )
    return get_section(store, actor, org_id, section_id)


def approve_section(store: AppStore, actor: Actor, org_id: str, section_id: str) -> Dict[str, Any]:
    """Segregation of duties: the approver may not be the section's last editor."""
    _require(actor, "soc2:approve", "approve the system description", ". An approver or admin must review it.")
    section_id = _section_id(section_id)
    with store.write(
        actor, "soc2.description_approve", "soc2_description_section", section_id, org_id=org_id,
        summary="Approved %s" % section_id,
    ) as connection:
        row = _lock_section(connection, org_id, section_id)
        if row is None or row["status"] != "in_review":
            raise ConflictError(
                "%s is not in review. Submit it for review before approving it." % section_id,
                detail={"status": row["status"] if row else "draft", "section": section_id},
            )
        if actor.user_id in set(row["editors_since_approval"] or ()) or row["last_edited_by"] == actor.user_id:
            raise PermissionError_(SEGREGATION_REASON, detail={
                "last_edited_by": row["last_edited_by"], "editors_since_approval": list(row["editors_since_approval"] or ()),
            })
        now = utc_now()
        connection.execute(
            "UPDATE system_description_sections SET status = 'approved', approved_by = %s, approved_at = %s, "
            "editors_since_approval = '{}', updated_at = %s WHERE org_id = %s AND section_id = %s",
            (actor.user_id, now, now, org_id, section_id),
        )
    return get_section(store, actor, org_id, section_id)


def _reopen(connection, org_id: str, section_id: str, actor: Actor, detail: Dict[str, Any]) -> None:
    """A register behind a section changed. The section's approval was for the
    content as it stood, so it returns to draft, and the actor is its last editor.
    A section nobody has written has no state to return."""
    row = _lock_section(connection, org_id, section_id)
    if row is None:
        return
    now = utc_now()
    if row["status"] != "draft":
        detail["section_returned_to_draft"] = section_id
    connection.execute(
        "UPDATE system_description_sections SET status = 'draft', last_edited_by = %s, last_edited_at = %s, "
        "submitted_by = NULL, submitted_at = NULL, approved_by = NULL, approved_at = NULL, updated_at = %s, "
        "editors_since_approval = " + _ADD_EDITOR + " WHERE org_id = %s AND section_id = %s",
        (actor.user_id, now, now, actor.user_id, actor.user_id, org_id, section_id),
    )


# ---------------------------------------------------------------- CUECs


def _cuec_shape(row: Any, actor: Actor) -> Dict[str, Any]:
    may_edit = actor.can("soc2:write")
    archived = row["status"] == "archived"
    return {
        "id": str(row["id"]),
        "code": row["code"],
        "description": row["description"],
        "criteria": list(row["criteria"]),
        "status": row["status"],
        "origin": row["origin"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "can": {
            "edit": _allow(
                may_edit and not archived,
                "Your role cannot edit the system description" if not may_edit else "Restore it to edit",
            ),
            "archive": _allow(
                may_edit and not archived,
                "Your role cannot edit the system description" if not may_edit else "Already archived",
            ),
            "restore": _allow(
                may_edit and archived,
                "Your role cannot edit the system description" if not may_edit else "Only an archived control can be restored",
            ),
        },
    }


def _cuec_rows(connection, org_id: str) -> List[Any]:
    rows = connection.execute("SELECT * FROM soc2_cuecs WHERE org_id = %s", (org_id,)).fetchall()
    return sorted(rows, key=lambda row: (row["status"] == "archived", _natural(row["code"])))


def list_cuecs(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        return [_cuec_shape(row, actor) for row in _cuec_rows(connection, org_id)]


def _cuec_row(connection, org_id: str, cuec_id: str, lock: bool = False) -> Any:
    cuec_id = _uuid(cuec_id, "complementary user entity control")
    row = connection.execute(
        "SELECT * FROM soc2_cuecs WHERE id = %s AND org_id = %s" + (" FOR UPDATE" if lock else ""), (cuec_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No complementary user entity control with id '%s'" % cuec_id)
    return row


def get_cuec(store: AppStore, actor: Actor, org_id: str, cuec_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _cuec_shape(_cuec_row(connection, org_id, cuec_id), actor)


def _clean_code(raw: Any) -> str:
    code = _text(raw, "code", "The code", 40).upper()
    if code and not _CODE.fullmatch(code):
        raise ValidationError(
            "The code may use letters, digits, dots, dashes, and underscores, such as CUEC-07",
            detail={"field": "code"},
        )
    return code


def _next_cuec_code(connection, org_id: str) -> str:
    highest = 0
    for row in connection.execute("SELECT code FROM soc2_cuecs WHERE org_id = %s", (org_id,)).fetchall():
        match = _AUTO_CODE.fullmatch(row["code"])
        if match:
            highest = max(highest, int(match.group(1)))
    return "CUEC-%02d" % (highest + 1)


def _code_taken(connection, org_id: str, code: str, except_id: Optional[str] = None) -> bool:
    query = "SELECT 1 FROM soc2_cuecs WHERE org_id = %s AND code = %s"
    params: List[Any] = [org_id, code]
    if except_id:
        query += " AND id <> %s"
        params.append(except_id)
    return connection.execute(query, params).fetchone() is not None


def create_cuec(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    description = _text(payload.get("description"), "description", "The description", MAX_TEXT, required=True)
    criteria = _clean_criteria(payload.get("criteria"))
    requested = _clean_code(payload.get("code"))
    origin = "sample" if payload.get("origin") == "sample" else "user"
    cuec_id = str(uuid.uuid4())
    detail: Dict[str, Any] = {"cuec_id": cuec_id, "criteria": criteria}
    try:
        with store.write(
            actor, "soc2.cuec_create", "soc2_cuec", cuec_id, org_id=org_id,
            summary="Added a complementary user entity control", detail=detail,
        ) as connection:
            code = requested or _next_cuec_code(connection, org_id)
            if _code_taken(connection, org_id, code):
                raise ValidationError("%s is already used" % code, detail={"field": "code"})
            now = utc_now()
            connection.execute(
                "INSERT INTO soc2_cuecs (id, org_id, code, description, criteria, status, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, %s::text[], 'active', %s, %s, %s)",
                (cuec_id, org_id, code, description, criteria, origin, now, now),
            )
            detail["code"] = code
            _reopen(connection, org_id, CUEC_SECTION, actor, detail)
    except psycopg.errors.UniqueViolation:
        raise ConflictError("That code was just taken. Try again.", detail={"field": "code"})
    return get_cuec(store, actor, org_id, cuec_id)


def update_cuec(store: AppStore, actor: Actor, org_id: str, cuec_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    cuec_id = _uuid(cuec_id, "complementary user entity control")
    fields: Dict[str, Any] = {}
    if "description" in patch:
        fields["description"] = _text(patch["description"], "description", "The description", MAX_TEXT, required=True)
    if "criteria" in patch:
        fields["criteria"] = _clean_criteria(patch["criteria"])
    if "code" in patch:
        fields["code"] = _clean_code(patch["code"])
        if not fields["code"]:
            raise ValidationError("The code is required", detail={"field": "code"})
    if not fields:
        raise ValidationError("No supported fields to update")
    detail: Dict[str, Any] = {"cuec_id": cuec_id, "fields": sorted(fields)}
    try:
        with store.write(
            actor, "soc2.cuec_update", "soc2_cuec", cuec_id, org_id=org_id,
            summary="Updated a complementary user entity control: %s" % ", ".join(sorted(fields)), detail=detail,
        ) as connection:
            row = _cuec_row(connection, org_id, cuec_id, lock=True)
            if row["status"] == "archived":
                raise ConflictError("Restore %s before editing it" % row["code"])
            if "code" in fields and _code_taken(connection, org_id, fields["code"], cuec_id):
                raise ValidationError("%s is already used" % fields["code"], detail={"field": "code"})
            detail["code"] = fields.get("code", row["code"])
            connection.execute(
                "UPDATE soc2_cuecs SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % ", ".join(
                    "%s = %%s%s" % (key, "::text[]" if key == "criteria" else "") for key in fields
                ),
                list(fields.values()) + [utc_now(), cuec_id, org_id],
            )
            _reopen(connection, org_id, CUEC_SECTION, actor, detail)
    except psycopg.errors.UniqueViolation:
        raise ConflictError("That code was just taken. Try again.", detail={"field": "code"})
    return get_cuec(store, actor, org_id, cuec_id)


def _set_cuec_status(
    store: AppStore, actor: Actor, org_id: str, cuec_id: str, status: str, action: str, verb: str,
) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    cuec_id = _uuid(cuec_id, "complementary user entity control")
    detail: Dict[str, Any] = {"cuec_id": cuec_id}
    with store.write(
        actor, action, "soc2_cuec", cuec_id, org_id=org_id, summary="%s a complementary user entity control" % verb,
        detail=detail,
    ) as connection:
        row = _cuec_row(connection, org_id, cuec_id, lock=True)
        if row["status"] == status:
            raise ConflictError("%s is already %s" % (row["code"], status))
        detail["code"] = row["code"]
        connection.execute(
            "UPDATE soc2_cuecs SET status = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (status, utc_now(), cuec_id, org_id),
        )
        _reopen(connection, org_id, CUEC_SECTION, actor, detail)
    return get_cuec(store, actor, org_id, cuec_id)


def archive_cuec(store: AppStore, actor: Actor, org_id: str, cuec_id: str) -> Dict[str, Any]:
    return _set_cuec_status(store, actor, org_id, cuec_id, "archived", "soc2.cuec_archive", "Archived")


def restore_cuec(store: AppStore, actor: Actor, org_id: str, cuec_id: str) -> Dict[str, Any]:
    return _set_cuec_status(store, actor, org_id, cuec_id, "active", "soc2.cuec_restore", "Restored")


# ------------------------------------------------- subservice organizations


def report_state(connection, org_id: str, vendor_id: str, on: Optional[date] = None) -> Dict[str, Any]:
    """The state of the vendor's latest SOC 2 or ISO 27001 report, read from the
    vendor files register: `current`, `expiring` (within the register's warning
    window), `expired`, or `none` when no dated report is on file."""
    summary = vendor_files.assurance(vendor_files.files_for(connection, org_id, vendor_id, on))
    state = "none" if summary["status"] == "missing" else summary["status"]
    return {
        "state": state,
        "kind": summary["kind"],
        "kind_label": vendor_files.KINDS.get(summary["kind"]) if summary["kind"] else None,
        "title": summary["title"],
        "valid_until": summary["valid_until"],
        "days_until_expiry": summary["days_until_expiry"],
    }


def _concerns(row: Any, report: Dict[str, Any], csoc_count: int) -> List[str]:
    """What an auditor would ask about, from the records. Empty when nothing stands out."""
    if row["status"] != "active":
        return []
    found: List[str] = []
    if row["vendor_status"] == "terminated":
        found.append("The vendor is terminated. Confirm it still provides these services.")
    if report["state"] == "none":
        found.append("No SOC 2 or ISO 27001 report is on file for this vendor.")
    elif report["state"] == "expired":
        found.append("The latest report expired on %s." % report["valid_until"])
    elif report["state"] == "expiring":
        found.append("The latest report expires on %s." % report["valid_until"])
    if row["method"] == "carve_out" and csoc_count == 0:
        found.append("No complementary subservice organization controls are recorded.")
    if not row["criteria"]:
        found.append("No criteria are linked.")
    if not row["monitoring_approach"].strip():
        found.append("No monitoring approach is recorded.")
    return found


def _csoc_shape(row: Any) -> Dict[str, Any]:
    return {
        "id": str(row["id"]),
        "description": row["description"],
        "criteria": list(row["criteria"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _subservice_shape(connection, org_id: str, row: Any, csocs: List[Any], actor: Actor) -> Dict[str, Any]:
    may_edit = actor.can("soc2:write")
    archived = row["status"] == "archived"
    report = report_state(connection, org_id, row["vendor_id"])
    no_permission = "Your role cannot edit the system description"
    return {
        "id": str(row["id"]),
        "vendor_id": row["vendor_id"],
        "vendor_name": row["vendor_name"],
        "vendor_status": row["vendor_status"],
        "services_provided": row["services_provided"],
        "method": row["method"],
        "criteria": list(row["criteria"]),
        "monitoring_approach": row["monitoring_approach"],
        "status": row["status"],
        "origin": row["origin"],
        "csocs": [_csoc_shape(item) for item in csocs],
        "report": report,
        "concerns": _concerns(row, report, len(csocs)),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "can": {
            "edit": _allow(may_edit and not archived, no_permission if not may_edit else "Restore it to edit"),
            "archive": _allow(may_edit and not archived, no_permission if not may_edit else "Already archived"),
            "restore": _allow(may_edit and archived, no_permission if not may_edit else "Only an archived record can be restored"),
            "add_csoc": _allow(may_edit and not archived, no_permission if not may_edit else "Restore it to edit"),
        },
    }


_SUBSERVICE_SELECT = (
    "SELECT s.*, v.name AS vendor_name, v.status AS vendor_status FROM soc2_subservice_orgs s "
    "JOIN vendors v ON v.id = s.vendor_id AND v.org_id = s.org_id WHERE s.org_id = %s"
)


def _csocs_by_subservice(connection, org_id: str) -> Dict[str, List[Any]]:
    grouped: Dict[str, List[Any]] = {}
    for row in connection.execute(
        "SELECT * FROM soc2_csocs WHERE org_id = %s ORDER BY created_at, id", (org_id,)
    ).fetchall():
        grouped.setdefault(str(row["subservice_id"]), []).append(row)
    return grouped


def _subservice_shapes(connection, org_id: str, actor: Actor) -> List[Dict[str, Any]]:
    rows = connection.execute(_SUBSERVICE_SELECT, (org_id,)).fetchall()
    rows.sort(key=lambda row: (row["status"] == "archived", row["vendor_name"].lower()))
    grouped = _csocs_by_subservice(connection, org_id)
    return [_subservice_shape(connection, org_id, row, grouped.get(str(row["id"]), []), actor) for row in rows]


def list_subservice_orgs(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        return _subservice_shapes(connection, org_id, actor)


def _subservice_row(connection, org_id: str, subservice_id: str, lock: bool = False) -> Any:
    subservice_id = _uuid(subservice_id, "subservice organization")
    row = connection.execute(
        "SELECT * FROM soc2_subservice_orgs WHERE id = %s AND org_id = %s" + (" FOR UPDATE" if lock else ""),
        (subservice_id, org_id),
    ).fetchone()
    if row is None:
        raise NotFoundError("No subservice organization with id '%s'" % subservice_id)
    return row


def get_subservice_org(store: AppStore, actor: Actor, org_id: str, subservice_id: str) -> Dict[str, Any]:
    subservice_id = _uuid(subservice_id, "subservice organization")
    with store.read(org_id=org_id) as connection:
        row = connection.execute(_SUBSERVICE_SELECT + " AND s.id = %s", (org_id, subservice_id)).fetchone()
        if row is None:
            raise NotFoundError("No subservice organization with id '%s'" % subservice_id)
        csocs = connection.execute(
            "SELECT * FROM soc2_csocs WHERE org_id = %s AND subservice_id = %s ORDER BY created_at, id",
            (org_id, subservice_id),
        ).fetchall()
        return _subservice_shape(connection, org_id, row, csocs, actor)


def _method(raw: Any) -> str:
    method = str(raw or "").strip()
    if method not in METHODS:
        raise ValidationError(
            "Method must be one of %s" % ", ".join(METHODS), detail={"field": "method", "allowed": list(METHODS)},
        )
    return method


def create_subservice_org(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    vendor_id = _text(payload.get("vendor_id"), "vendor_id", "The vendor", 160, required=True)
    services = _text(payload.get("services_provided"), "services_provided", "The services provided", MAX_TEXT, required=True)
    method = _method(payload.get("method", "carve_out"))
    criteria = _clean_criteria(payload.get("criteria"))
    monitoring = _text(payload.get("monitoring_approach"), "monitoring_approach", "The monitoring approach", MAX_TEXT)
    origin = "sample" if payload.get("origin") == "sample" else "user"
    subservice_id = str(uuid.uuid4())
    detail: Dict[str, Any] = {"subservice_id": subservice_id, "vendor_id": vendor_id, "method": method}
    try:
        with store.write(
            actor, "soc2.subservice_create", "soc2_subservice_org", subservice_id, org_id=org_id,
            summary="Recorded a subservice organization", detail=detail,
        ) as connection:
            # Read under row-level security, so a vendor id from another org is simply not found.
            vendor = connection.execute(
                "SELECT id, name, status FROM vendors WHERE id = %s AND org_id = %s FOR UPDATE", (vendor_id, org_id)
            ).fetchone()
            if vendor is None:
                raise ValidationError("Choose a vendor from this workspace", detail={"field": "vendor_id"})
            if vendor["status"] == "terminated":
                raise ConflictError(
                    "%s is terminated and cannot be added as a subservice organization" % vendor["name"],
                    detail={"field": "vendor_id", "status": "terminated"},
                )
            existing = connection.execute(
                "SELECT id, status FROM soc2_subservice_orgs WHERE org_id = %s AND vendor_id = %s", (org_id, vendor_id)
            ).fetchone()
            if existing:
                raise ConflictError(
                    "%s is already recorded as a subservice organization%s" % (
                        vendor["name"], ". Restore it instead" if existing["status"] == "archived" else "",
                    ),
                    detail={"field": "vendor_id", "subservice_id": str(existing["id"])},
                )
            now = utc_now()
            connection.execute(
                "INSERT INTO soc2_subservice_orgs (id, org_id, vendor_id, services_provided, method, criteria, "
                "monitoring_approach, status, origin, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, %s, %s::text[], %s, 'active', %s, %s, %s)",
                (subservice_id, org_id, vendor_id, services, method, criteria, monitoring, origin, now, now),
            )
            detail["vendor_name"] = vendor["name"]
            _reopen(connection, org_id, SUBSERVICE_SECTION, actor, detail)
    except psycopg.errors.UniqueViolation:
        raise ConflictError("That vendor was just recorded. Reload and try again.", detail={"field": "vendor_id"})
    return get_subservice_org(store, actor, org_id, subservice_id)


def update_subservice_org(
    store: AppStore, actor: Actor, org_id: str, subservice_id: str, patch: Dict[str, Any],
) -> Dict[str, Any]:
    """Edits what is recorded about the relationship. The vendor itself never changes."""
    _require(actor, "soc2:write", "edit the system description")
    subservice_id = _uuid(subservice_id, "subservice organization")
    fields: Dict[str, Any] = {}
    if "services_provided" in patch:
        fields["services_provided"] = _text(
            patch["services_provided"], "services_provided", "The services provided", MAX_TEXT, required=True,
        )
    if "method" in patch:
        fields["method"] = _method(patch["method"])
    if "criteria" in patch:
        fields["criteria"] = _clean_criteria(patch["criteria"])
    if "monitoring_approach" in patch:
        fields["monitoring_approach"] = _text(
            patch["monitoring_approach"], "monitoring_approach", "The monitoring approach", MAX_TEXT,
        )
    if not fields:
        raise ValidationError("No supported fields to update")
    detail: Dict[str, Any] = {"subservice_id": subservice_id, "fields": sorted(fields)}
    with store.write(
        actor, "soc2.subservice_update", "soc2_subservice_org", subservice_id, org_id=org_id,
        summary="Updated a subservice organization: %s" % ", ".join(sorted(fields)), detail=detail,
    ) as connection:
        row = _subservice_row(connection, org_id, subservice_id, lock=True)
        if row["status"] == "archived":
            raise ConflictError("Restore this subservice organization before editing it")
        detail["vendor_id"] = row["vendor_id"]
        connection.execute(
            "UPDATE soc2_subservice_orgs SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % ", ".join(
                "%s = %%s%s" % (key, "::text[]" if key == "criteria" else "") for key in fields
            ),
            list(fields.values()) + [utc_now(), subservice_id, org_id],
        )
        _reopen(connection, org_id, SUBSERVICE_SECTION, actor, detail)
    return get_subservice_org(store, actor, org_id, subservice_id)


def _set_subservice_status(
    store: AppStore, actor: Actor, org_id: str, subservice_id: str, status: str, action: str, verb: str,
) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    subservice_id = _uuid(subservice_id, "subservice organization")
    detail: Dict[str, Any] = {"subservice_id": subservice_id}
    with store.write(
        actor, action, "soc2_subservice_org", subservice_id, org_id=org_id,
        summary="%s a subservice organization" % verb, detail=detail,
    ) as connection:
        row = _subservice_row(connection, org_id, subservice_id, lock=True)
        if row["status"] == status:
            raise ConflictError("This subservice organization is already %s" % status)
        detail["vendor_id"] = row["vendor_id"]
        connection.execute(
            "UPDATE soc2_subservice_orgs SET status = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (status, utc_now(), subservice_id, org_id),
        )
        _reopen(connection, org_id, SUBSERVICE_SECTION, actor, detail)
    return get_subservice_org(store, actor, org_id, subservice_id)


def archive_subservice_org(store: AppStore, actor: Actor, org_id: str, subservice_id: str) -> Dict[str, Any]:
    return _set_subservice_status(store, actor, org_id, subservice_id, "archived", "soc2.subservice_archive", "Archived")


def restore_subservice_org(store: AppStore, actor: Actor, org_id: str, subservice_id: str) -> Dict[str, Any]:
    return _set_subservice_status(store, actor, org_id, subservice_id, "active", "soc2.subservice_restore", "Restored")


def add_csoc(
    store: AppStore, actor: Actor, org_id: str, subservice_id: str, payload: Dict[str, Any],
) -> Dict[str, Any]:
    """A complementary subservice organization control the design assumes the subservice organization performs."""
    _require(actor, "soc2:write", "edit the system description")
    subservice_id = _uuid(subservice_id, "subservice organization")
    description = _text(payload.get("description"), "description", "The description", MAX_TEXT, required=True)
    criteria = _clean_criteria(payload.get("criteria"))
    csoc_id = str(uuid.uuid4())
    detail: Dict[str, Any] = {"subservice_id": subservice_id, "csoc_id": csoc_id, "criteria": criteria}
    with store.write(
        actor, "soc2.csoc_add", "soc2_subservice_org", subservice_id, org_id=org_id,
        summary="Added a complementary subservice organization control", detail=detail,
    ) as connection:
        row = _subservice_row(connection, org_id, subservice_id, lock=True)
        if row["status"] == "archived":
            raise ConflictError("Restore this subservice organization before editing it")
        count = connection.execute(
            "SELECT count(*) AS n FROM soc2_csocs WHERE org_id = %s AND subservice_id = %s", (org_id, subservice_id)
        ).fetchone()["n"]
        if count >= MAX_CSOCS:
            raise ConflictError("A subservice organization can have at most %d controls recorded" % MAX_CSOCS)
        now = utc_now()
        connection.execute(
            "INSERT INTO soc2_csocs (id, org_id, subservice_id, description, criteria, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s::text[], %s, %s)",
            (csoc_id, org_id, subservice_id, description, criteria, now, now),
        )
        detail["vendor_id"] = row["vendor_id"]
        _reopen(connection, org_id, SUBSERVICE_SECTION, actor, detail)
    return get_subservice_org(store, actor, org_id, subservice_id)


def update_csoc(
    store: AppStore, actor: Actor, org_id: str, subservice_id: str, csoc_id: str, patch: Dict[str, Any],
) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    subservice_id = _uuid(subservice_id, "subservice organization")
    csoc_id = _uuid(csoc_id, "complementary subservice organization control")
    fields: Dict[str, Any] = {}
    if "description" in patch:
        fields["description"] = _text(patch["description"], "description", "The description", MAX_TEXT, required=True)
    if "criteria" in patch:
        fields["criteria"] = _clean_criteria(patch["criteria"])
    if not fields:
        raise ValidationError("No supported fields to update")
    detail: Dict[str, Any] = {"subservice_id": subservice_id, "csoc_id": csoc_id, "fields": sorted(fields)}
    with store.write(
        actor, "soc2.csoc_update", "soc2_subservice_org", subservice_id, org_id=org_id,
        summary="Updated a complementary subservice organization control", detail=detail,
    ) as connection:
        row = _subservice_row(connection, org_id, subservice_id, lock=True)
        if row["status"] == "archived":
            raise ConflictError("Restore this subservice organization before editing it")
        found = connection.execute(
            "SELECT id FROM soc2_csocs WHERE id = %s AND subservice_id = %s AND org_id = %s FOR UPDATE",
            (csoc_id, subservice_id, org_id),
        ).fetchone()
        if found is None:
            raise NotFoundError("No complementary subservice organization control with id '%s'" % csoc_id)
        connection.execute(
            "UPDATE soc2_csocs SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % ", ".join(
                "%s = %%s%s" % (key, "::text[]" if key == "criteria" else "") for key in fields
            ),
            list(fields.values()) + [utc_now(), csoc_id, org_id],
        )
        detail["vendor_id"] = row["vendor_id"]
        _reopen(connection, org_id, SUBSERVICE_SECTION, actor, detail)
    return get_subservice_org(store, actor, org_id, subservice_id)


def remove_csoc(
    store: AppStore, actor: Actor, org_id: str, subservice_id: str, csoc_id: str,
) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    subservice_id = _uuid(subservice_id, "subservice organization")
    csoc_id = _uuid(csoc_id, "complementary subservice organization control")
    detail: Dict[str, Any] = {"subservice_id": subservice_id, "csoc_id": csoc_id}
    with store.write(
        actor, "soc2.csoc_remove", "soc2_subservice_org", subservice_id, org_id=org_id,
        summary="Removed a complementary subservice organization control", detail=detail,
    ) as connection:
        row = _subservice_row(connection, org_id, subservice_id, lock=True)
        if row["status"] == "archived":
            raise ConflictError("Restore this subservice organization before editing it")
        removed = connection.execute(
            "DELETE FROM soc2_csocs WHERE id = %s AND subservice_id = %s AND org_id = %s RETURNING description",
            (csoc_id, subservice_id, org_id),
        ).fetchone()
        if removed is None:
            raise NotFoundError("No complementary subservice organization control with id '%s'" % csoc_id)
        detail["description"] = removed["description"][:200]
        detail["vendor_id"] = row["vendor_id"]
        _reopen(connection, org_id, SUBSERVICE_SECTION, actor, detail)
    return get_subservice_org(store, actor, org_id, subservice_id)


# ------------------------------------------------------ significant changes


def _change_shape(row: Any, actor: Actor) -> Dict[str, Any]:
    may_edit = actor.can("soc2:write")
    reason = "Your role cannot edit the system description"
    return {
        "id": str(row["id"]),
        "changed_on": row["changed_on"].isoformat(),
        "title": row["title"],
        "description": row["description"],
        "criteria": list(row["criteria"]),
        "origin": row["origin"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "can": {"edit": _allow(may_edit, reason), "delete": _allow(may_edit, reason)},
    }


def list_changes(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM soc2_system_changes WHERE org_id = %s AND archived_at IS NULL "
            "ORDER BY changed_on DESC, created_at DESC, id", (org_id,)
        ).fetchall()
        return [_change_shape(row, actor) for row in rows]


def _change_row(connection, org_id: str, change_id: str, lock: bool = False) -> Any:
    change_id = _uuid(change_id, "significant change")
    row = connection.execute(
        "SELECT * FROM soc2_system_changes WHERE id = %s AND org_id = %s AND archived_at IS NULL"
        + (" FOR UPDATE" if lock else ""),
        (change_id, org_id),
    ).fetchone()
    if row is None:
        raise NotFoundError("No significant change with id '%s'" % change_id)
    return row


def get_change(store: AppStore, actor: Actor, org_id: str, change_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _change_shape(_change_row(connection, org_id, change_id), actor)


def create_change(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    changed_on = _parse_date(payload.get("changed_on"), "changed_on", "The date of the change")
    title = _text(payload.get("title"), "title", "The title", MAX_TITLE, required=True)
    description = _text(payload.get("description"), "description", "The description", MAX_CHANGE_TEXT)
    criteria = _clean_criteria(payload.get("criteria"))
    origin = "sample" if payload.get("origin") == "sample" else "user"
    change_id = str(uuid.uuid4())
    detail: Dict[str, Any] = {
        "change_id": change_id, "changed_on": changed_on.isoformat(), "title": title, "criteria": criteria,
    }
    with store.write(
        actor, "soc2.change_create", "soc2_system_change", change_id, org_id=org_id,
        summary="Recorded a significant change: %s" % title[:120], detail=detail,
    ) as connection:
        now = utc_now()
        connection.execute(
            "INSERT INTO soc2_system_changes (id, org_id, changed_on, title, description, criteria, origin, "
            "created_at, updated_at) VALUES (%s, %s, %s, %s, %s, %s::text[], %s, %s, %s)",
            (change_id, org_id, changed_on, title, description, criteria, origin, now, now),
        )
        _reopen(connection, org_id, CHANGE_SECTION, actor, detail)
    return get_change(store, actor, org_id, change_id)


def update_change(store: AppStore, actor: Actor, org_id: str, change_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    _require(actor, "soc2:write", "edit the system description")
    change_id = _uuid(change_id, "significant change")
    fields: Dict[str, Any] = {}
    if "changed_on" in patch:
        fields["changed_on"] = _parse_date(patch["changed_on"], "changed_on", "The date of the change")
    if "title" in patch:
        fields["title"] = _text(patch["title"], "title", "The title", MAX_TITLE, required=True)
    if "description" in patch:
        fields["description"] = _text(patch["description"], "description", "The description", MAX_CHANGE_TEXT)
    if "criteria" in patch:
        fields["criteria"] = _clean_criteria(patch["criteria"])
    if not fields:
        raise ValidationError("No supported fields to update")
    detail: Dict[str, Any] = {"change_id": change_id, "fields": sorted(fields)}
    with store.write(
        actor, "soc2.change_update", "soc2_system_change", change_id, org_id=org_id,
        summary="Updated a significant change: %s" % ", ".join(sorted(fields)), detail=detail,
    ) as connection:
        _change_row(connection, org_id, change_id, lock=True)
        connection.execute(
            "UPDATE soc2_system_changes SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % ", ".join(
                "%s = %%s%s" % (key, "::text[]" if key == "criteria" else "") for key in fields
            ),
            list(fields.values()) + [utc_now(), change_id, org_id],
        )
        _reopen(connection, org_id, CHANGE_SECTION, actor, detail)
    return get_change(store, actor, org_id, change_id)


def delete_change(store: AppStore, actor: Actor, org_id: str, change_id: str) -> Dict[str, Any]:
    """Removes an entry recorded by mistake from the description by archiving it. The row and
    the audit trail keep what it said."""
    _require(actor, "soc2:write", "edit the system description")
    change_id = _uuid(change_id, "significant change")
    detail: Dict[str, Any] = {"change_id": change_id}
    with store.write(
        actor, "soc2.change_delete", "soc2_system_change", change_id, org_id=org_id,
        summary="Archived a significant change", detail=detail,
    ) as connection:
        row = _change_row(connection, org_id, change_id, lock=True)
        detail.update({"changed_on": row["changed_on"].isoformat(), "title": row["title"], "criteria": list(row["criteria"])})
        now = utc_now()
        connection.execute(
            "UPDATE soc2_system_changes SET archived_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (now, now, change_id, org_id),
        )
        _reopen(connection, org_id, CHANGE_SECTION, actor, detail)
    return {"deleted": change_id}


# --------------------------------------------------------------- export


def _inline(text: Any) -> str:
    """Single-line text made inert in Markdown: no line breaks, no raw HTML, and a
    backslash cannot swallow the escape of the character after it."""
    return " ".join(str(text or "").split()).replace("\\", "\\\\").replace("<", "&lt;")


def _cell(text: Any) -> str:
    """One Markdown table cell: a pipe cannot end the cell."""
    return _inline(text).replace("|", "\\|") or " "


def _line(text: Any) -> str:
    return _inline(text)


def _heading_text(text: Any) -> str:
    """Text for a heading line: brackets and backticks cannot start a link or code span."""
    out = _inline(text)
    for char in "[]`":
        out = out.replace(char, "\\" + char)
    return out


def _block(text: str) -> str:
    """Section prose with no raw HTML and no line that reads as a heading, so authored
    text cannot add or change the document's structure."""
    lines = []
    for line in text.replace("<", "&lt;").splitlines():
        lines.append("\\" + line.lstrip() if line.lstrip().startswith("#") else line)
    return "\n".join(lines)


def _status_line(section: Dict[str, Any]) -> str:
    if section["status"] == "approved":
        who = " by %s" % section["approved_by_name"] if section["approved_by_name"] else ""
        when = " on %s" % section["approved_at"][:10] if section["approved_at"] else ""
        return "Status: Approved%s%s" % (who, when)
    if section["status"] == "in_review":
        return "Status: Draft (submitted for review, not yet approved)"
    return "Status: Draft"


def _report_line(report: Dict[str, Any]) -> str:
    label = report["kind_label"] or "report"
    if report["state"] == "none":
        return "No SOC 2 or ISO 27001 report is on file for this vendor."
    if report["state"] == "expired":
        return "Expired. The latest report on file (%s) was valid until %s." % (label, report["valid_until"])
    if report["state"] == "expiring":
        return "Expiring. The latest report on file (%s) is valid until %s." % (label, report["valid_until"])
    return "Current. The latest report on file (%s) is valid until %s." % (label, report["valid_until"])


def render_markdown(
    sections: List[Dict[str, Any]], cuecs: List[Dict[str, Any]], subservice_orgs: List[Dict[str, Any]],
    changes: List[Dict[str, Any]], dc5: Dict[str, int], dc8: Dict[str, Any], generated_on: date,
    dc4: Optional[Dict[str, Any]] = None,
) -> str:
    """The description as one Markdown document, DC1 to DC9 in order."""
    out: List[str] = [
        "# System description",
        "",
        "This document assembles the nine description criteria of DC 200 (2018, with revised implementation "
        "guidance 2022) from the records in %s. It is a working draft for management to review. It is "
        "not a report issued by an auditor. Sections that have not been approved are marked Draft." % PRODUCT_NAME,
        "",
        "Generated on %s." % generated_on.isoformat(),
    ]
    for section in sections:
        section_id = section["id"]
        out += ["", "## %s. %s" % (section_id, section["title"]), "", _status_line(section), ""]
        out.append(_block(section["content"].strip()) or "_No text has been written for this section yet._")

        if section_id == "DC4":
            incidents = (dc4 or {}).get("incidents", [])
            out.append("")
            if not incidents:
                out.append("_No significant incidents are supplied by the incident register._")
            else:
                out += ["| Date | Incident | Summary |", "| --- | --- | --- |"]
                out += ["| %s | %s | %s |" % (_cell(i["occurred_on"]), _cell(i["title"]), _cell(i["summary"])) for i in incidents]
        elif section_id == "DC5":
            out += [
                "",
                "%s models %d SOC 2 criteria for this workspace. %d are in scope for this description and "
                "%d are excluded (see DC8). The control matrix lists the control, owner, and status for each criterion."
                % (PRODUCT_NAME, dc5["criteria_total"], dc5["applicable"], dc5["not_applicable"]),
            ]
        elif section_id == "DC6":
            active = [item for item in cuecs if item["status"] == "active"]
            out.append("")
            if not active:
                out.append("_No complementary user entity controls are recorded._")
            else:
                out += ["| Code | Complementary user entity control | Criteria |", "| --- | --- | --- |"]
                out += [
                    "| %s | %s | %s |" % (_cell(item["code"]), _cell(item["description"]), _cell(", ".join(item["criteria"])))
                    for item in active
                ]
        elif section_id == "DC7":
            active_orgs = [item for item in subservice_orgs if item["status"] == "active"]
            if not active_orgs:
                out += ["", "_No subservice organizations are recorded._"]
            for item in active_orgs:
                out += [
                    "", "### %s" % _heading_text(item["vendor_name"]), "",
                    "- Method: %s" % METHOD_LABELS[item["method"]],
                    "- Services provided: %s" % _line(item["services_provided"]),
                    "- Criteria: %s" % (", ".join(item["criteria"]) or "None linked"),
                    "- Monitoring approach: %s" % (_line(item["monitoring_approach"]) or "Not recorded"),
                    "- Assurance report: %s" % _report_line(item["report"]),
                ]
                if item["csocs"]:
                    out += ["", "Complementary subservice organization controls:", ""]
                    out += [
                        "- %s%s" % (_line(csoc["description"]), " (%s)" % ", ".join(csoc["criteria"]) if csoc["criteria"] else "")
                        for csoc in item["csocs"]
                    ]
                else:
                    out += ["", "No complementary subservice organization controls are recorded."]
        elif section_id == "DC8":
            out.append("")
            if not dc8["criteria"]:
                out.append("_No criteria are marked not applicable._")
            else:
                out += ["| Criterion | Reason |", "| --- | --- |"]
                out += ["| %s | %s |" % (_cell(item["id"]), _cell(item["reason"])) for item in dc8["criteria"]]
        elif section_id == "DC9":
            out.append("")
            if not changes:
                out.append("_No significant changes are recorded._")
            else:
                out += ["| Date | Change | Details | Criteria |", "| --- | --- | --- | --- |"]
                out += [
                    "| %s | %s | %s | %s |" % (
                        item["changed_on"], _cell(item["title"]), _cell(item["description"]), _cell(", ".join(item["criteria"])),
                    )
                    for item in sorted(changes, key=lambda change: (change["changed_on"], change["created_at"]))
                ]
    return "\n".join(out) + "\n"


def export_markdown(
    store: AppStore, actor: Actor, org_id: str,
    out_of_scope_categories: Optional[Iterable[str]] = None,
    significant_incidents: Optional[Iterable[Dict[str, Any]]] = None,
) -> Tuple[str, bytes]:
    """(file name, bytes) of the description as Markdown, DC1 to DC9 in order."""
    _require(actor, "soc2:read", "read the system description")
    today = datetime.now(timezone.utc).date()
    with store.read(org_id=org_id) as connection:
        rows = {
            row["section_id"]: row
            for row in connection.execute(
                "SELECT * FROM system_description_sections WHERE org_id = %s", (org_id,)
            ).fetchall()
        }
        names = _names(connection, org_id)
        sections = [_section_shape(rows.get(section_id), section_id, names, actor) for section_id, _ in SECTIONS]
        text = render_markdown(
            sections,
            [_cuec_shape(row, actor) for row in _cuec_rows(connection, org_id)],
            _subservice_shapes(connection, org_id, actor),
            [
                _change_shape(row, actor) for row in connection.execute(
                    "SELECT * FROM soc2_system_changes WHERE org_id = %s AND archived_at IS NULL", (org_id,)
                ).fetchall()
            ],
            _dc5(connection, org_id, out_of_scope_categories),
            _dc8(connection, org_id, out_of_scope_categories),
            today,
            _dc4(list(significant_incidents) if significant_incidents is not None else None),
        )
    return "system-description-%s.md" % today.isoformat(), text.encode("utf-8")
