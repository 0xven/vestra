"""SOC 2 program: scope, report type, observation period, readiness by category,
the criteria browser, and the control matrix (docs/design/specs/2026-10-24-soc2-platform.md, D5).

One row per organization says what the report is about:

    report_type   type_1 (as of one date) or type_2 (a 90 to 366 day period)
    categories    always includes security; availability, processing integrity,
                  confidentiality, and privacy are chosen
    status        planning -> readiness -> observation -> fieldwork -> report_issued

What is stored is only what a person decided. Readiness by category, the
criteria counts, and the observation progress are derived on every read from
the control register and today's date, and they reuse the one readiness rule in
`controls.py` (KLR-024, KLR-025) by calling `controls.list_controls`; nothing
here re-decides what "ready" means. Out-of-scope categories are reported but
never counted as gaps and never enter the overall figure.

Rules enforced here (and, where they do not depend on today's date, again by
CHECK constraints in migration 0036):

  - a Type 1 program needs an as-of date; a Type 2 program needs a period that
    ends after it starts and spans 90 to 366 days (`period_end - period_start`)
  - security cannot be removed from scope and unknown categories are refused
  - 'observation' needs a Type 2 program whose period has begun
  - 'report_issued' needs `soc2:approve`, the only status that does, and it
    needs the period (Type 2) or as-of date (Type 1) to be behind us. Once a
    report is issued, only an approver may change the program, so a writer
    cannot quietly reopen an issued report.

SOC 2 is an attestation, not a certification: nothing here says "certified" or
"compliant". Readiness is what the records prove today, not an auditor's
opinion.
"""

import csv
import io
import json
import re
from datetime import date, datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import psycopg.errors

from src.appstore import controls as control_api
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.spreadsheet import spreadsheet_safe
from src.appstore.store import Actor, AppStore, utc_now
from src.catalog import load_catalogs

REPORT_TYPES = ("type_1", "type_2")
REPORT_TYPE_LABELS = {"type_1": "Type 1 (as of a date)", "type_2": "Type 2 (over a period)"}
REPORT_TYPE_HINTS = {
    "type_1": "Describes the design of controls at one point in time.",
    "type_2": "Tests how controls operated across a period, typically 3 to 12 months.",
}
STATUSES = ("planning", "readiness", "observation", "fieldwork", "report_issued")
STATUS_LABELS = {
    "planning": "Planning", "readiness": "Readiness", "observation": "In observation",
    "fieldwork": "Auditor fieldwork", "report_issued": "Report issued",
}

# Short original descriptions; `_meta.categories` in the catalog overrides them when present.
CATEGORY_DEFAULTS: Dict[str, Tuple[str, bool, str]] = {
    "security": ("Security", True, "The Common Criteria. Part of every SOC 2 report."),
    "availability": ("Availability", False, "The system is available for operation and use as committed."),
    "processing_integrity": (
        "Processing integrity", False, "System processing is complete, valid, accurate, timely, and authorized.",
    ),
    "confidentiality": ("Confidentiality", False, "Information designated as confidential is protected as committed."),
    "privacy": ("Privacy", False, "Personal information is handled the way the entity's notice and commitments say."),
}
CATEGORY_IDS = tuple(CATEGORY_DEFAULTS)

MIN_PERIOD_DAYS = 90
MAX_PERIOD_DAYS = 366

EDITABLE_FIELDS = (
    "report_type", "as_of_date", "period_start", "period_end", "categories", "system_name", "auditor_firm",
    "status", "report_issued_at", "notes",
)
DATE_FIELDS = ("as_of_date", "period_start", "period_end", "report_issued_at")
TEXT_LIMITS = {"system_name": 200, "auditor_firm": 200, "notes": 4000}

DEFAULTS: Dict[str, Any] = {
    "report_type": "type_2", "as_of_date": None, "period_start": None, "period_end": None,
    "categories": ["security"], "system_name": "", "auditor_firm": "", "status": "planning",
    "report_issued_at": None, "notes": "",
}

READINESS_STATES = ("ready", "partial", "unproven", "gap", "excluded")
READINESS_LABELS = {
    "ready": "Ready", "partial": "Partial", "unproven": "Unproven", "gap": "Gap", "excluded": "Excluded",
}
IMPLEMENTATION_LABELS = {
    "not_started": "Not started", "in_progress": "In progress", "implemented": "Implemented",
    "not_applicable": "Not applicable",
}

READINESS_NOTE = (
    "Readiness is what the records in this workspace prove today. It is not an auditor's opinion "
    "and not a SOC 2 report."
)

_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FAMILY_OF_CODE = re.compile(r"^[A-Za-z]+\d+")


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _allow(allowed: bool, reason: str = "") -> Dict[str, Any]:
    return {"allowed": allowed, "reason": "" if allowed else reason}


# -------------------------------------------------------------------- catalog


def category_for_code(code: str) -> Optional[str]:
    """A criterion's category from its code prefix: CC is security, A availability,
    PI processing integrity, C confidentiality, P privacy. PI is tried before P and
    CC before C, because the shorter prefix would otherwise swallow the longer one."""
    upper = str(code or "").strip().upper()
    for prefix, category in (
        ("CC", "security"), ("PI", "processing_integrity"), ("A", "availability"),
        ("C", "confidentiality"), ("P", "privacy"),
    ):
        if upper.startswith(prefix):
            return category
    return None


def _strings(value: Any, limit: int, width: int) -> List[str]:
    if not isinstance(value, list):
        return []
    return [str(item).strip()[:width] for item in value[:limit] if str(item).strip()]


def _catalog_modules(raw: Dict[str, Any]) -> List[str]:
    modules = raw.get("check_modules")
    if isinstance(modules, list):
        return [str(item) for item in modules if item]
    legacy = raw.get("check_module")
    return [str(legacy)] if legacy else []


class _Catalog:
    """The SOC 2 catalog as this module reads it. Handles the 37 criterion file and the
    61 criterion file alike: fields the old one lacks (`category`, `points_of_focus`,
    `coso_principle`, `_meta.categories`) default to empty or to the code prefix."""

    def __init__(self, payload: Optional[Dict[str, Any]]) -> None:
        payload = payload or {}
        meta = payload.get("_meta") if isinstance(payload.get("_meta"), dict) else {}
        self.categories: List[Dict[str, Any]] = []
        declared = {
            str(item.get("id")): item for item in (meta.get("categories") or []) if isinstance(item, dict)
        }
        for category in CATEGORY_IDS:
            title, required, description = CATEGORY_DEFAULTS[category]
            found = declared.get(category, {})
            self.categories.append({
                "id": category,
                "title": str(found.get("title") or title),
                "required": category == "security" or bool(found.get("required", required)),
                "description": str(found.get("description") or description),
            })
        self.families: List[Dict[str, Any]] = []
        self.by_code: Dict[str, Dict[str, Any]] = {}
        for family in payload.get("requirement_families") or []:
            family_category = family.get("category") if family.get("category") in CATEGORY_IDS else None
            criteria: List[Dict[str, Any]] = []
            for raw in family.get("controls") or []:
                code = str(raw.get("control_id") or "").strip()
                if not code:
                    continue
                category = raw.get("category") if raw.get("category") in CATEGORY_IDS else None
                category = category or family_category or category_for_code(code)
                coso = raw.get("coso_principle")
                criterion = {
                    "code": code,
                    "summary": str(raw.get("summary") or ""),
                    "points_of_focus": _strings(raw.get("points_of_focus"), 30, 600),
                    "coso_principle": coso if isinstance(coso, int) and not isinstance(coso, bool) else None,
                    "category": category,
                    "automation": str(raw.get("status") or "manual"),
                    "check_modules": _catalog_modules(raw),
                    "in_catalog": True,
                }
                criteria.append(criterion)
                self.by_code[code] = criterion
            self.families.append({
                "id": str(family.get("id") or ""), "title": str(family.get("title") or ""),
                "category": family_category or (criteria[0]["category"] if criteria else None),
                "criteria": criteria,
            })

    def category_of(self, code: str) -> Optional[str]:
        known = self.by_code.get(code)
        return known["category"] if known and known["category"] else category_for_code(code)


def load_soc2_catalog() -> _Catalog:
    return _Catalog(load_catalogs().get("soc2"))


# -------------------------------------------------------------------- program


def _date_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    return value.isoformat() if isinstance(value, (date, datetime)) else str(value)[:10]


def _observation(row: Any, today: date) -> Optional[Dict[str, Any]]:
    """Where a Type 2 observation period stands today. Derived, never stored."""
    if row["report_type"] != "type_2" or not row["period_start"] or not row["period_end"]:
        return None
    start, end = row["period_start"], row["period_end"]
    total = (end - start).days
    elapsed = min(max((today - start).days, 0), total)
    state = "not_started" if today < start else "ended" if today >= end else "in_progress"
    return {
        "start": start.isoformat(), "end": end.isoformat(), "state": state,
        "total_days": total, "elapsed_days": elapsed,
        # Before the period begins the whole of it is still ahead.
        "remaining_days": total if today < start else max((end - today).days, 0),
        "starts_in_days": max((start - today).days, 0),
        "percent_elapsed": int(round(elapsed / total * 100)) if total else 0,
    }


def _can(actor: Actor, status: Optional[str]) -> Dict[str, Any]:
    may_edit = actor.can("soc2:write")
    may_approve = actor.can("soc2:approve")
    if not may_edit:
        edit = _allow(False, "Your role cannot edit the SOC 2 program")
    elif status == "report_issued" and not may_approve:
        edit = _allow(False, "Only an approver or admin can change a program once its report is issued")
    else:
        edit = _allow(True)
    return {
        "edit": edit,
        "set_report_issued": _allow(may_approve, "Only an approver or admin can mark the report issued"),
    }


def _shape(connection, org_id: str, row: Any, today: date) -> Dict[str, Any]:
    program = {key: row[key] for key in (
        "id", "report_type", "system_name", "auditor_firm", "status", "notes", "origin", "created_at",
        "updated_at", "updated_by",
    )}
    for key in DATE_FIELDS:
        program[key] = _date_text(row[key])
    stored = set(row["categories"] or [])
    program["categories"] = [category for category in CATEGORY_IDS if category in stored]
    updater = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["updated_by"], org_id)
    ).fetchone() if row["updated_by"] else None
    program["updated_by_name"] = updater["name"] if updater else None
    program["period_days"] = (
        (row["period_end"] - row["period_start"]).days if row["period_start"] and row["period_end"] else None
    )
    program["observation"] = _observation(row, today)
    return program


def _program_row(connection, org_id: str):
    return connection.execute("SELECT * FROM soc2_programs WHERE org_id = %s", (org_id,)).fetchone()


def get_program(store: AppStore, actor: Actor, org_id: str, today: Optional[date] = None) -> Dict[str, Any]:
    """The program row (or None before anyone has set one up) plus what the form needs:
    the defaults, the choices, the period limits, and what this actor may do."""
    today = today or _today()
    catalog = load_soc2_catalog()
    with store.read(org_id=org_id) as connection:
        row = _program_row(connection, org_id)
        program = _shape(connection, org_id, row, today) if row else None
    return {
        "program": program,
        "defaults": dict(DEFAULTS),
        "limits": {"min_period_days": MIN_PERIOD_DAYS, "max_period_days": MAX_PERIOD_DAYS},
        "report_types": [
            {"id": key, "label": REPORT_TYPE_LABELS[key], "description": REPORT_TYPE_HINTS[key]} for key in REPORT_TYPES
        ],
        "categories": catalog.categories,
        "statuses": [{"id": key, "label": STATUS_LABELS[key]} for key in STATUSES],
        "can": _can(actor, program["status"] if program else None),
        "today": today.isoformat(),
    }


def program_scope(store: AppStore, org_id: str) -> List[str]:
    """Category ids in scope for this org's report. Security alone before a program exists."""
    with store.read(org_id=org_id) as connection:
        row = _program_row(connection, org_id)
    stored = set(row["categories"] or []) if row else {"security"}
    return [category for category in CATEGORY_IDS if category in stored]


def in_scope_filter(connection, org_id: str) -> Optional[Callable[[str], bool]]:
    """The one "is this criterion in scope" test, as a function of the criterion code.

    None when the org has no SOC 2 program (nothing has been scoped, so nothing is
    excluded). Otherwise a function that is True for a code whose category is in the
    program's scope. `framework_summary` and `readiness` both use it, so the
    Frameworks page, the Trust Center, the readiness history and the program page
    count the same criteria.
    """
    row = _program_row(connection, org_id)
    if not row:
        return None
    scope = set(row["categories"] or [])
    catalog = load_soc2_catalog()
    return lambda code: catalog.category_of(code) in scope


# ------------------------------------------------------------------ validation


def _date_value(value: Any, field: str) -> Optional[date]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not _ISO_DATE.match(value.strip()):
        raise ValidationError("'%s' must be a date written YYYY-MM-DD" % field, detail={"field": field})
    try:
        parsed = date.fromisoformat(value.strip())
    except ValueError:
        raise ValidationError("'%s' is not a real date" % field, detail={"field": field})
    if not 2000 <= parsed.year <= 2100:
        raise ValidationError("'%s' must fall between 2000 and 2100" % field, detail={"field": field})
    return parsed


def _categories(value: Any) -> List[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValidationError("'categories' must be a list of category ids", detail={"field": "categories"})
    unknown = [item for item in value if item not in CATEGORY_IDS]
    if unknown:
        raise ValidationError(
            "Unknown category '%s'" % unknown[0][:60],
            detail={"field": "categories", "allowed": list(CATEGORY_IDS)},
        )
    if "security" not in value:
        raise ValidationError(
            "Security is part of every SOC 2 report and cannot be removed from scope",
            detail={"field": "categories"},
        )
    return [category for category in CATEGORY_IDS if category in value]


def _text(value: Any, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError("'%s' must be text" % field, detail={"field": field})
    text = value.strip()
    if len(text) > TEXT_LIMITS[field]:
        raise ValidationError(
            "'%s' can be at most %d characters" % (field, TEXT_LIMITS[field]), detail={"field": field},
        )
    return text


def _validated(
    actor: Actor, existing: Any, fields: Dict[str, Any], today: date
) -> Dict[str, Any]:
    """The program as it would be saved, or the first rule it breaks."""
    merged: Dict[str, Any] = (
        dict(DEFAULTS) if existing is None else {key: existing[key] for key in EDITABLE_FIELDS}
    )
    merged.update(fields)

    report_type = merged["report_type"]
    if report_type not in REPORT_TYPES:
        raise ValidationError("Report type must be Type 1 or Type 2", detail={"field": "report_type"})
    status = merged["status"]
    if status not in STATUSES:
        raise ValidationError(
            "Status must be one of %s" % ", ".join(STATUSES), detail={"field": "status", "allowed": list(STATUSES)},
        )

    # Who may do this comes before what is wrong with it, so a role that may not
    # touch an issued report learns that, not a field complaint.
    was_issued = existing is not None and existing["status"] == "report_issued"
    if was_issued and not actor.can("soc2:approve"):
        raise PermissionError_(
            "Role '%s' cannot change the program after its report is issued. An approver or admin must." % actor.role
        )
    if status == "report_issued" and not was_issued and not actor.can("soc2:approve"):
        raise PermissionError_(
            "Role '%s' cannot mark the report issued. An approver or admin must." % actor.role
        )

    clean: Dict[str, Any] = {
        "report_type": report_type,
        "status": status,
        "categories": _categories(merged["categories"]),
        "system_name": _text(merged["system_name"], "system_name"),
        "auditor_firm": _text(merged["auditor_firm"], "auditor_firm"),
        "notes": _text(merged["notes"], "notes"),
    }
    as_of = _date_value(merged["as_of_date"], "as_of_date")
    start = _date_value(merged["period_start"], "period_start")
    end = _date_value(merged["period_end"], "period_end")

    if report_type == "type_1":
        if as_of is None:
            raise ValidationError("A Type 1 report needs an as-of date", detail={"field": "as_of_date"})
        start = end = None
    else:
        if start is None or end is None:
            raise ValidationError(
                "A Type 2 report needs a period start and end", detail={"field": "period_start" if start is None else "period_end"},
            )
        if end <= start:
            raise ValidationError("The period must end after it starts", detail={"field": "period_end"})
        days = (end - start).days
        if not MIN_PERIOD_DAYS <= days <= MAX_PERIOD_DAYS:
            raise ValidationError(
                "A Type 2 period covers %d to %d days. This one covers %d." % (MIN_PERIOD_DAYS, MAX_PERIOD_DAYS, days),
                detail={"field": "period_end", "days": days, "min": MIN_PERIOD_DAYS, "max": MAX_PERIOD_DAYS},
            )
        as_of = None
    clean.update(as_of_date=as_of, period_start=start, period_end=end)

    if status == "observation":
        if report_type != "type_2":
            raise ValidationError(
                "Observation applies to Type 2 reports. A Type 1 report is as of one date.", detail={"field": "status"},
            )
        if start is not None and start > today:
            raise ValidationError(
                "Observation cannot start before the period begins on %s" % start.isoformat(), detail={"field": "status"},
            )

    issued_at = _date_value(merged["report_issued_at"], "report_issued_at")
    if status == "report_issued":
        anchor = end if report_type == "type_2" else as_of
        if anchor is not None and anchor > today:
            raise ValidationError(
                "A %s report cannot be issued before %s %s" % (
                    "Type 2" if report_type == "type_2" else "Type 1",
                    "its period ends on" if report_type == "type_2" else "its as-of date,",
                    anchor.isoformat(),
                ),
                detail={"field": "status"},
            )
        if "report_issued_at" not in fields or issued_at is None:
            issued_at = existing["report_issued_at"] if was_issued else today
        if issued_at > today:
            raise ValidationError("The issue date cannot be in the future", detail={"field": "report_issued_at"})
        if anchor is not None and issued_at < anchor:
            raise ValidationError(
                "The issue date cannot be before %s" % anchor.isoformat(), detail={"field": "report_issued_at"},
            )
    else:
        if fields.get("report_issued_at") not in (None, ""):
            raise ValidationError(
                "An issue date applies only once the status is report issued", detail={"field": "report_issued_at"},
            )
        issued_at = None
    clean["report_issued_at"] = issued_at
    return clean


def _changes(existing: Any, clean: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    changes: Dict[str, Dict[str, Any]] = {}
    for key in EDITABLE_FIELDS:
        before = existing[key] if existing is not None else DEFAULTS[key]
        after = clean[key]
        if before != after:
            changes[key] = {
                "from": _date_text(before) if key in DATE_FIELDS else before,
                "to": _date_text(after) if key in DATE_FIELDS else after,
            }
    return changes


def upsert_program(
    store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any], today: Optional[date] = None
) -> Dict[str, Any]:
    """Creates this org's program or updates it. Fields not named keep their value."""
    if not actor.can("soc2:write"):
        raise PermissionError_("Role '%s' cannot edit the SOC 2 program" % actor.role)
    fields = {key: payload[key] for key in EDITABLE_FIELDS if key in payload}
    if not fields:
        raise ValidationError("No supported fields to update")
    today = today or _today()
    origin = "sample" if payload.get("origin") == "sample" else "user"
    # Not empty, because `store.write` falls back to a fresh dict for a falsy detail
    # and the changes are filled in once the row is known.
    detail: Dict[str, Any] = {"fields": sorted(fields)}
    with store.write(
        actor, "soc2.program_save", "soc2_program", "program", org_id=org_id,
        summary="Saved the SOC 2 program: %s" % ", ".join(sorted(fields)), detail=detail,
    ) as connection:
        existing = connection.execute(
            "SELECT * FROM soc2_programs WHERE org_id = %s FOR UPDATE", (org_id,)
        ).fetchone()
        clean = _validated(actor, existing, fields, today)
        now = utc_now()
        detail["created"] = existing is None
        detail["changes"] = _changes(existing, clean)
        values = [clean[key] for key in EDITABLE_FIELDS]
        if existing is None:
            try:
                connection.execute(
                    "INSERT INTO soc2_programs (org_id, %s, origin, created_at, updated_at, updated_by) "
                    "VALUES (%%s, %s, %%s, %%s, %%s, %%s)"
                    % (", ".join(EDITABLE_FIELDS), ", ".join(["%s"] * len(EDITABLE_FIELDS))),
                    [org_id] + values + [origin, now, now, actor.user_id],
                )
            except psycopg.errors.UniqueViolation:
                raise ConflictError("Someone else just set up the SOC 2 program. Reload and try again.")
        else:
            connection.execute(
                "UPDATE soc2_programs SET %s, updated_at = %%s, updated_by = %%s WHERE org_id = %%s"
                % ", ".join("%s = %%s" % key for key in EDITABLE_FIELDS),
                values + [now, actor.user_id, org_id],
            )
    return get_program(store, actor, org_id, today)


# ------------------------------------------------------------------- snapshot


class _Snapshot:
    """Everything the derived reads share: the program's scope, the catalog, and the
    org's SOC 2 control rows, shaped by `controls.list_controls` so the readiness label
    on each is the one the Controls page shows."""

    def __init__(
        self, store: AppStore, actor: Actor, org_id: str, monitoring: Optional[Dict[str, Dict[str, Any]]],
        registered: Optional[List[str]], today: date,
    ) -> None:
        self.today = today
        self.catalog = load_soc2_catalog()
        self.framework_id = "soc2::%s" % org_id
        with store.read(org_id=org_id) as connection:
            self.framework = connection.execute(
                "SELECT id, name, version, status FROM frameworks WHERE id = %s AND org_id = %s",
                (self.framework_id, org_id),
            ).fetchone()
            program_row = _program_row(connection, org_id)
            self.program = _shape(connection, org_id, program_row, today) if program_row else None
        self.controls: List[Dict[str, Any]] = (
            control_api.list_controls(store, actor, org_id, self.framework_id, monitoring, registered)
            if self.framework else []
        )
        self.by_code = {control["code"]: control for control in self.controls}
        stored = self.program["categories"] if self.program else ["security"]
        self.scope = [category for category in CATEGORY_IDS if category in stored]

    def category_of(self, code: str) -> Optional[str]:
        return self.catalog.category_of(code)

    def in_scope(self, category: Optional[str]) -> bool:
        """A criterion with no recognised category is treated as in scope, so a custom
        or mistyped control is listed rather than dropped from the matrix."""
        if not category or category not in CATEGORY_IDS:
            return True
        return category in self.scope


def _percent(ready: int, applicable: int) -> int:
    """The rounding `controls.framework_summary` uses for a framework's readiness."""
    return int(round(ready / applicable * 100)) if applicable else 0


def _tally(controls: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {state: 0 for state in READINESS_STATES}
    for control in controls:
        state = control["readiness"]
        if state in counts:
            counts[state] += 1
    total = len(controls)
    applicable = total - counts["excluded"]
    return {"total": total, "applicable": applicable, **counts, "percent": _percent(counts["ready"], applicable)}


def readiness(
    store: AppStore, actor: Actor, org_id: str, monitoring: Optional[Dict[str, Dict[str, Any]]] = None,
    registered: Optional[List[str]] = None, today: Optional[date] = None,
) -> Dict[str, Any]:
    """Readiness per category, derived now. Out-of-scope categories are listed with their
    figures but left out of `overall`, so a category the report does not cover is never a gap."""
    snapshot = _Snapshot(store, actor, org_id, monitoring, registered, today or _today())
    by_category: Dict[str, List[Dict[str, Any]]] = {category: [] for category in CATEGORY_IDS}
    for control in snapshot.controls:
        category = snapshot.category_of(control["code"])
        if category in by_category:
            by_category[category].append(control)

    rows: List[Dict[str, Any]] = []
    for meta in snapshot.catalog.categories:
        in_scope = snapshot.in_scope(meta["id"])
        rows.append({
            "category": meta["id"], "title": meta["title"], "required": meta["required"], "in_scope": in_scope,
            **_tally(by_category[meta["id"]]),
        })
    counted = [control for category in snapshot.scope for control in by_category[category]]
    program = snapshot.program
    return {
        "program_configured": program is not None,
        "framework_found": snapshot.framework is not None,
        "report_type": program["report_type"] if program else DEFAULTS["report_type"],
        "status": program["status"] if program else DEFAULTS["status"],
        "categories": rows,
        "overall": _tally(counted),
        "observation": program["observation"] if program else None,
        "generated_at": utc_now(),
        "note": READINESS_NOTE,
    }


# -------------------------------------------------------------------- criteria


def _control_summary(control: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if control is None:
        return None
    return {
        "id": control["id"], "readiness": control["readiness"],
        "implementation_status": control["implementation_status"],
        "owner_user_id": control["owner_user_id"], "owner_name": control["owner_name"],
        "evidence_count": control["evidence_count"], "policy_count": control["policy_count"],
        "monitoring_state": control["monitoring_state"], "exception_note": control["exception_note"] or "",
    }


def _criteria_rows(snapshot: _Snapshot) -> List[Dict[str, Any]]:
    """One entry per criterion in the catalog's order, then any control the catalog does
    not name (flagged `in_catalog: false`, so a stale or custom control is visible rather
    than silently dropped from the totals)."""
    families: List[Dict[str, Any]] = []
    placed = set()
    for family in snapshot.catalog.families:
        criteria = []
        for criterion in family["criteria"]:
            placed.add(criterion["code"])
            control = snapshot.by_code.get(criterion["code"])
            criteria.append({
                **criterion, "in_scope": snapshot.in_scope(criterion["category"]), "control": _control_summary(control),
            })
        families.append({
            "id": family["id"], "title": family["title"], "category": family["category"],
            "in_scope": snapshot.in_scope(family["category"]), "criteria": criteria,
        })
    extras = [control for control in snapshot.controls if control["code"] not in placed]
    by_id = {family["id"]: family for family in families}
    for control in extras:
        code = control["code"]
        category = snapshot.category_of(code)
        match = _FAMILY_OF_CODE.match(code)
        family_id = match.group(0).lower() if match else "other"
        family = by_id.get(family_id)
        if family is None:
            family = {
                "id": family_id, "title": (match.group(0).upper() if match else "Other controls"),
                "category": category, "in_scope": snapshot.in_scope(category), "criteria": [],
            }
            by_id[family_id] = family
            families.append(family)
        family["criteria"].append({
            "code": code, "summary": control["title"], "points_of_focus": [], "coso_principle": None,
            "category": category, "automation": control.get("automation") or "manual", "check_modules": (
                list(control["check_modules"]) if isinstance(control.get("check_modules"), list)
                else [control["check_module"]] if control.get("check_module") else []
            ),
            "in_catalog": False, "in_scope": snapshot.in_scope(category), "control": _control_summary(control),
        })
    return families


def criteria(
    store: AppStore, actor: Actor, org_id: str, monitoring: Optional[Dict[str, Dict[str, Any]]] = None,
    registered: Optional[List[str]] = None, today: Optional[date] = None,
) -> Dict[str, Any]:
    """The catalog's families and criteria joined to this org's control rows."""
    snapshot = _Snapshot(store, actor, org_id, monitoring, registered, today or _today())
    families = _criteria_rows(snapshot)
    framework = None
    if snapshot.framework:
        framework = {key: snapshot.framework[key] for key in ("id", "name", "version")}
    return {
        "framework": framework,
        "categories": [{**meta, "in_scope": snapshot.in_scope(meta["id"])} for meta in snapshot.catalog.categories],
        "families": families,
        "criteria_total": sum(len(family["criteria"]) for family in families),
        "note": READINESS_NOTE,
    }


# ---------------------------------------------------------------- control matrix

MATRIX_COLUMNS = (
    "Category", "Criterion", "Summary", "COSO principle", "Readiness", "Implementation status", "Owner",
    "Linked policies", "Linked documents", "Mapped check modules", "Exception note",
)


def _linked(items: List[Dict[str, Any]], key: str = "title") -> List[Dict[str, str]]:
    return [{"title": str(item.get(key) or ""), "status": str(item.get("status") or "")} for item in items]


def control_matrix(
    store: AppStore, actor: Actor, org_id: str, monitoring: Optional[Dict[str, Dict[str, Any]]] = None,
    registered: Optional[List[str]] = None, today: Optional[date] = None,
) -> Dict[str, Any]:
    """One row per criterion in an in-scope category, with what the register holds for it.
    A criterion excluded as not applicable stays in its row: the exception note says why."""
    today = today or _today()
    snapshot = _Snapshot(store, actor, org_id, monitoring, registered, today)
    titles = {meta["id"]: meta["title"] for meta in snapshot.catalog.categories}
    rows: List[Dict[str, Any]] = []
    for family in _criteria_rows(snapshot):
        for criterion in family["criteria"]:
            if not criterion["in_scope"]:
                continue
            control = snapshot.by_code.get(criterion["code"])
            rows.append({
                "category": criterion["category"],
                "category_title": titles.get(criterion["category"], ""),
                "code": criterion["code"],
                "summary": criterion["summary"],
                "coso_principle": criterion["coso_principle"],
                "readiness": control["readiness"] if control else None,
                "implementation_status": control["implementation_status"] if control else None,
                "owner": control["owner_name"] if control else None,
                "linked_policies": _linked(control["policies"]) if control else [],
                "linked_documents": _linked(control["documents"]) if control else [],
                "check_modules": criterion["check_modules"],
                "exception_note": (control["exception_note"] or "") if control else "",
            })
    program = snapshot.program
    return {
        "meta": {
            "framework": "SOC 2",
            "generated_at": utc_now(),
            "generated_by": actor.name,
            "report_type": program["report_type"] if program else DEFAULTS["report_type"],
            "as_of_date": program["as_of_date"] if program else None,
            "period_start": program["period_start"] if program else None,
            "period_end": program["period_end"] if program else None,
            "status": program["status"] if program else DEFAULTS["status"],
            "categories_in_scope": snapshot.scope,
            "row_count": len(rows),
            "note": READINESS_NOTE,
        },
        "rows": rows,
    }


def _matrix_csv(rows: List[Dict[str, Any]]) -> str:
    def joined(items: List[Dict[str, str]]) -> str:
        return "; ".join("%s (%s)" % (item["title"], item["status"]) if item["status"] else item["title"] for item in items)

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(MATRIX_COLUMNS)
    for row in rows:
        values = [
            row["category_title"], row["code"], row["summary"],
            "" if row["coso_principle"] is None else row["coso_principle"],
            READINESS_LABELS.get(row["readiness"] or "", "Not tracked"),
            IMPLEMENTATION_LABELS.get(row["implementation_status"] or "", ""),
            row["owner"] or "", joined(row["linked_policies"]), joined(row["linked_documents"]),
            "; ".join(row["check_modules"]), row["exception_note"],
        ]
        writer.writerow([spreadsheet_safe(value) for value in values])
    return buffer.getvalue()


def matrix_file(matrix: Dict[str, Any], fmt: str) -> Tuple[bytes, str, str]:
    """(body, content type, filename) for a download of the control matrix."""
    if fmt not in ("csv", "json"):
        raise ValidationError("Format must be csv or json", detail={"field": "format"})
    stamp = str(matrix["meta"]["generated_at"])[:10]
    if fmt == "json":
        body = json.dumps(matrix, ensure_ascii=False, indent=2, default=str)
        return body.encode("utf-8"), "application/json; charset=utf-8", "soc2-control-matrix-%s.json" % stamp
    return _matrix_csv(matrix["rows"]).encode("utf-8"), "text/csv; charset=utf-8", "soc2-control-matrix-%s.csv" % stamp
