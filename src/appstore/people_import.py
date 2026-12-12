"""Personnel CSV import from an HR export: preview, then commit.

The API takes JSON only, so the file's text arrives as one string field and is
parsed with the standard library `csv` module, like the questionnaire import.
Every row is checked against the rules `people.create_person` applies (the
same helpers, not a copy), and gets one of four actions:

    create  a new email; added as an inactive candidate, as create_person would
    update  a known email, only with `update_existing`; changes the profile
            fields (title, department, manager, employment type, start date)
            and never the role, the lifecycle status, or `active`
    skip    a known email without `update_existing`, or nothing to change
    error   the row breaks a rule; the message says which

A dry run only reads. A commit plans every row again inside one
`store.write` transaction and applies all of them or none: one row with an
error refuses the whole file, because a partial import is hard to reason about
and harder to undo. The single audit event carries counts only, never a name
or an email address.
"""

import csv
import io
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.appstore import people
from src.appstore.errors import ConflictError, PermissionError_, ValidationError
from src.appstore.roles import require_assignable, role_name
from src.appstore.store import Actor, AppStore

MAX_ROWS = 1000
MAX_BYTES = 1024 * 1024
# The CSV travels as a JSON string, and escaping can double a quote-heavy file,
# so the route's body limit is twice the file limit plus room for the flags.
MAX_REQUEST_BYTES = 2 * MAX_BYTES + 64 * 1024

REQUIRED = ("name", "email")
OPTIONAL = ("title", "department", "manager_email", "employment_type", "started_at", "role")
COLUMNS = REQUIRED + OPTIONAL
ACTIONS = ("create", "update", "skip", "error")

#  Longest header or cell echoed back in a result, so a malformed file cannot
#  make the response balloon.
_ECHO = 200
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_PROFILE_LABELS = {
    "title": "title", "department": "department", "manager_user_id": "manager",
    "employment_type": "employment type", "started_at": "start date",
}


def _clip(value: str, limit: int = 80) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _header_key(cell: str) -> str:
    """Case-insensitive, trimmed, and "Manager Email" or "manager-email" read
    as `manager_email`, since HR tools title-case their headers."""
    return re.sub(r"[\s-]+", "_", cell.strip().lower())


def _plural(count: int, one: str, many: str) -> str:
    return "%d %s" % (count, one if count == 1 else many)


# ---------------------------------------------------------------- parsing


class _File:
    """The parsed file: which column holds what, and the non-blank data rows."""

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


def _read(text: Any) -> _File:
    if not isinstance(text, str):
        raise ValidationError("'csv' must be the text of the file", detail={"field": "csv"})
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValidationError("The file is not readable text. Save it as CSV (UTF-8) and try again.",
                              detail={"field": "csv"}) from None
    if size > MAX_BYTES:
        raise ValidationError(
            "The file is larger than 1 MB. Split it into smaller files and import each one.",
            detail={"field": "csv", "max_bytes": MAX_BYTES},
        )
    if "\x00" in text:
        raise ValidationError("The file is not a CSV: it contains binary data.", detail={"field": "csv"})
    if text.startswith("﻿"):
        text = text[1:]  # the byte order mark a spreadsheet writes first

    reader = csv.reader(io.StringIO(text, newline=""))
    header: Optional[List[str]] = None
    header_row = 0
    records: List[Tuple[int, List[str]]] = []
    blank = 0
    try:
        #  Numbered as a spreadsheet numbers rows: one record is one row, even
        #  when a quoted cell spans several lines.
        for number, cells in enumerate(reader, start=1):
            if not any(cell.strip() for cell in cells):
                if header is not None:
                    blank += 1
                continue
            if header is None:
                header, header_row = cells, number
                continue
            records.append((number, cells))
            if len(records) > MAX_ROWS:
                raise ValidationError(
                    "The file has more than %d people. Split it into smaller files and import each one." % MAX_ROWS,
                    detail={"field": "csv", "max_rows": MAX_ROWS},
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
        if key in COLUMNS:
            if key in index:
                raise ValidationError("The column '%s' appears more than once in the header." % key,
                                      detail={"field": "csv", "column": key})
            index[key] = position
        elif len(ignored) < 50:
            ignored.append(_clip(label, 60))
    missing = [column for column in REQUIRED if column not in index]
    if missing:
        needs = {("name",): "a name column", ("email",): "an email column"}.get(tuple(missing), "name and email columns")
        raise ValidationError(
            "The header row (row %d) needs %s. Download the template to see the expected columns."
            % (header_row, needs),
            detail={"field": "csv", "missing": missing},
        )
    if not records:
        raise ValidationError("The file has a header row but no people in it.", detail={"field": "csv"})
    return _File(len(header), index, ignored, records, blank)


# --------------------------------------------------------------- planning


def _date_problem(value: str) -> Optional[str]:
    if not _DATE.match(value):
        return "Start date must be written YYYY-MM-DD, not '%s'" % _clip(value, 40)
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return "Start date '%s' is not a real date" % value
    return None


def _plan(connection, actor: Actor, org_id: str, parsed: _File, update_existing: bool) -> List[Dict[str, Any]]:
    """One result per data row. Reads only; `_apply` makes the changes."""
    existing = {
        str(row["email"]).lower(): row for row in connection.execute(
            "SELECT id, name, email, role, title, department, manager_user_id, employment_type, started_at "
            "FROM users WHERE org_id = %s",
            (org_id,),
        ).fetchall()
    }
    #  The first row that names each email, for duplicates and forward references.
    first_row: Dict[str, int] = {}
    for number, cells in parsed.records:
        email = parsed.value(cells, "email").lower()
        if email and email not in first_row:
            first_row[email] = number
    created: Dict[str, int] = {}  # email of a row planned as a create, to its row
    role_checks: Dict[str, str] = {}

    def role_problem(role: str) -> str:
        if role not in role_checks:
            try:
                require_assignable(connection, actor, org_id, role)
                role_checks[role] = ""
            except (ValidationError, PermissionError_) as exc:
                role_checks[role] = exc.message
        return role_checks[role]

    def manager_ref(number: int, own_email: str, manager_email: str) -> Tuple[Optional[Tuple[str, str]], str]:
        """(("id", user id) or ("row", email of an earlier create), problem)."""
        wanted = manager_email.lower()
        if wanted == own_email:
            return None, "A person cannot manage themselves"
        if wanted in existing:
            return ("id", existing[wanted]["id"]), ""
        if wanted in created:
            return ("row", wanted), ""
        row = first_row.get(wanted)
        if row is not None and row > number:
            return None, "The manager %s is added on row %d, later in the file. Move their row above this one." % (
                _clip(wanted), row)
        if row is not None:
            return None, "The manager %s is on row %d, which has an error." % (_clip(wanted), row)
        return None, "No one in Personnel or earlier in the file has the manager email %s" % _clip(wanted)

    results: List[Dict[str, Any]] = []
    for number, cells in parsed.records:

        def value(column: str, cells: Sequence[str] = cells) -> str:
            text = parsed.value(cells, column)
            #  Every role key and employment type is lowercase; HR tools capitalize.
            return text.lower() if column in ("email", "manager_email", "role", "employment_type") else text

        name, email = value("name"), value("email")
        result: Dict[str, Any] = {"row": number, "email": email[:_ECHO], "name": name[:_ECHO],
                                  "action": "error", "messages": []}
        errors: List[str] = result["messages"]
        results.append(result)

        if any(cell.strip() for cell in cells[parsed.width:]):
            errors.append("This row has more cells than the header. Put quotes around any value that "
                          "contains a comma.")
        if email and first_row.get(email, number) < number:
            errors.append("Row %d already has this email address" % first_row[email])
        if errors:
            continue

        known = existing.get(email) if email else None
        if known is None:
            fields = people.new_person_fields({
                "name": name, "email": email, "title": value("title"), "department": value("department"),
                "employment_type": value("employment_type"),
            })
            errors.extend(message for _field, message in people.new_person_problems(fields))
            role = value("role").lower() or "employee"
            problem = role_problem(role)
            if problem:
                errors.append(problem)
            started_at = value("started_at") or None
            if started_at:
                problem = _date_problem(started_at)
                if problem:
                    errors.append(problem)
            manager = None
            if value("manager_email"):
                manager, problem = manager_ref(number, email, value("manager_email"))
                if problem:
                    errors.append(problem)
            if errors:
                continue
            created[email] = number
            result["action"] = "create"
            result["_apply"] = {"fields": fields, "role": role, "started_at": started_at, "manager": manager}
            continue

        if not update_existing:
            result["action"] = "skip"
            errors.append("Already in Personnel. Choose Update existing people to update their profile.")
            continue

        # Only the profile columns, and only cells that hold a value: a blank
        # cell leaves the current value alone rather than erasing it.
        profile = {column: value(column) for column in ("title", "department", "employment_type")
                   if value(column)}
        errors.extend(message for _field, message in people.profile_problems(profile))
        started_at = value("started_at")
        if started_at:
            problem = _date_problem(started_at)
            if problem:
                errors.append(problem)
        manager = None
        if value("manager_email"):
            manager, problem = manager_ref(number, email, value("manager_email"))
            if problem:
                errors.append(problem)
        if errors:
            continue

        changes: Dict[str, Any] = {
            column: text for column, text in profile.items() if text != (known[column] or "")
        }
        if started_at and str(known["started_at"] or "")[:10] != started_at:
            changes["started_at"] = started_at
        if manager is not None and not (manager[0] == "id" and manager[1] == known["manager_user_id"]):
            changes["manager_user_id"] = manager
        notes: List[str] = []
        role = value("role").lower()
        if role and role != known["role"]:
            notes.append("Role stays %s. An import never changes a role." % _clip(
                role_name(connection, org_id, known["role"])))
        if name and name != known["name"]:
            notes.append("Name stays %s. An import never changes a name." % _clip(known["name"]))
        if not changes:
            result["action"] = "skip"
            result["messages"] = ["Already up to date"] + notes
            continue
        labels = [_PROFILE_LABELS[column] for column in _PROFILE_LABELS if column in changes]
        result["action"] = "update"
        result["messages"] = ["Updates %s" % (
            labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " and " + labels[-1])] + notes
        result["_apply"] = {"id": known["id"], "changes": changes}
    return results


def _totals(results: List[Dict[str, Any]], blank: int) -> Dict[str, int]:
    totals = {action: 0 for action in ACTIONS}
    for result in results:
        totals[result["action"]] += 1
    return {"rows": len(results), **totals, "blank": blank}


def _response(results: List[Dict[str, Any]], parsed: _File, dry_run: bool, update_existing: bool,
              applied: bool) -> Dict[str, Any]:
    return {
        "dry_run": dry_run,
        "update_existing": update_existing,
        "applied": applied,
        "columns": [column for column in COLUMNS if column in parsed.index],
        "ignored_columns": parsed.ignored,
        "results": [{key: result[key] for key in ("row", "email", "name", "action", "messages")}
                    for result in results],
        "totals": _totals(results, parsed.blank),
    }


# --------------------------------------------------------------- applying


def _apply(connection, org_id: str, results: List[Dict[str, Any]]) -> None:
    """Applies planned rows in file order, so a manager added on an earlier
    row already exists when a later row points at them."""
    new_ids: Dict[str, str] = {}
    taken: set = set()

    def manager_id(reference: Optional[Tuple[str, str]]) -> Optional[str]:
        if reference is None:
            return None
        kind, key = reference
        return key if kind == "id" else new_ids[key]

    for result in results:
        plan = result.get("_apply")
        if plan is None:
            continue
        if result["action"] == "create":
            try:
                new_ids[plan["fields"]["email"]] = people.insert_candidate(
                    connection, org_id, plan["fields"], plan["role"], manager_id(plan["manager"]),
                    started_at=plan["started_at"], taken=taken,
                )
            except ConflictError as exc:
                raise ConflictError(
                    "Row %d: %s. Nothing was imported." % (result["row"], exc.message),
                    detail={"row": result["row"], "field": "email"},
                ) from None
        else:
            changes = dict(plan["changes"])
            if "manager_user_id" in changes:
                changes["manager_user_id"] = manager_id(changes["manager_user_id"])
            connection.execute(
                "UPDATE users SET %s WHERE id = %%s AND org_id = %%s" % ", ".join("%s = %%s" % key for key in changes),
                list(changes.values()) + [plan["id"], org_id],
            )


def import_people(
    store: AppStore, actor: Actor, org_id: str, text: Any, dry_run: bool = True, update_existing: bool = False,
) -> Dict[str, Any]:
    """Previews (`dry_run`) or applies a Personnel CSV. The result has one
    entry per data row plus totals, in the same shape either way."""
    if not actor.can("people:write"):
        raise PermissionError_("Role '%s' cannot import personnel" % actor.role, detail={"permission": "people:write"})
    parsed = _read(text)
    if dry_run:
        with store.read(org_id=org_id) as connection:
            results = _plan(connection, actor, org_id, parsed, update_existing)
        return _response(results, parsed, True, update_existing, applied=False)

    outcome: Dict[str, Any] = {}
    with store.write(
        actor, "person.import", "person", "csv-import", org_id=org_id,
        summary="Imported people from a CSV file", detail=outcome,
    ) as connection:
        results = _plan(connection, actor, org_id, parsed, update_existing)
        totals = _totals(results, parsed.blank)
        if totals["error"]:
            raise ValidationError(
                "%s an error. Nothing was imported." % _plural(totals["error"], "row has", "rows have"),
                detail={"import": _response(results, parsed, False, update_existing, applied=False)},
            )
        if not totals["create"] and not totals["update"]:
            raise ValidationError(
                "Nothing to import. Every row is already in Personnel or up to date.",
                detail={"import": _response(results, parsed, False, update_existing, applied=False)},
            )
        _apply(connection, org_id, results)
        #  Counts only. Filled in here and written with the audit event when the block ends.
        outcome.update({
            "rows": totals["rows"], "created": totals["create"], "updated": totals["update"],
            "skipped": totals["skip"], "blank_rows": totals["blank"], "update_existing": update_existing,
        })
    return _response(results, parsed, False, update_existing, applied=True)
