"""Customer security questionnaires.

A questionnaire is a list of questions someone outside the company asked. Each
item is answered, then approved, and the questionnaire cannot be submitted until
every item is approved. Progress is counted from item state on every read, so the
percentage shown can never disagree with the items underneath it.

    draft -> in_progress -> submitted

Answers may be pulled from the library, which records which library answer was
used. An answer written freehand can be promoted into the library afterwards, so
the library grows out of real work rather than being filled in first.

Questions can be imported from a CSV file the customer sent, and the questions
with their answers exported as CSV or JSON, the same two formats reports use.
"""

import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from src.appstore import answers as answer_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.spreadsheet import spreadsheet_safe
from src.appstore.store import Actor, AppStore, utc_now

KINDS = ("spreadsheet", "document", "portal")

EXPORT_FORMATS = ("csv", "json")
#  New questions one import may add. A file with more is imported in part and
#  the rest reported, so importing the same file again carries on from there.
IMPORT_LIMIT = 500
#  Questions one questionnaire may hold after an import, so a read stays bounded.
MAX_ITEMS = 2000
#  Longest question an import accepts; the page shows at most this much.
MAX_PROMPT_LENGTH = 2000
#  Header words that name a reference column, not the question text.
_REFERENCE_WORDS = frozenset({"id", "number", "no", "ref", "reference", "#"})


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")[:120] or "questionnaire"


def _days_until(stamp: Optional[str]) -> Optional[int]:
    if not stamp:
        return None
    try:
        moment = datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None
    return (moment - datetime.now(timezone.utc)).days


def _row(connection, org_id: str, questionnaire_id: str):
    row = connection.execute(
        "SELECT * FROM questionnaires WHERE id = %s AND org_id = %s", (questionnaire_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No questionnaire '%s'" % questionnaire_id)
    return row


def _item_row(connection, org_id: str, item_id: int):
    row = connection.execute(
        "SELECT * FROM questionnaire_items WHERE id = %s AND org_id = %s", (item_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No questionnaire item %s" % item_id)
    return row


def _shape_item(connection, org_id: str, row, actor: Actor, locked: bool) -> Dict[str, Any]:
    item = dict(row)
    drafter = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["drafted_by_user_id"], org_id)
    ).fetchone() if row["drafted_by_user_id"] else None
    approver = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["approved_by_user_id"], org_id)
    ).fetchone() if row["approved_by_user_id"] else None

    library: Optional[Dict[str, Any]] = None
    if row["answer_id"]:
        found = connection.execute(
            "SELECT id, question, answer, status FROM answers WHERE id = %s AND org_id = %s",
            (row["answer_id"], org_id),
        ).fetchone()
        if found:
            library = {
                "id": found["id"], "question": found["question"], "status": found["status"],
                # The library wording may have moved on since it was pulled in.
                "diverged": str(found["answer"]).strip() != str(row["response"]).strip(),
            }

    answered = bool(str(row["response"] or "").strip())
    may_author = actor.can("questionnaires:write")
    may_approve = actor.can("questionnaires:approve")
    #  A freehand answer to a question the library already holds cannot be
    #  promoted, so the control says that instead of failing on the attempt.
    in_library = None if row["answer_id"] else connection.execute(
        "SELECT id, status FROM answers WHERE question = %s AND org_id = %s", (row["prompt"], org_id)
    ).fetchone()

    item["drafted_by_name"] = drafter["name"] if drafter else None
    item["approved_by_name"] = approver["name"] if approver else None
    item["library"] = library
    item["from_library"] = library is not None
    item["can"] = {
        "answer": (
            {"allowed": True, "reason": ""} if may_author and not locked
            else {"allowed": False, "reason":
                  "Your role cannot answer questionnaires" if not may_author
                  else "The questionnaire is submitted"}
        ),
        "approve": (
            {"allowed": True, "reason": ""} if may_approve and answered and row["status"] != "approved" and not locked
            else {"allowed": False, "reason":
                  "An approver or admin must approve an answer" if not may_approve
                  else "The questionnaire is submitted" if locked
                  else "Answer the question before approving it" if not answered
                  else "Answer is already approved"}
        ),
        "promote": (
            {"allowed": True, "reason": ""}
            if may_author and answered and not row["answer_id"] and in_library is None
            else {"allowed": False, "reason":
                  "Your role cannot add library answers" if not may_author
                  else "Answer the question first" if not answered
                  else "This answer already came from the library" if row["answer_id"]
                  else "The library already holds this question as a %s answer" % in_library["status"]}
        ),
    }
    return item


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    record = dict(row)
    locked = row["status"] == "submitted"
    items = [
        _shape_item(connection, org_id, item, actor, locked)
        for item in connection.execute(
            "SELECT * FROM questionnaire_items WHERE questionnaire_id = %s AND org_id = %s ORDER BY position, id",
            (row["id"], org_id),
        ).fetchall()
    ]
    owner = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["owner_user_id"], org_id)
    ).fetchone() if row["owner_user_id"] else None
    submitter = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["submitted_by_user_id"], org_id)
    ).fetchone() if row["submitted_by_user_id"] else None

    approved = [item for item in items if item["status"] == "approved"]
    drafted = [item for item in items if item["status"] == "drafted"]
    unanswered = [item for item in items if item["status"] == "unanswered"]
    remaining = _days_until(row["due_at"])
    may_approve = actor.can("questionnaires:approve")
    may_author = actor.can("questionnaires:write")

    record["owner_name"] = owner["name"] if owner else None
    record["submitted_by_name"] = submitter["name"] if submitter else None
    record["items"] = items
    record["item_total"] = len(items)
    record["item_approved"] = len(approved)
    record["item_drafted"] = len(drafted)
    record["item_unanswered"] = len(unanswered)
    record["from_library_count"] = len([item for item in items if item["from_library"]])
    #  Derived, never stored: an approved answer is the only kind that counts.
    record["progress_percent"] = int(round(len(approved) / len(items) * 100)) if items else 0
    record["days_until_due"] = remaining
    record["is_overdue"] = bool(row["status"] != "submitted" and remaining is not None and remaining < 0)
    record["can"] = {
        "edit": {"allowed": may_author and not locked,
                 "reason": "" if may_author else "Your role cannot edit questionnaires"},
        "add_item": {"allowed": may_author and not locked,
                     "reason": "" if not locked else "The questionnaire is submitted"},
        "submit": _submit_permission(row, may_approve, len(items), len(approved)),
        "reopen": {"allowed": may_author and locked,
                   "reason": "" if locked else "The questionnaire has not been submitted"},
        "delete": {"allowed": may_author and not locked,
                   "reason": "" if not locked else "A submitted questionnaire is kept as a record"},
    }
    return record


def _submit_permission(row, may_approve: bool, total: int, approved: int) -> Dict[str, Any]:
    if row["status"] == "submitted":
        return {"allowed": False, "reason": "Already submitted"}
    if not may_approve:
        return {"allowed": False, "reason": "An approver or admin sends a questionnaire to a customer"}
    if total == 0:
        return {"allowed": False, "reason": "Add the questions first"}
    if approved < total:
        return {"allowed": False, "reason": "%d of %d answers still need approval" % (total - approved, total)}
    return {"allowed": True, "reason": ""}


# ------------------------------------------------------------------------ reads


def list_questionnaires(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        return [
            _shape(connection, org_id, row, actor)
            for row in connection.execute(
                "SELECT * FROM questionnaires WHERE org_id = %s ORDER BY "
                "CASE status WHEN 'submitted' THEN 1 ELSE 0 END, COALESCE(due_at, '9999'), title",
                (org_id,),
            ).fetchall()
        ]


def get_questionnaire(store: AppStore, actor: Actor, org_id: str, questionnaire_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, questionnaire_id), actor)


def suggest_for_item(store: AppStore, actor: Actor, org_id: str, item_id: int, limit: int = 5) -> Dict[str, Any]:
    """Library matches for one question, with the overlap that produced them."""
    with store.read(org_id=org_id) as connection:
        row = _item_row(connection, org_id, item_id)
        prompt = row["prompt"]
    return {
        "item_id": item_id,
        "prompt": prompt,
        "matches": answer_api.match_answers(store, actor, org_id, prompt, limit),
    }


# --------------------------------------------------------------------- mutations


def create_questionnaire(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot add questionnaires" % actor.role)
    title = str(payload.get("title", "")).strip()
    if not title:
        raise ValidationError("A questionnaire needs a title", detail={"field": "title"})
    kind = str(payload.get("kind", "document")).strip().lower()
    if kind not in KINDS:
        raise ValidationError("Kind must be one of %s" % ", ".join(KINDS), detail={"field": "kind"})
    prompts = payload.get("prompts", [])
    if not isinstance(prompts, list) or not all(isinstance(item, str) for item in prompts):
        raise ValidationError("'prompts' must be a list of strings", detail={"field": "prompts"})

    now = utc_now()
    questionnaire_id = _slugify(title)
    with store.write(
        actor, "questionnaire.create", "questionnaire", questionnaire_id, org_id=org_id,
        summary="Added '%s'" % title[:80],
    ) as connection:
        if connection.execute(
            "SELECT 1 FROM questionnaires WHERE id = %s AND org_id = %s", (questionnaire_id, org_id)
        ).fetchone():
            raise ValidationError("A questionnaire with that title already exists", detail={"field": "title"})
        connection.execute(
            "INSERT INTO questionnaires (id, org_id, title, requester, kind, owner_user_id, status, note, due_at, "
            "origin, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, %s, 'draft', %s, %s, %s, %s, %s)",
            (
                questionnaire_id, org_id, title, str(payload.get("requester", "")), kind,
                payload.get("owner_user_id") or actor.user_id, str(payload.get("note", "")),
                payload.get("due_at"), str(payload.get("origin", "user")), now, now,
            ),
        )
        for position, text in enumerate(item.strip() for item in prompts):
            if not text:
                continue
            connection.execute(
                "INSERT INTO questionnaire_items (questionnaire_id, org_id, position, prompt, status, "
                "created_at, updated_at) VALUES (%s, %s, %s, %s, 'unanswered', %s, %s)",
                (questionnaire_id, org_id, position, text, now, now),
            )
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def update_questionnaire(
    store: AppStore, actor: Actor, org_id: str, questionnaire_id: str, patch: Dict[str, Any]
) -> Dict[str, Any]:
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot edit questionnaires" % actor.role)
    allowed = ("title", "requester", "kind", "owner_user_id", "note", "due_at")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    if "kind" in fields and str(fields["kind"]).lower() not in KINDS:
        raise ValidationError("Unknown kind", detail={"field": "kind"})
    with store.write(
        actor, "questionnaire.update", "questionnaire", questionnaire_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": sorted(fields)},
    ) as connection:
        row = _row(connection, org_id, questionnaire_id)
        if row["status"] == "submitted":
            raise ConflictError("'%s' is submitted. Reopen it before editing." % questionnaire_id)
        if "owner_user_id" in fields and fields["owner_user_id"] and not connection.execute(
            "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1",
            (fields["owner_user_id"], org_id),
        ).fetchone():
            raise ValidationError("Owner is not an active user", detail={"field": "owner_user_id"})
        connection.execute(
            "UPDATE questionnaires SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s"
            % ", ".join("%s = %%s" % key for key in fields),
            list(fields.values()) + [utc_now(), questionnaire_id, org_id],
        )
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def _open_for_questions(connection, org_id: str, questionnaire_id: str):
    """The questionnaire row, refusing one that was already sent."""
    row = _row(connection, org_id, questionnaire_id)
    if row["status"] == "submitted":
        raise ConflictError("'%s' is submitted" % questionnaire_id)
    return row


def _append_items(connection, org_id: str, questionnaire_id: str, prompts: Sequence[str]) -> None:
    """Appends unanswered questions after the last one, in the order given."""
    if not prompts:
        return
    position = connection.execute(
        "SELECT COALESCE(MAX(position), -1) + 1 AS next FROM questionnaire_items "
        "WHERE questionnaire_id = %s AND org_id = %s",
        (questionnaire_id, org_id),
    ).fetchone()["next"]
    now = utc_now()
    for offset, prompt in enumerate(prompts):
        connection.execute(
            "INSERT INTO questionnaire_items (questionnaire_id, org_id, position, prompt, status, "
            "created_at, updated_at) VALUES (%s, %s, %s, %s, 'unanswered', %s, %s)",
            (questionnaire_id, org_id, position + offset, prompt, now, now),
        )
    connection.execute(
        "UPDATE questionnaires SET updated_at = %s WHERE id = %s AND org_id = %s",
        (now, questionnaire_id, org_id),
    )


def add_item(store: AppStore, actor: Actor, org_id: str, questionnaire_id: str, prompt: str) -> Dict[str, Any]:
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot add questions" % actor.role)
    prompt = str(prompt).strip()
    if not prompt:
        raise ValidationError("A question needs text", detail={"field": "prompt"})
    with store.write(
        actor, "questionnaire.add_item", "questionnaire", questionnaire_id, org_id=org_id,
        summary="Added a question",
    ) as connection:
        _open_for_questions(connection, org_id, questionnaire_id)
        _append_items(connection, org_id, questionnaire_id, [prompt])
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def _question_key(text: str) -> str:
    """Two questions are the same when they differ only in case or spacing."""
    return " ".join(text.split()).casefold()


def _question_column(header: Sequence[str]) -> Optional[int]:
    """Which column of a header row holds the question text, if it is a header.

    A cell named "Question" or "Questions" wins; otherwise a short cell such as
    "Customer question" or "Question text". "Question ID" or "Question #" name a
    reference column, and a cell ending in "?" is a question, not a header.
    """
    names = [re.sub(r"[^a-z0-9#]+", " ", str(cell).lower()).strip() for cell in header]
    for index, name in enumerate(names):
        if name in ("question", "questions"):
            return index
    for index, (name, cell) in enumerate(zip(names, header)):
        words = name.replace("#", " # ").split()
        if (
            ({"question", "questions"} & set(words)) and len(words) <= 3
            and not (_REFERENCE_WORDS & set(words)) and not str(cell).strip().endswith("?")
        ):
            return index
    return None


def _parse_questions(text: str) -> Tuple[List[str], int]:
    """(question cells in file order, rows with no question) from CSV text."""
    if text.startswith("﻿"):
        text = text[1:]  # the byte order mark a spreadsheet writes first
    try:
        rows = list(csv.reader(io.StringIO(text, newline="")))
    except csv.Error as exc:
        raise ValidationError("The file is not a readable CSV: %s" % exc, detail={"field": "csv"})
    column = _question_column(rows[0]) if rows else None
    if column is None:
        column = 0
    else:
        rows = rows[1:]
    questions: List[str] = []
    blank = 0
    for row in rows:
        cell = row[column].strip() if column < len(row) else ""
        if not cell:
            blank += 1
            continue
        if len(cell) > MAX_PROMPT_LENGTH:
            raise ValidationError(
                "A question in the file is longer than %d characters. Shorten it and import again." % MAX_PROMPT_LENGTH,
                detail={"field": "csv"},
            )
        questions.append(cell)
    return questions, blank


def import_items(store: AppStore, actor: Actor, org_id: str, questionnaire_id: str, text: Any) -> Dict[str, Any]:
    """Adds the questions in a CSV file, skipping blanks and ones already held.

    One transaction and one audit event for the whole file, so an import either
    lands completely or not at all.
    """
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot add questions" % actor.role)
    if not isinstance(text, str):
        raise ValidationError("'csv' must be the text of the file", detail={"field": "csv"})
    questions, blank = _parse_questions(text)

    outcome: Dict[str, Any] = {}
    with store.write(
        actor, "questionnaire.import_items", "questionnaire", questionnaire_id, org_id=org_id,
        summary="Imported questions from a CSV file", detail=outcome,
    ) as connection:
        _open_for_questions(connection, org_id, questionnaire_id)
        held = [
            row["prompt"] for row in connection.execute(
                "SELECT prompt FROM questionnaire_items WHERE questionnaire_id = %s AND org_id = %s",
                (questionnaire_id, org_id),
            ).fetchall()
        ]
        seen = {_question_key(prompt) for prompt in held}
        fresh: List[str] = []
        duplicates = 0
        for question in questions:
            key = _question_key(question)
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            fresh.append(question)
        room = max(0, min(IMPORT_LIMIT, MAX_ITEMS - len(held)))
        added = fresh[:room]
        _append_items(connection, org_id, questionnaire_id, added)
        #  Filled in here and written with the audit event when the block ends.
        outcome.update({
            "added": len(added), "skipped_duplicates": duplicates, "skipped_blank": blank,
            "skipped_over_limit": len(fresh) - len(added),
        })
    return {"questionnaire": get_questionnaire(store, actor, org_id, questionnaire_id), **outcome}


def _spreadsheet_safe(value: Any) -> str:
    """A cell a spreadsheet will show as text rather than run as a formula."""
    return spreadsheet_safe("" if value is None else str(value))


EXPORT_COLUMNS: List[Tuple[str, Callable[[Dict[str, Any]], Any]]] = [
    ("Question", lambda item: item["prompt"]),
    ("Answer", lambda item: item["response"]),
    ("Status", lambda item: item["status"]),
    ("Approved by", lambda item: item["approved_by_name"]),
    ("Approved at", lambda item: item["approved_at"]),
    ("Library answer", lambda item: item["answer_id"]),
]


def export_questionnaire(
    store: AppStore, actor: Actor, org_id: str, questionnaire_id: str, fmt: str
) -> Dict[str, Any]:
    """The questions and their answers as file content, built from live records.

    Same envelope as a generated report: `content` is the file, `meta` says what
    it is. A sample questionnaire says so, so it never passes for a real reply.
    """
    if not actor.can("questionnaires:read"):
        raise PermissionError_("Role '%s' cannot read questionnaires" % actor.role)
    if fmt not in EXPORT_FORMATS:
        raise ValidationError("Format must be csv or json", detail={"field": "format"})
    record = get_questionnaire(store, actor, org_id, questionnaire_id)
    records = [{name: getter(item) for name, getter in EXPORT_COLUMNS} for item in record["items"]]
    now = utc_now()
    meta = {
        "questionnaire_id": record["id"], "title": record["title"], "requester": record["requester"],
        "status": record["status"], "generated_at": now, "generated_by": actor.name,
        "row_count": len(records), "approved_count": record["item_approved"], "origin": record["origin"],
        "note": (
            "Sample questionnaire. Demonstration data, not a reply to a customer."
            if record["origin"] == "sample"
            else "Generated from live questionnaire records. Only approved answers are ready to send."
        ),
    }
    if fmt == "json":
        content = json.dumps({"questionnaire": meta, "rows": records}, ensure_ascii=False, indent=2, default=str)
    else:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow([name for name, _ in EXPORT_COLUMNS])
        for row in records:
            writer.writerow([_spreadsheet_safe(value) for value in row.values()])
        content = buffer.getvalue()
    return {
        "content": content, "format": fmt,
        "filename": "nullexpert-questionnaire-%s-%s.%s" % (record["id"], now[:10], fmt),
        "meta": meta,
    }


def answer_item(
    store: AppStore, actor: Actor, org_id: str, item_id: int, response: str, answer_id: Optional[str] = None
) -> Dict[str, Any]:
    """Writes a response. Answering again withdraws any approval it had."""
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot answer questionnaires" % actor.role)
    response = str(response)
    if not response.strip():
        raise ValidationError("Write the answer", detail={"field": "response"})
    with store.write(
        actor, "questionnaire.answer", "questionnaire_item", str(item_id), org_id=org_id, summary="Answered",
    ) as connection:
        item = _item_row(connection, org_id, item_id)
        parent = _row(connection, org_id, item["questionnaire_id"])
        if parent["status"] == "submitted":
            raise ConflictError("'%s' is submitted. Reopen it before changing answers." % parent["id"])
        if answer_id is not None:
            library = connection.execute(
                "SELECT status FROM answers WHERE id = %s AND org_id = %s", (answer_id, org_id)
            ).fetchone()
            if library is None:
                raise ValidationError("No library answer '%s'" % answer_id, detail={"field": "answer_id"})
            if library["status"] != "approved":
                raise ConflictError(
                    "Library answer '%s' is %s. Only approved wording can be reused."
                    % (answer_id, library["status"]),
                    detail={"field": "answer_id"},
                )
        now = utc_now()
        connection.execute(
            "UPDATE questionnaire_items SET response = %s, answer_id = %s, status = 'drafted', "
            "drafted_by_user_id = %s, approved_by_user_id = NULL, approved_at = NULL, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (response, answer_id, actor.user_id, now, item_id, org_id),
        )
        if parent["status"] == "draft":
            connection.execute(
                "UPDATE questionnaires SET status = 'in_progress', updated_at = %s WHERE id = %s AND org_id = %s",
                (now, parent["id"], org_id),
            )
        else:
            connection.execute(
                "UPDATE questionnaires SET updated_at = %s WHERE id = %s AND org_id = %s",
                (now, parent["id"], org_id),
            )
        questionnaire_id = parent["id"]
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def approve_item(store: AppStore, actor: Actor, org_id: str, item_id: int) -> Dict[str, Any]:
    if not actor.can("questionnaires:approve"):
        raise PermissionError_(
            "Role '%s' cannot approve an answer to a customer. An approver or admin must review it." % actor.role
        )
    with store.write(
        actor, "questionnaire.approve_item", "questionnaire_item", str(item_id), org_id=org_id,
        summary="Approved by %s" % actor.name,
    ) as connection:
        item = _item_row(connection, org_id, item_id)
        parent = _row(connection, org_id, item["questionnaire_id"])
        if parent["status"] == "submitted":
            raise ConflictError("'%s' is already submitted" % parent["id"])
        if not str(item["response"] or "").strip():
            raise ConflictError("Answer the question before approving it", detail={"field": "response"})
        if item["status"] == "approved":
            raise ConflictError("That answer is already approved")
        now = utc_now()
        connection.execute(
            "UPDATE questionnaire_items SET status = 'approved', approved_by_user_id = %s, approved_at = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (actor.user_id, now, now, item_id, org_id),
        )
        connection.execute(
            "UPDATE questionnaires SET updated_at = %s WHERE id = %s AND org_id = %s",
            (now, parent["id"], org_id),
        )
        questionnaire_id = parent["id"]
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def promote_item(store: AppStore, actor: Actor, org_id: str, item_id: int, category: str = "General") -> Dict[str, Any]:
    """Copies a freehand answer into the library as a draft, and links it back.

    The new library record starts as a draft with no sources, so it still has to
    earn approval. Promotion captures wording, not authority.
    """
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot add library answers" % actor.role)
    with store.read(org_id=org_id) as connection:
        item = _item_row(connection, org_id, item_id)
        if not str(item["response"] or "").strip():
            raise ConflictError("Answer the question before adding it to the library")
        if item["answer_id"]:
            raise ConflictError("That answer already came from the library '%s'" % item["answer_id"])
        prompt, response, questionnaire_id = item["prompt"], item["response"], item["questionnaire_id"]
        # The library may already hold this question, typically because the
        # wording here was written freehand while an entry existed in draft.
        # Say so and point at it rather than reporting a duplicate slug.
        existing = connection.execute(
            "SELECT id, status FROM answers WHERE question = %s AND org_id = %s", (prompt, org_id)
        ).fetchone()
    if existing:
        raise ConflictError(
            "'%s' is already in the library as a %s answer. Reuse or approve that entry instead of "
            "adding a second copy." % (prompt[:60], existing["status"]),
            detail={"answer_id": existing["id"], "status": existing["status"]},
        )

    created = answer_api.create_answer(store, actor, org_id, {
        "question": prompt, "answer": response, "category": category,
    })
    with store.write(
        actor, "questionnaire.promote_item", "questionnaire_item", str(item_id), org_id=org_id,
        summary="Added to the library as '%s'" % created["id"],
    ) as connection:
        connection.execute(
            "UPDATE questionnaire_items SET answer_id = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (created["id"], utc_now(), item_id, org_id),
        )
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def submit(store: AppStore, actor: Actor, org_id: str, questionnaire_id: str) -> Dict[str, Any]:
    """Blocked until every answer is approved. This is the gate that matters."""
    if not actor.can("questionnaires:approve"):
        raise PermissionError_(
            "Role '%s' cannot send a questionnaire to a customer. An approver or admin must." % actor.role
        )
    with store.write(
        actor, "questionnaire.submit", "questionnaire", questionnaire_id, org_id=org_id,
        summary="Submitted by %s" % actor.name,
    ) as connection:
        row = _row(connection, org_id, questionnaire_id)
        if row["status"] == "submitted":
            raise ConflictError("'%s' is already submitted" % questionnaire_id)
        counts = connection.execute(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS approved "
            "FROM questionnaire_items WHERE questionnaire_id = %s AND org_id = %s",
            (questionnaire_id, org_id),
        ).fetchone()
        total, approved = counts["total"], counts["approved"] or 0
        if total == 0:
            raise ConflictError("'%s' has no questions" % questionnaire_id)
        if approved < total:
            raise ConflictError(
                "%d of %d answers still need approval on '%s'." % (total - approved, total, questionnaire_id),
                detail={"total": total, "approved": approved},
            )
        now = utc_now()
        connection.execute(
            "UPDATE questionnaires SET status = 'submitted', submitted_at = %s, submitted_by_user_id = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, now, questionnaire_id, org_id),
        )
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def reopen(store: AppStore, actor: Actor, org_id: str, questionnaire_id: str) -> Dict[str, Any]:
    """Keeps the approvals on the individual answers, which are still valid."""
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot reopen questionnaires" % actor.role)
    with store.write(
        actor, "questionnaire.reopen", "questionnaire", questionnaire_id, org_id=org_id, summary="Reopened",
    ) as connection:
        row = _row(connection, org_id, questionnaire_id)
        if row["status"] != "submitted":
            raise ConflictError("'%s' is not submitted" % questionnaire_id)
        connection.execute(
            "UPDATE questionnaires SET status = 'in_progress', submitted_at = NULL, "
            "submitted_by_user_id = NULL, updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), questionnaire_id, org_id),
        )
    return get_questionnaire(store, actor, org_id, questionnaire_id)


def delete_questionnaire(store: AppStore, actor: Actor, org_id: str, questionnaire_id: str) -> Dict[str, Any]:
    if not actor.can("questionnaires:write"):
        raise PermissionError_("Role '%s' cannot delete questionnaires" % actor.role)
    with store.write(
        actor, "questionnaire.delete", "questionnaire", questionnaire_id, org_id=org_id, summary="Deleted",
    ) as connection:
        row = _row(connection, org_id, questionnaire_id)
        if row["status"] == "submitted":
            raise ConflictError(
                "'%s' was sent to a customer and is kept as a record." % questionnaire_id
            )
        connection.execute("DELETE FROM questionnaires WHERE id = %s AND org_id = %s", (questionnaire_id, org_id))
    return {"deleted": questionnaire_id}
