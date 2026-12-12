"""Answer library.

The vetted wording a company gives customers, with the records that back it.

Two rules carry the weight. An answer cannot be approved without at least one
source, for the same reason a control cannot be implemented pointing at nothing.
And editing the wording of an approved answer, or removing its last source,
demotes it to draft: approval belongs to the text that was read, not to the row.

    draft -> approved -> archived

Staleness is derived from the review date on every read, so an approved answer
past its review date reports that it needs review without a job to set a flag.
"""

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

SOURCE_KINDS = ("policy", "document", "control")

#  Words too common to say anything about what a question is asking.
STOPWORDS = frozenset("""
a about above after also an and any are as at be been before being below between
both by can company describe detail do does doing during each explain for from
has have how if in into is it its list may more most must not of on only or other
our over please provide same some such than that the their them then there these
this those to used using very we what when where which while who why will with
within you your
""".split())

#  Below both of these a match is noise: one common word in common is not a hint.
MIN_SHARED_TERMS = 2
MIN_SCORE = 0.25


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")[:120] or "answer"


def _add_months(stamp: str, months: int) -> str:
    moment = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    day = min(moment.day, [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1])
    return moment.replace(year=year, month=month, day=day).isoformat(timespec="seconds").replace("+00:00", "Z")


def _days_until(stamp: Optional[str]) -> Optional[int]:
    if not stamp:
        return None
    try:
        moment = datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None
    return (moment - datetime.now(timezone.utc)).days


#  Suffixes trimmed before comparison, longest first so 'ations' wins over 's'.
_SUFFIXES = ("ations", "ation", "ities", "ings", "ies", "ment", "tion", "ing", "ors",
             "ator", "ive", "ity", "ers", "ed", "es", "al", "er", "or", "s", "y")


def stem(word: str) -> str:
    """Crude symmetric normalization, not linguistics.

    'required' and 'require', 'administrative' and 'administrator' have to land on
    the same token or a paraphrased question matches nothing. Suffix trimming plus
    a short prefix gets that without a dictionary. It over-merges: 'policy' and
    'policies' is the point, but unrelated words will collide too. That is why the
    score and the matched words are both returned, and why nothing is auto-filled.
    """
    for suffix in _SUFFIXES:
        if len(word) > len(suffix) + 2 and word.endswith(suffix):
            word = word[: -len(suffix)]
            break
    return word.rstrip("e")[:6] or word[:6]


def tokens(text: str) -> Dict[str, str]:
    """Stem to the word it came from, for content words only."""
    found: Dict[str, str] = {}
    for word in re.findall(r"[a-z0-9]+", str(text).lower()):
        if len(word) > 2 and word not in STOPWORDS:
            found.setdefault(stem(word), word)
    return found


def _row(connection, org_id: str, answer_id: str):
    row = connection.execute(
        "SELECT * FROM answers WHERE id = %s AND org_id = %s", (answer_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No answer '%s'" % answer_id)
    return row


def _sources(connection, org_id: str, answer_id: str) -> List[Dict[str, Any]]:
    """Resolves each source to its current title, so a broken link is visible."""
    resolved: List[Dict[str, Any]] = []
    for link in connection.execute(
        "SELECT kind, ref_id, linked_at FROM answer_sources WHERE answer_id = %s AND org_id = %s "
        "ORDER BY kind, ref_id",
        (answer_id, org_id),
    ).fetchall():
        source: Dict[str, Any] = {"kind": link["kind"], "ref_id": link["ref_id"], "linked_at": link["linked_at"]}
        if link["kind"] == "policy":
            found = connection.execute(
                "SELECT title, status FROM policies WHERE id = %s AND org_id = %s", (link["ref_id"], org_id)
            ).fetchone()
            source["title"] = found["title"] if found else None
            source["detail"] = found["status"] if found else None
        elif link["kind"] == "document":
            found = connection.execute(
                "SELECT title, status FROM documents WHERE id = %s AND org_id = %s", (link["ref_id"], org_id)
            ).fetchone()
            source["title"] = found["title"] if found else None
            source["detail"] = found["status"] if found else None
        else:
            found = connection.execute(
                "SELECT code, title FROM controls WHERE id = %s AND org_id = %s", (link["ref_id"], org_id)
            ).fetchone()
            source["title"] = found["title"] if found else None
            source["detail"] = found["code"] if found else None
        source["missing"] = source["title"] is None
        resolved.append(source)
    return resolved


def live_source_count(connection, org_id: str, answer_id: str) -> int:
    """Sources whose record still exists.

    `answer_sources.ref_id` points at one of three tables, so it carries no
    foreign key and nothing cascades when the record it names is deleted. The
    count is therefore resolved rather than taken from the row count.
    """
    return len([item for item in _sources(connection, org_id, answer_id) if not item["missing"]])


def _shape(connection, row, actor: Actor, org_id: str) -> Dict[str, Any]:
    answer = dict(row)
    sources = _sources(connection, org_id, row["id"])
    owner = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["owner_user_id"], org_id)
    ).fetchone() if row["owner_user_id"] else None
    approver = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["approved_by_user_id"], org_id)
    ).fetchone() if row["approved_by_user_id"] else None
    used = connection.execute(
        "SELECT COUNT(*) AS n FROM questionnaire_items WHERE answer_id = %s AND org_id = %s",
        (row["id"], org_id),
    ).fetchone()["n"]

    remaining = _days_until(row["next_review_at"])
    approved = row["status"] == "approved"
    stale = approved and remaining is not None and remaining < 0
    live_sources = len([item for item in sources if not item["missing"]])
    # Approval rested on records that have since been deleted, so the stored
    # status no longer means what it says.
    unbacked = approved and live_sources == 0
    may_author = actor.can("answers:write")
    may_approve = actor.can("answers:approve")
    owns = row["owner_user_id"] is not None and row["owner_user_id"] == actor.user_id

    answer["owner_name"] = owner["name"] if owner else None
    answer["approved_by_name"] = approver["name"] if approver else None
    answer["sources"] = sources
    answer["source_count"] = len(sources)
    answer["live_source_count"] = live_sources
    answer["broken_source_count"] = len(sources) - live_sources
    answer["needs_backing"] = bool(unbacked)
    answer["used_count"] = used
    answer["days_until_review"] = remaining
    answer["needs_review"] = bool(stale)
    #  What a reader should trust: approved and current, approved but overdue for
    #  review, or not approved at all.
    answer["library_state"] = (
        "unbacked" if unbacked else "review_due" if stale
        else "approved" if approved else row["status"]
    )
    answer["can"] = {
        "edit": {"allowed": may_author and row["status"] != "archived",
                 "reason": "" if may_author else "Your role cannot edit library answers"},
        "link_source": {"allowed": may_author and row["status"] != "archived",
                        "reason": "" if may_author else "Your role cannot link sources"},
        "approve": _approve_permission(row, actor, sources, may_approve, owns),
        "archive": {"allowed": may_author and row["status"] != "archived",
                    "reason": "" if row["status"] != "archived" else "Answer is already archived"},
        "restore": {"allowed": may_author and row["status"] == "archived",
                    "reason": "" if row["status"] == "archived" else "Answer is not archived"},
        # An answer that was never approved and was never used can be removed.
        "delete": {
            "allowed": may_author and row["status"] == "draft" and not row["approved_at"] and used == 0,
            "reason": "" if row["status"] == "draft" and not row["approved_at"] and used == 0
            else ("Archive it instead, it has been approved before" if row["approved_at"]
                  else "It is used by %d questionnaire answer(s)" % used if used
                  else "Only a draft can be deleted"),
        },
    }
    return answer


def _approve_permission(
    row, actor: Actor, sources: List[Dict[str, Any]], may_approve: bool, owns: bool
) -> Dict[str, Any]:
    if not may_approve:
        return {"allowed": False, "reason": "An approver or admin must approve library wording"}
    if row["status"] == "approved":
        return {"allowed": False, "reason": "Answer is already approved"}
    if row["status"] == "archived":
        return {"allowed": False, "reason": "Restore the answer before approving it"}
    if not str(row["answer"] or "").strip():
        return {"allowed": False, "reason": "Write the answer before approving it"}
    live = [item for item in sources if not item["missing"]]
    if not live:
        return {"allowed": False, "reason": "Link a policy, document, or control that backs this answer"
                if not sources else "Every linked record has been deleted. Link one that still exists."}
    if owns:
        return {"allowed": False, "reason": "You own this answer. Segregation of duties requires a different approver."}
    return {"allowed": True, "reason": ""}


# ------------------------------------------------------------------------ reads


def list_answers(store: AppStore, actor: Actor, org_id: str, include_archived: bool = False) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM answers WHERE org_id = %s"
        params: List[Any] = [org_id]
        if not include_archived:
            query += " AND status != 'archived'"
        query += " ORDER BY category, question"
        return [_shape(connection, row, actor, org_id) for row in connection.execute(query, params).fetchall()]


def get_answer(store: AppStore, actor: Actor, org_id: str, answer_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, _row(connection, org_id, answer_id), actor, org_id)


def match_answers(store: AppStore, actor: Actor, org_id: str, prompt: str, limit: int = 5) -> List[Dict[str, Any]]:
    """Approved library answers ranked against a question, with the overlap shown.

    This is term overlap, not a language model. The score and the matched terms
    are both returned so the interface can say why a suggestion appeared instead
    of asking the reader to trust it.
    """
    asked = tokens(prompt)
    if not asked:
        return []
    matches: List[Dict[str, Any]] = []
    with store.read(org_id=org_id) as connection:
        for row in connection.execute(
            "SELECT * FROM answers WHERE org_id = %s AND status = 'approved'", (org_id,)
        ).fetchall():
            candidate = tokens(row["question"])
            shared = set(asked) & set(candidate)
            if not shared:
                continue
            # Dice coefficient: rewards overlap without letting a long library
            # question outrank a short exact one.
            score = 2 * len(shared) / (len(asked) + len(candidate))
            if len(shared) < MIN_SHARED_TERMS and score < MIN_SCORE:
                continue
            answer = _shape(connection, row, actor, org_id)
            answer["match_score"] = int(round(score * 100))
            # The library's own wording for each shared term, so the reader sees
            # what actually matched rather than a stem.
            answer["matched_terms"] = sorted(candidate[key] for key in shared)
            matches.append(answer)
    matches.sort(key=lambda item: (-item["match_score"], item["question"]))
    return matches[: max(1, min(limit, 20))]


# --------------------------------------------------------------------- mutations


def create_answer(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("answers:write"):
        raise PermissionError_("Role '%s' cannot add library answers" % actor.role)
    question = str(payload.get("question", "")).strip()
    if not question:
        raise ValidationError("An answer needs the question it answers", detail={"field": "question"})
    now = utc_now()
    cadence = int(payload.get("review_cadence_months") or 12)
    answer_id = _slugify(question)
    with store.write(
        actor, "answer.create", "answer", answer_id, org_id=org_id, summary="Added '%s'" % question[:80],
    ) as connection:
        if connection.execute(
            "SELECT 1 FROM answers WHERE id = %s AND org_id = %s", (answer_id, org_id)
        ).fetchone():
            raise ValidationError(
                "That question is already in the library", detail={"field": "question", "answer_id": answer_id}
            )
        connection.execute(
            "INSERT INTO answers (id, org_id, question, answer, category, status, owner_user_id, "
            "review_cadence_months, next_review_at, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, 'draft', %s, %s, %s, %s, %s, %s)",
            (
                answer_id, org_id, question, str(payload.get("answer", "")), str(payload.get("category", "General")),
                payload.get("owner_user_id") or actor.user_id, cadence, _add_months(now, cadence),
                str(payload.get("origin", "user")), now, now,
            ),
        )
    return get_answer(store, actor, org_id, answer_id)


def update_answer(store: AppStore, actor: Actor, org_id: str, answer_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    """Changing the wording of an approved answer withdraws its approval."""
    if not actor.can("answers:write"):
        raise PermissionError_("Role '%s' cannot edit library answers" % actor.role)
    allowed = ("question", "answer", "category", "owner_user_id", "review_cadence_months")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    with store.write(
        actor, "answer.update", "answer", answer_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": sorted(fields)},
    ) as connection:
        row = _row(connection, org_id, answer_id)
        if row["status"] == "archived":
            raise ConflictError("Answer '%s' is archived. Restore it before editing." % answer_id)
        if "owner_user_id" in fields and fields["owner_user_id"] and not connection.execute(
            "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1",
            (fields["owner_user_id"], org_id),
        ).fetchone():
            raise ValidationError("Owner is not an active user", detail={"field": "owner_user_id"})
        now = utc_now()
        rewording = "answer" in fields and str(fields["answer"]) != str(row["answer"])
        sets = ["%s = %%s" % key for key in fields]
        values: List[Any] = list(fields.values())
        if "review_cadence_months" in fields:
            sets.append("next_review_at = %s")
            values.append(_add_months(now, int(fields["review_cadence_months"] or 12)))
        if rewording and row["status"] == "approved":
            sets += ["status = 'draft'", "approved_by_user_id = NULL", "approved_at = NULL"]
        connection.execute(
            "UPDATE answers SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % ", ".join(sets),
            values + [now, answer_id, org_id],
        )
    return get_answer(store, actor, org_id, answer_id)


def link_source(store: AppStore, actor: Actor, org_id: str, answer_id: str, kind: str, ref_id: str) -> Dict[str, Any]:
    if not actor.can("answers:write"):
        raise PermissionError_("Role '%s' cannot link sources" % actor.role)
    if kind not in SOURCE_KINDS:
        raise ValidationError("Source kind must be one of %s" % ", ".join(SOURCE_KINDS), detail={"field": "kind"})
    table = {"policy": "policies", "document": "documents", "control": "controls"}[kind]
    with store.write(
        actor, "answer.link_source", "answer", answer_id, org_id=org_id,
        summary="Linked %s %s" % (kind, ref_id),
    ) as connection:
        row = _row(connection, org_id, answer_id)
        if row["status"] == "archived":
            raise ConflictError("Answer '%s' is archived" % answer_id)
        if not connection.execute(
            "SELECT 1 FROM %s WHERE id = %%s AND org_id = %%s" % table, (ref_id, org_id)
        ).fetchone():
            raise ValidationError("No %s '%s'" % (kind, ref_id), detail={"field": "ref_id"})
        connection.execute(
            "INSERT INTO answer_sources (answer_id, org_id, kind, ref_id, linked_at) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (answer_id, org_id, kind, ref_id, utc_now()),
        )
        connection.execute(
            "UPDATE answers SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), answer_id, org_id)
        )
    return get_answer(store, actor, org_id, answer_id)


def unlink_source(store: AppStore, actor: Actor, org_id: str, answer_id: str, kind: str, ref_id: str) -> Dict[str, Any]:
    """Removing the last source demotes an approved answer, as with controls."""
    if not actor.can("answers:write"):
        raise PermissionError_("Role '%s' cannot unlink sources" % actor.role)
    with store.write(
        actor, "answer.unlink_source", "answer", answer_id, org_id=org_id,
        summary="Unlinked %s %s" % (kind, ref_id),
    ) as connection:
        row = _row(connection, org_id, answer_id)
        connection.execute(
            "DELETE FROM answer_sources WHERE answer_id = %s AND org_id = %s AND kind = %s AND ref_id = %s",
            (answer_id, org_id, kind, ref_id),
        )
        if live_source_count(connection, org_id, answer_id) == 0 and row["status"] == "approved":
            connection.execute(
                "UPDATE answers SET status = 'draft', approved_by_user_id = NULL, approved_at = NULL, "
                "updated_at = %s WHERE id = %s AND org_id = %s",
                (utc_now(), answer_id, org_id),
            )
        else:
            connection.execute(
                "UPDATE answers SET updated_at = %s WHERE id = %s AND org_id = %s",
                (utc_now(), answer_id, org_id),
            )
    return get_answer(store, actor, org_id, answer_id)


def approve(store: AppStore, actor: Actor, org_id: str, answer_id: str) -> Dict[str, Any]:
    if not actor.can("answers:approve"):
        raise PermissionError_(
            "Role '%s' cannot approve library wording. An approver or admin must review it." % actor.role
        )
    with store.write(
        actor, "answer.approve", "answer", answer_id, org_id=org_id, summary="Approved by %s" % actor.name,
    ) as connection:
        row = _row(connection, org_id, answer_id)
        if row["status"] == "approved":
            raise ConflictError("Answer '%s' is already approved" % answer_id)
        if row["status"] == "archived":
            raise ConflictError("Restore '%s' before approving it" % answer_id)
        if not str(row["answer"] or "").strip():
            raise ConflictError("Write the answer for '%s' before approving it" % answer_id,
                                detail={"field": "answer"})
        if row["owner_user_id"] and row["owner_user_id"] == actor.user_id:
            raise PermissionError_(
                "You own this answer. Segregation of duties requires a different approver.",
                detail={"owner_user_id": row["owner_user_id"]},
            )
        if live_source_count(connection, org_id, answer_id) == 0:
            raise ConflictError(
                "Link a policy, document, or control that backs '%s' before approving it." % answer_id,
                detail={"field": "sources"},
            )
        now = utc_now()
        connection.execute(
            "UPDATE answers SET status = 'approved', approved_by_user_id = %s, approved_at = %s, "
            "next_review_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (actor.user_id, now, _add_months(now, int(row["review_cadence_months"] or 12)), now, answer_id, org_id),
        )
    return get_answer(store, actor, org_id, answer_id)


def archive(store: AppStore, actor: Actor, org_id: str, answer_id: str) -> Dict[str, Any]:
    if not actor.can("answers:write"):
        raise PermissionError_("Role '%s' cannot archive library answers" % actor.role)
    with store.write(actor, "answer.archive", "answer", answer_id, org_id=org_id, summary="Archived") as connection:
        row = _row(connection, org_id, answer_id)
        if row["status"] == "archived":
            raise ConflictError("Answer '%s' is already archived" % answer_id)
        connection.execute(
            "UPDATE answers SET status = 'archived', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), answer_id, org_id),
        )
    return get_answer(store, actor, org_id, answer_id)


def restore(store: AppStore, actor: Actor, org_id: str, answer_id: str) -> Dict[str, Any]:
    """Comes back as a draft. Approval has to be earned again."""
    if not actor.can("answers:write"):
        raise PermissionError_("Role '%s' cannot restore library answers" % actor.role)
    with store.write(
        actor, "answer.restore", "answer", answer_id, org_id=org_id, summary="Restored as draft",
    ) as connection:
        row = _row(connection, org_id, answer_id)
        if row["status"] != "archived":
            raise ConflictError("Answer '%s' is not archived" % answer_id)
        connection.execute(
            "UPDATE answers SET status = 'draft', approved_by_user_id = NULL, approved_at = NULL, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), answer_id, org_id),
        )
    return get_answer(store, actor, org_id, answer_id)


def delete_answer(store: AppStore, actor: Actor, org_id: str, answer_id: str) -> Dict[str, Any]:
    if not actor.can("answers:write"):
        raise PermissionError_("Role '%s' cannot delete library answers" % actor.role)
    with store.write(actor, "answer.delete", "answer", answer_id, org_id=org_id, summary="Deleted") as connection:
        row = _row(connection, org_id, answer_id)
        if row["status"] != "draft" or row["approved_at"]:
            raise ConflictError(
                "'%s' has been approved before. Archive it instead of deleting it." % answer_id
            )
        used = connection.execute(
            "SELECT COUNT(*) AS n FROM questionnaire_items WHERE answer_id = %s AND org_id = %s",
            (answer_id, org_id),
        ).fetchone()["n"]
        if used:
            raise ConflictError(
                "'%s' is used by %d questionnaire answer(s). Archive it instead." % (answer_id, used),
                detail={"used_count": used},
            )
        connection.execute("DELETE FROM answers WHERE id = %s AND org_id = %s", (answer_id, org_id))
    return {"deleted": answer_id}
