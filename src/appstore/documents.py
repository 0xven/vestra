"""Evidence documents.

A document records what a piece of evidence is, when it was collected, and when
it stops being current. Content can be held inline, and the file itself (a PDF,
screenshot, or export) can be attached through `src.appstore.document_files`;
`files` in the shape lists what is attached, and an empty list says so.

    draft -> current -> expired -> archived
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, public_user, utc_now

EXPIRY_WARNING_DAYS = 30


def _slugify(text: str) -> str:
    import re
    slug = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")
    return slug or "document"


def _add_months(stamp: str, months: int) -> str:
    moment = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    day = min(moment.day, [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1])
    return moment.replace(year=year, month=month, day=day).isoformat(timespec="seconds").replace("+00:00", "Z")


def _days_between(later: str, earlier: str) -> int:
    a = datetime.strptime(later[:19], "%Y-%m-%dT%H:%M:%S")
    b = datetime.strptime(earlier[:19], "%Y-%m-%dT%H:%M:%S")
    return (a - b).days


def _row(connection, org_id: str, document_id: str):
    row = connection.execute(
        "SELECT * FROM documents WHERE id = %s AND org_id = %s", (document_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No document with id '%s'" % document_id)
    return row


def expiry_state(row) -> Tuple[str, Optional[int], bool]:
    """(effective status, days until expiry, is expiring) for one document row.

    The one derivation the Documents page and the notification center read, so
    a document the page calls expired is expired in the bell too.
    """
    days = _days_between(row["expires_at"], utc_now()) if row["expires_at"] else None
    # A document past its expiry is expired regardless of the stored status. The
    # stored value is intent; this is fact.
    effective = row["status"]
    if effective == "current" and days is not None and days < 0:
        effective = "expired"
    return effective, days, days is not None and 0 <= days <= EXPIRY_WARNING_DAYS


def _shape_many(connection, rows: List[Any], actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    if not rows:
        return []

    doc_ids = [str(row["id"]) for row in rows]

    owner_ids = sorted({str(row["owner_user_id"]) for row in rows if row.get("owner_user_id")})
    owners_by_id: Dict[str, Dict[str, Any]] = {}
    if owner_ids:
        for user_row in connection.execute(
            "SELECT id, name FROM users WHERE id = ANY(%s) AND org_id = %s",
            (owner_ids, org_id),
        ).fetchall():
            safe = public_user(user_row)
            if safe:
                owners_by_id[str(safe["id"])] = safe

    controls_by_doc: Dict[str, List[Dict[str, Any]]] = {}
    for item in connection.execute(
        "SELECT cd.document_id, c.id, c.code, c.title "
        "FROM control_documents cd "
        "JOIN controls c ON c.id = cd.control_id AND c.org_id = cd.org_id "
        "WHERE cd.document_id = ANY(%s) AND cd.org_id = %s "
        "ORDER BY c.code",
        (doc_ids, org_id),
    ).fetchall():
        controls_by_doc.setdefault(str(item["document_id"]), []).append({
            "id": item["id"],
            "code": item["code"],
            "title": item["title"],
        })

    requests_by_doc: Dict[str, int] = {}
    for item in connection.execute(
        "SELECT document_id, COUNT(*) AS n "
        "FROM information_request_documents "
        "WHERE document_id = ANY(%s) AND org_id = %s "
        "GROUP BY document_id",
        (doc_ids, org_id),
    ).fetchall():
        requests_by_doc[str(item["document_id"])] = int(item["n"])

    files_by_doc: Dict[str, List[Dict[str, Any]]] = {}
    for item in connection.execute(
        "SELECT f.id, f.document_id, f.filename, f.content_type, f.size_bytes, f.sha256, "
        "f.uploaded_by_user_id, f.uploaded_at, u.name AS uploaded_by_name "
        "FROM document_files f "
        "LEFT JOIN users u ON u.id = f.uploaded_by_user_id AND u.org_id = f.org_id "
        "WHERE f.document_id = ANY(%s) AND f.org_id = %s "
        "ORDER BY f.uploaded_at, f.id",
        (doc_ids, org_id),
    ).fetchall():
        files_by_doc.setdefault(str(item["document_id"]), []).append({
            "id": item["id"],
            "document_id": item["document_id"],
            "filename": item["filename"],
            "content_type": item["content_type"],
            "size_bytes": item["size_bytes"],
            "sha256": item["sha256"],
            "uploaded_by_user_id": item["uploaded_by_user_id"],
            "uploaded_by_name": item["uploaded_by_name"],
            "uploaded_at": item["uploaded_at"],
        })

    may_write = actor.can("documents:write")
    shaped: List[Dict[str, Any]] = []
    for row in rows:
        document = dict(row)
        doc_id = str(row["id"])
        owner = owners_by_id.get(str(row["owner_user_id"])) if row.get("owner_user_id") else None
        controls = controls_by_doc.get(doc_id, [])
        requests = requests_by_doc.get(doc_id, 0)
        files = files_by_doc.get(doc_id, [])

        effective, days, expiring = expiry_state(row)

        document["owner_name"] = owner["name"] if owner else None
        document["controls"] = controls
        document["control_count"] = len(controls)
        document["request_count"] = requests
        document["effective_status"] = effective
        document["days_until_expiry"] = days
        document["is_expiring"] = expiring
        document["has_file"] = bool(str(row["source_name"] or "").strip())
        document["files"] = files
        document["file_count"] = len(files)
        document["can"] = {
            "edit": {"allowed": may_write and row["status"] != "archived",
                     "reason": "" if may_write else "Your role cannot edit documents"},
            "activate": {"allowed": may_write and row["status"] == "draft",
                         "reason": "" if row["status"] == "draft" else "Only a draft can be made current"},
            "renew": {"allowed": may_write and effective in {"current", "expired"},
                      "reason": "" if effective in {"current", "expired"} else "Only a current or expired document can be renewed"},
            "archive": {"allowed": may_write and row["status"] != "archived",
                        "reason": "" if row["status"] != "archived" else "Already archived"},
            "restore": {"allowed": may_write and row["status"] == "archived",
                        "reason": "" if row["status"] == "archived" else "Document is not archived"},
            "delete": ({"allowed": True, "reason": ""}
                       if row["status"] == "draft" and not controls and requests == 0
                       else {"allowed": False,
                             "reason": "Only an unlinked draft can be deleted. Archive instead to keep the audit trail."}),
            "attach_file": {"allowed": may_write and row["status"] != "archived",
                            "reason": "Your role cannot attach files" if not may_write
                            else "Restore the document before attaching files" if row["status"] == "archived" else ""},
            "delete_file": {"allowed": may_write and row["status"] == "draft",
                            "reason": "Your role cannot remove files" if not may_write
                            else "" if row["status"] == "draft"
                            else "A file is evidence once its document has been made current"},
        }
        shaped.append(document)
    return shaped


def _shape(connection, row, actor: Actor, org_id: str) -> Dict[str, Any]:
    return _shape_many(connection, [row], actor, org_id)[0]


# ------------------------------------------------------------------------ reads


def list_documents(store: AppStore, actor: Actor, org_id: str, include_archived: bool = False) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM documents WHERE org_id = %s"
        params: List[Any] = [org_id]
        if not include_archived:
            query += " AND status != 'archived'"
        query += " ORDER BY updated_at DESC"
        rows = connection.execute(query, params).fetchall()
        return _shape_many(connection, rows, actor, org_id)


def get_document(store: AppStore, actor: Actor, org_id: str, document_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, _row(connection, org_id, document_id), actor, org_id)


# --------------------------------------------------------------------- mutations


def create_document(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot create documents" % actor.role)
    title = str(payload.get("title", "")).strip()
    if not title:
        raise ValidationError("A document needs a title", detail={"field": "title"})
    now = utc_now()
    cadence = int(payload.get("review_cadence_months", 12) or 12)
    base = _slugify(title)

    with store.write(
        actor, "document.create", "document", base, org_id=org_id, summary="Created document '%s'" % title,
    ) as connection:
        slug, suffix = base, 2
        while connection.execute(
            "SELECT 1 FROM documents WHERE id = %s AND org_id = %s", (slug, org_id)
        ).fetchone():
            slug, suffix = "%s-%d" % (base, suffix), suffix + 1
        connection.execute(
            "INSERT INTO documents (id, org_id, title, category, description, owner_user_id, status, content, "
            "source_name, external_url, review_cadence_months, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, 'draft', %s, %s, %s, %s, %s, %s, %s)",
            (
                slug, org_id, title, str(payload.get("category", "Evidence")), str(payload.get("description", "")),
                payload.get("owner_user_id") or actor.user_id, str(payload.get("content", "")),
                str(payload.get("source_name", "")), str(payload.get("external_url", "")),
                cadence, str(payload.get("origin", "user")), now, now,
            ),
        )
    return get_document(store, actor, org_id, slug)


def update_document(store: AppStore, actor: Actor, org_id: str, document_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot edit documents" % actor.role)
    allowed = ("title", "category", "description", "owner_user_id", "content", "source_name",
               "external_url", "review_cadence_months")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    with store.write(
        actor, "document.update", "document", document_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": fields},
    ) as connection:
        row = _row(connection, org_id, document_id)
        if row["status"] == "archived":
            raise ConflictError("Document '%s' is archived" % document_id)
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE documents SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), document_id, org_id],
        )
    return get_document(store, actor, org_id, document_id)


def activate(store: AppStore, actor: Actor, org_id: str, document_id: str, effective_at: Optional[str] = None) -> Dict[str, Any]:
    """Makes a draft the current evidence and sets its expiry from the cadence."""
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot activate documents" % actor.role)
    with store.write(
        actor, "document.activate", "document", document_id, org_id=org_id, summary="Marked current",
    ) as connection:
        row = _row(connection, org_id, document_id)
        if row["status"] != "draft":
            raise ConflictError(
                "Only a draft can be made current. '%s' is %s." % (document_id, row["status"]),
                detail={"status": row["status"]},
            )
        attached = connection.execute(
            "SELECT 1 FROM document_files WHERE document_id = %s AND org_id = %s LIMIT 1", (document_id, org_id)
        ).fetchone()
        if not str(row["content"] or "").strip() and not str(row["external_url"] or "").strip() \
                and not str(row["source_name"] or "").strip() and attached is None:
            raise ValidationError(
                "Add content, a source file name, or a link, or attach a file, before making this document current.",
                detail={"field": "content"},
            )
        start = effective_at or utc_now()
        connection.execute(
            "UPDATE documents SET status = 'current', effective_at = %s, expires_at = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (start, _add_months(start, int(row["review_cadence_months"] or 12)), utc_now(), document_id, org_id),
        )
    return get_document(store, actor, org_id, document_id)


def renew(store: AppStore, actor: Actor, org_id: str, document_id: str, content: Optional[str] = None) -> Dict[str, Any]:
    """Re-collection: pushes the effective date to now and the expiry forward."""
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot renew documents" % actor.role)
    with store.write(
        actor, "document.renew", "document", document_id, org_id=org_id, summary="Renewed evidence",
    ) as connection:
        row = _row(connection, org_id, document_id)
        if row["status"] not in {"current", "expired"}:
            raise ConflictError(
                "Only a current or expired document can be renewed. '%s' is %s." % (document_id, row["status"]),
                detail={"status": row["status"]},
            )
        now = utc_now()
        connection.execute(
            "UPDATE documents SET status = 'current', effective_at = %s, expires_at = %s, content = %s, "
            "updated_at = %s WHERE id = %s AND org_id = %s",
            (now, _add_months(now, int(row["review_cadence_months"] or 12)),
             content if content is not None else row["content"], now, document_id, org_id),
        )
    return get_document(store, actor, org_id, document_id)


def archive(store: AppStore, actor: Actor, org_id: str, document_id: str) -> Dict[str, Any]:
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot archive documents" % actor.role)
    with store.write(
        actor, "document.archive", "document", document_id, org_id=org_id, summary="Archived",
    ) as connection:
        row = _row(connection, org_id, document_id)
        if row["status"] == "archived":
            raise ConflictError("Document '%s' is already archived" % document_id)
        now = utc_now()
        connection.execute(
            "UPDATE documents SET status = 'archived', archived_at = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (now, now, document_id, org_id),
        )
    return get_document(store, actor, org_id, document_id)


def restore(store: AppStore, actor: Actor, org_id: str, document_id: str) -> Dict[str, Any]:
    """Comes back as a draft, the same way an archived policy or answer does.

    Archiving used to be terminal, which left a record no action could touch. A
    restored document has to be made current again, so nothing that was archived
    silently becomes evidence or a published resource on the way back.
    """
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot restore documents" % actor.role)
    with store.write(
        actor, "document.restore", "document", document_id, org_id=org_id, summary="Restored as draft",
    ) as connection:
        row = _row(connection, org_id, document_id)
        if row["status"] != "archived":
            raise ConflictError("Document '%s' is not archived" % document_id)
        connection.execute(
            "UPDATE documents SET status = 'draft', archived_at = NULL, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (utc_now(), document_id, org_id),
        )
    return get_document(store, actor, org_id, document_id)


def delete_document(store: AppStore, actor: Actor, org_id: str, document_id: str) -> Dict[str, Any]:
    """Only an unlinked draft. Anything referenced by a control or audit request stays."""
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot delete documents" % actor.role)
    with store.write(
        actor, "document.delete", "document", document_id, org_id=org_id, summary="Deleted draft document",
    ) as connection:
        row = _row(connection, org_id, document_id)
        controls = connection.execute(
            "SELECT COUNT(*) AS n FROM control_documents WHERE document_id = %s AND org_id = %s",
            (document_id, org_id),
        ).fetchone()["n"]
        requests = connection.execute(
            "SELECT COUNT(*) AS n FROM information_request_documents WHERE document_id = %s AND org_id = %s",
            (document_id, org_id),
        ).fetchone()["n"]
        if row["status"] != "draft" or controls or requests:
            raise ConflictError(
                "Only an unlinked draft can be deleted. Archive '%s' instead." % document_id,
                detail={"status": row["status"], "control_links": controls, "request_links": requests},
            )
        connection.execute("DELETE FROM documents WHERE id = %s AND org_id = %s", (document_id, org_id))
    return {"deleted": document_id}
