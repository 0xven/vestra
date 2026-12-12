"""Files attached to evidence documents.

A document records what a piece of evidence is; an attached file is the
evidence itself. Bytes live in a `FileStore` (src/appstore/file_store.py), named
by their sha256 under the org's folder. The `document_files` row holds the
digest, size, type, a sanitized display name, and who attached it, and never a
filesystem path.

Rules:
    - attaching needs `documents:write`, and is refused on an archived document
    - only allowlisted types are accepted, and PDF, PNG, JPEG, GIF, WebP, XLSX,
      and DOCX bytes must start the way that type does
    - rows are never updated; a file can be removed only while its document is
      a draft, because a current, expired, or archived document has already
      been evidence
    - reading needs `documents:read`, and the bytes are checked against the
      recorded digest before they are served
"""

from typing import Any, Dict, List, Tuple

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_
from src.appstore.file_store import FileStore
from src.appstore.store import Actor, AppStore, utc_now
# The upload rules are shared with vendor documents (`vendor_files.py`). The
# names stay importable from here, where the router and tests first found them.
from src.appstore.uploads import (  # noqa: F401
    ALLOWED_TYPES, MAX_FILE_BYTES, MAX_FILENAME_LENGTH, StoredFileUnavailable, accept, normalize_content_type,
    read_verified, sanitize_filename, store_bytes,
)


def _shape(row: Any) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "document_id": row["document_id"],
        "filename": row["filename"],
        "content_type": row["content_type"],
        "size_bytes": row["size_bytes"],
        "sha256": row["sha256"],
        "uploaded_by_user_id": row["uploaded_by_user_id"],
        "uploaded_by_name": row["uploaded_by_name"],
        "uploaded_at": row["uploaded_at"],
    }


_SELECT = (
    "SELECT f.id, f.document_id, f.filename, f.content_type, f.size_bytes, f.sha256, f.uploaded_by_user_id, "
    "f.uploaded_at, u.name AS uploaded_by_name FROM document_files f "
    "LEFT JOIN users u ON u.id = f.uploaded_by_user_id AND u.org_id = f.org_id "
)


def files_for(connection: Any, org_id: str, document_id: str) -> List[Dict[str, Any]]:
    """Every file on one document, oldest first. Used by the document shape."""
    rows = connection.execute(
        _SELECT + "WHERE f.document_id = %s AND f.org_id = %s ORDER BY f.uploaded_at, f.id",
        (document_id, org_id),
    ).fetchall()
    return [_shape(row) for row in rows]


def _document_status(connection: Any, org_id: str, document_id: str) -> str:
    # FOR UPDATE: an archive or a status change cannot slip in between the
    # check here and the write that depends on it.
    row = connection.execute(
        "SELECT status FROM documents WHERE id = %s AND org_id = %s FOR UPDATE", (document_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No document with id '%s'" % document_id)
    return str(row["status"])


# --------------------------------------------------------------------- mutations


def attach(
    store: AppStore, files: FileStore, actor: Actor, org_id: str, document_id: str, payload: Dict[str, Any],
) -> Dict[str, Any]:
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot attach files to documents" % actor.role)
    upload = accept(payload)
    filename, content_type, sha256 = upload.filename, upload.content_type, upload.sha256

    with store.write(
        actor, "document.file_attach", "document", document_id, org_id=org_id,
        summary="Attached file '%s'" % filename,
        detail={"filename": filename, "content_type": content_type, "size_bytes": len(upload.data), "sha256": sha256},
    ) as connection:
        if _document_status(connection, org_id, document_id) == "archived":
            raise ConflictError("Document '%s' is archived. Restore it before attaching files." % document_id)
        if connection.execute(
            "SELECT 1 FROM document_files WHERE org_id = %s AND document_id = %s AND sha256 = %s",
            (org_id, document_id, sha256),
        ).fetchone():
            raise ConflictError("This file is already attached to the document", detail={"sha256": sha256})
        store_bytes(files, org_id, upload)
        row = connection.execute(
            "INSERT INTO document_files (org_id, document_id, sha256, size_bytes, content_type, filename, "
            "uploaded_by_user_id, uploaded_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (org_id, document_id, sha256, len(upload.data), content_type, filename, actor.user_id, utc_now()),
        ).fetchone()
        file_id = row["id"]
        connection.execute(
            "UPDATE documents SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), document_id, org_id)
        )
        shaped = connection.execute(_SELECT + "WHERE f.id = %s AND f.org_id = %s", (file_id, org_id)).fetchone()
    return _shape(shaped)


def remove(store: AppStore, actor: Actor, org_id: str, document_id: str, file_id: int) -> Dict[str, Any]:
    """Only from a draft. The stored bytes stay: another row may share them."""
    if not actor.can("documents:write"):
        raise PermissionError_("Role '%s' cannot remove files from documents" % actor.role)
    with store.read(org_id=org_id) as connection:
        existing = connection.execute(
            "SELECT filename, sha256 FROM document_files WHERE id = %s AND document_id = %s AND org_id = %s",
            (file_id, document_id, org_id),
        ).fetchone()
    if existing is None:
        raise NotFoundError("No file %d on document '%s'" % (file_id, document_id))
    with store.write(
        actor, "document.file_remove", "document", document_id, org_id=org_id,
        summary="Removed attached file '%s'" % existing["filename"],
        detail={"file_id": file_id, "filename": existing["filename"], "sha256": existing["sha256"]},
    ) as connection:
        status = _document_status(connection, org_id, document_id)
        row = connection.execute(
            "SELECT id FROM document_files WHERE id = %s AND document_id = %s AND org_id = %s",
            (file_id, document_id, org_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("No file %d on document '%s'" % (file_id, document_id))
        if status != "draft":
            raise ConflictError(
                "A file is evidence once its document has been made current. "
                "Only a draft's files can be removed.",
                detail={"status": status},
            )
        connection.execute("DELETE FROM document_files WHERE id = %s AND org_id = %s", (file_id, org_id))
        connection.execute(
            "UPDATE documents SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), document_id, org_id)
        )
    return {"deleted": file_id}


# ------------------------------------------------------------------------ reads


def read(
    store: AppStore, files: FileStore, actor: Actor, org_id: str, document_id: str, file_id: int,
) -> Tuple[Dict[str, Any], bytes]:
    """The file's record and its bytes, verified against the recorded digest."""
    if not actor.can("documents:read"):
        raise PermissionError_("Role '%s' cannot read documents" % actor.role)
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            _SELECT + "WHERE f.id = %s AND f.document_id = %s AND f.org_id = %s", (file_id, document_id, org_id)
        ).fetchone()
    if row is None:
        raise NotFoundError("No file %d on document '%s'" % (file_id, document_id))
    data = read_verified(files, org_id, row["sha256"], row["size_bytes"])
    return _shape(row), data


def download_for_audit_request(
    store: AppStore,
    file_store: FileStore,
    actor: Actor,
    org_id: str,
    audit_id: str,
    request_id: int,
    file_id: int,
) -> Tuple[Dict[str, Any], bytes]:
    """The file's record and verified bytes for a document linked to an audit request.

    Allows roles with `audits:read` or scoped reviewers with `audits:review_assigned`
    (when assigned to `audit_id`) to download attached evidence files without holding
    workspace-wide `documents:read`.
    """
    actor.require_any("audits:read", "audits:review_assigned")
    with store.read(org_id=org_id) as connection:
        audit = connection.execute(
            "SELECT id, assigned_reviewer_id FROM audits WHERE id = %s AND org_id = %s",
            (audit_id, org_id),
        ).fetchone()
        if audit is None:
            raise NotFoundError("No audit with id '%s'" % audit_id)
        if not actor.can("audits:read"):
            if not actor.user_id or audit["assigned_reviewer_id"] != actor.user_id:
                raise PermissionError_("Role '%s' is not assigned to review audit '%s'" % (actor.role, audit_id))
        request_row = connection.execute(
            "SELECT id FROM information_requests WHERE id = %s AND audit_id = %s AND org_id = %s",
            (request_id, audit_id, org_id),
        ).fetchone()
        if request_row is None:
            raise NotFoundError("No request %d on audit '%s'" % (request_id, audit_id))
        row = connection.execute(
            _SELECT + "WHERE f.id = %s AND f.org_id = %s",
            (file_id, org_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("No file %d" % file_id)
        linked = connection.execute(
            "SELECT 1 FROM information_request_documents "
            "WHERE request_id = %s AND document_id = %s AND org_id = %s",
            (request_id, row["document_id"], org_id),
        ).fetchone()
        if linked is None:
            raise PermissionError_(
                "File %d is not linked to request %d in audit '%s'" % (file_id, request_id, audit_id)
            )
    data = read_verified(file_store, org_id, row["sha256"], row["size_bytes"])
    return _shape(row), data
