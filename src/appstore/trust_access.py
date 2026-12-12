"""Buyer Trust Center access requests, clickwrap NDA, and expiring share tokens.

External buyers inspect a published Trust Center's clickwrap NDA, submit an
access request for currently published (non-withheld) documents, and receive an
expiring share link once an authorized reviewer approves the request.

Security invariants:
- Unknown slugs and unpublished Trust Centers always return the same uniform 404
  (`trust_center.PUBLIC_NOT_FOUND`), never disclosing whether an org exists.
- Raw share tokens are minted with `secrets.token_urlsafe(32)`, returned once at
  approval time, and never persisted. Only their lowercase hex SHA-256 digest is
  stored in `trust_share_tokens.token_sha256`.
- Redeeming a token or downloading a file re-checks live publication state on
  every call: if the Trust Center is unpublished, or a document is archived,
  expired, or removed from the Trust Center, it stops being accessible at once.
- File bytes are read through `read_verified` (checking recorded size and SHA-256
  digest via `file_store.open(org_id, sha256)`) before download counts commit.
"""

import hashlib
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore import document_files as document_files_api
from src.appstore import documents as document_api
from src.appstore import trust_center as trust_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.file_store import FileStore
from src.appstore.store import Actor, AppStore, utc_now
from src.appstore.uploads import read_verified

DEFAULT_NDA_TITLE = "Confidentiality and Security Documentation Access Agreement"
DEFAULT_NDA_BODY = (
    "By accepting this agreement, you and your organization agree that all security reports, "
    "policies, audit artifacts, and related compliance materials shared through this Trust Center "
    "constitute Confidential Information of the disclosing organization.\n\n"
    "1. Permitted Purpose. You may use the Confidential Information solely to evaluate the "
    "security, privacy, and compliance posture of the disclosing organization in connection with "
    "a current or prospective business relationship.\n\n"
    "2. Non-Disclosure. You will protect the Confidential Information with at least reasonable care "
    "and will not disclose, forward, publish, or redistribute it to any third party, except to "
    "employees or advisors bound by confidentiality obligations who have a need to know for the "
    "Permitted Purpose.\n\n"
    "3. No License and Return. All rights in the Confidential Information remain with the "
    "disclosing organization. Upon written request or termination of evaluation, you will delete "
    "or destroy downloaded copies.\n\n"
    "4. Term. These confidentiality obligations remain in effect for two (2) years from the date "
    "of acceptance."
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


DEFAULT_NDA_SHA256 = _sha256_text(DEFAULT_NDA_BODY)

DEFAULT_EXPIRES_DAYS = 14
MAX_EXPIRES_DAYS = 365
DEFAULT_MAX_DOWNLOADS = 25
MAX_DOWNLOADS_LIMIT = 1000
VALID_STATUSES = ("pending", "approved", "denied", "revoked")

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SHARE_NOT_FOUND = "This share link is invalid, expired, or has been revoked"


# ------------------------------------------------------------------ time & shape helpers


def _parse_utc(stamp: str) -> datetime:
    return datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def _add_days(stamp: str, days: int) -> str:
    target = _parse_utc(stamp) + timedelta(days=days)
    return target.isoformat(timespec="seconds").replace("+00:00", "Z")


def _as_str_list(value: Any) -> List[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return []
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, str) and item]


def _shape_nda_row(row: Any) -> Dict[str, Any]:
    if row is None:
        return {
            "id": None,
            "version": 0,
            "title": DEFAULT_NDA_TITLE,
            "body": DEFAULT_NDA_BODY,
            "body_sha256": DEFAULT_NDA_SHA256,
            "require_nda": True,
            "updated_by_user_id": None,
            "updated_at": None,
            "is_default": True,
        }
    return {
        "id": row["id"],
        "version": int(row["version"]),
        "title": row["title"],
        "body": row["body"],
        "body_sha256": row["body_sha256"],
        "require_nda": bool(row["require_nda"]),
        "updated_by_user_id": row["updated_by_user_id"],
        "updated_at": row["updated_at"],
        "is_default": False,
    }


def _shape_token_summary(row: Any) -> Dict[str, Any]:
    """Non-secret metadata for an issued share token (never includes token_sha256)."""
    return {
        "id": row["id"],
        "request_id": row["request_id"],
        "allowed_document_ids": _as_str_list(row["allowed_document_ids"]),
        "expires_at": row["expires_at"],
        "max_downloads": int(row["max_downloads"]),
        "download_count": int(row["download_count"]),
        "revoked_at": row["revoked_at"],
        "created_at": row["created_at"],
    }


def _shape_request(row: Any, tokens: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    token_list = tokens if tokens is not None else []
    now = utc_now()
    active_tokens = [
        tok for tok in token_list
        if tok["revoked_at"] is None and _parse_utc(tok["expires_at"]) > _parse_utc(now)
    ]
    return {
        "id": row["id"],
        "requester_name": row["requester_name"],
        "requester_email": row["requester_email"],
        "company": row["company"],
        "reason": row["reason"],
        "requested_document_ids": _as_str_list(row["requested_document_ids"]),
        "nda_version": row["nda_version"],
        "nda_sha256": row["nda_sha256"],
        "nda_accepted_at": row["nda_accepted_at"],
        "status": row["status"],
        "decided_by_user_id": row["decided_by_user_id"],
        "decided_by_name": row["decided_by_name"],
        "decided_at": row["decided_at"],
        "decision_note": row["decision_note"],
        "created_at": row["created_at"],
        "active_token_count": len(active_tokens),
        "tokens": token_list,
    }


def _resolve_published_org(store: AppStore, slug: Any) -> str:
    org_id = trust_api.resolve_public_slug(store, slug)
    if org_id is None:
        raise NotFoundError(trust_api.PUBLIC_NOT_FOUND)
    return org_id


def _ensure_published_in_tx(connection: Any, org_id: str) -> None:
    row = connection.execute(
        "SELECT published_at FROM trust_center WHERE org_id = %s",
        (org_id,),
    ).fetchone()
    if row is None or not row["published_at"]:
        raise NotFoundError(trust_api.PUBLIC_NOT_FOUND)


def _published_documents_map(connection: Any, org_id: str) -> Dict[str, Dict[str, Any]]:
    """Currently selected and non-withheld documents on an org's Trust Center.

    A document is publishable only when selected in `trust_center_items`
    (`kind = 'document'`), its stored status is `'current'`, and its derived
    expiry state (`documents.expiry_state`) is also `'current'`.
    """
    rows = connection.execute(
        "SELECT d.id, d.title, d.category, d.description, d.status, d.expires_at, tci.position "
        "FROM trust_center_items tci "
        "JOIN documents d ON d.id = tci.ref_id AND d.org_id = tci.org_id "
        "WHERE tci.org_id = %s AND tci.kind = 'document' "
        "ORDER BY tci.position, tci.id",
        (org_id,),
    ).fetchall()
    published: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        if row["status"] != "current":
            continue
        effective, _days, _expiring = document_api.expiry_state(row)
        if effective != "current":
            continue
        published[str(row["id"])] = {
            "id": str(row["id"]),
            "title": row["title"],
            "category": row["category"],
            "description": row["description"] or "",
            "expires_at": row["expires_at"],
        }
    return published


def _latest_nda_in_tx(connection: Any, org_id: str) -> Dict[str, Any]:
    row = connection.execute(
        "SELECT id, version, title, body, body_sha256, require_nda, updated_by_user_id, updated_at "
        "FROM trust_center_ndas WHERE org_id = %s ORDER BY version DESC LIMIT 1",
        (org_id,),
    ).fetchone()
    return _shape_nda_row(row)


def _tokens_by_request(connection: Any, org_id: str, request_ids: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    if not request_ids:
        return {}
    rows = connection.execute(
        "SELECT id, request_id, allowed_document_ids, expires_at, max_downloads, download_count, "
        "revoked_at, created_at "
        "FROM trust_share_tokens WHERE org_id = %s AND request_id = ANY(%s) "
        "ORDER BY created_at DESC, id DESC",
        (org_id, request_ids),
    ).fetchall()
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(str(row["request_id"]), []).append(_shape_token_summary(row))
    return grouped


def _company_name(connection: Any, org_id: str) -> str:
    settings = connection.execute(
        "SELECT company_name FROM org_settings WHERE org_id = %s", (org_id,)
    ).fetchone()
    if settings and str(settings["company_name"] or "").strip():
        return str(settings["company_name"]).strip()
    org = connection.execute("SELECT name FROM org WHERE id = %s", (org_id,)).fetchone()
    return str(org["name"]).strip() if org else ""


# ------------------------------------------------------------------ NDA management


def get_nda(store: AppStore, org_id: str) -> Dict[str, Any]:
    """Returns the org's latest clickwrap NDA, or the default template if none is saved."""
    with store.read(org_id=org_id) as connection:
        return _latest_nda_in_tx(connection, org_id)


def upsert_nda(
    store: AppStore,
    actor: Actor,
    org_id: str,
    title: str,
    body: str,
    require_nda: bool = True,
) -> Dict[str, Any]:
    """Saves a new version of the org's clickwrap NDA and audits the change."""
    if not actor.can("trust_center:write"):
        raise PermissionError_("Role '%s' cannot edit the Trust Center NDA" % actor.role)
    if not isinstance(title, str) or not title.strip():
        raise ValidationError("NDA title is required", detail={"field": "title"})
    clean_title = title.strip()
    if len(clean_title) > 200:
        raise ValidationError("NDA title must be at most 200 characters", detail={"field": "title"})
    if not isinstance(body, str) or not body.strip():
        raise ValidationError("NDA body is required", detail={"field": "body"})
    clean_body = body.strip()
    if len(clean_body) > 100000:
        raise ValidationError("NDA body must be at most 100,000 characters", detail={"field": "body"})
    if not isinstance(require_nda, bool):
        raise ValidationError("'require_nda' must be true or false", detail={"field": "require_nda"})

    body_sha256 = _sha256_text(clean_body)
    nda_id = "nda_" + secrets.token_hex(12)
    now = utc_now()

    with store.write(
        actor,
        "trust_center.nda_updated",
        "trust_center_nda",
        nda_id,
        org_id=org_id,
        summary="Updated Trust Center clickwrap NDA",
        detail={"title": clean_title, "body_sha256": body_sha256, "require_nda": require_nda},
    ) as connection:
        latest = connection.execute(
            "SELECT version FROM trust_center_ndas WHERE org_id = %s ORDER BY version DESC LIMIT 1 FOR UPDATE",
            (org_id,),
        ).fetchone()
        next_version = int(latest["version"]) + 1 if latest else 1
        connection.execute(
            "INSERT INTO trust_center_ndas "
            "(id, org_id, version, title, body, body_sha256, require_nda, updated_by_user_id, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (nda_id, org_id, next_version, clean_title, clean_body, body_sha256, require_nda, actor.user_id, now),
        )
        row = connection.execute(
            "SELECT id, version, title, body, body_sha256, require_nda, updated_by_user_id, updated_at "
            "FROM trust_center_ndas WHERE id = %s AND org_id = %s",
            (nda_id, org_id),
        ).fetchone()
    return _shape_nda_row(row)


def public_nda(store: AppStore, slug: Any) -> Dict[str, Any]:
    """Unauthenticated read of a published Trust Center's active clickwrap NDA.

    Returns only public NDA fields, never org_id or internal IDs.
    Raises uniform 404 for unknown, malformed, or unpublished slugs.
    """
    org_id = _resolve_published_org(store, slug)
    # Uses the additive public SELECT policy on trust_center_ndas when
    # app.current_org is unset, after confirming the slug is published.
    with store.read(org_id=None) as connection:
        tc = connection.execute(
            "SELECT org_id FROM trust_center WHERE slug = %s AND published_at IS NOT NULL",
            (slug,),
        ).fetchone()
        if tc is None or str(tc["org_id"]) != org_id:
            raise NotFoundError(trust_api.PUBLIC_NOT_FOUND)
        row = connection.execute(
            "SELECT id, version, title, body, body_sha256, require_nda, updated_by_user_id, updated_at "
            "FROM trust_center_ndas WHERE org_id = %s ORDER BY version DESC LIMIT 1",
            (org_id,),
        ).fetchone()
    nda = _shape_nda_row(row)
    return {
        "require_nda": nda["require_nda"],
        "title": nda["title"],
        "version": nda["version"],
        "body": nda["body"],
        "body_sha256": nda["body_sha256"],
    }


# ------------------------------------------------------------------ buyer access requests


def submit_public_request(
    store: AppStore,
    slug: Any,
    *,
    requester_name: str,
    requester_email: str,
    company: str,
    reason: str = "",
    requested_document_ids: Optional[List[str]] = None,
    nda_accepted: bool = False,
) -> Dict[str, Any]:
    """Submits a buyer access request for currently published documents on a Trust Center."""
    org_id = _resolve_published_org(store, slug)

    if not isinstance(requester_name, str) or not requester_name.strip():
        raise ValidationError("Requester name is required", detail={"field": "requester_name"})
    clean_name = requester_name.strip()
    if len(clean_name) > 200:
        raise ValidationError("Requester name must be at most 200 characters", detail={"field": "requester_name"})

    if not isinstance(requester_email, str) or not requester_email.strip():
        raise ValidationError("Work email is required", detail={"field": "requester_email"})
    clean_email = requester_email.strip().lower()
    if len(clean_email) > 254 or not _EMAIL_RE.fullmatch(clean_email):
        raise ValidationError("Enter a valid email address", detail={"field": "requester_email"})

    if not isinstance(company, str) or not company.strip():
        raise ValidationError("Company name is required", detail={"field": "company"})
    clean_company = company.strip()
    if len(clean_company) > 200:
        raise ValidationError("Company name must be at most 200 characters", detail={"field": "company"})

    if not isinstance(reason, str):
        raise ValidationError("Reason must be text", detail={"field": "reason"})
    clean_reason = reason.strip()
    if len(clean_reason) > 2000:
        raise ValidationError("Reason must be at most 2,000 characters", detail={"field": "reason"})

    if not isinstance(requested_document_ids, list) or not all(
        isinstance(item, str) and item.strip() for item in requested_document_ids
    ):
        raise ValidationError(
            "Select at least one document to request", detail={"field": "requested_document_ids"}
        )
    deduped_docs: List[str] = []
    for doc_id in requested_document_ids:
        cleaned = doc_id.strip()
        if cleaned not in deduped_docs:
            deduped_docs.append(cleaned)
    if not deduped_docs:
        raise ValidationError(
            "Select at least one document to request", detail={"field": "requested_document_ids"}
        )

    if not isinstance(nda_accepted, bool):
        raise ValidationError("'nda_accepted' must be true or false", detail={"field": "nda_accepted"})

    request_id = "tar_" + secrets.token_hex(12)
    now = utc_now()
    visitor = Actor(None, "%s (%s)" % (clean_name, clean_company), "visitor", org_id=org_id, permissions=frozenset())

    with store.write(
        visitor,
        "trust_center.access_requested",
        "trust_access_request",
        request_id,
        org_id=org_id,
        summary="Access requested by %s (%s)" % (clean_name, clean_company),
        detail={
            "requester_email": clean_email,
            "company": clean_company,
            "document_count": len(deduped_docs),
            "nda_accepted": nda_accepted,
        },
    ) as connection:
        _ensure_published_in_tx(connection, org_id)
        nda = _latest_nda_in_tx(connection, org_id)
        if nda["require_nda"] and not nda_accepted:
            raise ValidationError(
                "You must accept the confidentiality agreement before requesting access",
                detail={"field": "nda_accepted"},
            )
        published_docs = _published_documents_map(connection, org_id)
        unavailable = [doc_id for doc_id in deduped_docs if doc_id not in published_docs]
        if unavailable:
            raise ValidationError(
                "One or more requested documents are not available on this Trust Center",
                detail={"field": "requested_document_ids"},
            )
        nda_version = nda["version"] if nda_accepted else None
        nda_sha256 = nda["body_sha256"] if nda_accepted else None
        nda_accepted_at = now if nda_accepted else None

        connection.execute(
            "INSERT INTO trust_access_requests "
            "(id, org_id, requester_name, requester_email, company, reason, requested_document_ids, "
            "nda_version, nda_sha256, nda_accepted_at, status, decision_note, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, 'pending', '', %s)",
            (
                request_id,
                org_id,
                clean_name,
                clean_email,
                clean_company,
                clean_reason,
                json.dumps(deduped_docs),
                nda_version,
                nda_sha256,
                nda_accepted_at,
                now,
            ),
        )

    return {
        "request_id": request_id,
        "status": "pending",
        "submitted_at": now,
    }


def list_access_requests(
    store: AppStore,
    actor: Actor,
    org_id: str,
    status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Lists buyer access requests for an org, optionally filtered by status."""
    if not actor.can("trust_center:read"):
        raise PermissionError_("Role '%s' cannot view Trust Center access requests" % actor.role)
    if status is not None and status not in VALID_STATUSES:
        raise ValidationError(
            "Status must be one of %s" % ", ".join(VALID_STATUSES), detail={"field": "status"}
        )

    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM trust_access_requests WHERE org_id = %s"
        params: List[Any] = [org_id]
        if status is not None:
            query += " AND status = %s"
            params.append(status)
        query += " ORDER BY created_at DESC, id DESC"
        rows = connection.execute(query, params).fetchall()
        tokens = _tokens_by_request(connection, org_id, [str(row["id"]) for row in rows])
    return [_shape_request(row, tokens.get(str(row["id"]), [])) for row in rows]


def approve_access_request(
    store: AppStore,
    actor: Actor,
    org_id: str,
    request_id: str,
    *,
    expires_days: int = DEFAULT_EXPIRES_DAYS,
    note: str = "",
    max_downloads: int = DEFAULT_MAX_DOWNLOADS,
) -> Dict[str, Any]:
    """Approves a pending request and mints a one-time expiring share token."""
    if not actor.can("trust_center:write"):
        raise PermissionError_("Role '%s' cannot approve Trust Center access requests" % actor.role)
    if isinstance(expires_days, bool) or not isinstance(expires_days, int) or not 1 <= expires_days <= MAX_EXPIRES_DAYS:
        raise ValidationError(
            "Expiration must be between 1 and %d days" % MAX_EXPIRES_DAYS, detail={"field": "expires_days"}
        )
    if isinstance(max_downloads, bool) or not isinstance(max_downloads, int) or not 1 <= max_downloads <= MAX_DOWNLOADS_LIMIT:
        raise ValidationError(
            "Download limit must be between 1 and %d" % MAX_DOWNLOADS_LIMIT, detail={"field": "max_downloads"}
        )
    if not isinstance(note, str):
        raise ValidationError("Decision note must be text", detail={"field": "note"})
    clean_note = note.strip()
    if len(clean_note) > 2000:
        raise ValidationError("Decision note must be at most 2,000 characters", detail={"field": "note"})

    raw_token = secrets.token_urlsafe(32)
    token_sha256 = _sha256_text(raw_token)
    token_id = "tst_" + secrets.token_hex(12)
    now = utc_now()
    expires_at = _add_days(now, expires_days)

    with store.write(
        actor,
        "trust_center.access_approved",
        "trust_access_request",
        request_id,
        org_id=org_id,
        summary="Approved access request %s" % request_id,
        detail={
            "token_id": token_id,
            "expires_at": expires_at,
            "max_downloads": max_downloads,
            "decision_note": clean_note,
        },
    ) as connection:
        row = connection.execute(
            "SELECT * FROM trust_access_requests WHERE id = %s AND org_id = %s FOR UPDATE",
            (request_id, org_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("No access request '%s'" % request_id)
        if row["status"] != "pending":
            raise ConflictError(
                "Only a pending access request can be approved. Current status is '%s'." % row["status"],
                detail={"status": row["status"]},
            )
        allowed_ids = _as_str_list(row["requested_document_ids"])
        tc = connection.execute(
            "SELECT slug FROM trust_center WHERE org_id = %s", (org_id,)
        ).fetchone()
        slug = tc["slug"] if tc and tc["slug"] else None

        connection.execute(
            "INSERT INTO trust_share_tokens "
            "(id, org_id, request_id, token_sha256, allowed_document_ids, expires_at, max_downloads, "
            "download_count, revoked_at, created_at) "
            "VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, 0, NULL, %s)",
            (token_id, org_id, request_id, token_sha256, json.dumps(allowed_ids), expires_at, max_downloads, now),
        )
        connection.execute(
            "UPDATE trust_access_requests "
            "SET status = 'approved', decided_by_user_id = %s, decided_by_name = %s, "
            "decided_at = %s, decision_note = %s "
            "WHERE id = %s AND org_id = %s",
            (actor.user_id, actor.name, now, clean_note, request_id, org_id),
        )
        updated = connection.execute(
            "SELECT * FROM trust_access_requests WHERE id = %s AND org_id = %s",
            (request_id, org_id),
        ).fetchone()
        tokens = _tokens_by_request(connection, org_id, [request_id]).get(request_id, [])

    return {
        "request": _shape_request(updated, tokens),
        "share_token": raw_token,
        "share_path": ("/trust/%s?share=%s" % (slug, raw_token)) if slug else None,
        "expires_at": expires_at,
    }


def deny_access_request(
    store: AppStore,
    actor: Actor,
    org_id: str,
    request_id: str,
    note: str = "",
) -> Dict[str, Any]:
    """Denies a pending buyer access request."""
    if not actor.can("trust_center:write"):
        raise PermissionError_("Role '%s' cannot deny Trust Center access requests" % actor.role)
    if not isinstance(note, str):
        raise ValidationError("Decision note must be text", detail={"field": "note"})
    clean_note = note.strip()
    if len(clean_note) > 2000:
        raise ValidationError("Decision note must be at most 2,000 characters", detail={"field": "note"})

    now = utc_now()
    with store.write(
        actor,
        "trust_center.access_denied",
        "trust_access_request",
        request_id,
        org_id=org_id,
        summary="Denied access request %s" % request_id,
        detail={"decision_note": clean_note},
    ) as connection:
        row = connection.execute(
            "SELECT * FROM trust_access_requests WHERE id = %s AND org_id = %s FOR UPDATE",
            (request_id, org_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("No access request '%s'" % request_id)
        if row["status"] != "pending":
            raise ConflictError(
                "Only a pending access request can be denied. Current status is '%s'." % row["status"],
                detail={"status": row["status"]},
            )
        connection.execute(
            "UPDATE trust_access_requests "
            "SET status = 'denied', decided_by_user_id = %s, decided_by_name = %s, "
            "decided_at = %s, decision_note = %s "
            "WHERE id = %s AND org_id = %s",
            (actor.user_id, actor.name, now, clean_note, request_id, org_id),
        )
        updated = connection.execute(
            "SELECT * FROM trust_access_requests WHERE id = %s AND org_id = %s",
            (request_id, org_id),
        ).fetchone()
        tokens = _tokens_by_request(connection, org_id, [request_id]).get(request_id, [])
    return _shape_request(updated, tokens)


def revoke_access_request(
    store: AppStore,
    actor: Actor,
    org_id: str,
    request_id: str,
    note: str = "",
) -> Dict[str, Any]:
    """Revokes an approved request and immediately invalidates all of its share tokens."""
    if not actor.can("trust_center:write"):
        raise PermissionError_("Role '%s' cannot revoke Trust Center access requests" % actor.role)
    if not isinstance(note, str):
        raise ValidationError("Decision note must be text", detail={"field": "note"})
    clean_note = note.strip()
    if len(clean_note) > 2000:
        raise ValidationError("Decision note must be at most 2,000 characters", detail={"field": "note"})

    now = utc_now()
    with store.write(
        actor,
        "trust_center.access_revoked",
        "trust_access_request",
        request_id,
        org_id=org_id,
        summary="Revoked access request %s" % request_id,
        detail={"decision_note": clean_note},
    ) as connection:
        row = connection.execute(
            "SELECT * FROM trust_access_requests WHERE id = %s AND org_id = %s FOR UPDATE",
            (request_id, org_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("No access request '%s'" % request_id)
        if row["status"] != "approved":
            raise ConflictError(
                "Only an approved access request can be revoked. Current status is '%s'." % row["status"],
                detail={"status": row["status"]},
            )
        connection.execute(
            "UPDATE trust_share_tokens SET revoked_at = %s "
            "WHERE org_id = %s AND request_id = %s AND revoked_at IS NULL",
            (now, org_id, request_id),
        )
        connection.execute(
            "UPDATE trust_access_requests "
            "SET status = 'revoked', decided_by_user_id = %s, decided_by_name = %s, "
            "decided_at = %s, decision_note = %s "
            "WHERE id = %s AND org_id = %s",
            (actor.user_id, actor.name, now, clean_note, request_id, org_id),
        )
        updated = connection.execute(
            "SELECT * FROM trust_access_requests WHERE id = %s AND org_id = %s",
            (request_id, org_id),
        ).fetchone()
        tokens = _tokens_by_request(connection, org_id, [request_id]).get(request_id, [])
    return _shape_request(updated, tokens)


# ------------------------------------------------------------------ share token redemption & download


def _validate_token_state(token_row: Any) -> None:
    if token_row is None:
        raise NotFoundError(_SHARE_NOT_FOUND)
    if token_row["revoked_at"] is not None:
        raise PermissionError_("This share link has been revoked")
    if _parse_utc(token_row["expires_at"]) <= _parse_utc(utc_now()):
        raise PermissionError_("This share link has expired")


def _lookup_token_public(store: AppStore, org_id: str, raw_token: Any) -> Dict[str, Any]:
    if not isinstance(raw_token, str) or not raw_token.strip() or len(raw_token) > 256:
        raise NotFoundError(_SHARE_NOT_FOUND)
    token_sha256 = _sha256_text(raw_token.strip())
    with store.read(org_id=None) as connection:
        row = connection.execute(
            "SELECT id, org_id, request_id, allowed_document_ids, expires_at, max_downloads, "
            "download_count, revoked_at, created_at "
            "FROM trust_share_tokens WHERE token_sha256 = %s AND org_id = %s",
            (token_sha256, org_id),
        ).fetchone()
    _validate_token_state(row)
    return dict(row)


def redeem_share_token(store: AppStore, slug: Any, raw_token: str) -> Dict[str, Any]:
    """Validates a share token for a published Trust Center and returns currently live documents."""
    org_id = _resolve_published_org(store, slug)
    token_row = _lookup_token_public(store, org_id, raw_token)
    allowed_ids = _as_str_list(token_row["allowed_document_ids"])

    with store.read(org_id=org_id) as connection:
        _ensure_published_in_tx(connection, org_id)
        req_row = connection.execute(
            "SELECT status FROM trust_access_requests WHERE id = %s AND org_id = %s",
            (token_row["request_id"], org_id),
        ).fetchone()
        if req_row is None or req_row["status"] != "approved":
            raise PermissionError_("This share link has been revoked")

        published_docs = _published_documents_map(connection, org_id)
        company_name = _company_name(connection, org_id)
        documents: List[Dict[str, Any]] = []
        for doc_id in allowed_ids:
            doc = published_docs.get(doc_id)
            if doc is None:
                continue
            files = [
                {
                    "file_id": item["id"],
                    "filename": item["filename"],
                    "content_type": item["content_type"],
                    "size_bytes": item["size_bytes"],
                    "sha256": item["sha256"],
                }
                for item in document_files_api.files_for(connection, org_id, doc_id)
            ]
            documents.append({
                "id": doc["id"],
                "title": doc["title"],
                "category": doc["category"],
                "description": doc["description"],
                "expires_at": doc["expires_at"],
                "files": files,
            })

    max_dl = int(token_row["max_downloads"])
    dl_count = int(token_row["download_count"])
    return {
        "company_name": company_name,
        "expires_at": token_row["expires_at"],
        "max_downloads": max_dl,
        "download_count": dl_count,
        "remaining_downloads": max(0, max_dl - dl_count),
        "documents": documents,
    }


def download_shared_file(
    store: AppStore,
    file_store: FileStore,
    slug: Any,
    raw_token: str,
    file_id: int,
) -> Tuple[Dict[str, Any], bytes]:
    """Verifies a share token, enforces limits and live publication, increments download count,
    and returns the file metadata and SHA-256-verified bytes."""
    org_id = _resolve_published_org(store, slug)
    if not isinstance(raw_token, str) or not raw_token.strip() or len(raw_token) > 256:
        raise NotFoundError(_SHARE_NOT_FOUND)
    token_sha256 = _sha256_text(raw_token.strip())
    token_preview = _lookup_token_public(store, org_id, raw_token)
    request_id = str(token_preview["request_id"])

    visitor = Actor(None, "Trust Center Share", "visitor", org_id=org_id, permissions=frozenset())

    with store.write(
        visitor,
        "trust_center.shared_file_downloaded",
        "trust_access_request",
        request_id,
        org_id=org_id,
        summary="Downloaded shared file %d" % file_id,
        detail={"token_id": str(token_preview["id"]), "file_id": file_id},
    ) as connection:
        _ensure_published_in_tx(connection, org_id)
        token_row = connection.execute(
            "SELECT id, request_id, allowed_document_ids, expires_at, max_downloads, download_count, revoked_at "
            "FROM trust_share_tokens WHERE token_sha256 = %s AND org_id = %s FOR UPDATE",
            (token_sha256, org_id),
        ).fetchone()
        _validate_token_state(token_row)
        if int(token_row["download_count"]) >= int(token_row["max_downloads"]):
            raise PermissionError_("This share link has reached its download limit")

        req_row = connection.execute(
            "SELECT status FROM trust_access_requests WHERE id = %s AND org_id = %s",
            (token_row["request_id"], org_id),
        ).fetchone()
        if req_row is None or req_row["status"] != "approved":
            raise PermissionError_("This share link has been revoked")

        file_row = connection.execute(
            "SELECT id, document_id, filename, content_type, size_bytes, sha256 "
            "FROM document_files WHERE id = %s AND org_id = %s",
            (file_id, org_id),
        ).fetchone()
        if file_row is None:
            raise NotFoundError("Shared file not found")

        doc_id = str(file_row["document_id"])
        allowed_ids = _as_str_list(token_row["allowed_document_ids"])
        if doc_id not in allowed_ids:
            raise NotFoundError("Shared file not found")

        published_docs = _published_documents_map(connection, org_id)
        if doc_id not in published_docs:
            raise NotFoundError("Shared file not found")

        # Verify bytes and SHA-256 digest before committing the download count increment.
        data = read_verified(file_store, org_id, file_row["sha256"], int(file_row["size_bytes"]))

        connection.execute(
            "UPDATE trust_share_tokens SET download_count = download_count + 1 "
            "WHERE id = %s AND org_id = %s",
            (token_row["id"], org_id),
        )

    return (
        {
            "file_id": file_row["id"],
            "document_id": doc_id,
            "filename": file_row["filename"],
            "content_type": file_row["content_type"],
            "size_bytes": int(file_row["size_bytes"]),
            "sha256": file_row["sha256"],
        },
        data,
    )
