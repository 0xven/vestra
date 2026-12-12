"""Audits and information requests.

An audit is a window with an evidence request list. A request cannot be submitted
without evidence attached, and an audit cannot be completed while requests are
still open, because both are the ways an audit workspace usually lies.

    audit:   planned -> fieldwork -> remediation -> complete
    request: open -> submitted -> accepted | rejected
"""

import re

from psycopg.types.json import Jsonb
from datetime import date
from typing import Any, Dict, List, Optional

from src.appstore.documents import expiry_state
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

AUDIT_FLOW = {"planned": "fieldwork", "fieldwork": "remediation", "remediation": "complete"}
#  A request still waiting on its owner for evidence. It blocks completing the audit.
OPEN_REQUEST_STATES = ("open", "rejected")


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-") or "audit"


def _audit_row(connection, org_id: str, audit_id: str):
    row = connection.execute(
        "SELECT * FROM audits WHERE id = %s AND org_id = %s", (audit_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No audit with id '%s'" % audit_id)
    return row


def _request_row(connection, org_id: str, request_id: int):
    row = connection.execute(
        "SELECT * FROM information_requests WHERE id = %s AND org_id = %s FOR UPDATE", (request_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No request with id %s" % request_id)
    return row


def _samples(connection, org_id, request_id, snapshot_id=None, sample_date=None):
    # Presentation and submission use the same control, module, origin and
    # observation-window rules. Return metadata only, never the vendor payload.
    return connection.execute(
        "SELECT es.id, es.checked_at, es.status, es.check_module, es.evidence_sha256 "
        "FROM information_requests ir JOIN audits a ON a.id = ir.audit_id AND a.org_id = ir.org_id "
        "JOIN controls c ON c.id = ir.control_id AND c.org_id = ir.org_id AND c.framework_id = a.framework_id "
        "JOIN evidence_snapshots es ON es.org_id = ir.org_id AND es.control_id = c.code "
        "AND (es.check_module = ANY(c.check_modules) OR es.check_module = c.check_module) "
        "JOIN check_runs r ON r.id = es.run_id AND r.org_id = es.org_id "
        "WHERE ir.id = %s AND ir.org_id = %s AND r.trigger != 'demo' "
        "AND left(es.checked_at, 10) BETWEEN left(a.period_start, 10) AND left(a.period_end, 10) "
        "AND (%s::text IS NULL OR left(es.checked_at, 10) = %s) "
        "AND (%s::bigint IS NULL OR es.id = %s) ORDER BY es.checked_at DESC, es.id DESC LIMIT 50",
        (request_id, org_id, sample_date, sample_date, snapshot_id, snapshot_id),
    ).fetchall()


def _files_by_document(connection, org_id: str, document_ids: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """Return uploaded file metadata `[{id, filename}]` grouped by document id."""
    unique_ids = sorted({str(doc_id) for doc_id in document_ids if doc_id})
    if not unique_ids:
        return {}
    rows = connection.execute(
        "SELECT id, document_id, filename FROM document_files "
        "WHERE org_id = %s AND document_id = ANY(%s) ORDER BY uploaded_at, id",
        (org_id, unique_ids),
    ).fetchall()
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(str(row["document_id"]), []).append({
            "id": int(row["id"]),
            "filename": str(row["filename"]),
        })
    return grouped


def _shape_request(connection, org_id: str, row, actor, sample_date=None) -> Dict[str, Any]:
    request = dict(row)
    documents = connection.execute(
        "SELECT d.id, d.title, d.status, d.expires_at FROM information_request_documents rd "
        "JOIN documents d ON d.id = rd.document_id WHERE rd.request_id = %s AND rd.org_id = %s "
        "AND d.org_id = %s ORDER BY d.title",
        (row["id"], org_id, org_id),
    ).fetchall()
    files_by_doc = _files_by_document(connection, org_id, [str(item["id"]) for item in documents])
    owner = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["owner_user_id"], org_id)
    ).fetchone() if row["owner_user_id"] else None
    decided_by = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["decided_by_user_id"], org_id)
    ).fetchone() if row["decided_by_user_id"] else None
    request["owner_name"] = owner["name"] if owner else None
    request["decided_by_name"] = decided_by["name"] if decided_by else None
    request["documents"] = [{**dict(item), "files": files_by_doc.get(str(item["id"]), [])} for item in documents]
    request["document_count"] = len(documents)
    samples = []
    if actor.can("requests:submit") and actor.can("evidence:read") and row["control_id"] and row["status"] in {"open", "rejected"}:
        samples = _samples(connection, org_id, row["id"], sample_date=sample_date)
    request["sample_options"] = [dict(sample) for sample in samples]
    request["submitted_sample"] = None
    if row["sample_snapshot_id"]:
        sample = connection.execute(
            "SELECT id, checked_at, status, check_module, evidence_sha256 FROM evidence_snapshots "
            "WHERE id = %s AND org_id = %s", (row["sample_snapshot_id"], org_id),
        ).fetchone()
        request["submitted_sample"] = dict(sample) if sample else None
    request["can"] = {
        "attach": {"allowed": row["status"] in {"open", "rejected"},
                   "reason": "" if row["status"] in {"open", "rejected"} else "Request is %s" % row["status"]},
        "submit": ({"allowed": True, "reason": ""} if row["status"] in {"open", "rejected"} and documents
                   else {"allowed": False,
                         "reason": "Attach at least one document before submitting" if row["status"] in {"open", "rejected"}
                         else "Request is already %s" % row["status"]}),
        "decide": {"allowed": row["status"] == "submitted",
                   "reason": "" if row["status"] == "submitted" else "Only a submitted request can be decided"},
    }
    for action, permission in (("attach", "requests:write"), ("submit", "requests:submit"), ("decide", "requests:approve")):
        if not actor.can(permission):
            request["can"][action] = {"allowed": False, "reason": "Your role cannot perform this action"}
    return request


def _shape_audit(connection, org_id: str, row, actor: Actor, sample_date=None) -> Dict[str, Any]:
    audit = dict(row)
    scoped_review = actor.can("audits:review_assigned") and not actor.can("audits:read")
    if scoped_review and (not actor.user_id or row["assigned_reviewer_id"] != actor.user_id):
        raise NotFoundError("Unknown audit")
    requests = [
        _shape_request(connection, org_id, item, actor, sample_date)
        for item in connection.execute(
            "SELECT * FROM information_requests WHERE audit_id = %s AND org_id = %s ORDER BY code",
            (row["id"], org_id),
        ).fetchall()
        if not scoped_review or (item["prepared_manifest"] and item["status"] != "open")
    ]
    if scoped_review:
        missing_doc_ids = [
            str(doc.get("id"))
            for item in requests
            for doc in (item["prepared_manifest"].get("documents") or [])
            if isinstance(doc, dict) and doc.get("id") and "files" not in doc
        ]
        backfilled = _files_by_document(connection, org_id, missing_doc_ids)
        for item in requests:
            # Only the version selected for disclosure, even during rework.
            manifest_docs = []
            for doc in (item["prepared_manifest"].get("documents") or []):
                if isinstance(doc, dict):
                    doc_copy = dict(doc)
                    if "files" not in doc_copy and doc_copy.get("id"):
                        doc_copy["files"] = backfilled.get(str(doc_copy["id"]), [])
                    manifest_docs.append(doc_copy)
            item["documents"] = manifest_docs
            item["document_count"] = len(manifest_docs)
            item["sample_options"] = []
            item["can"]["attach"] = {"allowed": False, "reason": "Review access"}
            item["can"]["submit"] = {"allowed": False, "reason": "Review access"}
            item["can"]["decide"] = {"allowed": item["status"] == "submitted", "reason": "Review submitted requests"}
    framework = connection.execute(
        "SELECT name, version FROM frameworks WHERE id = %s AND org_id = %s", (row["framework_id"], org_id)
    ).fetchone()
    lead = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["lead_user_id"], org_id)
    ).fetchone() if row["lead_user_id"] else None

    open_requests = [item for item in requests if item["status"] in OPEN_REQUEST_STATES]
    accepted = [item for item in requests if item["status"] == "accepted"]
    audit["framework_name"] = ("%s %s" % (framework["name"], framework["version"])).strip() if framework else None
    audit["lead_name"] = lead["name"] if lead else None
    audit["requests"] = requests
    audit["request_total"] = len(requests)
    audit["request_open"] = len(open_requests)
    audit["request_submitted"] = len([item for item in requests if item["status"] == "submitted"])
    audit["request_accepted"] = len(accepted)
    audit["request_rejected"] = len([item for item in requests if item["status"] == "rejected"])
    audit["request_not_required"] = sum(item["status"] == "not_required" for item in requests)
    required = len(requests) - audit["request_not_required"]
    audit["completion_percent"] = int(round(len(accepted) / required * 100)) if required else 0

    next_status = AUDIT_FLOW.get(row["status"])
    may = actor.can("audits:write")
    if not may:
        advance = {"allowed": False, "reason": "Your role cannot change audit state"}
    elif next_status is None:
        advance = {"allowed": False, "reason": "Audit is complete"}
    elif next_status == "fieldwork" and not (row["period_start"] and row["period_end"]):
        advance = {"allowed": False, "reason": "Set the observation period before starting fieldwork"}
    elif next_status == "complete" and open_requests:
        advance = {"allowed": False,
                   "reason": "%d request(s) are still open or rejected" % len(open_requests)}
    else:
        advance = {"allowed": True, "reason": ""}
    audit["next_status"] = next_status
    audit["can"] = {
        "advance": advance,
        "add_request": {"allowed": may and row["status"] != "complete",
                        "reason": "" if row["status"] != "complete" else "Audit is complete"},
        "edit": {"allowed": may and row["status"] != "complete",
                 "reason": "" if row["status"] != "complete" else "Audit is complete"},
    }
    return audit


# ------------------------------------------------------------------------ reads


def list_audits(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM audits WHERE org_id = %s AND (%s OR assigned_reviewer_id = %s) ORDER BY created_at DESC",
            (org_id, not (actor.can("audits:review_assigned") and not actor.can("audits:read")), actor.user_id),
        ).fetchall()
        return [_shape_audit(connection, org_id, row, actor) for row in rows]


def get_audit(store: AppStore, actor: Actor, org_id: str, audit_id: str, sample_date=None) -> Dict[str, Any]:
    if sample_date:
        try:
            sample_date = date.fromisoformat(sample_date).isoformat()
        except ValueError as exc:
            raise ValidationError("Choose a valid sample date") from exc
    with store.read(org_id=org_id) as connection:
        return _shape_audit(connection, org_id, _audit_row(connection, org_id, audit_id), actor, sample_date)


# --------------------------------------------------------------------- mutations


def _reviewer_id(connection, org_id, email):
    if not isinstance(email, str) or len(email) > 320:
        raise ValidationError("Reviewer email must be text")
    if not email.strip():
        return None
    from src.appstore.roles import role_permissions
    user = connection.execute(
        "SELECT id, role FROM users WHERE org_id = %s AND lower(email) = %s AND active = 1",
        (org_id, email.strip().lower()),
    ).fetchone()
    if not user or role_permissions(connection, org_id, user["role"]) != frozenset({"audits:review_assigned"}):
        raise ValidationError("Choose an active workspace user whose only permission is assigned audit review")
    return user["id"]


def create_audit(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("audits:write"):
        raise PermissionError_("Role '%s' cannot create audits" % actor.role)
    name = str(payload.get("name", "")).strip()
    if not name:
        raise ValidationError("An audit needs a name", detail={"field": "name"})
    framework_id = str(payload.get("framework_id", "")).strip()
    now = utc_now()
    base = _slugify(name)
    with store.write(
        actor, "audit.create", "audit", base, org_id=org_id, summary="Created audit '%s'" % name,
    ) as connection:
        if not connection.execute(
            "SELECT 1 FROM frameworks WHERE id = %s AND org_id = %s", (framework_id, org_id)
        ).fetchone():
            raise ValidationError("Unknown framework '%s'" % framework_id, detail={"field": "framework_id"})
        reviewer_id = _reviewer_id(connection, org_id, payload.get("reviewer_email") or "")
        slug, suffix = base, 2
        while connection.execute(
            "SELECT 1 FROM audits WHERE id = %s AND org_id = %s", (slug, org_id)
        ).fetchone():
            slug, suffix = "%s-%d" % (base, suffix), suffix + 1
        connection.execute(
            "INSERT INTO audits (id, org_id, framework_id, name, auditor_org, auditor_contact, status, "
            "period_start, period_end, lead_user_id, origin, created_at, updated_at, assigned_reviewer_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, 'planned', %s, %s, %s, %s, %s, %s, %s)",
            (
                slug, org_id, framework_id, name, str(payload.get("auditor_org", "")),
                str(payload.get("auditor_contact", "")), payload.get("period_start"), payload.get("period_end"),
                payload.get("lead_user_id") or actor.user_id, str(payload.get("origin", "user")), now, now, reviewer_id,
            ),
        )
    return get_audit(store, actor, org_id, slug)


def update_audit(store: AppStore, actor: Actor, org_id: str, audit_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("audits:write"):
        raise PermissionError_("Role '%s' cannot edit audits" % actor.role)
    allowed = ("name", "auditor_org", "auditor_contact", "period_start", "period_end", "lead_user_id")
    fields = {key: patch[key] for key in allowed if key in patch}
    if "reviewer_email" in patch:
        fields["assigned_reviewer_id"] = None
    if not fields:
        raise ValidationError("No supported fields to update")
    with store.write(
        actor, "audit.update", "audit", audit_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": fields},
    ) as connection:
        row = _audit_row(connection, org_id, audit_id)
        if "reviewer_email" in patch:
            fields["assigned_reviewer_id"] = _reviewer_id(connection, org_id, patch["reviewer_email"])
        if row["status"] == "complete" and set(fields) != {"assigned_reviewer_id"}:
            raise ConflictError("Audit '%s' is complete" % audit_id)
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE audits SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), audit_id, org_id],
        )
    return get_audit(store, actor, org_id, audit_id)


def advance_audit(store: AppStore, actor: Actor, org_id: str, audit_id: str) -> Dict[str, Any]:
    if not actor.can("audits:write"):
        raise PermissionError_("Role '%s' cannot change audit state" % actor.role)
    with store.write(
        actor, "audit.advance", "audit", audit_id, org_id=org_id, summary="Advanced audit stage",
    ) as connection:
        row = _audit_row(connection, org_id, audit_id)
        target = AUDIT_FLOW.get(row["status"])
        if target is None:
            raise ConflictError("Audit '%s' is already complete" % audit_id)
        if target == "fieldwork" and not (row["period_start"] and row["period_end"]):
            raise ConflictError(
                "Set the observation period before starting fieldwork.",
                detail={"fields": ["period_start", "period_end"]},
            )
        if target == "complete":
            open_count = connection.execute(
                "SELECT COUNT(*) AS n FROM information_requests WHERE audit_id = %s AND org_id = %s "
                "AND status IN ('open', 'rejected')",
                (audit_id, org_id),
            ).fetchone()["n"]
            if open_count:
                raise ConflictError(
                    "%d request(s) are still open or rejected. Resolve them before completing the audit." % open_count,
                    detail={"open_requests": open_count},
                )
        now = utc_now()
        connection.execute(
            "UPDATE audits SET status = %s, closed_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (target, now if target == "complete" else None, now, audit_id, org_id),
        )
    return get_audit(store, actor, org_id, audit_id)


def add_request(store: AppStore, actor: Actor, org_id: str, audit_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("audits:write"):
        raise PermissionError_("Role '%s' cannot add requests" % actor.role)
    title = str(payload.get("title", "")).strip()
    if not title:
        raise ValidationError("A request needs a title", detail={"field": "title"})
    with store.write(
        actor, "audit.request.create", "audit", audit_id, org_id=org_id, summary="Added request '%s'" % title,
    ) as connection:
        row = _audit_row(connection, org_id, audit_id)
        if row["status"] == "complete":
            raise ConflictError("Audit '%s' is complete" % audit_id)
        used = connection.execute(
            "SELECT COUNT(*) AS n FROM information_requests WHERE audit_id = %s AND org_id = %s", (audit_id, org_id)
        ).fetchone()["n"]
        code = str(payload.get("code") or "IR-%03d" % (used + 1))
        now = utc_now()
        connection.execute(
            "INSERT INTO information_requests (org_id, audit_id, code, title, description, control_id, "
            "owner_user_id, status, due_at, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, 'open', %s, %s, %s)",
            (
                org_id, audit_id, code, title, str(payload.get("description", "")), payload.get("control_id"),
                payload.get("owner_user_id") or actor.user_id, payload.get("due_at"), now, now,
            ),
        )
    return get_audit(store, actor, org_id, audit_id)


def attach_document(store: AppStore, actor: Actor, org_id: str, request_id: int, document_id: str, *, exclude=False) -> Dict[str, Any]:
    if not actor.can("requests:write"):
        raise PermissionError_("Role '%s' cannot attach evidence" % actor.role)
    with store.write(
        actor, "audit.request.exclude" if exclude else "audit.request.attach", "information_request", str(request_id), org_id=org_id,
        summary=("Excluded document %s" if exclude else "Attached document %s") % document_id, detail={"document_id": document_id},
    ) as connection:
        row = _request_row(connection, org_id, request_id)
        if row["status"] not in {"open", "rejected"}:
            raise ConflictError(
                "Request %s is %s, so evidence cannot be changed." % (row["code"], row["status"]),
                detail={"status": row["status"]},
            )
        if not connection.execute(
            "SELECT 1 FROM documents WHERE id = %s AND org_id = %s", (document_id, org_id)
        ).fetchone():
            raise NotFoundError("No document with id '%s'" % document_id)
        if exclude:
            connection.execute(
                "DELETE FROM information_request_documents WHERE org_id = %s AND request_id = %s AND document_id = %s",
                (org_id, request_id, document_id),
            )
        else:
            connection.execute(
                "INSERT INTO information_request_documents (org_id, request_id, document_id, attached_at) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (org_id, request_id, document_id, utc_now()),
            )
        audit_id = row["audit_id"]
    return get_audit(store, actor, org_id, audit_id)


def submit_request(store: AppStore, actor: Actor, org_id: str, request_id: int, snapshot_id=None) -> Dict[str, Any]:
    if not actor.can("requests:submit"):
        raise PermissionError_("This role cannot submit evidence")
    if snapshot_id is not None and not actor.can("evidence:read"):
        raise PermissionError_("Reading observations requires evidence access")
    if snapshot_id is not None and (type(snapshot_id) is not int or not 0 < snapshot_id < 2**63):
        raise ValidationError("Select a valid snapshot")
    with store.write(
        actor, "audit.request.submit", "information_request", str(request_id), org_id=org_id,
        summary="Submitted to the auditor",
    ) as connection:
        row = _request_row(connection, org_id, request_id)
        if row["status"] not in {"open", "rejected"}:
            raise ConflictError("Request %s is already %s" % (row["code"], row["status"]))
        attached = connection.execute(
            "SELECT COUNT(*) AS n FROM information_request_documents WHERE request_id = %s AND org_id = %s",
            (request_id, org_id),
        ).fetchone()["n"]
        selected_samples = _samples(connection, org_id, request_id, snapshot_id) if snapshot_id is not None else []
        if snapshot_id is not None and not selected_samples:
            raise ValidationError("Select a non-demo sample inside this audit period for the requested control")
        if attached == 0 and snapshot_id is None:
            raise ConflictError(
                "Attach at least one document before submitting %s." % row["code"],
                detail={"document_count": 0},
            )
        now = utc_now()
        audit = _audit_row(connection, org_id, row["audit_id"])
        documents = connection.execute(
            "SELECT d.id, d.title, d.status, d.origin, d.expires_at FROM information_request_documents rd "
            "JOIN documents d ON d.id = rd.document_id AND d.org_id = rd.org_id "
            "WHERE rd.request_id = %s AND rd.org_id = %s ORDER BY d.id", (request_id, org_id),
        ).fetchall()
        files_by_doc = _files_by_document(connection, org_id, [str(doc["id"]) for doc in documents])
        manifest = {
            "audit_id": audit["id"], "request_code": row["code"], "control_id": row["control_id"],
            "period_start": audit["period_start"], "period_end": audit["period_end"],
            "submitted_at": now, "submitted_by": actor.name,
            "documents": [
                {**doc, "status": expiry_state(doc)[0], "files": files_by_doc.get(str(doc["id"]), [])}
                for doc in documents
            ],
            "observation": dict(selected_samples[0]) if selected_samples else None,
        }
        connection.execute(
            "UPDATE information_requests SET status = 'submitted', prepared_manifest = %s, sample_snapshot_id = %s, submitted_at = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (Jsonb(manifest), snapshot_id, now, now, request_id, org_id),
        )
        audit_id = row["audit_id"]
    return get_audit(store, actor, org_id, audit_id)


def decide_request(
    store: AppStore, actor: Actor, org_id: str, request_id: int, accept: bool, note: str = "", not_required: bool = False,
) -> Dict[str, Any]:
    """The auditor's decision. A rejection must say what is wrong with the evidence."""
    if not actor.can_any("requests:approve", "audits:review_assigned"):
        raise PermissionError_(
            "Role '%s' cannot decide audit requests. An approver or admin acts for the auditor." % actor.role
        )
    if type(accept) is not bool or type(not_required) is not bool or (not_required and accept):
        raise ValidationError("Select one review decision")
    if not_required and not note.strip():
        raise ValidationError("Record why the evidence is outside the audit scope")
    decision = "not_required" if not_required else ("accepted" if accept else "rejected")
    with store.write(
        actor, "audit.request.decide", "information_request", str(request_id), org_id=org_id,
        summary="%s by %s" % (decision, actor.name), detail={"decision": decision, "accepted": accept},
    ) as connection:
        row = _request_row(connection, org_id, request_id)
        if not actor.can("requests:approve"):
            audit = connection.execute(
                "SELECT assigned_reviewer_id FROM audits WHERE id = %s AND org_id = %s FOR SHARE",
                (row["audit_id"], org_id),
            ).fetchone()
            if not actor.user_id or audit["assigned_reviewer_id"] != actor.user_id or not row["prepared_manifest"]:
                raise NotFoundError("Unknown submitted request")
        if row["status"] != "submitted":
            raise ConflictError(
                "Only a submitted request can be decided. %s is %s." % (row["code"], row["status"]),
                detail={"status": row["status"]},
            )
        if not accept and not note.strip():
            raise ValidationError(
                "Explain why the evidence was rejected so the owner can fix it.", detail={"field": "note"}
            )
        now = utc_now()
        connection.execute(
            "UPDATE information_requests SET status = %s, decided_at = %s, decided_by_user_id = %s, "
            "decision_note = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (decision, now, actor.user_id, note[:600], now, request_id, org_id),
        )
        audit_id = row["audit_id"]
    return get_audit(store, actor, org_id, audit_id)
