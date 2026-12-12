"""Third party register.

A vendor cannot become active on a critical or high criticality tier without a
completed assessment, and an assessment cannot complete without an assurance
document to point at: a current linked evidence document, or a current SOC 2
or ISO 27001 report among the vendor's own documents (`vendor_files.py`).
Termination is blocked while findings are unresolved, because that is how a
terminated vendor keeps an open finding forever.

    prospective -> active -> offboarding -> terminated
"""

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore import vendor_files
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

CRITICALITIES = ("critical", "high", "medium", "low")
#  Tiers that may not go live on trust alone.
ASSESSMENT_REQUIRED = {"critical", "high"}
NEEDS_ASSURANCE = (
    "Attach a current SOC 2 or ISO 27001 report, or link a current assurance document, "
    "before completing the assessment"
)


def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-") or "vendor"


def _add_months(stamp: str, months: int) -> str:
    moment = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    day = min(moment.day, [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1])
    return moment.replace(year=year, month=month, day=day).isoformat(timespec="seconds").replace("+00:00", "Z")


def _row(connection, org_id: str, vendor_id: str):
    row = connection.execute("SELECT * FROM vendors WHERE id = %s AND org_id = %s", (vendor_id, org_id)).fetchone()
    if row is None:
        raise NotFoundError("No vendor with id '%s'" % vendor_id)
    return row


def _days_left(stamp: Any, now: datetime) -> Optional[int]:
    if not stamp:
        return None
    try:
        return (datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) - now).days
    except ValueError:
        return None


def review_state(row, now: Optional[datetime] = None) -> Tuple[Optional[int], bool]:
    """(days until review, review overdue) for one vendor row. The Vendors page
    and the notification center both read this, so they agree on what is due."""
    left = _days_left(row["next_review_at"], now or datetime.now(timezone.utc))
    return left, left is not None and left < 0


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    vendor = dict(row)
    security = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["security_owner_user_id"], org_id)
    ).fetchone() if row["security_owner_user_id"] else None
    business = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["business_owner_user_id"], org_id)
    ).fetchone() if row["business_owner_user_id"] else None

    documents = connection.execute(
        "SELECT d.id, d.title, d.status, d.expires_at, d.category FROM vendor_documents vd "
        "JOIN documents d ON d.id = vd.document_id AND d.org_id = vd.org_id "
        "WHERE vd.vendor_id = %s AND vd.org_id = %s ORDER BY d.title",
        (row["id"], org_id),
    ).fetchall()
    findings = connection.execute(
        "SELECT f.*, u.name AS decided_by_name FROM vendor_findings f "
        "LEFT JOIN users u ON u.id = f.decided_by_user_id AND u.org_id = f.org_id "
        "WHERE f.vendor_id = %s AND f.org_id = %s ORDER BY "
        "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, f.id",
        (row["id"], org_id),
    ).fetchall()

    now = datetime.now(timezone.utc)

    shaped_documents = []
    for document in documents:
        item = dict(document)
        left = _days_left(document["expires_at"], now)
        item["days_until_expiry"] = left
        item["is_expired"] = left is not None and left < 0
        shaped_documents.append(item)

    open_findings = [dict(item) for item in findings if item["status"] == "open"]
    try:
        data_access = json.loads(row["data_access"])
        if not isinstance(data_access, list):
            data_access = []
    except (TypeError, ValueError):
        data_access = []

    review_left, review_overdue = review_state(row, now)
    files = vendor_files.files_for(connection, org_id, row["id"])
    summary = vendor_files.assurance(files)
    current_assurance = (
        bool([item for item in shaped_documents if not item["is_expired"]])
        or summary["status"] in {"current", "expiring"}
    )
    may = actor.can("vendors:write")
    may_accept = actor.can("vendors:approve")
    status = row["status"]
    needs_assessment = row["criticality"] in ASSESSMENT_REQUIRED
    files_gate = (
        {"allowed": True, "reason": ""} if may and status != "terminated"
        else {"allowed": False,
              "reason": "Your role cannot change vendor documents" if not may
              else "A terminated vendor's documents are kept as they were"}
    )

    vendor["security_owner_name"] = security["name"] if security else None
    vendor["business_owner_name"] = business["name"] if business else None
    vendor["data_access_list"] = [str(item)[:120] for item in data_access[:40]]
    vendor["documents"] = shaped_documents
    vendor["document_count"] = len(shaped_documents)
    vendor["expired_document_count"] = len([item for item in shaped_documents if item["is_expired"]])
    # The vendor's own documents, with validity derived on read, and the
    # assurance status their SOC 2 or ISO 27001 reports give it.
    vendor["files"] = files
    vendor["assurance"] = summary
    vendor["findings"] = [dict(item) for item in findings]
    vendor["finding_open"] = len(open_findings)
    vendor["finding_total"] = len(findings)
    vendor["days_until_review"] = review_left
    vendor["review_overdue"] = review_overdue
    vendor["assessment_required"] = needs_assessment
    vendor["can"] = {
        "edit": {"allowed": may and status != "terminated",
                 "reason": "" if may else "Your role cannot edit vendors"},
        "start_assessment": {"allowed": may and row["assessment_status"] == "not_started",
                             "reason": "" if row["assessment_status"] == "not_started" else "Assessment is already %s" % row["assessment_status"]},
        # An assessment with no assurance artifact is an opinion, not an assessment.
        "complete_assessment": (
            {"allowed": True, "reason": ""} if may and row["assessment_status"] == "in_progress" and current_assurance
            else {"allowed": False,
                  "reason": NEEDS_ASSURANCE
                  if row["assessment_status"] == "in_progress" else "Assessment is %s" % row["assessment_status"]}
        ),
        "activate": (
            {"allowed": True, "reason": ""}
            if may and status == "prospective" and (row["assessment_status"] == "complete" or not needs_assessment)
            else {"allowed": False,
                  "reason": ("A %s criticality vendor needs a completed assessment before going live" % row["criticality"])
                  if status == "prospective" else "Vendor is already %s" % status}
        ),
        "start_offboarding": {"allowed": may and status == "active",
                              "reason": "" if status == "active" else "Only an active vendor can be offboarded"},
        "terminate": (
            {"allowed": True, "reason": ""} if may and status == "offboarding" and not open_findings
            else {"allowed": False,
                  "reason": ("%d finding(s) are still open" % len(open_findings)) if open_findings
                  else "Only a vendor in offboarding can be terminated"}
        ),
        "accept_findings": {"allowed": may_accept,
                            "reason": "" if may_accept else "An approver or admin must accept a vendor finding"},
        "attach_file": files_gate,
        "edit_file": files_gate,
        "remove_file": files_gate,
    }
    return vendor


# ------------------------------------------------------------------------ reads


def list_vendors(store: AppStore, actor: Actor, org_id: str, include_terminated: bool = False) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM vendors WHERE org_id = %s"
        params: List[Any] = [org_id]
        if not include_terminated:
            query += " AND status != 'terminated'"
        query += " ORDER BY CASE criticality WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, name"
        return [_shape(connection, org_id, row, actor) for row in connection.execute(query, params).fetchall()]


def get_vendor(store: AppStore, actor: Actor, org_id: str, vendor_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, vendor_id), actor)


# --------------------------------------------------------------------- mutations


def create_vendor(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot add vendors" % actor.role)
    name = str(payload.get("name", "")).strip()
    if not name:
        raise ValidationError("A vendor needs a name", detail={"field": "name"})
    criticality = str(payload.get("criticality", "medium")).lower()
    if criticality not in CRITICALITIES:
        raise ValidationError("Criticality must be one of %s" % ", ".join(CRITICALITIES), detail={"field": "criticality"})
    data_access = payload.get("data_access") or []
    if not isinstance(data_access, list):
        raise ValidationError("Data access must be a list of strings", detail={"field": "data_access"})

    base = _slugify(name)
    now = utc_now()
    with store.write(actor, "vendor.create", "vendor", base, org_id=org_id, summary="Added vendor '%s'" % name) as connection:
        vendor_id, suffix = base, 2
        while connection.execute("SELECT 1 FROM vendors WHERE id = %s AND org_id = %s", (vendor_id, org_id)).fetchone():
            vendor_id, suffix = "%s-%d" % (base, suffix), suffix + 1
        connection.execute(
            "INSERT INTO vendors (id, org_id, name, category, criticality, status, assessment_status, "
            "security_owner_user_id, business_owner_user_id, data_access, is_subprocessor, "
            "review_cadence_months, contract_end_at, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, 'prospective', 'not_started', %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                vendor_id, org_id, name, str(payload.get("category", "")), criticality,
                payload.get("security_owner_user_id") or actor.user_id,
                payload.get("business_owner_user_id"),
                json.dumps([str(item)[:120] for item in data_access[:40]]),
                1 if payload.get("is_subprocessor") else 0,
                int(payload.get("review_cadence_months", 12) or 12),
                payload.get("contract_end_at"), str(payload.get("origin", "user")), now, now,
            ),
        )
    return get_vendor(store, actor, org_id, vendor_id)


def update_vendor(store: AppStore, actor: Actor, org_id: str, vendor_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot edit vendors" % actor.role)
    allowed = ("name", "category", "criticality", "security_owner_user_id", "business_owner_user_id",
               "is_subprocessor", "review_cadence_months", "contract_end_at", "assessment_note")
    fields = {key: patch[key] for key in allowed if key in patch}
    if "data_access" in patch:
        if not isinstance(patch["data_access"], list):
            raise ValidationError("Data access must be a list of strings", detail={"field": "data_access"})
        fields["data_access"] = json.dumps([str(item)[:120] for item in patch["data_access"][:40]])
    if not fields:
        raise ValidationError("No supported fields to update")
    if "criticality" in fields and str(fields["criticality"]).lower() not in CRITICALITIES:
        raise ValidationError("Unknown criticality", detail={"field": "criticality"})
    if "is_subprocessor" in fields:
        fields["is_subprocessor"] = 1 if fields["is_subprocessor"] else 0

    with store.write(
        actor, "vendor.update", "vendor", vendor_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": list(fields)},
    ) as connection:
        row = _row(connection, org_id, vendor_id)
        if row["status"] == "terminated":
            raise ConflictError("Vendor '%s' is terminated" % vendor_id)
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE vendors SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), vendor_id, org_id],
        )
    return get_vendor(store, actor, org_id, vendor_id)


def link_document(store: AppStore, actor: Actor, org_id: str, vendor_id: str, document_id: str) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot link assurance documents" % actor.role)
    with store.write(
        actor, "vendor.link_document", "vendor", vendor_id, org_id=org_id,
        summary="Linked %s" % document_id, detail={"document_id": document_id},
    ) as connection:
        _row(connection, org_id, vendor_id)
        if not connection.execute("SELECT 1 FROM documents WHERE id = %s AND org_id = %s", (document_id, org_id)).fetchone():
            raise NotFoundError("No document with id '%s'" % document_id)
        connection.execute(
            "INSERT INTO vendor_documents (vendor_id, document_id, org_id, linked_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (vendor_id, document_id, org_id, utc_now()),
        )
        connection.execute(
            "UPDATE vendors SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), vendor_id, org_id)
        )
    return get_vendor(store, actor, org_id, vendor_id)


def start_assessment(store: AppStore, actor: Actor, org_id: str, vendor_id: str) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot run vendor assessments" % actor.role)
    with store.write(actor, "vendor.assess_start", "vendor", vendor_id, org_id=org_id, summary="Started assessment") as connection:
        row = _row(connection, org_id, vendor_id)
        if row["assessment_status"] != "not_started":
            raise ConflictError(
                "Assessment for '%s' is already %s" % (vendor_id, row["assessment_status"]),
                detail={"assessment_status": row["assessment_status"]},
            )
        connection.execute(
            "UPDATE vendors SET assessment_status = 'in_progress', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), vendor_id, org_id),
        )
    return get_vendor(store, actor, org_id, vendor_id)


def complete_assessment(store: AppStore, actor: Actor, org_id: str, vendor_id: str, note: str = "") -> Dict[str, Any]:
    """Requires a current, unexpired assurance document to point at."""
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot complete vendor assessments" % actor.role)
    with store.write(actor, "vendor.assess_complete", "vendor", vendor_id, org_id=org_id, summary="Completed assessment") as connection:
        row = _row(connection, org_id, vendor_id)
        if row["assessment_status"] != "in_progress":
            raise ConflictError(
                "Assessment for '%s' is %s, not in progress" % (vendor_id, row["assessment_status"]),
                detail={"assessment_status": row["assessment_status"]},
            )
        documents = connection.execute(
            "SELECT d.expires_at FROM vendor_documents vd JOIN documents d ON d.id = vd.document_id AND d.org_id = vd.org_id "
            "WHERE vd.vendor_id = %s AND vd.org_id = %s",
            (vendor_id, org_id),
        ).fetchall()
        now = datetime.now(timezone.utc)
        current = []
        for document in documents:
            if not document["expires_at"]:
                current.append(document)
                continue
            try:
                if datetime.strptime(str(document["expires_at"])[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) >= now:
                    current.append(document)
            except ValueError:
                current.append(document)
        if not current and not vendor_files.has_current_assurance(connection, org_id, vendor_id):
            raise ConflictError(
                "%s for '%s'." % (NEEDS_ASSURANCE, vendor_id),
                detail={"linked_documents": len(documents), "current_documents": 0},
            )
        stamp = utc_now()
        connection.execute(
            "UPDATE vendors SET assessment_status = 'complete', assessed_at = %s, next_review_at = %s, "
            "assessment_note = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (stamp, _add_months(stamp, int(row["review_cadence_months"] or 12)), note[:1000], stamp, vendor_id, org_id),
        )
    return get_vendor(store, actor, org_id, vendor_id)


def activate(store: AppStore, actor: Actor, org_id: str, vendor_id: str) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot activate vendors" % actor.role)
    with store.write(actor, "vendor.activate", "vendor", vendor_id, org_id=org_id, summary="Activated") as connection:
        row = _row(connection, org_id, vendor_id)
        if row["status"] != "prospective":
            raise ConflictError("Vendor '%s' is already %s" % (vendor_id, row["status"]))
        if row["criticality"] in ASSESSMENT_REQUIRED and row["assessment_status"] != "complete":
            raise ConflictError(
                "A %s criticality vendor needs a completed assessment before going live." % row["criticality"],
                detail={"criticality": row["criticality"], "assessment_status": row["assessment_status"]},
            )
        connection.execute(
            "UPDATE vendors SET status = 'active', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), vendor_id, org_id),
        )
    return get_vendor(store, actor, org_id, vendor_id)


def start_offboarding(store: AppStore, actor: Actor, org_id: str, vendor_id: str) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot offboard vendors" % actor.role)
    with store.write(actor, "vendor.offboard", "vendor", vendor_id, org_id=org_id, summary="Started offboarding") as connection:
        row = _row(connection, org_id, vendor_id)
        if row["status"] != "active":
            raise ConflictError("Only an active vendor can be offboarded. '%s' is %s." % (vendor_id, row["status"]))
        connection.execute(
            "UPDATE vendors SET status = 'offboarding', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), vendor_id, org_id),
        )
    return get_vendor(store, actor, org_id, vendor_id)


def terminate(store: AppStore, actor: Actor, org_id: str, vendor_id: str, note: str = "") -> Dict[str, Any]:
    """Blocked while findings are open, so a terminated vendor cannot hide one."""
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot terminate vendors" % actor.role)
    with store.write(actor, "vendor.terminate", "vendor", vendor_id, org_id=org_id, summary="Terminated") as connection:
        row = _row(connection, org_id, vendor_id)
        if row["status"] != "offboarding":
            raise ConflictError(
                "Only a vendor in offboarding can be terminated. '%s' is %s." % (vendor_id, row["status"])
            )
        open_count = connection.execute(
            "SELECT COUNT(*) AS n FROM vendor_findings WHERE vendor_id = %s AND org_id = %s AND status = 'open'",
            (vendor_id, org_id),
        ).fetchone()["n"]
        if open_count:
            raise ConflictError(
                "%d finding(s) are still open for '%s'. Remediate or accept them first." % (open_count, vendor_id),
                detail={"open_findings": open_count},
            )
        connection.execute(
            "UPDATE vendors SET status = 'terminated', termination_note = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (note[:600], utc_now(), vendor_id, org_id),
        )
    return get_vendor(store, actor, org_id, vendor_id)


# ---------------------------------------------------------------------- findings


def add_finding(store: AppStore, actor: Actor, org_id: str, vendor_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot record vendor findings" % actor.role)
    title = str(payload.get("title", "")).strip()
    if not title:
        raise ValidationError("A finding needs a title", detail={"field": "title"})
    severity = str(payload.get("severity", "medium")).lower()
    if severity not in CRITICALITIES:
        raise ValidationError("Unknown severity", detail={"field": "severity"})
    now = utc_now()
    with store.write(actor, "vendor.finding.create", "vendor", vendor_id, org_id=org_id, summary="Recorded '%s'" % title) as connection:
        _row(connection, org_id, vendor_id)
        connection.execute(
            "INSERT INTO vendor_findings (vendor_id, org_id, title, detail, severity, status, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, 'open', %s, %s)",
            (vendor_id, org_id, title, str(payload.get("detail", "")), severity, now, now),
        )
    return get_vendor(store, actor, org_id, vendor_id)


def decide_finding(store: AppStore, actor: Actor, org_id: str, finding_id: int, outcome: str, reason: str = "") -> Dict[str, Any]:
    """Remediated is a fact anyone can record. Accepted is a risk decision."""
    if outcome not in {"remediated", "accepted"}:
        raise ValidationError("Outcome must be 'remediated' or 'accepted'", detail={"field": "outcome"})
    if outcome == "accepted":
        if not actor.can("vendors:approve"):
            raise PermissionError_(
                "Role '%s' cannot accept a vendor finding. An approver or admin must accept the risk." % actor.role
            )
        if not reason.strip():
            raise ValidationError("Record why this finding is being accepted", detail={"field": "reason"})
    elif not actor.can("vendors:write"):
        raise PermissionError_("Role '%s' cannot resolve vendor findings" % actor.role)

    with store.write(
        actor, "vendor.finding.decide", "vendor_finding", str(finding_id), org_id=org_id,
        summary="%s by %s" % (outcome.capitalize(), actor.name), detail={"outcome": outcome},
    ) as connection:
        row = connection.execute(
            "SELECT * FROM vendor_findings WHERE id = %s AND org_id = %s", (finding_id, org_id)
        ).fetchone()
        if row is None:
            raise NotFoundError("No vendor finding with id %s" % finding_id)
        if row["status"] != "open":
            raise ConflictError("Finding %s is already %s" % (finding_id, row["status"]))
        connection.execute(
            "UPDATE vendor_findings SET status = %s, decision_reason = %s, decided_by_user_id = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            (outcome, reason[:600], actor.user_id, utc_now(), finding_id, org_id),
        )
        vendor_id = row["vendor_id"]
    return get_vendor(store, actor, org_id, vendor_id)
