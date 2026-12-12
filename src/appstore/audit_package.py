"""Audit PBC request seeding and deterministic audit package ZIP export.

Provides two audit-readiness operations:

- `seed_pbc_requests`: idempotently creates one open PBC information request
  per applicable control in the audit's framework that does not yet have one.
- `build_audit_package_zip`: assembles a deterministic in-memory ZIP archive
  with MANIFEST.json, SHA256SUMS.txt, spreadsheet-safe control-matrix.csv,
  per-request metadata, checksum-verified attached document files (excluding
  sample documents), non-demo observation snapshots, and the SOC 2 system
  description when applicable.
"""

import csv
import hashlib
import io
import json
import re
import zipfile
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore import audits as audits_api
from src.appstore import controls as controls_api
from src.appstore import evidence as evidence_api
from src.appstore import monitors as monitor_api
from src.appstore import soc2_program
from src.appstore import system_description as sd_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_
from src.appstore.file_store import FileStore
from src.appstore.spreadsheet import spreadsheet_safe
from src.appstore.store import Actor, AppStore, utc_now
from src.appstore.uploads import read_verified, sanitize_filename
from src.brand import PRODUCT_NAME, PRODUCT_SLUG

TRUTH_BOUNDARY_NOTE = (
    "Demo check runs (trigger = 'demo') and sample records (origin = 'sample') "
    "are excluded from proof, observations, and attached document files in this audit package."
)

_SAFE_SEGMENT = re.compile(r"[^A-Za-z0-9._-]+")
_SLUG_SAFE = re.compile(r"[^a-z0-9-]+")


def _safe_slug(value: str) -> str:
    return _SLUG_SAFE.sub("-", str(value or "").strip().lower()).strip("-") or "audit"


def _safe_request_dir(code: Any, request_id: int, used: set) -> str:
    base = _SAFE_SEGMENT.sub("-", str(code or request_id).strip()).strip(".-") or str(request_id)
    candidate = base
    if candidate in used:
        candidate = "%s-%d" % (base, request_id)
    used.add(candidate)
    return candidate


def _unique_doc_filename(raw_name: Any, file_id: int, used: set) -> str:
    name = sanitize_filename(raw_name)
    if name not in used:
        used.add(name)
        return name
    stem, dot, ext = name.rpartition(".")
    if dot and stem:
        candidate = "%s-%d.%s" % (stem, file_id, ext)
    else:
        candidate = "%s-%d" % (name, file_id)
    used.add(candidate)
    return candidate


def _json_bytes(payload: Any) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n").encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _default_registered() -> List[str]:
    from src.runner import CHECK_REGISTRY

    return sorted(CHECK_REGISTRY.keys())


def _control_matrix_csv(controls: List[Dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "Framework",
        "Control",
        "Requirement",
        "Title",
        "Owner",
        "Implementation status",
        "Readiness",
        "Proving documents",
        "Proving policies",
        "Monitoring state",
        "Exception note",
        "Origin",
    ])
    for item in sorted(controls, key=lambda c: (str(c.get("code") or ""), str(c.get("id") or ""))):
        writer.writerow([
            spreadsheet_safe(item.get("framework_id")),
            spreadsheet_safe(item.get("code")),
            spreadsheet_safe(item.get("requirement_code")),
            spreadsheet_safe(item.get("title")),
            spreadsheet_safe(item.get("owner_name")),
            spreadsheet_safe(item.get("implementation_status")),
            spreadsheet_safe(item.get("readiness")),
            spreadsheet_safe(item.get("proving_evidence_count", 0)),
            spreadsheet_safe(item.get("proving_policy_count", 0)),
            spreadsheet_safe(item.get("monitoring_state")),
            spreadsheet_safe(item.get("exception_note")),
            spreadsheet_safe(item.get("origin")),
        ])
    return buf.getvalue().encode("utf-8")


def _active_entity_exceptions(connection: Any, org_id: str, now_iso: str) -> List[Dict[str, Any]]:
    """Return active rows from `entity_exceptions` if that table exists in this schema."""
    exists_row = connection.execute(
        "SELECT to_regclass('public.entity_exceptions') IS NOT NULL AS exists"
    ).fetchone()
    if not exists_row or not exists_row["exists"]:
        return []
    rows = connection.execute(
        "SELECT * FROM entity_exceptions WHERE org_id = %s",
        (org_id,),
    ).fetchall()
    active: List[Dict[str, Any]] = []
    for raw in rows:
        item = dict(raw)
        if item.get("revoked_at"):
            continue
        status = item.get("status")
        if status is not None and str(status).lower() not in {"active", "approved"}:
            continue
        expires_at = item.get("expires_at")
        if expires_at is not None and str(expires_at) <= now_iso:
            continue
        active.append(item)
    active.sort(key=lambda r: (str(r.get("test_id") or ""), str(r.get("resource_key") or ""), str(r.get("id") or "")))
    return active


def _soc2_register_inputs(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    """Assemble DC4 and DC8 inputs for SOC 2 system description export."""
    from src.appstore import incidents as incidents_api

    sd_actor = Actor(
        actor.user_id, actor.name, actor.role, org_id=org_id,
        permissions=actor.permissions | frozenset({"soc2:read"}),
    )
    program = soc2_program.get_program(store, sd_actor, org_id)["program"]
    if program is None:
        return {}
    if program.get("report_type") == "type_1" and program.get("as_of_date"):
        end: Optional[str] = str(program["as_of_date"])[:10]
        try:
            as_of = date.fromisoformat(end)
            try:
                first = as_of.replace(year=as_of.year - 1)
            except ValueError:
                first = as_of.replace(year=as_of.year - 1, day=28)
            start: Optional[str] = first.isoformat()
        except ValueError:
            start = None
    else:
        start = str(program["period_start"])[:10] if program.get("period_start") else None
        end = str(program["period_end"])[:10] if program.get("period_end") else None

    found: List[Dict[str, Any]] = []
    may_read_incidents = actor.can("incidents:read")
    in_period = 0
    for item in incidents_api.significant_incidents(store, org_id):
        occurred = str(item["detected_at"])[:10]
        if (start and occurred < start) or (end and occurred > end):
            continue
        in_period += 1
        if not may_read_incidents:
            continue
        parts = [
            item["customer_impact"].strip(),
            ("Affected systems: %s" % item["affected_systems"].strip()) if item["affected_systems"].strip() else "",
        ]
        summary = " ".join(part for part in parts if part) or "%s incident, %s" % (
            item["category"].replace("_", " "), item["status"],
        )
        found.append({
            "title": "%s: %s" % (item["reference"], item["title"]),
            "occurred_on": occurred,
            "summary": summary,
        })
    if not may_read_incidents and in_period:
        found = [{
            "title": "%d significant incident%s in the period" % (in_period, "" if in_period == 1 else "s"),
            "occurred_on": str(start or ""),
            "summary": "Details are visible to roles that can read incidents.",
        }]
    return {
        "significant_incidents": found,
        "out_of_scope_categories": [c for c in soc2_program.CATEGORY_IDS if c not in program["categories"]],
    }


def seed_pbc_requests(store: AppStore, actor: Actor, org_id: str, audit_id: str) -> Dict[str, Any]:
    """Idempotently create open PBC requests for each applicable control in the audit's framework."""
    actor.require("audits:write")
    detail: Dict[str, Any] = {}
    created_count = 0
    skipped_count = 0
    with store.write(
        actor,
        "audit.requests.seed",
        "audit",
        audit_id,
        org_id=org_id,
        summary="Seeded PBC requests for audit '%s'" % audit_id,
        detail=detail,
    ) as connection:
        audit_row = connection.execute(
            "SELECT * FROM audits WHERE id = %s AND org_id = %s FOR UPDATE",
            (audit_id, org_id),
        ).fetchone()
        if audit_row is None:
            raise NotFoundError("No audit with id '%s'" % audit_id)
        if audit_row["status"] == "complete":
            raise ConflictError("Audit '%s' is complete" % audit_id)

        controls = connection.execute(
            "SELECT id, code, title, owner_user_id FROM controls "
            "WHERE framework_id = %s AND org_id = %s AND implementation_status != 'not_applicable' "
            "ORDER BY code, id",
            (audit_row["framework_id"], org_id),
        ).fetchall()
        if monitor_api.framework_key(audit_row["framework_id"]) == "soc2":
            scoped = soc2_program.in_scope_filter(connection, org_id)
            if scoped is not None:
                controls = [c for c in controls if scoped(c["code"])]

        existing_rows = connection.execute(
            "SELECT control_id, code FROM information_requests WHERE audit_id = %s AND org_id = %s",
            (audit_id, org_id),
        ).fetchall()
        existing_control_ids = {row["control_id"] for row in existing_rows if row["control_id"]}
        used_codes = {row["code"] for row in existing_rows}
        next_num = len(existing_rows) + 1
        now = utc_now()

        for control in controls:
            if control["id"] in existing_control_ids:
                skipped_count += 1
                continue
            while True:
                code = "IR-%03d" % next_num
                next_num += 1
                if code not in used_codes:
                    used_codes.add(code)
                    break
            title = "Evidence for %s: %s" % (control["code"], control["title"])
            connection.execute(
                "INSERT INTO information_requests (org_id, audit_id, code, title, description, control_id, "
                "owner_user_id, status, due_at, created_at, updated_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, 'open', %s, %s, %s)",
                (
                    org_id,
                    audit_id,
                    code,
                    title,
                    "",
                    control["id"],
                    control["owner_user_id"] or actor.user_id,
                    None,
                    now,
                    now,
                ),
            )
            existing_control_ids.add(control["id"])
            created_count += 1

        detail["created_count"] = created_count
        detail["skipped_count"] = skipped_count

    return {
        "created_count": created_count,
        "skipped_count": skipped_count,
        "audit": audits_api.get_audit(store, actor, org_id, audit_id),
    }


def build_audit_package_zip(
    store: AppStore,
    file_store: FileStore,
    actor: Actor,
    org_id: str,
    audit_id: str,
    *,
    monitoring: Optional[controls_api.MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Tuple[str, bytes]:
    """Build a deterministic in-memory ZIP audit package for `audit_id`."""
    actor.require_any("audits:read", "audits:review_assigned")
    scoped_review = actor.can("audits:review_assigned") and not actor.can("audits:read")

    now_dt = datetime.now(timezone.utc)
    exported_at = now_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
    zip_date_time = (now_dt.year, now_dt.month, now_dt.day, now_dt.hour, now_dt.minute, now_dt.second)

    entries: Dict[str, bytes] = {}
    request_summaries: List[Dict[str, Any]] = []
    included_doc_files = 0
    included_observations = 0

    with store.read(org_id=org_id) as connection:
        audit_row = connection.execute(
            "SELECT * FROM audits WHERE id = %s AND org_id = %s",
            (audit_id, org_id),
        ).fetchone()
        if audit_row is None:
            raise NotFoundError("No audit with id '%s'" % audit_id)
        if scoped_review:
            if not actor.user_id or audit_row["assigned_reviewer_id"] != actor.user_id:
                raise PermissionError_("Role '%s' is not assigned to review audit '%s'" % (actor.role, audit_id))

        framework_row = connection.execute(
            "SELECT id, name, version FROM frameworks WHERE id = %s AND org_id = %s",
            (audit_row["framework_id"], org_id),
        ).fetchone()
        framework_name = (
            ("%s %s" % (framework_row["name"], framework_row["version"])).strip()
            if framework_row
            else audit_row["framework_id"]
        )

        raw_requests = connection.execute(
            "SELECT ir.*, c.code AS control_code, c.title AS control_title, "
            "ou.name AS owner_name, du.name AS decided_by_name "
            "FROM information_requests ir "
            "LEFT JOIN controls c ON c.id = ir.control_id AND c.org_id = ir.org_id "
            "LEFT JOIN users ou ON ou.id = ir.owner_user_id AND ou.org_id = ir.org_id "
            "LEFT JOIN users du ON du.id = ir.decided_by_user_id AND du.org_id = ir.org_id "
            "WHERE ir.audit_id = %s AND ir.org_id = %s ORDER BY ir.code, ir.id",
            (audit_id, org_id),
        ).fetchall()

        if scoped_review:
            raw_requests = [
                item for item in raw_requests
                if item["prepared_manifest"] and item["status"] != "open"
            ]

        active_exceptions = _active_entity_exceptions(connection, org_id, exported_at)
        if scoped_review and active_exceptions:
            disclosed_test_ids = set()
            disclosed_control_ids = sorted({str(r["control_id"]) for r in raw_requests if r.get("control_id")})
            if disclosed_control_ids:
                ctrl_rows = connection.execute(
                    "SELECT check_module, check_modules FROM controls WHERE org_id = %s AND id = ANY(%s)",
                    (org_id, disclosed_control_ids),
                ).fetchall()
                for ctrl_row in ctrl_rows:
                    if ctrl_row.get("check_module"):
                        disclosed_test_ids.add(str(ctrl_row["check_module"]))
                    for mod in (ctrl_row.get("check_modules") or []):
                        if mod:
                            disclosed_test_ids.add(str(mod))
            for req in raw_requests:
                manifest = req.get("prepared_manifest")
                obs = manifest.get("observation") if isinstance(manifest, dict) else None
                if isinstance(obs, dict) and obs.get("check_module"):
                    disclosed_test_ids.add(str(obs["check_module"]))
            active_exceptions = [
                exc for exc in active_exceptions
                if str(exc.get("test_id") or "") in disclosed_test_ids
            ]

        is_soc2 = monitor_api.framework_key(audit_row["framework_id"]) == "soc2"
        has_sd = bool(
            connection.execute(
                "SELECT 1 FROM system_description_sections WHERE org_id = %s AND trim(content) != '' LIMIT 1",
                (org_id,),
            ).fetchone()
        )

        # Gather per-request documents, attached file metadata, and non-demo observations.
        used_req_dirs: set = set()
        request_bundles: List[Tuple[str, Dict[str, Any], List[Dict[str, Any]], Optional[Dict[str, Any]]]] = []
        for req in raw_requests:
            safe_req_dir = _safe_request_dir(req["code"], req["id"], used_req_dirs)
            manifest_doc_ids: Optional[set] = None
            if scoped_review and isinstance(req["prepared_manifest"], dict):
                manifest_doc_ids = {
                    str(d.get("id"))
                    for d in (req["prepared_manifest"].get("documents") or [])
                    if isinstance(d, dict) and d.get("id")
                }

            linked_docs = connection.execute(
                "SELECT d.id, d.title, d.status, d.origin, d.expires_at "
                "FROM information_request_documents rd "
                "JOIN documents d ON d.id = rd.document_id AND d.org_id = rd.org_id "
                "WHERE rd.request_id = %s AND rd.org_id = %s ORDER BY d.id",
                (req["id"], org_id),
            ).fetchall()

            included_docs: List[Dict[str, Any]] = []
            excluded_sample_docs = 0
            files_to_read: List[Dict[str, Any]] = []

            for doc in linked_docs:
                if manifest_doc_ids is not None and doc["id"] not in manifest_doc_ids:
                    continue
                if doc["origin"] == "sample":
                    excluded_sample_docs += 1
                    continue
                doc_files = connection.execute(
                    "SELECT id, document_id, filename, content_type, size_bytes, sha256, uploaded_at "
                    "FROM document_files WHERE document_id = %s AND org_id = %s ORDER BY uploaded_at, id",
                    (doc["id"], org_id),
                ).fetchall()
                doc_file_list = [dict(f) for f in doc_files]
                files_to_read.extend(doc_file_list)
                included_docs.append({
                    "id": doc["id"],
                    "title": doc["title"],
                    "status": doc["status"],
                    "origin": doc["origin"],
                    "expires_at": doc["expires_at"],
                    "file_count": len(doc_file_list),
                })

            observation_payload: Optional[Dict[str, Any]] = None
            if req["sample_snapshot_id"] is not None:
                obs_row = connection.execute(
                    "SELECT es.id, es.run_id, cr.trigger AS run_trigger, es.control_id, es.check_module, "
                    "es.status, es.checked_at, es.evidence_sha256, es.summary, es.error, es.payload "
                    "FROM evidence_snapshots es "
                    "JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id "
                    "WHERE es.id = %s AND es.org_id = %s AND cr.trigger != 'demo'",
                    (req["sample_snapshot_id"], org_id),
                ).fetchone()
                if obs_row is not None:
                    observation_payload = {
                        "id": obs_row["id"],
                        "run_id": obs_row["run_id"],
                        "run_trigger": obs_row["run_trigger"],
                        "control_id": obs_row["control_id"],
                        "check_module": obs_row["check_module"],
                        "status": obs_row["status"],
                        "checked_at": obs_row["checked_at"],
                        "evidence_sha256": obs_row["evidence_sha256"],
                        "summary": obs_row["summary"],
                        "error": obs_row["error"],
                        "resource_findings": evidence_api._resource_findings(obs_row["payload"]),
                    }

            req_record = {
                "id": req["id"],
                "code": req["code"],
                "title": req["title"],
                "description": req["description"],
                "status": req["status"],
                "control_id": req["control_id"],
                "control_code": req["control_code"],
                "control_title": req["control_title"],
                "owner_name": req["owner_name"],
                "submitted_at": req["submitted_at"],
                "decided_at": req["decided_at"],
                "decided_by_name": req["decided_by_name"],
                "decision_note": req["decision_note"],
                "prepared_manifest": req["prepared_manifest"],
                "documents": included_docs,
                "excluded_sample_document_count": excluded_sample_docs,
                "observation_included": observation_payload is not None,
            }
            request_bundles.append((safe_req_dir, req_record, files_to_read, observation_payload))

    # Build control-matrix.csv using the single readiness definition in controls.py.
    monitoring_view = evidence_api.monitoring_view(store, org_id) if monitoring is None else monitoring
    registered_modules = _default_registered() if registered is None else list(registered)
    controls_list = controls_api.list_controls(
        store, actor, org_id, audit_row["framework_id"], monitoring_view, registered_modules,
    )
    entries["control-matrix.csv"] = _control_matrix_csv(controls_list)

    # Read and checksum-verify all attached document files, and serialize per-request entries.
    for safe_req_dir, req_record, files_to_read, observation_payload in request_bundles:
        used_filenames: set = set()
        bundled_files: List[Dict[str, Any]] = []
        for fmeta in files_to_read:
            raw_bytes = read_verified(file_store, org_id, fmeta["sha256"], fmeta["size_bytes"])
            safe_name = _unique_doc_filename(fmeta["filename"], fmeta["id"], used_filenames)
            archive_path = "requests/%s/documents/%s" % (safe_req_dir, safe_name)
            entries[archive_path] = raw_bytes
            included_doc_files += 1
            bundled_files.append({
                "file_id": fmeta["id"],
                "document_id": fmeta["document_id"],
                "filename": fmeta["filename"],
                "archive_path": archive_path,
                "content_type": fmeta["content_type"],
                "size_bytes": len(raw_bytes),
                "sha256": fmeta["sha256"],
            })

        req_record["bundled_files"] = bundled_files
        entries["requests/%s/request.json" % safe_req_dir] = _json_bytes(req_record)

        if observation_payload is not None:
            entries["requests/%s/observation.json" % safe_req_dir] = _json_bytes(observation_payload)
            included_observations += 1

        request_summaries.append({
            "id": req_record["id"],
            "code": req_record["code"],
            "title": req_record["title"],
            "status": req_record["status"],
            "control_id": req_record["control_id"],
            "control_code": req_record["control_code"],
            "directory": "requests/%s" % safe_req_dir,
            "bundled_file_count": len(bundled_files),
            "observation_included": req_record["observation_included"],
        })

    # Include SOC 2 system description when framework is SOC 2 or one exists for the org.
    if is_soc2 or has_sd:
        sd_actor = Actor(
            actor.user_id, actor.name, actor.role, org_id=org_id,
            permissions=actor.permissions | frozenset({"soc2:read"}),
        )
        _sd_name, sd_bytes = sd_api.export_markdown(
            store, sd_actor, org_id, **_soc2_register_inputs(store, actor, org_id),
        )
        entries["soc2/system-description.md"] = sd_bytes

    # Build MANIFEST.json summarizing every content file included in the package.
    file_entries = [
        {
            "path": path,
            "sha256": _sha256_hex(entries[path]),
            "size_bytes": len(entries[path]),
        }
        for path in sorted(entries)
    ]
    manifest = {
        "package_version": 1,
        "product": PRODUCT_NAME,
        "audit": {
            "id": audit_row["id"],
            "name": audit_row["name"],
            "framework_id": audit_row["framework_id"],
            "framework_name": framework_name,
            "stage": audit_row["status"],
            "period": {
                "start": audit_row["period_start"],
                "end": audit_row["period_end"],
            },
            "auditor_org": audit_row["auditor_org"],
            "auditor_contact": audit_row["auditor_contact"],
        },
        "exported_at": exported_at,
        "exported_by": {
            "user_id": actor.user_id,
            "name": actor.name,
            "role": actor.role,
        },
        "scoped_review": scoped_review,
        "truth_boundary_note": TRUTH_BOUNDARY_NOTE,
        "requests": request_summaries,
        "files": file_entries,
        "entity_exceptions": active_exceptions,
    }
    entries["MANIFEST.json"] = _json_bytes(manifest)

    # Build SHA256SUMS.txt covering every file in the ZIP (including MANIFEST.json).
    checksum_lines = [
        "%s  %s" % (_sha256_hex(entries[path]), path)
        for path in sorted(entries)
    ]
    entries["SHA256SUMS.txt"] = ("\n".join(checksum_lines) + "\n").encode("utf-8")

    # Write deterministic ZIP archive in sorted entry order.
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(entries):
            info = zipfile.ZipInfo(filename=path, date_time=zip_date_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, entries[path])
    zip_bytes = zip_buffer.getvalue()

    filename = "%s-audit-%s-package.zip" % (PRODUCT_SLUG, _safe_slug(audit_row["id"]))

    with store.write(
        actor,
        "audit.package_exported",
        "audit",
        audit_id,
        org_id=org_id,
        summary="Exported audit package '%s'" % filename,
        detail={
            "filename": filename,
            "request_count": len(request_summaries),
            "archive_entry_count": len(entries),
            "document_file_count": included_doc_files,
            "observation_count": included_observations,
            "control_count": len(controls_list),
            "exception_count": len(active_exceptions),
            "scoped_review": scoped_review,
        },
    ):
        pass

    return filename, zip_bytes
