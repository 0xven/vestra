"""Sample compliance core records.

Controls come from `catalogs/*.json` (via `src.catalog.load_catalogs`), the
authoritative backend catalogs which already declare each control's automation
intent and check module. Seeding from them rather than from frontend demo data
keeps one source of truth.

The sample workspace (only) also gets ISO 27001 as a framework with no controls
loaded, origin 'sample'. A real workspace never gets it: `sync_catalogs()`
writes catalog content with origin 'catalog' and nothing else.
"""

from typing import Any, Dict, Optional

from src.appstore import audits as audit_api
from src.appstore import controls as control_api
from src.appstore import documents as document_api
from src.appstore.store import Actor, AppStore, utc_now
from src.catalog import control_modules, load_catalogs

PCI = "pci-dss-4"
SOC2 = "soc2"

OTHER_FRAMEWORKS = [
    {"id": "iso-27001", "name": "ISO 27001", "version": "2022",
     "description": "Annex A controls. Controls are not mapped in this workspace yet."},
]
FRAMEWORK_DISPLAY_NAMES = {PCI: "PCI DSS", SOC2: "SOC 2"}
FRAMEWORK_DESCRIPTIONS = {
    PCI: "Payment card industry data security standard.",
    SOC2: "AICPA Trust Services Criteria: Security (required) plus Availability, Processing Integrity, "
          "Confidentiality, and Privacy.",
}

SAMPLE_DOCUMENTS = [
    {"title": "Quarterly access review Q2 2026", "category": "Access", "owner": "it",
     "content": "Reviewer decisions for every privileged assignment, with justification for retained access.",
     "source": "access-review-q2-2026.csv", "state": "current", "controls": ["7.2.4"]},
    {"title": "External penetration test report 2026", "category": "Assessment", "owner": "security",
     "content": "Independent test of the external perimeter with findings and remediation status.",
     "source": "pentest-2026.pdf", "state": "current", "controls": ["11.4.3"]},
    {"title": "Production network diagram", "category": "Architecture", "owner": "engineering",
     "content": "Segmentation between corporate networks and the cardholder data environment.",
     "source": "network-diagram-2026.png", "state": "current", "controls": ["1.2.1", "1.3.1"]},
    {"title": "Encryption key management procedure", "category": "Procedure", "owner": "security",
     "content": "Key generation, rotation, storage, and retirement steps.",
     "source": "", "state": "draft", "controls": []},
    {"title": "Incident response tabletop record", "category": "Exercise", "owner": "security",
     "content": "Scenario, participants, measured response time, and the gaps found.",
     "source": "tabletop-2026.pdf", "state": "expiring", "controls": ["12.10.1"]},
    {"title": "Security awareness training completion", "category": "Training", "owner": "people",
     "content": "Per person assignment and completion dates for the annual module.",
     "source": "training-2025.csv", "state": "expired", "controls": []},
    {"title": "Anti-malware deployment report", "category": "Endpoint", "owner": "it",
     "content": "Enrolled devices with agent version and health state.",
     "source": "endpoint-2026.csv", "state": "current", "controls": ["5.2.1"]},
]

SAMPLE_REQUESTS = [
    {"code": "IR-001", "title": "Evidence of quarterly privileged access review", "control": "7.2.4",
     "documents": ["quarterly-access-review-q2-2026"], "outcome": "accepted"},
    {"code": "IR-002", "title": "Current network segmentation diagram", "control": "1.3.1",
     "documents": ["production-network-diagram"], "outcome": "accepted"},
    {"code": "IR-003", "title": "Most recent external penetration test", "control": "11.4.3",
     "documents": ["external-penetration-test-report-2026"], "outcome": "submitted"},
    {"code": "IR-004", "title": "Security awareness training completion for the period", "control": None,
     "documents": ["security-awareness-training-completion"], "outcome": "rejected",
     "note": "The export covers 2025. Provide completion records for the observation period."},
    {"code": "IR-005", "title": "Key management procedure and rotation evidence", "control": "3.5.1",
     "documents": [], "outcome": "open"},
    {"code": "IR-006", "title": "MFA enforcement evidence for administrative access", "control": "8.4.2",
     "documents": [], "outcome": "open"},
]


def sync_catalogs(store: AppStore, now: str, org_id: str) -> Dict[str, int]:
    """Bring every shipped framework in this org in line with `catalogs/*.json`.

    Each catalog is synced the same way the PCI catalog always has been:
    idempotent, additive for new families/controls, and a refresh of the
    fields the catalog owns for rows this seeder created. Those rows carry
    origin='catalog' (real content, in a sample or a real workspace); rows from
    before migration 0034 may still say 'sample' and are refreshed too. A
    catalog-created control whose criterion has left the catalog (for example
    the former NullExpert-only SOC 2 `CC6.9`) is retired, never deleted: see
    `_retire_removed_controls`. The ISO 27001 placeholder is NOT created here:
    it is demonstration data and only `seed_compliance()` adds it.
    """
    totals = {"frameworks": 0, "requirements": 0, "controls": 0, "controls_updated": 0, "controls_retired": 0}
    for framework_id, catalog in load_catalogs().items():
        counts = _sync_one_catalog(store, now, org_id, framework_id, catalog)
        for key in totals:
            totals[key] += counts[key]

    return totals


def _sync_one_catalog(
    store: AppStore, now: str, org_id: str, framework_id: str, catalog: Dict[str, Any],
) -> Dict[str, int]:
    # `frameworks`/`framework_requirements`/`controls` still carry a global TEXT
    # primary key (migration 0011 added `org_id` + RLS to them but did not make
    # the key composite) -- two orgs cannot both own a row literally named
    # 'pci-dss-4'. Rather than a schema migration touching every table that
    # references these three (control_documents, control_policies, audits,
    # risk_controls, information_requests -- several of them ported by other,
    # already-completed tasks), catalog row ids are namespaced by org here so
    # the same catalog content can be seeded once per org under the existing
    # schema. `code` (the human-facing identifier) is unaffected.
    meta = catalog.get("_meta", {})
    version = str(meta.get("version", ""))
    scope_note = str(meta.get("scope_note", meta.get("note", "")))[:600]
    counts = {"frameworks": 0, "requirements": 0, "controls": 0, "controls_updated": 0, "controls_retired": 0}
    catalog_codes = set()
    row_id = "%s::%s" % (framework_id, org_id)
    display_name = FRAMEWORK_DISPLAY_NAMES.get(framework_id, framework_id)
    description = FRAMEWORK_DESCRIPTIONS.get(framework_id, "")

    with store.write(
        Actor.system(), "seed.catalog_sync", "framework", row_id, org_id=org_id, summary="Synced controls from the catalog",
    ) as connection:
        if connection.execute(
            "SELECT 1 FROM frameworks WHERE id = %s AND org_id = %s", (row_id, org_id)
        ).fetchone() is None:
            # The sample workspace's admin owns the framework. A real workspace
            # has no such user, and `owner_user_id` is a foreign key, so it
            # starts with no owner rather than failing (or, worse, pointing at
            # a user of another org).
            owner = connection.execute(
                "SELECT id FROM users WHERE id = %s AND org_id = %s", ("venkatesh", org_id)
            ).fetchone()
            connection.execute(
                "INSERT INTO frameworks (id, org_id, name, version, description, status, scope_note, owner_user_id, "
                "origin, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, 'in_scope', %s, %s, 'catalog', %s, %s)",
                (row_id, org_id, display_name, version, description, scope_note, owner["id"] if owner else None, now, now),
            )
            counts["frameworks"] += 1
        else:
            # Only a framework this seeder created is refreshed from the catalog.
            connection.execute(
                "UPDATE frameworks SET version = %s, scope_note = %s, description = %s, status = 'in_scope', "
                "updated_at = %s "
                "WHERE id = %s AND org_id = %s AND origin IN ('sample', 'catalog') "
                "AND (version != %s OR scope_note != %s OR description != %s OR status != 'in_scope')",
                (version, scope_note, description, now, row_id, org_id, version, scope_note, description),
            )

        for position, family in enumerate(catalog.get("requirement_families", [])):
            requirement_id = "%s-%s::%s" % (framework_id, family["id"], org_id)
            cursor = connection.execute(
                "INSERT INTO framework_requirements (id, org_id, framework_id, code, title, position) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (requirement_id, org_id, row_id, family["id"], family["title"], position),
            )
            counts["requirements"] += cursor.rowcount if cursor.rowcount > 0 else 0
            connection.execute(
                "UPDATE framework_requirements SET title = %s, position = %s "
                "WHERE id = %s AND org_id = %s AND (title != %s OR position != %s)",
                (family["title"], position, requirement_id, org_id, family["title"], position),
            )

            for control in family.get("controls", []):
                code = str(control["control_id"])
                control_id = "%s-%s::%s" % (framework_id, code, org_id)
                automation = str(control.get("status", "manual"))
                if automation not in {"manual", "hybrid", "automatable"}:
                    automation = "manual"
                title = str(control.get("summary", ""))
                notes = str(control.get("notes", ""))[:600]
                modules = control_modules(control)
                module = modules[0] if modules else None
                catalog_codes.add(code)
                cursor = connection.execute(
                    "INSERT INTO controls (id, org_id, framework_id, requirement_id, code, title, description, "
                    "implementation_status, automation, check_module, check_modules, notes, origin, created_at, updated_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, '', 'not_started', %s, %s, %s::text[], %s, 'catalog', %s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (control_id, org_id, row_id, requirement_id, code, title, automation, module, modules, notes, now, now),
                )
                if cursor.rowcount > 0:
                    counts["controls"] += 1
                    continue
                updated = connection.execute(
                    "UPDATE controls SET title = %s, automation = %s, check_module = %s, check_modules = %s::text[], "
                    "notes = %s, requirement_id = %s, updated_at = %s "
                    "WHERE id = %s AND org_id = %s AND origin IN ('sample', 'catalog') AND ("
                    "  title != %s OR automation != %s OR COALESCE(check_module, '') != COALESCE(%s, '') "
                    "  OR check_modules != %s::text[] OR notes != %s)",
                    (title, automation, module, modules, notes, requirement_id, now,
                     control_id, org_id, title, automation, module, modules, notes),
                )
                counts["controls_updated"] += updated.rowcount if updated.rowcount > 0 else 0

        counts["controls_retired"] += _retire_removed_controls(connection, now, org_id, row_id, catalog_codes)
    return counts


RETIRED_NOTE_PREFIX = "Retired from the catalog"


def _retire_removed_controls(connection, now: str, org_id: str, framework_row_id: str, catalog_codes) -> int:
    """Retire catalog-created controls whose code is no longer in the catalog.

    Evidence is append-only and documents, policies, risks, and audit
    requests may still point at the control, so the row is never deleted.
    It is marked not applicable (which readiness already excludes) with an
    exception note saying why, and its check module is cleared so nothing
    reports it as monitored. Only rows this seeder created (origin 'catalog',
    or 'sample' on a database from before migration 0034) are touched, and
    only once: a later human edit to the exception note is respected on the
    next sync.
    """
    if not catalog_codes:
        return 0
    rows = connection.execute(
        "SELECT id, code FROM controls WHERE org_id = %s AND framework_id = %s AND origin IN ('sample', 'catalog') "
        "AND exception_note NOT LIKE %s",
        (org_id, framework_row_id, RETIRED_NOTE_PREFIX + "%"),
    ).fetchall()
    retired = 0
    for row in rows:
        if row["code"] in catalog_codes:
            continue
        note = (
            "%s on %s: %s is no longer a criterion in the shipped catalog. "
            "Evidence and links recorded against it are kept." % (RETIRED_NOTE_PREFIX, now[:10], row["code"])
        )
        cursor = connection.execute(
            "UPDATE controls SET implementation_status = 'not_applicable', exception_note = %s, "
            "check_module = NULL, check_modules = '{}'::text[], updated_at = %s WHERE id = %s AND org_id = %s",
            (note, now, row["id"], org_id),
        )
        retired += cursor.rowcount if cursor.rowcount > 0 else 0
    return retired


def _seed_placeholder_frameworks(store: AppStore, now: str, org_id: str) -> int:
    """Demo-only frameworks with no controls mapped (origin 'sample')."""
    added = 0
    with store.write(
        Actor.system(), "seed.catalog_sync", "framework", "iso-27001::%s" % org_id, org_id=org_id,
        summary="Seeded sample placeholder frameworks",
    ) as connection:
        for framework in OTHER_FRAMEWORKS:
            other_id = "%s::%s" % (framework["id"], org_id)
            cursor = connection.execute(
                "INSERT INTO frameworks (id, org_id, name, version, description, status, scope_note, "
                "origin, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, 'not_started', "
                "'No controls mapped in this workspace yet.', 'sample', %s, %s) ON CONFLICT DO NOTHING",
                (other_id, org_id, framework["name"], framework["version"], framework["description"], now, now),
            )
            added += cursor.rowcount if cursor.rowcount > 0 else 0
    return added


def seed_compliance(store: AppStore, org_id: str) -> Dict[str, int]:
    """Idempotent. Anything already present is left untouched."""
    system = Actor.system()
    admin = store.actor_from_user_id(org_id, "venkatesh")
    approver = store.actor_from_user_id(org_id, "alex-kennedy")
    created = {"frameworks": 0, "requirements": 0, "controls": 0, "documents": 0, "audits": 0, "requests": 0}
    now = utc_now()

    created.update(sync_catalogs(store, now, org_id))
    created["frameworks"] += _seed_placeholder_frameworks(store, now, org_id)

    # ------------------------------------------------------------------ documents
    existing_titles = {
        item["title"] for item in document_api.list_documents(store, admin, org_id, include_archived=True)
    }
    for record in SAMPLE_DOCUMENTS:
        if record["title"] in existing_titles:
            continue
        author = store.actor_from_user_id(org_id, record["owner"])
        document = document_api.create_document(store, author, org_id, {
            "title": record["title"], "category": record["category"], "owner_user_id": record["owner"],
            "content": record["content"], "source_name": record["source"], "origin": "sample",
            "description": "Sample evidence seeded for demonstration.",
        })
        created["documents"] += 1

        if record["state"] != "draft":
            document_api.activate(store, author, org_id, document["id"])
        if record["state"] == "expired":
            # Backdate so the derived state is genuinely expired rather than faked.
            with store.write(system, "seed.expire", "document", document["id"], org_id=org_id, summary="Backdated for demonstration") as connection:
                connection.execute(
                    "UPDATE documents SET effective_at = '2025-01-15T09:00:00Z', expires_at = '2026-01-15T09:00:00Z' "
                    "WHERE id = %s", (document["id"],),
                )
        elif record["state"] == "expiring":
            with store.write(system, "seed.expiring", "document", document["id"], org_id=org_id, summary="Backdated for demonstration") as connection:
                connection.execute(
                    "UPDATE documents SET expires_at = %s WHERE id = %s",
                    (_soon(), document["id"]),
                )

        for code in record["controls"]:
            control_id = "%s-%s::%s" % (PCI, code, org_id)
            try:
                control_api.link_document(store, admin, org_id, control_id, document["id"])
                # Written directly: the proof gate in `update_control` rightly refuses sample
                # documents as proof. The sample org shows these as implemented but "unproven",
                # because sample data proves nothing.
                with store.write(
                    system, "seed.control_implemented", "control", control_id, org_id=org_id,
                    summary="Marked a sample control implemented",
                ) as connection:
                    connection.execute(
                        "UPDATE controls SET implementation_status = 'implemented', owner_user_id = %s, "
                        "updated_at = %s WHERE id = %s AND org_id = %s",
                        (record["owner"], utc_now(), control_id, org_id),
                    )
            except Exception:
                # A catalog control the sample references may not exist. Skip it
                # rather than aborting the whole seed.
                continue

    # --------------------------------------------------------------------- audit
    if not any(item["origin"] == "sample" for item in audit_api.list_audits(store, admin, org_id)):
        audit = audit_api.create_audit(store, admin, org_id, {
            "name": "PCI DSS 4.0 annual assessment", "framework_id": "%s::%s" % (PCI, org_id),
            "auditor_org": "Ridgeline Audit", "auditor_contact": "sam.okafor@ridgeline.example",
            "period_start": "2026-04-01T00:00:00Z", "period_end": "2026-09-30T00:00:00Z",
            "lead_user_id": "venkatesh", "origin": "sample",
        })
        created["audits"] += 1
        audit_api.advance_audit(store, admin, org_id, audit["id"])  # planned -> fieldwork

        for record in SAMPLE_REQUESTS:
            audit_api.add_request(store, admin, org_id, audit["id"], {
                "code": record["code"], "title": record["title"],
                "control_id": ("%s-%s::%s" % (PCI, record["control"], org_id)) if record["control"] else None,
                "description": "Seeded information request for demonstration.",
            })
            created["requests"] += 1

        current = audit_api.get_audit(store, admin, org_id, audit["id"])
        by_code = {item["code"]: item for item in current["requests"]}
        for record in SAMPLE_REQUESTS:
            request = by_code.get(record["code"])
            if request is None or record["outcome"] == "open":
                continue
            for document_id in record["documents"]:
                try:
                    audit_api.attach_document(store, admin, org_id, request["id"], document_id)
                except Exception:
                    continue
            try:
                audit_api.submit_request(store, admin, org_id, request["id"])
                if record["outcome"] == "accepted":
                    audit_api.decide_request(store, approver, org_id, request["id"], True, "Evidence accepted.")
                elif record["outcome"] == "rejected":
                    audit_api.decide_request(store, approver, org_id, request["id"], False, record.get("note", ""))
            except Exception:
                continue

    return created


def _soon() -> str:
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(days=11)).isoformat(timespec="seconds").replace("+00:00", "Z")
