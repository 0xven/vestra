"""Cross-framework Common Controls Engine ("Test Once, Satisfy Many").

Common controls group equivalent requirements across compliance frameworks
(such as PCI DSS v4.0.1 and SOC 2) under one canonical security control.
Readiness, framework coverage, deduplicated proving evidence, deduplicated
proving policies, and automated check modules are derived on read from the
underlying controls and live evidence view, never stored as stale counters.
"""

import uuid
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from src.appstore import controls as control_api
from src.appstore import monitors as monitor_api
from src.appstore.errors import ConflictError, NotFoundError, ValidationError
from src.appstore.store import Actor, AppStore, public_user, utc_now

MonitoringView = control_api.MonitoringView

VALID_ORIGINS = ("user", "catalog", "sample")
VALID_READINESS_FILTERS = ("ready", "partial", "gap", "unmapped", "excluded")

DEFAULT_COMMON_CONTROL_TEMPLATES: Tuple[Dict[str, Any], ...] = (
    {
        "code": "CC-IAM-01",
        "title": "Multi-Factor Authentication Enforcement",
        "domain": "Identity & Access",
        "description": (
            "Enforce phishing-resistant or strong multi-factor authentication for all "
            "interactive workforce, administrative, and remote access."
        ),
        "control_codes": ("8.4.2", "CC6.1"),
    },
    {
        "code": "CC-IAM-02",
        "title": "Conditional Access & Perimeter Enforcement",
        "domain": "Identity & Access",
        "description": (
            "Require risk-aware conditional access policies across cloud applications "
            "and remote access boundaries."
        ),
        "control_codes": ("8.4.3", "CC6.6"),
    },
    {
        "code": "CC-IAM-03",
        "title": "Privileged Access & Least Privilege Review",
        "domain": "Identity & Access",
        "description": (
            "Restrict administrative privileges to active authorized personnel and "
            "review privileged assignments on a recurring cadence."
        ),
        "control_codes": ("7.2.4", "CC6.3"),
    },
    {
        "code": "CC-IAM-04",
        "title": "Inactive Account Deprovisioning",
        "domain": "Identity & Access",
        "description": (
            "Promptly disable or remove dormant, terminated, and stale accounts to "
            "eliminate orphaned access paths."
        ),
        "control_codes": ("8.2.6", "CC6.2"),
    },
    {
        "code": "CC-IAM-05",
        "title": "Password Complexity & Authentication Standards",
        "domain": "Identity & Access",
        "description": (
            "Enforce minimum password length, complexity, and lockout protections "
            "wherever password-based authentication is permitted."
        ),
        "control_codes": ("8.3.6", "CC6.1"),
    },
    {
        "code": "CC-SDLC-01",
        "title": "Source Code Review & Change Management",
        "domain": "Code & SDLC",
        "description": (
            "Require peer review, status checks, and tracked approvals before "
            "production code or infrastructure changes are merged and deployed."
        ),
        "control_codes": ("6.2.1", "6.5.1", "CC8.1"),
    },
    {
        "code": "CC-NET-01",
        "title": "Encryption in Transit & Edge TLS",
        "domain": "Network & Edge",
        "description": (
            "Protect all data transmitted over public and untrusted networks with "
            "TLS 1.2 or higher and mandatory HTTPS enforcement."
        ),
        "control_codes": ("4.2.1", "CC6.7"),
    },
    {
        "code": "CC-NET-02",
        "title": "Web Application Firewall & Public Access Controls",
        "domain": "Network & Edge",
        "description": (
            "Inspect public web traffic with managed WAF rulesets and block "
            "unintended public exposure on cloud storage and network boundaries."
        ),
        "control_codes": ("6.4.2", "7.3.1", "CC6.6"),
    },
    {
        "code": "CC-LOG-01",
        "title": "Audit Logging & Security Monitoring",
        "domain": "Logging & Operations",
        "description": (
            "Capture tamper-evident audit logs across production infrastructure and "
            "continuously monitor for anomalous activity."
        ),
        "control_codes": ("10.2.1", "CC7.2"),
    },
    {
        "code": "CC-DATA-01",
        "title": "Data at Rest Encryption & Vulnerability Detection",
        "domain": "Data & Vulnerability",
        "description": (
            "Encrypt sensitive data at rest with managed keys and continuously scan "
            "repositories and dependencies for security vulnerabilities."
        ),
        "control_codes": ("3.5.1", "CC6.1", "CC7.1"),
    },
)


def _clean_text(value: Any, field: str, *, min_len: int = 1, max_len: int = 240) -> str:
    if not isinstance(value, str):
        raise ValidationError("'%s' must be a string" % field, detail={"field": field})
    text = value.strip()
    if len(text) < min_len:
        raise ValidationError("'%s' is required" % field, detail={"field": field})
    if len(text) > max_len:
        raise ValidationError(
            "'%s' must be at most %d characters" % (field, max_len),
            detail={"field": field, "max_length": max_len},
        )
    return text


def _validate_owner(connection, org_id: str, owner_user_id: Optional[str]) -> Optional[str]:
    if owner_user_id is None or owner_user_id == "":
        return None
    if not isinstance(owner_user_id, str):
        raise ValidationError("'owner_user_id' must be a string", detail={"field": "owner_user_id"})
    uid = owner_user_id.strip()
    if not uid:
        return None
    if not connection.execute(
        "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1",
        (uid, org_id),
    ).fetchone():
        raise ValidationError("Owner is not an active user", detail={"field": "owner_user_id"})
    return uid


def _common_control_row(connection, org_id: str, common_control_id: str) -> Dict[str, Any]:
    row = connection.execute(
        "SELECT * FROM common_controls WHERE id = %s AND org_id = %s",
        (common_control_id, org_id),
    ).fetchone()
    if row is None:
        raise NotFoundError("No common control with id '%s'" % common_control_id)
    return dict(row)


def _framework_label(fw_row: Optional[Dict[str, Any]]) -> str:
    if not fw_row:
        return "Unknown"
    name = str(fw_row.get("name") or "").strip()
    version = str(fw_row.get("version") or "").strip()
    fw_key = monitor_api.framework_key(str(fw_row.get("id") or ""))
    if fw_key == "pci-dss-4" and version:
        v = version if version.startswith("v") else "v%s" % version
        return "%s %s" % (name, v)
    return name or str(fw_row.get("id") or "")


def _derive_readiness(mapped_controls: List[Dict[str, Any]]) -> Tuple[str, int, int]:
    """Derives (readiness, applicable_count, ready_count) for a common control.

    - 0 linked controls -> "unmapped"
    - all linked controls excluded or out of scope -> "excluded"
    - all applicable linked controls are "ready" -> "ready"
    - some applicable linked controls are "ready" -> "partial"
    - none of the applicable linked controls are "ready" -> "gap"
    """
    if not mapped_controls:
        return "unmapped", 0, 0
    applicable = [
        item for item in mapped_controls
        if item["readiness"] != "excluded" and item.get("in_scope", True)
    ]
    if not applicable:
        return "excluded", 0, 0
    ready_count = sum(1 for item in applicable if item["readiness"] == "ready")
    if ready_count == len(applicable):
        return "ready", len(applicable), ready_count
    if ready_count > 0:
        return "partial", len(applicable), ready_count
    return "gap", len(applicable), ready_count


def _shape_many(
    connection,
    rows: List[Dict[str, Any]],
    actor: Actor,
    org_id: str,
    monitoring: MonitoringView,
    registered: List[str],
) -> List[Dict[str, Any]]:
    """Hydrate common controls and cross-framework coverage using batched SQL."""
    if not rows:
        return []

    cc_ids = [str(row["id"]) for row in rows]

    # Batch 1: all links for the requested common controls.
    link_rows = connection.execute(
        "SELECT common_control_id, control_id, created_at "
        "FROM common_control_links "
        "WHERE org_id = %s AND common_control_id = ANY(%s) "
        "ORDER BY created_at, control_id",
        (org_id, cc_ids),
    ).fetchall()

    control_ids_by_cc: Dict[str, List[str]] = {cc_id: [] for cc_id in cc_ids}
    all_control_ids_set = set()
    for link in link_rows:
        cc_id = str(link["common_control_id"])
        cid = str(link["control_id"])
        control_ids_by_cc.setdefault(cc_id, []).append(cid)
        all_control_ids_set.add(cid)

    # Batch 2: all linked controls in one query.
    linked_control_rows: List[Dict[str, Any]] = []
    if all_control_ids_set:
        linked_control_rows = connection.execute(
            "SELECT * FROM controls WHERE org_id = %s AND id = ANY(%s) ORDER BY code, id",
            (org_id, sorted(all_control_ids_set)),
        ).fetchall()

    # Batch 3: all frameworks referenced by linked controls.
    framework_ids = sorted({str(item["framework_id"]) for item in linked_control_rows if item.get("framework_id")})
    frameworks_by_id: Dict[str, Dict[str, Any]] = {}
    if framework_ids:
        for fw_row in connection.execute(
            "SELECT id, name, version FROM frameworks WHERE org_id = %s AND id = ANY(%s)",
            (org_id, framework_ids),
        ).fetchall():
            frameworks_by_id[str(fw_row["id"])] = dict(fw_row)

    # Batch 4: all owners (both common-control owners and linked-control owners).
    owner_ids = sorted({
        str(uid)
        for uid in (
            [row.get("owner_user_id") for row in rows]
            + [item.get("owner_user_id") for item in linked_control_rows]
        )
        if uid
    })
    owners_by_id: Dict[str, Dict[str, Any]] = {}
    if owner_ids:
        for user_row in connection.execute(
            "SELECT id, name FROM users WHERE id = ANY(%s) AND org_id = %s",
            (owner_ids, org_id),
        ).fetchall():
            safe = public_user(user_row)
            if safe:
                owners_by_id[str(safe["id"])] = safe

    # Batch 5: shape all linked controls once (batched docs, policies, reqs, monitors).
    shaped_controls_by_id: Dict[str, Dict[str, Any]] = {}
    soc2_scoped = None
    if linked_control_rows:
        monitor_results = monitor_api.evaluate_all(connection, org_id)
        from src.appstore import soc2_program
        soc2_scoped = soc2_program.in_scope_filter(connection, org_id)
        shaped_list = control_api._shape_many(
            connection,
            linked_control_rows,
            actor,
            org_id,
            monitoring,
            registered,
            monitor_results=monitor_results,
            prefetched_owners=owners_by_id,
        )
        for shaped_ctrl in shaped_list:
            shaped_controls_by_id[str(shaped_ctrl["id"])] = shaped_ctrl

    now_text = utc_now()
    output: List[Dict[str, Any]] = []
    for row in rows:
        cc_id = str(row["id"])
        mapped_controls: List[Dict[str, Any]] = []
        frameworks_seen: List[str] = []
        frameworks_seen_set = set()
        proving_docs_by_id: Dict[str, Dict[str, Any]] = {}
        proving_policies_by_id: Dict[str, Dict[str, Any]] = {}
        check_modules_seen: List[str] = []
        check_modules_set = set()

        for cid in control_ids_by_cc.get(cc_id, []):
            sc = shaped_controls_by_id.get(cid)
            if sc is None:
                continue
            fw_id = str(sc["framework_id"])
            fw_label = _framework_label(frameworks_by_id.get(fw_id))
            if fw_label not in frameworks_seen_set:
                frameworks_seen_set.add(fw_label)
                frameworks_seen.append(fw_label)

            in_scope = True
            if monitor_api.framework_key(fw_id) == "soc2" and soc2_scoped is not None:
                in_scope = bool(soc2_scoped(sc["code"]))

            mapped_controls.append({
                "id": sc["id"],
                "code": sc["code"],
                "title": sc["title"],
                "framework_id": fw_id,
                "framework_name": fw_label,
                "implementation_status": sc["implementation_status"],
                "readiness": sc["readiness"],
                "monitoring_state": sc["monitoring_state"],
                "check_modules": list(sc.get("check_modules") or []),
                "proving_evidence_count": int(sc.get("proving_evidence_count") or 0),
                "proving_policy_count": int(sc.get("proving_policy_count") or 0),
                "in_scope": in_scope,
            })

            for mod in sc.get("check_modules") or []:
                if mod not in check_modules_set:
                    check_modules_set.add(mod)
                    check_modules_seen.append(mod)

            for doc in sc.get("documents") or []:
                if control_api.document_proves(doc, now_text):
                    doc_id = str(doc["id"])
                    if doc_id not in proving_docs_by_id:
                        proving_docs_by_id[doc_id] = {
                            "id": doc["id"],
                            "title": doc["title"],
                            "status": doc["status"],
                            "expires_at": doc.get("expires_at"),
                        }

            for pol in sc.get("policies") or []:
                if control_api.policy_proves(pol):
                    pol_id = str(pol["id"])
                    if pol_id not in proving_policies_by_id:
                        proving_policies_by_id[pol_id] = {
                            "id": pol["id"],
                            "title": pol["title"],
                            "status": pol["status"],
                        }

        mapped_controls.sort(key=lambda item: (item["framework_name"], item["code"], item["id"]))
        frameworks_covered = sorted(frameworks_seen)
        readiness_label, applicable_count, ready_count = _derive_readiness(mapped_controls)
        owner = owners_by_id.get(str(row["owner_user_id"])) if row.get("owner_user_id") else None

        output.append({
            "id": cc_id,
            "org_id": str(row["org_id"]),
            "code": row["code"],
            "title": row["title"],
            "domain": row["domain"],
            "description": row["description"],
            "owner_user_id": row["owner_user_id"],
            "owner_name": owner["name"] if owner else None,
            "origin": row["origin"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "frameworks_covered": frameworks_covered,
            "mapped_controls": mapped_controls,
            "readiness": readiness_label,
            "mapped_count": len(mapped_controls),
            "applicable_count": applicable_count,
            "ready_count": ready_count,
            "proving_evidence_count": len(proving_docs_by_id),
            "proving_policy_count": len(proving_policies_by_id),
            "check_modules": check_modules_seen,
            "proving_documents": sorted(proving_docs_by_id.values(), key=lambda d: d["title"]),
            "proving_policies": sorted(proving_policies_by_id.values(), key=lambda p: p["title"]),
        })

    return output


def summarize_common_controls(items: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute cross-framework KPIs from a list of hydrated common controls."""
    counts = {"ready": 0, "partial": 0, "gap": 0, "unmapped": 0, "excluded": 0}
    total_links = 0
    unique_controls = set()
    cross_framework_count = 0
    automated_count = 0
    for item in items:
        state = str(item.get("readiness") or "unmapped")
        if state in counts:
            counts[state] += 1
        mapped = item.get("mapped_controls") or []
        total_links += len(mapped)
        for ctrl in mapped:
            unique_controls.add(str(ctrl["id"]))
        if len(item.get("frameworks_covered") or []) >= 2:
            cross_framework_count += 1
        if item.get("check_modules"):
            automated_count += 1
    total = len(items)
    applicable_cc = total - counts["unmapped"] - counts["excluded"]
    readiness_percent = int(round((counts["ready"] / applicable_cc) * 100)) if applicable_cc > 0 else 0
    return {
        "total": total,
        "ready": counts["ready"],
        "partial": counts["partial"],
        "gap": counts["gap"],
        "unmapped": counts["unmapped"],
        "excluded": counts["excluded"],
        "readiness_percent": readiness_percent,
        "mapped_controls_count": total_links,
        "unique_controls_mapped": len(unique_controls),
        "cross_framework_count": cross_framework_count,
        "automated_count": automated_count,
    }


# ------------------------------------------------------------------------ reads


def _list_common_controls(
    store: AppStore,
    actor: Actor,
    org_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
    *,
    domain: Optional[str] = None,
    readiness: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if readiness is not None and readiness not in VALID_READINESS_FILTERS:
        raise ValidationError(
            "Unknown readiness filter '%s'" % readiness,
            detail={"field": "readiness", "allowed": list(VALID_READINESS_FILTERS)},
        )
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM common_controls WHERE org_id = %s"
        params: List[Any] = [org_id]
        if domain:
            query += " AND domain = %s"
            params.append(domain)
        query += " ORDER BY domain, code"
        rows = [dict(r) for r in connection.execute(query, params).fetchall()]
        if not rows:
            return []
        shaped = _shape_many(connection, rows, actor, org_id, monitoring or {}, list(registered or []))
    if readiness is not None:
        shaped = [item for item in shaped if item["readiness"] == readiness]
    return shaped


def _get_common_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    common_control_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        row = _common_control_row(connection, org_id, common_control_id)
        return _shape_many(connection, [row], actor, org_id, monitoring or {}, list(registered or []))[0]


def list_common_controls(
    store: AppStore,
    actor: Actor,
    org_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
    *,
    domain: Optional[str] = None,
    readiness: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List common controls for an org with derived cross-framework readiness."""
    actor.require("controls:read")
    return _list_common_controls(
        store, actor, org_id, monitoring=monitoring, registered=registered, domain=domain, readiness=readiness
    )


def get_common_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    common_control_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Return one hydrated common control with its cross-framework mappings."""
    actor.require("controls:read")
    return _get_common_control(
        store, actor, org_id, common_control_id, monitoring=monitoring, registered=registered
    )


# --------------------------------------------------------------------- mutations


def seed_default_common_controls(
    store: AppStore,
    actor: Actor,
    org_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Idempotently seed the 10 canonical common controls and link matching org controls.

    Matches existing org controls by `controls.code` across PCI DSS and SOC 2.
    Uses `origin='catalog'` so sample purges keep canonical mappings intact.
    Existing common controls with the same code are preserved without overwriting
    user edits.
    """
    actor.require("controls:write")
    now = utc_now()
    all_target_codes = sorted({
        code
        for template in DEFAULT_COMMON_CONTROL_TEMPLATES
        for code in template["control_codes"]
    })

    created_count = 0
    existing_count = 0
    links_created = 0

    with store.write(
        actor,
        "common_control.seed",
        "common_control",
        "seed",
        org_id=org_id,
        summary="Seeded canonical cross-framework common controls",
        detail={"templates": len(DEFAULT_COMMON_CONTROL_TEMPLATES)},
    ) as connection:
        controls_by_code: Dict[str, List[str]] = {}
        for ctrl in connection.execute(
            "SELECT id, code FROM controls WHERE org_id = %s AND code = ANY(%s) ORDER BY id",
            (org_id, all_target_codes),
        ).fetchall():
            controls_by_code.setdefault(str(ctrl["code"]), []).append(str(ctrl["id"]))

        existing_by_code: Dict[str, str] = {
            str(row["code"]): str(row["id"])
            for row in connection.execute(
                "SELECT id, code FROM common_controls WHERE org_id = %s",
                (org_id,),
            ).fetchall()
        }

        for template in DEFAULT_COMMON_CONTROL_TEMPLATES:
            code = template["code"]
            cc_id = existing_by_code.get(code)
            if cc_id is None:
                cc_id = "%s::%s" % (code.lower(), org_id)
                connection.execute(
                    "INSERT INTO common_controls "
                    "(id, org_id, code, title, domain, description, owner_user_id, origin, created_at, updated_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, NULL, 'catalog', %s, %s)",
                    (cc_id, org_id, code, template["title"], template["domain"], template["description"], now, now),
                )
                existing_by_code[code] = cc_id
                created_count += 1
            else:
                existing_count += 1

            for target_code in template["control_codes"]:
                for control_id in controls_by_code.get(target_code, []):
                    cursor = connection.execute(
                        "INSERT INTO common_control_links (org_id, common_control_id, control_id, created_at) "
                        "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                        (org_id, cc_id, control_id, now),
                    )
                    if cursor.rowcount > 0:
                        links_created += cursor.rowcount

    items = _list_common_controls(store, actor, org_id, monitoring=monitoring, registered=registered)
    return {
        "created": created_count,
        "existing": existing_count,
        "links_created": links_created,
        "total_templates": len(DEFAULT_COMMON_CONTROL_TEMPLATES),
        "common_controls": items,
        "summary": summarize_common_controls(items),
    }


def create_common_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    payload: Dict[str, Any],
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Create a custom common control and optionally link initial framework controls."""
    actor.require("controls:write")
    code = _clean_text(payload.get("code"), "code", min_len=1, max_len=64)
    title = _clean_text(payload.get("title"), "title", min_len=1, max_len=240)
    domain = _clean_text(payload.get("domain"), "domain", min_len=1, max_len=120)
    raw_description = payload.get("description", "")
    if raw_description is None:
        raw_description = ""
    description = _clean_text(raw_description, "description", min_len=0, max_len=4000)

    raw_origin = payload.get("origin", "user")
    if raw_origin not in VALID_ORIGINS:
        raise ValidationError(
            "Unknown origin '%s'" % raw_origin,
            detail={"field": "origin", "allowed": list(VALID_ORIGINS)},
        )

    raw_control_ids = payload.get("control_ids")
    control_ids: List[str] = []
    if raw_control_ids is not None:
        if not isinstance(raw_control_ids, list) or not all(isinstance(c, str) and c.strip() for c in raw_control_ids):
            raise ValidationError("'control_ids' must be a list of non-empty strings", detail={"field": "control_ids"})
        seen = set()
        for cid in raw_control_ids:
            cleaned = cid.strip()
            if cleaned not in seen:
                seen.add(cleaned)
                control_ids.append(cleaned)

    cc_id = "cc-%s" % uuid.uuid4().hex[:12]
    now = utc_now()

    with store.write(
        actor,
        "common_control.create",
        "common_control",
        cc_id,
        org_id=org_id,
        summary="Created common control %s" % code,
        detail={"code": code, "title": title, "domain": domain, "control_ids": control_ids},
    ) as connection:
        if connection.execute(
            "SELECT 1 FROM common_controls WHERE org_id = %s AND code = %s",
            (org_id, code),
        ).fetchone():
            raise ConflictError(
                "A common control with code '%s' already exists" % code,
                detail={"field": "code", "code": code},
            )
        owner_id = _validate_owner(connection, org_id, payload.get("owner_user_id"))
        if control_ids:
            found = {
                str(r["id"])
                for r in connection.execute(
                    "SELECT id FROM controls WHERE org_id = %s AND id = ANY(%s)",
                    (org_id, control_ids),
                ).fetchall()
            }
            missing = [cid for cid in control_ids if cid not in found]
            if missing:
                raise NotFoundError("No control with id '%s'" % missing[0])

        connection.execute(
            "INSERT INTO common_controls "
            "(id, org_id, code, title, domain, description, owner_user_id, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (cc_id, org_id, code, title, domain, description, owner_id, raw_origin, now, now),
        )
        for cid in control_ids:
            connection.execute(
                "INSERT INTO common_control_links (org_id, common_control_id, control_id, created_at) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (org_id, cc_id, cid, now),
            )

    return _get_common_control(store, actor, org_id, cc_id, monitoring=monitoring, registered=registered)


def update_common_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    common_control_id: str,
    patch: Dict[str, Any],
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Update mutable metadata on an existing common control."""
    actor.require("controls:write")
    allowed = ("code", "title", "domain", "description", "owner_user_id")
    raw_fields = {key: patch[key] for key in allowed if key in patch}
    if not raw_fields:
        raise ValidationError("No supported fields to update")

    fields: Dict[str, Any] = {}
    if "code" in raw_fields:
        fields["code"] = _clean_text(raw_fields["code"], "code", min_len=1, max_len=64)
    if "title" in raw_fields:
        fields["title"] = _clean_text(raw_fields["title"], "title", min_len=1, max_len=240)
    if "domain" in raw_fields:
        fields["domain"] = _clean_text(raw_fields["domain"], "domain", min_len=1, max_len=120)
    if "description" in raw_fields:
        desc = "" if raw_fields["description"] is None else raw_fields["description"]
        fields["description"] = _clean_text(desc, "description", min_len=0, max_len=4000)

    summary = "Updated %s" % ", ".join(sorted(raw_fields))
    with store.write(
        actor,
        "common_control.update",
        "common_control",
        common_control_id,
        org_id=org_id,
        summary=summary,
        detail={"fields": sorted(raw_fields)},
    ) as connection:
        existing = _common_control_row(connection, org_id, common_control_id)
        if "code" in fields and fields["code"] != existing["code"]:
            if connection.execute(
                "SELECT 1 FROM common_controls WHERE org_id = %s AND code = %s AND id != %s",
                (org_id, fields["code"], common_control_id),
            ).fetchone():
                raise ConflictError(
                    "A common control with code '%s' already exists" % fields["code"],
                    detail={"field": "code", "code": fields["code"]},
                )
        if "owner_user_id" in raw_fields:
            fields["owner_user_id"] = _validate_owner(connection, org_id, raw_fields["owner_user_id"])

        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE common_controls SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), common_control_id, org_id],
        )

    return _get_common_control(store, actor, org_id, common_control_id, monitoring=monitoring, registered=registered)


def delete_common_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    common_control_id: str,
) -> Dict[str, Any]:
    """Delete a common control and cascade-remove its framework control links."""
    actor.require("controls:write")
    with store.write(
        actor,
        "common_control.delete",
        "common_control",
        common_control_id,
        org_id=org_id,
        summary="Deleted common control %s" % common_control_id,
    ) as connection:
        existing = _common_control_row(connection, org_id, common_control_id)
        connection.execute(
            "DELETE FROM common_controls WHERE id = %s AND org_id = %s",
            (common_control_id, org_id),
        )
    return {"deleted": True, "id": common_control_id, "code": existing["code"]}


def link_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    common_control_id: str,
    control_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Link one framework control to a common control."""
    return link_controls(
        store, actor, org_id, common_control_id, [control_id], monitoring=monitoring, registered=registered
    )


def link_controls(
    store: AppStore,
    actor: Actor,
    org_id: str,
    common_control_id: str,
    control_ids: Iterable[str],
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Link one or more framework controls to a common control in one transaction."""
    actor.require("controls:write")
    cleaned_ids: List[str] = []
    seen = set()
    for cid in control_ids:
        if not isinstance(cid, str) or not cid.strip():
            raise ValidationError("Each control_id must be a non-empty string", detail={"field": "control_id"})
        val = cid.strip()
        if val not in seen:
            seen.add(val)
            cleaned_ids.append(val)
    if not cleaned_ids:
        raise ValidationError("At least one control_id is required", detail={"field": "control_id"})

    now = utc_now()
    with store.write(
        actor,
        "common_control.link_control",
        "common_control",
        common_control_id,
        org_id=org_id,
        summary="Linked %d control(s)" % len(cleaned_ids),
        detail={"control_ids": cleaned_ids},
    ) as connection:
        _common_control_row(connection, org_id, common_control_id)
        found = {
            str(r["id"])
            for r in connection.execute(
                "SELECT id FROM controls WHERE org_id = %s AND id = ANY(%s)",
                (org_id, cleaned_ids),
            ).fetchall()
        }
        missing = [cid for cid in cleaned_ids if cid not in found]
        if missing:
            raise NotFoundError("No control with id '%s'" % missing[0])
        for cid in cleaned_ids:
            connection.execute(
                "INSERT INTO common_control_links (org_id, common_control_id, control_id, created_at) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (org_id, common_control_id, cid, now),
            )
        connection.execute(
            "UPDATE common_controls SET updated_at = %s WHERE id = %s AND org_id = %s",
            (now, common_control_id, org_id),
        )

    return _get_common_control(store, actor, org_id, common_control_id, monitoring=monitoring, registered=registered)


def unlink_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    common_control_id: str,
    control_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Unlink a framework control from a common control."""
    actor.require("controls:write")
    cid = _clean_text(control_id, "control_id", min_len=1, max_len=240)
    with store.write(
        actor,
        "common_control.unlink_control",
        "common_control",
        common_control_id,
        org_id=org_id,
        summary="Unlinked control %s" % cid,
        detail={"control_id": cid},
    ) as connection:
        _common_control_row(connection, org_id, common_control_id)
        cursor = connection.execute(
            "DELETE FROM common_control_links "
            "WHERE org_id = %s AND common_control_id = %s AND control_id = %s",
            (org_id, common_control_id, cid),
        )
        if cursor.rowcount == 0:
            raise NotFoundError("Control '%s' is not linked to common control '%s'" % (cid, common_control_id))
        connection.execute(
            "UPDATE common_controls SET updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), common_control_id, org_id),
        )

    return _get_common_control(store, actor, org_id, common_control_id, monitoring=monitoring, registered=registered)
