"""Controls and frameworks.

Controls are the hinge of the compliance model. Framework readiness is derived
from control state rather than stored, so it cannot drift from reality.

Monitoring state is read from the evidence database and passed in as `monitoring`
rather than joined in SQL. The two databases stay separate by design (KLR-019),
so the caller supplies the evidence view and this module composes it.
"""

from typing import Any, Dict, List, Optional, Tuple

from src.appstore import monitors as monitor_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, public_user, utc_now

IMPLEMENTATION_STATES = ("not_started", "in_progress", "implemented", "not_applicable")

#  The evidence view every read takes: `{control code: {check module: record}}`,
#  what `evidence.monitoring_view` returns.
MonitoringView = Dict[str, Dict[str, Dict[str, Any]]]



def _control_row(connection, org_id: str, control_id: str):
    row = connection.execute(
        "SELECT * FROM controls WHERE id = %s AND org_id = %s", (control_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No control with id '%s'" % control_id)
    return row


#  What each registered module can say about a control, worst first. A control
#  with several registered modules takes the worst of them, so it is "passing"
#  only when every one of them is (spec D3). `declared_only` never competes:
#  a module with no code behind it is an intention, not a state.
_STATE_RANK = {
    "failing": 0, "check_failed": 1, "unknown": 2, "stale": 3, "awaiting_first_run": 4, "passing": 5,
}


def _control_modules(row) -> List[str]:
    """The check modules a control row declares, in catalog order.

    Reads `check_modules` (migration 0035) and falls back to the legacy single
    `check_module`, which is all a row written before that column existed has.
    """
    modules = row.get("check_modules")
    if modules:
        return [str(module) for module in modules]
    legacy = row.get("check_module")
    return [str(legacy)] if legacy else []


def _control_evidence(row, monitoring: MonitoringView) -> Dict[str, Dict[str, Any]]:
    """The latest evidence per module for this control: `{module: record}`.

    Evidence is keyed by the catalog control id, which is the control's `code`.
    The internal id is still tried so a view built either way resolves.
    """
    return monitoring.get(row["code"]) or monitoring.get(row["id"]) or {}


def _module_state(module: str, evidence_by_module: Dict[str, Dict[str, Any]], registered: List[str]) -> str:
    """One module's state for one control, in this module's vocabulary."""
    if module not in registered:
        return "declared_only"
    latest = evidence_by_module.get(module)
    # A demo run's result is fiction, never a monitoring state. The view the API
    # passes (`evidence.monitoring_view`) already leaves demo runs out; this
    # guard keeps a view built another way from turning one into "passing".
    if not latest or latest.get("is_demo"):
        return "awaiting_first_run"
    if latest.get("is_stale"):
        return "stale"
    status = str(latest.get("status", ""))
    return {"pass": "passing", "fail": "failing", "check_failed": "check_failed"}.get(status, "unknown")


def _monitoring_state(row, monitoring: MonitoringView, registered: List[str]) -> str:
    """What the evidence pipeline actually says about this control.

    `monitoring` is `{control code: {check module: record}}`, the shape
    `evidence.monitoring_view` returns. The state is the worst state among the
    control's registered modules, and a module that is only declared never
    changes it. A control with modules but none registered is `declared_only`.
    """
    modules = _control_modules(row)
    if not modules:
        return "manual"
    live = [module for module in modules if module in registered]
    if not live:
        return "declared_only"
    evidence_by_module = _control_evidence(row, monitoring)
    return min((_module_state(module, evidence_by_module, registered) for module in live), key=_STATE_RANK.__getitem__)


def monitoring_checks(row, monitoring: MonitoringView, registered: List[str]) -> List[Dict[str, Any]]:
    """Per-module standing for the API: `[{module, registered, state, checked_at, summary, demo}]`.

    Every module the control declares appears, registered or not, in catalog
    order. `state` uses the control state vocabulary, so a declared-only module
    reads `declared_only` and carries no result.
    """
    evidence_by_module = _control_evidence(row, monitoring)
    checks: List[Dict[str, Any]] = []
    for module in _control_modules(row):
        is_registered = module in registered
        record = evidence_by_module.get(module) if is_registered else None
        checks.append({
            "module": module,
            "registered": is_registered,
            "state": _module_state(module, evidence_by_module, registered),
            "checked_at": record.get("checked_at") if record else None,
            "summary": record.get("summary") if record else None,
            "demo": bool(record.get("is_demo")) if record else False,
        })
    return checks


#  Policy statuses that mean the policy is in force (policies.STATUSES).
PROVING_POLICY_STATUSES = ("approved", "published")


def document_proves(row, now_text: Optional[str] = None) -> bool:
    """A linked document is proof only when it is current (not draft or archived),
    not past its expiry, and not sample data. Sample data proves nothing."""
    if row["status"] != "current" or row.get("origin") == "sample":
        return False
    expires = row.get("expires_at")
    return not (expires and str(expires) <= (now_text or utc_now()))


def policy_proves(row) -> bool:
    """A linked policy is proof only when it is approved or published and not sample data."""
    return row["status"] in PROVING_POLICY_STATUSES and row.get("origin") != "sample"


def _proving_counts(connection, org_id: str, control_id: str) -> Tuple[int, int]:
    """(documents, policies) linked to the control that count as proof."""
    documents = connection.execute(
        "SELECT d.status, d.expires_at, d.origin FROM control_documents cd "
        "JOIN documents d ON d.id = cd.document_id AND d.org_id = cd.org_id "
        "WHERE cd.control_id = %s AND cd.org_id = %s",
        (control_id, org_id),
    ).fetchall()
    policies = connection.execute(
        "SELECT p.status, p.origin FROM control_policies cp "
        "JOIN policies p ON p.id = cp.policy_id AND p.org_id = cp.org_id "
        "WHERE cp.control_id = %s AND cp.org_id = %s",
        (control_id, org_id),
    ).fetchall()
    now_text = utc_now()
    return (
        sum(1 for item in documents if document_proves(item, now_text)),
        sum(1 for item in policies if policy_proves(item)),
    )


def _monitor_standing(connection, org_id: str, row) -> Tuple[bool, List[str]]:
    """(monitor proof, titles of failing real-data monitors) for one control."""
    results = monitor_api.evaluate_for_control(connection, org_id, row["framework_id"], row["code"])
    return (
        monitor_api.proves(results, row["framework_id"], row["code"]),
        monitor_api.blocking(results, row["framework_id"], row["code"]),
    )


def _proof(
    evidence_count: int, policy_count: int, monitoring_state: str, monitor_proof: bool = False,
    monitor_blockers: Optional[List[str]] = None,
) -> bool:
    """The one definition of "something proves this control".

    A linked document, a linked policy, a check that is registered and
    currently passing in a real run (a demo run never counts, see
    `evidence.monitoring_view`), or a control monitor mapped to this control
    that is passing, over a non-empty population, with no sample record behind
    it (`monitors.is_proof`). A `check_module` the catalog merely declares is not proof:
    it is an intention, and four of the catalog's modules have no code behind
    them. `_monitoring_state` only returns "passing" for a registered module with
    a fresh passing result, so reading it here keeps the write gate and the
    readiness label on the same rule. A monitor that is empty or sample-backed
    proves nothing, the way a demo run proves nothing. See KLR-025, KLR-026,
    proves nothing, the way a demo check run proves nothing. See KLR-025, KLR-026,
    and KLR-099.

    `evidence_count` and `policy_count` are the PROVING counts (`document_proves`,
    `policy_proves`): a draft, archived, expired or sample record is not proof.
    A mapped monitor failing over real data blocks proof altogether
    (`monitor_blockers`), whatever else is linked.
    """
    if monitor_blockers:
        return False
    return evidence_count > 0 or policy_count > 0 or monitoring_state == "passing" or monitor_proof


def blocked_reason(monitor_blockers: List[str]) -> str:
    return "Control monitor failing over real records: %s. Resolve it before marking this implemented" % (
        ", ".join(monitor_blockers))


NO_PROOF_REASON = (
    "Link evidence (current, not sample data), an approved or published policy, a passing registered check, or a passing "
    "control monitor over real records (not sample data) before marking this implemented"
)


def _readiness(
    row, evidence_count: int, policy_count: int, monitoring_state: str, monitor_proof: bool = False,
    monitor_blockers: Optional[List[str]] = None,
) -> str:
    status = row["implementation_status"]
    if status == "not_applicable":
        return "excluded"
    if status == "not_started":
        return "gap"
    proven = _proof(evidence_count, policy_count, monitoring_state, monitor_proof, monitor_blockers)
    if status == "implemented":
        return "ready" if proven else "unproven"
    return "partial"


def _permissions(
    row, actor: Actor, evidence_count: int, policy_count: int, monitoring_state: str, monitor_proof: bool = False,
    monitor_blockers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    may_edit = actor.can("controls:write")
    proven = _proof(evidence_count, policy_count, monitoring_state, monitor_proof, monitor_blockers)
    result: Dict[str, Any] = {
        "edit": {"allowed": may_edit, "reason": "" if may_edit else "Your role cannot edit controls"},
        "assign_owner": {"allowed": may_edit, "reason": "" if may_edit else "Your role cannot assign owners"},
        "link_evidence": {"allowed": may_edit, "reason": "" if may_edit else "Your role cannot link evidence"},
    }
    if not may_edit:
        result["mark_implemented"] = {"allowed": False, "reason": "Your role cannot change control status"}
        result["mark_not_applicable"] = {"allowed": False, "reason": "Your role cannot change control status"}
        return result
    result["mark_implemented"] = (
        {"allowed": True, "reason": ""}
        if proven
        else {"allowed": False, "reason": blocked_reason(monitor_blockers) if monitor_blockers else NO_PROOF_REASON}
    )
    result["mark_not_applicable"] = (
        {"allowed": True, "reason": ""}
        if str(row["exception_note"] or "").strip()
        else {"allowed": False, "reason": "Record an exception note before excluding this control"}
    )
    return result


def _shape_many(
    connection,
    rows: List[Any],
    actor: Actor,
    org_id: str,
    monitoring: MonitoringView,
    registered: List[str],
    monitor_results: Optional[Dict[str, Dict[str, Any]]] = None,
    prefetched_owners: Optional[Dict[str, Dict[str, Any]]] = None,
    prefetched_requirements: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    if not rows:
        return []

    control_ids = [str(row["id"]) for row in rows]

    docs_by_control: Dict[str, List[Dict[str, Any]]] = {}
    for item in connection.execute(
        "SELECT cd.control_id, d.id, d.title, d.status, d.expires_at, d.origin "
        "FROM control_documents cd "
        "JOIN documents d ON d.id = cd.document_id AND d.org_id = cd.org_id "
        "WHERE cd.control_id = ANY(%s) AND cd.org_id = %s "
        "ORDER BY d.title",
        (control_ids, org_id),
    ).fetchall():
        docs_by_control.setdefault(str(item["control_id"]), []).append({
            "id": item["id"],
            "title": item["title"],
            "status": item["status"],
            "expires_at": item["expires_at"],
            "origin": item["origin"],
        })

    policies_by_control: Dict[str, List[Dict[str, Any]]] = {}
    for item in connection.execute(
        "SELECT cp.control_id, p.id, p.title, p.status, p.origin "
        "FROM control_policies cp "
        "JOIN policies p ON p.id = cp.policy_id AND p.org_id = cp.org_id "
        "WHERE cp.control_id = ANY(%s) AND cp.org_id = %s "
        "ORDER BY p.title",
        (control_ids, org_id),
    ).fetchall():
        policies_by_control.setdefault(str(item["control_id"]), []).append({
            "id": item["id"],
            "title": item["title"],
            "status": item["status"],
            "origin": item["origin"],
        })

    owners_by_id: Dict[str, Dict[str, Any]] = dict(prefetched_owners) if prefetched_owners is not None else {}
    missing_owner_ids = sorted({
        str(row["owner_user_id"])
        for row in rows
        if row.get("owner_user_id") and str(row["owner_user_id"]) not in owners_by_id
    })
    if missing_owner_ids and prefetched_owners is None:
        for user_row in connection.execute(
            "SELECT id, name FROM users WHERE id = ANY(%s) AND org_id = %s",
            (missing_owner_ids, org_id),
        ).fetchall():
            safe = public_user(user_row)
            if safe:
                owners_by_id[str(safe["id"])] = safe

    reqs_by_id: Dict[str, Dict[str, Any]] = dict(prefetched_requirements) if prefetched_requirements is not None else {}
    missing_req_ids = sorted({
        str(row["requirement_id"])
        for row in rows
        if row.get("requirement_id") and str(row["requirement_id"]) not in reqs_by_id
    })
    if missing_req_ids:
        for req_row in connection.execute(
            "SELECT id, code, title FROM framework_requirements WHERE id = ANY(%s) AND org_id = %s",
            (missing_req_ids, org_id),
        ).fetchall():
            reqs_by_id[str(req_row["id"])] = req_row

    #  Control monitors (KLR-099). The list and summary reads evaluate every
    #  monitor once and pass the results in; a caller that passes none gets only
    #  a single control's mapped monitors evaluated (or all monitors for batches).
    if monitor_results is None:
        if len(rows) == 1:
            monitor_results = monitor_api.evaluate_for_control(
                connection, org_id, rows[0]["framework_id"], rows[0]["code"]
            )
        else:
            monitor_results = monitor_api.evaluate_all(connection, org_id)

    now_text = utc_now()
    shaped: List[Dict[str, Any]] = []
    for row in rows:
        control = dict(row)
        control_id = str(row["id"])
        evidence = docs_by_control.get(control_id, [])
        policies = policies_by_control.get(control_id, [])
        owner = owners_by_id.get(str(row["owner_user_id"])) if row.get("owner_user_id") else None
        requirement = reqs_by_id.get(str(row["requirement_id"])) if row.get("requirement_id") else None

        monitoring_state = _monitoring_state(row, monitoring, registered)
        modules = _control_modules(row)
        control["check_modules"] = modules
        control["check_module"] = modules[0] if modules else None
        control["checks"] = monitoring_checks(row, monitoring, registered)
        monitor_proof = monitor_api.proves(monitor_results, row["framework_id"], row["code"])
        monitor_blockers = monitor_api.blocking(monitor_results, row["framework_id"], row["code"])
        control["monitors"] = monitor_api.summarize(monitor_results, row["framework_id"], row["code"])
        control["owner_name"] = owner["name"] if owner else None
        control["requirement_code"] = requirement["code"] if requirement else None
        control["requirement_title"] = requirement["title"] if requirement else None
        control["documents"] = evidence
        control["policies"] = policies
        #  evidence_count and policy_count are what is linked; the proving counts are
        #  what feeds readiness and the implemented gate (see `_proof`).
        proving_documents = sum(1 for item in evidence if document_proves(item, now_text))
        proving_policies = sum(1 for item in policies if policy_proves(item))
        control["evidence_count"] = len(evidence)
        control["policy_count"] = len(policies)
        control["proving_evidence_count"] = proving_documents
        control["proving_policy_count"] = proving_policies
        control["monitor_blockers"] = monitor_blockers
        control["monitoring_state"] = monitoring_state
        control["readiness"] = _readiness(
            row, proving_documents, proving_policies, monitoring_state, monitor_proof, monitor_blockers)
        control["can"] = _permissions(
            row, actor, proving_documents, proving_policies, monitoring_state, monitor_proof, monitor_blockers)
        shaped.append(control)
    return shaped


def _shape(
    connection,
    row,
    actor: Actor,
    org_id: str,
    monitoring: MonitoringView,
    registered: List[str],
    monitor_results: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    return _shape_many(connection, [row], actor, org_id, monitoring, registered, monitor_results)[0]


def resolve_control_ref(connection, org_id: str, ref: Any) -> str:
    """The control a caller named, whether by internal id or by framework code.

    The policy library has always named controls the way people read them, by
    code, while the control register keys the relationship by internal id. Codes
    are unique inside a framework and not across them, so an ambiguous code is
    refused rather than resolved to whichever row happened to come first.
    """
    text = str(ref or "").strip()
    if not text:
        raise ValidationError("A control reference cannot be empty", detail={"field": "controls"})
    exact = connection.execute(
        "SELECT id FROM controls WHERE id = %s AND org_id = %s", (text, org_id)
    ).fetchone()
    if exact:
        return str(exact["id"])
    matches = connection.execute(
        "SELECT id FROM controls WHERE code = %s AND org_id = %s ORDER BY id", (text, org_id)
    ).fetchall()
    if len(matches) == 1:
        return str(matches[0]["id"])
    if not matches:
        raise ValidationError(
            "No control in this workspace is '%s'" % text[:60],
            detail={"field": "controls", "control_ref": text[:60]},
        )
    raise ValidationError(
        "More than one framework uses control code '%s'. Name the control by its id instead." % text[:60],
        detail={
            "field": "controls",
            "control_ref": text[:60],
            "candidates": [str(item["id"]) for item in matches][:10],
        },
    )


# ------------------------------------------------------------------------ reads


def list_controls(
    store: AppStore,
    actor: Actor,
    org_id: str,
    framework_id: Optional[str] = None,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM controls WHERE org_id = %s"
        params: List[Any] = [org_id]
        if framework_id:
            query += " AND framework_id = %s"
            params.append(framework_id)
        query += " ORDER BY code"
        rows = connection.execute(query, params).fetchall()
        if not rows:
            return []
        results = monitor_api.evaluate_all(connection, org_id)
        return _shape_many(connection, rows, actor, org_id, monitoring or {}, registered or [], results)


def get_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    control_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(
            connection, _control_row(connection, org_id, control_id), actor, org_id, monitoring or {}, registered or []
        )


def framework_summary(
    store: AppStore,
    actor: Actor,
    org_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Frameworks with readiness computed from their controls, never stored."""
    frameworks: List[Dict[str, Any]] = []
    with store.read(org_id=org_id) as connection:
        framework_rows = connection.execute(
            "SELECT * FROM frameworks WHERE org_id = %s ORDER BY name", (org_id,)
        ).fetchall()
        if not framework_rows:
            return []
        results = monitor_api.evaluate_all(connection, org_id)
        #  SOC 2 criteria in categories outside the program's scope are not counted,
        #  so this agrees with `soc2_program.readiness` (None when there is no program).
        from src.appstore import soc2_program
        scoped = soc2_program.in_scope_filter(connection, org_id)

        framework_ids = [str(row["id"]) for row in framework_rows]
        soc2_ids = {str(row["id"]) for row in framework_rows if monitor_api.framework_key(row["id"]) == "soc2"}

        all_control_rows = connection.execute(
            "SELECT * FROM controls WHERE framework_id = ANY(%s) AND org_id = %s ORDER BY code",
            (framework_ids, org_id),
        ).fetchall()
        in_scope_rows = [
            item for item in all_control_rows
            if not (str(item["framework_id"]) in soc2_ids and scoped is not None and not scoped(item["code"]))
        ]

        reqs_by_framework: Dict[str, List[Dict[str, Any]]] = {}
        reqs_by_id: Dict[str, Dict[str, Any]] = {}
        for req_row in connection.execute(
            "SELECT id, framework_id, code, title, position FROM framework_requirements "
            "WHERE framework_id = ANY(%s) AND org_id = %s ORDER BY position, code",
            (framework_ids, org_id),
        ).fetchall():
            reqs_by_id[str(req_row["id"])] = req_row
            reqs_by_framework.setdefault(str(req_row["framework_id"]), []).append({
                "id": req_row["id"],
                "code": req_row["code"],
                "title": req_row["title"],
                "position": req_row["position"],
            })

        owner_ids = sorted({
            str(uid)
            for uid in (
                [row.get("owner_user_id") for row in framework_rows]
                + [item.get("owner_user_id") for item in in_scope_rows]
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

        shaped_controls = _shape_many(
            connection,
            in_scope_rows,
            actor,
            org_id,
            monitoring or {},
            registered or [],
            results,
            prefetched_owners=owners_by_id,
            prefetched_requirements=reqs_by_id,
        )
        controls_by_framework: Dict[str, List[Dict[str, Any]]] = {}
        for item in shaped_controls:
            controls_by_framework.setdefault(str(item["framework_id"]), []).append(item)

        for row in framework_rows:
            framework = dict(row)
            fw_id = str(row["id"])
            controls = controls_by_framework.get(fw_id, [])
            applicable = [item for item in controls if item["readiness"] != "excluded"]
            ready = [item for item in applicable if item["readiness"] == "ready"]
            owner = owners_by_id.get(str(row["owner_user_id"])) if row.get("owner_user_id") else None
            framework["owner_name"] = owner["name"] if owner else None
            framework["control_total"] = len(controls)
            framework["control_applicable"] = len(applicable)
            framework["control_ready"] = len(ready)
            framework["control_excluded"] = len(controls) - len(applicable)
            framework["readiness_percent"] = int(round(len(ready) / len(applicable) * 100)) if applicable else 0
            framework["monitored_controls"] = len([item for item in controls if item["monitoring_state"] == "passing"])
            framework["failing_controls"] = len([
                item for item in controls if item["monitoring_state"] in {"failing", "check_failed"}
            ])
            framework["unowned_controls"] = len([item for item in controls if not item["owner_user_id"]])
            framework["requirements"] = reqs_by_framework.get(fw_id, [])
            frameworks.append(framework)
    return frameworks


# --------------------------------------------------------------------- mutations


def update_control(
    store: AppStore,
    actor: Actor,
    org_id: str,
    control_id: str,
    patch: Dict[str, Any],
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """`monitoring` and `registered` are the same evidence view the reads use.

    They are required to answer whether a check proves this control. Omitting
    them is treated as "no check has proved anything", which refuses rather than
    allows, so a caller that cannot see the evidence database cannot mark a
    control implemented on the strength of a module name.
    """
    if not actor.can("controls:write"):
        raise PermissionError_("Role '%s' cannot edit controls" % actor.role)
    allowed = ("owner_user_id", "implementation_status", "notes", "exception_note", "title", "description")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")

    status = fields.get("implementation_status")
    if status is not None and status not in IMPLEMENTATION_STATES:
        raise ValidationError(
            "Unknown implementation status '%s'" % status,
            detail={"field": "implementation_status", "allowed": list(IMPLEMENTATION_STATES)},
        )

    summary = "Updated %s" % ", ".join(sorted(fields))
    with store.write(
        actor, "control.update", "control", control_id, org_id=org_id, summary=summary, detail={"fields": fields}
    ) as connection:
        row = _control_row(connection, org_id, control_id)

        if "owner_user_id" in fields and fields["owner_user_id"]:
            if not connection.execute(
                "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1",
                (fields["owner_user_id"], org_id),
            ).fetchone():
                raise ValidationError("Owner is not an active user", detail={"field": "owner_user_id"})

        if status == "implemented":
            evidence, policies = _proving_counts(connection, org_id, row["id"])
            monitoring_state = _monitoring_state(row, monitoring or {}, registered or [])
            monitor_proof, monitor_blockers = _monitor_standing(connection, org_id, row)
            if not _proof(evidence, policies, monitoring_state, monitor_proof, monitor_blockers):
                if monitor_blockers:
                    message = "%s. Control '%s' cannot be implemented while it fails." % (
                        blocked_reason(monitor_blockers), control_id)
                else:
                    message = "%s. Control '%s' has nothing behind it yet." % (NO_PROOF_REASON, control_id)
                raise ConflictError(
                    message,
                    detail={
                        "evidence_count": evidence,
                        "policy_count": policies,
                        "monitoring_state": monitoring_state,
                        "monitor_proof": monitor_proof,
                        "monitor_blockers": monitor_blockers,
                    },
                )

        if status == "not_applicable":
            note = str(fields.get("exception_note", row["exception_note"]) or "").strip()
            if not note:
                raise ConflictError(
                    "Record an exception note before excluding '%s' from scope." % control_id,
                    detail={"field": "exception_note"},
                )

        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE controls SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), control_id, org_id],
        )
    return get_control(store, actor, org_id, control_id, monitoring, registered)


def link_document(
    store: AppStore,
    actor: Actor,
    org_id: str,
    control_id: str,
    document_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if not actor.can("controls:write"):
        raise PermissionError_("Role '%s' cannot link evidence" % actor.role)
    with store.write(
        actor, "control.link_document", "control", control_id, org_id=org_id,
        summary="Linked document %s" % document_id, detail={"document_id": document_id},
    ) as connection:
        _control_row(connection, org_id, control_id)
        if not connection.execute(
            "SELECT 1 FROM documents WHERE id = %s AND org_id = %s", (document_id, org_id)
        ).fetchone():
            raise NotFoundError("No document with id '%s'" % document_id)
        connection.execute(
            "INSERT INTO control_documents (control_id, document_id, org_id, linked_at, linked_by_user_id) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (control_id, document_id, org_id, utc_now(), actor.user_id),
        )
        connection.execute(
            "UPDATE controls SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), control_id, org_id)
        )
    return get_control(store, actor, org_id, control_id, monitoring, registered)


def _demote_if_unproven(
    connection,
    org_id: str,
    row,
    monitoring: Optional[MonitoringView],
    registered: Optional[List[str]],
) -> None:
    """An implemented control that just lost its last proof must not stay ready.

    Unlinking is the only moment a control can silently become a claim with
    nothing behind it, so the demotion happens here rather than being left to the
    derived readiness label. The rule is `_proof`, the same one the gate uses.
    """
    control_id = row["id"]
    evidence, policies = _proving_counts(connection, org_id, control_id)
    monitoring_state = _monitoring_state(row, monitoring or {}, registered or [])
    monitor_proof, monitor_blockers = _monitor_standing(connection, org_id, row)
    if row["implementation_status"] == "implemented" and not _proof(
        evidence, policies, monitoring_state, monitor_proof, monitor_blockers
    ):
        connection.execute(
            "UPDATE controls SET implementation_status = 'in_progress', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), control_id, org_id),
        )
    else:
        connection.execute(
            "UPDATE controls SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), control_id, org_id)
        )


def unlink_document(
    store: AppStore,
    actor: Actor,
    org_id: str,
    control_id: str,
    document_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if not actor.can("controls:write"):
        raise PermissionError_("Role '%s' cannot unlink evidence" % actor.role)
    with store.write(
        actor, "control.unlink_document", "control", control_id, org_id=org_id,
        summary="Unlinked document %s" % document_id, detail={"document_id": document_id},
    ) as connection:
        row = _control_row(connection, org_id, control_id)
        cursor = connection.execute(
            "DELETE FROM control_documents WHERE control_id = %s AND document_id = %s AND org_id = %s",
            (control_id, document_id, org_id),
        )
        if cursor.rowcount == 0:
            raise NotFoundError("Document '%s' is not linked to '%s'" % (document_id, control_id))
        _demote_if_unproven(connection, org_id, row, monitoring, registered)
    return get_control(store, actor, org_id, control_id, monitoring, registered)


def link_policy(
    store: AppStore,
    actor: Actor,
    org_id: str,
    control_id: str,
    policy_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if not actor.can("controls:write"):
        raise PermissionError_("Role '%s' cannot link policies" % actor.role)
    with store.write(
        actor, "control.link_policy", "control", control_id, org_id=org_id,
        summary="Linked policy %s" % policy_id, detail={"policy_id": policy_id},
    ) as connection:
        _control_row(connection, org_id, control_id)
        if not connection.execute(
            "SELECT 1 FROM policies WHERE id = %s AND org_id = %s", (policy_id, org_id)
        ).fetchone():
            raise NotFoundError("No policy with id '%s'" % policy_id)
        connection.execute(
            "INSERT INTO control_policies (control_id, policy_id, org_id, linked_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (control_id, policy_id, org_id, utc_now()),
        )
        connection.execute(
            "UPDATE controls SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), control_id, org_id)
        )
    return get_control(store, actor, org_id, control_id, monitoring, registered)


def unlink_policy(
    store: AppStore,
    actor: Actor,
    org_id: str,
    control_id: str,
    policy_id: str,
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """The mirror of `link_policy`. A mapping that can be made must be removable.

    Removing the last proof demotes the control exactly as unlinking a document
    does, because a policy mapping counts as proof under `_proof`.
    """
    if not actor.can("controls:write"):
        raise PermissionError_("Role '%s' cannot unlink policies" % actor.role)
    with store.write(
        actor, "control.unlink_policy", "control", control_id, org_id=org_id,
        summary="Unlinked policy %s" % policy_id, detail={"policy_id": policy_id},
    ) as connection:
        row = _control_row(connection, org_id, control_id)
        cursor = connection.execute(
            "DELETE FROM control_policies WHERE control_id = %s AND policy_id = %s AND org_id = %s",
            (control_id, policy_id, org_id),
        )
        if cursor.rowcount == 0:
            raise NotFoundError("Policy '%s' is not mapped to '%s'" % (policy_id, control_id))
        _demote_if_unproven(connection, org_id, row, monitoring, registered)
    return get_control(store, actor, org_id, control_id, monitoring, registered)


def update_framework(
    store: AppStore, actor: Actor, org_id: str, framework_id: str, patch: Dict[str, Any],
    monitoring: Optional[MonitoringView] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if not actor.can("frameworks:write"):
        raise PermissionError_("Role '%s' cannot edit frameworks" % actor.role)
    allowed = ("status", "scope_note", "owner_user_id", "description")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    with store.write(
        actor, "framework.update", "framework", framework_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": fields},
    ) as connection:
        if not connection.execute(
            "SELECT 1 FROM frameworks WHERE id = %s AND org_id = %s", (framework_id, org_id)
        ).fetchone():
            raise NotFoundError("No framework with id '%s'" % framework_id)
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE frameworks SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), framework_id, org_id],
        )
    return next(
        item for item in framework_summary(store, actor, org_id, monitoring, registered)
        if item["id"] == framework_id
    )
