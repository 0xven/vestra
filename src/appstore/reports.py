"""Report library.

Every report is built at request time from the same domain modules the pages
read, so an export can never disagree with the register it came from. Output is
CSV or JSON. There is no PDF renderer and no scheduler, so neither is offered.
Sample records are included and marked in an `origin` column: an export of
demonstration data must never pass for audit evidence.
"""

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.spreadsheet import spreadsheet_safe
from src.appstore.store import Actor, AppStore, utc_now

FORMATS = ("csv", "json")
PERIODS = {"last_30": 30, "quarter": 91, "year": 365}
MAX_ROWS = 20000

Column = Tuple[str, Callable[[Dict[str, Any]], Any]]


def _key(name: str) -> Callable[[Dict[str, Any]], Any]:
    return lambda row: row.get(name)


def _rows_controls(store, actor, org_id, context, _since):
    from src.appstore import controls as api
    return api.list_controls(store, actor, org_id, None, context.get("monitoring") or {}, context.get("registered") or [])


def _rows_policies(store, actor, org_id, _context, _since):
    from src.appstore import policies as api
    return api.list_policies(store, org_id)


def _rows_findings(store, actor, org_id, _context, _since):
    from src.appstore import vulnerabilities as api
    return api.list_findings(store, actor, org_id, include_closed=False)


def _rows_risks(store, actor, org_id, _context, _since):
    from src.appstore import risks as api
    return api.list_risks(store, actor, org_id)


def _rows_vendors(store, actor, org_id, _context, _since):
    from src.appstore import vendors as api
    return api.list_vendors(store, actor, org_id)


def _rows_documents(store, actor, org_id, _context, _since):
    from src.appstore import documents as api
    return api.list_documents(store, actor, org_id)


def _rows_access(store, actor, org_id, _context, since):
    from src.appstore import access as api
    rows = api.list_requests(store, actor, org_id)
    return [row for row in rows if since is None or str(row["requested_at"]) >= since]


def _rows_ai(store, actor, org_id, _context, _since):
    from src.appstore import ai_systems as api
    return api.list_systems(store, actor, org_id)


def _rows_assets(store, actor, org_id, _context, _since):
    from src.appstore import assets as api
    return api.list_assets(store, actor, org_id)


def _rows_roadmap(store, actor, org_id, _context, _since):
    from src.appstore import roadmap as api
    return api.list_milestones(store, actor, org_id)


def _rows_audit(store, actor, org_id, _context, since):
    with store.read(org_id=org_id) as connection:
        query = "SELECT at, actor_name, action, entity_type, entity_id, summary FROM audit_events WHERE org_id = %s"
        params: List[Any] = [org_id]
        if since:
            query += " AND at >= %s"
            params.append(since)
        query += " ORDER BY id DESC LIMIT %s"
        params.append(MAX_ROWS)
        return [dict(row) for row in connection.execute(query, params).fetchall()]


#  Sessions are deleted at sign-out, so the append-only audit trail is the
#  durable record of when an account last signed in.
_SIGN_IN_ACTIONS = ("auth.login", "auth.sso_login")
_ADMINISTRATION = frozenset({"users:manage", "roles:manage", "connectors:manage", "org_settings:manage"})


def _sign_in_method(has_password: bool, has_sso: bool) -> str:
    if has_password and has_sso:
        return "Password and SSO"
    return "Password" if has_password else "SSO" if has_sso else "None"


def _rows_access_review(store, actor, org_id, _context, _since):
    from src.appstore import roles as roles_api
    with store.read(org_id=org_id) as connection:
        #  Only whether a password or an SSO link exists leaves the database,
        #  never the hash or the provider subject.
        users = connection.execute(
            "SELECT u.name, u.email, u.role, u.active, u.employment_status, u.origin, u.created_at, "
            "u.password_hash IS NOT NULL AS has_password, u.sso_provider IS NOT NULL AS has_sso, "
            "s.last_sign_in_at FROM users u LEFT JOIN ("
            "SELECT actor_user_id, MAX(at) AS last_sign_in_at FROM audit_events "
            "WHERE org_id = %s AND action IN (%s, %s) GROUP BY actor_user_id"
            ") s ON s.actor_user_id = u.id WHERE u.org_id = %s ORDER BY u.name, u.id",
            (org_id, *_SIGN_IN_ACTIONS, org_id),
        ).fetchall()
        #  A custom role shows its own name and stored set, read once per role.
        roles = {
            key: (roles_api.role_name(connection, org_id, key),
                  roles_api.role_permissions(connection, org_id, key) or frozenset())
            for key in {user["role"] for user in users}
        }
    rows = []
    for user in users:
        role_name, granted = roles[user["role"]]
        rows.append({
            "name": user["name"], "email": user["email"], "role": user["role"], "role_name": role_name,
            "active": bool(user["active"]), "employment_status": user["employment_status"],
            "sign_in_method": _sign_in_method(user["has_password"], user["has_sso"]),
            "last_sign_in_at": user["last_sign_in_at"], "permission_count": len(granted),
            "administration": bool(granted & _ADMINISTRATION), "created_at": user["created_at"], "origin": user["origin"],
        })
    return rows


def _yes_no(name: str) -> Callable[[Dict[str, Any]], Any]:
    return lambda row: "yes" if row.get(name) else "no"


#  Each definition names who may run it. The audit trail and the access review
#  are admin-only, like the audit log and users pages; every other report needs
#  an author role.
REPORTS: List[Dict[str, Any]] = [
    {"key": "control-readiness", "name": "Control readiness", "category": "Compliance",
     "description": "Every control with its owner, implementation state, derived readiness, and the proof behind it.",
     "audience": "Compliance owner, auditor", "periodic": False, "rows": _rows_controls,
     "columns": [("Framework", _key("framework_id")), ("Control", _key("code")), ("Title", _key("title")),
                 ("Owner", _key("owner_name")), ("Implementation", _key("implementation_status")),
                 ("Readiness", _key("readiness")), ("Evidence documents", _key("evidence_count")),
                 ("Policies", _key("policy_count")), ("Monitoring", _key("monitoring_state")), ("Origin", _key("origin"))]},
    {"key": "policy-attestation", "name": "Policy attestation", "category": "Policies",
     "description": "Each policy's state, published version, and how many assigned people have acknowledged it.",
     "audience": "People team, auditor", "periodic": False, "rows": _rows_policies,
     "columns": [("Policy", _key("title")), ("Status", _key("status")), ("Published version", _key("published_version")),
                 ("Owner", _key("owner_name")), ("Assigned", _key("assignment_total")),
                 ("Acknowledged", _key("assignment_acknowledged")), ("Acceptance percent", _key("acceptance_percent")),
                 ("Next review", _key("next_review_at")), ("Origin", _key("origin"))]},
    {"key": "vulnerability-sla", "name": "Vulnerability remediation", "category": "Risk",
     "description": "Open findings measured against the remediation window their severity implies.",
     "audience": "Engineering leads", "periodic": False, "rows": _rows_findings,
     "columns": [("Identifier", _key("identifier")), ("Title", _key("title")), ("Severity", _key("severity")),
                 ("Status", _key("status")), ("Asset", _key("asset")), ("Owner", _key("owner_name")),
                 ("Window days", _key("sla_days")), ("Days remaining", _key("days_remaining")),
                 ("SLA state", _key("sla_state")), ("Origin", _key("origin"))]},
    {"key": "risk-register", "name": "Risk register", "category": "Risk",
     "description": "Every open risk with scores derived from likelihood and impact, its treatment, and who approved it.",
     "audience": "Leadership, risk committee", "periodic": False, "rows": _rows_risks,
     "columns": [("Code", _key("code")), ("Scenario", _key("scenario")), ("Owner", _key("owner_name")),
                 ("Inherent score", _key("inherent_score")), ("Residual score", _key("residual_score")),
                 ("Residual band", _key("residual_band")), ("Treatment", _key("treatment")), ("Status", _key("status")),
                 ("Approved by", _key("approved_by_name")), ("Origin", _key("origin"))]},
    {"key": "vendor-review", "name": "Third party review", "category": "Third parties",
     "description": "Vendors with criticality, assessment state, review dates, and open findings.",
     "audience": "Procurement, security", "periodic": False, "rows": _rows_vendors,
     "columns": [("Vendor", _key("name")), ("Criticality", _key("criticality")), ("Status", _key("status")),
                 ("Assessment", _key("assessment_status")), ("Next review", _key("next_review_at")),
                 ("Review overdue", _key("review_overdue")), ("Open findings", _key("finding_open")),
                 ("Subprocessor", lambda row: bool(row.get("is_subprocessor"))), ("Origin", _key("origin"))]},
    {"key": "evidence-expiry", "name": "Evidence expiry", "category": "Evidence",
     "description": "Evidence documents with their derived state and days until expiry.",
     "audience": "Control owners", "periodic": False, "rows": _rows_documents,
     "columns": [("Document", _key("title")), ("Category", _key("category")), ("Owner", _key("owner_name")),
                 ("State", _key("effective_status")), ("Expires", _key("expires_at")),
                 ("Days until expiry", _key("days_until_expiry")), ("Controls", _key("control_count")), ("Origin", _key("origin"))]},
    {"key": "access-decisions", "name": "Access decisions", "category": "Access",
     "description": "Access requests raised in the period with their decision, who made it, and expiry.",
     "audience": "IT, auditor", "periodic": True, "rows": _rows_access,
     "columns": [("Requester", _key("requester_name")), ("Organization", _key("organization")), ("Resource", _key("resource")),
                 ("Kind", _key("kind")), ("Status", _key("effective_status")), ("Requested", _key("requested_at")),
                 ("Decided by", _key("decided_by_name")), ("Expires", _key("expires_at")), ("Origin", _key("origin"))]},
    {"key": "ai-inventory", "name": "AI inventory", "category": "Governance",
     "description": "AI systems in use with owner, risk, approval decision, guardrails, and open approval gaps.",
     "audience": "Leadership, privacy", "periodic": False, "rows": _rows_ai,
     "columns": [("System", _key("name")), ("Vendor", _key("vendor")), ("Owner", _key("owner_name")), ("Risk", _key("risk")),
                 ("Approval", _key("status")), ("Decided by", _key("decided_by_name")), ("Human review", _key("human_review")),
                 ("Trains on customer data", _key("trains_on_customer_data")),
                 ("Approval gaps", lambda row: "; ".join(row.get("approval_gaps") or [])), ("Origin", _key("origin"))]},
    {"key": "asset-inventory", "name": "Asset inventory", "category": "Inventory",
     "description": "Recorded assets with scope, owner, attention reasons, and linked controls.",
     "audience": "Infrastructure, auditor", "periodic": False, "rows": _rows_assets,
     "columns": [("Asset", _key("name")), ("Kind", _key("kind")), ("Environment", _key("environment")),
                 ("Owner", _key("owner_name")), ("Criticality", _key("criticality")), ("State", _key("state")),
                 ("In scope", _key("in_scope")), ("Last review", _key("last_reviewed_at")),
                 ("Attention", lambda row: "; ".join(row.get("attention_reasons") or [])),
                 ("Controls", lambda row: len(row.get("controls") or [])), ("Origin", _key("origin"))]},
    {"key": "program-roadmap", "name": "Program roadmap", "category": "Program",
     "description": "Milestones by phase with progress measured from linked controls and schedule state.",
     "audience": "Leadership", "periodic": False, "rows": _rows_roadmap,
     "columns": [("Milestone", _key("title")), ("Framework", _key("framework_name")), ("Phase", _key("phase")),
                 ("Owner", _key("owner_name")), ("Status", _key("status")), ("Due", _key("due_date")),
                 ("Schedule", _key("schedule_state")), ("Progress percent", _key("progress")), ("Origin", _key("origin"))]},
    {"key": "audit-trail", "name": "Audit trail", "category": "Audit", "admin_only": True,
     "description": "Every recorded change in the period: who did what to which record, and when.",
     "audience": "Auditor", "periodic": True, "rows": _rows_audit,
     "columns": [("At", _key("at")), ("Actor", _key("actor_name")), ("Action", _key("action")),
                 ("Record type", _key("entity_type")), ("Record", _key("entity_id")), ("Summary", _key("summary"))]},
    {"key": "access-review", "name": "Access review", "category": "Access", "admin_only": True,
     "description": "Every account with its role, what the role grants, how it signs in, and its last sign-in, for the periodic access review.",
     "audience": "Security, auditor", "periodic": False, "rows": _rows_access_review,
     "columns": [("Name", _key("name")), ("Email", _key("email")), ("Role", _key("role_name")), ("Role key", _key("role")),
                 ("Active", _yes_no("active")), ("Employment status", _key("employment_status")),
                 ("Sign-in method", _key("sign_in_method")), ("Last sign-in", _key("last_sign_in_at")),
                 ("Permissions", _key("permission_count")), ("Administration access", _yes_no("administration")),
                 ("Created", _key("created_at")), ("Origin", _key("origin"))]},
]
_BY_KEY = {report["key"]: report for report in REPORTS}


def _may_run(report: Dict[str, Any], actor: Actor) -> Dict[str, Any]:
    if report.get("admin_only") and not actor.can("reports:read_admin"):
        return {"allowed": False, "reason": "Only an admin can export the %s" % str(report.get("name") or "report").lower()}
    if not actor.can("reports:write"):
        return {"allowed": False, "reason": "Your role cannot generate reports"}
    return {"allowed": True, "reason": ""}


def _run_shape(row) -> Dict[str, Any]:
    run = dict(row)
    run.pop("content", None)
    return run


def list_reports(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        latest = {
            row["report_key"]: row for row in connection.execute(
                "SELECT DISTINCT ON (report_key) r.id, r.report_key, r.generated_at, r.format, r.row_count, u.name AS generated_by_name "
                "FROM report_runs r LEFT JOIN users u ON u.id = r.generated_by_user_id AND u.org_id = r.org_id "
                "WHERE r.org_id = %s ORDER BY report_key, generated_at DESC, r.id DESC",
                (org_id,),
            ).fetchall()
        }
    result = []
    for report in REPORTS:
        last = latest.get(report["key"])
        result.append({
            "key": report["key"], "name": report["name"], "category": report["category"],
            "description": report["description"], "audience": report["audience"], "periodic": report["periodic"],
            "formats": list(FORMATS), "columns": [name for name, _ in report["columns"]],
            "last_run": dict(last) if last else None, "can_run": _may_run(report, actor),
        })
    return result


def list_runs(store: AppStore, actor: Actor, org_id: str, limit: int = 20) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT r.id, r.report_key, r.title, r.period, r.format, r.row_count, r.generated_at, "
            "u.name AS generated_by_name FROM report_runs r "
            "LEFT JOIN users u ON u.id = r.generated_by_user_id AND u.org_id = r.org_id "
            "WHERE r.org_id = %s ORDER BY r.generated_at DESC, r.id DESC LIMIT %s",
            (org_id, max(1, min(limit, 100))),
        ).fetchall()
    return [dict(row) for row in rows if _may_run(_BY_KEY.get(row["report_key"], {}), actor)["allowed"]]


def _render(report: Dict[str, Any], rows: List[Dict[str, Any]], fmt: str, meta: Dict[str, Any]) -> str:
    columns: List[Column] = report["columns"]
    records = [{name: getter(row) for name, getter in columns} for row in rows[:MAX_ROWS]]
    if fmt == "json":
        return json.dumps({"report": meta, "rows": records}, ensure_ascii=False, indent=2, default=str)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([name for name, _ in columns])
    for record in records:
        writer.writerow([spreadsheet_safe(value) for value in record.values()])
    return buffer.getvalue()


def generate(
    store: AppStore, actor: Actor, org_id: str, report_key: str, fmt: str, period: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    report = _BY_KEY.get(report_key)
    if report is None:
        raise NotFoundError("No report named '%s'" % report_key[:60])
    permission = _may_run(report, actor)
    if not permission["allowed"]:
        raise PermissionError_(permission["reason"])
    if fmt not in FORMATS:
        raise ValidationError("Format must be csv or json", detail={"field": "format"})
    if report["periodic"]:
        if period not in PERIODS:
            raise ValidationError("Choose a period: last_30, quarter, or year", detail={"field": "period"})
        since = (datetime.now(timezone.utc) - timedelta(days=PERIODS[period])).isoformat(timespec="seconds").replace("+00:00", "Z")
    else:
        period, since = "snapshot", None

    rows = report["rows"](store, actor, org_id, context or {}, since)
    now = utc_now()
    meta = {
        "key": report["key"], "name": report["name"], "generated_at": now, "generated_by": actor.name,
        "period": period, "since": since, "row_count": min(len(rows), MAX_ROWS),
        "sample_rows": sum(1 for row in rows if row.get("origin") == "sample"),
        "note": "Generated from live workspace records. Rows with origin 'sample' are demonstration data, not audit evidence.",
    }
    content = _render(report, rows, fmt, meta)
    with store.write(
        actor, "report.generate", "report", report["key"], org_id=org_id,
        summary="Generated %s (%s, %d rows)" % (report["name"], fmt.upper(), meta["row_count"]),
    ) as connection:
        run_id = connection.execute(
            "INSERT INTO report_runs (org_id, report_key, title, period, format, row_count, content, generated_by_user_id, generated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (org_id, report["key"], report["name"], period, fmt, meta["row_count"], content, actor.user_id, now),
        ).fetchone()["id"]
    return {"run": get_run(store, actor, org_id, run_id, include_content=False), "content": content, "meta": meta}


def get_run(store: AppStore, actor: Actor, org_id: str, run_id: int, include_content: bool = True) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT r.*, u.name AS generated_by_name FROM report_runs r "
            "LEFT JOIN users u ON u.id = r.generated_by_user_id AND u.org_id = r.org_id "
            "WHERE r.id = %s AND r.org_id = %s",
            (run_id, org_id),
        ).fetchone()
    if row is None:
        raise NotFoundError("No report run with id %s" % run_id)
    report = _BY_KEY.get(row["report_key"], {"admin_only": True})
    permission = _may_run(report, actor)
    if not permission["allowed"]:
        raise PermissionError_(permission["reason"])
    run = dict(row) if include_content else _run_shape(row)
    run.pop("generated_by_user_id", None)
    run.pop("org_id", None)
    return run
