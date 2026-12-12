"""Vulnerability register.

Severity implies the remediation window, so the window is never stored. A finding
is either fixed and verified, or formally accepted by someone with the authority
to accept it. Nothing sits in a state that means neither.

    open -> in_progress -> resolved -> verified
    open -> deferred | false_positive
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

SEVERITIES = ("critical", "high", "medium", "low")

#  Remediation windows in days. Confirm these with the GRC owner before relying
#  on them for an audit; they are a common default, not a standard.
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}

RESOLVED_STATES = {"resolved", "verified", "deferred", "false_positive"}


def _row(connection, org_id: str, finding_id: int):
    row = connection.execute(
        "SELECT * FROM vulnerabilities WHERE id = %s AND org_id = %s", (finding_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No vulnerability with id %s" % finding_id)
    return row


def _parse(stamp: str) -> Optional[datetime]:
    try:
        return datetime.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def sla(row) -> Dict[str, Any]:
    """The remediation window derived from severity and discovery, never stored.

    One derivation for the register, its reports, and the notification center,
    so "past its window" means the same thing everywhere. Reads only
    `severity`, `status`, and `discovered_at`.
    """
    window = SLA_DAYS[row["severity"]]
    discovered = _parse(row["discovered_at"])
    now = datetime.now(timezone.utc)
    open_state = row["status"] in {"open", "in_progress"}

    if discovered is None:
        age = None
        remaining = None
        due = None
    else:
        age = (now - discovered).days
        due = discovered + timedelta(days=window)
        remaining = (due - now).days

    if not open_state:
        sla_state = "closed"
    elif remaining is None:
        sla_state = "unknown"
    elif remaining < 0:
        sla_state = "breached"
    elif remaining <= max(1, window // 4):
        sla_state = "due_soon"
    else:
        sla_state = "on_track"
    return {
        "sla_days": window,
        "sla_due_at": due.isoformat(timespec="seconds").replace("+00:00", "Z") if due else None,
        "age_days": age,
        "days_remaining": remaining,
        "sla_state": sla_state,
    }


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    finding = dict(row)
    owner = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["owner_user_id"], org_id)
    ).fetchone() if row["owner_user_id"] else None
    decided = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["decided_by_user_id"], org_id)
    ).fetchone() if row["decided_by_user_id"] else None
    control = connection.execute(
        "SELECT code, title FROM controls WHERE id = %s AND org_id = %s", (row["control_id"], org_id)
    ).fetchone() if row["control_id"] else None

    window = sla(row)
    sla_state = window["sla_state"]

    may_edit = actor.can("vulnerabilities:write")
    may_accept = actor.can("vulnerabilities:approve")
    has_remediation = bool(str(row["remediation"] or "").strip())

    finding["owner_name"] = owner["name"] if owner else None
    finding["decided_by_name"] = decided["name"] if decided else None
    finding["control_code"] = control["code"] if control else None
    finding["control_title"] = control["title"] if control else None
    finding.update(window)
    finding["is_breached"] = sla_state == "breached"
    finding["can"] = {
        "edit": {"allowed": may_edit and row["status"] not in {"verified", "false_positive"},
                 "reason": "" if may_edit else "Your role cannot edit findings"},
        "start": {"allowed": may_edit and row["status"] == "open",
                  "reason": "" if row["status"] == "open" else "Only an open finding can be started"},
        # Resolving is a claim that the fix shipped, so it needs the fix described.
        "resolve": (
            {"allowed": True, "reason": ""} if may_edit and row["status"] in {"open", "in_progress"} and has_remediation
            else {"allowed": False,
                  "reason": "Describe the remediation before resolving" if row["status"] in {"open", "in_progress"}
                  else "Only an open or in progress finding can be resolved"}
        ),
        # Verification is the separate act of confirming the fix actually worked.
        "verify": {"allowed": may_edit and row["status"] == "resolved",
                   "reason": "" if row["status"] == "resolved" else "Only a resolved finding can be verified"},
        "defer": ({"allowed": True, "reason": ""} if may_accept and row["status"] in {"open", "in_progress"}
                  else {"allowed": False,
                        "reason": "An approver or admin must accept the risk of deferring"
                        if not may_accept else "Only an open or in progress finding can be deferred"}),
        "dismiss": ({"allowed": True, "reason": ""} if may_accept and row["status"] in {"open", "in_progress"}
                    else {"allowed": False,
                          "reason": "An approver or admin must dismiss a finding"
                          if not may_accept else "Only an open or in progress finding can be dismissed"}),
        "reopen": {"allowed": may_edit and row["status"] in RESOLVED_STATES,
                   "reason": "" if row["status"] in RESOLVED_STATES else "Finding is already open"},
    }
    return finding


# ------------------------------------------------------------------------ reads


def list_findings(store: AppStore, actor: Actor, org_id: str, include_closed: bool = True) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM vulnerabilities WHERE org_id = %s"
        params: List[Any] = [org_id]
        if not include_closed:
            query += " AND status IN ('open', 'in_progress')"
        query += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, discovered_at"
        return [_shape(connection, org_id, row, actor) for row in connection.execute(query, params).fetchall()]


def get_finding(store: AppStore, actor: Actor, org_id: str, finding_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, finding_id), actor)


def sla_policy(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    """The window per severity with the current open count against it."""
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT severity, COUNT(*) AS open_count FROM vulnerabilities "
            "WHERE org_id = %s AND status IN ('open', 'in_progress') GROUP BY severity",
            (org_id,),
        ).fetchall()
    counts = {row["severity"]: row["open_count"] for row in rows}
    return [
        {"severity": severity, "days": SLA_DAYS[severity], "open_count": counts.get(severity, 0)}
        for severity in SEVERITIES
    ]


# --------------------------------------------------------------------- mutations


def create_finding(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("vulnerabilities:write"):
        raise PermissionError_("Role '%s' cannot record findings" % actor.role)
    title = str(payload.get("title", "")).strip()
    identifier = str(payload.get("identifier", "")).strip()
    severity = str(payload.get("severity", "")).strip().lower()
    if not title:
        raise ValidationError("A finding needs a title", detail={"field": "title"})
    if not identifier:
        raise ValidationError("A finding needs an identifier such as a CVE", detail={"field": "identifier"})
    if severity not in SLA_DAYS:
        raise ValidationError(
            "Severity must be one of %s" % ", ".join(SEVERITIES), detail={"field": "severity"}
        )
    now = utc_now()
    with store.write(
        actor, "vulnerability.create", "vulnerability", identifier, org_id=org_id,
        summary="Recorded %s" % identifier,
    ) as connection:
        asset = str(payload.get("asset", ""))
        if connection.execute(
            "SELECT 1 FROM vulnerabilities WHERE identifier = %s AND asset = %s AND org_id = %s",
            (identifier, asset, org_id),
        ).fetchone():
            raise ValidationError(
                "%s is already recorded for '%s'" % (identifier, asset or "no asset"),
                detail={"field": "identifier"},
            )
        if payload.get("control_id") and not connection.execute(
            "SELECT 1 FROM controls WHERE id = %s AND org_id = %s", (payload["control_id"], org_id)
        ).fetchone():
            raise ValidationError("Unknown control", detail={"field": "control_id"})
        cursor = connection.execute(
            "INSERT INTO vulnerabilities (org_id, identifier, title, component, asset, source, severity, status, "
            "owner_user_id, control_id, remediation, discovered_at, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, 'open', %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (
                org_id, identifier, title, str(payload.get("component", "")), asset, str(payload.get("source", "")),
                severity, payload.get("owner_user_id") or actor.user_id, payload.get("control_id"),
                str(payload.get("remediation", "")), payload.get("discovered_at") or now,
                str(payload.get("origin", "user")), now, now,
            ),
        )
        finding_id = cursor.fetchone()["id"]
    return get_finding(store, actor, org_id, finding_id)


def update_finding(store: AppStore, actor: Actor, org_id: str, finding_id: int, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("vulnerabilities:write"):
        raise PermissionError_("Role '%s' cannot edit findings" % actor.role)
    allowed = ("title", "component", "asset", "source", "severity", "owner_user_id", "remediation", "control_id")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    if "severity" in fields and str(fields["severity"]).lower() not in SLA_DAYS:
        raise ValidationError("Unknown severity", detail={"field": "severity"})
    with store.write(
        actor, "vulnerability.update", "vulnerability", str(finding_id), org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": fields},
    ) as connection:
        row = _row(connection, org_id, finding_id)
        if row["status"] in {"verified", "false_positive"}:
            raise ConflictError("Finding %s is %s and is closed to edits" % (finding_id, row["status"]))
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE vulnerabilities SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), finding_id, org_id],
        )
    return get_finding(store, actor, org_id, finding_id)


def _transition(
    store: AppStore, actor: Actor, org_id: str, finding_id: int, action: str, target: str,
    allowed_from: set, require_approver: bool = False, reason: str = "",
    require_reason: bool = False, require_remediation: bool = False,
) -> Dict[str, Any]:
    if require_approver and not actor.can("vulnerabilities:approve"):
        raise PermissionError_(
            "Role '%s' cannot %s a finding. An approver or admin must accept the risk." % (actor.role, action)
        )
    if not require_approver and not actor.can("vulnerabilities:write"):
        raise PermissionError_("Role '%s' cannot change findings" % actor.role)
    if require_reason and not reason.strip():
        raise ValidationError("Record why this finding is being %s" % action, detail={"field": "reason"})

    with store.write(
        actor, "vulnerability.%s" % action, "vulnerability", str(finding_id), org_id=org_id,
        summary="%s by %s" % (action.capitalize(), actor.name),
        detail={"reason": reason[:200]} if reason else None,
    ) as connection:
        row = _row(connection, org_id, finding_id)
        if row["status"] not in allowed_from:
            raise ConflictError(
                "Cannot %s a finding in state '%s'. Allowed from: %s." % (action, row["status"], ", ".join(sorted(allowed_from))),
                detail={"status": row["status"]},
            )
        if require_remediation and not str(row["remediation"] or "").strip():
            raise ConflictError(
                "Describe the remediation on %s before resolving it." % row["identifier"],
                detail={"field": "remediation"},
            )
        now = utc_now()
        sets = ["status = %s", "updated_at = %s"]
        values: List[Any] = [target, now]
        if target == "resolved":
            sets.append("resolved_at = %s")
            values.append(now)
        if target == "verified":
            sets.append("verified_at = %s")
            values.append(now)
        if target in {"deferred", "false_positive"}:
            sets += ["decision_reason = %s", "decided_by_user_id = %s"]
            values += [reason[:600], actor.user_id]
        if target == "open":
            sets += ["resolved_at = NULL", "verified_at = NULL", "decision_reason = ''", "decided_by_user_id = NULL"]
        connection.execute(
            "UPDATE vulnerabilities SET %s WHERE id = %%s AND org_id = %%s" % ", ".join(sets),
            values + [finding_id, org_id],
        )
    return get_finding(store, actor, org_id, finding_id)


def start(store: AppStore, actor: Actor, org_id: str, finding_id: int) -> Dict[str, Any]:
    return _transition(store, actor, org_id, finding_id, "start", "in_progress", {"open"})


def resolve(store: AppStore, actor: Actor, org_id: str, finding_id: int) -> Dict[str, Any]:
    return _transition(
        store, actor, org_id, finding_id, "resolve", "resolved", {"open", "in_progress"}, require_remediation=True
    )


def verify(store: AppStore, actor: Actor, org_id: str, finding_id: int) -> Dict[str, Any]:
    """Separate from resolving: someone confirmed the fix actually worked."""
    return _transition(store, actor, org_id, finding_id, "verify", "verified", {"resolved"})


def defer(store: AppStore, actor: Actor, org_id: str, finding_id: int, reason: str) -> Dict[str, Any]:
    return _transition(
        store, actor, org_id, finding_id, "defer", "deferred", {"open", "in_progress"},
        require_approver=True, reason=reason, require_reason=True,
    )


def dismiss(store: AppStore, actor: Actor, org_id: str, finding_id: int, reason: str) -> Dict[str, Any]:
    """Marks a finding as a false positive. Also an accepted-risk decision."""
    return _transition(
        store, actor, org_id, finding_id, "dismiss", "false_positive", {"open", "in_progress"},
        require_approver=True, reason=reason, require_reason=True,
    )


def reopen(store: AppStore, actor: Actor, org_id: str, finding_id: int) -> Dict[str, Any]:
    """A rescan found it again. The SLA clock keeps running from first discovery."""
    return _transition(store, actor, org_id, finding_id, "reopen", "open", RESOLVED_STATES)
