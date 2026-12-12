"""Enterprise risk register.

Scores are likelihood times impact, computed on read. Approval follows the same
segregation of duties as policies: the person who owns a risk may not be the one
who approves its treatment. Accepting a high residual risk additionally needs a
written acceptance, because "accept" with no note is how risk registers quietly
absorb things nobody decided.

    draft -> in_review -> approved -> closed
"""

import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

TREATMENTS = ("mitigate", "avoid", "accept", "transfer")
#  Residual score at or above which an acceptance must be written down.
ACCEPTANCE_THRESHOLD = 12


def _band(score) -> str:
    if score is None:
        return "unscored"
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"


def _add_months(stamp: str, months: int) -> str:
    moment = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    index = moment.month - 1 + months
    year, month = moment.year + index // 12, index % 12 + 1
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    day = min(moment.day, [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1])
    return moment.replace(year=year, month=month, day=day).isoformat(timespec="seconds").replace("+00:00", "Z")


def _row(connection, org_id: str, risk_id: str):
    row = connection.execute(
        "SELECT * FROM risks WHERE id = %s AND org_id = %s", (risk_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No risk with id '%s'" % risk_id)
    return row


def _score(likelihood, impact):
    if likelihood is None or impact is None:
        return None
    return int(likelihood) * int(impact)


def _shape(connection, org_id: str, row, actor: Actor) -> Dict[str, Any]:
    risk = dict(row)
    owner = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["owner_user_id"], org_id)
    ).fetchone() if row["owner_user_id"] else None
    approver = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["approved_by_user_id"], org_id)
    ).fetchone() if row["approved_by_user_id"] else None
    controls = connection.execute(
        "SELECT c.id, c.code, c.title, c.implementation_status FROM risk_controls rc "
        "JOIN controls c ON c.id = rc.control_id AND c.org_id = rc.org_id "
        "WHERE rc.risk_id = %s AND rc.org_id = %s ORDER BY c.code",
        (row["id"], org_id),
    ).fetchall()
    vendors = connection.execute(
        "SELECT v.id, v.name, v.criticality FROM risk_vendors rv JOIN vendors v ON v.id = rv.vendor_id "
        "AND v.org_id = rv.org_id WHERE rv.risk_id = %s AND rv.org_id = %s ORDER BY v.name",
        (row["id"], org_id),
    ).fetchall()

    inherent = _score(row["inherent_likelihood"], row["inherent_impact"])
    residual = _score(row["residual_likelihood"], row["residual_impact"])
    status = row["status"]
    scored = inherent is not None
    has_plan = bool(str(row["treatment_plan"] or "").strip())
    may = actor.can("risks:write")
    may_approve = actor.can("risks:approve")
    is_owner = actor.user_id is not None and actor.user_id == row["owner_user_id"]
    needs_acceptance = row["treatment"] == "accept" and residual is not None and residual >= ACCEPTANCE_THRESHOLD
    has_acceptance = bool(str(row["acceptance_note"] or "").strip())

    if not may_approve:
        approve = {"allowed": False, "reason": "An approver or admin must approve a risk treatment"}
    elif status != "in_review":
        approve = {"allowed": False, "reason": "Only a risk in review can be approved"}
    elif is_owner:
        approve = {"allowed": False, "reason": "You own this risk. Segregation of duties requires a different approver."}
    elif needs_acceptance and not has_acceptance:
        approve = {"allowed": False,
                   "reason": "Accepting a residual score of %d needs a written acceptance" % residual}
    else:
        approve = {"allowed": True, "reason": ""}

    risk["owner_name"] = owner["name"] if owner else None
    risk["approved_by_name"] = approver["name"] if approver else None
    risk["inherent_score"] = inherent
    risk["residual_score"] = residual
    risk["inherent_band"] = _band(inherent)
    risk["residual_band"] = _band(residual)
    risk["reduction"] = (inherent - residual) if (inherent is not None and residual is not None) else None
    risk["controls"] = [dict(item) for item in controls]
    risk["vendors"] = [dict(item) for item in vendors]
    risk["control_count"] = len(controls)
    risk["needs_written_acceptance"] = needs_acceptance
    risk["can"] = {
        "edit": {"allowed": may and status != "closed", "reason": "" if may else "Your role cannot edit risks"},
        "submit": (
            {"allowed": True, "reason": ""} if may and status == "draft" and scored and row["treatment"] and has_plan
            else {"allowed": False,
                  "reason": ("Score the risk, choose a treatment, and write a plan before submitting"
                             if status == "draft" else "Only a draft can be submitted")}
        ),
        "approve": approve,
        "close": {"allowed": may and status == "approved",
                  "reason": "" if status == "approved" else "Only an approved risk can be closed"},
        "reopen": {"allowed": may and status in {"approved", "closed"},
                   "reason": "" if status in {"approved", "closed"} else "Risk is already open"},
    }
    return risk


# ------------------------------------------------------------------------ reads


def list_risks(store: AppStore, actor: Actor, org_id: str, include_closed: bool = False) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM risks WHERE org_id = %s"
        params: List[Any] = [org_id]
        if not include_closed:
            query += " AND status != 'closed'"
        query += " ORDER BY code"
        return [_shape(connection, org_id, row, actor) for row in connection.execute(query, params).fetchall()]


def get_risk(store: AppStore, actor: Actor, org_id: str, risk_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, risk_id), actor)


# --------------------------------------------------------------------- mutations


def create_risk(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("risks:write"):
        raise PermissionError_("Role '%s' cannot add risks" % actor.role)
    scenario = str(payload.get("scenario", "")).strip()
    if not scenario:
        raise ValidationError("A risk needs a scenario", detail={"field": "scenario"})
    now = utc_now()
    base = re.sub(r"[^a-z0-9]+", "-", scenario.lower()).strip("-")[:60] or "risk"

    with store.write(
        actor, "risk.create", "risk", base, org_id=org_id, summary="Recorded '%s'" % scenario[:80]
    ) as connection:
        used = connection.execute(
            "SELECT COUNT(*) AS n FROM risks WHERE org_id = %s", (org_id,)
        ).fetchone()["n"]
        code = str(payload.get("code") or "R-%03d" % (used + 1))
        while connection.execute(
            "SELECT 1 FROM risks WHERE code = %s AND org_id = %s", (code, org_id)
        ).fetchone():
            used += 1
            code = "R-%03d" % (used + 1)
        risk_id, suffix = base, 2
        while connection.execute(
            "SELECT 1 FROM risks WHERE id = %s AND org_id = %s", (risk_id, org_id)
        ).fetchone():
            risk_id, suffix = "%s-%d" % (base, suffix), suffix + 1
        connection.execute(
            "INSERT INTO risks (id, org_id, code, scenario, description, category, owner_user_id, status, "
            "identified_at, review_cadence_months, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, 'draft', %s, %s, %s, %s, %s)",
            (
                risk_id, org_id, code, scenario, str(payload.get("description", "")),
                str(payload.get("category", "Security")), payload.get("owner_user_id") or actor.user_id,
                payload.get("identified_at") or now, int(payload.get("review_cadence_months", 12) or 12),
                str(payload.get("origin", "user")), now, now,
            ),
        )
    return get_risk(store, actor, org_id, risk_id)


def update_risk(store: AppStore, actor: Actor, org_id: str, risk_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("risks:write"):
        raise PermissionError_("Role '%s' cannot edit risks" % actor.role)
    allowed = ("scenario", "description", "category", "owner_user_id", "treatment", "treatment_plan",
               "inherent_likelihood", "inherent_impact", "residual_likelihood", "residual_impact",
               "acceptance_note", "review_cadence_months")
    fields = {key: patch[key] for key in allowed if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    if "treatment" in fields and fields["treatment"] not in TREATMENTS:
        raise ValidationError("Treatment must be one of %s" % ", ".join(TREATMENTS), detail={"field": "treatment"})
    for key in ("inherent_likelihood", "inherent_impact", "residual_likelihood", "residual_impact"):
        if key in fields and fields[key] is not None:
            try:
                value = int(fields[key])
            except (TypeError, ValueError):
                raise ValidationError("%s must be a whole number from 1 to 5" % key, detail={"field": key})
            if not 1 <= value <= 5:
                raise ValidationError("%s must be from 1 to 5" % key, detail={"field": key})
            fields[key] = value

    with store.write(
        actor, "risk.update", "risk", risk_id, org_id=org_id,
        summary="Updated %s" % ", ".join(sorted(fields)), detail={"fields": list(fields)},
    ) as connection:
        row = _row(connection, org_id, risk_id)
        if row["status"] == "closed":
            raise ConflictError("Risk '%s' is closed" % risk_id)
        if "owner_user_id" in fields and fields["owner_user_id"] and not connection.execute(
            "SELECT 1 FROM users WHERE id = %s AND org_id = %s AND active = 1", (fields["owner_user_id"], org_id)
        ).fetchone():
            raise ValidationError("Owner is not an active user", detail={"field": "owner_user_id"})
        assignments = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE risks SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments,
            list(fields.values()) + [utc_now(), risk_id, org_id],
        )
    return get_risk(store, actor, org_id, risk_id)


def submit(store: AppStore, actor: Actor, org_id: str, risk_id: str) -> Dict[str, Any]:
    if not actor.can("risks:write"):
        raise PermissionError_("Role '%s' cannot submit risks" % actor.role)
    with store.write(
        actor, "risk.submit", "risk", risk_id, org_id=org_id, summary="Submitted for approval"
    ) as connection:
        row = _row(connection, org_id, risk_id)
        if row["status"] != "draft":
            raise ConflictError("Only a draft can be submitted. '%s' is %s." % (risk_id, row["status"]))
        if row["inherent_likelihood"] is None or row["inherent_impact"] is None:
            raise ConflictError(
                "Score the inherent likelihood and impact before submitting '%s'." % risk_id,
                detail={"fields": ["inherent_likelihood", "inherent_impact"]},
            )
        if not row["treatment"]:
            raise ConflictError("Choose a treatment before submitting '%s'." % risk_id, detail={"field": "treatment"})
        if not str(row["treatment_plan"] or "").strip():
            raise ConflictError(
                "Write the treatment plan before submitting '%s'." % risk_id, detail={"field": "treatment_plan"}
            )
        connection.execute(
            "UPDATE risks SET status = 'in_review', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), risk_id, org_id),
        )
    return get_risk(store, actor, org_id, risk_id)


def approve(store: AppStore, actor: Actor, org_id: str, risk_id: str) -> Dict[str, Any]:
    """Segregation of duties, and a written acceptance for a high residual score."""
    if not actor.can("risks:approve"):
        raise PermissionError_(
            "Role '%s' cannot approve a risk treatment. An approver or admin must review it." % actor.role
        )
    with store.write(
        actor, "risk.approve", "risk", risk_id, org_id=org_id, summary="Approved by %s" % actor.name
    ) as connection:
        row = _row(connection, org_id, risk_id)
        if row["status"] != "in_review":
            raise ConflictError("Only a risk in review can be approved. '%s' is %s." % (risk_id, row["status"]))
        if row["owner_user_id"] and row["owner_user_id"] == actor.user_id:
            raise PermissionError_(
                "You own this risk. Segregation of duties requires a different approver.",
                detail={"owner_user_id": row["owner_user_id"]},
            )
        residual = _score(row["residual_likelihood"], row["residual_impact"])
        if row["treatment"] == "accept" and residual is not None and residual >= ACCEPTANCE_THRESHOLD \
                and not str(row["acceptance_note"] or "").strip():
            raise ConflictError(
                "Accepting a residual score of %d needs a written acceptance on '%s'." % (residual, risk_id),
                detail={"residual_score": residual, "threshold": ACCEPTANCE_THRESHOLD},
            )
        now = utc_now()
        connection.execute(
            "UPDATE risks SET status = 'approved', approved_by_user_id = %s, approved_at = %s, "
            "next_review_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (actor.user_id, now, _add_months(now, int(row["review_cadence_months"] or 12)), now, risk_id, org_id),
        )
    return get_risk(store, actor, org_id, risk_id)


def close_risk(store: AppStore, actor: Actor, org_id: str, risk_id: str) -> Dict[str, Any]:
    if not actor.can("risks:write"):
        raise PermissionError_("Role '%s' cannot close risks" % actor.role)
    with store.write(actor, "risk.close", "risk", risk_id, org_id=org_id, summary="Closed") as connection:
        row = _row(connection, org_id, risk_id)
        if row["status"] != "approved":
            raise ConflictError("Only an approved risk can be closed. '%s' is %s." % (risk_id, row["status"]))
        now = utc_now()
        connection.execute(
            "UPDATE risks SET status = 'closed', closed_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (now, now, risk_id, org_id),
        )
    return get_risk(store, actor, org_id, risk_id)


def reopen(store: AppStore, actor: Actor, org_id: str, risk_id: str) -> Dict[str, Any]:
    if not actor.can("risks:write"):
        raise PermissionError_("Role '%s' cannot reopen risks" % actor.role)
    with store.write(actor, "risk.reopen", "risk", risk_id, org_id=org_id, summary="Reopened") as connection:
        row = _row(connection, org_id, risk_id)
        if row["status"] not in {"approved", "closed"}:
            raise ConflictError("Risk '%s' is already open" % risk_id)
        connection.execute(
            "UPDATE risks SET status = 'draft', closed_at = NULL, approved_by_user_id = NULL, "
            "approved_at = NULL, updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), risk_id, org_id),
        )
    return get_risk(store, actor, org_id, risk_id)


def link_control(store: AppStore, actor: Actor, org_id: str, risk_id: str, control_id: str) -> Dict[str, Any]:
    if not actor.can("risks:write"):
        raise PermissionError_("Role '%s' cannot link controls" % actor.role)
    with store.write(
        actor, "risk.link_control", "risk", risk_id, org_id=org_id,
        summary="Linked %s" % control_id, detail={"control_id": control_id},
    ) as connection:
        _row(connection, org_id, risk_id)
        if not connection.execute(
            "SELECT 1 FROM controls WHERE id = %s AND org_id = %s", (control_id, org_id)
        ).fetchone():
            raise NotFoundError("No control with id '%s'" % control_id)
        connection.execute(
            "INSERT INTO risk_controls (risk_id, control_id, org_id, linked_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (risk_id, control_id, org_id, utc_now()),
        )
        connection.execute(
            "UPDATE risks SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), risk_id, org_id)
        )
    return get_risk(store, actor, org_id, risk_id)


def link_vendor(store: AppStore, actor: Actor, org_id: str, risk_id: str, vendor_id: str) -> Dict[str, Any]:
    if not actor.can("risks:write"):
        raise PermissionError_("Role '%s' cannot link vendors" % actor.role)
    with store.write(
        actor, "risk.link_vendor", "risk", risk_id, org_id=org_id,
        summary="Linked %s" % vendor_id, detail={"vendor_id": vendor_id},
    ) as connection:
        _row(connection, org_id, risk_id)
        if not connection.execute(
            "SELECT 1 FROM vendors WHERE id = %s AND org_id = %s", (vendor_id, org_id)
        ).fetchone():
            raise NotFoundError("No vendor with id '%s'" % vendor_id)
        connection.execute(
            "INSERT INTO risk_vendors (risk_id, vendor_id, org_id, linked_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (risk_id, vendor_id, org_id, utc_now()),
        )
        connection.execute(
            "UPDATE risks SET updated_at = %s WHERE id = %s AND org_id = %s", (utc_now(), risk_id, org_id)
        )
    return get_risk(store, actor, org_id, risk_id)
