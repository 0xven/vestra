"""Access requests.

Someone outside the workspace asks for private Trust Center documents, an
evidence package, or an internal system. Approvals are scoped and time limited,
because an access grant with no expiry is the one nobody ever revokes.

    pending -> approved | denied
    approved -> revoked, or expires on its own date
"""

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

DEFAULT_GRANT_DAYS = 30
#  Inside this many days of its expiry an active grant is shown as expiring.
EXPIRY_WARNING_DAYS = 7
FREE_MAIL_DOMAINS = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me", "example.com"}


def _row(connection, org_id: str, request_id: int):
    row = connection.execute(
        "SELECT * FROM access_requests WHERE id = %s AND org_id = %s", (request_id, org_id)
    ).fetchone()
    if row is None:
        raise NotFoundError("No access request with id %s" % request_id)
    return row


def _days_left(expires_at: Optional[str]) -> Optional[int]:
    if not expires_at:
        return None
    try:
        target = datetime.strptime(expires_at[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return (target - datetime.now(timezone.utc)).days


def expiry_state(row) -> Tuple[str, Optional[int], bool]:
    """(effective status, days until expiry, is expiring) for one access request row.

    The one derivation the Access requests page and the compliance calendar
    read, so a grant the page calls expired is expired on the calendar too.
    """
    days = _days_left(row["expires_at"])
    # An approved grant past its date is expired whatever the stored status says.
    effective = row["status"]
    if effective == "approved" and days is not None and days < 0:
        effective = "expired"
    return effective, days, days is not None and 0 <= days <= EXPIRY_WARNING_DAYS


def _shape(connection, row, actor: Actor, org_id: str) -> Dict[str, Any]:
    request = dict(row)
    decided_by = connection.execute(
        "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["decided_by_user_id"], org_id)
    ).fetchone() if row["decided_by_user_id"] else None
    try:
        scope = json.loads(row["scope"])
        if not isinstance(scope, list):
            scope = []
    except (TypeError, ValueError):
        scope = []

    effective, days, expiring = expiry_state(row)

    domain = str(row["email"]).split("@")[-1].lower() if "@" in str(row["email"]) else ""
    may_decide = actor.can("access:approve")
    pending = row["status"] == "pending"

    request["scope_list"] = [str(item)[:160] for item in scope[:40]]
    request["decided_by_name"] = decided_by["name"] if decided_by else None
    request["effective_status"] = effective
    request["days_until_expiry"] = days
    request["is_expiring"] = expiring
    # Surfaced so a reviewer sees the risk rather than having to notice it.
    request["unverified_domain"] = bool(domain) and domain in FREE_MAIL_DOMAINS
    request["can"] = {
        "approve": {"allowed": may_decide and pending,
                    "reason": "" if pending else "Request is already %s" % row["status"]}
        if may_decide else {"allowed": False, "reason": "Role '%s' cannot decide access requests" % actor.role},
        "deny": {"allowed": may_decide and pending,
                 "reason": "" if pending else "Request is already %s" % row["status"]}
        if may_decide else {"allowed": False, "reason": "Role '%s' cannot decide access requests" % actor.role},
        "revoke": {"allowed": may_decide and effective == "approved",
                   "reason": "" if effective == "approved" else "Only an active grant can be revoked"}
        if may_decide else {"allowed": False, "reason": "Role '%s' cannot revoke access" % actor.role},
    }
    return request


# ------------------------------------------------------------------------ reads


def list_requests(store: AppStore, actor: Actor, org_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM access_requests WHERE org_id = %s ORDER BY requested_at DESC, id DESC", (org_id,)
        ).fetchall()
        return [_shape(connection, row, actor, org_id) for row in rows]


def get_request(store: AppStore, actor: Actor, org_id: str, request_id: int) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, _row(connection, org_id, request_id), actor, org_id)


# --------------------------------------------------------------------- mutations


def create_request(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Recorded on behalf of an external requester, so no role gate applies."""
    name = str(payload.get("requester_name", "")).strip()
    resource = str(payload.get("resource", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    if not name:
        raise ValidationError("A request needs a requester name", detail={"field": "requester_name"})
    if not resource:
        raise ValidationError("A request needs the resource being asked for", detail={"field": "resource"})
    if "@" not in email:
        raise ValidationError("A request needs a contact email", detail={"field": "email"})
    kind = str(payload.get("kind", "trust_center"))
    if kind not in {"trust_center", "internal_system", "evidence_package"}:
        raise ValidationError("Unknown request kind '%s'" % kind, detail={"field": "kind"})

    scope = payload.get("scope") or []
    if not isinstance(scope, list):
        raise ValidationError("Scope must be a list of strings", detail={"field": "scope"})
    now = utc_now()

    with store.write(
        actor, "access.create", "access_request", email, org_id=org_id, summary="Request from %s" % name,
    ) as connection:
        cursor = connection.execute(
            "INSERT INTO access_requests (org_id, requester_name, organization, email, resource, kind, scope, note, "
            "status, requested_at, origin, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'pending', %s, %s, %s, %s) RETURNING id",
            (
                org_id, name, str(payload.get("organization", "")), email, resource, kind,
                json.dumps([str(item)[:160] for item in scope[:40]]), str(payload.get("note", "")),
                now, str(payload.get("origin", "user")), now, now,
            ),
        )
        request_id = cursor.fetchone()["id"]
    return get_request(store, actor, org_id, request_id)


def approve(
    store: AppStore, actor: Actor, org_id: str, request_id: int, days: int = DEFAULT_GRANT_DAYS, note: str = "",
) -> Dict[str, Any]:
    if not actor.can("access:approve"):
        raise PermissionError_(
            "Role '%s' cannot decide access requests. An approver or admin must review this." % actor.role
        )
    window = max(1, min(int(days or DEFAULT_GRANT_DAYS), 365))
    with store.write(
        actor, "access.approve", "access_request", str(request_id), org_id=org_id,
        summary="Approved by %s for %d days" % (actor.name, window), detail={"days": window},
    ) as connection:
        row = _row(connection, org_id, request_id)
        if row["status"] != "pending":
            raise ConflictError(
                "Only a pending request can be approved. This one is %s." % row["status"],
                detail={"status": row["status"]},
            )
        now = utc_now()
        expires = (datetime.now(timezone.utc) + timedelta(days=window)).isoformat(timespec="seconds").replace("+00:00", "Z")
        connection.execute(
            "UPDATE access_requests SET status = 'approved', decided_at = %s, decided_by_user_id = %s, "
            "decision_note = %s, expires_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, note[:600], expires, now, request_id, org_id),
        )
    return get_request(store, actor, org_id, request_id)


def deny(store: AppStore, actor: Actor, org_id: str, request_id: int, note: str) -> Dict[str, Any]:
    """A denial must say why, so the decision is reviewable later."""
    if not actor.can("access:approve"):
        raise PermissionError_(
            "Role '%s' cannot decide access requests. An approver or admin must review this." % actor.role
        )
    if not note.strip():
        raise ValidationError("Record why this request was denied", detail={"field": "note"})
    with store.write(
        actor, "access.deny", "access_request", str(request_id), org_id=org_id, summary="Denied by %s" % actor.name,
    ) as connection:
        row = _row(connection, org_id, request_id)
        if row["status"] != "pending":
            raise ConflictError(
                "Only a pending request can be denied. This one is %s." % row["status"],
                detail={"status": row["status"]},
            )
        now = utc_now()
        connection.execute(
            "UPDATE access_requests SET status = 'denied', decided_at = %s, decided_by_user_id = %s, "
            "decision_note = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (now, actor.user_id, note[:600], now, request_id, org_id),
        )
    return get_request(store, actor, org_id, request_id)


def revoke(store: AppStore, actor: Actor, org_id: str, request_id: int, note: str = "") -> Dict[str, Any]:
    if not actor.can("access:approve"):
        raise PermissionError_("Role '%s' cannot revoke access" % actor.role)
    with store.write(
        actor, "access.revoke", "access_request", str(request_id), org_id=org_id, summary="Revoked by %s" % actor.name,
    ) as connection:
        row = _row(connection, org_id, request_id)
        if row["status"] != "approved":
            raise ConflictError(
                "Only an approved grant can be revoked. This one is %s." % row["status"],
                detail={"status": row["status"]},
            )
        now = utc_now()
        connection.execute(
            "UPDATE access_requests SET status = 'revoked', decision_note = %s, expires_at = %s, updated_at = %s "
            "WHERE id = %s AND org_id = %s",
            ((note or row["decision_note"])[:600], now, now, request_id, org_id),
        )
    return get_request(store, actor, org_id, request_id)
