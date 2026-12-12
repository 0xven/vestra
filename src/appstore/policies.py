"""Policy lifecycle.

The state machine is enforced here, not in the UI, so an action is either
permitted and recorded or refused with a specific reason. Every mutation runs
inside `AppStore.write()`, which means it cannot succeed without an audit event.

    draft -> in_review -> approved -> published -> needs_review -> archived
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.appstore import controls as control_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, public_user, utc_now

STATUSES = ("draft", "in_review", "approved", "published", "needs_review", "archived")
ACKNOWLEDGEMENT_WINDOW_DAYS = 14

#  Which statuses each action may be invoked from.
TRANSITIONS = {
    "edit": ("draft", "needs_review", "published", "approved"),
    "submit": ("draft", "needs_review"),
    "approve": ("in_review",),
    "publish": ("approved",),
    "archive": ("draft", "in_review", "approved", "published", "needs_review"),
}


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")
    return slug or "policy"


def _add_months(stamp: str, months: int) -> str:
    moment = datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    month_index = moment.month - 1 + months
    year = moment.year + month_index // 12
    month = month_index % 12 + 1
    day = min(moment.day, [31, 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28,
                           31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1])
    return moment.replace(year=year, month=month, day=day).isoformat(timespec="seconds").replace("+00:00", "Z")


def _row(connection, org_id: str, policy_id: str):
    row = connection.execute("SELECT * FROM policies WHERE id = %s AND org_id = %s", (policy_id, org_id)).fetchone()
    if row is None:
        raise NotFoundError("No policy with id '%s'" % policy_id)
    return row


def _require(status: str, action: str, policy_id: str) -> None:
    if status == "archived":
        raise ConflictError(
            "Policy '%s' is archived. Restore it before making changes." % policy_id,
            detail={"status": status, "action": action},
        )
    allowed = TRANSITIONS[action]
    if status not in allowed:
        raise ConflictError(
            "Cannot %s a policy in state '%s'. Allowed from: %s." % (action, status, ", ".join(allowed)),
            detail={"status": status, "action": action, "allowed_from": list(allowed)},
        )


def _current_version(connection, org_id: str, policy_id: str):
    return connection.execute(
        "SELECT * FROM policy_versions WHERE policy_id = %s AND org_id = %s ORDER BY id DESC LIMIT 1",
        (policy_id, org_id),
    ).fetchone()


def _published_version(connection, org_id: str, policy_id: str):
    return connection.execute(
        "SELECT * FROM policy_versions WHERE policy_id = %s AND org_id = %s AND published_at IS NOT NULL "
        "ORDER BY id DESC LIMIT 1",
        (policy_id, org_id),
    ).fetchone()


def _shape_many(connection, org_id: str, rows: List[Any]) -> List[Dict[str, Any]]:
    """Batch-shapes policies with derived fields in O(1) queries."""
    if not rows:
        return []

    policy_ids = [str(row["id"]) for row in rows]

    current_by_policy: Dict[str, Any] = {
        str(item["policy_id"]): item
        for item in connection.execute(
            "SELECT DISTINCT ON (policy_id) * FROM policy_versions "
            "WHERE policy_id = ANY(%s) AND org_id = %s "
            "ORDER BY policy_id, id DESC",
            (policy_ids, org_id),
        ).fetchall()
    }

    published_by_policy: Dict[str, Any] = {
        str(item["policy_id"]): item
        for item in connection.execute(
            "SELECT DISTINCT ON (policy_id) * FROM policy_versions "
            "WHERE policy_id = ANY(%s) AND org_id = %s AND published_at IS NOT NULL "
            "ORDER BY policy_id, id DESC",
            (policy_ids, org_id),
        ).fetchall()
    }

    user_ids = sorted({
        str(uid)
        for uid in (
            [row.get("owner_user_id") for row in rows]
            + [v.get("author_user_id") for v in current_by_policy.values()]
            + [v.get("approved_by_user_id") for v in current_by_policy.values()]
        )
        if uid
    })
    users_by_id: Dict[str, Dict[str, Any]] = {}
    if user_ids:
        for user_row in connection.execute(
            "SELECT id, name FROM users WHERE id = ANY(%s) AND org_id = %s",
            (user_ids, org_id),
        ).fetchall():
            safe = public_user(user_row)
            if safe:
                users_by_id[str(safe["id"])] = safe

    totals_by_policy: Dict[str, Any] = {
        str(item["policy_id"]): item
        for item in connection.execute(
            "SELECT policy_id, COUNT(*) AS total, "
            "SUM(CASE WHEN acknowledged_at IS NOT NULL THEN 1 ELSE 0 END) AS done "
            "FROM policy_assignments "
            "WHERE policy_id = ANY(%s) AND org_id = %s "
            "GROUP BY policy_id",
            (policy_ids, org_id),
        ).fetchall()
    }

    controls_by_policy: Dict[str, List[str]] = {}
    for item in connection.execute(
        "SELECT cp.policy_id, c.code FROM control_policies cp "
        "JOIN controls c ON c.id = cp.control_id AND c.org_id = cp.org_id "
        "WHERE cp.policy_id = ANY(%s) AND cp.org_id = %s "
        "ORDER BY c.code",
        (policy_ids, org_id),
    ).fetchall():
        controls_by_policy.setdefault(str(item["policy_id"]), []).append(item["code"])

    shaped: List[Dict[str, Any]] = []
    for row in rows:
        policy = dict(row)
        policy_id = str(policy["id"])
        current = current_by_policy.get(policy_id)
        published = published_by_policy.get(policy_id)
        owner = users_by_id.get(str(policy["owner_user_id"])) if policy.get("owner_user_id") else None

        totals = totals_by_policy.get(policy_id)
        total = int(totals["total"] or 0) if totals else 0
        done = int(totals["done"] or 0) if totals else 0

        approver = None
        if current and current["approved_by_user_id"]:
            found = users_by_id.get(str(current["approved_by_user_id"]))
            approver = found["name"] if found else None

        author = None
        if current and current["author_user_id"]:
            found = users_by_id.get(str(current["author_user_id"]))
            author = found["name"] if found else None

        policy["owner_name"] = owner["name"] if owner else "Unassigned"
        policy["version"] = "v%s" % (current["version"] if current else "0")
        policy["published_version"] = ("v%s" % published["version"]) if published else None
        policy["body"] = current["body"] if current else ""
        policy["change_note"] = current["change_note"] if current else ""
        policy["author_name"] = author
        policy["approved_by_name"] = approver
        policy["approved_at"] = current["approved_at"] if current else None
        policy["published_at"] = published["published_at"] if published else None
        policy["assignment_total"] = total
        policy["assignment_acknowledged"] = done
        policy["acceptance_percent"] = int(round(done / total * 100)) if total else 0
        #  One table holds this relationship, keyed by internal control id, and the
        #  control register reads the same rows as proof. The code is reported back
        #  because that is what a reader recognises. See KLR-045.
        policy["controls"] = controls_by_policy.get(policy_id, [])
        policy["can"] = _permissions(policy, connection)
        shaped.append(policy)
    return shaped


def _shape(connection, org_id: str, row) -> Dict[str, Any]:
    """One policy with the derived fields the UI needs, all computed from rows."""
    return _shape_many(connection, org_id, [row])[0]


def _permissions(policy: Dict[str, Any], connection) -> Dict[str, Any]:
    """Why each action is or is not available, so the UI can disable with a reason."""
    status = policy["status"]
    has_body = bool((policy.get("body") or "").strip())
    ever_published = policy.get("published_at") is not None
    result: Dict[str, Any] = {}
    for action in ("edit", "submit", "approve", "publish", "archive"):
        if status == "archived":
            result[action] = {"allowed": False, "reason": "Policy is archived"}
        elif status not in TRANSITIONS[action]:
            result[action] = {"allowed": False, "reason": "Not available from state '%s'" % status}
        elif action == "submit" and not has_body:
            result[action] = {"allowed": False, "reason": "Add policy content before submitting for review"}
        else:
            result[action] = {"allowed": True, "reason": ""}
    result["delete"] = (
        {"allowed": True, "reason": ""}
        if status == "draft" and not ever_published
        else {"allowed": False, "reason": "Only an unpublished draft can be deleted. Archive instead."}
    )
    return result


# ------------------------------------------------------------------------ reads


def list_policies(store: AppStore, org_id: str, include_archived: bool = False) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        query = "SELECT * FROM policies WHERE org_id = %s"
        params: List[Any] = [org_id]
        if not include_archived:
            query += " AND status != 'archived'"
        query += " ORDER BY updated_at DESC"
        rows = connection.execute(query, params).fetchall()
        return _shape_many(connection, org_id, rows)


def get_policy(store: AppStore, org_id: str, policy_id: str) -> Dict[str, Any]:
    with store.read(org_id=org_id) as connection:
        return _shape(connection, org_id, _row(connection, org_id, policy_id))


def versions(store: AppStore, org_id: str, policy_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        _row(connection, org_id, policy_id)
        rows = connection.execute(
            "SELECT v.*, a.name AS author_name, p.name AS approver_name FROM policy_versions v "
            "LEFT JOIN users a ON a.id = v.author_user_id AND a.org_id = %s "
            "LEFT JOIN users p ON p.id = v.approved_by_user_id AND p.org_id = %s "
            "WHERE v.policy_id = %s AND v.org_id = %s ORDER BY v.id DESC",
            (org_id, org_id, policy_id, org_id),
        ).fetchall()
    return [dict(row) for row in rows]


def assignments(store: AppStore, org_id: str, policy_id: str) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        _row(connection, org_id, policy_id)
        rows = connection.execute(
            "SELECT a.*, u.name AS user_name, u.email AS user_email, u.role AS user_role, v.version "
            "FROM policy_assignments a "
            "JOIN users u ON u.id = a.user_id AND u.org_id = %s "
            "JOIN policy_versions v ON v.id = a.policy_version_id AND v.org_id = %s "
            "WHERE a.policy_id = %s AND a.org_id = %s ORDER BY u.name",
            (org_id, org_id, policy_id, org_id),
        ).fetchall()
    return [dict(row) for row in rows]


# --------------------------------------------------------------------- mutations


def create_policy(store: AppStore, actor: Actor, org_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    title = str(payload.get("title", "")).strip()
    if not title:
        raise ValidationError("A policy needs a title", detail={"field": "title"})
    if len(title) > 200:
        raise ValidationError("Title must be 200 characters or fewer", detail={"field": "title"})
    if not actor.can("policies:write"):
        raise PermissionError_("Role '%s' cannot create policies" % actor.role)

    body = str(payload.get("body", ""))
    summary = str(payload.get("summary", ""))[:600]
    cadence = int(payload.get("review_cadence_months", 12) or 12)
    owner_id = str(payload.get("owner_user_id") or actor.user_id or "")
    now = utc_now()
    base = _slugify(title)

    with store.write(
        actor, "policy.create", "policy", base, org_id=org_id, summary="Created policy '%s'" % title
    ) as connection:
        if not connection.execute(
            "SELECT 1 FROM users WHERE id = %s AND org_id = %s", (owner_id, org_id)
        ).fetchone():
            raise ValidationError("Owner '%s' is not a known user" % owner_id, detail={"field": "owner_user_id"})
        slug, suffix = base, 2
        while connection.execute(
            "SELECT 1 FROM policies WHERE slug = %s AND org_id = %s", (slug, org_id)
        ).fetchone():
            slug, suffix = "%s-%d" % (base, suffix), suffix + 1
        connection.execute(
            "INSERT INTO policies (id, org_id, slug, title, summary, owner_user_id, status, review_cadence_months, "
            "origin, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, %s, 'draft', %s, %s, %s, %s)",
            (slug, org_id, slug, title, summary, owner_id, cadence, str(payload.get("origin", "user")), now, now),
        )
        cursor = connection.execute(
            "INSERT INTO policy_versions (policy_id, org_id, version, body, change_note, author_user_id, created_at) "
            "VALUES (%s, %s, '1', %s, %s, %s, %s) RETURNING id",
            (slug, org_id, body, "Initial draft", actor.user_id, now),
        )
        version_id = cursor.fetchone()["id"]
        connection.execute(
            "UPDATE policies SET current_version_id = %s WHERE id = %s AND org_id = %s", (version_id, slug, org_id)
        )
        #  A mapping is refused when the control it names cannot be found, because
        #  an unresolvable mapping used to be stored, displayed, and counted as
        #  nothing. Codes and internal ids are both accepted.
        for reference in payload.get("controls") or []:
            connection.execute(
                "INSERT INTO control_policies (control_id, policy_id, org_id, linked_at) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT DO NOTHING",
                (control_api.resolve_control_ref(connection, org_id, reference), slug, org_id, now),
            )
    return get_policy(store, org_id, slug)


def update_policy(store: AppStore, actor: Actor, org_id: str, policy_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    fields = {key: patch[key] for key in ("title", "summary", "owner_user_id", "review_cadence_months") if key in patch}
    if not fields:
        raise ValidationError("No supported fields to update")
    summary = "Updated %s" % ", ".join(sorted(fields))
    with store.write(
        actor, "policy.update", "policy", policy_id, org_id=org_id, summary=summary, detail={"fields": fields}
    ) as connection:
        row = _row(connection, org_id, policy_id)
        if row["status"] == "archived":
            raise ConflictError("Policy '%s' is archived" % policy_id)
        if "owner_user_id" in fields and not connection.execute(
            "SELECT 1 FROM users WHERE id = %s AND org_id = %s", (fields["owner_user_id"], org_id)
        ).fetchone():
            raise ValidationError("Owner is not a known user", detail={"field": "owner_user_id"})
        assignments_sql = ", ".join("%s = %%s" % key for key in fields)
        connection.execute(
            "UPDATE policies SET %s, updated_at = %%s WHERE id = %%s AND org_id = %%s" % assignments_sql,
            list(fields.values()) + [utc_now(), policy_id, org_id],
        )
    return get_policy(store, org_id, policy_id)


def create_version(
    store: AppStore,
    actor: Actor,
    org_id: str,
    policy_id: str,
    body: str,
    change_note: str = "",
) -> Dict[str, Any]:
    """Editing never overwrites history. It appends a revision and returns to draft."""
    if not actor.can("policies:write"):
        raise PermissionError_("Role '%s' cannot edit policy content" % actor.role)
    with store.write(
        actor, "policy.version.create", "policy", policy_id, org_id=org_id, summary="Saved a new revision"
    ) as connection:
        row = _row(connection, org_id, policy_id)
        _require(row["status"], "edit", policy_id)
        latest = _current_version(connection, org_id, policy_id)
        next_version = str(int(latest["version"]) + 1) if latest else "1"
        cursor = connection.execute(
            "INSERT INTO policy_versions (policy_id, org_id, version, body, change_note, author_user_id, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (policy_id, org_id, next_version, body, change_note[:600], actor.user_id, utc_now()),
        )
        version_id = cursor.fetchone()["id"]
        connection.execute(
            "UPDATE policies SET status = 'draft', current_version_id = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (version_id, utc_now(), policy_id, org_id),
        )
    return get_policy(store, org_id, policy_id)


def submit(store: AppStore, actor: Actor, org_id: str, policy_id: str) -> Dict[str, Any]:
    with store.write(
        actor, "policy.submit", "policy", policy_id, org_id=org_id, summary="Submitted for review"
    ) as connection:
        row = _row(connection, org_id, policy_id)
        _require(row["status"], "submit", policy_id)
        current = _current_version(connection, org_id, policy_id)
        if not current or not (current["body"] or "").strip():
            raise ValidationError("Add policy content before submitting for review", detail={"field": "body"})
        connection.execute(
            "UPDATE policies SET status = 'in_review', updated_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), policy_id, org_id),
        )
    return get_policy(store, org_id, policy_id)


def approve(store: AppStore, actor: Actor, org_id: str, policy_id: str) -> Dict[str, Any]:
    """Segregation of duties: the approver may not be the author of the revision."""
    if not actor.can("policies:approve"):
        raise PermissionError_(
            "Role '%s' cannot approve policies. An approver or admin must review this." % actor.role
        )
    with store.write(
        actor, "policy.approve", "policy", policy_id, org_id=org_id, summary="Approved by %s" % actor.name
    ) as connection:
        row = _row(connection, org_id, policy_id)
        _require(row["status"], "approve", policy_id)
        current = _current_version(connection, org_id, policy_id)
        if current is None:
            raise ConflictError("Policy has no revision to approve")
        if current["author_user_id"] and current["author_user_id"] == actor.user_id:
            raise PermissionError_(
                "You authored this revision. Segregation of duties requires a different approver.",
                detail={"author_user_id": current["author_user_id"]},
            )
        now = utc_now()
        connection.execute(
            "UPDATE policy_versions SET approved_by_user_id = %s, approved_at = %s WHERE id = %s AND org_id = %s",
            (actor.user_id, now, current["id"], org_id),
        )
        connection.execute(
            "UPDATE policies SET status = 'approved', updated_at = %s WHERE id = %s AND org_id = %s",
            (now, policy_id, org_id),
        )
    return get_policy(store, org_id, policy_id)


def publish(store: AppStore, actor: Actor, org_id: str, policy_id: str) -> Dict[str, Any]:
    """Stamps the revision, assigns it to every active person, and sets the review date."""
    with store.write(
        actor, "policy.publish", "policy", policy_id, org_id=org_id, summary="Published by %s" % actor.name
    ) as connection:
        row = _row(connection, org_id, policy_id)
        _require(row["status"], "publish", policy_id)
        current = _current_version(connection, org_id, policy_id)
        if current is None or not current["approved_at"]:
            raise ConflictError("Only an approved revision can be published")
        now = utc_now()
        due = (datetime.strptime(now[:19], "%Y-%m-%dT%H:%M:%S") + timedelta(days=ACKNOWLEDGEMENT_WINDOW_DAYS)) \
            .replace(tzinfo=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        connection.execute(
            "UPDATE policy_versions SET published_at = %s WHERE id = %s AND org_id = %s", (now, current["id"], org_id)
        )
        recipients = connection.execute(
            "SELECT id FROM users WHERE active = 1 AND org_id = %s", (org_id,)
        ).fetchall()
        for person in recipients:
            connection.execute(
                "INSERT INTO policy_assignments (policy_id, policy_version_id, user_id, org_id, assigned_at, due_at) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (policy_id, current["id"], person["id"], org_id, now, due),
            )
        connection.execute(
            "UPDATE policies SET status = 'published', next_review_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (_add_months(now, int(row["review_cadence_months"] or 12)), now, policy_id, org_id),
        )
    return get_policy(store, org_id, policy_id)


def archive(store: AppStore, actor: Actor, org_id: str, policy_id: str) -> Dict[str, Any]:
    with store.write(
        actor, "policy.archive", "policy", policy_id, org_id=org_id, summary="Archived by %s" % actor.name
    ) as connection:
        row = _row(connection, org_id, policy_id)
        _require(row["status"], "archive", policy_id)
        now = utc_now()
        connection.execute(
            "UPDATE policies SET status = 'archived', archived_at = %s, updated_at = %s WHERE id = %s AND org_id = %s",
            (now, now, policy_id, org_id),
        )
    return get_policy(store, org_id, policy_id)


def restore(store: AppStore, actor: Actor, org_id: str, policy_id: str) -> Dict[str, Any]:
    with store.write(
        actor, "policy.restore", "policy", policy_id, org_id=org_id, summary="Restored by %s" % actor.name
    ) as connection:
        row = _row(connection, org_id, policy_id)
        if row["status"] != "archived":
            raise ConflictError("Policy '%s' is not archived" % policy_id)
        published = _published_version(connection, org_id, policy_id)
        now = utc_now()
        connection.execute(
            "UPDATE policies SET status = %s, archived_at = NULL, updated_at = %s WHERE id = %s AND org_id = %s",
            ("published" if published else "draft", now, policy_id, org_id),
        )
    return get_policy(store, org_id, policy_id)


def delete_policy(store: AppStore, actor: Actor, org_id: str, policy_id: str) -> Dict[str, Any]:
    """Hard delete is only ever allowed for a draft that was never published."""
    with store.write(
        actor, "policy.delete", "policy", policy_id, org_id=org_id, summary="Deleted draft policy"
    ) as connection:
        row = _row(connection, org_id, policy_id)
        published = _published_version(connection, org_id, policy_id)
        if row["status"] != "draft" or published is not None:
            raise ConflictError(
                "Only an unpublished draft can be deleted. Archive '%s' instead to keep its history." % policy_id,
                detail={"status": row["status"], "was_published": published is not None},
            )
        connection.execute("DELETE FROM policy_assignments WHERE policy_id = %s AND org_id = %s", (policy_id, org_id))
        connection.execute("DELETE FROM control_policies WHERE policy_id = %s AND org_id = %s", (policy_id, org_id))
        connection.execute("DELETE FROM policy_versions WHERE policy_id = %s AND org_id = %s", (policy_id, org_id))
        connection.execute("DELETE FROM policies WHERE id = %s AND org_id = %s", (policy_id, org_id))
    return {"deleted": policy_id}


def assign(store: AppStore, actor: Actor, org_id: str, policy_id: str, user_ids: List[str]) -> List[Dict[str, Any]]:
    if not user_ids:
        raise ValidationError("Select at least one person to assign")
    with store.write(
        actor, "policy.assign", "policy", policy_id, org_id=org_id,
        summary="Assigned to %d person(s)" % len(user_ids), detail={"user_ids": user_ids},
    ) as connection:
        row = _row(connection, org_id, policy_id)
        if row["status"] == "archived":
            raise ConflictError("Policy '%s' is archived" % policy_id)
        target = _published_version(connection, org_id, policy_id) or _current_version(connection, org_id, policy_id)
        if target is None:
            raise ConflictError("Policy has no revision to assign")
        now = utc_now()
        due = (datetime.strptime(now[:19], "%Y-%m-%dT%H:%M:%S") + timedelta(days=ACKNOWLEDGEMENT_WINDOW_DAYS)) \
            .replace(tzinfo=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        for user_id in user_ids:
            if not connection.execute(
                "SELECT 1 FROM users WHERE id = %s AND active = 1 AND org_id = %s", (user_id, org_id)
            ).fetchone():
                raise ValidationError("'%s' is not an active user" % user_id, detail={"field": "user_ids"})
            connection.execute(
                "INSERT INTO policy_assignments (policy_id, policy_version_id, user_id, org_id, assigned_at, due_at) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (policy_id, target["id"], user_id, org_id, now, due),
            )
        connection.execute(
            "UPDATE policies SET updated_at = %s WHERE id = %s AND org_id = %s", (now, policy_id, org_id)
        )
    return assignments(store, org_id, policy_id)


def acknowledge(store: AppStore, actor: Actor, org_id: str, assignment_id: int) -> Dict[str, Any]:
    with store.write(
        actor, "policy.acknowledge", "policy_assignment", str(assignment_id), org_id=org_id,
        summary="Acknowledged by %s" % actor.name,
    ) as connection:
        row = connection.execute(
            "SELECT * FROM policy_assignments WHERE id = %s AND org_id = %s", (assignment_id, org_id)
        ).fetchone()
        if row is None:
            raise NotFoundError("No assignment with id %s" % assignment_id)
        # An attestation is a person's own statement. Nobody, an admin
        # included, may record one for someone else.
        if row["user_id"] != actor.user_id:
            raise PermissionError_("Only the assigned person can acknowledge this policy")
        if row["acknowledged_at"]:
            raise ConflictError("Assignment %s is already acknowledged" % assignment_id)
        connection.execute(
            "UPDATE policy_assignments SET acknowledged_at = %s WHERE id = %s AND org_id = %s",
            (utc_now(), assignment_id, org_id),
        )
        policy_id = row["policy_id"]
    return get_policy(store, org_id, policy_id)
