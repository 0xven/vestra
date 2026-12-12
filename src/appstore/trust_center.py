"""Trust Center.

The one surface in this product where a record becomes a public statement about
the company's security posture. That changes what the code has to guarantee.

Selected items store a reference, never a copy. The public projection re-reads
every referenced record on each request and withholds any item the record no
longer supports: an expired document, a library answer that lost its approval, a
terminated subprocessor. The operator sees exactly what was withheld and why, so
the page cannot quietly assert something that has stopped being true.

Framework readiness on the public page is the same derived number the internal
Frameworks surface shows. It is counted from controls, never stored, and it is
published as "N of M controls ready" rather than a bare verified badge.

Publishing is an act: it records who published, when, and increments a revision.
Nothing is public until it happens.

The public page is reached by an address (`slug`) an admin chooses. It is the
one unauthenticated data read in the product, so it is built from an explicit
allowlist over `public_view`, never from a row, and every way it can be missing
looks the same from outside.
"""

import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import psycopg

from src.appstore import answers as answer_api
from src.appstore import controls as control_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

#  `trust_center` is a per-org singleton: one row per org_id. `id` used to be
#  the table's primary key back when there was one global row; a migration
#  (0015_trust_center_per_org.sql) moved the real uniqueness constraint onto
#  org_id, so this constant can stay as the value of that now-secondary `id`
#  column without colliding across orgs.
SINGLETON = "default"
ITEM_KINDS = ("framework", "document", "answer", "subprocessor")

DEFAULT_HEADLINE = "Our security program, in the open"
DEFAULT_INTRO = (
    "Every framework, document, and answer below is drawn from the live compliance "
    "record. Anything that falls out of date stops appearing here."
)

#  The public address. Mirrored by the CHECK in 0028_trust_center_slug.sql.
SLUG_MIN_LENGTH = 3
SLUG_MAX_LENGTH = 60
_SLUG_SHAPE = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")
_SLUG_CHARACTERS = re.compile(r"[a-z0-9-]+")

#  One body for every way the public page can be missing: an unknown address,
#  no address, a malformed one, or a page that is not published. It never
#  names the address, so the response cannot confirm which orgs exist.
PUBLIC_NOT_FOUND = "No published Trust Center was found at this address"

#  What an item on the public page may carry. An allowlist, not a denylist:
#  `ref_id` is an internal record id (a framework's even embeds the org id),
#  so it and every other field not named here stay on the server.
_PUBLIC_ITEM_FIELDS = ("kind", "title", "subtitle", "detail", "readiness_percent", "control_ready", "control_applicable")
_PUBLIC_SECTIONS = ("frameworks", "documents", "answers", "subprocessors")


def _config_row(connection, org_id: str):
    row = connection.execute(
        "SELECT * FROM trust_center WHERE org_id = %s", (org_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError("The Trust Center has not been initialized")
    return row


def ensure_config(store: AppStore, actor: Actor, org_id: str) -> None:
    """Creates the single per-org configuration row on first use."""
    with store.read(org_id=org_id) as connection:
        if connection.execute("SELECT 1 FROM trust_center WHERE org_id = %s", (org_id,)).fetchone():
            return
    now = utc_now()
    with store.write(
        actor, "trust_center.initialize", "trust_center", SINGLETON, org_id=org_id, summary="Created the page",
    ) as connection:
        connection.execute(
            "INSERT INTO trust_center (id, org_id, headline, intro, contact_email, accent, "
            "request_access_note, revision, created_at, updated_at) VALUES (%s, %s, %s, %s, '', '#1d4ed8', %s, 0, %s, %s) "
            "ON CONFLICT (org_id) DO NOTHING",
            (SINGLETON, org_id, DEFAULT_HEADLINE, DEFAULT_INTRO,
             "Access to private documents is reviewed before it is granted.", now, now),
        )


# ---------------------------------------------------------------- item resolution


def _resolve_framework(
    connection, org_id: str, ref_id: str, readiness: Dict[str, Dict[str, Any]]
) -> Dict[str, Any]:
    row = connection.execute(
        "SELECT id, name, version, status FROM frameworks WHERE id = %s AND org_id = %s", (ref_id, org_id)
    ).fetchone()
    if row is None:
        return {"withheld": True, "reason": "The framework was removed from the catalog"}
    summary = readiness.get(ref_id) or {}
    ready, applicable = summary.get("control_ready", 0), summary.get("control_applicable", 0)
    return {
        "title": row["name"],
        "subtitle": row["version"],
        "detail": "%d of %d controls ready" % (ready, applicable),
        "readiness_percent": summary.get("readiness_percent", 0),
        "control_ready": ready,
        "control_applicable": applicable,
        "program_status": row["status"],
        # A framework nobody has started is not a claim worth publishing.
        "withheld": row["status"] == "not_started",
        "reason": "The program has not started" if row["status"] == "not_started" else "",
    }


def _resolve_document(connection, org_id: str, ref_id: str) -> Dict[str, Any]:
    row = connection.execute(
        "SELECT id, title, category, status, expires_at FROM documents WHERE id = %s AND org_id = %s",
        (ref_id, org_id),
    ).fetchone()
    if row is None:
        return {"withheld": True, "reason": "The document was deleted"}
    #  `status` is maintained by the documents module, which derives expiry on
    #  read. Anything other than current must not be offered to a customer.
    publishable = row["status"] == "current"
    return {
        "title": row["title"],
        "subtitle": row["category"],
        "detail": "Current" if publishable else row["status"].capitalize(),
        "expires_at": row["expires_at"],
        "withheld": not publishable,
        "reason": "" if publishable else "The document is %s" % row["status"],
    }


def _resolve_answer(connection, org_id: str, ref_id: str) -> Dict[str, Any]:
    row = connection.execute(
        "SELECT id, question, answer, category, status FROM answers WHERE id = %s AND org_id = %s",
        (ref_id, org_id),
    ).fetchone()
    if row is None:
        return {"withheld": True, "reason": "The library answer was deleted"}
    approved = row["status"] == "approved"
    #  An answer whose backing records have since been deleted still says
    #  'approved', but there is nothing left behind it. Approval that rests on a
    #  record that no longer exists is not a claim to publish.
    backed = approved and answer_api.live_source_count(connection, org_id, ref_id) > 0
    return {
        "title": row["question"],
        "subtitle": row["category"],
        "detail": row["answer"],
        "withheld": not backed,
        "reason": "" if backed
        else "The library answer is %s, not approved" % row["status"] if not approved
        else "Every record backing this answer has been deleted",
    }


def _resolve_subprocessor(connection, org_id: str, ref_id: str) -> Dict[str, Any]:
    row = connection.execute(
        "SELECT id, name, category, status, is_subprocessor FROM vendors WHERE id = %s AND org_id = %s",
        (ref_id, org_id),
    ).fetchone()
    if row is None:
        return {"withheld": True, "reason": "The vendor was deleted"}
    if not row["is_subprocessor"]:
        return {"title": row["name"], "subtitle": row["category"],
                "withheld": True, "reason": "The vendor is no longer marked a subprocessor"}
    live = row["status"] in {"prospective", "active"}
    return {
        "title": row["name"],
        "subtitle": row["category"],
        "detail": "Active" if row["status"] == "active" else row["status"].capitalize(),
        "withheld": not live,
        "reason": "" if live else "The vendor is %s" % row["status"],
    }


def _resolve(
    connection, org_id: str, row, readiness: Dict[str, Dict[str, Any]]
) -> Dict[str, Any]:
    resolver = {
        "framework": lambda: _resolve_framework(connection, org_id, row["ref_id"], readiness),
        "document": lambda: _resolve_document(connection, org_id, row["ref_id"]),
        "answer": lambda: _resolve_answer(connection, org_id, row["ref_id"]),
        "subprocessor": lambda: _resolve_subprocessor(connection, org_id, row["ref_id"]),
    }[row["kind"]]
    resolved = resolver()
    item: Dict[str, Any] = {
        "id": row["id"], "kind": row["kind"], "ref_id": row["ref_id"], "position": row["position"],
        "title": resolved.get("title") or row["ref_id"], "subtitle": resolved.get("subtitle", ""),
        "detail": resolved.get("detail", ""), "withheld": bool(resolved.get("withheld")),
        "withheld_reason": resolved.get("reason", ""),
    }
    for extra in ("readiness_percent", "control_ready", "control_applicable", "program_status", "expires_at"):
        if extra in resolved:
            item[extra] = resolved[extra]
    return item


def _readiness_index(
    store: AppStore,
    actor: Actor,
    org_id: str,
    monitoring: Optional[Dict[str, Dict[str, Any]]],
    registered: Optional[List[str]],
) -> Dict[str, Dict[str, Any]]:
    return {
        framework["id"]: framework
        for framework in control_api.framework_summary(store, actor, org_id, monitoring, registered)
    }


# ------------------------------------------------------------------------ reads


def get_config(
    store: AppStore,
    actor: Actor,
    org_id: str,
    monitoring: Optional[Dict[str, Dict[str, Any]]] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """The operator view: every selected item, including the withheld ones."""
    ensure_config(store, actor, org_id)
    readiness = _readiness_index(store, actor, org_id, monitoring, registered)
    with store.read(org_id=org_id) as connection:
        row = _config_row(connection, org_id)
        items = [
            _resolve(connection, org_id, item, readiness)
            for item in connection.execute(
                "SELECT * FROM trust_center_items WHERE org_id = %s ORDER BY kind, position, id", (org_id,)
            ).fetchall()
        ]
        publisher = connection.execute(
            "SELECT name FROM users WHERE id = %s AND org_id = %s", (row["published_by_user_id"], org_id)
        ).fetchone() if row["published_by_user_id"] else None

    config = dict(row)
    withheld = [item for item in items if item["withheld"]]
    may_approve = actor.can("trust_center:approve")
    may_author = actor.can("trust_center:write")

    config["published_by_name"] = publisher["name"] if publisher else None
    config["is_published"] = bool(row["published_at"])
    config["items"] = items
    config["item_count"] = len(items)
    config["withheld_count"] = len(withheld)
    config["can"] = {
        "edit": {"allowed": may_author, "reason": "" if may_author else "Your role cannot edit the Trust Center"},
        "select": {"allowed": may_author, "reason": "" if may_author else "Your role cannot choose what is published"},
        "publish": (
            {"allowed": True, "reason": ""} if may_approve and items
            else {"allowed": False, "reason":
                  "An approver or admin publishes the Trust Center" if not may_approve
                  else "Choose at least one framework, document, or answer first"}
        ),
        "unpublish": {"allowed": may_approve and bool(row["published_at"]),
                      "reason": "" if row["published_at"] else "The page is not published"},
    }
    return config


def public_view(
    store: AppStore,
    org_id: str,
    monitoring: Optional[Dict[str, Dict[str, Any]]] = None,
    registered: Optional[List[str]] = None,
    readiness: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """What a customer sees. Withheld items are absent, not marked.

    Recomputed on every read. There is no cached copy of the public page, so a
    record that stops being current stops being published without anyone acting.

    Unauthenticated (no `actor` - there is no session on a public page). The
    caller resolves `org_id` from the request itself, e.g. a URL slug.
    """
    system = Actor.system()
    ensure_config(store, system, org_id)
    if readiness is None:
        readiness = _readiness_index(store, system, org_id, monitoring, registered)
    with store.read(org_id=org_id) as connection:
        row = _config_row(connection, org_id)
        resolved = [
            _resolve(connection, org_id, item, readiness)
            for item in connection.execute(
                "SELECT * FROM trust_center_items WHERE org_id = %s ORDER BY kind, position, id", (org_id,)
            ).fetchall()
        ]

    if not row["published_at"]:
        return {
            "published": False,
            "headline": "", "intro": "", "contact_email": "", "accent": row["accent"],
            "request_access_note": "",
            "frameworks": [], "documents": [], "answers": [], "subprocessors": [],
            "revision": row["revision"],
            "published_at": None,
        }

    live = [item for item in resolved if not item["withheld"]]
    section = lambda kind: [  # noqa: E731 - a local projection, not an exported helper
        {key: value for key, value in item.items() if key not in {"withheld", "withheld_reason", "id"}}
        for item in live if item["kind"] == kind
    ]
    return {
        "published": True,
        "headline": row["headline"],
        "intro": row["intro"],
        "contact_email": row["contact_email"],
        "accent": row["accent"],
        "request_access_note": row["request_access_note"],
        "frameworks": section("framework"),
        "documents": section("document"),
        "answers": section("answer"),
        "subprocessors": section("subprocessor"),
        "revision": row["revision"],
        "published_at": row["published_at"],
    }


# ------------------------------------------------------------ public address


def validate_slug(value: Any) -> Optional[str]:
    """The address an admin typed, normalized, or None to clear it.

    Surrounding space is dropped and letters are lowercased, since neither
    changes which address was meant. Anything else outside the format is
    refused with the reason, never rewritten into a different address.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError("The public address must be text", detail={"field": "slug"})
    slug = value.strip().lower()
    if not slug:
        return None
    if not SLUG_MIN_LENGTH <= len(slug) <= SLUG_MAX_LENGTH:
        raise ValidationError(
            "The public address must be %d to %d characters long" % (SLUG_MIN_LENGTH, SLUG_MAX_LENGTH),
            detail={"field": "slug"},
        )
    if not _SLUG_CHARACTERS.fullmatch(slug):
        raise ValidationError(
            "The public address can use only lowercase letters, digits, and hyphens", detail={"field": "slug"}
        )
    if not _SLUG_SHAPE.fullmatch(slug):
        raise ValidationError(
            "The public address must start and end with a letter or digit", detail={"field": "slug"}
        )
    return slug


def resolve_public_slug(store: AppStore, slug: Any) -> Optional[str]:
    """The org whose published Trust Center answers at `slug`, or None.

    Runs with no org context, through the narrow `trust_center_public_lookup`
    policy (0028), which shows only published rows that have an address. An
    unknown address and an unpublished page take this same path and both come
    back None. The explicit filters repeat the policy so the result is the same
    on a connection that bypasses Row-Level Security.
    """
    #  Exact match only: a malformed address is refused before any query runs.
    if not isinstance(slug, str) or not SLUG_MIN_LENGTH <= len(slug) <= SLUG_MAX_LENGTH \
            or not _SLUG_SHAPE.fullmatch(slug):
        return None
    with store.read(org_id=None) as connection:
        row = connection.execute(
            "SELECT org_id FROM trust_center WHERE slug = %s AND published_at IS NOT NULL", (slug,)
        ).fetchone()
    return str(row["org_id"]) if row else None


def _company_name(connection, org_id: str) -> str:
    """The display name an admin set in the organization profile, else the org's own name."""
    settings = connection.execute(
        "SELECT company_name FROM org_settings WHERE org_id = %s", (org_id,)
    ).fetchone()
    if settings and str(settings["company_name"] or "").strip():
        return str(settings["company_name"]).strip()
    org = connection.execute("SELECT name FROM org WHERE id = %s", (org_id,)).fetchone()
    return str(org["name"]).strip() if org else ""


#  The public page is unauthenticated, so every view would otherwise evaluate every
#  control monitor. Readiness for it is kept per org for a short time instead. The
#  authenticated reads and `public_view` itself are never cached.
PUBLIC_READINESS_TTL_SECONDS = 60.0
_PUBLIC_READINESS: Dict[str, Tuple[float, Tuple[str, ...], Dict[str, Dict[str, Any]]]] = {}
_PUBLIC_READINESS_LOCK = threading.Lock()


def clear_public_readiness_cache() -> None:
    with _PUBLIC_READINESS_LOCK:
        _PUBLIC_READINESS.clear()


def _cached_public_readiness(
    store: AppStore,
    org_id: str,
    monitoring_for: Optional[Callable[[str], Dict[str, Dict[str, Any]]]],
    registered: Optional[List[str]],
) -> Dict[str, Dict[str, Any]]:
    key = tuple(registered or ())
    now = time.monotonic()
    with _PUBLIC_READINESS_LOCK:
        held = _PUBLIC_READINESS.get(org_id)
        if held and held[1] == key and now - held[0] < PUBLIC_READINESS_TTL_SECONDS:
            return held[2]
    index = _readiness_index(
        store, Actor.system(), org_id, monitoring_for(org_id) if monitoring_for else None, registered,
    )
    with _PUBLIC_READINESS_LOCK:
        _PUBLIC_READINESS[org_id] = (now, key, index)
    return index


def public_page(
    store: AppStore,
    slug: Any,
    monitoring_for: Optional[Callable[[str], Dict[str, Dict[str, Any]]]] = None,
    registered: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """The unauthenticated Trust Center at `slug`.

    `public_view` output narrowed to an allowlist, plus the company's display
    name: no internal ids, no user names or account emails, no revision count,
    nothing withheld. The only address on it is the contact the org chose to
    publish. Raises NotFoundError with `PUBLIC_NOT_FOUND` for every way the
    page can be missing, including one unpublished between lookup and read.
    `monitoring_for(org_id)` builds the evidence view once the org is known.
    """
    org_id = resolve_public_slug(store, slug)
    if org_id is None:
        raise NotFoundError(PUBLIC_NOT_FOUND)
    view = public_view(store, org_id, registered=registered, readiness=_cached_public_readiness(
        store, org_id, monitoring_for, registered,
    ))
    if not view["published"]:
        raise NotFoundError(PUBLIC_NOT_FOUND)
    with store.read(org_id=org_id) as connection:
        company_name = _company_name(connection, org_id)
    page: Dict[str, Any] = {
        "company_name": company_name,
        "headline": view["headline"],
        "intro": view["intro"],
        "contact_email": view["contact_email"],
        "request_access_note": view["request_access_note"],
        "published_at": view["published_at"],
    }
    for section in _PUBLIC_SECTIONS:
        page[section] = [
            {field: item[field] for field in _PUBLIC_ITEM_FIELDS if field in item}
            for item in view[section]
        ]
    return page


def candidates(store: AppStore, actor: Actor, org_id: str) -> Dict[str, List[Dict[str, Any]]]:
    """What may be selected. Only records that are already fit to publish."""
    with store.read(org_id=org_id) as connection:
        frameworks = [
            dict(row) for row in connection.execute(
                "SELECT id, name, version FROM frameworks WHERE org_id = %s AND status != 'not_started' "
                "ORDER BY name", (org_id,)
            ).fetchall()
        ]
        documents = [
            dict(row) for row in connection.execute(
                "SELECT id, title, category FROM documents WHERE org_id = %s AND status = 'current' "
                "ORDER BY title", (org_id,)
            ).fetchall()
        ]
        answers = [
            dict(row) for row in connection.execute(
                "SELECT id, question, category FROM answers WHERE org_id = %s AND status = 'approved' "
                "ORDER BY question", (org_id,)
            ).fetchall()
            if answer_api.live_source_count(connection, org_id, row["id"]) > 0
        ]
        subprocessors = [
            dict(row) for row in connection.execute(
                "SELECT id, name, category FROM vendors WHERE org_id = %s AND is_subprocessor = 1 "
                "AND status IN ('prospective', 'active') ORDER BY name", (org_id,)
            ).fetchall()
        ]
    return {
        "frameworks": frameworks, "documents": documents,
        "answers": answers, "subprocessors": subprocessors,
    }


# --------------------------------------------------------------------- mutations


def update_config(store: AppStore, actor: Actor, org_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    if not actor.can("trust_center:write"):
        raise PermissionError_("Role '%s' cannot edit the Trust Center" % actor.role)
    ensure_config(store, actor, org_id)
    allowed = ("headline", "intro", "contact_email", "accent", "request_access_note")
    fields: Dict[str, Any] = {key: str(patch[key]) for key in allowed if key in patch}
    if "slug" in patch:
        fields["slug"] = validate_slug(patch["slug"])
    if not fields:
        raise ValidationError("No supported fields to update")
    detail: Dict[str, Any] = {"fields": sorted(fields)}
    if "slug" in fields:
        detail["slug"] = fields["slug"]
    try:
        with store.write(
            actor, "trust_center.update", "trust_center", SINGLETON, org_id=org_id,
            summary="Updated %s" % ", ".join(sorted(fields)), detail=detail,
        ) as connection:
            connection.execute(
                "UPDATE trust_center SET %s, updated_at = %%s WHERE org_id = %%s"
                % ", ".join("%s = %%s" % key for key in fields),
                list(fields.values()) + [utc_now(), org_id],
            )
    except psycopg.errors.UniqueViolation as exc:
        #  Another org holds this address. Row-Level Security hides that org's
        #  row from this transaction, so only the constraint can see the clash.
        if exc.diag.constraint_name != "trust_center_slug_unique":
            raise
        raise ConflictError(
            "The public address '%s' is already in use. Choose another." % fields["slug"],
            detail={"field": "slug"},
        ) from None
    return get_config(store, actor, org_id)


def select_item(store: AppStore, actor: Actor, org_id: str, kind: str, ref_id: str) -> Dict[str, Any]:
    """Adds a record to the page, refusing anything not fit to publish yet."""
    if not actor.can("trust_center:write"):
        raise PermissionError_("Role '%s' cannot choose what is published" % actor.role)
    if kind not in ITEM_KINDS:
        raise ValidationError("Kind must be one of %s" % ", ".join(ITEM_KINDS), detail={"field": "kind"})
    ensure_config(store, actor, org_id)
    with store.write(
        actor, "trust_center.select", "trust_center", SINGLETON, org_id=org_id,
        summary="Published %s %s" % (kind, ref_id),
    ) as connection:
        _guard_selection(connection, org_id, kind, ref_id)
        if connection.execute(
            "SELECT 1 FROM trust_center_items WHERE kind = %s AND ref_id = %s AND org_id = %s",
            (kind, ref_id, org_id),
        ).fetchone():
            raise ConflictError("'%s' is already on the page" % ref_id)
        position = connection.execute(
            "SELECT COALESCE(MAX(position), -1) + 1 AS next FROM trust_center_items WHERE kind = %s AND org_id = %s",
            (kind, org_id),
        ).fetchone()["next"]
        connection.execute(
            "INSERT INTO trust_center_items (kind, ref_id, position, added_at, added_by_user_id, org_id) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (kind, ref_id, position, utc_now(), actor.user_id, org_id),
        )
    return get_config(store, actor, org_id)


def _guard_selection(connection, org_id: str, kind: str, ref_id: str) -> None:
    """Refuses at selection time what the public view would withhold anyway.

    Withholding protects the page. Refusing here tells the operator now, instead
    of letting them add something that silently never appears.
    """
    if kind == "framework":
        row = connection.execute(
            "SELECT status FROM frameworks WHERE id = %s AND org_id = %s", (ref_id, org_id)
        ).fetchone()
        if row is None:
            raise ValidationError("No framework '%s' in the catalog" % ref_id, detail={"field": "ref_id"})
        if row["status"] == "not_started":
            raise ConflictError(
                "'%s' has not started. Publishing it would claim a program that does not exist." % ref_id
            )
    elif kind == "document":
        row = connection.execute(
            "SELECT status FROM documents WHERE id = %s AND org_id = %s", (ref_id, org_id)
        ).fetchone()
        if row is None:
            raise ValidationError("No document '%s'" % ref_id, detail={"field": "ref_id"})
        if row["status"] != "current":
            raise ConflictError("Document '%s' is %s, so it cannot be offered to a customer." % (ref_id, row["status"]))
    elif kind == "answer":
        row = connection.execute(
            "SELECT status FROM answers WHERE id = %s AND org_id = %s", (ref_id, org_id)
        ).fetchone()
        if row is None:
            raise ValidationError("No library answer '%s'" % ref_id, detail={"field": "ref_id"})
        if row["status"] != "approved":
            raise ConflictError("Library answer '%s' is %s. Approve the wording first." % (ref_id, row["status"]))
        if answer_api.live_source_count(connection, org_id, ref_id) == 0:
            raise ConflictError(
                "Every record backing '%s' has been deleted. Link one that still exists." % ref_id
            )
    else:
        row = connection.execute(
            "SELECT status, is_subprocessor FROM vendors WHERE id = %s AND org_id = %s", (ref_id, org_id)
        ).fetchone()
        if row is None:
            raise ValidationError("No vendor '%s'" % ref_id, detail={"field": "ref_id"})
        if not row["is_subprocessor"]:
            raise ConflictError("'%s' is not marked a subprocessor" % ref_id)
        if row["status"] not in {"prospective", "active"}:
            raise ConflictError("Vendor '%s' is %s" % (ref_id, row["status"]))


def deselect_item(store: AppStore, actor: Actor, org_id: str, item_id: int) -> Dict[str, Any]:
    if not actor.can("trust_center:write"):
        raise PermissionError_("Role '%s' cannot change what is published" % actor.role)
    with store.write(
        actor, "trust_center.deselect", "trust_center", SINGLETON, org_id=org_id,
        summary="Removed item %s" % item_id,
    ) as connection:
        row = connection.execute(
            "SELECT * FROM trust_center_items WHERE id = %s AND org_id = %s", (item_id, org_id)
        ).fetchone()
        if row is None:
            raise NotFoundError("No Trust Center item %s" % item_id)
        connection.execute("DELETE FROM trust_center_items WHERE id = %s AND org_id = %s", (item_id, org_id))
    return get_config(store, actor, org_id)


def publish(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    """Stamps the publisher and bumps the revision. Withheld items stay withheld."""
    if not actor.can("trust_center:approve"):
        raise PermissionError_(
            "Role '%s' cannot publish the Trust Center. An approver or admin must." % actor.role
        )
    ensure_config(store, actor, org_id)
    with store.write(
        actor, "trust_center.publish", "trust_center", SINGLETON, org_id=org_id,
        summary="Published by %s" % actor.name,
    ) as connection:
        row = _config_row(connection, org_id)
        count = connection.execute(
            "SELECT COUNT(*) AS n FROM trust_center_items WHERE org_id = %s", (org_id,)
        ).fetchone()["n"]
        if count == 0:
            raise ConflictError("Choose at least one framework, document, or answer before publishing.")
        if not str(row["headline"] or "").strip():
            raise ConflictError("Write the headline before publishing.", detail={"field": "headline"})
        now = utc_now()
        connection.execute(
            "UPDATE trust_center SET revision = revision + 1, published_at = %s, published_by_user_id = %s, "
            "updated_at = %s WHERE org_id = %s",
            (now, actor.user_id, now, org_id),
        )
    return get_config(store, actor, org_id)


def unpublish(store: AppStore, actor: Actor, org_id: str) -> Dict[str, Any]:
    """Takes the page down. The revision count is history and is not rewound."""
    if not actor.can("trust_center:approve"):
        raise PermissionError_("Role '%s' cannot unpublish the Trust Center" % actor.role)
    with store.write(
        actor, "trust_center.unpublish", "trust_center", SINGLETON, org_id=org_id,
        summary="Unpublished by %s" % actor.name,
    ) as connection:
        row = _config_row(connection, org_id)
        if not row["published_at"]:
            raise ConflictError("The Trust Center is not published")
        connection.execute(
            "UPDATE trust_center SET published_at = NULL, published_by_user_id = NULL, updated_at = %s "
            "WHERE org_id = %s",
            (utc_now(), org_id),
        )
    return get_config(store, actor, org_id)
