"""Saved integrations. Each person keeps their own list; nobody else sees it."""

import re
from typing import Any, Dict, List

from src.appstore.errors import PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,59}$")


def _slug(integration_id: str) -> str:
    text = str(integration_id or "").strip().lower()
    if not _SLUG.match(text):
        raise ValidationError("Not a directory entry id", detail={"field": "integration_id"})
    return text


def _require_person(actor: Actor) -> str:
    if not actor.user_id:
        raise PermissionError_("Only a signed-in person can save integrations")
    return actor.user_id


def list_bookmarks(store: AppStore, actor: Actor, org_id: str) -> List[str]:
    user_id = _require_person(actor)
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT integration_id FROM integration_bookmarks WHERE org_id = %s AND user_id = %s ORDER BY created_at",
            (org_id, user_id),
        ).fetchall()
    return [row["integration_id"] for row in rows]


def add_bookmark(store: AppStore, actor: Actor, org_id: str, integration_id: str) -> Dict[str, Any]:
    user_id = _require_person(actor)
    slug = _slug(integration_id)
    with store.write(actor, "integration.bookmark", "integration", slug, org_id=org_id, summary="Saved %s" % slug) as connection:
        connection.execute(
            "INSERT INTO integration_bookmarks (org_id, user_id, integration_id, created_at) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT DO NOTHING",
            (org_id, user_id, slug, utc_now()),
        )
    return {"bookmarks": list_bookmarks(store, actor, org_id)}


def remove_bookmark(store: AppStore, actor: Actor, org_id: str, integration_id: str) -> Dict[str, Any]:
    user_id = _require_person(actor)
    slug = _slug(integration_id)
    with store.write(actor, "integration.unbookmark", "integration", slug, org_id=org_id, summary="Removed %s" % slug) as connection:
        connection.execute(
            "DELETE FROM integration_bookmarks WHERE org_id = %s AND user_id = %s AND integration_id = %s",
            (org_id, user_id, slug),
        )
    return {"bookmarks": list_bookmarks(store, actor, org_id)}
