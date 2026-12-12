"""Continuity exercises: tabletops, disaster recovery and backup restore tests (E).

See docs/design/specs/2026-10-24-soc2-platform.md.
"""

from typing import Any, Dict, Tuple, Union

from src.appstore import continuity as continuity_api

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/continuity/exercises"): "continuity:read",
    ("POST", "/api/v1/continuity/exercises"): "continuity:write",
    ("GET", "/api/v1/continuity/summary"): "continuity:read",
    ("GET", "/api/v1/continuity/exercises/{exercise_id}"): "continuity:read",
    ("PATCH", "/api/v1/continuity/exercises/{exercise_id}"): "continuity:write",
    ("POST", "/api/v1/continuity/exercises/{exercise_id}/complete"): "continuity:approve",
    ("POST", "/api/v1/continuity/exercises/{exercise_id}/cancel"): "continuity:write",
    ("POST", "/api/v1/continuity/exercises/{exercise_id}/document"): "continuity:write",
    ("DELETE", "/api/v1/continuity/exercises/{exercise_id}/document"): "continuity:write",
    ("POST", "/api/v1/continuity/exercises/{exercise_id}/risk"): "continuity:write",
    ("DELETE", "/api/v1/continuity/exercises/{exercise_id}/risk"): "continuity:write",
}

# Audit event entity_type to the register whose read permission guards its history.
HISTORY_RESOURCE: Dict[str, str] = {"continuity_exercise": "continuity"}


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.api.routes import _action, _by_param

    exercise_id = _by_param("exercise_id")
    base = "/api/v1/continuity/exercises"

    def body_fields(request: Any, fields: Tuple[str, ...]) -> Dict[str, Any]:
        return {key: request.body[key] for key in fields if key in request.body}

    router.add("GET", base, lambda request: (
        200, {"exercises": continuity_api.list_exercises(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", base, lambda request: (
        201, {"exercise": continuity_api.create_exercise(
            request.store, request.actor, request.actor.org_id, body_fields(request, continuity_api.PLAN_FIELDS),
        )}
    ))
    router.add("GET", "/api/v1/continuity/summary", lambda request: (
        200, {"summary": continuity_api.coverage(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("GET", base + "/{exercise_id}", _action("exercise", continuity_api.get_exercise, exercise_id))
    router.add("PATCH", base + "/{exercise_id}", lambda request: (
        200, {"exercise": continuity_api.update_exercise(
            request.store, request.actor, request.actor.org_id, exercise_id(request),
            body_fields(request, continuity_api.PLAN_FIELDS),
        )}
    ))
    router.add("POST", base + "/{exercise_id}/complete", lambda request: (
        200, {"exercise": continuity_api.complete(
            request.store, request.actor, request.actor.org_id, exercise_id(request),
            body_fields(request, continuity_api.RESULT_FIELDS),
        )}
    ))
    router.add("POST", base + "/{exercise_id}/cancel", lambda request: (
        200, {"exercise": continuity_api.cancel(
            request.store, request.actor, request.actor.org_id, exercise_id(request), str(request.body.get("reason", "")),
        )}
    ))
    router.add("POST", base + "/{exercise_id}/document", lambda request: (
        200, {"exercise": continuity_api.link_document(
            request.store, request.actor, request.actor.org_id, exercise_id(request), request.require("document_id"),
        )}
    ))
    router.add("DELETE", base + "/{exercise_id}/document", _action("exercise", continuity_api.unlink_document, exercise_id))
    router.add("POST", base + "/{exercise_id}/risk", lambda request: (
        200, {"exercise": continuity_api.link_risk(
            request.store, request.actor, request.actor.org_id, exercise_id(request), request.require("risk_id"),
        )}
    ))
    router.add("DELETE", base + "/{exercise_id}/risk", _action("exercise", continuity_api.unlink_risk, exercise_id))
