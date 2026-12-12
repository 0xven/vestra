"""Incident register: report, triage, contain, resolve, close (D).

See docs/design/specs/2026-10-24-soc2-platform.md. Handlers stay thin: they
validate the shape of the request and delegate to `src.appstore.incidents`,
which owns every lifecycle rule, the approval check on closing a critical or
high incident, and the own-record scoping that limits a report-only role to the
incidents it reported.
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    # A role that only holds `incidents:report` reaches these two and sees only
    # its own reports, in a reduced view (src/appstore/incidents.py).
    ("GET", "/api/v1/incidents"): ("incidents:read", "incidents:report"),
    ("POST", "/api/v1/incidents"): "incidents:report",
    ("GET", "/api/v1/incidents/summary"): "incidents:read",
    ("GET", "/api/v1/incidents/{incident_id}"): ("incidents:read", "incidents:report"),
    ("PATCH", "/api/v1/incidents/{incident_id}"): "incidents:write",
    ("POST", "/api/v1/incidents/{incident_id}/triage"): "incidents:write",
    ("POST", "/api/v1/incidents/{incident_id}/contain"): "incidents:write",
    ("POST", "/api/v1/incidents/{incident_id}/resolve"): "incidents:write",
    # Closing a critical or high incident also needs incidents:approve, checked
    # in the module once the incident's severity is known.
    ("POST", "/api/v1/incidents/{incident_id}/close"): "incidents:write",
    ("POST", "/api/v1/incidents/{incident_id}/reopen"): "incidents:write",
    ("POST", "/api/v1/incidents/{incident_id}/updates"): "incidents:write",
}

# Audit event entity_type to the register whose read permission guards its history.
HISTORY_RESOURCE: Dict[str, str] = {"incident": "incidents"}

# What a report may carry. Severity, classification, and owner are triage decisions.
REPORT_FIELDS = ("title", "description", "detected_at", "suggested_severity")
# What each lifecycle action may carry; anything else in the body is ignored.
TRIAGE_FIELDS = ("severity", "classification", "classification_rationale", "owner_user_id", "category")
CONTAIN_FIELDS = ("containment_summary", "contained_at")
RESOLVE_FIELDS = ("root_cause", "resolution_summary", "resolved_at")


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.api.routes import _by_numeric
    from src.appstore import incidents as incident_api

    incident_id = _by_numeric("incident_id")

    def pick(request: Any, names: Tuple[str, ...]) -> Dict[str, Any]:
        return {key: request.body[key] for key in names if key in request.body}

    def listing(request: Any) -> Tuple[int, Any]:
        return 200, {
            "view": incident_api.view_for(request.actor),
            "incidents": incident_api.list_incidents(request.store, request.actor, request.actor.org_id),
        }

    def report(request: Any) -> Tuple[int, Any]:
        return 201, {"incident": incident_api.report_incident(
            request.store, request.actor, request.actor.org_id, pick(request, REPORT_FIELDS)
        )}

    def summary(request: Any) -> Tuple[int, Any]:
        return 200, {"summary": incident_api.summary(request.store, request.actor, request.actor.org_id)}

    def detail(request: Any) -> Tuple[int, Any]:
        return 200, {"incident": incident_api.get_incident(
            request.store, request.actor, request.actor.org_id, incident_id(request)
        )}

    def patch(request: Any) -> Tuple[int, Any]:
        return 200, {"incident": incident_api.update_incident(
            request.store, request.actor, request.actor.org_id, incident_id(request),
            pick(request, incident_api.EDITABLE_FIELDS),
        )}

    def step(operation: Any, fields: Tuple[str, ...]) -> Any:
        return lambda request: (200, {"incident": operation(
            request.store, request.actor, request.actor.org_id, incident_id(request), pick(request, fields)
        )})

    def close(request: Any) -> Tuple[int, Any]:
        return 200, {"incident": incident_api.close(
            request.store, request.actor, request.actor.org_id, incident_id(request)
        )}

    def add_update(request: Any) -> Tuple[int, Any]:
        return 201, {"incident": incident_api.add_update(
            request.store, request.actor, request.actor.org_id, incident_id(request), request.body.get("note")
        )}

    # The literal `summary` path is added before `{incident_id}` so it is never
    # read as an incident id.
    router.add("GET", "/api/v1/incidents", listing)
    router.add("POST", "/api/v1/incidents", report)
    router.add("GET", "/api/v1/incidents/summary", summary)
    router.add("GET", "/api/v1/incidents/{incident_id}", detail)
    router.add("PATCH", "/api/v1/incidents/{incident_id}", patch)
    router.add("POST", "/api/v1/incidents/{incident_id}/triage", step(incident_api.triage, TRIAGE_FIELDS))
    router.add("POST", "/api/v1/incidents/{incident_id}/contain", step(incident_api.contain, CONTAIN_FIELDS))
    router.add("POST", "/api/v1/incidents/{incident_id}/resolve", step(incident_api.resolve, RESOLVE_FIELDS))
    router.add("POST", "/api/v1/incidents/{incident_id}/close", close)
    router.add("POST", "/api/v1/incidents/{incident_id}/reopen", step(incident_api.reopen, ("reason",)))
    router.add("POST", "/api/v1/incidents/{incident_id}/updates", add_update)
