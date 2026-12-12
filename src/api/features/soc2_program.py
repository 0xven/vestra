"""SOC 2 program: scope, report type, observation period, readiness by category, criteria, control matrix (C1).

See docs/design/specs/2026-10-24-soc2-platform.md.

    GET /api/v1/soc2/program               soc2:read   the row (or null) and the defaults the form shows
    PUT /api/v1/soc2/program               soc2:write  create or update; 'report_issued' also needs soc2:approve
    GET /api/v1/soc2/readiness             soc2:read   derived readiness by category, in-scope overall, observation
    GET /api/v1/soc2/criteria              soc2:read   the catalog's criteria joined to this org's control rows
    GET /api/v1/soc2/control-matrix        soc2:read   ?format=csv|json, one row per in-scope criterion, as a download
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/soc2/program"): "soc2:read",
    ("PUT", "/api/v1/soc2/program"): "soc2:write",
    ("GET", "/api/v1/soc2/readiness"): "soc2:read",
    ("GET", "/api/v1/soc2/criteria"): "soc2:read",
    ("GET", "/api/v1/soc2/control-matrix"): "soc2:read",
}

# Audit event entity_type to the register whose read permission guards its history.
HISTORY_RESOURCE: Dict[str, str] = {"soc2_program": "soc2"}


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.api.router import FileResponse, Request
    from src.api.routes import build_monitoring_view
    from src.appstore import soc2_program as soc2_api
    from src.appstore.errors import ValidationError

    def registered(request: Request) -> Any:
        return list(request.context.get("registered") or [])

    def evidence_view(request: Request) -> Tuple[Any, Any]:
        """The same evidence view the Controls routes pass, so readiness here is the
        readiness the Controls page shows."""
        return build_monitoring_view(request), registered(request)

    def get_program(request: Request) -> Tuple[int, Any]:
        return 200, soc2_api.get_program(request.store, request.actor, request.actor.org_id)

    def put_program(request: Request) -> Tuple[int, Any]:
        payload = {key: request.body[key] for key in soc2_api.EDITABLE_FIELDS if key in request.body}
        return 200, soc2_api.upsert_program(request.store, request.actor, request.actor.org_id, payload)

    def get_readiness(request: Request) -> Tuple[int, Any]:
        monitoring, modules = evidence_view(request)
        return 200, soc2_api.readiness(request.store, request.actor, request.actor.org_id, monitoring, modules)

    def get_criteria(request: Request) -> Tuple[int, Any]:
        monitoring, modules = evidence_view(request)
        return 200, soc2_api.criteria(request.store, request.actor, request.actor.org_id, monitoring, modules)

    def get_control_matrix(request: Request) -> Tuple[int, Any]:
        fmt = str(request.q("format", "csv") or "csv").lower()
        if fmt not in ("csv", "json"):
            raise ValidationError("Format must be csv or json", detail={"field": "format"})
        monitoring, modules = evidence_view(request)
        matrix = soc2_api.control_matrix(request.store, request.actor, request.actor.org_id, monitoring, modules)
        body, content_type, filename = soc2_api.matrix_file(matrix, fmt)
        return 200, FileResponse(body, content_type, filename)

    router.add("GET", "/api/v1/soc2/program", get_program)
    router.add("PUT", "/api/v1/soc2/program", put_program)
    router.add("GET", "/api/v1/soc2/readiness", get_readiness)
    router.add("GET", "/api/v1/soc2/criteria", get_criteria)
    router.add("GET", "/api/v1/soc2/control-matrix", get_control_matrix)
