"""Cross-framework Common Controls API routes.

Handlers stay thin and delegate to `src.appstore.common_controls`.
Do not import `src.api.routes` at module top level; import helpers inside
`register(router)` so `src.api.route_permissions` can load this module cleanly.
"""

from typing import Any, Dict, List, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/common-controls"): "controls:read",
    ("POST", "/api/v1/common-controls"): "controls:write",
    ("POST", "/api/v1/common-controls/seed"): "controls:write",
    ("GET", "/api/v1/common-controls/{common_control_id}"): "controls:read",
    ("PATCH", "/api/v1/common-controls/{common_control_id}"): "controls:write",
    ("DELETE", "/api/v1/common-controls/{common_control_id}"): "controls:write",
    ("POST", "/api/v1/common-controls/{common_control_id}/links"): "controls:write",
    ("DELETE", "/api/v1/common-controls/{common_control_id}/links/{control_id}"): "controls:write",
}

HISTORY_RESOURCE: Dict[str, str] = {
    "common_control": "controls",
}

PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = ()
AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = ()


def register(router: Any) -> None:
    """Register all 8 Cross-Framework Common Controls routes on the router."""
    from src.api.routes import _string_list, build_monitoring_view
    from src.appstore import common_controls as cc_api
    from src.appstore.errors import ValidationError

    def _registered(request: Any) -> List[str]:
        return list(request.context.get("registered") or [])

    def list_common_controls(request: Any) -> Tuple[int, Any]:
        items = cc_api.list_common_controls(
            request.store,
            request.actor,
            request.actor.org_id,
            monitoring=build_monitoring_view(request),
            registered=_registered(request),
            domain=request.q("domain"),
            readiness=request.q("readiness"),
        )
        return 200, {
            "common_controls": items,
            "summary": cc_api.summarize_common_controls(items),
        }

    def create_common_control(request: Any) -> Tuple[int, Any]:
        payload: Dict[str, Any] = {
            "code": request.require("code"),
            "title": request.require("title"),
            "domain": request.require("domain"),
            "description": request.body.get("description", ""),
            "owner_user_id": request.body.get("owner_user_id"),
        }
        if "control_ids" in request.body and request.body["control_ids"] is not None:
            payload["control_ids"] = _string_list(request.body["control_ids"], "control_ids")
        record = cc_api.create_common_control(
            request.store,
            request.actor,
            request.actor.org_id,
            payload,
            monitoring=build_monitoring_view(request),
            registered=_registered(request),
        )
        return 201, {"common_control": record}

    def seed_common_controls(request: Any) -> Tuple[int, Any]:
        result = cc_api.seed_default_common_controls(
            request.store,
            request.actor,
            request.actor.org_id,
            monitoring=build_monitoring_view(request),
            registered=_registered(request),
        )
        return 200, result

    def get_common_control(request: Any) -> Tuple[int, Any]:
        record = cc_api.get_common_control(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("common_control_id"),
            monitoring=build_monitoring_view(request),
            registered=_registered(request),
        )
        return 200, {"common_control": record}

    def patch_common_control(request: Any) -> Tuple[int, Any]:
        allowed = ("code", "title", "domain", "description", "owner_user_id")
        patch = {key: request.body[key] for key in allowed if key in request.body}
        record = cc_api.update_common_control(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("common_control_id"),
            patch,
            monitoring=build_monitoring_view(request),
            registered=_registered(request),
        )
        return 200, {"common_control": record}

    def delete_common_control(request: Any) -> Tuple[int, Any]:
        result = cc_api.delete_common_control(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("common_control_id"),
        )
        return 200, result

    def link_control(request: Any) -> Tuple[int, Any]:
        cc_id = request.param("common_control_id")
        if "control_ids" in request.body and request.body["control_ids"] is not None:
            control_ids = _string_list(request.body["control_ids"], "control_ids")
            record = cc_api.link_controls(
                request.store,
                request.actor,
                request.actor.org_id,
                cc_id,
                control_ids,
                monitoring=build_monitoring_view(request),
                registered=_registered(request),
            )
            return 200, {"common_control": record}
        if "control_id" in request.body and request.body["control_id"] is not None:
            raw_cid = request.body["control_id"]
            if not isinstance(raw_cid, str) or not raw_cid.strip():
                raise ValidationError("'control_id' must be a non-empty string", detail={"field": "control_id"})
            record = cc_api.link_control(
                request.store,
                request.actor,
                request.actor.org_id,
                cc_id,
                raw_cid.strip(),
                monitoring=build_monitoring_view(request),
                registered=_registered(request),
            )
            return 200, {"common_control": record}
        raise ValidationError("Either 'control_id' or 'control_ids' is required", detail={"field": "control_id"})

    def unlink_control(request: Any) -> Tuple[int, Any]:
        record = cc_api.unlink_control(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("common_control_id"),
            request.param("control_id"),
            monitoring=build_monitoring_view(request),
            registered=_registered(request),
        )
        return 200, {"common_control": record}

    # Register static paths before parameterized paths.
    router.add("GET", "/api/v1/common-controls", list_common_controls)
    router.add("POST", "/api/v1/common-controls", create_common_control)
    router.add("POST", "/api/v1/common-controls/seed", seed_common_controls)
    router.add("GET", "/api/v1/common-controls/{common_control_id}", get_common_control)
    router.add("PATCH", "/api/v1/common-controls/{common_control_id}", patch_common_control)
    router.add("DELETE", "/api/v1/common-controls/{common_control_id}", delete_common_control)
    router.add("POST", "/api/v1/common-controls/{common_control_id}/links", link_control)
    router.add("DELETE", "/api/v1/common-controls/{common_control_id}/links/{control_id}", unlink_control)
