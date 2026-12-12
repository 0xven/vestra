"""Buyer Trust Center access requests, clickwrap NDA, and expiring share token routes.

Handlers stay thin and delegate to `src.appstore.trust_access`. Public endpoints
rely on uniform 404 handling for unknown or unpublished Trust Center slugs and
never expose internal org IDs or stored token digests.
"""

from typing import Any, Dict, Tuple, Union

PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = (
    ("GET", "/api/v1/public/trust/{slug}/nda"),
    ("POST", "/api/v1/public/trust/{slug}/requests"),
    ("GET", "/api/v1/public/trust/{slug}/share/{token}"),
    ("GET", "/api/v1/public/trust/{slug}/share/{token}/files/{file_id}"),
)

AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = ()

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/trust-center/nda"): "trust_center:read",
    ("PUT", "/api/v1/trust-center/nda"): "trust_center:write",
    ("GET", "/api/v1/trust-center/access-requests"): "trust_center:read",
    ("POST", "/api/v1/trust-center/access-requests/{request_id}/approve"): "trust_center:write",
    ("POST", "/api/v1/trust-center/access-requests/{request_id}/deny"): "trust_center:write",
    ("POST", "/api/v1/trust-center/access-requests/{request_id}/revoke"): "trust_center:write",
}

HISTORY_RESOURCE: Dict[str, str] = {
    "trust_access_request": "trust_center",
    "trust_center_nda": "trust_center",
}


def register(router: Any) -> None:
    """Adds buyer Trust Center NDA, access request, and share token routes."""
    from src.api.routes import _boolean, _download, _file_store, _integer, _numeric, _string_list
    from src.appstore import trust_access as api
    from src.appstore.errors import ValidationError

    def note_field(request: Any) -> str:
        value = request.body.get("note", "")
        if not isinstance(value, str):
            raise ValidationError("'note' must be text", detail={"field": "note"})
        return value

    # ---------------------------------------------------------------- public buyer routes

    def get_public_nda(request: Any) -> Tuple[int, Any]:
        return 200, {"nda": api.public_nda(request.store, request.param("slug"))}

    def submit_request(request: Any) -> Tuple[int, Any]:
        reason = request.body.get("reason", "")
        if not isinstance(reason, str):
            raise ValidationError("'reason' must be text", detail={"field": "reason"})
        result = api.submit_public_request(
            request.store,
            request.param("slug"),
            requester_name=request.require("requester_name"),
            requester_email=request.require("requester_email"),
            company=request.require("company"),
            reason=reason,
            requested_document_ids=_string_list(
                request.body.get("requested_document_ids", []), "requested_document_ids"
            ),
            nda_accepted=_boolean(request.body.get("nda_accepted", False), "nda_accepted"),
        )
        return 201, result

    def redeem_share(request: Any) -> Tuple[int, Any]:
        return 200, api.redeem_share_token(request.store, request.param("slug"), request.param("token"))

    def download_share_file(request: Any) -> Tuple[int, Any]:
        record, data = api.download_shared_file(
            request.store,
            _file_store(request),
            request.param("slug"),
            request.param("token"),
            _numeric(request, "file_id"),
        )
        return _download(record, data)

    router.add("GET", "/api/v1/public/trust/{slug}/nda", get_public_nda, public=True)
    router.add("POST", "/api/v1/public/trust/{slug}/requests", submit_request, public=True)
    router.add("GET", "/api/v1/public/trust/{slug}/share/{token}", redeem_share, public=True)
    router.add(
        "GET",
        "/api/v1/public/trust/{slug}/share/{token}/files/{file_id}",
        download_share_file,
        public=True,
    )

    # ---------------------------------------------------------------- admin / operator routes

    def get_nda(request: Any) -> Tuple[int, Any]:
        return 200, {"nda": api.get_nda(request.store, request.actor.org_id)}

    def put_nda(request: Any) -> Tuple[int, Any]:
        nda = api.upsert_nda(
            request.store,
            request.actor,
            request.actor.org_id,
            request.require("title"),
            request.require("body"),
            _boolean(request.body.get("require_nda", True), "require_nda"),
        )
        return 200, {"nda": nda}

    def list_requests(request: Any) -> Tuple[int, Any]:
        return 200, {
            "requests": api.list_access_requests(
                request.store, request.actor, request.actor.org_id, status=request.q("status")
            )
        }

    def approve_request(request: Any) -> Tuple[int, Any]:
        expires_days = _integer(request.body.get("expires_days", api.DEFAULT_EXPIRES_DAYS), "expires_days")
        kwargs: Dict[str, Any] = {"expires_days": expires_days, "note": note_field(request)}
        if "max_downloads" in request.body:
            kwargs["max_downloads"] = _integer(request.body["max_downloads"], "max_downloads")
        return 200, api.approve_access_request(
            request.store, request.actor, request.actor.org_id, request.param("request_id"), **kwargs
        )

    def deny_request(request: Any) -> Tuple[int, Any]:
        return 200, {
            "request": api.deny_access_request(
                request.store, request.actor, request.actor.org_id, request.param("request_id"),
                note=note_field(request),
            )
        }

    def revoke_request(request: Any) -> Tuple[int, Any]:
        return 200, {
            "request": api.revoke_access_request(
                request.store, request.actor, request.actor.org_id, request.param("request_id"),
                note=note_field(request),
            )
        }

    router.add("GET", "/api/v1/trust-center/nda", get_nda)
    router.add("PUT", "/api/v1/trust-center/nda", put_nda)
    router.add("GET", "/api/v1/trust-center/access-requests", list_requests)
    router.add("POST", "/api/v1/trust-center/access-requests/{request_id}/approve", approve_request)
    router.add("POST", "/api/v1/trust-center/access-requests/{request_id}/deny", deny_request)
    router.add("POST", "/api/v1/trust-center/access-requests/{request_id}/revoke", revoke_request)
