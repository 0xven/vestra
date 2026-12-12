"""Audit PBC seeding, scoped auditor file downloads, and audit package ZIP export.

Exposes three audit endpoints under `/api/v1/audits/{audit_id}`:

- `GET  /api/v1/audits/{audit_id}/export`: deterministic ZIP package download
- `GET  /api/v1/audits/{audit_id}/requests/{request_id}/files/{file_id}`:
  scoped file download for documents linked to an audit request
- `POST /api/v1/audits/{audit_id}/seed-requests`: idempotently seed PBC
  information requests for all applicable controls in the audit's framework
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/audits/{audit_id}/export"): ("audits:read", "audits:review_assigned"),
    ("GET", "/api/v1/audits/{audit_id}/requests/{request_id}/files/{file_id}"): ("audits:read", "audits:review_assigned"),
    ("POST", "/api/v1/audits/{audit_id}/seed-requests"): "audits:write",
}

HISTORY_RESOURCE: Dict[str, str] = {}
PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = ()
AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = ()


def register(router: Any) -> None:
    """Adds audit package and scoped auditor file download routes."""
    from src.api.router import FileResponse
    from src.api.routes import _file_store, _numeric, build_monitoring_view
    from src.appstore import audit_package as package_api
    from src.appstore import document_files as document_files_api

    def resolve_file_store(request: Any) -> Any:
        injected = request.context.get("file_store")
        if injected is not None:
            return injected
        return _file_store(request)

    def export_package(request: Any) -> Tuple[int, Any]:
        registered = request.context.get("registered")
        filename, zip_bytes = package_api.build_audit_package_zip(
            request.store,
            resolve_file_store(request),
            request.actor,
            request.actor.org_id,
            request.param("audit_id"),
            monitoring=build_monitoring_view(request),
            registered=list(registered) if registered is not None else None,
        )
        return 200, FileResponse(zip_bytes, "application/zip", filename)

    def download_request_file(request: Any) -> Tuple[int, Any]:
        meta, data = document_files_api.download_for_audit_request(
            request.store,
            resolve_file_store(request),
            request.actor,
            request.actor.org_id,
            request.param("audit_id"),
            _numeric(request, "request_id"),
            _numeric(request, "file_id"),
        )
        return 200, FileResponse(data, meta["content_type"], meta["filename"])

    def seed_requests(request: Any) -> Tuple[int, Any]:
        result = package_api.seed_pbc_requests(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("audit_id"),
        )
        return 200, result

    router.add("GET", "/api/v1/audits/{audit_id}/export", export_package)
    router.add("GET", "/api/v1/audits/{audit_id}/requests/{request_id}/files/{file_id}", download_request_file)
    router.add("POST", "/api/v1/audits/{audit_id}/seed-requests", seed_requests)
