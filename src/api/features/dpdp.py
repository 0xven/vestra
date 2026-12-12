"""DPDP operations (India pack): notices, consent ledger, rights-request inbox.

Handlers stay thin and delegate to `src.appstore.dpdp`, which owns the frozen
versions, the HMAC reference, the status gates, and the overdue derivation.
The HMAC key is protected with the same server-side passphrase as connector
credentials, so the handlers that derive a reference resolve it from config.
"""

from typing import Any, Dict, Tuple, Union

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/privacy/notices"): "privacy_rights:read",
    ("POST", "/api/v1/privacy/notices"): "privacy_rights:manage",
    ("GET", "/api/v1/privacy/notices/{notice_id}"): "privacy_rights:read",
    ("POST", "/api/v1/privacy/notices/{notice_id}/versions"): "privacy_rights:manage",
    ("POST", "/api/v1/privacy/consent-events"): "privacy_rights:manage",
    ("GET", "/api/v1/privacy/consent/{principal_ref}"): "privacy_rights:read",
    ("GET", "/api/v1/privacy/settings"): "privacy_rights:read",
    ("PUT", "/api/v1/privacy/settings"): "privacy_rights:manage",
    ("GET", "/api/v1/privacy/rights-requests"): "privacy_rights:read",
    ("POST", "/api/v1/privacy/rights-requests"): "privacy_rights:manage",
    ("GET", "/api/v1/privacy/rights-requests/{request_id}"): "privacy_rights:read",
    ("PATCH", "/api/v1/privacy/rights-requests/{request_id}"): "privacy_rights:manage",
}

# Audit event entity_type to the register whose read permission guards its history.
HISTORY_RESOURCE: Dict[str, str] = {
    "privacy_notice": "privacy_rights", "consent_event": "privacy_rights",
    "rights_request": "privacy_rights", "privacy_settings": "privacy_rights",
}

NOTICE_FIELDS = ("title", "description")
VERSION_FIELDS = ("language_code", "body")
CONSENT_FIELDS = ("notice_id", "notice_version", "subject_id", "kind", "purpose", "consent_manager_id")
REQUEST_FIELDS = ("kind", "subject_id", "summary", "received_at")
PATCH_FIELDS = ("status", "proof_note", "rejection_reason", "owner_user_id", "summary")


def register(router: Any) -> None:
    """Adds this feature's routes. Every route must also be in ROUTE_PERMISSIONS."""
    from src.api.routes import _by_numeric
    from src.appstore import dpdp as api
    from src.appstore.errors import ValidationError
    from src.config import resolve_connector_passphrase

    notice_id = _by_numeric("notice_id")
    request_id = _by_numeric("request_id")

    def pick(request: Any, names: Tuple[str, ...]) -> Dict[str, Any]:
        return {key: request.body[key] for key in names if key in request.body}

    def passphrase(request: Any) -> str:
        return resolve_connector_passphrase(request.context.get("config", {}))

    def org(request: Any) -> str:
        return request.actor.org_id

    def overdue_filter(request: Any) -> Any:
        value = request.q("overdue")
        if value is None:
            return None
        if value.lower() in ("1", "true", "yes"):
            return True
        if value.lower() in ("0", "false", "no"):
            return False
        raise ValidationError("'overdue' must be true or false", detail={"field": "overdue"})

    router.add("GET", "/api/v1/privacy/notices", lambda request: (
        200, {"notices": api.list_notices(request.store, request.actor, org(request))}
    ))
    router.add("POST", "/api/v1/privacy/notices", lambda request: (
        201, {"notice": api.create_notice(request.store, request.actor, org(request), pick(request, NOTICE_FIELDS))}
    ))
    router.add("GET", "/api/v1/privacy/notices/{notice_id}", lambda request: (
        200, {"notice": api.get_notice(request.store, request.actor, org(request), notice_id(request))}
    ))
    router.add("POST", "/api/v1/privacy/notices/{notice_id}/versions", lambda request: (
        201, {"version": api.add_version(
            request.store, request.actor, org(request), notice_id(request), pick(request, VERSION_FIELDS)
        )}
    ))
    router.add("POST", "/api/v1/privacy/consent-events", lambda request: (
        201, api.record_consent(
            request.store, request.actor, org(request), pick(request, CONSENT_FIELDS), passphrase(request)
        )
    ))
    router.add("GET", "/api/v1/privacy/consent/{principal_ref}", lambda request: (
        200, {"consent": api.get_consent(
            request.store, request.actor, org(request), request.param("principal_ref")
        )}
    ))
    router.add("GET", "/api/v1/privacy/settings", lambda request: (
        200, {"settings": api.get_settings(request.store, request.actor, org(request))}
    ))
    router.add("PUT", "/api/v1/privacy/settings", lambda request: (
        200, {"settings": api.set_settings(
            request.store, request.actor, org(request), pick(request, ("rights_response_days",))
        )}
    ))
    router.add("GET", "/api/v1/privacy/rights-requests", lambda request: (
        200, api.list_requests(
            request.store, request.actor, org(request), status=request.q("status"), kind=request.q("kind"),
            overdue=overdue_filter(request),
        )
    ))
    router.add("POST", "/api/v1/privacy/rights-requests", lambda request: (
        201, {"request": api.create_request(
            request.store, request.actor, org(request), pick(request, REQUEST_FIELDS), passphrase(request)
        )}
    ))
    router.add("GET", "/api/v1/privacy/rights-requests/{request_id}", lambda request: (
        200, {"request": api.get_request(request.store, request.actor, org(request), request_id(request))}
    ))
    router.add("PATCH", "/api/v1/privacy/rights-requests/{request_id}", lambda request: (
        200, {"request": api.update_request(
            request.store, request.actor, org(request), request_id(request), pick(request, PATCH_FIELDS)
        )}
    ))
