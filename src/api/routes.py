"""Route table for application records.

Handlers stay thin: they validate shape, delegate to the domain module, and
return a status with a payload. Every lifecycle rule lives in
`src.appstore.policies`, so the API cannot accidentally permit something the
domain forbids.
"""

from typing import Any, Callable, Dict, List, Optional, Tuple

from src.api.route_permissions import AUTHENTICATED, PUBLIC, ROUTE_PERMISSIONS
from src.appstore import auth as auth_api
from src.appstore import file_store as file_store_api
from src.appstore import policies as policy_api
from src.appstore import seed as seeder
from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.api.router import MAX_UPLOAD_BODY_BYTES, FileResponse, Handler, Request, Router


def _string_list(value: Any, field: str) -> List[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValidationError("'%s' must be a list of strings" % field, detail={"field": field})
    return value


def _numeric(request: Request, name: str) -> int:
    raw = request.param(name)
    if not raw.isdigit():
        raise ValidationError("%s must be numeric" % name)
    return int(raw)


def _integer(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("'%s' must be a whole number" % field, detail={"field": field})
    return value


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError("'%s' must be true or false" % field, detail={"field": field})
    return value


def _action(key: str, operation: Callable[..., Any], identity: Callable[[Request], Any]) -> Handler:
    """A POST that runs one domain action on one record and returns the record.

    Four registers had their own copy of a `lambda operation: lambda request:`
    closure to bind the loop variable. Passing the operation as an argument binds
    it once, here, and every register reads the same way.
    """
    return lambda request: (
        200, {key: operation(request.store, request.actor, request.actor.org_id, identity(request))}
    )


def _by_param(name: str) -> Callable[[Request], str]:
    return lambda request: request.param(name)


def _by_numeric(name: str) -> Callable[[Request], int]:
    return lambda request: _numeric(request, name)


def _file_store(request: Request) -> Any:
    """`storage.files_dir` from the server's config; never from the request."""
    return file_store_api.from_config(request.context.get("config") or {})


def _upload_fields(request: Request, *extra: str) -> Dict[str, Any]:
    """The API takes JSON only, so a file arrives base64-encoded in
    `data_base64`, beside its display `filename` and `content_type`. Upload
    routes are the only ones with a raised body limit (`MAX_UPLOAD_BODY_BYTES`)."""
    return {key: request.body.get(key) for key in ("filename", "content_type", "data_base64") + extra}


def _download(record: Dict[str, Any], data: bytes) -> Tuple[int, Any]:
    """A verified stored file as an attachment, under its stored type and name."""
    return 200, FileResponse(data, record["content_type"], record["filename"])


# Audit event entity_type to the register whose read permission guards its history.
_HISTORY_RESOURCE = {
    "policy": "policies", "policy_assignment": "policies", "control": "controls", "framework": "frameworks",
    "document": "documents", "audit": "audits", "information_request": "requests",
    "vulnerability": "vulnerabilities", "vendor": "vendors", "vendor_finding": "vendors", "risk": "risks",
    "answer": "answers", "questionnaire": "questionnaires", "questionnaire_item": "questionnaires",
    "trust_center": "trust_center", "ai_system": "ai_systems", "milestone": "roadmap", "asset": "assets",
    "processing_activity": "privacy", "custom_test": "custom_tests", "security_task": "tasks",
    "person": "people", "access_request": "access", "evidence_snapshot": "evidence", "check_run": "evidence",
}


def _merge_feature_history() -> None:
    from src.api.features import FEATURES

    for feature in FEATURES:
        overlap = set(feature.HISTORY_RESOURCE) & set(_HISTORY_RESOURCE)
        if overlap:
            raise RuntimeError("History entity types declared twice: %s" % sorted(overlap))
        _HISTORY_RESOURCE.update(feature.HISTORY_RESOURCE)


_merge_feature_history()


def build_router() -> Router:
    router = Router(
        strict=True,
        permissions=ROUTE_PERMISSIONS,
        public_routes=PUBLIC,
        authenticated_routes=AUTHENTICATED,
    )

    # ---------------------------------------------------------------- identity

    def list_users(request: Request) -> Tuple[int, Any]:
        return 200, {"users": request.store.users(org_id=request.actor.org_id, active_only=request.flag("active"))}

    def session(request: Request) -> Tuple[int, Any]:
        from src.appstore import roles as roles_api

        actor = request.actor
        role_name = roles_api.system_role_name(actor.role)
        if role_name is None:  # only a custom role costs a read
            with request.store.read(org_id=actor.org_id) as connection:
                role_name = roles_api.role_name(connection, actor.org_id, actor.role)
        return 200, {
            "actor": {
                "user_id": actor.user_id,
                "name": actor.name,
                "role": actor.role,
                "role_name": role_name,
                "permissions": sorted(actor.permissions),
            },
            "users": request.store.users(org_id=actor.org_id, active_only=True),
            "authentication": "session",
            "notice": "",
        }

    def sso_providers(request: Request) -> Tuple[int, Any]:
        return 200, {"providers": auth_api.sso_providers(request.context.get("config", {}))}

    def sso_start(request: Request) -> Tuple[int, Any]:
        # Only a same-site path survives; anything else (an absolute URL, "//host",
        # control characters) becomes "/", so it can never become an open redirect.
        redirect_after = auth_api.safe_redirect_path(request.q("redirect_after", "/") or "/")
        url = auth_api.start_sso_login(
            request.store, request.context.get("config", {}), request.param("provider_id"), redirect_after
        )
        return 200, {"redirect_url": url}

    router.add("GET", "/api/v1/users", list_users)
    router.add("GET", "/api/v1/session", session)
    router.add("GET", "/api/v1/auth/sso/providers", sso_providers)
    router.add("GET", "/api/v1/auth/sso/{provider_id}/start", sso_start)

    # ---------------------------------------------------------------- policies

    def list_policies(request: Request) -> Tuple[int, Any]:
        records = policy_api.list_policies(
            request.store, request.actor.org_id, include_archived=request.flag("archived")
        )
        return 200, {"policies": records, "sample_counts": request.store.sample_counts(org_id=request.actor.org_id)}

    def create_policy(request: Request) -> Tuple[int, Any]:
        payload: Dict[str, Any] = {
            "title": request.require("title"),
            "body": request.body.get("body", ""),
            "summary": request.body.get("summary", ""),
            "owner_user_id": request.body.get("owner_user_id") or request.actor.user_id,
            "review_cadence_months": request.body.get("review_cadence_months", 12),
            "controls": _string_list(request.body.get("controls", []), "controls"),
        }
        return 201, {"policy": policy_api.create_policy(request.store, request.actor, request.actor.org_id, payload)}

    def get_policy(request: Request) -> Tuple[int, Any]:
        return 200, {"policy": policy_api.get_policy(request.store, request.actor.org_id, request.param("policy_id"))}

    def patch_policy(request: Request) -> Tuple[int, Any]:
        allowed = ("title", "summary", "owner_user_id", "review_cadence_months")
        patch = {key: request.body[key] for key in allowed if key in request.body}
        return 200, {"policy": policy_api.update_policy(
            request.store, request.actor, request.actor.org_id, request.param("policy_id"), patch
        )}

    def delete_policy(request: Request) -> Tuple[int, Any]:
        return 200, policy_api.delete_policy(request.store, request.actor, request.actor.org_id, request.param("policy_id"))

    def create_version(request: Request) -> Tuple[int, Any]:
        body = request.body.get("body")
        if not isinstance(body, str):
            raise ValidationError("'body' must be a string", detail={"field": "body"})
        record = policy_api.create_version(
            request.store, request.actor, request.actor.org_id, request.param("policy_id"), body,
            str(request.body.get("change_note", "")),
        )
        return 201, {"policy": record}

    def list_versions(request: Request) -> Tuple[int, Any]:
        return 200, {"versions": policy_api.versions(request.store, request.actor.org_id, request.param("policy_id"))}

    def _transition(action):
        return _action("policy", action, _by_param("policy_id"))

    def list_assignments(request: Request) -> Tuple[int, Any]:
        return 200, {"assignments": policy_api.assignments(request.store, request.actor.org_id, request.param("policy_id"))}

    def create_assignments(request: Request) -> Tuple[int, Any]:
        user_ids = _string_list(request.require("user_ids"), "user_ids")
        rows = policy_api.assign(request.store, request.actor, request.actor.org_id, request.param("policy_id"), user_ids)
        return 201, {
            "assignments": rows,
            "policy": policy_api.get_policy(request.store, request.actor.org_id, request.param("policy_id")),
        }

    def acknowledge(request: Request) -> Tuple[int, Any]:
        raw = request.param("assignment_id")
        if not raw.isdigit():
            raise ValidationError("Assignment id must be numeric")
        return 200, {"policy": policy_api.acknowledge(request.store, request.actor, request.actor.org_id, int(raw))}

    def policy_audit(request: Request) -> Tuple[int, Any]:
        return 200, {"events": request.store.audit_events(
            org_id=request.actor.org_id, entity_type="policy", entity_id=request.param("policy_id"), limit=100
        )}

    router.add("GET", "/api/v1/policies", list_policies)
    router.add("POST", "/api/v1/policies", create_policy)
    router.add("GET", "/api/v1/policies/{policy_id}", get_policy)
    router.add("PATCH", "/api/v1/policies/{policy_id}", patch_policy)
    router.add("DELETE", "/api/v1/policies/{policy_id}", delete_policy)
    router.add("GET", "/api/v1/policies/{policy_id}/versions", list_versions)
    router.add("POST", "/api/v1/policies/{policy_id}/versions", create_version)
    router.add("POST", "/api/v1/policies/{policy_id}/submit", _transition(policy_api.submit))
    router.add("POST", "/api/v1/policies/{policy_id}/approve", _transition(policy_api.approve))
    router.add("POST", "/api/v1/policies/{policy_id}/publish", _transition(policy_api.publish))
    router.add("POST", "/api/v1/policies/{policy_id}/archive", _transition(policy_api.archive))
    router.add("POST", "/api/v1/policies/{policy_id}/restore", _transition(policy_api.restore))
    router.add("GET", "/api/v1/policies/{policy_id}/assignments", list_assignments)
    router.add("POST", "/api/v1/policies/{policy_id}/assignments", create_assignments)
    router.add("GET", "/api/v1/policies/{policy_id}/audit", policy_audit)
    router.add("POST", "/api/v1/policy-assignments/{assignment_id}/acknowledge", acknowledge)

    # ------------------------------------------------------------------- audit

    def audit_events(request: Request) -> Tuple[int, Any]:
        # A record's history is readable by whoever may read the record itself.
        # An entity type not listed here is refused unless the caller reads the
        # whole audit log.
        resource = _HISTORY_RESOURCE.get(request.q("entity_type") or "")
        if resource is None:
            request.actor.require("audit_log:read")
        else:
            request.actor.require_any("%s:read" % resource, "audit_log:read")
        return 200, {
            "events": request.store.audit_events(
                org_id=request.actor.org_id, entity_type=request.q("entity_type"),
                entity_id=request.q("entity_id"), limit=int(request.q("limit", "50") or 50),
            )
        }

    router.add("GET", "/api/v1/audit-events", audit_events)

    # ----------------------------------------------------------- notifications

    def notifications(request: Request) -> Tuple[int, Any]:
        # Any signed-in user; each source checks its own read permission inside.
        from src.appstore import notifications as notification_api

        items = notification_api.for_actor(request.store, request.actor, request.actor.org_id)
        return 200, {"items": items, "counts": notification_api.counts(items)}

    router.add("GET", "/api/v1/notifications", notifications)

    # ---------------------------------------------------------------- calendar

    def calendar(request: Request) -> Tuple[int, Any]:
        # Any signed-in user; each source checks its own read permission inside.
        from src.appstore import calendar as calendar_api

        start, end = calendar_api.parse_range(request.q("from"), request.q("to"))
        return 200, calendar_api.events(request.store, request.actor, request.actor.org_id, start, end)

    def calendar_ics(request: Request) -> Tuple[int, Any]:
        """The same events as an all-day iCalendar download. It needs the
        session cookie, so it is a one-time file, not a subscription feed."""
        from src.appstore import calendar as calendar_api

        start, end = calendar_api.parse_range(request.q("from"), request.q("to"))
        found = calendar_api.events(request.store, request.actor, request.actor.org_id, start, end)
        return 200, FileResponse(
            calendar_api.to_ics(found["events"], request.actor.org_id or ""),
            "text/calendar; charset=utf-8", calendar_api.ics_filename(start, end),
        )

    router.add("GET", "/api/v1/calendar", calendar)
    router.add("GET", "/api/v1/calendar.ics", calendar_ics)

    # -------------------------------------------------------------- sample data

    def purge_samples(request: Request) -> Tuple[int, Any]:
        return 200, seeder.purge_samples(request.store, org_id=request.actor.org_id)

    router.add("POST", "/api/v1/sample-data/purge", purge_samples)

    register_compliance_routes(router)
    register_people_routes(router)
    register_risk_routes(router)
    register_trust_routes(router)
    register_admin_routes(router)
    register_role_routes(router)
    register_program_routes(router)
    from src.api.features import FEATURES
    for feature in FEATURES:
        feature.register(router)
    return router


# ---------------------------------------------------------------------------
# Administration: user management, organization profile, SSO visibility.
# ---------------------------------------------------------------------------

def register_role_routes(router: Router) -> None:
    from src.appstore import roles as roles_api

    def role_key(request: Request) -> str:
        return request.param("role_key")

    router.add("GET", "/api/v1/permissions", lambda request: (200, {"resources": roles_api.permission_catalog()}))
    router.add("GET", "/api/v1/roles", lambda request: (
        200, {"roles": roles_api.list_roles(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/roles", lambda request: (
        201, {"role": roles_api.create_role(request.store, request.actor, request.actor.org_id, request.body)}
    ))
    router.add("PATCH", "/api/v1/roles/{role_key}", lambda request: (
        200, {"role": roles_api.update_role(request.store, request.actor, request.actor.org_id, role_key(request), request.body)}
    ))
    router.add("DELETE", "/api/v1/roles/{role_key}", lambda request: (
        200, roles_api.delete_role(request.store, request.actor, request.actor.org_id, role_key(request))
    ))
    router.add("POST", "/api/v1/roles/{role_key}/duplicate", lambda request: (
        201, {"role": roles_api.duplicate_role(request.store, request.actor, request.actor.org_id, role_key(request), request.body)}
    ))


def register_admin_routes(router: Router) -> None:
    from src.appstore import admin as admin_api
    from src.appstore import connectors as connectors_api
    from src.config import resolve_connector_passphrase

    def create_user(request: Request) -> Tuple[int, Any]:
        payload = {
            "name": request.require("name"),
            "email": request.require("email"),
            "role": request.body.get("role", "employee"),
            "title": request.body.get("title", ""),
        }
        return 201, {"user": admin_api.create_user(request.store, request.actor, request.actor.org_id, payload)}

    def update_user(request: Request) -> Tuple[int, Any]:
        allowed = ("name", "title", "role", "active")
        patch = {key: request.body[key] for key in allowed if key in request.body}
        return 200, {"user": admin_api.update_user(
            request.store, request.actor, request.actor.org_id, request.param("user_id"), patch
        )}

    def set_password(request: Request) -> Tuple[int, Any]:
        return 200, {"user": admin_api.set_password(
            request.store, request.actor, request.actor.org_id, request.param("user_id"), str(request.require("password"))
        )}

    router.add("POST", "/api/v1/admin/users", create_user)
    router.add("PATCH", "/api/v1/admin/users/{user_id}", update_user)
    router.add("POST", "/api/v1/admin/users/{user_id}/password", set_password)

    router.add("GET", "/api/v1/admin/org-settings", lambda request: (
        200, {"org_settings": admin_api.get_org_settings(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("PATCH", "/api/v1/admin/org-settings", lambda request: (
        200, {"org_settings": admin_api.update_org_settings(request.store, request.actor, request.actor.org_id, request.body)}
    ))
    router.add("GET", "/api/v1/admin/sso-providers", lambda request: (
        200, {"providers": admin_api.list_sso_providers(
            request.store, request.actor, request.actor.org_id, request.context.get("config", {}))}
    ))

    def get_connectors(request: Request) -> Tuple[int, Any]:
        passphrase = resolve_connector_passphrase(request.context.get("config", {}))
        return 200, {"connectors": connectors_api.get_status(request.store, request.actor, request.actor.org_id, passphrase)}

    def put_connector(request: Request) -> Tuple[int, Any]:
        passphrase = resolve_connector_passphrase(request.context.get("config", {}))
        secret = request.body.get("secret")
        return 200, {"connector": connectors_api.set_credentials(
            request.store, request.actor, request.actor.org_id, request.param("provider_id"),
            dict(request.body.get("config", {})), passphrase, secret=secret,
        )}

    def delete_connector(request: Request) -> Tuple[int, Any]:
        connectors_api.clear_credentials(request.store, request.actor, request.actor.org_id, request.param("provider_id"))
        return 204, None

    router.add("GET", "/api/v1/admin/connectors", get_connectors)
    router.add("PUT", "/api/v1/admin/connectors/{provider_id}", put_connector)
    router.add("DELETE", "/api/v1/admin/connectors/{provider_id}", delete_connector)


# ---------------------------------------------------------------------------
# Compliance core: frameworks, controls, documents, audits.
#
# Controls need the evidence view, which lives in the other database. The API
# layer composes it so `src.appstore` never imports the evidence store.
# ---------------------------------------------------------------------------

def build_monitoring_view(request: Request) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Latest real evidence per control and check module for the requesting org.

    `{control code: {check module: record}}`, from `evidence.monitoring_view`.
    """
    from src.appstore import evidence

    return evidence.monitoring_view(request.store, request.actor.org_id)


def register_compliance_routes(router: Router) -> None:
    from src.appstore import audits as audit_api
    from src.appstore import controls as control_api
    from src.appstore import document_files as document_files_api
    from src.appstore import documents as document_api

    def registered(request: Request) -> List[str]:
        return list(request.context.get("registered") or [])

    # ------------------------------------------------------------- frameworks

    def list_frameworks(request: Request) -> Tuple[int, Any]:
        return 200, {"frameworks": control_api.framework_summary(
            request.store, request.actor, request.actor.org_id, build_monitoring_view(request), registered(request)
        )}

    def patch_framework(request: Request) -> Tuple[int, Any]:
        allowed = ("status", "scope_note", "owner_user_id", "description")
        patch = {key: request.body[key] for key in allowed if key in request.body}
        return 200, {"framework": control_api.update_framework(
            request.store, request.actor, request.actor.org_id, request.param("framework_id"), patch,
            build_monitoring_view(request), registered(request),
        )}

    router.add("GET", "/api/v1/frameworks", list_frameworks)
    router.add("PATCH", "/api/v1/frameworks/{framework_id}", patch_framework)

    def get_readiness_history(request: Request) -> Tuple[int, Any]:
        """Recorded daily readiness for one framework. Reads only.

        Gated like `GET /api/v1/frameworks` (`frameworks:read`), because it is
        the same figure over time; `/api/dashboard` is `evidence:read`, which
        an employee holds and which never included framework readiness.
        """
        from src.appstore import readiness_history

        framework = str(request.q("framework") or "").strip()
        if not framework or len(framework) > 200:
            raise ValidationError("A framework id is required", detail={"field": "framework"})
        raw_days = str(request.q("days", "30") or "30").strip()
        if not raw_days.isdigit() or not 1 <= int(raw_days) <= readiness_history.MAX_DAYS:
            raise ValidationError(
                "days must be a whole number from 1 to %d" % readiness_history.MAX_DAYS, detail={"field": "days"},
            )
        days = int(raw_days)
        rows = readiness_history.history(request.store, request.actor.org_id, framework, days)
        return 200, {
            "framework_id": readiness_history.framework_key(framework),
            "days": days,
            "history": [
                {key: row[key] for key in ("date", "percent", "passing", "total", "trigger")} for row in rows
            ],
        }

    router.add("GET", "/api/v1/readiness-history", get_readiness_history)

    # --------------------------------------------------------------- controls

    def list_controls(request: Request) -> Tuple[int, Any]:
        return 200, {"controls": control_api.list_controls(
            request.store, request.actor, request.actor.org_id, request.q("framework_id"),
            build_monitoring_view(request), registered(request),
        )}

    def get_control(request: Request) -> Tuple[int, Any]:
        return 200, {"control": control_api.get_control(
            request.store, request.actor, request.actor.org_id, request.param("control_id"),
            build_monitoring_view(request), registered(request),
        )}

    #  Every control mutation receives the same evidence view the reads use. The
    #  implemented gate and the demotion on unlink both need it to tell a passing
    #  registered check from a module the catalog merely declares.
    def patch_control(request: Request) -> Tuple[int, Any]:
        allowed = ("owner_user_id", "implementation_status", "notes", "exception_note", "title", "description")
        patch = {key: request.body[key] for key in allowed if key in request.body}
        return 200, {"control": control_api.update_control(
            request.store, request.actor, request.actor.org_id, request.param("control_id"), patch,
            build_monitoring_view(request), registered(request),
        )}

    def link_document(request: Request) -> Tuple[int, Any]:
        return 201, {"control": control_api.link_document(
            request.store, request.actor, request.actor.org_id, request.param("control_id"),
            str(request.require("document_id")),
            build_monitoring_view(request), registered(request),
        )}

    def unlink_document(request: Request) -> Tuple[int, Any]:
        return 200, {"control": control_api.unlink_document(
            request.store, request.actor, request.actor.org_id, request.param("control_id"), request.param("document_id"),
            build_monitoring_view(request), registered(request),
        )}

    def link_policy(request: Request) -> Tuple[int, Any]:
        return 201, {"control": control_api.link_policy(
            request.store, request.actor, request.actor.org_id, request.param("control_id"),
            str(request.require("policy_id")),
            build_monitoring_view(request), registered(request),
        )}

    def unlink_policy(request: Request) -> Tuple[int, Any]:
        return 200, {"control": control_api.unlink_policy(
            request.store, request.actor, request.actor.org_id, request.param("control_id"), request.param("policy_id"),
            build_monitoring_view(request), registered(request),
        )}

    router.add("GET", "/api/v1/controls", list_controls)
    router.add("GET", "/api/v1/controls/{control_id}", get_control)
    router.add("PATCH", "/api/v1/controls/{control_id}", patch_control)
    router.add("POST", "/api/v1/controls/{control_id}/documents", link_document)
    router.add("DELETE", "/api/v1/controls/{control_id}/documents/{document_id}", unlink_document)
    router.add("POST", "/api/v1/controls/{control_id}/policies", link_policy)
    router.add("DELETE", "/api/v1/controls/{control_id}/policies/{policy_id}", unlink_policy)

    # -------------------------------------------------------------- documents

    def list_documents(request: Request) -> Tuple[int, Any]:
        return 200, {"documents": document_api.list_documents(
            request.store, request.actor, request.actor.org_id, include_archived=request.flag("archived")
        )}

    def create_document(request: Request) -> Tuple[int, Any]:
        payload = {
            "title": request.require("title"),
            "category": request.body.get("category", "Evidence"),
            "description": request.body.get("description", ""),
            "content": request.body.get("content", ""),
            "source_name": request.body.get("source_name", ""),
            "external_url": request.body.get("external_url", ""),
            "owner_user_id": request.body.get("owner_user_id") or request.actor.user_id,
            "review_cadence_months": request.body.get("review_cadence_months", 12),
        }
        return 201, {"document": document_api.create_document(request.store, request.actor, request.actor.org_id, payload)}

    def get_document(request: Request) -> Tuple[int, Any]:
        return 200, {"document": document_api.get_document(
            request.store, request.actor, request.actor.org_id, request.param("document_id")
        )}

    def patch_document(request: Request) -> Tuple[int, Any]:
        allowed = ("title", "category", "description", "owner_user_id", "content", "source_name",
                   "external_url", "review_cadence_months")
        patch = {key: request.body[key] for key in allowed if key in request.body}
        return 200, {"document": document_api.update_document(
            request.store, request.actor, request.actor.org_id, request.param("document_id"), patch
        )}

    def delete_document(request: Request) -> Tuple[int, Any]:
        return 200, document_api.delete_document(
            request.store, request.actor, request.actor.org_id, request.param("document_id")
        )

    router.add("GET", "/api/v1/documents", list_documents)
    router.add("POST", "/api/v1/documents", create_document)
    router.add("GET", "/api/v1/documents/{document_id}", get_document)
    router.add("PATCH", "/api/v1/documents/{document_id}", patch_document)
    router.add("DELETE", "/api/v1/documents/{document_id}", delete_document)
    router.add("POST", "/api/v1/documents/{document_id}/activate", lambda request: (
        200, {"document": document_api.activate(
            request.store, request.actor, request.actor.org_id, request.param("document_id"), request.body.get("effective_at")
        )}
    ))
    router.add("POST", "/api/v1/documents/{document_id}/renew", lambda request: (
        200, {"document": document_api.renew(
            request.store, request.actor, request.actor.org_id, request.param("document_id"), request.body.get("content")
        )}
    ))
    router.add("POST", "/api/v1/documents/{document_id}/archive", lambda request: (
        200, {"document": document_api.archive(request.store, request.actor, request.actor.org_id, request.param("document_id"))}
    ))
    router.add("POST", "/api/v1/documents/{document_id}/restore", lambda request: (
        200, {"document": document_api.restore(request.store, request.actor, request.actor.org_id, request.param("document_id"))}
    ))

    # ---------------------------------------------------- document files

    def attach_file(request: Request) -> Tuple[int, Any]:
        document_id = request.param("document_id")
        attached = document_files_api.attach(
            request.store, _file_store(request), request.actor, request.actor.org_id, document_id,
            _upload_fields(request),
        )
        return 201, {
            "file": attached,
            "document": document_api.get_document(request.store, request.actor, request.actor.org_id, document_id),
        }

    def download_file(request: Request) -> Tuple[int, Any]:
        return _download(*document_files_api.read(
            request.store, _file_store(request), request.actor, request.actor.org_id,
            request.param("document_id"), _numeric(request, "file_id"),
        ))

    def remove_file(request: Request) -> Tuple[int, Any]:
        document_id = request.param("document_id")
        removed = document_files_api.remove(
            request.store, request.actor, request.actor.org_id, document_id, _numeric(request, "file_id"),
        )
        return 200, {
            **removed,
            "document": document_api.get_document(request.store, request.actor, request.actor.org_id, document_id),
        }

    router.add("POST", "/api/v1/documents/{document_id}/files", attach_file, max_body=MAX_UPLOAD_BODY_BYTES)
    router.add("GET", "/api/v1/documents/{document_id}/files/{file_id}", download_file)
    router.add("DELETE", "/api/v1/documents/{document_id}/files/{file_id}", remove_file)

    # ----------------------------------------------------------------- audits

    def list_audits(request: Request) -> Tuple[int, Any]:
        return 200, {"audits": audit_api.list_audits(request.store, request.actor, request.actor.org_id)}

    def create_audit(request: Request) -> Tuple[int, Any]:
        payload = {
            "name": request.require("name"),
            "framework_id": request.require("framework_id"),
            "auditor_org": request.body.get("auditor_org", ""),
            "auditor_contact": request.body.get("auditor_contact", ""),
            "reviewer_email": request.body.get("reviewer_email", ""),
            "period_start": request.body.get("period_start"),
            "period_end": request.body.get("period_end"),
            "lead_user_id": request.body.get("lead_user_id") or request.actor.user_id,
        }
        return 201, {"audit": audit_api.create_audit(request.store, request.actor, request.actor.org_id, payload)}

    def add_request(request: Request) -> Tuple[int, Any]:
        payload = {
            "title": request.require("title"),
            "description": request.body.get("description", ""),
            "control_id": request.body.get("control_id"),
            "owner_user_id": request.body.get("owner_user_id"),
            "due_at": request.body.get("due_at"),
        }
        return 201, {"audit": audit_api.add_request(
            request.store, request.actor, request.actor.org_id, request.param("audit_id"), payload
        )}

    def _request_id(request: Request) -> int:
        raw = request.param("request_id")
        if not raw.isdigit():
            raise ValidationError("Request id must be numeric")
        return int(raw)

    from src.appstore import evidence
    router.add("GET", "/api/v1/observations/{snapshot_id}/notes", lambda request: (
        200, {"notes": evidence.observation_notes(request.store, request.actor, request.actor.org_id, _numeric(request, "snapshot_id"))}
    ))
    router.add("POST", "/api/v1/observations/{snapshot_id}/notes", lambda request: (
        201, {"note": evidence.add_observation_note(request.store, request.actor, request.actor.org_id,
                                                   _numeric(request, "snapshot_id"), request.require("body"))}
    ))
    router.add("GET", "/api/v1/audits", list_audits)
    router.add("POST", "/api/v1/audits", create_audit)
    router.add("GET", "/api/v1/audits/{audit_id}", lambda request: (
        200, {"audit": audit_api.get_audit(request.store, request.actor, request.actor.org_id, request.param("audit_id"), request.q("sample_date"))}
    ))
    router.add("PATCH", "/api/v1/audits/{audit_id}", lambda request: (
        200, {"audit": audit_api.update_audit(
            request.store, request.actor, request.actor.org_id, request.param("audit_id"),
            {key: request.body[key] for key in
             ("name", "auditor_org", "auditor_contact", "period_start", "period_end", "lead_user_id", "reviewer_email")
             if key in request.body},
        )}
    ))
    router.add("POST", "/api/v1/audits/{audit_id}/advance", lambda request: (
        200, {"audit": audit_api.advance_audit(request.store, request.actor, request.actor.org_id, request.param("audit_id"))}
    ))
    router.add("POST", "/api/v1/audits/{audit_id}/requests", add_request)
    router.add("POST", "/api/v1/information-requests/{request_id}/attach", lambda request: (
        201, {"audit": audit_api.attach_document(
            request.store, request.actor, request.actor.org_id, _request_id(request), str(request.require("document_id")),
            exclude=request.body.get("exclude") is True,
        )}
    ))
    router.add("POST", "/api/v1/information-requests/{request_id}/submit", lambda request: (
        200, {"audit": audit_api.submit_request(request.store, request.actor, request.actor.org_id, _request_id(request), request.body.get("snapshot_id"))}
    ))
    router.add("POST", "/api/v1/information-requests/{request_id}/decide", lambda request: (
        200, {"audit": audit_api.decide_request(
            request.store, request.actor, request.actor.org_id, _request_id(request),
            request.require("accept"), str(request.body.get("note", "")), request.body.get("not_required", False),
        )}
    ))


# ---------------------------------------------------------------------------
# Phase 3: personnel, security tasks, access requests.
# ---------------------------------------------------------------------------

def register_people_routes(router: Router) -> None:
    from src.appstore import access as access_api
    from src.appstore import people as people_api
    from src.appstore import people_import as people_import_api

    def _task_id(request: Request) -> int:
        raw = request.param("task_id")
        if not raw.isdigit():
            raise ValidationError("Task id must be numeric")
        return int(raw)

    def _access_id(request: Request) -> int:
        raw = request.param("request_id")
        if not raw.isdigit():
            raise ValidationError("Request id must be numeric")
        return int(raw)

    # -------------------------------------------------------------- personnel

    def _own_or(request: Request, full: str, own: str, user_id: Optional[str]) -> None:
        """A role with only the `own` permission may touch just its own record."""
        if request.actor.can(full):
            return
        request.actor.require(own)
        if user_id != request.actor.user_id:
            raise PermissionError_(
                "Role '%s' may only read its own record" % request.actor.role, detail={"permission": full}
            )

    def list_people(request: Request) -> Tuple[int, Any]:
        only = None if request.actor.can("people:read") else request.actor.user_id
        return 200, {"people": people_api.list_people(
            request.store, request.actor, request.actor.org_id, request.flag("offboarded"), only_user_id=only
        )}

    def get_person(request: Request) -> Tuple[int, Any]:
        _own_or(request, "people:read", "people:read_own", request.param("user_id"))
        return 200, {"person": people_api.get_person(
            request.store, request.actor, request.actor.org_id, request.param("user_id")
        )}

    def person_workload(request: Request) -> Tuple[int, Any]:
        _own_or(request, "people:read", "people:read_own", request.param("user_id"))
        return 200, people_api.person_tasks_and_policies(
            request.store, request.actor, request.actor.org_id, request.param("user_id")
        )

    router.add("GET", "/api/v1/people", list_people)
    router.add("GET", "/api/v1/people/{user_id}", get_person)
    router.add("GET", "/api/v1/people/{user_id}/workload", person_workload)

    def create_person(request: Request) -> Tuple[int, Any]:
        payload = {
            "name": request.require("name"),
            "email": request.require("email"),
            "role": request.body.get("role", "employee"),
            "title": request.body.get("title", ""),
            "department": request.body.get("department", ""),
            "employment_type": request.body.get("employment_type", "employee"),
            "manager_user_id": request.body.get("manager_user_id"),
        }
        return 201, {"person": people_api.create_person(request.store, request.actor, request.actor.org_id, payload)}

    router.add("POST", "/api/v1/people", create_person)

    def import_people(request: Request) -> Tuple[int, Any]:
        """The API takes JSON only, so the file's text arrives as `csv`. A dry
        run is the default, so a client that forgets the flag only previews."""
        return 200, people_import_api.import_people(
            request.store, request.actor, request.actor.org_id, request.require("csv"),
            dry_run=_boolean(request.body.get("dry_run", True), "dry_run"),
            update_existing=_boolean(request.body.get("update_existing", False), "update_existing"),
        )

    router.add("POST", "/api/v1/people/import", import_people, max_body=people_import_api.MAX_REQUEST_BYTES)
    router.add("PATCH", "/api/v1/people/{user_id}", lambda request: (
        200, {"person": people_api.update_person(
            request.store, request.actor, request.actor.org_id, request.param("user_id"),
            {key: request.body[key] for key in
             ("name", "title", "role", "department", "manager_user_id", "employment_type",
              "background_check_status", "started_at") if key in request.body},
        )}
    ))
    router.add("POST", "/api/v1/people/{user_id}/onboard", lambda request: (
        200, {"person": people_api.start_onboarding(request.store, request.actor, request.actor.org_id, request.param("user_id"))}
    ))
    router.add("POST", "/api/v1/people/{user_id}/activate", lambda request: (
        200, {"person": people_api.activate_person(request.store, request.actor, request.actor.org_id, request.param("user_id"))}
    ))
    router.add("POST", "/api/v1/people/{user_id}/offboard", lambda request: (
        200, {"person": people_api.start_offboarding(request.store, request.actor, request.actor.org_id, request.param("user_id"))}
    ))
    router.add("POST", "/api/v1/people/{user_id}/offboard-cancel", lambda request: (
        200, {"person": people_api.cancel_offboarding(request.store, request.actor, request.actor.org_id, request.param("user_id"))}
    ))
    router.add("POST", "/api/v1/people/{user_id}/offboard-complete", lambda request: (
        200, {"person": people_api.complete_offboarding(request.store, request.actor, request.actor.org_id, request.param("user_id"))}
    ))

    # ------------------------------------------------------------------ tasks

    def list_tasks(request: Request) -> Tuple[int, Any]:
        user_id = request.q("user_id")
        if not request.actor.can("tasks:read"):
            # Own tasks only: no filter means "mine", another person's id is refused.
            user_id = user_id or request.actor.user_id
            _own_or(request, "tasks:read", "tasks:read_own", user_id)
        return 200, {"tasks": people_api.list_tasks(
            request.store, request.actor, request.actor.org_id, user_id, not request.flag("open_only")
        )}

    router.add("GET", "/api/v1/tasks", list_tasks)

    def create_task(request: Request) -> Tuple[int, Any]:
        payload = {
            "user_id": request.require("user_id"),
            "title": request.require("title"),
            "description": request.body.get("description", ""),
            "category": request.body.get("category", "evidence"),
            "requires_evidence": request.body.get("requires_evidence", False),
            "due_days": request.body.get("due_days", 14),
        }
        return 201, {"person": people_api.create_task(request.store, request.actor, request.actor.org_id, payload)}

    router.add("POST", "/api/v1/tasks", create_task)
    router.add("POST", "/api/v1/tasks/{task_id}/attach", lambda request: (
        200, {"person": people_api.attach_task_evidence(
            request.store, request.actor, request.actor.org_id, _task_id(request), str(request.require("document_id"))
        )}
    ))
    router.add("POST", "/api/v1/tasks/{task_id}/complete", lambda request: (
        200, {"person": people_api.complete_task(request.store, request.actor, request.actor.org_id, _task_id(request))}
    ))
    router.add("POST", "/api/v1/tasks/{task_id}/waive", lambda request: (
        200, {"person": people_api.waive_task(
            request.store, request.actor, request.actor.org_id, _task_id(request), str(request.body.get("reason", ""))
        )}
    ))

    # --------------------------------------------------------- access requests

    router.add("GET", "/api/v1/access-requests", lambda request: (
        200, {"requests": access_api.list_requests(request.store, request.actor, request.actor.org_id)}
    ))

    def create_access_request(request: Request) -> Tuple[int, Any]:
        payload = {
            "requester_name": request.require("requester_name"),
            "email": request.require("email"),
            "resource": request.require("resource"),
            "organization": request.body.get("organization", ""),
            "kind": request.body.get("kind", "trust_center"),
            "scope": _string_list(request.body.get("scope", []), "scope"),
            "note": request.body.get("note", ""),
        }
        return 201, {"request": access_api.create_request(request.store, request.actor, request.actor.org_id, payload)}

    router.add("POST", "/api/v1/access-requests", create_access_request)
    router.add("POST", "/api/v1/access-requests/{request_id}/approve", lambda request: (
        200, {"request": access_api.approve(
            request.store, request.actor, request.actor.org_id, _access_id(request),
            int(request.body.get("days", 30) or 30), str(request.body.get("note", "")),
        )}
    ))
    router.add("POST", "/api/v1/access-requests/{request_id}/deny", lambda request: (
        200, {"request": access_api.deny(
            request.store, request.actor, request.actor.org_id, _access_id(request), str(request.body.get("note", ""))
        )}
    ))
    router.add("POST", "/api/v1/access-requests/{request_id}/revoke", lambda request: (
        200, {"request": access_api.revoke(
            request.store, request.actor, request.actor.org_id, _access_id(request), str(request.body.get("note", ""))
        )}
    ))


# ---------------------------------------------------------------------------
# Phase 4: risk operations. Vulnerabilities, vendors, risks.
# ---------------------------------------------------------------------------

def register_risk_routes(router: Router) -> None:
    from src.appstore import risks as risk_api
    from src.appstore import vendor_files as vendor_files_api
    from src.appstore import vendors as vendor_api
    from src.appstore import vulnerabilities as vuln_api

    # -------------------------------------------------------- vulnerabilities

    def create_finding(request: Request) -> Tuple[int, Any]:
        payload = {
            "identifier": request.require("identifier"),
            "title": request.require("title"),
            "severity": request.require("severity"),
            "component": request.body.get("component", ""),
            "asset": request.body.get("asset", ""),
            "source": request.body.get("source", ""),
            "owner_user_id": request.body.get("owner_user_id") or request.actor.user_id,
            "control_id": request.body.get("control_id"),
            "remediation": request.body.get("remediation", ""),
            "discovered_at": request.body.get("discovered_at"),
        }
        return 201, {"finding": vuln_api.create_finding(request.store, request.actor, request.actor.org_id, payload)}

    router.add("GET", "/api/v1/vulnerabilities", lambda request: (
        200, {
            "findings": vuln_api.list_findings(
                request.store, request.actor, request.actor.org_id, not request.flag("open_only")
            ),
            "sla_policy": vuln_api.sla_policy(request.store, request.actor, request.actor.org_id),
        }
    ))
    router.add("POST", "/api/v1/vulnerabilities", create_finding)
    router.add("GET", "/api/v1/vulnerabilities/{finding_id}", lambda request: (
        200, {"finding": vuln_api.get_finding(
            request.store, request.actor, request.actor.org_id, _numeric(request, "finding_id")
        )}
    ))
    router.add("PATCH", "/api/v1/vulnerabilities/{finding_id}", lambda request: (
        200, {"finding": vuln_api.update_finding(
            request.store, request.actor, request.actor.org_id, _numeric(request, "finding_id"),
            {key: request.body[key] for key in
             ("title", "component", "asset", "source", "severity", "owner_user_id", "remediation", "control_id")
             if key in request.body},
        )}
    ))
    for action, operation in (
        ("start", vuln_api.start), ("resolve", vuln_api.resolve), ("verify", vuln_api.verify),
        ("reopen", vuln_api.reopen),
    ):
        router.add(
            "POST", "/api/v1/vulnerabilities/{finding_id}/%s" % action,
            _action("finding", operation, _by_numeric("finding_id")),
        )
    router.add("POST", "/api/v1/vulnerabilities/{finding_id}/defer", lambda request: (
        200, {"finding": vuln_api.defer(
            request.store, request.actor, request.actor.org_id, _numeric(request, "finding_id"),
            str(request.body.get("reason", ""))
        )}
    ))
    router.add("POST", "/api/v1/vulnerabilities/{finding_id}/dismiss", lambda request: (
        200, {"finding": vuln_api.dismiss(
            request.store, request.actor, request.actor.org_id, _numeric(request, "finding_id"),
            str(request.body.get("reason", ""))
        )}
    ))

    # ----------------------------------------------------------------- vendors

    def create_vendor(request: Request) -> Tuple[int, Any]:
        payload = {
            "name": request.require("name"),
            "category": request.body.get("category", ""),
            "criticality": request.body.get("criticality", "medium"),
            "data_access": _string_list(request.body.get("data_access", []), "data_access"),
            "is_subprocessor": request.body.get("is_subprocessor", False),
            "security_owner_user_id": request.body.get("security_owner_user_id") or request.actor.user_id,
            "business_owner_user_id": request.body.get("business_owner_user_id"),
            "review_cadence_months": request.body.get("review_cadence_months", 12),
            "contract_end_at": request.body.get("contract_end_at"),
        }
        return 201, {"vendor": vendor_api.create_vendor(request.store, request.actor, request.actor.org_id, payload)}

    router.add("GET", "/api/v1/vendors", lambda request: (
        200, {"vendors": vendor_api.list_vendors(request.store, request.actor, request.actor.org_id, request.flag("terminated"))}
    ))
    router.add("POST", "/api/v1/vendors", create_vendor)
    router.add("GET", "/api/v1/vendors/{vendor_id}", lambda request: (
        200, {"vendor": vendor_api.get_vendor(request.store, request.actor, request.actor.org_id, request.param("vendor_id"))}
    ))
    router.add("PATCH", "/api/v1/vendors/{vendor_id}", lambda request: (
        200, {"vendor": vendor_api.update_vendor(
            request.store, request.actor, request.actor.org_id, request.param("vendor_id"),
            {key: request.body[key] for key in
             ("name", "category", "criticality", "security_owner_user_id", "business_owner_user_id",
              "is_subprocessor", "review_cadence_months", "contract_end_at", "assessment_note", "data_access")
             if key in request.body},
        )}
    ))
    router.add("POST", "/api/v1/vendors/{vendor_id}/documents", lambda request: (
        201, {"vendor": vendor_api.link_document(
            request.store, request.actor, request.actor.org_id, request.param("vendor_id"), str(request.require("document_id"))
        )}
    ))
    router.add("POST", "/api/v1/vendors/{vendor_id}/assessment/start", lambda request: (
        200, {"vendor": vendor_api.start_assessment(request.store, request.actor, request.actor.org_id, request.param("vendor_id"))}
    ))
    router.add("POST", "/api/v1/vendors/{vendor_id}/assessment/complete", lambda request: (
        200, {"vendor": vendor_api.complete_assessment(
            request.store, request.actor, request.actor.org_id, request.param("vendor_id"), str(request.body.get("note", ""))
        )}
    ))
    router.add("POST", "/api/v1/vendors/{vendor_id}/activate", lambda request: (
        200, {"vendor": vendor_api.activate(request.store, request.actor, request.actor.org_id, request.param("vendor_id"))}
    ))
    router.add("POST", "/api/v1/vendors/{vendor_id}/offboard", lambda request: (
        200, {"vendor": vendor_api.start_offboarding(request.store, request.actor, request.actor.org_id, request.param("vendor_id"))}
    ))
    router.add("POST", "/api/v1/vendors/{vendor_id}/terminate", lambda request: (
        200, {"vendor": vendor_api.terminate(
            request.store, request.actor, request.actor.org_id, request.param("vendor_id"), str(request.body.get("note", ""))
        )}
    ))
    router.add("POST", "/api/v1/vendors/{vendor_id}/findings", lambda request: (
        201, {"vendor": vendor_api.add_finding(request.store, request.actor, request.actor.org_id, request.param("vendor_id"), {
            "title": request.require("title"),
            "detail": request.body.get("detail", ""),
            "severity": request.body.get("severity", "medium"),
        })}
    ))
    router.add("POST", "/api/v1/vendor-findings/{finding_id}/decide", lambda request: (
        200, {"vendor": vendor_api.decide_finding(
            request.store, request.actor, request.actor.org_id, _numeric(request, "finding_id"),
            str(request.require("outcome")), str(request.body.get("reason", "")),
        )}
    ))

    # ------------------------------------------------------- vendor documents

    def vendor_after(request: Request, vendor_id: str) -> Dict[str, Any]:
        return vendor_api.get_vendor(request.store, request.actor, request.actor.org_id, vendor_id)

    def attach_vendor_file(request: Request) -> Tuple[int, Any]:
        vendor_id = request.param("vendor_id")
        attached = vendor_files_api.attach(
            request.store, _file_store(request), request.actor, request.actor.org_id, vendor_id,
            _upload_fields(request, "kind", "title", "valid_until"),
        )
        return 201, {"file": attached, "vendor": vendor_after(request, vendor_id)}

    def download_vendor_file(request: Request) -> Tuple[int, Any]:
        return _download(*vendor_files_api.read(
            request.store, _file_store(request), request.actor, request.actor.org_id,
            request.param("vendor_id"), _numeric(request, "file_id"),
        ))

    def update_vendor_file(request: Request) -> Tuple[int, Any]:
        vendor_id = request.param("vendor_id")
        updated = vendor_files_api.update_validity(
            request.store, request.actor, request.actor.org_id, vendor_id, _numeric(request, "file_id"),
            {key: request.body[key] for key in ("valid_until",) if key in request.body},
        )
        return 200, {"file": updated, "vendor": vendor_after(request, vendor_id)}

    def remove_vendor_file(request: Request) -> Tuple[int, Any]:
        vendor_id = request.param("vendor_id")
        removed = vendor_files_api.remove(
            request.store, request.actor, request.actor.org_id, vendor_id, _numeric(request, "file_id"),
        )
        return 200, {**removed, "vendor": vendor_after(request, vendor_id)}

    router.add("POST", "/api/v1/vendors/{vendor_id}/files", attach_vendor_file, max_body=MAX_UPLOAD_BODY_BYTES)
    router.add("GET", "/api/v1/vendors/{vendor_id}/files/{file_id}", download_vendor_file)
    router.add("PATCH", "/api/v1/vendors/{vendor_id}/files/{file_id}", update_vendor_file)
    router.add("DELETE", "/api/v1/vendors/{vendor_id}/files/{file_id}", remove_vendor_file)

    # ------------------------------------------------------------------- risks

    router.add("GET", "/api/v1/risks", lambda request: (
        200, {"risks": risk_api.list_risks(request.store, request.actor, request.actor.org_id, request.flag("closed"))}
    ))
    router.add("POST", "/api/v1/risks", lambda request: (
        201, {"risk": risk_api.create_risk(request.store, request.actor, request.actor.org_id, {
            "scenario": request.require("scenario"),
            "description": request.body.get("description", ""),
            "category": request.body.get("category", "Security"),
            "owner_user_id": request.body.get("owner_user_id") or request.actor.user_id,
            "review_cadence_months": request.body.get("review_cadence_months", 12),
        })}
    ))
    router.add("GET", "/api/v1/risks/{risk_id}", lambda request: (
        200, {"risk": risk_api.get_risk(request.store, request.actor, request.actor.org_id, request.param("risk_id"))}
    ))
    router.add("PATCH", "/api/v1/risks/{risk_id}", lambda request: (
        200, {"risk": risk_api.update_risk(
            request.store, request.actor, request.actor.org_id, request.param("risk_id"),
            {key: request.body[key] for key in
             ("scenario", "description", "category", "owner_user_id", "treatment", "treatment_plan",
              "inherent_likelihood", "inherent_impact", "residual_likelihood", "residual_impact",
              "acceptance_note", "review_cadence_months") if key in request.body},
        )}
    ))
    for action, operation in (
        ("submit", risk_api.submit), ("approve", risk_api.approve),
        ("close", risk_api.close_risk), ("reopen", risk_api.reopen),
    ):
        router.add(
            "POST", "/api/v1/risks/{risk_id}/%s" % action,
            _action("risk", operation, _by_param("risk_id")),
        )
    router.add("POST", "/api/v1/risks/{risk_id}/controls", lambda request: (
        201, {"risk": risk_api.link_control(
            request.store, request.actor, request.actor.org_id, request.param("risk_id"), str(request.require("control_id"))
        )}
    ))
    router.add("POST", "/api/v1/risks/{risk_id}/vendors", lambda request: (
        201, {"risk": risk_api.link_vendor(
            request.store, request.actor, request.actor.org_id, request.param("risk_id"), str(request.require("vendor_id"))
        )}
    ))


# ---------------------------------------------------------------------------
# Phase 5: customer trust. Answer library, questionnaires, Trust Center.
#
# The Trust Center reads framework readiness, which needs the evidence view, so
# it is composed here for the same reason the compliance routes compose it.
# ---------------------------------------------------------------------------

def register_trust_routes(router: Router) -> None:
    from src.appstore import answers as answer_api
    from src.appstore import evidence
    from src.appstore import questionnaires as questionnaire_api
    from src.appstore import trust_center as trust_api

    def registered(request: Request) -> List[str]:
        return list(request.context.get("registered") or [])

    # --------------------------------------------------------- answer library

    def create_answer(request: Request) -> Tuple[int, Any]:
        payload = {
            "question": request.require("question"),
            "answer": request.body.get("answer", ""),
            "category": request.body.get("category", "General"),
            "owner_user_id": request.body.get("owner_user_id") or request.actor.user_id,
            "review_cadence_months": request.body.get("review_cadence_months", 12),
        }
        return 201, {"answer": answer_api.create_answer(request.store, request.actor, request.actor.org_id, payload)}

    router.add("GET", "/api/v1/answers", lambda request: (
        200, {"answers": answer_api.list_answers(request.store, request.actor, request.actor.org_id, request.flag("archived"))}
    ))
    router.add("POST", "/api/v1/answers", create_answer)
    router.add("GET", "/api/v1/answers/{answer_id}", lambda request: (
        200, {"answer": answer_api.get_answer(request.store, request.actor, request.actor.org_id, request.param("answer_id"))}
    ))
    router.add("PATCH", "/api/v1/answers/{answer_id}", lambda request: (
        200, {"answer": answer_api.update_answer(
            request.store, request.actor, request.actor.org_id, request.param("answer_id"),
            {key: request.body[key] for key in
             ("question", "answer", "category", "owner_user_id", "review_cadence_months")
             if key in request.body},
        )}
    ))
    router.add("DELETE", "/api/v1/answers/{answer_id}", lambda request: (
        200, answer_api.delete_answer(request.store, request.actor, request.actor.org_id, request.param("answer_id"))
    ))
    router.add("POST", "/api/v1/answers/{answer_id}/sources", lambda request: (
        201, {"answer": answer_api.link_source(
            request.store, request.actor, request.actor.org_id, request.param("answer_id"),
            str(request.require("kind")), str(request.require("ref_id")),
        )}
    ))
    router.add("POST", "/api/v1/answers/{answer_id}/sources/remove", lambda request: (
        200, {"answer": answer_api.unlink_source(
            request.store, request.actor, request.actor.org_id, request.param("answer_id"),
            str(request.require("kind")), str(request.require("ref_id")),
        )}
    ))
    for action, operation in (
        ("approve", answer_api.approve), ("archive", answer_api.archive), ("restore", answer_api.restore),
    ):
        router.add(
            "POST", "/api/v1/answers/{answer_id}/%s" % action,
            _action("answer", operation, _by_param("answer_id")),
        )
    router.add("GET", "/api/v1/answer-matches", lambda request: (
        200, {"matches": answer_api.match_answers(
            request.store, request.actor, request.actor.org_id, str(request.q("q", "") or ""),
        )}
    ))

    # ---------------------------------------------------------- questionnaires

    def create_questionnaire(request: Request) -> Tuple[int, Any]:
        payload = {
            "title": request.require("title"),
            "requester": request.body.get("requester", ""),
            "kind": request.body.get("kind", "document"),
            "owner_user_id": request.body.get("owner_user_id") or request.actor.user_id,
            "note": request.body.get("note", ""),
            "due_at": request.body.get("due_at"),
            "prompts": _string_list(request.body.get("prompts", []), "prompts"),
        }
        return 201, {"questionnaire": questionnaire_api.create_questionnaire(
            request.store, request.actor, request.actor.org_id, payload
        )}

    router.add("GET", "/api/v1/questionnaires", lambda request: (
        200, {"questionnaires": questionnaire_api.list_questionnaires(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/questionnaires", create_questionnaire)
    router.add("GET", "/api/v1/questionnaires/{questionnaire_id}", lambda request: (
        200, {"questionnaire": questionnaire_api.get_questionnaire(
            request.store, request.actor, request.actor.org_id, request.param("questionnaire_id")
        )}
    ))
    router.add("PATCH", "/api/v1/questionnaires/{questionnaire_id}", lambda request: (
        200, {"questionnaire": questionnaire_api.update_questionnaire(
            request.store, request.actor, request.actor.org_id, request.param("questionnaire_id"),
            {key: request.body[key] for key in
             ("title", "requester", "kind", "owner_user_id", "note", "due_at") if key in request.body},
        )}
    ))
    router.add("DELETE", "/api/v1/questionnaires/{questionnaire_id}", lambda request: (
        200, questionnaire_api.delete_questionnaire(
            request.store, request.actor, request.actor.org_id, request.param("questionnaire_id")
        )
    ))
    router.add("POST", "/api/v1/questionnaires/{questionnaire_id}/items", lambda request: (
        201, {"questionnaire": questionnaire_api.add_item(
            request.store, request.actor, request.actor.org_id, request.param("questionnaire_id"), str(request.require("prompt"))
        )}
    ))
    #  The API takes JSON only, so the file's text arrives as one string field.
    router.add("POST", "/api/v1/questionnaires/{questionnaire_id}/import", lambda request: (
        200, questionnaire_api.import_items(
            request.store, request.actor, request.actor.org_id, request.param("questionnaire_id"),
            request.require("csv"),
        )
    ))
    router.add("GET", "/api/v1/questionnaires/{questionnaire_id}/export", lambda request: (
        200, questionnaire_api.export_questionnaire(
            request.store, request.actor, request.actor.org_id, request.param("questionnaire_id"),
            str(request.q("format", "csv") or "csv").lower(),
        )
    ))
    for action, operation in (
        ("submit", questionnaire_api.submit), ("reopen", questionnaire_api.reopen),
    ):
        router.add(
            "POST", "/api/v1/questionnaires/{questionnaire_id}/%s" % action,
            _action("questionnaire", operation, _by_param("questionnaire_id")),
        )
    router.add("POST", "/api/v1/questionnaire-items/{item_id}/answer", lambda request: (
        200, {"questionnaire": questionnaire_api.answer_item(
            request.store, request.actor, request.actor.org_id, int(request.param("item_id")),
            str(request.require("response")), request.body.get("answer_id"),
        )}
    ))
    router.add("POST", "/api/v1/questionnaire-items/{item_id}/approve", lambda request: (
        200, {"questionnaire": questionnaire_api.approve_item(
            request.store, request.actor, request.actor.org_id, int(request.param("item_id"))
        )}
    ))
    router.add("POST", "/api/v1/questionnaire-items/{item_id}/promote", lambda request: (
        201, {"questionnaire": questionnaire_api.promote_item(
            request.store, request.actor, request.actor.org_id, int(request.param("item_id")),
            str(request.body.get("category", "General")),
        )}
    ))
    router.add("GET", "/api/v1/questionnaire-items/{item_id}/suggestions", lambda request: (
        200, questionnaire_api.suggest_for_item(
            request.store, request.actor, request.actor.org_id, int(request.param("item_id"))
        )
    ))

    # ------------------------------------------------------------ trust center

    def trust_config(request: Request) -> Tuple[int, Any]:
        return 200, {"trust_center": trust_api.get_config(
            request.store, request.actor, request.actor.org_id, build_monitoring_view(request), registered(request)
        )}

    router.add("GET", "/api/v1/trust-center", trust_config)
    router.add("GET", "/api/v1/trust-center/public", lambda request: (
        # The signed-in preview of the public page, for the actor's own org.
        # Customers read /api/v1/public/trust/{slug} below, with no session.
        200, {"page": trust_api.public_view(
            request.store, request.actor.org_id, build_monitoring_view(request), registered(request)
        )}
    ))

    # The one unauthenticated data read (PUBLIC in route_permissions.py). The
    # actor is a permissionless visitor (see app.py) and is never consulted:
    # the org comes only from the address, and every miss is the same 404.
    def public_trust_page(request: Request) -> Tuple[int, Any]:
        return 200, {"page": trust_api.public_page(
            request.store, request.params.get("slug"),
            lambda org_id: evidence.monitoring_view(request.store, org_id), registered(request),
        )}

    def public_trust_without_address(_request: Request) -> Tuple[int, Any]:
        raise NotFoundError(trust_api.PUBLIC_NOT_FOUND)

    router.add("GET", "/api/v1/public/trust/{slug}", public_trust_page)
    router.add("GET", "/api/v1/public/trust", public_trust_without_address)
    router.add("GET", "/api/v1/trust-center/candidates", lambda request: (
        200, trust_api.candidates(request.store, request.actor, request.actor.org_id)
    ))
    router.add("PATCH", "/api/v1/trust-center", lambda request: (
        200, {"trust_center": trust_api.update_config(
            request.store, request.actor, request.actor.org_id,
            {key: request.body[key] for key in
             ("headline", "intro", "contact_email", "accent", "request_access_note", "slug") if key in request.body},
        )}
    ))
    router.add("POST", "/api/v1/trust-center/items", lambda request: (
        201, {"trust_center": trust_api.select_item(
            request.store, request.actor, request.actor.org_id, str(request.require("kind")), str(request.require("ref_id"))
        )}
    ))
    router.add("DELETE", "/api/v1/trust-center/items/{item_id}", lambda request: (
        200, {"trust_center": trust_api.deselect_item(
            request.store, request.actor, request.actor.org_id, int(request.param("item_id"))
        )}
    ))
    router.add("POST", "/api/v1/trust-center/publish", lambda request: (
        200, {"trust_center": trust_api.publish(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/trust-center/unpublish", lambda request: (
        200, {"trust_center": trust_api.unpublish(request.store, request.actor, request.actor.org_id)}
    ))


# ---------------------------------------------------------------------------
# Program records: the surfaces that were local prototypes until KLR-077.
# ---------------------------------------------------------------------------

def register_program_routes(router: Router) -> None:
    from src.appstore import ai_systems as ai_api

    # -------------------------------------------------------------- AI systems

    ai_fields = ai_api.EDITABLE_FIELDS

    router.add("GET", "/api/v1/ai-systems", lambda request: (
        200, {"systems": ai_api.list_systems(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/ai-systems", lambda request: (
        201, {"system": ai_api.create_system(
            request.store, request.actor, request.actor.org_id,
            {"name": request.require("name"), **{key: request.body[key] for key in ai_fields if key in request.body}},
        )}
    ))
    router.add("GET", "/api/v1/ai-systems/{system_id}", lambda request: (
        200, {"system": ai_api.get_system(
            request.store, request.actor, request.actor.org_id, _numeric(request, "system_id")
        )}
    ))
    router.add("PATCH", "/api/v1/ai-systems/{system_id}", lambda request: (
        200, {"system": ai_api.update_system(
            request.store, request.actor, request.actor.org_id, _numeric(request, "system_id"),
            {key: request.body[key] for key in ai_fields if key in request.body},
        )}
    ))
    router.add("DELETE", "/api/v1/ai-systems/{system_id}", lambda request: (
        200, ai_api.delete_system(request.store, request.actor, request.actor.org_id, _numeric(request, "system_id"))
    ))
    router.add(
        "POST", "/api/v1/ai-systems/{system_id}/start-review",
        _action("system", ai_api.start_review, _by_numeric("system_id")),
    )
    router.add("POST", "/api/v1/ai-systems/{system_id}/approve", lambda request: (
        200, {"system": ai_api.approve(
            request.store, request.actor, request.actor.org_id, _numeric(request, "system_id"),
            str(request.body.get("note", "")),
        )}
    ))
    router.add("POST", "/api/v1/ai-systems/{system_id}/restrict", lambda request: (
        200, {"system": ai_api.restrict(
            request.store, request.actor, request.actor.org_id, _numeric(request, "system_id"),
            str(request.body.get("reason", "")),
        )}
    ))
    router.add("POST", "/api/v1/ai-systems/{system_id}/controls", lambda request: (
        200, {"system": ai_api.link_control(
            request.store, request.actor, request.actor.org_id, _numeric(request, "system_id"),
            str(request.require("control")),
        )}
    ))
    router.add("DELETE", "/api/v1/ai-systems/{system_id}/controls/{control_id}", lambda request: (
        200, {"system": ai_api.unlink_control(
            request.store, request.actor, request.actor.org_id, _numeric(request, "system_id"),
            request.param("control_id"),
        )}
    ))

    # ----------------------------------------------------------------- roadmap

    from src.appstore import roadmap as roadmap_api

    milestone_fields = roadmap_api.EDITABLE_FIELDS
    milestone_id = _by_numeric("milestone_id")

    router.add("GET", "/api/v1/roadmap", lambda request: (
        200, {"milestones": roadmap_api.list_milestones(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/roadmap", lambda request: (
        201, {"milestone": roadmap_api.create_milestone(
            request.store, request.actor, request.actor.org_id,
            {"title": request.require("title"),
             **{key: request.body[key] for key in milestone_fields if key in request.body}},
        )}
    ))
    router.add("GET", "/api/v1/roadmap/{milestone_id}", lambda request: (
        200, {"milestone": roadmap_api.get_milestone(
            request.store, request.actor, request.actor.org_id, milestone_id(request)
        )}
    ))
    router.add("PATCH", "/api/v1/roadmap/{milestone_id}", lambda request: (
        200, {"milestone": roadmap_api.update_milestone(
            request.store, request.actor, request.actor.org_id, milestone_id(request),
            {key: request.body[key] for key in milestone_fields if key in request.body},
        )}
    ))
    router.add("DELETE", "/api/v1/roadmap/{milestone_id}", lambda request: (
        200, roadmap_api.delete_milestone(request.store, request.actor, request.actor.org_id, milestone_id(request))
    ))
    for action, operation in (
        ("start", roadmap_api.start), ("unblock", roadmap_api.unblock),
        ("complete", roadmap_api.complete), ("reopen", roadmap_api.reopen),
    ):
        router.add("POST", "/api/v1/roadmap/{milestone_id}/%s" % action, _action("milestone", operation, milestone_id))
    router.add("POST", "/api/v1/roadmap/{milestone_id}/block", lambda request: (
        200, {"milestone": roadmap_api.block(
            request.store, request.actor, request.actor.org_id, milestone_id(request), str(request.body.get("note", ""))
        )}
    ))
    router.add("POST", "/api/v1/roadmap/{milestone_id}/dependencies", lambda request: (
        200, {"milestone": roadmap_api.add_dependency(
            request.store, request.actor, request.actor.org_id, milestone_id(request),
            _integer(request.require("depends_on_id"), "depends_on_id"),
        )}
    ))
    router.add("DELETE", "/api/v1/roadmap/{milestone_id}/dependencies/{depends_on_id}", lambda request: (
        200, {"milestone": roadmap_api.remove_dependency(
            request.store, request.actor, request.actor.org_id, milestone_id(request),
            _numeric(request, "depends_on_id"),
        )}
    ))
    router.add("POST", "/api/v1/roadmap/{milestone_id}/controls", lambda request: (
        200, {"milestone": roadmap_api.link_control(
            request.store, request.actor, request.actor.org_id, milestone_id(request), str(request.require("control")),
        )}
    ))
    router.add("DELETE", "/api/v1/roadmap/{milestone_id}/controls/{control_id}", lambda request: (
        200, {"milestone": roadmap_api.unlink_control(
            request.store, request.actor, request.actor.org_id, milestone_id(request), request.param("control_id"),
        )}
    ))

    # ------------------------------------------------------------------ assets

    from src.appstore import assets as asset_api

    asset_fields = asset_api.EDITABLE_FIELDS
    asset_id = _by_numeric("asset_id")

    router.add("GET", "/api/v1/assets", lambda request: (
        200, {"assets": asset_api.list_assets(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/assets", lambda request: (
        201, {"asset": asset_api.create_asset(
            request.store, request.actor, request.actor.org_id,
            {"name": request.require("name"), **{key: request.body[key] for key in asset_fields if key in request.body}},
        )}
    ))
    router.add("GET", "/api/v1/assets/{asset_id}", lambda request: (
        200, {"asset": asset_api.get_asset(request.store, request.actor, request.actor.org_id, asset_id(request))}
    ))
    router.add("PATCH", "/api/v1/assets/{asset_id}", lambda request: (
        200, {"asset": asset_api.update_asset(
            request.store, request.actor, request.actor.org_id, asset_id(request),
            {key: request.body[key] for key in asset_fields if key in request.body},
        )}
    ))
    router.add("DELETE", "/api/v1/assets/{asset_id}", lambda request: (
        200, asset_api.delete_asset(request.store, request.actor, request.actor.org_id, asset_id(request))
    ))
    router.add("POST", "/api/v1/assets/{asset_id}/review", lambda request: (
        200, {"asset": asset_api.record_review(
            request.store, request.actor, request.actor.org_id, asset_id(request), str(request.body.get("note", ""))
        )}
    ))
    router.add("POST", "/api/v1/assets/{asset_id}/scope", lambda request: (
        200, {"asset": asset_api.set_scope(
            request.store, request.actor, request.actor.org_id, asset_id(request),
            _boolean(request.require("in_scope"), "in_scope"), str(request.body.get("note", "")),
        )}
    ))
    router.add("POST", "/api/v1/assets/{asset_id}/controls", lambda request: (
        200, {"asset": asset_api.link_control(
            request.store, request.actor, request.actor.org_id, asset_id(request), str(request.require("control")),
        )}
    ))
    router.add("DELETE", "/api/v1/assets/{asset_id}/controls/{control_id}", lambda request: (
        200, {"asset": asset_api.unlink_control(
            request.store, request.actor, request.actor.org_id, asset_id(request), request.param("control_id"),
        )}
    ))

    # ---------------------------------------------------- integration bookmarks

    from src.appstore import bookmarks as bookmark_api

    router.add("GET", "/api/v1/integration-bookmarks", lambda request: (
        200, {"bookmarks": bookmark_api.list_bookmarks(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("PUT", "/api/v1/integration-bookmarks/{integration_id}", lambda request: (
        200, bookmark_api.add_bookmark(request.store, request.actor, request.actor.org_id, request.param("integration_id"))
    ))
    router.add("DELETE", "/api/v1/integration-bookmarks/{integration_id}", lambda request: (
        200, bookmark_api.remove_bookmark(request.store, request.actor, request.actor.org_id, request.param("integration_id"))
    ))

    # ------------------------------------------------------------ custom tests

    from src.appstore import custom_tests as custom_test_api

    test_fields = custom_test_api.EDITABLE_FIELDS
    custom_test_id = _by_numeric("test_id")

    router.add("GET", "/api/v1/custom-tests", lambda request: (
        200, {"tests": custom_test_api.list_tests(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/custom-tests", lambda request: (
        201, {"test": custom_test_api.create_test(
            request.store, request.actor, request.actor.org_id,
            {"name": request.require("name"), **{key: request.body[key] for key in test_fields if key in request.body}},
        )}
    ))
    router.add("GET", "/api/v1/custom-tests/{test_id}", lambda request: (
        200, {"test": custom_test_api.get_test(request.store, request.actor, request.actor.org_id, custom_test_id(request))}
    ))
    router.add("PATCH", "/api/v1/custom-tests/{test_id}", lambda request: (
        200, {"test": custom_test_api.update_test(
            request.store, request.actor, request.actor.org_id, custom_test_id(request),
            {key: request.body[key] for key in test_fields if key in request.body},
        )}
    ))
    router.add("DELETE", "/api/v1/custom-tests/{test_id}", lambda request: (
        200, custom_test_api.delete_test(request.store, request.actor, request.actor.org_id, custom_test_id(request))
    ))

    # ----------------------------------------------------------------- reports

    from src.appstore import reports as report_api

    router.add("GET", "/api/v1/reports", lambda request: (
        200, {
            "reports": report_api.list_reports(request.store, request.actor, request.actor.org_id),
            "runs": report_api.list_runs(request.store, request.actor, request.actor.org_id),
        }
    ))
    router.add("POST", "/api/v1/reports/{report_key}/generate", lambda request: (
        201, report_api.generate(
            request.store, request.actor, request.actor.org_id, request.param("report_key"),
            str(request.require("format")), request.body.get("period"),
            {"monitoring": build_monitoring_view(request), "registered": list(request.context.get("registered") or [])},
        )
    ))
    router.add("GET", "/api/v1/report-runs/{run_id}", lambda request: (
        200, {"run": report_api.get_run(request.store, request.actor, request.actor.org_id, _numeric(request, "run_id"))}
    ))

    # ------------------------------------------------- processing activities

    from src.appstore import privacy as privacy_api

    privacy_fields = privacy_api.EDITABLE_FIELDS
    activity_id = _by_numeric("activity_id")

    router.add("GET", "/api/v1/processing-activities", lambda request: (
        200, {"activities": privacy_api.list_activities(request.store, request.actor, request.actor.org_id)}
    ))
    router.add("POST", "/api/v1/processing-activities", lambda request: (
        201, {"activity": privacy_api.create_activity(
            request.store, request.actor, request.actor.org_id,
            {"name": request.require("name"), **{key: request.body[key] for key in privacy_fields if key in request.body}},
        )}
    ))
    router.add("GET", "/api/v1/processing-activities/{activity_id}", lambda request: (
        200, {"activity": privacy_api.get_activity(request.store, request.actor, request.actor.org_id, activity_id(request))}
    ))
    router.add("PATCH", "/api/v1/processing-activities/{activity_id}", lambda request: (
        200, {"activity": privacy_api.update_activity(
            request.store, request.actor, request.actor.org_id, activity_id(request),
            {key: request.body[key] for key in privacy_fields if key in request.body},
        )}
    ))
    for action, operation in (
        ("activate", privacy_api.activate), ("review", privacy_api.record_review), ("restore", privacy_api.restore),
    ):
        router.add("POST", "/api/v1/processing-activities/{activity_id}/%s" % action, _action("activity", operation, activity_id))
    router.add("POST", "/api/v1/processing-activities/{activity_id}/archive", lambda request: (
        200, {"activity": privacy_api.archive(
            request.store, request.actor, request.actor.org_id, activity_id(request), str(request.body.get("reason", ""))
        )}
    ))
    router.add("POST", "/api/v1/processing-activities/{activity_id}/assets", lambda request: (
        200, {"activity": privacy_api.link_asset(
            request.store, request.actor, request.actor.org_id, activity_id(request),
            _integer(request.require("asset_id"), "asset_id"),
        )}
    ))
    router.add("DELETE", "/api/v1/processing-activities/{activity_id}/assets/{asset_id}", lambda request: (
        200, {"activity": privacy_api.link_asset(
            request.store, request.actor, request.actor.org_id, activity_id(request), _numeric(request, "asset_id"), remove=True,
        )}
    ))
    router.add("POST", "/api/v1/processing-activities/{activity_id}/vendors", lambda request: (
        200, {"activity": privacy_api.link_vendor(
            request.store, request.actor, request.actor.org_id, activity_id(request), str(request.require("vendor_id")),
        )}
    ))
    router.add("DELETE", "/api/v1/processing-activities/{activity_id}/vendors/{vendor_id}", lambda request: (
        200, {"activity": privacy_api.link_vendor(
            request.store, request.actor, request.actor.org_id, activity_id(request), request.param("vendor_id"), remove=True,
        )}
    ))
