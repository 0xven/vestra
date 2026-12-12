"""Integration operations routes: sync schedules, inbound webhooks, remediation
tickets, and outbound Slack drift alerts.

Handlers stay thin and delegate all domain logic, constant-time webhook
verification, and audit logging to `src.appstore.integration_ops`.
"""

import json
from typing import Any, Dict, Optional, Tuple, Union

PUBLIC_ROUTES: Tuple[Tuple[str, str], ...] = (
    ("POST", "/api/v1/webhooks/ingest/{webhook_id}"),
)

AUTHENTICATED_ROUTES: Tuple[Tuple[str, str], ...] = ()

ROUTE_PERMISSIONS: Dict[Tuple[str, str], Union[str, Tuple[str, ...]]] = {
    ("GET", "/api/v1/integrations/schedules"): "integrations:read",
    ("PUT", "/api/v1/integrations/schedules/{provider}"): "connectors:manage",
    ("GET", "/api/v1/integrations/webhooks"): "connectors:manage",
    ("POST", "/api/v1/integrations/webhooks"): "connectors:manage",
    ("POST", "/api/v1/integrations/webhooks/{webhook_id}/revoke"): "connectors:manage",
    ("GET", "/api/v1/integrations/webhooks/deliveries"): "connectors:manage",
    ("GET", "/api/v1/remediation-tickets"): "evidence:read",
    ("POST", "/api/v1/remediation-tickets"): "evidence:write",
    ("PATCH", "/api/v1/remediation-tickets/{ticket_id}"): "evidence:write",
    ("POST", "/api/v1/integrations/alerts/slack"): "evidence:write",
}

HISTORY_RESOURCE: Dict[str, str] = {
    "integration_schedule": "connectors",
    "integration_webhook": "connectors",
    "remediation_ticket": "evidence",
}


def _header(request: Any, *names: str) -> Optional[str]:
    headers = request.context.get("headers") or {}
    if hasattr(headers, "items"):
        lowered = {str(key).lower(): str(value) for key, value in headers.items()}
        for name in names:
            value = lowered.get(name.lower())
            if value is not None and value.strip():
                return value.strip()
    return None


def _raw_body(request: Any) -> bytes:
    raw = request.context.get("raw_body")
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw)
    if isinstance(raw, str):
        return raw.encode("utf-8")
    if request.body:
        return json.dumps(request.body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b""


def register(router: Any) -> None:
    """Adds integration operations routes. Every route is in ROUTE_PERMISSIONS or PUBLIC_ROUTES."""
    from src.api.routes import _boolean
    from src.appstore import integration_ops as api
    from src.appstore.errors import ValidationError

    # ---------------------------------------------------------------- schedules

    def list_schedules(request: Any) -> Tuple[int, Any]:
        return 200, {"schedules": api.list_schedules(request.store, request.actor.org_id)}

    def put_schedule(request: Any) -> Tuple[int, Any]:
        cadence = request.require("cadence")
        enabled = _boolean(request.body.get("enabled", True), "enabled")
        alert_on_failure = _boolean(request.body.get("alert_on_failure", True), "alert_on_failure")
        schedule = api.upsert_schedule(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("provider"),
            cadence,
            enabled,
            alert_on_failure=alert_on_failure,
        )
        return 200, {"schedule": schedule}

    # ---------------------------------------------------------------- webhooks

    def list_webhooks(request: Any) -> Tuple[int, Any]:
        return 200, {"webhooks": api.list_webhooks(request.store, request.actor.org_id)}

    def create_webhook(request: Any) -> Tuple[int, Any]:
        created = api.create_webhook(
            request.store,
            request.actor,
            request.actor.org_id,
            request.require("provider_id"),
            request.require("label"),
        )
        return 201, created

    def revoke_webhook(request: Any) -> Tuple[int, Any]:
        webhook = api.revoke_webhook(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("webhook_id"),
        )
        return 200, {"webhook": webhook}

    def list_deliveries(request: Any) -> Tuple[int, Any]:
        raw_limit = request.q("limit")
        limit = api.DEFAULT_DELIVERY_LIMIT
        if raw_limit is not None:
            if not raw_limit.isdigit():
                raise ValidationError("'limit' must be a positive whole number", detail={"field": "limit"})
            limit = int(raw_limit)
        return 200, {
            "deliveries": api.list_webhook_deliveries(request.store, request.actor.org_id, limit=limit)
        }

    def ingest_webhook(request: Any) -> Tuple[int, Any]:
        body = request.body or {}
        event_type = (
            _header(request, "X-Vestra-Event", "X-GitHub-Event", "X-Event-Type")
            or (body.get("event_type") if isinstance(body.get("event_type"), str) else None)
            or (body.get("event") if isinstance(body.get("event"), str) else None)
            or "webhook.event"
        )
        provided_secret = _header(request, "X-Vestra-Webhook-Secret", "X-Webhook-Secret")
        signature_header = _header(
            request, "X-Vestra-Signature", "X-Vestra-Signature-256", "X-Hub-Signature-256"
        )
        result = api.ingest_webhook(
            request.store,
            request.param("webhook_id"),
            event_type,
            body,
            provided_secret=provided_secret,
            signature_header=signature_header,
            raw_body=_raw_body(request),
        )
        return 202, result

    # ---------------------------------------------------------------- remediation tickets

    def list_tickets(request: Any) -> Tuple[int, Any]:
        return 200, {
            "tickets": api.list_remediation_tickets(
                request.store, request.actor.org_id, test_id=request.q("test_id")
            )
        }

    def create_ticket(request: Any) -> Tuple[int, Any]:
        body = request.body or {}
        description = body.get("description", "")
        resource_key = body.get("resource_key", "")
        provider = body.get("provider", "jira")
        is_demo = _boolean(body.get("is_demo", False), "is_demo")
        ticket = api.create_remediation_ticket(
            request.store,
            request.actor,
            request.actor.org_id,
            request.context.get("config") or {},
            test_id=request.require("test_id"),
            title=request.require("title"),
            description=description,
            resource_key=resource_key,
            provider=provider,
            is_demo=is_demo,
        )
        return 201, {
            "ticket": ticket,
            "external_synced": ticket["external_synced"],
            "sync_note": ticket["sync_note"],
        }

    def patch_ticket(request: Any) -> Tuple[int, Any]:
        ticket = api.update_remediation_ticket_status(
            request.store,
            request.actor,
            request.actor.org_id,
            request.param("ticket_id"),
            request.require("status"),
        )
        return 200, {"ticket": ticket}

    # ---------------------------------------------------------------- Slack alerts

    def send_slack_alert(request: Any) -> Tuple[int, Any]:
        body = request.body or {}
        severity = body.get("severity", "info")
        alert = api.send_test_slack_alert(
            request.store,
            request.actor,
            request.actor.org_id,
            request.context.get("config") or {},
            title=request.require("title"),
            summary=request.require("summary"),
            severity=severity,
        )
        return 200, {"alert": alert}

    router.add("GET", "/api/v1/integrations/schedules", list_schedules)
    router.add("PUT", "/api/v1/integrations/schedules/{provider}", put_schedule)
    router.add("GET", "/api/v1/integrations/webhooks", list_webhooks)
    router.add("POST", "/api/v1/integrations/webhooks", create_webhook)
    router.add("GET", "/api/v1/integrations/webhooks/deliveries", list_deliveries)
    router.add("POST", "/api/v1/integrations/webhooks/{webhook_id}/revoke", revoke_webhook)
    router.add("POST", "/api/v1/webhooks/ingest/{webhook_id}", ingest_webhook, public=True)
    router.add("GET", "/api/v1/remediation-tickets", list_tickets)
    router.add("POST", "/api/v1/remediation-tickets", create_ticket)
    router.add("PATCH", "/api/v1/remediation-tickets/{ticket_id}", patch_ticket)
    router.add("POST", "/api/v1/integrations/alerts/slack", send_slack_alert)
