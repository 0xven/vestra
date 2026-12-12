"""Integration operations: per-connector sync schedules, inbound webhooks,
remediation ticket tracking, and outbound Slack drift alerts.

Security and truth-boundary invariants:
- Raw webhook secrets (`vst_whsec_...`) are returned once at creation time and
  never persisted in Postgres. Only the lowercase hex SHA-256 digest
  (`secret_sha256`) and a 4-character suffix hint (`secret_hint`) are stored.
- Inbound webhook deliveries authenticate in constant time via either:
  1. Direct secret header: `X-Vestra-Webhook-Secret: <raw_secret>` verified
     against `secret_sha256` with `hmac.compare_digest(sha256(raw), stored)`.
  2. HMAC-SHA256 signature header: `X-Vestra-Signature: sha256=<hex>` (or
     `X-Vestra-Signature-256` / `X-Hub-Signature-256`) computed over the exact
     `raw_body` bytes using the derived key `sha256(raw_secret)` (UTF-8 ASCII
     lowercase hex bytes or raw 32-byte digest).
  If both headers are supplied, both must verify.
- Unknown or revoked webhooks return HTTP 404 (`NotFoundError`).
- Invalid or missing signatures record an append-only `webhook_deliveries` row
  (`signature_valid = False`, `status = 'rejected_signature'`) and raise HTTP
  401 (`AuthenticationError`).
- Remediation tickets attempt live Jira creation via
  `src.integrations.outbound.dispatch_jira_ticket` when Jira is configured; if
  Jira is unconfigured, Vestra records an honest internal ticket (`VST-...`)
  with `external_synced = False` rather than fabricating a Jira issue.
"""

import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, FrozenSet, List, Optional

from src.appstore.errors import AuthenticationError, NotFoundError, ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from src.brand import PRODUCT_NAME

VALID_CADENCES = ("manual", "hourly", "every_6h", "daily")
CADENCE_HOURS: Dict[str, int] = {
    "hourly": 1,
    "every_6h": 6,
    "daily": 24,
}
VALID_TICKET_STATUSES = ("open", "in_progress", "resolved", "dismissed")
VALID_ALERT_SEVERITIES = ("info", "warning", "high", "critical")
VALID_TICKET_PROVIDERS = ("jira", "vestra")
WEBHOOK_SECRET_PREFIX = "vst_whsec_"
MAX_DELIVERY_LIMIT = 200
DEFAULT_DELIVERY_LIMIT = 50

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


# ------------------------------------------------------------------ helpers


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def derive_signing_key(raw_secret: str) -> bytes:
    """Derives the deterministic HMAC-SHA256 signing key from a raw webhook secret.

    Because Postgres stores only `SHA-256(raw_secret)`, signing with the ASCII
    lowercase hex digest lets clients produce verifiable `X-Vestra-Signature`
    headers without the server ever storing the plaintext secret.
    """
    return _sha256_hex(raw_secret).encode("ascii")


def sign_webhook_payload(raw_secret: str, raw_body: bytes) -> str:
    """Computes `sha256=<hex>` for `X-Vestra-Signature` over exact `raw_body` bytes."""
    mac = hmac.new(derive_signing_key(raw_secret), raw_body, hashlib.sha256).hexdigest()
    return "sha256=" + mac


def _parse_utc(stamp: str) -> datetime:
    return datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def _add_hours(stamp: str, hours: int) -> str:
    target = _parse_utc(stamp) + timedelta(hours=hours)
    return target.isoformat(timespec="seconds").replace("+00:00", "Z")


def _known_providers() -> FrozenSet[str]:
    from src.integrations.registry import PROVIDERS

    return frozenset(PROVIDERS.keys())


def _validate_provider(provider_id: Any, field: str = "provider_id") -> str:
    if not isinstance(provider_id, str) or not provider_id.strip():
        raise ValidationError("'%s' is required" % field, detail={"field": field})
    cleaned = provider_id.strip().lower()
    if cleaned not in _known_providers():
        raise ValidationError("Unknown provider '%s'" % cleaned, detail={"field": field})
    return cleaned


def _validate_non_empty_text(value: Any, field: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise ValidationError("'%s' must be text" % field, detail={"field": field})
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError("'%s' cannot be empty" % field, detail={"field": field})
    if len(cleaned) > max_length:
        raise ValidationError(
            "'%s' must be at most %d characters" % (field, max_length),
            detail={"field": field, "max_length": max_length},
        )
    return cleaned


def _validate_optional_text(value: Any, field: str, max_length: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError("'%s' must be text" % field, detail={"field": field})
    cleaned = value.strip()
    if len(cleaned) > max_length:
        raise ValidationError(
            "'%s' must be at most %d characters" % (field, max_length),
            detail={"field": field, "max_length": max_length},
        )
    return cleaned


def _shape_schedule(row: Any) -> Dict[str, Any]:
    return {
        "provider_id": str(row["provider_id"]),
        "cadence": str(row["cadence"]),
        "enabled": bool(row["enabled"]),
        "alert_on_failure": bool(row["alert_on_failure"]),
        "last_run_at": row["last_run_at"],
        "next_run_at": row["next_run_at"],
        "updated_by_user_id": row["updated_by_user_id"],
        "updated_at": row["updated_at"],
    }


def _shape_webhook(row: Any) -> Dict[str, Any]:
    """Non-secret webhook metadata (never exposes `secret_sha256`)."""
    return {
        "id": str(row["id"]),
        "provider_id": str(row["provider_id"]),
        "label": str(row["label"]),
        "secret_hint": str(row["secret_hint"]),
        "active": bool(row["active"]),
        "event_count": int(row["event_count"]),
        "last_received_at": row["last_received_at"],
        "created_by_user_id": row["created_by_user_id"],
        "created_at": row["created_at"],
        "revoked_at": row["revoked_at"],
        "ingest_path": "/api/v1/webhooks/ingest/%s" % row["id"],
    }


def _shape_delivery(row: Any) -> Dict[str, Any]:
    return {
        "id": int(row["id"]),
        "webhook_id": str(row["webhook_id"]),
        "provider_id": str(row["provider_id"]),
        "event_type": str(row["event_type"]),
        "signature_valid": bool(row["signature_valid"]),
        "status": str(row["status"]),
        "summary": str(row["summary"]),
        "received_at": row["received_at"],
    }


def _shape_ticket(row: Any) -> Dict[str, Any]:
    external_key = str(row["external_key"])
    external_url = str(row["external_url"] or "")
    external_synced = bool(external_url) and not external_key.startswith("VST-")
    return {
        "id": str(row["id"]),
        "test_id": str(row["test_id"]),
        "resource_key": str(row["resource_key"] or ""),
        "provider": str(row["provider"]),
        "external_key": external_key,
        "external_url": external_url,
        "external_synced": external_synced,
        "title": str(row["title"]),
        "status": str(row["status"]),
        "is_demo": bool(row["is_demo"]),
        "created_by_user_id": row["created_by_user_id"],
        "created_by_name": str(row["created_by_name"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _verify_webhook_auth(
    stored_secret_sha256: str,
    *,
    provided_secret: Optional[str],
    signature_header: Optional[str],
    raw_body: bytes,
) -> bool:
    """Verifies webhook credentials in constant time without storing raw secrets.

    Supported verification modes:
    1. `X-Vestra-Webhook-Secret`: raw secret whose SHA-256 hex digest matches
       `stored_secret_sha256`.
    2. `X-Vestra-Signature` (`sha256=<hex>`): HMAC-SHA256 of `raw_body` keyed
       by `stored_secret_sha256` (ASCII hex bytes or 32-byte raw digest).
    If both are supplied, both must be valid.
    """
    has_secret = provided_secret is not None and bool(str(provided_secret).strip())
    has_sig = signature_header is not None and bool(str(signature_header).strip())
    if not has_secret and not has_sig:
        return False

    if has_secret:
        candidate = _sha256_hex(str(provided_secret).strip())
        if not hmac.compare_digest(candidate, stored_secret_sha256):
            return False

    if has_sig:
        sig_value = str(signature_header).strip()
        if not sig_value.lower().startswith("sha256="):
            return False
        provided_hex = sig_value[7:].strip().lower()
        if not _HEX64_RE.match(provided_hex):
            return False
        expected_ascii = hmac.new(
            stored_secret_sha256.encode("ascii"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        expected_raw = hmac.new(
            bytes.fromhex(stored_secret_sha256),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        if not (
            hmac.compare_digest(provided_hex, expected_ascii)
            or hmac.compare_digest(provided_hex, expected_raw)
        ):
            return False

    return True


def _summarize_payload(event_type: str, payload: Any) -> str:
    """Produces a bounded, non-secret summary string for a webhook delivery."""
    parts = [event_type]
    if isinstance(payload, dict):
        action = payload.get("action")
        if isinstance(action, str) and action.strip():
            parts.append("action=%s" % action.strip()[:60])
        repo = payload.get("repository")
        if isinstance(repo, dict):
            full_name = repo.get("full_name") or repo.get("name")
            if isinstance(full_name, str) and full_name.strip():
                parts.append("repo=%s" % full_name.strip()[:80])
        elif isinstance(payload.get("resource"), str) and payload["resource"].strip():
            parts.append("resource=%s" % payload["resource"].strip()[:80])
    return "; ".join(parts)[:300]


# ------------------------------------------------------------------ outbound adapters


def _dispatch_jira_ticket(
    store: AppStore,
    org_id: str,
    config: Dict[str, Any],
    *,
    summary: str,
    description: str,
    labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    try:
        from src.integrations import outbound
    except ImportError:
        return {"created": False, "reason": "Jira connector is not configured"}
    return outbound.dispatch_jira_ticket(
        store,
        org_id,
        config,
        summary=summary,
        description=description,
        labels=labels,
    )


def _dispatch_slack_alert(
    store: AppStore,
    org_id: str,
    config: Dict[str, Any],
    *,
    title: str,
    summary: str,
    severity: str = "info",
    link_path: str = "/monitoring",
) -> Dict[str, Any]:
    try:
        from src.integrations import outbound
    except ImportError:
        return {"delivered": False, "reason": "Slack connector is not configured"}
    return outbound.dispatch_slack_alert(
        store,
        org_id,
        config,
        title=title,
        summary=summary,
        severity=severity,
        link_path=link_path,
    )


# ------------------------------------------------------------------ sync schedules


def list_schedules(store: AppStore, org_id: str) -> List[Dict[str, Any]]:
    """Lists all configured per-connector sync schedules for an organization."""
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT provider_id, cadence, enabled, alert_on_failure, "
            "last_run_at, next_run_at, updated_by_user_id, updated_at "
            "FROM integration_schedules WHERE org_id = %s ORDER BY provider_id",
            (org_id,),
        ).fetchall()
    return [_shape_schedule(row) for row in rows]


def upsert_schedule(
    store: AppStore,
    actor: Actor,
    org_id: str,
    provider_id: str,
    cadence: str,
    enabled: bool,
    alert_on_failure: bool = True,
) -> Dict[str, Any]:
    """Creates or updates a connector's sync schedule and computes `next_run_at`."""
    actor.require("connectors:manage")
    clean_provider = _validate_provider(provider_id, field="provider_id")
    if not isinstance(cadence, str) or cadence.strip() not in VALID_CADENCES:
        raise ValidationError(
            "'cadence' must be one of %s" % ", ".join(VALID_CADENCES),
            detail={"field": "cadence"},
        )
    clean_cadence = cadence.strip()
    if not isinstance(enabled, bool):
        raise ValidationError("'enabled' must be true or false", detail={"field": "enabled"})
    if not isinstance(alert_on_failure, bool):
        raise ValidationError(
            "'alert_on_failure' must be true or false",
            detail={"field": "alert_on_failure"},
        )

    now = utc_now()
    next_run_at: Optional[str] = None
    if enabled and clean_cadence in CADENCE_HOURS:
        next_run_at = _add_hours(now, CADENCE_HOURS[clean_cadence])

    with store.write(
        actor,
        "integration.schedule_updated",
        "integration_schedule",
        clean_provider,
        org_id=org_id,
        summary="Updated %s sync schedule (%s, %s)"
        % (clean_provider, clean_cadence, "enabled" if enabled else "disabled"),
        detail={
            "provider_id": clean_provider,
            "cadence": clean_cadence,
            "enabled": enabled,
            "alert_on_failure": alert_on_failure,
            "next_run_at": next_run_at,
        },
    ) as connection:
        row = connection.execute(
            "INSERT INTO integration_schedules "
            "(org_id, provider_id, cadence, enabled, alert_on_failure, next_run_at, updated_by_user_id, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
            "cadence = EXCLUDED.cadence, "
            "enabled = EXCLUDED.enabled, "
            "alert_on_failure = EXCLUDED.alert_on_failure, "
            "next_run_at = EXCLUDED.next_run_at, "
            "updated_by_user_id = EXCLUDED.updated_by_user_id, "
            "updated_at = EXCLUDED.updated_at "
            "RETURNING provider_id, cadence, enabled, alert_on_failure, "
            "last_run_at, next_run_at, updated_by_user_id, updated_at",
            (
                org_id,
                clean_provider,
                clean_cadence,
                enabled,
                alert_on_failure,
                next_run_at,
                actor.user_id,
                now,
            ),
        ).fetchone()
    return _shape_schedule(row)


# ------------------------------------------------------------------ webhooks


def list_webhooks(store: AppStore, org_id: str) -> List[Dict[str, Any]]:
    """Lists all webhook endpoints for an organization without secret digests."""
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT id, provider_id, label, secret_hint, active, event_count, "
            "last_received_at, created_by_user_id, created_at, revoked_at "
            "FROM integration_webhooks WHERE org_id = %s "
            "ORDER BY created_at DESC, id DESC",
            (org_id,),
        ).fetchall()
    return [_shape_webhook(row) for row in rows]


def create_webhook(
    store: AppStore,
    actor: Actor,
    org_id: str,
    provider_id: str,
    label: str,
) -> Dict[str, Any]:
    """Creates an inbound webhook and returns its raw `vst_whsec_...` secret once."""
    actor.require("connectors:manage")
    clean_provider = _validate_provider(provider_id, field="provider_id")
    clean_label = _validate_non_empty_text(label, "label", 200)

    webhook_id = "wh_%s" % secrets.token_hex(12)
    raw_secret = WEBHOOK_SECRET_PREFIX + secrets.token_urlsafe(32)
    secret_sha256 = _sha256_hex(raw_secret)
    secret_hint = raw_secret[-4:]
    now = utc_now()

    with store.write(
        actor,
        "integration.webhook_created",
        "integration_webhook",
        webhook_id,
        org_id=org_id,
        summary="Created %s webhook '%s'" % (clean_provider, clean_label),
        detail={"provider_id": clean_provider, "label": clean_label, "secret_hint": secret_hint},
    ) as connection:
        row = connection.execute(
            "INSERT INTO integration_webhooks "
            "(id, org_id, provider_id, label, secret_sha256, secret_hint, active, event_count, "
            "created_by_user_id, created_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, TRUE, 0, %s, %s) "
            "RETURNING id, provider_id, label, secret_hint, active, event_count, "
            "last_received_at, created_by_user_id, created_at, revoked_at",
            (
                webhook_id,
                org_id,
                clean_provider,
                clean_label,
                secret_sha256,
                secret_hint,
                actor.user_id,
                now,
            ),
        ).fetchone()

    shaped = _shape_webhook(row)
    return {
        "webhook": shaped,
        "secret": raw_secret,
        "ingest_path": shaped["ingest_path"],
        "verification": {
            "secret_header": "X-Vestra-Webhook-Secret",
            "signature_header": "X-Vestra-Signature",
            "signature_format": "sha256=HMAC_SHA256(key=sha256_hex(secret), msg=raw_body)",
        },
    }


def revoke_webhook(
    store: AppStore,
    actor: Actor,
    org_id: str,
    webhook_id: str,
) -> Dict[str, Any]:
    """Revokes an inbound webhook so future deliveries are rejected with 404."""
    actor.require("connectors:manage")
    clean_id = _validate_non_empty_text(webhook_id, "webhook_id", 120)
    now = utc_now()

    with store.write(
        actor,
        "integration.webhook_revoked",
        "integration_webhook",
        clean_id,
        org_id=org_id,
        summary="Revoked webhook '%s'" % clean_id,
        detail={"webhook_id": clean_id},
    ) as connection:
        row = connection.execute(
            "UPDATE integration_webhooks "
            "SET active = FALSE, revoked_at = COALESCE(revoked_at, %s) "
            "WHERE org_id = %s AND id = %s "
            "RETURNING id, provider_id, label, secret_hint, active, event_count, "
            "last_received_at, created_by_user_id, created_at, revoked_at",
            (now, org_id, clean_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("Webhook '%s' not found" % clean_id)
    return _shape_webhook(row)


def list_webhook_deliveries(
    store: AppStore,
    org_id: str,
    limit: int = DEFAULT_DELIVERY_LIMIT,
) -> List[Dict[str, Any]]:
    """Lists recent append-only webhook deliveries for an organization."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("'limit' must be a positive whole number", detail={"field": "limit"})
    clamped = min(limit, MAX_DELIVERY_LIMIT)
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT id, webhook_id, provider_id, event_type, signature_valid, "
            "status, summary, received_at "
            "FROM webhook_deliveries WHERE org_id = %s "
            "ORDER BY id DESC LIMIT %s",
            (org_id, clamped),
        ).fetchall()
    return [_shape_delivery(row) for row in rows]


def _enqueue_webhook_sync_job(
    store: AppStore,
    actor: Actor,
    org_id: str,
    provider_id: str,
    webhook_id: str,
    delivery_id: int,
    event_type: str,
    config: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Enqueue a provider-scoped `tests.run` job when the org has a configured connector.

    Best-effort: an accepted webhook delivery is still recorded and returns 202
    even when the connector is not configured or job enqueueing fails.
    """
    from src.config import resolve_connector_passphrase
    from src.integrations.registry import provider_configured
    from src.jobs import queue as job_queue

    effective_config = config or {}
    try:
        passphrase = resolve_connector_passphrase(effective_config)
        configured = provider_configured(
            provider_id,
            effective_config,
            org_id=org_id,
            store=store,
            passphrase=passphrase,
        )
    except Exception:
        return None
    if not configured:
        return None
    try:
        job = job_queue.enqueue_job(
            store,
            actor,
            org_id,
            "tests.run",
            {
                "mode": "live",
                "providers": [provider_id],
                "trigger": "webhook",
                "webhook_id": webhook_id,
                "delivery_id": delivery_id,
                "event_type": event_type,
            },
        )
    except Exception:
        return None
    return str(job["id"]) if isinstance(job, dict) and job.get("id") else None


def ingest_webhook(
    store: AppStore,
    webhook_id: str,
    event_type: str,
    payload: Any,
    *,
    provided_secret: Optional[str] = None,
    signature_header: Optional[str] = None,
    raw_body: bytes = b"",
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Ingests an unauthenticated inbound webhook delivery.

    Resolves the webhook under `org_id=None` via the public lookup RLS policy,
    validates active status and secret/HMAC signature, records an append-only
    `webhook_deliveries` row under the webhook's org context, bumps
    `event_count` and `last_received_at` on accepted deliveries, and enqueues a
    provider-scoped `tests.run` background job when the org has a configured
    connector for `provider_id`.
    """
    if not isinstance(webhook_id, str) or not webhook_id.strip():
        raise NotFoundError("Webhook not found or revoked")
    clean_id = webhook_id.strip()

    with store.read(org_id=None) as connection:
        hook = connection.execute(
            "SELECT id, org_id, provider_id, secret_sha256, active, revoked_at "
            "FROM integration_webhooks WHERE id = %s",
            (clean_id,),
        ).fetchone()

    if hook is None or not bool(hook["active"]) or hook["revoked_at"] is not None:
        raise NotFoundError("Webhook not found or revoked")

    target_org_id = str(hook["org_id"])
    provider_id = str(hook["provider_id"])
    stored_sha256 = str(hook["secret_sha256"])

    clean_event = (
        event_type.strip()[:120]
        if isinstance(event_type, str) and event_type.strip()
        else "webhook.event"
    )
    body_bytes = bytes(raw_body) if isinstance(raw_body, (bytes, bytearray)) else b""
    now = utc_now()
    summary = _summarize_payload(clean_event, payload)
    signature_valid = _verify_webhook_auth(
        stored_sha256,
        provided_secret=provided_secret,
        signature_header=signature_header,
        raw_body=body_bytes,
    )

    webhook_actor = Actor(
        None,
        "%s Webhook (%s)" % (PRODUCT_NAME, provider_id),
        "system",
        org_id=target_org_id,
        permissions=frozenset(),
    )

    if not signature_valid:
        with store.write(
            webhook_actor,
            "integration.webhook_rejected",
            "integration_webhook",
            clean_id,
            org_id=target_org_id,
            summary="Rejected %s webhook delivery (%s): invalid signature" % (provider_id, clean_event),
            detail={"provider_id": provider_id, "event_type": clean_event, "status": "rejected_signature"},
        ) as connection:
            connection.execute(
                "INSERT INTO webhook_deliveries "
                "(org_id, webhook_id, provider_id, event_type, signature_valid, status, summary, received_at) "
                "VALUES (%s, %s, %s, %s, FALSE, 'rejected_signature', %s, %s)",
                (target_org_id, clean_id, provider_id, clean_event, summary, now),
            )
        raise AuthenticationError("Invalid webhook signature or secret")

    with store.write(
        webhook_actor,
        "integration.webhook_received",
        "integration_webhook",
        clean_id,
        org_id=target_org_id,
        summary="Accepted %s webhook delivery (%s)" % (provider_id, clean_event),
        detail={"provider_id": provider_id, "event_type": clean_event, "status": "accepted"},
    ) as connection:
        delivery_row = connection.execute(
            "INSERT INTO webhook_deliveries "
            "(org_id, webhook_id, provider_id, event_type, signature_valid, status, summary, received_at) "
            "VALUES (%s, %s, %s, %s, TRUE, 'accepted', %s, %s) "
            "RETURNING id",
            (target_org_id, clean_id, provider_id, clean_event, summary, now),
        ).fetchone()
        connection.execute(
            "UPDATE integration_webhooks "
            "SET event_count = event_count + 1, last_received_at = %s "
            "WHERE org_id = %s AND id = %s",
            (now, target_org_id, clean_id),
        )

    delivery_id = int(delivery_row["id"])
    job_id = _enqueue_webhook_sync_job(
        store,
        webhook_actor,
        target_org_id,
        provider_id,
        clean_id,
        delivery_id,
        clean_event,
        config=config,
    )

    return {
        "accepted": True,
        "delivery_id": delivery_id,
        "webhook_id": clean_id,
        "provider_id": provider_id,
        "event_type": clean_event,
        "received_at": now,
        "job_id": job_id,
    }


# ------------------------------------------------------------------ remediation tickets


def list_remediation_tickets(
    store: AppStore,
    org_id: str,
    test_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Lists remediation tickets for an organization, optionally filtered by `test_id`."""
    with store.read(org_id=org_id) as connection:
        if test_id is not None and str(test_id).strip():
            rows = connection.execute(
                "SELECT id, test_id, resource_key, provider, external_key, external_url, "
                "title, status, is_demo, created_by_user_id, created_by_name, created_at, updated_at "
                "FROM remediation_tickets WHERE org_id = %s AND test_id = %s "
                "ORDER BY created_at DESC, id DESC",
                (org_id, str(test_id).strip()),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT id, test_id, resource_key, provider, external_key, external_url, "
                "title, status, is_demo, created_by_user_id, created_by_name, created_at, updated_at "
                "FROM remediation_tickets WHERE org_id = %s "
                "ORDER BY created_at DESC, id DESC",
                (org_id,),
            ).fetchall()
    return [_shape_ticket(row) for row in rows]


def create_remediation_ticket(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    *,
    test_id: str,
    title: str,
    description: str = "",
    resource_key: str = "",
    provider: str = "jira",
    is_demo: bool = False,
) -> Dict[str, Any]:
    """Creates a remediation ticket, pushing to Jira when configured.

    When Jira is not configured (or declines creation), Vestra stores an honest
    internal tracking ticket (`VST-<short>`) with `external_synced: False` and
    a clear `sync_note`.
    """
    actor.require("evidence:write")
    clean_test_id = _validate_non_empty_text(test_id, "test_id", 200)
    clean_title = _validate_non_empty_text(title, "title", 240)
    clean_description = _validate_optional_text(description, "description", 4000)
    clean_resource_key = _validate_optional_text(resource_key, "resource_key", 240)
    if not isinstance(provider, str) or provider.strip().lower() not in VALID_TICKET_PROVIDERS:
        raise ValidationError(
            "'provider' must be one of %s" % ", ".join(VALID_TICKET_PROVIDERS),
            detail={"field": "provider"},
        )
    clean_provider = provider.strip().lower()
    if not isinstance(is_demo, bool):
        raise ValidationError("'is_demo' must be true or false", detail={"field": "is_demo"})

    external_key = ""
    external_url = ""
    external_synced = False
    sync_note = "Tracked internally in %s." % PRODUCT_NAME

    if clean_provider == "jira" and not is_demo:
        ticket_body = clean_description or (
            "Remediation ticket created from %s for test %s." % (PRODUCT_NAME, clean_test_id)
        )
        if clean_resource_key:
            ticket_body = "%s\n\nResource: %s" % (ticket_body, clean_resource_key)
        labels = ["vestra", "compliance", clean_test_id[:48]]
        try:
            dispatch = _dispatch_jira_ticket(
                store,
                org_id,
                config or {},
                summary=clean_title,
                description=ticket_body,
                labels=labels,
            )
        except Exception as exc:
            dispatch = {"created": False, "reason": "Jira dispatch failed: %s" % type(exc).__name__}

        if isinstance(dispatch, dict) and dispatch.get("created") and dispatch.get("external_key"):
            external_key = str(dispatch["external_key"]).strip()[:120]
            external_url = str(dispatch.get("external_url") or "").strip()[:500]
            external_synced = True
            sync_note = "Created in Jira as %s." % external_key
        else:
            reason = str((dispatch or {}).get("reason") or "Jira connector is not configured")
            external_key = "VST-%s" % secrets.token_hex(3).upper()
            external_url = ""
            external_synced = False
            sync_note = "Tracked internally in %s (%s)." % (PRODUCT_NAME, reason)
    else:
        external_key = "VST-%s" % secrets.token_hex(3).upper()
        external_url = ""
        external_synced = False
        if is_demo:
            sync_note = "Demo ticket tracked internally in %s." % PRODUCT_NAME

    ticket_id = "tkt_%s" % secrets.token_hex(12)
    now = utc_now()

    with store.write(
        actor,
        "integration.ticket_created",
        "remediation_ticket",
        ticket_id,
        org_id=org_id,
        summary="Created remediation ticket %s for %s" % (external_key, clean_test_id),
        detail={
            "test_id": clean_test_id,
            "resource_key": clean_resource_key,
            "provider": clean_provider,
            "external_key": external_key,
            "external_synced": external_synced,
            "is_demo": is_demo,
        },
    ) as connection:
        row = connection.execute(
            "INSERT INTO remediation_tickets "
            "(id, org_id, test_id, resource_key, provider, external_key, external_url, "
            "title, status, is_demo, created_by_user_id, created_by_name, created_at, updated_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'open', %s, %s, %s, %s, %s) "
            "RETURNING id, test_id, resource_key, provider, external_key, external_url, "
            "title, status, is_demo, created_by_user_id, created_by_name, created_at, updated_at",
            (
                ticket_id,
                org_id,
                clean_test_id,
                clean_resource_key,
                clean_provider,
                external_key,
                external_url,
                clean_title,
                is_demo,
                actor.user_id,
                actor.name,
                now,
                now,
            ),
        ).fetchone()

    shaped = _shape_ticket(row)
    shaped["external_synced"] = external_synced
    shaped["sync_note"] = sync_note
    return shaped


def update_remediation_ticket_status(
    store: AppStore,
    actor: Actor,
    org_id: str,
    ticket_id: str,
    status: str,
) -> Dict[str, Any]:
    """Transitions a remediation ticket's workflow status."""
    actor.require("evidence:write")
    clean_id = _validate_non_empty_text(ticket_id, "ticket_id", 120)
    if not isinstance(status, str) or status.strip() not in VALID_TICKET_STATUSES:
        raise ValidationError(
            "'status' must be one of %s" % ", ".join(VALID_TICKET_STATUSES),
            detail={"field": "status"},
        )
    clean_status = status.strip()
    now = utc_now()

    with store.write(
        actor,
        "integration.ticket_status_updated",
        "remediation_ticket",
        clean_id,
        org_id=org_id,
        summary="Updated remediation ticket '%s' status to %s" % (clean_id, clean_status),
        detail={"ticket_id": clean_id, "status": clean_status},
    ) as connection:
        row = connection.execute(
            "UPDATE remediation_tickets "
            "SET status = %s, updated_at = %s "
            "WHERE org_id = %s AND id = %s "
            "RETURNING id, test_id, resource_key, provider, external_key, external_url, "
            "title, status, is_demo, created_by_user_id, created_by_name, created_at, updated_at",
            (clean_status, now, org_id, clean_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("Remediation ticket '%s' not found" % clean_id)
    return _shape_ticket(row)


# ------------------------------------------------------------------ Slack alerting


def send_test_slack_alert(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    *,
    title: str,
    summary: str,
    severity: str = "info",
) -> Dict[str, Any]:
    """Dispatches a Vestra Slack drift or test alert and records an audit event."""
    actor.require("evidence:write")
    clean_title = _validate_non_empty_text(title, "title", 200)
    clean_summary = _validate_non_empty_text(summary, "summary", 2000)
    if not isinstance(severity, str) or severity.strip().lower() not in VALID_ALERT_SEVERITIES:
        raise ValidationError(
            "'severity' must be one of %s" % ", ".join(VALID_ALERT_SEVERITIES),
            detail={"field": "severity"},
        )
    clean_severity = severity.strip().lower()

    try:
        dispatch = _dispatch_slack_alert(
            store,
            org_id,
            config or {},
            title=clean_title,
            summary=clean_summary,
            severity=clean_severity,
            link_path="/monitoring",
        )
    except Exception as exc:
        dispatch = {"delivered": False, "reason": "Slack dispatch failed: %s" % type(exc).__name__}

    delivered = bool(isinstance(dispatch, dict) and dispatch.get("delivered"))
    reason = "" if delivered else str((dispatch or {}).get("reason") or "Slack connector is not configured")

    with store.write(
        actor,
        "integration.alert_dispatched",
        "remediation_ticket",
        "slack-alert",
        org_id=org_id,
        summary="Dispatched %s Slack alert '%s' (%s)" % (
            PRODUCT_NAME,
            clean_title[:100],
            "delivered" if delivered else "not delivered",
        ),
        detail={
            "provider": "slack",
            "severity": clean_severity,
            "delivered": delivered,
            "reason": reason[:200],
        },
    ):
        pass

    result: Dict[str, Any] = {
        "delivered": delivered,
        "provider": "slack",
        "severity": clean_severity,
        "title": clean_title,
        "reason": reason,
    }
    if isinstance(dispatch, dict):
        channel_value = dispatch.get("channel_id") or dispatch.get("channel")
        if channel_value is not None:
            result["channel_id"] = channel_value
        if dispatch.get("ts") is not None:
            result["ts"] = dispatch["ts"]
        if dispatch.get("link_url") is not None:
            result["link_url"] = dispatch["link_url"]
    return result
