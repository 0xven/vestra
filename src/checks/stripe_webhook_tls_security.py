"""PCI DSS 4.2.1 / SOC 2 CC6.7: Stripe webhook endpoints enforce HTTPS transport security.

Lists configured Stripe webhook endpoints via `GET /v1/webhook_endpoints` and
verifies that every enabled endpoint delivers events exclusively over HTTPS to
a valid public DNS hostname without embedded credentials or deprecated legacy
API versions.
"""

import re
import urllib.parse
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError
from src.integrations.http import validate_public_https_host

CONTROL_ID = "4.2.1"
CHECK_MODULE = "stripe_webhook_tls_security"
MIN_API_VERSION_YEAR = 2020
SCOPE = (
    "Enabled Stripe webhook endpoints must use HTTPS targeting valid public DNS hostnames "
    "without embedded credentials or legacy pre-2020 API versions"
)
ENDPOINTS = [
    "GET /v1/webhook_endpoints",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Stripe webhook endpoints enforce HTTPS and safe public destinations",
    "description": (
        "Verifies that every enabled Stripe webhook endpoint uses HTTPS with a public DNS host, "
        "omits embedded URL credentials, and runs on a current Stripe API version."
    ),
    "category": "Payments & Billing",
    "provider": "stripe",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Stripe Dashboard and navigate to Developers > Webhooks to inspect each flagged endpoint.",
        "Replace any plaintext HTTP webhook URL with an HTTPS endpoint enforcing TLS 1.2 or higher and strip embedded credentials.",
        "Disable or delete obsolete test, localhost, or private-network webhook endpoints and upgrade legacy API versions.",
        "Re-run the Stripe checks in Vestra to confirm webhook transport security.",
    ],
}

_API_YEAR_RE = re.compile(r"^(\d{4})-\d{2}-\d{2}")


def _safe_display_url(raw_url: str) -> str:
    """Return a sanitized display URL stripping any embedded userinfo or query parameters."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return ""
    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return "[invalid-url]"
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if not scheme or not host:
        return cleaned.split("?", 1)[0][:200]
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host if port is None else "%s:%d" % (host, port)
    path = parts.path or ""
    return ("%s://%s%s" % (scheme, netloc, path))[:200]


def _legacy_api_version_reason(api_version: str) -> Optional[str]:
    if not api_version:
        return None
    match = _API_YEAR_RE.match(api_version)
    if not match:
        return None
    year = int(match.group(1))
    if year < MIN_API_VERSION_YEAR:
        return "pinned to legacy Stripe API version %s (upgrade to %d or newer)" % (api_version, MIN_API_VERSION_YEAR)
    return None


def _evaluate_webhook_url(raw_url: str) -> List[str]:
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return ["webhook endpoint URL is empty"]
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return ["webhook endpoint URL contains whitespace or control characters"]

    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return ["webhook endpoint URL could not be parsed"]

    reasons: List[str] = []
    scheme = (parts.scheme or "").lower()
    if scheme != "https":
        reasons.append("uses insecure scheme '%s' instead of HTTPS" % (scheme or "missing"))
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        reasons.append("URL contains embedded userinfo credentials")
    if not parts.hostname:
        reasons.append("URL omits a valid destination hostname")
    else:
        try:
            validate_public_https_host(parts.hostname, label="Webhook destination host")
        except IntegrationError:
            reasons.append("destination host is not a valid public DNS hostname")
    return reasons


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        endpoints = client.list_webhook_endpoints()
        if not isinstance(endpoints, list) or not all(isinstance(ep, dict) for ep in endpoints):
            raise IntegrationError(
                "Stripe webhook endpoint lookup did not return a valid list",
                kind="malformed_response",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        disabled_skipped = 0

        for ep in endpoints:
            ep_status = str(ep.get("status") or "enabled").strip().lower()
            if ep_status == "disabled":
                disabled_skipped += 1
                continue

            ep_id = str(ep.get("id") or "unknown").strip()
            raw_url = str(ep.get("url") or "").strip()
            safe_url = _safe_display_url(raw_url)
            api_version = str(ep.get("api_version") or "").strip()
            enabled_events = ep.get("enabled_events")

            reasons = _evaluate_webhook_url(raw_url)
            version_issue = _legacy_api_version_reason(api_version)
            if version_issue:
                reasons.append(version_issue)
            if isinstance(enabled_events, list) and len(enabled_events) == 0:
                reasons.append("webhook endpoint subscribes to zero events")

            entity_base = {
                "id": ep_id,
                "name": safe_url or ep_id,
                "resource_type": "stripe_webhook_endpoint",
                "url": safe_url,
                "api_version": api_version or "account_default",
            }
            if reasons:
                failing_entities.append({
                    **entity_base,
                    "status": "failing",
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    **entity_base,
                    "status": "passing",
                    "reason": "",
                })

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "disabled_skipped": disabled_skipped,
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "No enabled Stripe webhook endpoints were returned; verify restricted key includes "
                    "Webhook Endpoints Read permission or configure production webhook endpoints"
                ),
                summary="Nothing to evaluate; no enabled Stripe webhook endpoints returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d enabled Stripe webhook endpoints failed HTTPS or destination security checks"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d enabled Stripe webhook endpoints enforce HTTPS to valid public hostnames" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Stripe webhook TLS security could not be checked",
        )
