"""PCI DSS 3.4.1 / SOC 2 CC6.1, C1.1: Sentry enforces org 2FA and sensitive data scrubbing.

Reads Sentry organization security configuration
(`GET /api/0/organizations/{organization_slug}/`) and verifies four baseline
controls:
  - `require2FA`: organization-wide two-factor authentication enforcement
  - `dataScrubber`: server-side sensitive data scrubber enabled
  - `dataScrubberDefaults`: default scrubbing rules for payment card and auth values
  - `scrubIPAddresses`: client IP address anonymization enabled

If the organization response omits all four fields, returns `check_failed`
rather than a false fail or pass because the token may lack organization read
visibility.
"""

from typing import Any, Dict, List, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "3.4.1"
CHECK_MODULE = "sentry_org_security_controls"
SCOPE = (
    "Sentry organization security settings for member 2FA enforcement, "
    "server-side sensitive data scrubbing, default scrubbing rules, and IP scrubbing"
)
ENDPOINTS = ["GET /api/0/organizations/{organization_slug}/"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Sentry organization enforces 2FA and sensitive data scrubbing",
    "description": (
        "Verifies that the Sentry organization requires two-factor authentication "
        "for all members and enables server-side sensitive data scrubbing, default "
        "scrubbing rules, and client IP scrubbing."
    ),
    "category": "Observability & Logging",
    "provider": "sentry",
    "sla_hours": 48,
    "remediation_steps": [
        "Open Sentry Organization Settings > Security & Privacy.",
        "Enable Require Two-Factor Authentication for all organization members.",
        "Turn on Data Scrubber, Use Default Scrubbers, and Prevent Storing of IP Addresses so sensitive telemetry is stripped before storage.",
        "Re-run the Sentry checks in Vestra to verify all four organization privacy and access controls.",
    ],
}

REQUIRED_CONTROLS: Tuple[Tuple[str, str, str], ...] = (
    (
        "require2FA",
        "Require Two-Factor Authentication",
        "Organization does not enforce two-factor authentication for members",
    ),
    (
        "dataScrubber",
        "Server-Side Data Scrubber",
        "Organization server-side sensitive data scrubber is disabled",
    ),
    (
        "dataScrubberDefaults",
        "Default Sensitive Data Scrubbers",
        "Organization default sensitive data scrubbing rules are disabled",
    ),
    (
        "scrubIPAddresses",
        "Scrub Client IP Addresses",
        "Organization does not scrub client IP addresses before storing events",
    ),
)


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        org = client.get_organization()
        if not isinstance(org, dict):
            raise IntegrationError("Sentry organization lookup did not return an object", kind="malformed_response")

        present_fields = [key for key, _label, _msg in REQUIRED_CONTROLS if key in org and org.get(key) is not None]
        if not present_fields:
            evidence = {
                "scope": SCOPE,
                "organization_slug": str(org.get("slug") or getattr(client, "organization_slug", "")),
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "entities": [],
                "lists_truncated": False,
                "endpoints": ENDPOINTS,
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="Sentry organization payload omitted all security settings; verify org:read scope and organization slug",
                summary="Nothing to evaluate; Sentry organization security fields were not returned",
            )

        org_slug = str(org.get("slug") or getattr(client, "organization_slug", "sentry-org"))
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for key, label, failure_msg in REQUIRED_CONTROLS:
            value = org.get(key)
            entity_id = "%s:%s" % (org_slug, key)
            if value is True:
                passing_entities.append({
                    "id": entity_id,
                    "name": "%s (%s)" % (label, org_slug),
                    "resource_type": "sentry_org_setting",
                    "status": "passing",
                    "setting": key,
                    "enabled": True,
                    "reason": "",
                })
            else:
                reason = (
                    "Setting '%s' was not returned by the Sentry API" % key
                    if value is None
                    else failure_msg
                )
                failing_entities.append({
                    "id": entity_id,
                    "name": "%s (%s)" % (label, org_slug),
                    "resource_type": "sentry_org_setting",
                    "status": "failing",
                    "setting": key,
                    "enabled": False,
                    "reason": reason,
                })

        total = len(REQUIRED_CONTROLS)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "organization_slug": org_slug,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Sentry organization security control(s) are not enabled for %s"
                % (len(failing_entities), total, org_slug),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Sentry organization security controls are enabled for %s" % (total, org_slug),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Sentry organization security controls could not be checked",
        )
