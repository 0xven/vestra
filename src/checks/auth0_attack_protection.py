"""PCI DSS 8.3.4 / SOC 2 CC6.1, CC6.6: Auth0 attack protection controls.

Evaluates Auth0 tenant attack protection settings:
1. Brute-force protection is enabled with a blocking shield and max_attempts <= 10.
2. Suspicious IP throttling is enabled with a blocking shield.
3. Breached credential detection is enabled with an active shield.

Missing or unreadable attack protection sections return `check_failed` rather
than silently passing so missing `read:attack_protection` scope is surfaced.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.3.4"
CHECK_MODULE = "auth0_attack_protection"
MAX_ALLOWED_ATTEMPTS = 10
SCOPE = (
    "Auth0 tenant attack protection controls (brute-force lockout threshold, "
    "suspicious IP throttling, and breached credential detection)"
)
ENDPOINTS = [
    "GET /api/v2/attack-protection/brute-force-protection",
    "GET /api/v2/attack-protection/suspicious-ip-throttling",
    "GET /api/v2/attack-protection/breached-password-detection",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Auth0 attack protection and brute-force lockout enabled",
    "description": (
        "Verifies that Auth0 brute-force protection (at most 10 invalid attempts with blocking), "
        "suspicious IP throttling, and breached credential detection are enabled."
    ),
    "category": "Identity & Access",
    "provider": "auth0",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Auth0 Dashboard and navigate to Security > Attack Protection.",
        "Enable Brute-force Protection with Maximum Attempts set to 10 or fewer and the Block shield active.",
        "Enable Suspicious IP Throttling (with blocking) and Breached Credential Detection.",
        "Re-run the Auth0 checks in Vestra to confirm all three attack protection controls pass.",
    ],
}


def _shields(section: Dict[str, Any]) -> List[str]:
    raw = section.get("shields")
    if not isinstance(raw, list):
        return []
    return [str(item).strip().lower() for item in raw if str(item).strip()]


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        protection = client.get_attack_protection()
        if not isinstance(protection, dict):
            raise IntegrationError("Auth0 client returned an invalid attack protection payload", kind="malformed_response")

        required_sections = ("brute_force", "suspicious_ip_throttling", "breached_credentials")
        missing_sections = [key for key in required_sections if not isinstance(protection.get(key), dict)]
        domain = str(getattr(client, "domain", "unknown"))

        if missing_sections:
            evidence = {
                "scope": SCOPE,
                "domain": domain,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "missing_sections": missing_sections,
                "entities": [],
                "lists_truncated": False,
                "endpoints": list(ENDPOINTS),
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="Auth0 attack protection payload omitted required section(s): %s; check read:attack_protection scope"
                % ", ".join(missing_sections),
                summary="Nothing to evaluate; incomplete Auth0 attack protection data",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        # 1. Brute-force protection (PCI 8.3.4: lockout after at most 10 invalid attempts)
        bf = protection["brute_force"]
        bf_enabled = bf.get("enabled") is True
        bf_shields = _shields(bf)
        raw_attempts = bf.get("max_attempts")
        attempts = raw_attempts if isinstance(raw_attempts, int) and not isinstance(raw_attempts, bool) else None
        bf_reasons: List[str] = []
        if not bf_enabled:
            bf_reasons.append("Brute-force protection is disabled")
        if attempts is None or attempts <= 0 or attempts > MAX_ALLOWED_ATTEMPTS:
            bf_reasons.append(
                "Brute-force max_attempts is %s (must be between 1 and %d)"
                % ("unset" if attempts is None else attempts, MAX_ALLOWED_ATTEMPTS)
            )
        if "block" not in bf_shields:
            bf_reasons.append("Brute-force protection does not enable the block shield")

        bf_entity = {
            "id": "brute_force_protection",
            "name": "Auth0 Brute-Force Protection",
            "resource_type": "attack_protection_policy",
            "status": "failing" if bf_reasons else "passing",
            "enabled": bf_enabled,
            "max_attempts": attempts,
            "shields": bf_shields,
            "reason": "; ".join(bf_reasons),
        }
        (failing_entities if bf_reasons else passing_entities).append(bf_entity)

        # 2. Suspicious IP throttling
        sip = protection["suspicious_ip_throttling"]
        sip_enabled = sip.get("enabled") is True
        sip_shields = _shields(sip)
        sip_reasons: List[str] = []
        if not sip_enabled:
            sip_reasons.append("Suspicious IP throttling is disabled")
        if "block" not in sip_shields:
            sip_reasons.append("Suspicious IP throttling does not enable the block shield")

        sip_entity = {
            "id": "suspicious_ip_throttling",
            "name": "Auth0 Suspicious IP Throttling",
            "resource_type": "attack_protection_policy",
            "status": "failing" if sip_reasons else "passing",
            "enabled": sip_enabled,
            "shields": sip_shields,
            "reason": "; ".join(sip_reasons),
        }
        (failing_entities if sip_reasons else passing_entities).append(sip_entity)

        # 3. Breached credential detection
        bcd = protection["breached_credentials"]
        bcd_enabled = bcd.get("enabled") is True
        bcd_shields = _shields(bcd)
        bcd_reasons: List[str] = []
        if not bcd_enabled:
            bcd_reasons.append("Breached credential detection is disabled")
        if not bcd_shields:
            bcd_reasons.append("Breached credential detection has no active shields configured")

        bcd_entity = {
            "id": "breached_credential_detection",
            "name": "Auth0 Breached Credential Detection",
            "resource_type": "attack_protection_policy",
            "status": "failing" if bcd_reasons else "passing",
            "enabled": bcd_enabled,
            "shields": bcd_shields,
            "reason": "; ".join(bcd_reasons),
        }
        (failing_entities if bcd_reasons else passing_entities).append(bcd_entity)

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "domain": domain,
            "max_allowed_attempts": MAX_ALLOWED_ATTEMPTS,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": list(ENDPOINTS),
        }

        if not failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "pass",
                checked_at,
                evidence,
                summary="All %d Auth0 attack protection controls are enabled and enforce lockout thresholds" % total,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d Auth0 attack protection control(s) failed baseline requirements"
            % (len(failing_entities), total),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Auth0 attack protection could not be checked",
        )
