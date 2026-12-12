"""PCI DSS 2.2.1 / SOC 2 CC6.8: Jamf Pro endpoint OS and security compliance.

Evaluates every managed computer in Jamf Pro against four baseline controls:
1. Active Jamf remote management and MDM capability.
2. Recent inventory contact within 30 days (`lastContactTime` / `reportDate`).
3. Supported macOS release (>= 14.0).
4. System Integrity Protection (SIP) and Gatekeeper not disabled.

An empty computer inventory returns `check_failed` rather than a false pass.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "2.2.1"
CHECK_MODULE = "jamf_endpoint_compliance"
STALE_CONTACT_DAYS = 30
MIN_MACOS_VERSION: Tuple[int, int] = (14, 0)
SCOPE = "MDM management state, 30-day inventory contact, supported macOS versions, and SIP/Gatekeeper posture in Jamf Pro"
ENDPOINTS = [
    "GET /api/v1/computers-inventory?section=GENERAL&section=OPERATING_SYSTEM&section=SECURITY",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Jamf Pro managed computers meet OS and hardening baselines",
    "description": (
        "Verifies that every Jamf Pro managed computer maintains active MDM management, "
        "reported inventory within 30 days, runs macOS 14 or newer, and keeps SIP and Gatekeeper enabled."
    ),
    "category": "Endpoint Security",
    "provider": "jamf",
    "sla_hours": 48,
    "remediation_steps": [
        "Open Jamf Pro and inspect each flagged computer's Operating System, Security, and Management tabs.",
        "Push managed macOS software updates to upgrade computers running unsupported macOS releases.",
        "Re-enable System Integrity Protection and Gatekeeper via policy, and retire stale or unmanaged hardware.",
        "Re-run the Jamf Pro checks in Vestra after computers submit a fresh inventory update.",
    ],
}


def _parse_iso(stamp: Any) -> Optional[datetime]:
    if not stamp:
        return None
    text = str(stamp).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_version(raw: Any) -> Optional[Tuple[int, int]]:
    text = str(raw or "").strip()
    if not text:
        return None
    parts = text.split(".")
    try:
        major = int(parts[0])
        minor = int(parts[1]) if len(parts) > 1 else 0
    except ValueError:
        return None
    return major, minor


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=STALE_CONTACT_DAYS)
    try:
        computers = client.list_computers()
        if not isinstance(computers, list) or not all(isinstance(c, dict) for c in computers):
            raise IntegrationError("Jamf Pro computer inventory did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for computer in computers:
            comp_id = str(computer.get("id") or "unknown")
            general = computer.get("general") if isinstance(computer.get("general"), dict) else {}
            os_info = computer.get("operatingSystem") if isinstance(computer.get("operatingSystem"), dict) else {}
            security = computer.get("security") if isinstance(computer.get("security"), dict) else {}

            comp_name = str(general.get("name") or comp_id)
            remote_mgmt = general.get("remoteManagement") if isinstance(general.get("remoteManagement"), dict) else {}
            mdm_capable = general.get("mdmCapable") if isinstance(general.get("mdmCapable"), dict) else {}
            contact_raw = general.get("lastContactTime") or general.get("reportDate")
            os_version_raw = str(os_info.get("version") or "").strip()
            sip_status = str(security.get("sipStatus") or "").strip().upper()
            gatekeeper_status = str(security.get("gatekeeperStatus") or "").strip().upper()

            reasons: List[str] = []
            if remote_mgmt.get("managed") is False:
                reasons.append("computer is not Jamf-managed")
            if mdm_capable.get("capable") is False:
                reasons.append("MDM management is not active")

            contact_dt = _parse_iso(contact_raw)
            if contact_dt is None:
                reasons.append("no inventory contact timestamp recorded")
            elif contact_dt < cutoff:
                age_days = max(0, int((now - contact_dt).total_seconds() // 86400))
                reasons.append("last contact was %d days ago (limit %d days)" % (age_days, STALE_CONTACT_DAYS))

            parsed_ver = _parse_version(os_version_raw)
            if parsed_ver is None:
                reasons.append("macOS version is missing or unreadable")
            elif parsed_ver < MIN_MACOS_VERSION:
                reasons.append(
                    "macOS %s is below minimum baseline %d.%d"
                    % (os_version_raw, MIN_MACOS_VERSION[0], MIN_MACOS_VERSION[1])
                )

            if sip_status == "DISABLED":
                reasons.append("System Integrity Protection (SIP) is disabled")
            if gatekeeper_status == "DISABLED":
                reasons.append("Gatekeeper is disabled")

            entity: Dict[str, Any] = {
                "id": comp_id,
                "name": comp_name,
                "resource_type": "jamf_computer",
                "os_version": os_version_raw or None,
                "last_contact": contact_raw,
                "sip_status": sip_status or None,
                "gatekeeper_status": gatekeeper_status or None,
            }
            if reasons:
                entity["status"] = "failing"
                entity["reason"] = "; ".join(reasons)
                failing_entities.append(entity)
            else:
                entity["status"] = "passing"
                entity["reason"] = ""
                passing_entities.append(entity)

        total = len(computers)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": list(ENDPOINTS),
            "domain": getattr(client, "domain", "unknown"),
            "stale_after_days": STALE_CONTACT_DAYS,
            "min_macos_major": MIN_MACOS_VERSION[0],
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No Jamf Pro managed computers were returned, so endpoint compliance cannot be verified; verify Read Computers API privilege",
                summary="Nothing to evaluate; no Jamf Pro computers returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Jamf Pro managed computer(s) failed endpoint compliance"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Jamf Pro managed computer(s) meet OS, check-in, and hardening baselines" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Jamf Pro endpoint compliance could not be checked",
        )
