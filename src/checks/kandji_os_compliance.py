"""PCI DSS 2.2.1, 6.3.3 / SOC 2 CC6.8: Kandji managed device OS and MDM compliance.

Evaluates every active Kandji managed device against three hardening criteria:
1. Active MDM management (`mdm_enabled` is not False and `is_missing` is not True).
2. Recent check-in within 30 days (`last_check_in`).
3. Supported OS version baseline (macOS >= 14.0, iOS/iPadOS/tvOS >= 17.0, visionOS >= 1.0).

An empty active-device inventory returns `check_failed` rather than a pass.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "2.2.1"
CHECK_MODULE = "kandji_os_compliance"
STALE_CHECKIN_DAYS = 30
MIN_OS_VERSIONS: Dict[str, Tuple[int, int]] = {
    "mac": (14, 0),
    "macos": (14, 0),
    "iphone": (17, 0),
    "ipad": (17, 0),
    "ios": (17, 0),
    "ipados": (17, 0),
    "tvos": (17, 0),
    "visionos": (1, 0),
}
SCOPE = "MDM enrollment health, 30-day check-in freshness, and supported OS versions across active Kandji devices"
ENDPOINTS = [
    "GET /api/v1/devices",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Kandji managed devices run supported OS versions and check in",
    "description": (
        "Verifies that every active Kandji managed device maintains active MDM "
        "enrollment, checked in within the last 30 days, and runs a supported OS version."
    ),
    "category": "Endpoint Security",
    "provider": "kandji",
    "sla_hours": 48,
    "remediation_steps": [
        "Open the Kandji admin console and review each flagged device's OS version and last check-in timestamp.",
        "Apply Kandji Managed OS policies to upgrade endpoints running unsupported operating system releases.",
        "Re-enroll devices with disabled MDM profiles or retire decommissioned hardware that stopped checking in.",
        "Re-run the Kandji checks in Vestra once devices report updated OS compliance.",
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
    cutoff = now - timedelta(days=STALE_CHECKIN_DAYS)
    try:
        devices = client.list_devices()
        if not isinstance(devices, list) or not all(isinstance(d, dict) for d in devices):
            raise IntegrationError("Kandji device list lookup did not return a valid list", kind="malformed_response")

        active_devices = [d for d in devices if d.get("is_removed") is not True]
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for device in active_devices:
            device_id = str(device.get("device_id") or device.get("id") or "unknown")
            device_name = str(device.get("device_name") or device_id)
            platform = str(device.get("platform") or "Mac")
            platform_key = platform.strip().lower()
            os_version_raw = str(device.get("os_version") or "").strip()
            last_check_in_raw = device.get("last_check_in")

            reasons: List[str] = []
            if device.get("mdm_enabled") is False:
                reasons.append("MDM management is disabled")
            if device.get("is_missing") is True:
                reasons.append("device is marked missing in Kandji")

            check_in_dt = _parse_iso(last_check_in_raw)
            if check_in_dt is None:
                reasons.append("no check-in timestamp recorded")
            elif check_in_dt < cutoff:
                age_days = max(0, int((now - check_in_dt).total_seconds() // 86400))
                reasons.append("last check-in was %d days ago (limit %d days)" % (age_days, STALE_CHECKIN_DAYS))

            min_ver = MIN_OS_VERSIONS.get(platform_key, (14, 0))
            parsed_ver = _parse_version(os_version_raw)
            if parsed_ver is None:
                reasons.append("OS version is missing or unreadable")
            elif parsed_ver < min_ver:
                reasons.append(
                    "OS version %s is below minimum baseline %d.%d"
                    % (os_version_raw, min_ver[0], min_ver[1])
                )

            entity: Dict[str, Any] = {
                "id": device_id,
                "name": device_name,
                "resource_type": "kandji_device",
                "platform": platform,
                "os_version": os_version_raw or None,
                "last_check_in": last_check_in_raw,
            }
            if reasons:
                entity["status"] = "failing"
                entity["reason"] = "; ".join(reasons)
                failing_entities.append(entity)
            else:
                entity["status"] = "passing"
                entity["reason"] = ""
                passing_entities.append(entity)

        total = len(active_devices)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": list(ENDPOINTS),
            "subdomain": getattr(client, "subdomain", "unknown"),
            "stale_after_days": STALE_CHECKIN_DAYS,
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
                error="No active Kandji managed devices were returned, so OS compliance cannot be verified; check API token permissions",
                summary="Nothing to evaluate; no active Kandji devices returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Kandji managed device(s) failed OS or MDM compliance"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d active Kandji managed device(s) run supported OS versions and checked in within %d days"
            % (total, STALE_CHECKIN_DAYS),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Kandji managed device OS compliance could not be checked",
        )
