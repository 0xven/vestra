"""PCI DSS 3.5.1 / SOC 2 CC6.8: Kandji managed device full-disk encryption.

Lists every active Kandji managed device and inspects its device details to
confirm FileVault (macOS) or hardware/passcode data protection (iOS/iPadOS) is
enabled.

An empty active-device list returns `check_failed` rather than a false pass so
missing API token permissions cannot appear compliant.
"""

from typing import Any, Dict, List, Optional, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "3.5.1"
CHECK_MODULE = "kandji_device_encryption"
SCOPE = "Full-disk encryption (FileVault / hardware encryption) across all active Kandji managed devices"
ENDPOINTS = [
    "GET /api/v1/devices",
    "GET /api/v1/devices/{device_id}/details",
]
MOBILE_PLATFORMS = frozenset({"iphone", "ipad", "ios", "ipados", "tvos", "visionos"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Kandji managed devices enforce full-disk encryption",
    "description": (
        "Verifies that every active Kandji managed Apple device has FileVault disk "
        "encryption (macOS) or hardware data protection enabled."
    ),
    "category": "Endpoint Security",
    "provider": "kandji",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Kandji admin console and inspect each flagged device under Devices > Security.",
        "Assign a FileVault Library Item to all macOS blueprints and enforce personal recovery key escrow.",
        "Confirm device check-in completes after enabling encryption, or retire lost and decommissioned hardware.",
        "Re-run the Kandji checks in Vestra to verify 100% managed endpoint encryption coverage.",
    ],
}


def _evaluate_encryption(device: Dict[str, Any], details: Dict[str, Any]) -> Tuple[bool, str, Optional[bool]]:
    platform = str(device.get("platform") or (details.get("general") or {}).get("platform") or "Mac").strip().lower()
    filevault = details.get("filevault") if isinstance(details.get("filevault"), dict) else {}
    sec_info = details.get("security_information") if isinstance(details.get("security_information"), dict) else {}

    fv_enabled = filevault.get("filevault_enabled")
    if fv_enabled is None:
        fv_enabled = details.get("filevault_enabled")
    prk_escrowed = filevault.get("filevault_prk_escrowed")

    if platform in MOBILE_PLATFORMS:
        passcode_present = sec_info.get("passcode_present")
        hw_enc = sec_info.get("hardware_encryption_enabled")
        if fv_enabled is True or passcode_present is True or hw_enc is True:
            return True, "", prk_escrowed if isinstance(prk_escrowed, bool) else None
        return False, "Mobile device passcode or hardware encryption is not confirmed enabled", None

    if fv_enabled is True:
        return True, "", prk_escrowed if isinstance(prk_escrowed, bool) else None
    if fv_enabled is False:
        return False, "FileVault full-disk encryption is disabled", prk_escrowed if isinstance(prk_escrowed, bool) else None
    return False, "FileVault disk encryption status is missing from device details", None


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        devices = client.list_devices()
        if not isinstance(devices, list) or not all(isinstance(d, dict) for d in devices):
            raise IntegrationError("Kandji device list lookup did not return a valid list", kind="malformed_response")

        active_devices = [d for d in devices if d.get("is_removed") is not True]
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for device in active_devices:
            device_id = str(device.get("device_id") or device.get("id") or "")
            device_name = str(device.get("device_name") or device_id or "unknown")
            platform = str(device.get("platform") or "Mac")
            if not device_id:
                raise IntegrationError("Kandji device record omitted device_id", kind="malformed_response")

            details = client.get_device_details(device_id)
            if not isinstance(details, dict):
                raise IntegrationError("Kandji device details lookup did not return an object", kind="malformed_response")

            encrypted, reason, prk_escrowed = _evaluate_encryption(device, details)
            entity: Dict[str, Any] = {
                "id": device_id,
                "name": device_name,
                "resource_type": "kandji_device",
                "platform": platform,
                "os_version": device.get("os_version"),
                "filevault_prk_escrowed": prk_escrowed,
            }
            if encrypted:
                entity["status"] = "passing"
                entity["reason"] = ""
                passing_entities.append(entity)
            else:
                entity["status"] = "failing"
                entity["reason"] = reason
                failing_entities.append(entity)

        total = len(active_devices)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": list(ENDPOINTS),
            "subdomain": getattr(client, "subdomain", "unknown"),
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
                error="No active Kandji managed devices were returned, so disk encryption cannot be verified; check API token permissions",
                summary="Nothing to evaluate; no active Kandji devices returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Kandji managed device(s) lack confirmed disk encryption"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d active Kandji managed device(s) have full-disk encryption enabled" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Kandji managed device encryption could not be checked",
        )
