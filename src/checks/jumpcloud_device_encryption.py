"""PCI DSS 3.5.1 / SOC 2 CC6.8: JumpCloud managed devices enforce disk encryption.

Lists managed devices from JumpCloud, excludes inactive/retired systems, and
verifies that every active endpoint reports full-disk encryption (`fde.active`)
enabled. An empty active-device inventory returns `check_failed` rather than
a false pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "3.5.1"
CHECK_MODULE = "jumpcloud_device_encryption"
SCOPE = "Full-disk encryption status across every active JumpCloud managed device"
ENDPOINTS = ["GET /api/systems"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "JumpCloud managed devices enforce full-disk encryption",
    "description": (
        "Verifies that every active JumpCloud managed endpoint reports full-disk "
        "encryption (FileVault, BitLocker, or LUKS) enabled."
    ),
    "category": "Endpoint Security",
    "provider": "jumpcloud",
    "sla_hours": 48,
    "remediation_steps": [
        "Open the JumpCloud Admin Portal and go to Device Management > Devices.",
        "Assign a Full Disk Encryption policy (FileVault for macOS or BitLocker for Windows) to every flagged endpoint.",
        "Retire lost or decommissioned devices that no longer check in to JumpCloud.",
        "Re-run the JumpCloud checks in Vestra once endpoints report active full-disk encryption.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        systems = client.list_systems()
        if not isinstance(systems, list) or not all(isinstance(s, dict) for s in systems):
            raise IntegrationError("JumpCloud client returned an invalid systems list", kind="malformed_response")

        active_systems = [sys_row for sys_row in systems if sys_row.get("active") is not False]
        inactive_excluded = len(systems) - len(active_systems)
        org_id = str(getattr(client, "org_id", "") or "")

        if not active_systems:
            evidence = {
                "scope": SCOPE,
                "org_id": org_id,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "inactive_devices_excluded": inactive_excluded,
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
                error="No active JumpCloud managed devices were returned, so disk encryption cannot be evidenced; verify device scope or API key permissions",
                summary="Nothing to evaluate; no active JumpCloud devices returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for device in active_systems:
            did = str(device.get("id") or device.get("_id") or device.get("hostname") or "unknown")
            name = str(device.get("displayName") or device.get("hostname") or did)
            os_name = str(device.get("os") or "unknown")
            fde = device.get("fde")
            if isinstance(fde, dict) and fde.get("active") is True:
                passing_entities.append(
                    {
                        "id": did,
                        "name": name,
                        "os": os_name,
                        "resource_type": "jumpcloud_device",
                        "status": "passing",
                        "fde_active": True,
                        "key_present": fde.get("keyPresent") is True,
                        "reason": "",
                    }
                )
            else:
                reason = (
                    "Full-disk encryption is not active on this device"
                    if isinstance(fde, dict)
                    else "Full-disk encryption telemetry is missing for this device"
                )
                failing_entities.append(
                    {
                        "id": did,
                        "name": name,
                        "os": os_name,
                        "resource_type": "jumpcloud_device",
                        "status": "failing",
                        "fde_active": False,
                        "key_present": bool(isinstance(fde, dict) and fde.get("keyPresent") is True),
                        "reason": reason,
                    }
                )

        total = len(active_systems)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "org_id": org_id,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "inactive_devices_excluded": inactive_excluded,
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
                summary="All %d active JumpCloud managed device(s) have full-disk encryption enabled" % total,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d active JumpCloud managed device(s) do not have full-disk encryption enabled"
            % (len(failing_entities), total),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "JumpCloud device encryption posture could not be checked",
        )
