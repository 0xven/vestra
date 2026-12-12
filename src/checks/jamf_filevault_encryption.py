"""PCI DSS 3.5.1 / SOC 2 CC6.8: Jamf Pro FileVault 2 disk encryption posture.

Reads the Jamf Pro managed computer inventory (`DISK_ENCRYPTION` section) and
verifies that every managed computer has FileVault 2 full-disk encryption
enabled.

An empty computer inventory returns `check_failed` rather than a false pass so
missing Jamf Pro API Role privileges cannot appear compliant.
"""

from typing import Any, Dict, List, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "3.5.1"
CHECK_MODULE = "jamf_filevault_encryption"
SCOPE = "FileVault 2 full-disk encryption status across all Jamf Pro managed computers"
ENDPOINTS = [
    "GET /api/v1/computers-inventory?section=GENERAL&section=DISK_ENCRYPTION",
]
NON_ENCRYPTED_STATES = frozenset({"UNENCRYPTED", "DECRYPTING", "NOT_APPLICABLE", "UNKNOWN"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Jamf Pro managed computers enforce FileVault 2 encryption",
    "description": (
        "Verifies that every managed macOS computer in Jamf Pro has FileVault 2 "
        "full-disk encryption enabled on its boot volume."
    ),
    "category": "Endpoint Security",
    "provider": "jamf",
    "sla_hours": 24,
    "remediation_steps": [
        "Open Jamf Pro and inspect each flagged computer under Computers > Disk Encryption.",
        "Scope a FileVault configuration profile requiring institutional or personal recovery key escrow to all managed Macs.",
        "Run a Jamf inventory update (recon) after encryption completes, or retire decommissioned devices.",
        "Re-run the Jamf Pro checks in Vestra to confirm 100% FileVault 2 coverage.",
    ],
}


def _evaluate_filevault(computer: Dict[str, Any]) -> Tuple[bool, str, str]:
    disk = computer.get("diskEncryption") if isinstance(computer.get("diskEncryption"), dict) else {}
    boot = disk.get("bootPartitionEncryptionDetails")
    boot_details = boot if isinstance(boot, dict) else {}
    fv_enabled = disk.get("fileVault2Enabled")
    partition_state = str(boot_details.get("partitionFileVault2State") or "").strip().upper()

    if fv_enabled is True:
        if partition_state and partition_state in NON_ENCRYPTED_STATES:
            return False, "FileVault 2 boot partition state is %s" % partition_state, partition_state
        return True, "", partition_state or "ENCRYPTED"

    if fv_enabled is False:
        if partition_state:
            return False, "FileVault 2 is disabled (boot partition state: %s)" % partition_state, partition_state
        return False, "FileVault 2 disk encryption is disabled", "UNENCRYPTED"

    if partition_state == "ENCRYPTED":
        return True, "", partition_state
    if partition_state:
        return False, "FileVault 2 boot partition state is %s" % partition_state, partition_state
    return False, "FileVault 2 disk encryption status is missing from Jamf inventory", "UNKNOWN"


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        computers = client.list_computers()
        if not isinstance(computers, list) or not all(isinstance(c, dict) for c in computers):
            raise IntegrationError("Jamf Pro computer inventory did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for computer in computers:
            comp_id = str(computer.get("id") or "unknown")
            general = computer.get("general") if isinstance(computer.get("general"), dict) else {}
            comp_name = str(general.get("name") or comp_id)
            disk = computer.get("diskEncryption") if isinstance(computer.get("diskEncryption"), dict) else {}
            key_status = disk.get("individualRecoveryKeyValidityStatus")

            encrypted, reason, fv_state = _evaluate_filevault(computer)
            entity: Dict[str, Any] = {
                "id": comp_id,
                "name": comp_name,
                "resource_type": "jamf_computer",
                "filevault_state": fv_state,
                "recovery_key_status": key_status,
            }
            if encrypted:
                entity["status"] = "passing"
                entity["reason"] = ""
                passing_entities.append(entity)
            else:
                entity["status"] = "failing"
                entity["reason"] = reason
                failing_entities.append(entity)

        total = len(computers)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": list(ENDPOINTS),
            "domain": getattr(client, "domain", "unknown"),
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
                error="No Jamf Pro managed computers were returned, so FileVault encryption cannot be verified; verify Read Computers API privilege",
                summary="Nothing to evaluate; no Jamf Pro computers returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Jamf Pro managed computer(s) lack confirmed FileVault 2 encryption"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Jamf Pro managed computer(s) enforce FileVault 2 disk encryption" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Jamf Pro FileVault 2 encryption could not be checked",
        )
