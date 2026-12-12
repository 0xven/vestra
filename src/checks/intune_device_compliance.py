"""SOC 2 CC6.8: managed devices report themselves compliant with policy.

Lists every device Intune manages (Microsoft Graph, deviceManagement) and passes
only when there is at least one device and every device's `complianceState` is
`compliant`. A tenant with no managed devices returns `check_failed` saying there
is nothing to evaluate (check the token scope), because an empty fleet proves nothing. A device in its
compliance grace period (`inGracePeriod`) has not yet failed policy but is not
compliant either, so it fails the check and is listed separately from the
devices that are plainly non-compliant (any other state, including unknown).

Truth boundary: Intune's compliance state is only as strict as the compliance
policy assigned to the device. This evidences the endpoint-protection facet of
CC6.8 (prevent or detect malicious software) only when the tenant's compliance
policy requires anti-malware (for example, Microsoft Defender real-time
protection). A fleet that is "compliant" under a policy that requires nothing
proves nothing about malware, and this check cannot see the policy.

Permission: the Microsoft Graph application permission
DeviceManagementManagedDevices.Read.All, and an active Intune license on the
tenant (Graph returns an error without one, which is reported as check_failed).

Vendor documentation:
https://learn.microsoft.com/en-us/graph/api/intune-devices-manageddevice-list
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "CC6.8"
CHECK_MODULE = "intune_device_compliance"
SCOPE = (
    "Compliance state of every Intune managed device. Evidences the endpoint-protection facet of CC6.8 only "
    "when the tenant's compliance policy requires anti-malware"
)
ENDPOINT = "GET /deviceManagement/managedDevices"
SELECT = "id,deviceName,operatingSystem,complianceState,lastSyncDateTime"
COMPLIANT = "compliant"
GRACE_PERIOD = "ingraceperiod"


def _entry(device: Dict[str, Any], state: str) -> Dict[str, Any]:
    return {
        "id": str(device.get("id", "")),
        "device_name": device.get("deviceName"),
        "operating_system": device.get("operatingSystem"),
        "compliance_state": state,
        "last_sync": device.get("lastSyncDateTime"),
    }


def run(graph: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        devices = graph.get_all("/deviceManagement/managedDevices", {"$select": SELECT})

        by_state: Dict[str, int] = {}
        non_compliant: List[Dict[str, Any]] = []
        in_grace: List[Dict[str, Any]] = []
        compliant_count = 0
        for device in devices:
            state = str(device.get("complianceState") or "unknown")
            by_state[state] = by_state.get(state, 0) + 1
            if state.lower() == COMPLIANT:
                compliant_count += 1
            elif state.lower() == GRACE_PERIOD:
                in_grace.append(_entry(device, state))
            else:
                non_compliant.append(_entry(device, state))

        total = len(devices)
        listed_non_compliant, non_compliant_truncated = capped(non_compliant)
        listed_in_grace, in_grace_truncated = capped(in_grace)
        evidence = {
            "scope": SCOPE,
            "devices_evaluated": total,
            "compliant_devices": compliant_count,
            "devices_by_state": by_state,
            "non_compliant_device_count": len(non_compliant),
            "non_compliant_devices": listed_non_compliant,
            "in_grace_period_device_count": len(in_grace),
            "in_grace_period_devices": listed_in_grace,
            "lists_truncated": non_compliant_truncated or in_grace_truncated,
            "endpoints": [ENDPOINT],
        }
        if total == 0:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "check_failed", checked_at, evidence,
                error="No managed devices were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the token scope",
            )
        if non_compliant or in_grace:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "fail", checked_at, evidence,
                summary="%d of %d managed devices are not compliant (%d non-compliant, %d in a compliance grace period)"
                        % (len(non_compliant) + len(in_grace), total, len(non_compliant), len(in_grace)),
            )
        return CheckResult(
            CONTROL_ID, CHECK_MODULE, "pass", checked_at, evidence,
            summary="All %d managed devices report compliant" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            CONTROL_ID, CHECK_MODULE, checked_at, SCOPE, exc,
            "Managed device compliance could not be checked",
        )
