"""PCI DSS 5.2.1, 5.3.1 / SOC 2 CC6.8: CrowdStrike Falcon sensors are healthy and checking in.

Reads managed CrowdStrike Falcon hosts (`GET /devices/queries/devices/v1` and
`POST /devices/entities/devices/v2`) and verifies that every host sensor is not
in reduced functionality mode (RFM), reports normal operational status, and has
checked in within the last 14 days. An empty host inventory returns
`check_failed`.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "5.2.1"
CHECK_MODULE = "crowdstrike_sensor_coverage"
MAX_STALE_DAYS = 14
SCOPE = (
    "Managed CrowdStrike Falcon endpoint sensors; every host must report normal "
    "sensor status, not be in reduced functionality mode, and check in within 14 days"
)
ENDPOINTS = [
    "GET /devices/queries/devices/v1",
    "POST /devices/entities/devices/v2",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "CrowdStrike Falcon sensors are healthy and active",
    "description": (
        "Verifies that every managed CrowdStrike Falcon host sensor is operating "
        "outside reduced functionality mode and has checked in within the last 14 days."
    ),
    "category": "Endpoint Security",
    "provider": "crowdstrike",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the CrowdStrike Falcon Console and navigate to Host setup and management > Host management.",
        "Inspect each flagged host in reduced functionality mode (RFM) and update the sensor or kernel compatibility package.",
        "Verify stale endpoints are powered on and reaching the Falcon cloud, or hide decommissioned hardware.",
        "Re-run the CrowdStrike checks in Vestra to confirm healthy sensor coverage across the fleet.",
    ],
}


def _parse_iso_utc(stamp: Any) -> Optional[datetime]:
    text = str(stamp or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_rfm(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("yes", "true", "1")


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    now = datetime.now(timezone.utc)
    try:
        hosts = client.list_host_details()
        if not isinstance(hosts, list) or not all(isinstance(h, dict) for h in hosts):
            raise IntegrationError("CrowdStrike host lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for host in hosts:
            device_id = str(host.get("device_id") or host.get("id") or "unknown")
            hostname = str(host.get("hostname") or device_id)
            platform = str(host.get("platform_name") or "unknown")
            host_status = str(host.get("status") or "normal").strip().lower()
            in_rfm = _is_rfm(host.get("reduced_functionality_mode"))
            last_seen_raw = host.get("last_seen")
            last_seen_dt = _parse_iso_utc(last_seen_raw)

            days_since_seen: Optional[int] = None
            reasons: List[str] = []
            if in_rfm:
                reasons.append("sensor is in reduced functionality mode (RFM)")
            if host_status and host_status != "normal":
                reasons.append("host containment or sensor status is '%s'" % host_status)
            if last_seen_dt is None:
                reasons.append("sensor last_seen timestamp is missing or unreadable")
            else:
                age_days = max(0, int((now - last_seen_dt).total_seconds() // 86400))
                days_since_seen = age_days
                if age_days > MAX_STALE_DAYS:
                    reasons.append(
                        "sensor has not checked in for %d days (threshold %d days)"
                        % (age_days, MAX_STALE_DAYS)
                    )

            if reasons:
                failing_entities.append({
                    "id": device_id,
                    "name": hostname,
                    "resource_type": "crowdstrike_host",
                    "status": "failing",
                    "platform": platform,
                    "host_status": host_status,
                    "reduced_functionality_mode": in_rfm,
                    "last_seen": str(last_seen_raw or ""),
                    "days_since_seen": days_since_seen,
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    "id": device_id,
                    "name": hostname,
                    "resource_type": "crowdstrike_host",
                    "status": "passing",
                    "platform": platform,
                    "host_status": host_status,
                    "reduced_functionality_mode": False,
                    "last_seen": str(last_seen_raw or ""),
                    "days_since_seen": days_since_seen,
                    "reason": "",
                })

        total = len(hosts)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "max_stale_days": MAX_STALE_DAYS,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No CrowdStrike Falcon hosts were returned; verify hosts:read scope and cloud region",
                summary="Nothing to evaluate; no CrowdStrike Falcon hosts returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d CrowdStrike Falcon sensor(s) are stale, contained, or in reduced functionality mode"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d CrowdStrike Falcon sensor(s) are healthy and checking in within %d days"
            % (total, MAX_STALE_DAYS),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "CrowdStrike Falcon sensor coverage could not be checked",
        )
