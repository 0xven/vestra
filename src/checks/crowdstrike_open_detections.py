"""PCI DSS 5.2.2, 11.5.1 / SOC 2 CC7.3: No open high or critical CrowdStrike detections remain unresolved.

Verifies managed Falcon hosts exist (`GET /devices/queries/devices/v1` and
`POST /devices/entities/devices/v2`) and checks open high/critical Falcon alerts
(`GET /alerts/queries/alerts/v2` and `POST /alerts/entities/alerts/v2`). When
zero hosts are visible, returns `check_failed` so an unscoped credential never
reads as zero detections.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "5.2.2"
CHECK_MODULE = "crowdstrike_open_detections"
CLOSED_STATUSES = frozenset({"closed", "false_positive", "resolved", "ignored"})
HIGH_SEVERITY_FLOOR = 60
SCOPE = (
    "Open high and critical CrowdStrike Falcon threat alerts across managed "
    "endpoints; active high or critical alerts must be triaged and resolved"
)
ENDPOINTS = [
    "GET /devices/queries/devices/v1",
    "POST /devices/entities/devices/v2",
    "GET /alerts/queries/alerts/v2",
    "POST /alerts/entities/alerts/v2",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "CrowdStrike reports zero open high or critical detections",
    "description": (
        "Verifies that managed CrowdStrike Falcon endpoints have zero unresolved "
        "high or critical security alerts or threat detections."
    ),
    "category": "Endpoint Security",
    "provider": "crowdstrike",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the CrowdStrike Falcon Console and navigate to Endpoint security > Monitor > Endpoint detections.",
        "Triage each listed open high or critical detection and contain compromised hosts if malicious activity is confirmed.",
        "Complete incident remediation and transition resolved or verified false-positive alerts to Closed.",
        "Re-run the CrowdStrike checks in Vestra to confirm zero open high or critical detections remain.",
    ],
}


def _is_high_or_critical(alert: Dict[str, Any]) -> bool:
    sev_name = str(alert.get("severity_name") or "").strip().lower()
    if sev_name in ("high", "critical"):
        return True
    raw_sev = alert.get("severity")
    try:
        if raw_sev is not None and not isinstance(raw_sev, bool):
            return int(raw_sev) >= HIGH_SEVERITY_FLOOR
    except (TypeError, ValueError):
        pass
    return False


def _severity_label(alert: Dict[str, Any]) -> str:
    sev_name = str(alert.get("severity_name") or "").strip().lower()
    if sev_name:
        return sev_name
    raw_sev = alert.get("severity")
    try:
        if raw_sev is not None and int(raw_sev) >= 80:
            return "critical"
        if raw_sev is not None and int(raw_sev) >= HIGH_SEVERITY_FLOOR:
            return "high"
    except (TypeError, ValueError):
        pass
    return "high"


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        hosts = client.list_host_details()
        if not isinstance(hosts, list) or not all(isinstance(h, dict) for h in hosts):
            raise IntegrationError("CrowdStrike host lookup did not return a valid list", kind="malformed_response")

        if not hosts:
            evidence = {
                "scope": SCOPE,
                "hosts_visible": 0,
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
                error="No CrowdStrike Falcon hosts were returned; zero open detections cannot be evidenced without managed hosts",
                summary="Nothing to evaluate; no CrowdStrike Falcon hosts returned",
            )

        alerts = client.list_open_alerts()
        if not isinstance(alerts, list) or not all(isinstance(a, dict) for a in alerts):
            raise IntegrationError("CrowdStrike alerts lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        for alert in alerts:
            alert_status = str(alert.get("status") or "new").strip().lower()
            if alert_status in CLOSED_STATUSES:
                continue
            if not _is_high_or_critical(alert):
                continue

            alert_id = str(alert.get("composite_id") or alert.get("id") or "unknown")
            alert_name = str(alert.get("name") or alert.get("display_name") or alert.get("description") or alert_id)
            device = alert.get("device") if isinstance(alert.get("device"), dict) else {}
            hostname = str(device.get("hostname") or alert.get("hostname") or "unknown host")
            sev = _severity_label(alert)

            failing_entities.append({
                "id": alert_id,
                "name": "%s (%s)" % (alert_name, hostname),
                "resource_type": "crowdstrike_alert",
                "status": "failing",
                "severity": sev,
                "alert_status": alert_status,
                "hostname": hostname,
                "reason": "Open %s Falcon alert (%s) on %s" % (sev, alert_status, hostname),
            })

        if failing_entities:
            listed_entities, truncated = capped(failing_entities)
            evidence = {
                "scope": SCOPE,
                "hosts_visible": len(hosts),
                "total": len(failing_entities),
                "passing_count": 0,
                "failing_count": len(failing_entities),
                "entities": listed_entities,
                "lists_truncated": truncated,
                "endpoints": ENDPOINTS,
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d open high or critical CrowdStrike detection(s) require triage across %d host(s)"
                % (len(failing_entities), len(hosts)),
            )

        posture_entity = {
            "id": "crowdstrike:open_detections",
            "name": "CrowdStrike Falcon Detections (%d hosts)" % len(hosts),
            "resource_type": "crowdstrike_alert_posture",
            "status": "passing",
            "hosts_visible": len(hosts),
            "reason": "",
        }
        evidence = {
            "scope": SCOPE,
            "hosts_visible": len(hosts),
            "total": 1,
            "passing_count": 1,
            "failing_count": 0,
            "entities": [posture_entity],
            "lists_truncated": False,
            "endpoints": ENDPOINTS,
        }
        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="0 open high or critical CrowdStrike detections across %d managed host(s)" % len(hosts),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "CrowdStrike open detections could not be checked",
        )
