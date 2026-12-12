"""PCI DSS 12.10.1 / SOC 2 CC7.4: PagerDuty services and incident response readiness.

Verifies that every active PagerDuty service is mapped to an escalation policy
and that recent high-urgency incidents are assigned and acknowledged promptly
rather than left triggered beyond the response threshold.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "12.10.1"
CHECK_MODULE = "pagerduty_incident_response"
MAX_UNACKED_MINUTES = 60
SCOPE = (
    "Active PagerDuty services must be bound to an escalation policy and high-urgency incidents "
    "must be assigned and acknowledged within %d minutes" % MAX_UNACKED_MINUTES
)
ENDPOINTS = [
    "GET /services",
    "GET /incidents",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "PagerDuty services and high-urgency incidents meet response standards",
    "description": (
        "Verifies that active PagerDuty services are assigned to an escalation policy and that "
        "high-urgency incidents are acknowledged and owned within the 60-minute response window."
    ),
    "category": "Incident Response",
    "provider": "pagerduty",
    "sla_hours": 24,
    "remediation_steps": [
        "Open PagerDuty and inspect each flagged service or unacknowledged high-urgency incident.",
        "Attach a staffed escalation policy to every active service missing escalation routing.",
        "Acknowledge, assign an owner, and remediate any stale triggered high-urgency incidents.",
        "Re-run the PagerDuty checks in Vestra to confirm incident response compliance.",
    ],
}


def _parse_iso(value: Any) -> Optional[datetime]:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _has_assignee(incident: Dict[str, Any]) -> bool:
    assignments = incident.get("assignments")
    if not isinstance(assignments, list):
        return False
    for entry in assignments:
        if isinstance(entry, dict):
            assignee = entry.get("assignee")
            if isinstance(assignee, dict) and (assignee.get("id") or assignee.get("summary")):
                return True
            if entry.get("id") or entry.get("summary"):
                return True
    return False


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    now = datetime.now(timezone.utc)
    try:
        services = client.list_services()
        if not isinstance(services, list) or not all(isinstance(s, dict) for s in services):
            raise IntegrationError(
                "PagerDuty services lookup did not return a valid list",
                kind="malformed_response",
            )
        incidents = client.list_recent_incidents()
        if not isinstance(incidents, list) or not all(isinstance(i, dict) for i in incidents):
            raise IntegrationError(
                "PagerDuty incidents lookup did not return a valid list",
                kind="malformed_response",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        disabled_services_skipped = 0
        active_services_checked = 0
        high_urgency_incidents_checked = 0

        for svc in services:
            svc_status = str(svc.get("status") or "active").strip().lower()
            if svc_status == "disabled":
                disabled_services_skipped += 1
                continue
            active_services_checked += 1
            svc_id = str(svc.get("id") or "unknown").strip()
            svc_name = str(svc.get("name") or svc.get("summary") or svc_id).strip()
            policy = svc.get("escalation_policy")
            policy_id = str(policy.get("id") or "").strip() if isinstance(policy, dict) else ""

            if not policy_id:
                failing_entities.append({
                    "id": svc_id,
                    "name": svc_name,
                    "resource_type": "pagerduty_service",
                    "status": "failing",
                    "reason": "Active PagerDuty service has no escalation policy assigned",
                    "service_status": svc_status,
                })
            else:
                passing_entities.append({
                    "id": svc_id,
                    "name": svc_name,
                    "resource_type": "pagerduty_service",
                    "status": "passing",
                    "reason": "",
                    "service_status": svc_status,
                    "escalation_policy_id": policy_id,
                })

        for inc in incidents:
            urgency = str(inc.get("urgency") or "high").strip().lower()
            if urgency != "high":
                continue
            high_urgency_incidents_checked += 1
            inc_id = str(inc.get("id") or "unknown").strip()
            inc_num = inc.get("incident_number")
            title = str(inc.get("title") or inc.get("summary") or inc_id).strip()[:140]
            label = ("#%s %s" % (inc_num, title)) if inc_num is not None else title
            inc_status = str(inc.get("status") or "unknown").strip().lower()
            assigned = _has_assignee(inc)
            created_dt = _parse_iso(inc.get("created_at"))
            age_minutes: Optional[int] = None
            if created_dt is not None:
                age_minutes = max(0, int((now - created_dt).total_seconds() // 60))

            reasons: List[str] = []
            if inc_status == "triggered":
                if age_minutes is not None and age_minutes > MAX_UNACKED_MINUTES:
                    reasons.append(
                        "high-urgency incident remained triggered and unacknowledged for %d minutes (threshold %d)"
                        % (age_minutes, MAX_UNACKED_MINUTES)
                    )
                if not assigned:
                    reasons.append("triggered high-urgency incident has no assigned responder")
            elif inc_status == "acknowledged" and not assigned:
                reasons.append("acknowledged high-urgency incident has no assigned responder")

            entity_base: Dict[str, Any] = {
                "id": inc_id,
                "name": label,
                "resource_type": "pagerduty_incident",
                "incident_status": inc_status,
                "urgency": urgency,
            }
            if age_minutes is not None:
                entity_base["age_minutes"] = age_minutes

            if reasons:
                failing_entities.append({
                    **entity_base,
                    "status": "failing",
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    **entity_base,
                    "status": "passing",
                    "reason": "",
                })

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "services_checked": active_services_checked,
            "disabled_services_skipped": disabled_services_skipped,
            "high_urgency_incidents_checked": high_urgency_incidents_checked,
            "max_unacked_minutes": MAX_UNACKED_MINUTES,
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if active_services_checked == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "No active PagerDuty services were returned; verify read-only API key permissions "
                    "or configure monitored services"
                ),
                summary="Nothing to evaluate; no active PagerDuty services returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d PagerDuty service and incident response checks failed"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d active PagerDuty services and %d high-urgency incidents meet response standards"
            % (active_services_checked, high_urgency_incidents_checked),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "PagerDuty incident response readiness could not be checked",
        )
