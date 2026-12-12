"""PCI DSS 10.2.1 / SOC 2 CC7.2: Azure Monitor Activity Log alert rules are active.

Lists Azure Monitor Activity Log alert rules for the configured subscription.
Passes when at least one enabled alert rule targets Administrative, Security,
or Policy activity log events and routes notifications to at least one action
group. When no alert rules exist or none qualify, returns `fail` (never `pass`).
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "10.2.1"
CHECK_MODULE = "azure_activity_log_alerts"
SCOPE = (
    "Azure Monitor Activity Log alert rules in the configured subscription "
    "(at least one enabled Administrative, Security, or Policy alert with an action group)"
)
ENDPOINTS = [
    "GET /subscriptions/{subscription_id}/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01",
]
QUALIFYING_CATEGORIES = frozenset({"administrative", "security", "policy"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Azure Monitor Activity Log alert rules are active",
    "description": (
        "Verifies that the Microsoft Azure subscription configures at least one enabled "
        "Activity Log alert rule covering Administrative, Security, or Policy events with "
        "an active notification action group."
    ),
    "category": "Cloud Infrastructure",
    "provider": "azure",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Azure portal and navigate to Monitor > Alerts > Alert rules.",
        "Create enabled Activity Log alert rules for critical Administrative, Security, and Policy operations.",
        "Attach an active Action Group so alerts notify your security or operations team.",
        "Re-run the Microsoft Azure checks in Vestra to verify active Activity Log alerting.",
    ],
}


def _extract_categories(condition: Any) -> List[str]:
    if not isinstance(condition, dict):
        return []
    clauses = condition.get("allOf")
    if not isinstance(clauses, list):
        return []
    categories: List[str] = []
    for clause in clauses:
        if not isinstance(clause, dict):
            continue
        if str(clause.get("field") or "").lower() == "category":
            value = str(clause.get("equals") or "").strip()
            if value:
                categories.append(value)
    return categories


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        alerts = client.list_activity_log_alerts()
        if not isinstance(alerts, list) or not all(isinstance(a, dict) for a in alerts):
            raise IntegrationError(
                "Azure Monitor Activity Log alert lookup did not return a valid list",
                kind="malformed_response",
            )

        subscription_id = str(getattr(client, "subscription_id", "") or "")
        qualifying: List[Dict[str, Any]] = []
        non_qualifying: List[Dict[str, Any]] = []

        for alert in alerts:
            name = str(alert.get("name") or "unknown")
            alert_id = str(alert.get("id") or name)
            props = alert.get("properties") if isinstance(alert.get("properties"), dict) else {}
            enabled = props.get("enabled") is True
            actions = props.get("actions") if isinstance(props.get("actions"), dict) else {}
            action_groups = actions.get("actionGroups")
            has_action_group = isinstance(action_groups, list) and len(action_groups) > 0
            categories = _extract_categories(props.get("condition"))
            matches_category = any(cat.lower() in QUALIFYING_CATEGORIES for cat in categories)

            reasons: List[str] = []
            if not enabled:
                reasons.append("alert rule is disabled")
            if not has_action_group:
                reasons.append("no action group is attached")
            if not matches_category:
                reasons.append("alert does not target Administrative, Security, or Policy events")

            entity = {
                "id": alert_id,
                "name": name,
                "resource_type": "azure_activity_log_alert",
                "status": "passing" if not reasons else "failing",
                "reason": "; ".join(reasons),
                "enabled": enabled,
                "categories": categories,
                "action_group_count": len(action_groups) if isinstance(action_groups, list) else 0,
            }
            if not reasons:
                qualifying.append(entity)
            else:
                non_qualifying.append(entity)

        if qualifying:
            entities = list(qualifying)
            passing_count = len(qualifying)
            failing_count = 0
        elif non_qualifying:
            entities = list(non_qualifying)
            passing_count = 0
            failing_count = len(non_qualifying)
        else:
            entities = [
                {
                    "id": "azure_activity_log_alert:%s" % (subscription_id or "subscription"),
                    "name": "Subscription Activity Log Alert Coverage",
                    "resource_type": "azure_activity_log_alert",
                    "status": "failing",
                    "reason": "No Azure Monitor Activity Log alert rules are configured in this subscription",
                    "enabled": False,
                    "categories": [],
                    "action_group_count": 0,
                }
            ]
            passing_count = 0
            failing_count = 1

        listed_entities, truncated = capped(entities)
        evidence = {
            "scope": SCOPE,
            "subscription_id": subscription_id,
            "total": len(entities),
            "alerts_checked": len(alerts),
            "passing_count": passing_count,
            "failing_count": failing_count,
            "non_qualifying_count": len(non_qualifying),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if qualifying:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "pass",
                checked_at,
                evidence,
                summary="%d qualifying Azure Activity Log alert rule(s) actively monitoring subscription"
                % len(qualifying),
            )

        summary = (
            "No Azure Activity Log alert rules are configured in this subscription"
            if len(alerts) == 0
            else "None of %d Azure Activity Log alert rule(s) is enabled with an action group for security/admin events"
            % len(alerts)
        )
        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary=summary,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Azure Activity Log alert posture could not be checked",
        )
