"""PCI DSS 10.7.2 / SOC 2 CC7.2: Datadog Cloud SIEM security monitoring rules alert on threats.

Reads Datadog Cloud SIEM security monitoring rules (`GET /api/v2/security_monitoring/rules`).
An empty rule list returns `check_failed` because missing Application key
permissions cannot read as a pass. Fails when zero rules are enabled or when
any enabled detection rule lacks notification targets.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "10.7.2"
CHECK_MODULE = "datadog_security_monitoring"
SCOPE = (
    "Datadog Cloud SIEM security monitoring rules; at least one rule must be "
    "enabled and every enabled rule must route alerts to at least one notification target"
)
ENDPOINTS = ["GET /api/v2/security_monitoring/rules"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Datadog Cloud SIEM security rules are enabled and alerting",
    "description": (
        "Verifies that Datadog Cloud SIEM has active security monitoring rules "
        "enabled and that every enabled rule routes signals to at least one notification target."
    ),
    "category": "Observability & Logging",
    "provider": "datadog",
    "sla_hours": 24,
    "remediation_steps": [
        "Open Datadog Security > Detection Rules and verify Cloud SIEM is active for production log sources.",
        "Enable required detection rules covering authentication anomalies, privilege changes, and log pipeline failures.",
        "Configure at least one notification channel (such as PagerDuty, Slack, or on-call email) on every enabled rule case.",
        "Re-run the Datadog checks in Vestra to confirm active detection and alerting coverage.",
    ],
}


def _collect_notifications(rule: Dict[str, Any]) -> List[str]:
    targets: List[str] = []
    cases = rule.get("cases")
    if isinstance(cases, list):
        for case in cases:
            if not isinstance(case, dict):
                continue
            notes = case.get("notifications")
            if isinstance(notes, list):
                for entry in notes:
                    cleaned = str(entry or "").strip()
                    if cleaned and cleaned not in targets:
                        targets.append(cleaned)
    direct = rule.get("notifications")
    if isinstance(direct, list):
        for entry in direct:
            cleaned = str(entry or "").strip()
            if cleaned and cleaned not in targets:
                targets.append(cleaned)
    return targets


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        rules = client.list_security_monitoring_rules()
        if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
            raise IntegrationError(
                "Datadog security monitoring lookup did not return a valid rule list",
                kind="malformed_response",
            )

        if not rules:
            evidence = {
                "scope": SCOPE,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "enabled_rule_count": 0,
                "disabled_rule_count": 0,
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
                error="No Datadog security monitoring rules were returned; verify Application key read scope and Cloud SIEM enablement",
                summary="Nothing to evaluate; no Datadog security monitoring rules returned",
            )

        enabled_rules = [r for r in rules if r.get("isEnabled") is True]
        disabled_rules = [r for r in rules if r.get("isEnabled") is not True]

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        if not enabled_rules:
            for rule in disabled_rules:
                rid = str(rule.get("id") or rule.get("name") or "unknown")
                name = str(rule.get("name") or rid)
                failing_entities.append({
                    "id": rid,
                    "name": name,
                    "resource_type": "datadog_security_rule",
                    "status": "failing",
                    "enabled": False,
                    "notification_count": 0,
                    "reason": "Security monitoring rule is disabled; no active Datadog SIEM rules are enabled",
                })
        else:
            for rule in enabled_rules:
                rid = str(rule.get("id") or rule.get("name") or "unknown")
                name = str(rule.get("name") or rid)
                notifications = _collect_notifications(rule)
                if not notifications:
                    failing_entities.append({
                        "id": rid,
                        "name": name,
                        "resource_type": "datadog_security_rule",
                        "status": "failing",
                        "enabled": True,
                        "notification_count": 0,
                        "reason": "Enabled security monitoring rule has no notification targets configured",
                    })
                else:
                    passing_entities.append({
                        "id": rid,
                        "name": name,
                        "resource_type": "datadog_security_rule",
                        "status": "passing",
                        "enabled": True,
                        "notification_count": len(notifications),
                        "reason": "",
                    })

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "enabled_rule_count": len(enabled_rules),
            "disabled_rule_count": len(disabled_rules),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if not enabled_rules:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="0 of %d Datadog security monitoring rule(s) are enabled" % len(rules),
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d enabled Datadog security monitoring rule(s) lack notification targets"
                % (len(failing_entities), len(enabled_rules)),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d enabled Datadog security monitoring rule(s) route alerts to notification targets"
            % len(enabled_rules),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Datadog security monitoring rules could not be checked",
        )
