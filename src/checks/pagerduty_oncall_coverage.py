"""PCI DSS 12.10.3 / SOC 2 CC7.4, A1.2: PagerDuty maintains 24/7 on-call coverage.

Inventories PagerDuty escalation policies and active on-call entries, verifying
that every escalation policy defines at least one escalation rule with targets
and currently has at least one active on-call responder scheduled.
"""

from typing import Any, Dict, List, Set, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "12.10.3"
CHECK_MODULE = "pagerduty_oncall_coverage"
SCOPE = (
    "Every PagerDuty escalation policy must define at least one escalation rule with targets "
    "and maintain at least one active on-call responder"
)
ENDPOINTS = [
    "GET /escalation_policies",
    "GET /oncalls",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "PagerDuty escalation policies maintain active on-call coverage",
    "description": (
        "Verifies that every PagerDuty escalation policy has configured escalation targets "
        "and active on-call responders available to handle security and availability alerts."
    ),
    "category": "Incident Response",
    "provider": "pagerduty",
    "sla_hours": 24,
    "remediation_steps": [
        "Open PagerDuty and navigate to People > Escalation Policies to inspect each flagged policy.",
        "Ensure every escalation policy has at least one escalation rule targeting a staffed on-call schedule or responder.",
        "Confirm referenced on-call schedules contain continuous responder rotations with no unstaffed gaps.",
        "Re-run the PagerDuty checks in Vestra to verify 24/7 on-call coverage.",
    ],
}


def _active_responders_by_policy(oncalls: List[Dict[str, Any]]) -> Dict[str, Set[str]]:
    responders: Dict[str, Set[str]] = {}
    for entry in oncalls:
        policy = entry.get("escalation_policy")
        user = entry.get("user")
        policy_id = str(policy.get("id") or "").strip() if isinstance(policy, dict) else ""
        if not policy_id:
            continue
        if isinstance(user, dict):
            user_id = str(user.get("id") or user.get("summary") or "").strip()
        else:
            user_id = str(user or "").strip()
        if user_id:
            responders.setdefault(policy_id, set()).add(user_id)
    return responders


def _count_rule_targets(policy: Dict[str, Any]) -> Tuple[int, int]:
    rules = policy.get("escalation_rules")
    if not isinstance(rules, list):
        return 0, 0
    rule_count = 0
    target_count = 0
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_count += 1
        targets = rule.get("targets")
        if isinstance(targets, list):
            target_count += sum(1 for target in targets if isinstance(target, dict) and target.get("id"))
    return rule_count, target_count


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        policies = client.list_escalation_policies()
        if not isinstance(policies, list) or not all(isinstance(p, dict) for p in policies):
            raise IntegrationError(
                "PagerDuty escalation policy lookup did not return a valid list",
                kind="malformed_response",
            )
        oncalls = client.list_oncalls()
        if not isinstance(oncalls, list) or not all(isinstance(o, dict) for o in oncalls):
            raise IntegrationError(
                "PagerDuty on-calls lookup did not return a valid list",
                kind="malformed_response",
            )

        responders_by_policy = _active_responders_by_policy(oncalls)
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for policy in policies:
            policy_id = str(policy.get("id") or "unknown").strip()
            name = str(policy.get("name") or policy.get("summary") or policy_id).strip()
            rule_count, target_count = _count_rule_targets(policy)
            active_responders = responders_by_policy.get(policy_id, set())

            reasons: List[str] = []
            if rule_count == 0 or target_count == 0:
                reasons.append("no escalation rules or targets configured")
            if not active_responders:
                reasons.append("no active on-call responder currently scheduled")

            entity_common = {
                "id": policy_id,
                "name": name,
                "resource_type": "pagerduty_escalation_policy",
                "rule_count": rule_count,
                "target_count": target_count,
                "active_oncall_count": len(active_responders),
            }
            if reasons:
                failing_entities.append({
                    **entity_common,
                    "status": "failing",
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    **entity_common,
                    "status": "passing",
                    "reason": "",
                })

        total = len(policies)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "active_oncalls_total": len(oncalls),
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "No PagerDuty escalation policies were returned; verify read-only API key permissions "
                    "or configure escalation policies"
                ),
                summary="Nothing to evaluate; no PagerDuty escalation policies returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d PagerDuty escalation policies lack active on-call coverage or targets"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d PagerDuty escalation policies have configured targets and active on-call responders" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "PagerDuty on-call coverage could not be checked",
        )
