"""PCI DSS 5.2.1, 5.3.2 / SOC 2 CC6.8: SentinelOne agents are active, current, and clean.

Lists SentinelOne endpoint agents (`GET /web/api/v2.1/agents`), excludes
decommissioned endpoints, and verifies that every active-scope agent is active,
installed, up to date, and free of active infections or unresolved threats. An
empty agent inventory returns `check_failed`.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "5.2.1"
CHECK_MODULE = "sentinelone_agent_health"
SCOPE = (
    "Non-decommissioned SentinelOne endpoint agents; every agent must be active, "
    "up to date, installed, and free of unresolved threats or infections"
)
ENDPOINTS = ["GET /web/api/v2.1/agents"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "SentinelOne endpoint agents are active, current, and threat-free",
    "description": (
        "Verifies that every non-decommissioned SentinelOne agent is active, "
        "running an up-to-date agent version, and reports zero active threats or infections."
    ),
    "category": "Endpoint Security",
    "provider": "sentinelone",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the SentinelOne Management Console and navigate to Sentinels > Endpoints.",
        "Remediate or isolate every flagged infected endpoint until activeThreats returns to zero.",
        "Push agent updates to outdated endpoints and restore or decommission inactive or uninstalled hosts.",
        "Re-run the SentinelOne checks in Vestra to confirm fleet-wide agent health.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        agents = client.list_agents()
        if not isinstance(agents, list) or not all(isinstance(a, dict) for a in agents):
            raise IntegrationError("SentinelOne agent lookup did not return a valid list", kind="malformed_response")

        in_scope: List[Dict[str, Any]] = []
        decommissioned_excluded = 0
        for agent in agents:
            if agent.get("isDecommissioned") is True:
                decommissioned_excluded += 1
                continue
            in_scope.append(agent)

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for agent in in_scope:
            agent_id = str(agent.get("id") or "unknown")
            computer_name = str(agent.get("computerName") or agent.get("name") or agent_id)
            os_type = str(agent.get("osType") or "unknown")
            version = str(agent.get("agentVersion") or "")
            is_active = agent.get("isActive") is True
            is_up_to_date = agent.get("isUpToDate") is True
            is_uninstalled = agent.get("isUninstalled") is True
            infected = agent.get("infected") is True
            raw_threats = agent.get("activeThreats")
            try:
                active_threats = int(raw_threats or 0)
            except (TypeError, ValueError):
                active_threats = 0

            reasons: List[str] = []
            if is_uninstalled:
                reasons.append("agent is marked uninstalled")
            if not is_active:
                reasons.append("agent is inactive")
            if infected or active_threats > 0:
                reasons.append("agent reports active infection (%d active threat(s))" % max(active_threats, 1))
            if not is_up_to_date:
                reasons.append("agent version %s is outdated" % (version or "unknown"))

            if reasons:
                failing_entities.append({
                    "id": agent_id,
                    "name": computer_name,
                    "resource_type": "sentinelone_agent",
                    "status": "failing",
                    "os_type": os_type,
                    "agent_version": version,
                    "is_active": is_active,
                    "is_up_to_date": is_up_to_date,
                    "infected": infected,
                    "active_threats": active_threats,
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    "id": agent_id,
                    "name": computer_name,
                    "resource_type": "sentinelone_agent",
                    "status": "passing",
                    "os_type": os_type,
                    "agent_version": version,
                    "is_active": True,
                    "is_up_to_date": True,
                    "infected": False,
                    "active_threats": 0,
                    "reason": "",
                })

        total = len(in_scope)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "decommissioned_agents_excluded": decommissioned_excluded,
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
                error="No active SentinelOne agents were returned; verify Viewer token scope and site visibility",
                summary="Nothing to evaluate; no SentinelOne agents returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d SentinelOne agent(s) are inactive, outdated, or infected"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d SentinelOne agent(s) are active, up to date, and free of active threats" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "SentinelOne agent health could not be checked",
        )
