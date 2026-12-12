"""SOC 2 CC6.6 and PCI DSS 6.4.2: a managed WAF ruleset protects each zone.

Reads the managed WAF entry point ruleset (phase `http_request_firewall_managed`)
of every active Cloudflare zone and passes only when each zone has at least one
enabled rule whose action is `execute`, which is how a managed ruleset is
deployed. A zone with no entry point ruleset (Cloudflare answers 404) has no
managed rules deployed and fails. A rule with no explicit `enabled: true` is
not counted, so a missing field never passes.

This evidences deployment of a managed ruleset on the zone. It does not
evaluate per-rule overrides, or whether the deployed rules block rather than
only log; the evidence says so.

Token permission: Zone WAF Read (plus Zone Read to list zones).

Vendor documentation:
https://developers.cloudflare.com/ruleset-engine/rulesets-api/view/
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "CC6.6"
CHECK_MODULE = "cloudflare_waf_managed_rules"
SCOPE = (
    "Managed WAF ruleset deployment on every active Cloudflare zone; confirm which zones are in scope. "
    "Deployment only: per-rule overrides and block versus log are not evaluated"
)
ENDPOINTS = [
    "GET /zones",
    "GET /zones/{zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint",
]
DESCRIPTION_LIMIT = 120


def _deployments(zone_name: str, entrypoint: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The enabled `execute` rules of an entry point ruleset, which are its managed ruleset deployments."""
    rules = entrypoint.get("rules")
    if rules is None:
        rules = []
    if not isinstance(rules, list) or not all(isinstance(rule, dict) for rule in rules):
        raise IntegrationError(
            "Cloudflare returned a rule list for %s that could not be read" % zone_name, kind="malformed_response"
        )
    deployed = []
    for rule in rules:
        if rule.get("enabled") is True and rule.get("action") == "execute":
            parameters = rule.get("action_parameters")
            ruleset_id = parameters.get("id") if isinstance(parameters, dict) else None
            deployed.append({
                "rule_id": str(rule.get("id", "")),
                "ruleset_id": str(ruleset_id) if ruleset_id else None,
                "description": str(rule.get("description") or "")[:DESCRIPTION_LIMIT],
            })
    return deployed


def run(client: Any) -> CheckResult:
    checked_at = utc_now()
    try:
        every_zone = client.list_zones()
        zones = [zone for zone in every_zone if str(zone.get("status", "")).lower() == "active"]
        findings: List[Dict[str, Any]] = []
        compliant: List[Dict[str, Any]] = []

        for zone in zones:
            zone_id = str(zone.get("id", ""))
            name = str(zone.get("name", "unknown"))
            entrypoint = client.get_waf_managed_entrypoint(zone_id)
            if entrypoint is None:
                findings.append({
                    "zone": name, "zone_id": zone_id,
                    "reason": "No managed WAF ruleset is deployed (the zone has no managed entry point ruleset)",
                })
                continue
            deployed = _deployments(name, entrypoint)
            if not deployed:
                findings.append({
                    "zone": name, "zone_id": zone_id,
                    "reason": "The managed entry point ruleset has no enabled rule that executes a managed ruleset",
                })
            else:
                compliant.append({"zone": name, "zone_id": zone_id, "managed_rulesets_deployed": deployed})

        total = len(zones)
        evidence = {
            "scope": SCOPE,
            "zones_listed_total": len(every_zone),
            "zones_checked": total,
            "compliant_zones": compliant,
            "findings": findings,
            "endpoints": ENDPOINTS,
        }
        if total == 0:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "check_failed", checked_at, evidence,
                error="No active zones were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the token scope",
            )
        if findings:
            return CheckResult(
                CONTROL_ID, CHECK_MODULE, "fail", checked_at, evidence,
                summary="%d of %d active zones have no managed WAF ruleset deployed" % (len(findings), total),
            )
        return CheckResult(
            CONTROL_ID, CHECK_MODULE, "pass", checked_at, evidence,
            summary="All %d active zones deploy at least one managed WAF ruleset" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            CONTROL_ID, CHECK_MODULE, checked_at, SCOPE, exc,
            "Managed WAF rules could not be checked",
        )
