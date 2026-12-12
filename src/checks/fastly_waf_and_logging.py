"""PCI DSS 6.4.2, 10.2.1 / SOC 2 CC6.6, CC7.2: Fastly services enable WAF and logging.

Lists Fastly edge services (`GET /service`), identifies each service's active
version, and verifies both active WAF protection and at least one real-time
logging endpoint. An empty service inventory returns `check_failed` so missing
token scope never reads as a pass.
"""

from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "6.4.2"
CHECK_MODULE = "fastly_waf_and_logging"
SCOPE = (
    "Active Fastly edge services; each active service version must have WAF "
    "protection enabled and at least one real-time logging endpoint configured"
)
ENDPOINTS = [
    "GET /service",
    "GET /service/{service_id}/version/{version}/waf",
    "GET /service/{service_id}/version/{version}/logging",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Fastly services enforce WAF and real-time logging",
    "description": (
        "Verifies that every active Fastly edge service has WAF protection enabled "
        "and ships real-time access logs to at least one configured logging sink."
    ),
    "category": "Network & Edge",
    "provider": "fastly",
    "sla_hours": 48,
    "remediation_steps": [
        "Open each flagged service in the Fastly web interface and inspect its active service version.",
        "Enable Fastly WAF protection with active ruleset coverage for public-facing traffic.",
        "Configure at least one real-time logging endpoint (such as S3, Datadog, or SIEM syslog) on the active version and activate the changes.",
        "Re-run the Fastly checks in Vestra to confirm WAF and logging coverage across all active services.",
    ],
}


def _active_version_number(service: Dict[str, Any]) -> Optional[int]:
    direct = service.get("active_version")
    if isinstance(direct, int) and direct > 0:
        return direct
    if isinstance(direct, dict) and isinstance(direct.get("number"), int) and direct["number"] > 0:
        return direct["number"]
    versions = service.get("versions")
    if isinstance(versions, list):
        active_numbers = [
            int(v["number"])
            for v in versions
            if isinstance(v, dict) and v.get("active") is True and isinstance(v.get("number"), int)
        ]
        if active_numbers:
            return max(active_numbers)
    return None


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        services = client.list_services()
        if not isinstance(services, list) or not all(isinstance(s, dict) for s in services):
            raise IntegrationError("Fastly service lookup did not return a valid list", kind="malformed_response")

        active_services: List[Dict[str, Any]] = []
        inactive_excluded = 0
        for svc in services:
            ver = _active_version_number(svc)
            if ver is None:
                inactive_excluded += 1
                continue
            active_services.append({"service": svc, "version": ver})

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for item in active_services:
            svc = item["service"]
            version = item["version"]
            svc_id = str(svc.get("id") or "unknown")
            name = str(svc.get("name") or svc_id)

            waf = client.get_service_waf_status(svc_id, version)
            if not isinstance(waf, dict):
                raise IntegrationError("Fastly WAF lookup returned an unexpected payload", kind="malformed_response")
            logging_endpoints = client.list_service_logging(svc_id, version)
            if not isinstance(logging_endpoints, list):
                raise IntegrationError("Fastly logging lookup did not return a list", kind="malformed_response")

            waf_enabled = waf.get("enabled") is True
            logging_count = len(logging_endpoints)
            reasons: List[str] = []
            if not waf_enabled:
                reasons.append("WAF protection is not enabled on active version %d" % version)
            if logging_count == 0:
                reasons.append("no real-time logging endpoints configured on active version %d" % version)

            if reasons:
                failing_entities.append({
                    "id": svc_id,
                    "name": name,
                    "resource_type": "fastly_service",
                    "status": "failing",
                    "active_version": version,
                    "waf_enabled": waf_enabled,
                    "logging_endpoint_count": logging_count,
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    "id": svc_id,
                    "name": name,
                    "resource_type": "fastly_service",
                    "status": "passing",
                    "active_version": version,
                    "waf_enabled": True,
                    "logging_endpoint_count": logging_count,
                    "reason": "",
                })

        total = len(active_services)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "inactive_services_excluded": inactive_excluded,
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
                error="No active Fastly services were returned; verify token scope (global:read) and service visibility",
                summary="Nothing to evaluate; no active Fastly services returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d active Fastly service(s) lack WAF or real-time logging"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d active Fastly service(s) have WAF and real-time logging enabled" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Fastly WAF and logging configuration could not be checked",
        )
