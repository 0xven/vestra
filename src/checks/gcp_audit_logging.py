"""PCI DSS 10.2.1 / SOC 2 CC7.2: GCP Cloud Audit Logs and export sinks are active.

Inspects the project IAM policy (`projects.getIamPolicy`) for `allServices`
Cloud Audit Logs covering `ADMIN_READ`, `DATA_READ`, and `DATA_WRITE`, and
verifies at least one active Cloud Logging export sink (`projects.sinks.list`).

An empty IAM policy response with no bindings, auditConfigs, or etag returns
`check_failed` so missing Resource Manager permissions never read as a pass.
"""

from typing import Any, Dict, List, Set

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "10.2.1"
CHECK_MODULE = "gcp_audit_logging"
SCOPE = (
    "Google Cloud project IAM auditConfigs (allServices ADMIN_READ, DATA_READ, DATA_WRITE) "
    "and active Cloud Logging export sinks"
)
ENDPOINTS = [
    "POST /v1/projects/{project_id}:getIamPolicy",
    "GET /v2/projects/{project_id}/sinks",
]
REQUIRED_LOG_TYPES = ("ADMIN_READ", "DATA_READ", "DATA_WRITE")

CHECK_METADATA: Dict[str, Any] = {
    "title": "GCP Cloud Audit Logs and logging sinks are active",
    "description": (
        "Verifies that the Google Cloud project enables Data Access audit logging "
        "(ADMIN_READ, DATA_READ, DATA_WRITE) for allServices and maintains at least "
        "one active Cloud Logging export sink."
    ),
    "category": "Cloud Infrastructure",
    "provider": "gcp",
    "sla_hours": 24,
    "remediation_steps": [
        "Open Google Cloud Console > IAM & Admin > Audit Logs for the target project.",
        "Enable Admin Read, Data Read, and Data Write audit logs across allServices (Default Audit Config).",
        "Navigate to Logging > Log Router and ensure at least one active export sink routes audit logs to durable storage.",
        "Re-run the Google Cloud Platform checks in Vestra to confirm active audit logging.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        policy = client.get_project_iam_policy()
        if not isinstance(policy, dict):
            raise IntegrationError(
                "GCP Resource Manager did not return a valid IAM policy object",
                kind="malformed_response",
            )
        if not policy.get("bindings") and not policy.get("auditConfigs") and not policy.get("etag"):
            project_id = str(getattr(client, "project_id", "") or "")
            evidence = {
                "scope": SCOPE,
                "project_id": project_id,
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
                error="GCP project IAM policy response was empty; verify resourcemanager.projects.getIamPolicy scope",
                summary="Nothing to evaluate; GCP project IAM policy was empty",
            )

        sinks = client.list_log_sinks()
        if not isinstance(sinks, list) or not all(isinstance(s, dict) for s in sinks):
            raise IntegrationError(
                "GCP Cloud Logging lookup did not return a valid sink list",
                kind="malformed_response",
            )

        project_id = str(getattr(client, "project_id", "") or "project")
        raw_audit_configs = policy.get("auditConfigs") or []
        if not isinstance(raw_audit_configs, list):
            raise IntegrationError("GCP IAM policy auditConfigs must be a list", kind="malformed_response")

        covered_log_types: Set[str] = set()
        exempted_all_services: List[str] = []
        for cfg in raw_audit_configs:
            if not isinstance(cfg, dict) or str(cfg.get("service") or "") != "allServices":
                continue
            log_cfgs = cfg.get("auditLogConfigs") or []
            if not isinstance(log_cfgs, list):
                continue
            for entry in log_cfgs:
                if not isinstance(entry, dict):
                    continue
                log_type = str(entry.get("logType") or "").upper()
                if log_type in REQUIRED_LOG_TYPES:
                    covered_log_types.add(log_type)
                exempted = entry.get("exemptedMembers") or []
                if isinstance(exempted, list):
                    for member in exempted:
                        m = str(member)
                        if m in ("allUsers", "allAuthenticatedUsers") and m not in exempted_all_services:
                            exempted_all_services.append(m)

        missing_log_types = [lt for lt in REQUIRED_LOG_TYPES if lt not in covered_log_types]
        audit_reasons: List[str] = []
        if missing_log_types:
            audit_reasons.append(
                "allServices auditConfig is missing log types: %s" % ", ".join(missing_log_types)
            )
        if exempted_all_services:
            audit_reasons.append(
                "allServices auditConfig has broad exempted members: %s" % ", ".join(exempted_all_services)
            )

        passing_entities: List[Dict[str, Any]] = []
        failing_entities: List[Dict[str, Any]] = []

        audit_entity = {
            "id": "gcp_audit_config:%s" % project_id,
            "name": "Cloud Audit Logs (allServices)",
            "resource_type": "gcp_audit_config",
            "status": "failing" if audit_reasons else "passing",
            "reason": "; ".join(audit_reasons),
            "covered_log_types": sorted(covered_log_types),
            "missing_log_types": missing_log_types,
        }
        if audit_reasons:
            failing_entities.append(audit_entity)
        else:
            passing_entities.append(audit_entity)

        active_sinks: List[Dict[str, Any]] = []
        inactive_sinks: List[Dict[str, Any]] = []
        for sink in sinks:
            sink_name = str(sink.get("name") or "unknown")
            destination = str(sink.get("destination") or "").strip()
            disabled = sink.get("disabled") is True
            if not disabled and destination:
                active_sinks.append({
                    "id": "%s/%s" % (project_id, sink_name),
                    "name": sink_name,
                    "resource_type": "gcp_logging_sink",
                    "status": "passing",
                    "reason": "",
                    "destination": destination,
                    "disabled": False,
                })
            else:
                reason = (
                    "Cloud Logging sink is disabled"
                    if disabled
                    else "Cloud Logging sink has no export destination configured"
                )
                inactive_sinks.append({
                    "id": "%s/%s" % (project_id, sink_name),
                    "name": sink_name,
                    "resource_type": "gcp_logging_sink",
                    "status": "failing",
                    "reason": reason,
                    "destination": destination,
                    "disabled": disabled,
                })

        if active_sinks:
            passing_entities.extend(active_sinks)
        elif inactive_sinks:
            failing_entities.extend(inactive_sinks)
        else:
            failing_entities.append({
                "id": "gcp_logging_sink:%s" % project_id,
                "name": "Project Cloud Logging Export Sinks",
                "resource_type": "gcp_logging_sink",
                "status": "failing",
                "reason": "No Cloud Logging export sinks are configured for this project",
                "destination": "",
                "disabled": False,
            })

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "project_id": project_id,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "active_sink_count": len(active_sinks),
            "disabled_sink_count": len(inactive_sinks),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d GCP audit logging checks failed for project %s" % (len(failing_entities), total, project_id),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="GCP project %s enforces allServices Cloud Audit Logs with %d active export sink(s)"
            % (project_id, len(active_sinks)),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "GCP Cloud Audit Logs posture could not be checked",
        )
