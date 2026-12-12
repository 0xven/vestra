"""PCI DSS 6.3.2 / SOC 2 CC7.1: Snyk projects are actively monitored with recurring scans.

Lists Snyk organization projects (`GET /rest/orgs/{org_id}/projects`) and
verifies that every project has active monitoring enabled and does not disable
recurring vulnerability scans. An empty project list returns `check_failed`.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "6.3.2"
CHECK_MODULE = "snyk_project_coverage"
SCOPE = (
    "Snyk organization project inventory; every imported project must remain "
    "active with recurring vulnerability scanning enabled"
)
ENDPOINTS = ["GET /rest/orgs/{org_id}/projects?version=2024-10-15"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Snyk projects are actively monitored with recurring scans",
    "description": (
        "Verifies that every Snyk project in the organization is active and has "
        "recurring automated vulnerability scanning enabled."
    ),
    "category": "Vulnerability Management",
    "provider": "snyk",
    "sla_hours": 72,
    "remediation_steps": [
        "Open Snyk Projects for your organization and review each inactive or unscheduled project.",
        "Re-activate monitoring for active production repositories and remove decommissioned targets.",
        "Set recurring test frequency to daily or weekly in each project's Settings.",
        "Re-run the Snyk checks in Vestra to confirm active project coverage.",
    ],
}


def _recurring_frequency(attrs: Dict[str, Any]) -> str:
    settings = attrs.get("settings")
    if isinstance(settings, dict):
        recurring = settings.get("recurring_tests")
        if isinstance(recurring, dict) and recurring.get("frequency") is not None:
            return str(recurring["frequency"]).strip().lower()
    return ""


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        projects = client.list_projects()
        if not isinstance(projects, list) or not all(isinstance(p, dict) for p in projects):
            raise IntegrationError("Snyk project lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for proj in projects:
            pid = str(proj.get("id") or "unknown")
            attrs = proj.get("attributes") if isinstance(proj.get("attributes"), dict) else proj
            name = str(attrs.get("name") or pid)
            proj_status = str(attrs.get("status") or "").strip().lower()
            proj_type = str(attrs.get("type") or "")
            frequency = _recurring_frequency(attrs)

            reasons: List[str] = []
            if proj_status != "active":
                reasons.append("project monitoring status is '%s' (must be active)" % (proj_status or "unknown"))
            if frequency == "never":
                reasons.append("recurring automated vulnerability tests are disabled (frequency is never)")

            if reasons:
                failing_entities.append({
                    "id": pid,
                    "name": name,
                    "resource_type": "snyk_project",
                    "status": "failing",
                    "project_status": proj_status or "unknown",
                    "project_type": proj_type,
                    "recurring_frequency": frequency or "unspecified",
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    "id": pid,
                    "name": name,
                    "resource_type": "snyk_project",
                    "status": "passing",
                    "project_status": "active",
                    "project_type": proj_type,
                    "recurring_frequency": frequency or "default",
                    "reason": "",
                })

        total = len(projects)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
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
                error="No Snyk projects were returned; verify org_id and org.project.read scope",
                summary="Nothing to evaluate; no Snyk projects returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Snyk project(s) are inactive or lack recurring scans"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Snyk project(s) are actively monitored with recurring scans" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Snyk project monitoring coverage could not be checked",
        )
