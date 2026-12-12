"""PCI DSS 6.3.1, 11.3.1 / SOC 2 CC7.1: No open critical Snyk vulnerabilities remain unresolved.

Reads Snyk monitored projects (`GET /rest/orgs/{org_id}/projects`) and open
high/critical issues (`GET /rest/orgs/{org_id}/issues`). If zero projects are
returned, returns `check_failed` so an unscoped token or empty org never reads
as a clean vulnerability scan. Fails whenever any open, non-ignored critical
vulnerability exists.
"""

from typing import Any, Dict, List, Set

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "6.3.1"
CHECK_MODULE = "snyk_critical_vulnerabilities"
SCOPE = (
    "Open non-ignored critical vulnerability findings across monitored Snyk "
    "projects in the configured organization"
)
ENDPOINTS = [
    "GET /rest/orgs/{org_id}/projects?version=2024-10-15",
    "GET /rest/orgs/{org_id}/issues?version=2024-10-15",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Snyk reports zero open critical vulnerabilities",
    "description": (
        "Verifies that monitored Snyk projects have zero open, non-ignored critical "
        "security vulnerabilities across dependencies, containers, and IaC."
    ),
    "category": "Vulnerability Management",
    "provider": "snyk",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Snyk organization dashboard and inspect each listed open critical vulnerability.",
        "Upgrade vulnerable packages, rebuild affected container images, or apply vendor patches in priority order.",
        "Where remediation requires a short window, document a risk-accepted exception with an expiry date.",
        "Re-run the Snyk checks in Vestra after Snyk re-tests the patched projects.",
    ],
}


def _scan_item_id(issue: Dict[str, Any]) -> str:
    rels = issue.get("relationships")
    if isinstance(rels, dict):
        scan_item = rels.get("scan_item")
        if isinstance(scan_item, dict):
            data = scan_item.get("data")
            if isinstance(data, dict) and data.get("id"):
                return str(data["id"])
    return ""


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        projects = client.list_projects()
        if not isinstance(projects, list) or not all(isinstance(p, dict) for p in projects):
            raise IntegrationError("Snyk project lookup did not return a valid list", kind="malformed_response")

        if not projects:
            evidence = {
                "scope": SCOPE,
                "total": 0,
                "projects_checked": 0,
                "open_critical_count": 0,
                "open_high_count": 0,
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
                error="No Snyk projects were returned; zero open vulnerabilities cannot be evidenced without monitored projects",
                summary="Nothing to evaluate; no Snyk projects returned",
            )

        issues = client.list_issues()
        if not isinstance(issues, list) or not all(isinstance(i, dict) for i in issues):
            raise IntegrationError("Snyk issue lookup did not return a valid list", kind="malformed_response")

        project_names: Dict[str, str] = {}
        for proj in projects:
            pid = str(proj.get("id") or "")
            attrs = proj.get("attributes") if isinstance(proj.get("attributes"), dict) else proj
            pname = str(attrs.get("name") or pid or "unknown")
            if pid:
                project_names[pid] = pname

        failing_entities: List[Dict[str, Any]] = []
        affected_project_ids: Set[str] = set()
        open_high_count = 0

        for issue in issues:
            attrs = issue.get("attributes") if isinstance(issue.get("attributes"), dict) else issue
            status_val = str(attrs.get("status") or "open").strip().lower()
            if status_val != "open" or attrs.get("ignored") is True:
                continue
            severity = str(attrs.get("effective_severity_level") or attrs.get("severity") or "").strip().lower()
            if severity == "high":
                open_high_count += 1
                continue
            if severity != "critical":
                continue

            iid = str(issue.get("id") or attrs.get("key") or "unknown")
            key = str(attrs.get("key") or iid)
            title = str(attrs.get("title") or key)
            proj_id = _scan_item_id(issue)
            proj_name = project_names.get(proj_id, proj_id or "organization")
            if proj_id:
                affected_project_ids.add(proj_id)

            failing_entities.append({
                "id": iid,
                "name": "%s (%s)" % (title, key),
                "resource_type": "snyk_issue",
                "status": "failing",
                "severity": "critical",
                "issue_key": key,
                "project_name": proj_name,
                "reason": "Open critical vulnerability %s in %s" % (key, proj_name),
            })

        passing_entities: List[Dict[str, Any]] = []
        for proj in projects:
            pid = str(proj.get("id") or "unknown")
            if pid in affected_project_ids:
                continue
            attrs = proj.get("attributes") if isinstance(proj.get("attributes"), dict) else proj
            pname = str(attrs.get("name") or pid)
            passing_entities.append({
                "id": pid,
                "name": pname,
                "resource_type": "snyk_project",
                "status": "passing",
                "reason": "",
            })

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "projects_checked": len(projects),
            "open_critical_count": len(failing_entities),
            "open_high_count": open_high_count,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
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
                summary="%d open critical Snyk vulnerability finding(s) across %d monitored project(s)"
                % (len(failing_entities), len(projects)),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="0 open critical Snyk vulnerabilities across %d monitored project(s)" % len(projects),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Snyk critical vulnerabilities could not be checked",
        )
