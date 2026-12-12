"""PCI DSS 6.4.2 / SOC 2 CC6.6: Vercel projects enforce deployment protection on preview environments.

Lists all Vercel projects for the configured team (`GET /v9/projects`) and
verifies each project enables at least one active Deployment Protection control
(Vercel Authentication / `ssoProtection`, Password Protection /
`passwordProtection`, or Trusted IPs / `trustedIps`) for preview or all
deployments.

An empty project list returns `check_failed` so missing `projects:read` scope
never reads as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "6.4.2"
CHECK_MODULE = "vercel_project_deployment_protection"
SCOPE = (
    "Vercel projects in the configured team "
    "(Deployment Protection enabled via Vercel Authentication, protection rule, or Trusted IPs)"
)
ENDPOINTS = [
    "GET /v9/projects?teamId={team_id}&limit=100",
]
PROTECTED_DEPLOYMENT_TYPES = frozenset({
    "all",
    "all_except_custom_domains",
    "preview",
    "standard_protection",
    "prod_deployment_urls_and_all_previews",
})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Vercel projects enforce Deployment Protection",
    "description": (
        "Verifies that every Vercel project in the configured team protects preview or "
        "non-production deployments with Vercel Authentication, access protection, or Trusted IPs."
    ),
    "category": "Cloud Infrastructure",
    "provider": "vercel",
    "sla_hours": 48,
    "remediation_steps": [
        "Open the Vercel dashboard and navigate to Project Settings > Deployment Protection for each flagged project.",
        "Enable Vercel Authentication (Standard Protection or All Deployments) or configure Trusted IPs.",
        "Verify preview deployment URLs are not exposed anonymously to the public internet.",
        "Re-run the Vercel checks in Vestra to confirm all projects enforce Deployment Protection.",
    ],
}


def _active_protections(project: Dict[str, Any]) -> List[str]:
    active: List[str] = []
    sso = project.get("ssoProtection")
    if isinstance(sso, dict) and str(sso.get("deploymentType") or "").lower() in PROTECTED_DEPLOYMENT_TYPES:
        active.append("ssoProtection:%s" % str(sso.get("deploymentType")))

    pwd = project.get("passwordProtection")
    if isinstance(pwd, dict) and str(pwd.get("deploymentType") or "").lower() in PROTECTED_DEPLOYMENT_TYPES:
        active.append("passwordProtection:%s" % str(pwd.get("deploymentType")))

    trusted = project.get("trustedIps")
    if isinstance(trusted, dict):
        dep_type = str(trusted.get("deploymentType") or "").lower()
        addresses = trusted.get("addresses")
        if dep_type in PROTECTED_DEPLOYMENT_TYPES and isinstance(addresses, list) and len(addresses) > 0:
            active.append("trustedIps:%s" % str(trusted.get("deploymentType")))
    return active


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        projects = client.list_projects()
        if not isinstance(projects, list) or not all(isinstance(p, dict) for p in projects):
            raise IntegrationError(
                "Vercel project lookup did not return a valid list",
                kind="malformed_response",
            )

        team_id = str(getattr(client, "team_id", "") or "")
        if len(projects) == 0:
            evidence = {
                "scope": SCOPE,
                "team_id": team_id,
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
                error="No Vercel projects were returned for this team; verify team_id and projects:read token scope",
                summary="Nothing to evaluate; no Vercel projects returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for project in projects:
            pid = str(project.get("id") or project.get("name") or "unknown")
            pname = str(project.get("name") or pid)
            framework = str(project.get("framework") or "")
            mechanisms = _active_protections(project)

            entity = {
                "id": pid,
                "name": pname,
                "resource_type": "vercel_project",
                "status": "passing" if mechanisms else "failing",
                "reason": (
                    ""
                    if mechanisms
                    else "Project has no active Deployment Protection (Vercel Authentication, access gate, or Trusted IPs)"
                ),
                "framework": framework,
                "protection_mechanisms": mechanisms,
            }
            if mechanisms:
                passing_entities.append(entity)
            else:
                failing_entities.append(entity)

        total = len(projects)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "team_id": team_id,
            "total": total,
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
                summary="%d of %d Vercel projects lack Deployment Protection" % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Vercel projects enforce Deployment Protection" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Vercel project Deployment Protection posture could not be checked",
        )
