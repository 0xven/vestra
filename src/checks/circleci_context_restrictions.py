"""PCI DSS 7.2.5 / SOC 2 CC6.3, CC8.1: CircleCI contexts enforce access restrictions.

Lists every context owned by the configured CircleCI organization and inspects
its configured security restrictions. A context passes only when it defines at
least one scoped project, security group, or expression restriction rather than
remaining unrestricted to all members or all projects.

An empty context list returns `check_failed` so an unscoped token or wrong
`org_slug` never reads as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "7.2.5"
CHECK_MODULE = "circleci_context_restrictions"
SCOPE = "Project and security group access restrictions across every CircleCI organization context"
ENDPOINTS = [
    "GET /api/v2/context?owner-slug={org_slug}",
    "GET /api/v2/context/{context_id}/restrictions",
]
VALID_RESTRICTION_TYPES = frozenset({"project", "group", "expression"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "CircleCI contexts restrict access to scoped projects or groups",
    "description": (
        "Verifies that every CircleCI organization context restricts shared CI/CD "
        "environment access to specific projects or security groups instead of all members."
    ),
    "category": "Code & SDLC",
    "provider": "circleci",
    "sla_hours": 48,
    "remediation_steps": [
        "Open CircleCI Organization Settings > Contexts and select each unrestricted context listed in findings.",
        "Add a project restriction or scoped security group so only authorized pipelines can read the context.",
        "Remove the broad All members access rule once scoped project or group restrictions are applied.",
        "Re-run the CircleCI checks in Vestra to verify all contexts enforce least-privilege restrictions.",
    ],
}


def _is_scoped_restriction(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    if entry.get("all_projects") is True:
        return False
    rtype = str(entry.get("restriction_type") or "").strip().lower()
    if rtype not in VALID_RESTRICTION_TYPES:
        return False
    value = str(entry.get("restriction_value") or entry.get("project_id") or "").strip()
    if not value or value.lower() in ("all", "*"):
        return False
    name = str(entry.get("name") or "").strip().lower()
    if name == "all members":
        return False
    return True


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        contexts = client.list_contexts()
        if not isinstance(contexts, list) or not all(isinstance(c, dict) for c in contexts):
            raise IntegrationError("CircleCI client returned an invalid context list", kind="malformed_response")

        org_slug = str(getattr(client, "org_slug", "unknown"))

        if not contexts:
            evidence = {
                "scope": SCOPE,
                "org_slug": org_slug,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "entities": [],
                "lists_truncated": False,
                "endpoints": list(ENDPOINTS),
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No CircleCI contexts were returned for organization '%s'; verify org_slug and context read permissions"
                % org_slug,
                summary="Nothing to evaluate; no CircleCI contexts returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for ctx in contexts:
            cid = str(ctx.get("id") or ctx.get("name") or "unknown")
            name = str(ctx.get("name") or cid)
            restrictions = client.list_context_restrictions(cid)
            if not isinstance(restrictions, list) or not all(isinstance(r, dict) for r in restrictions):
                raise IntegrationError(
                    "CircleCI client returned an invalid context restrictions list",
                    kind="malformed_response",
                )

            scoped = [item for item in restrictions if _is_scoped_restriction(item)]
            if scoped:
                passing_entities.append(
                    {
                        "id": cid,
                        "name": name,
                        "resource_type": "circleci_context",
                        "status": "passing",
                        "restriction_count": len(scoped),
                        "restriction_types": sorted({str(item.get("restriction_type") or "") for item in scoped}),
                        "reason": "",
                    }
                )
            else:
                failing_entities.append(
                    {
                        "id": cid,
                        "name": name,
                        "resource_type": "circleci_context",
                        "status": "failing",
                        "restriction_count": 0,
                        "reason": "CircleCI context has no scoped project or security group restrictions",
                    }
                )

        total = len(contexts)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "org_slug": org_slug,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": list(ENDPOINTS),
        }

        if not failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "pass",
                checked_at,
                evidence,
                summary="All %d CircleCI context(s) enforce scoped project or group restrictions" % total,
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="%d of %d CircleCI context(s) lack scoped project or security group restrictions"
            % (len(failing_entities), total),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "CircleCI context restrictions could not be checked",
        )
