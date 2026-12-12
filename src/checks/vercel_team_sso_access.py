"""PCI DSS 7.2.4 / SOC 2 CC6.3: Vercel team enforces SAML SSO and Owner least privilege.

Reads Vercel team configuration (`GET /v2/teams/{team_id}`) and team member
roles (`GET /v2/teams/{team_id}/members`). Passes only when:
  - Team SAML SSO is active and enforced (`saml.enforced is True` and
    `saml.connection.state == "active"`)
  - Team Owner assignments follow least privilege (1 to 5 Owners)
  - Every Owner account is confirmed

An empty member list returns `check_failed` so missing scopes never read as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "7.2.4"
CHECK_MODULE = "vercel_team_sso_access"
MAX_TEAM_OWNERS = 5
SCOPE = (
    "Vercel team SAML SSO enforcement and Owner role least-privilege governance "
    "(SAML enforced and 1 to 5 confirmed Owners)"
)
ENDPOINTS = [
    "GET /v2/teams/{team_id}",
    "GET /v2/teams/{team_id}/members?limit=100",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Vercel team enforces SAML SSO and Owner least privilege",
    "description": (
        "Verifies that the Vercel team enforces active SAML Single Sign-On and restricts "
        "confirmed Owner privileges to between 1 and 5 accounts."
    ),
    "category": "Cloud Infrastructure",
    "provider": "vercel",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Vercel dashboard and navigate to Team Settings > Security & Privacy.",
        "Configure an active SAML Single Sign-On connection with your identity provider and enable SAML enforcement.",
        "Review Team Settings > Members and downgrade excess Owner accounts to Member or Developer roles so at most 5 Owners remain.",
        "Re-run the Vercel checks in Vestra to confirm SAML SSO and Owner least privilege.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        team = client.get_team()
        if not isinstance(team, dict) or not team.get("id"):
            raise IntegrationError(
                "Vercel team lookup did not return a valid team object",
                kind="malformed_response",
            )
        members = client.list_team_members()
        if not isinstance(members, list) or not all(isinstance(m, dict) for m in members):
            raise IntegrationError(
                "Vercel team member lookup did not return a valid list",
                kind="malformed_response",
            )

        team_id = str(team.get("id") or getattr(client, "team_id", "") or "team")
        team_name = str(team.get("name") or team.get("slug") or team_id)

        if len(members) == 0:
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
                error="No Vercel team members were returned; verify team_id and token members:read scope",
                summary="Nothing to evaluate; no Vercel team members returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        saml = team.get("saml") if isinstance(team.get("saml"), dict) else {}
        connection = saml.get("connection") if isinstance(saml.get("connection"), dict) else {}
        saml_state = str(connection.get("state") or "unconfigured").lower()
        saml_enforced = saml.get("enforced") is True
        saml_active = saml_state == "active"

        saml_reasons: List[str] = []
        if not saml_active:
            saml_reasons.append("SAML connection state is %s (must be active)" % saml_state)
        if not saml_enforced:
            saml_reasons.append("SAML SSO enforcement is not enabled for the team")

        saml_entity = {
            "id": "vercel_team_sso:%s" % team_id,
            "name": "%s SAML SSO" % team_name,
            "resource_type": "vercel_team_sso",
            "status": "failing" if saml_reasons else "passing",
            "reason": "; ".join(saml_reasons),
            "saml_enforced": saml_enforced,
            "saml_connection_state": saml_state,
        }
        if saml_reasons:
            failing_entities.append(saml_entity)
        else:
            passing_entities.append(saml_entity)

        owners = [m for m in members if str(m.get("role") or "").upper() == "OWNER"]
        if len(owners) == 0 or len(owners) > MAX_TEAM_OWNERS:
            reason = (
                "No confirmed Vercel team Owners were found"
                if len(owners) == 0
                else "Vercel team has %d Owners (exceeds least-privilege maximum of %d)" % (len(owners), MAX_TEAM_OWNERS)
            )
            failing_entities.append({
                "id": "vercel_owner_policy:%s" % team_id,
                "name": "%s Owner Count Policy" % team_name,
                "resource_type": "vercel_owner_policy",
                "status": "failing",
                "reason": reason,
                "owner_count": len(owners),
                "max_owners": MAX_TEAM_OWNERS,
            })

        for owner in owners:
            uid = str(owner.get("uid") or owner.get("id") or owner.get("email") or "unknown")
            label = str(owner.get("email") or owner.get("username") or uid)
            confirmed = owner.get("confirmed") is not False
            owner_entity = {
                "id": uid,
                "name": label,
                "resource_type": "vercel_team_owner",
                "status": "passing" if confirmed else "failing",
                "reason": "" if confirmed else "Owner account invitation is unconfirmed",
                "role": "OWNER",
                "confirmed": confirmed,
            }
            if confirmed:
                passing_entities.append(owner_entity)
            else:
                failing_entities.append(owner_entity)

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "team_id": team_id,
            "team_name": team_name,
            "member_count": len(members),
            "owner_count": len(owners),
            "max_owners": MAX_TEAM_OWNERS,
            "saml_enforced": saml_enforced and saml_active,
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
                summary="%d of %d Vercel team SSO and Owner governance checks failed"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="Vercel team %s enforces SAML SSO with %d confirmed Owner(s)" % (team_name, len(owners)),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Vercel team SSO and access posture could not be checked",
        )
