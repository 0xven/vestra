"""PCI DSS 7.2.4 / SOC 2 CC6.3: Snowflake ACCOUNTADMIN grants follow least privilege.

Audits `SHOW GRANTS OF ROLE ACCOUNTADMIN` joined against `SHOW USERS` to verify:
  1. Active ACCOUNTADMIN user holders stay within least-privilege bounds (at most 3).
  2. Zero disabled user accounts hold ACCOUNTADMIN.
  3. Every active ACCOUNTADMIN user holder has MFA enrolled.
  4. ACCOUNTADMIN is not indirectly granted to downstream roles.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "7.2.4"
CHECK_MODULE = "snowflake_accountadmin_least_privilege"
MAX_ACCOUNTADMINS = 3
SCOPE = (
    "Snowflake ACCOUNTADMIN role grants must be limited to at most %d active, MFA-enrolled "
    "users with zero disabled holders and zero delegated role grants" % MAX_ACCOUNTADMINS
)
ENDPOINTS = [
    "POST /api/v2/statements (SHOW GRANTS OF ROLE ACCOUNTADMIN)",
    "POST /api/v2/statements (SHOW USERS)",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Snowflake ACCOUNTADMIN grants follow least privilege and MFA",
    "description": (
        "Verifies that active Snowflake ACCOUNTADMIN holders stay within least-privilege bounds "
        "(at most 3 active users), zero disabled accounts hold ACCOUNTADMIN, and every holder has MFA enrolled."
    ),
    "category": "Data Platforms",
    "provider": "snowflake",
    "sla_hours": 24,
    "remediation_steps": [
        "Open Snowsight and execute SHOW GRANTS OF ROLE ACCOUNTADMIN to inspect all current grantees.",
        "Revoke ACCOUNTADMIN from disabled users, delegated roles, or excess accounts so at most 3 active holders remain.",
        "Ensure every remaining ACCOUNTADMIN user has MFA enrolled and delegate routine work to SYSADMIN or SECURITYADMIN.",
        "Re-run the Snowflake checks in Vestra to confirm ACCOUNTADMIN least-privilege compliance.",
    ],
}


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def _user_has_mfa(user: Dict[str, Any]) -> bool:
    for key in ("ext_authn_duo", "has_mfa", "mfa_enrolled"):
        if key in user and _as_bool(user.get(key)):
            return True
    return False


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        grants = client.list_accountadmin_grants()
        if not isinstance(grants, list) or not all(isinstance(g, dict) for g in grants):
            raise IntegrationError(
                "Snowflake SHOW GRANTS OF ROLE ACCOUNTADMIN did not return a valid list",
                kind="malformed_response",
            )

        users = client.list_users()
        if not isinstance(users, list) or not all(isinstance(u, dict) for u in users):
            raise IntegrationError("Snowflake SHOW USERS did not return a valid list", kind="malformed_response")

        account_id = str(getattr(client, "account_identifier", "") or "unknown")
        users_by_name: Dict[str, Dict[str, Any]] = {}
        for user in users:
            uname = str(user.get("name") or "").strip().upper()
            login = str(user.get("login_name") or "").strip().upper()
            if uname:
                users_by_name[uname] = user
            if login and login not in users_by_name:
                users_by_name[login] = user

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        active_user_holders = 0
        user_grant_count = 0
        seen_grantees = set()

        for grant in grants:
            granted_to = str(grant.get("granted_to") or "USER").strip().upper()
            grantee = str(grant.get("grantee_name") or grant.get("name") or "").strip()
            if not grantee:
                continue
            dedup_key = (granted_to, grantee.upper())
            if dedup_key in seen_grantees:
                continue
            seen_grantees.add(dedup_key)

            if granted_to != "USER":
                failing_entities.append({
                    "id": "role:%s" % grantee,
                    "name": "Role %s" % grantee,
                    "resource_type": "snowflake_accountadmin_grant",
                    "status": "failing",
                    "reason": "ACCOUNTADMIN is granted to %s '%s'; assign ACCOUNTADMIN directly only to named MFA-protected users"
                    % (granted_to.lower(), grantee),
                    "granted_to": granted_to,
                })
                continue

            user_grant_count += 1
            user_record = users_by_name.get(grantee.upper())
            reasons: List[str] = []
            disabled = False
            mfa_enrolled = False

            if user_record is None:
                active_user_holders += 1
                reasons.append("ACCOUNTADMIN grantee was not found in SHOW USERS to verify MFA and active status")
            else:
                disabled = _as_bool(user_record.get("disabled"))
                mfa_enrolled = _user_has_mfa(user_record)
                if disabled:
                    reasons.append("disabled Snowflake account still holds ACCOUNTADMIN role")
                else:
                    active_user_holders += 1
                if not mfa_enrolled:
                    reasons.append("ACCOUNTADMIN holder does not have MFA enrolled")

            display = (
                str(user_record.get("display_name") or user_record.get("login_name") or grantee).strip()
                if user_record is not None
                else grantee
            )
            entity_base = {
                "id": grantee,
                "name": display,
                "resource_type": "snowflake_accountadmin_grant",
                "granted_to": "USER",
                "disabled": disabled,
                "mfa_enrolled": mfa_enrolled,
            }
            if reasons:
                failing_entities.append({
                    **entity_base,
                    "status": "failing",
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    **entity_base,
                    "status": "passing",
                    "reason": "",
                })

        if active_user_holders > MAX_ACCOUNTADMINS:
            failing_entities.insert(
                0,
                {
                    "id": "accountadmin_threshold",
                    "name": "ACCOUNTADMIN Active Holder Limit",
                    "resource_type": "snowflake_role_policy",
                    "status": "failing",
                    "reason": (
                        "%d active users hold ACCOUNTADMIN, exceeding the least-privilege limit of %d"
                        % (active_user_holders, MAX_ACCOUNTADMINS)
                    ),
                    "active_holders": active_user_holders,
                    "max_allowed": MAX_ACCOUNTADMINS,
                },
            )

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "account_identifier": account_id,
            "accountadmin_user_count": user_grant_count,
            "active_accountadmin_count": active_user_holders,
            "max_allowed_accountadmins": MAX_ACCOUNTADMINS,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if len(grants) == 0 or total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "No Snowflake ACCOUNTADMIN grants were returned for account %s; verify SQL API role permissions"
                    % account_id
                ),
                summary="Nothing to evaluate; no Snowflake ACCOUNTADMIN grants returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d Snowflake ACCOUNTADMIN least-privilege or MFA finding(s) detected in %s"
                % (len(failing_entities), account_id),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Snowflake ACCOUNTADMIN holder(s) in %s are active, MFA-enrolled, and within least-privilege limits"
            % (active_user_holders, account_id),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Snowflake ACCOUNTADMIN least-privilege posture could not be checked",
        )
