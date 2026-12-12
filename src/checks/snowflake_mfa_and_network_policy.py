"""PCI DSS 8.4.2, 1.3.1 / SOC 2 CC6.1, CC6.6: Snowflake user MFA and network policy.

Queries Snowflake via read-only SQL API statements to verify that:
  1. An account-level Snowflake network policy is active and restricts access.
  2. Every active human Snowflake user has MFA enrolled.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.4.2"
CHECK_MODULE = "snowflake_mfa_and_network_policy"
SCOPE = (
    "Snowflake must enforce an active account-level network policy and require MFA enrollment "
    "for every active human user account"
)
ENDPOINTS = [
    "POST /api/v2/statements (SHOW USERS)",
    "POST /api/v2/statements (SHOW NETWORK POLICIES)",
    "POST /api/v2/statements (SHOW PARAMETERS LIKE 'NETWORK_POLICY' IN ACCOUNT)",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Snowflake enforces user MFA and an active account network policy",
    "description": (
        "Verifies that an active account-level Snowflake network policy restricts allowed IP ranges "
        "and that every active human Snowflake user has MFA enrolled."
    ),
    "category": "Data Platforms",
    "provider": "snowflake",
    "sla_hours": 24,
    "remediation_steps": [
        "Open Snowsight and navigate to Admin > Security > Network Policies to create and activate an account-level network policy.",
        "Require MFA enrollment for every active human Snowflake user listed in findings.",
        "Disable dormant user accounts and classify automated workloads with the SERVICE user type.",
        "Re-run the Snowflake checks in Vestra to confirm MFA and network policy compliance.",
    ],
}

_NON_HUMAN_USER_TYPES = frozenset({"SERVICE", "LEGACY_SERVICE"})


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _user_has_mfa(user: Dict[str, Any]) -> bool:
    for key in ("ext_authn_duo", "has_mfa", "mfa_enrolled"):
        if key in user and _as_bool(user.get(key)):
            return True
    return False


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        users = client.list_users()
        if not isinstance(users, list) or not all(isinstance(u, dict) for u in users):
            raise IntegrationError("Snowflake SHOW USERS did not return a valid list", kind="malformed_response")

        policies = client.list_network_policies()
        if not isinstance(policies, list) or not all(isinstance(p, dict) for p in policies):
            raise IntegrationError(
                "Snowflake SHOW NETWORK POLICIES did not return a valid list",
                kind="malformed_response",
            )

        active_policy = client.get_account_network_policy()
        active_policy_name = str(active_policy or "").strip()
        account_id = str(getattr(client, "account_identifier", "") or "unknown")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        service_users_skipped = 0
        disabled_users_skipped = 0
        active_human_users = 0

        # Evaluate account-level network policy.
        policy_by_name = {
            str(p.get("name") or "").strip().upper(): p
            for p in policies
            if str(p.get("name") or "").strip()
        }
        if not active_policy_name:
            failing_entities.append({
                "id": "account_network_policy",
                "name": "Account Network Policy (%s)" % account_id,
                "resource_type": "snowflake_network_policy",
                "status": "failing",
                "reason": "No account-level Snowflake network policy is active",
            })
        else:
            matched_policy = policy_by_name.get(active_policy_name.upper())
            if matched_policy is None:
                failing_entities.append({
                    "id": active_policy_name,
                    "name": "Account Network Policy (%s)" % active_policy_name,
                    "resource_type": "snowflake_network_policy",
                    "status": "failing",
                    "reason": "Active NETWORK_POLICY '%s' was not found in SHOW NETWORK POLICIES" % active_policy_name,
                })
            else:
                allowed_entries = _as_int(matched_policy.get("entries_in_allowed_ip_list"), default=-1)
                if allowed_entries == 0:
                    failing_entities.append({
                        "id": active_policy_name,
                        "name": active_policy_name,
                        "resource_type": "snowflake_network_policy",
                        "status": "failing",
                        "reason": "Active Snowflake network policy '%s' defines zero allowed IP entries" % active_policy_name,
                        "allowed_ip_entries": 0,
                    })
                else:
                    passing_entities.append({
                        "id": active_policy_name,
                        "name": active_policy_name,
                        "resource_type": "snowflake_network_policy",
                        "status": "passing",
                        "reason": "",
                        "allowed_ip_entries": allowed_entries if allowed_entries >= 0 else None,
                    })

        # Evaluate active human users for MFA enrollment.
        for user in users:
            if _as_bool(user.get("disabled")):
                disabled_users_skipped += 1
                continue
            user_type = str(user.get("type") or "PERSON").strip().upper()
            if user_type in _NON_HUMAN_USER_TYPES:
                service_users_skipped += 1
                continue

            active_human_users += 1
            uname = str(user.get("name") or user.get("login_name") or "unknown").strip()
            display = str(user.get("display_name") or user.get("login_name") or uname).strip()
            login_name = str(user.get("login_name") or "").strip()

            if _user_has_mfa(user):
                passing_entities.append({
                    "id": uname,
                    "name": display,
                    "resource_type": "snowflake_user",
                    "status": "passing",
                    "reason": "",
                    "login_name": login_name or None,
                    "mfa_enrolled": True,
                })
            else:
                failing_entities.append({
                    "id": uname,
                    "name": display,
                    "resource_type": "snowflake_user",
                    "status": "failing",
                    "reason": "Active human Snowflake user does not have MFA enrolled",
                    "login_name": login_name or None,
                    "mfa_enrolled": False,
                })

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "account_identifier": account_id,
            "active_network_policy": active_policy_name or None,
            "network_policy_count": len(policies),
            "active_human_users": active_human_users,
            "service_users_skipped": service_users_skipped,
            "disabled_users_skipped": disabled_users_skipped,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if len(users) == 0 or active_human_users == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "No active human Snowflake users were returned for account %s; verify SQL API role permissions"
                    % account_id
                ),
                summary="Nothing to evaluate; no active human Snowflake users returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Snowflake MFA and network policy checks failed in %s"
                % (len(failing_entities), total, account_id),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d active human Snowflake users have MFA enrolled and account network policy '%s' is active"
            % (active_human_users, active_policy_name),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Snowflake MFA and network policy posture could not be checked",
        )
