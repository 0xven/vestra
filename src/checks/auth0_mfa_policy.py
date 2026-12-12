"""PCI DSS 8.4.2 / SOC 2 CC6.1: Auth0 MFA enforcement policy and user coverage.

Verifies three conditions together:
1. At least one strong Guardian MFA factor (non-recovery-code) is enabled.
2. The Auth0 Guardian enforcement policy requires MFA for all applications
   (`all-applications`).
3. Every active (non-blocked) Auth0 user has MFA enrolled.

An empty factor list or empty active-user list returns `check_failed` rather
than a false pass so missing Management API scopes cannot read as compliant.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "8.4.2"
CHECK_MODULE = "auth0_mfa_policy"
SCOPE = (
    "Auth0 Guardian MFA factors, tenant MFA enforcement policy, and MFA "
    "enrollment across every active non-blocked user"
)
ENDPOINTS = [
    "GET /api/v2/guardian/factors",
    "GET /api/v2/guardian/policies",
    "GET /api/v2/users",
]
WEAK_OR_RECOVERY_FACTORS = frozenset({"recovery-code"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Auth0 enforces MFA policy and active user enrollment",
    "description": (
        "Verifies that Auth0 enables at least one strong Guardian MFA factor, "
        "enforces the all-applications MFA policy, and confirms every active user is enrolled."
    ),
    "category": "Identity & Access",
    "provider": "auth0",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Auth0 Dashboard and navigate to Security > Multi-factor Auth.",
        "Enable at least one strong factor such as WebAuthn, One-time Password, or Push Notification.",
        "Set Require Multi-factor Auth policy to Always (all-applications) and require listed users to enroll.",
        "Re-run the Auth0 checks in Vestra to verify full MFA enforcement and coverage.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        factors = client.get_guardian_factors()
        policies = client.get_guardian_policies()
        users = client.list_users()

        if not isinstance(factors, list) or not all(isinstance(f, dict) for f in factors):
            raise IntegrationError("Auth0 client returned an invalid Guardian factor list", kind="malformed_response")
        if not isinstance(policies, list):
            raise IntegrationError("Auth0 client returned an invalid Guardian policy list", kind="malformed_response")
        if not isinstance(users, list) or not all(isinstance(u, dict) for u in users):
            raise IntegrationError("Auth0 client returned an invalid user list", kind="malformed_response")

        domain = str(getattr(client, "domain", "unknown"))
        active_users = [user for user in users if user.get("blocked") is not True]
        blocked_excluded = len(users) - len(active_users)

        if not factors:
            evidence = {
                "scope": SCOPE,
                "domain": domain,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "active_users": len(active_users),
                "blocked_users_excluded": blocked_excluded,
                "enabled_factors": [],
                "active_policies": [str(p) for p in policies],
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
                error="No Auth0 Guardian MFA factors were returned; check read:guardian_factors scope",
                summary="Nothing to evaluate; no Auth0 Guardian factors returned",
            )

        if not active_users:
            evidence = {
                "scope": SCOPE,
                "domain": domain,
                "total": 0,
                "passing_count": 0,
                "failing_count": 0,
                "active_users": 0,
                "blocked_users_excluded": blocked_excluded,
                "enabled_factors": [str(f.get("name") or "") for f in factors if f.get("enabled") is True],
                "active_policies": [str(p) for p in policies],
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
                error="No active Auth0 users were returned, so MFA coverage cannot be evidenced; check read:users scope",
                summary="Nothing to evaluate; no active Auth0 users returned",
            )

        normalized_policies = [str(p).strip().lower() for p in policies if str(p).strip()]
        enforces_all_apps = "all-applications" in normalized_policies

        enabled_strong_factors = [
            str(f.get("name") or "")
            for f in factors
            if f.get("enabled") is True
            and str(f.get("name") or "").strip().lower() not in WEAK_OR_RECOVERY_FACTORS
            and str(f.get("name") or "").strip()
        ]

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        if enforces_all_apps:
            passing_entities.append(
                {
                    "id": "policy:%s" % domain,
                    "name": "Auth0 MFA Policy (%s)" % domain,
                    "resource_type": "mfa_policy",
                    "status": "passing",
                    "policies": normalized_policies,
                    "reason": "",
                }
            )
        else:
            reason = (
                "Auth0 MFA policy is not set to all-applications (current: %s)"
                % (", ".join(normalized_policies) if normalized_policies else "never")
            )
            failing_entities.append(
                {
                    "id": "policy:%s" % domain,
                    "name": "Auth0 MFA Policy (%s)" % domain,
                    "resource_type": "mfa_policy",
                    "status": "failing",
                    "policies": normalized_policies,
                    "reason": reason,
                }
            )

        if enabled_strong_factors:
            passing_entities.append(
                {
                    "id": "factors:%s" % domain,
                    "name": "Auth0 Guardian Factors (%s)" % domain,
                    "resource_type": "mfa_factor_set",
                    "status": "passing",
                    "enabled_factors": enabled_strong_factors,
                    "reason": "",
                }
            )
        else:
            failing_entities.append(
                {
                    "id": "factors:%s" % domain,
                    "name": "Auth0 Guardian Factors (%s)" % domain,
                    "resource_type": "mfa_factor_set",
                    "status": "failing",
                    "enabled_factors": [],
                    "reason": "No strong Guardian MFA factor is enabled on the tenant",
                }
            )

        enrolled_users = 0
        for user in active_users:
            uid = str(user.get("user_id") or user.get("email") or "unknown")
            email = str(user.get("email") or "")
            display_name = str(user.get("name") or email or uid)
            raw_mfa = user.get("multifactor")
            enrolled_factors = [str(item) for item in raw_mfa if item] if isinstance(raw_mfa, list) else []
            if enrolled_factors:
                enrolled_users += 1
                passing_entities.append(
                    {
                        "id": uid,
                        "name": display_name,
                        "email": email or None,
                        "resource_type": "auth0_user",
                        "status": "passing",
                        "mfa_factors": enrolled_factors,
                        "reason": "",
                    }
                )
            else:
                failing_entities.append(
                    {
                        "id": uid,
                        "name": display_name,
                        "email": email or None,
                        "resource_type": "auth0_user",
                        "status": "failing",
                        "mfa_factors": [],
                        "reason": "Active Auth0 user has no MFA factor enrolled",
                    }
                )

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)
        users_missing = len(active_users) - enrolled_users

        evidence = {
            "scope": SCOPE,
            "domain": domain,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "active_users": len(active_users),
            "blocked_users_excluded": blocked_excluded,
            "mfa_enrolled_users": enrolled_users,
            "users_without_mfa_count": users_missing,
            "enabled_factors": enabled_strong_factors,
            "active_policies": normalized_policies,
            "enforces_all_applications": enforces_all_apps,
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
                summary="Auth0 enforces all-applications MFA with %d strong factor(s) and all %d active user(s) enrolled"
                % (len(enabled_strong_factors), len(active_users)),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary="Auth0 MFA posture has %d failing control(s) across tenant policy, factors, and %d active user(s)"
            % (len(failing_entities), len(active_users)),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Auth0 MFA policy and user coverage could not be checked",
        )
