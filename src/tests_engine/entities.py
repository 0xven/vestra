"""Entity extraction from vendor check payloads and internal monitors, plus exception overlay."""

import uuid
from typing import Any, Dict, List, Optional, Tuple

from psycopg.types.json import Jsonb

from src.appstore.store import AppStore, utc_now

MAX_EXTRACTED_ENTITIES = 200


def _clean_text(value: Any, limit: int = 240) -> str:
    return str(value or "").strip()[:limit]


def _entity(
    resource_key: str,
    resource_type: str,
    external_id: str,
    resource_label: str,
    status: str,
    reason: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "resource_key": _clean_text(resource_key, 240),
        "resource_type": _clean_text(resource_type, 80),
        "external_id": _clean_text(external_id, 200),
        "resource_label": _clean_text(resource_label, 240),
        "status": status,
        "reason": _clean_text(reason, 400),
        "metadata": dict(metadata or {}),
    }


def _extract_entra_mfa(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("active_users") or 0)
    passing = int(evidence.get("mfa_registered_users") or 0)
    missing = evidence.get("users_without_mfa") or []
    entities: List[Dict[str, Any]] = []
    for item in missing:
        if not isinstance(item, dict):
            continue
        uid = _clean_text(item.get("id"))
        upn = _clean_text(item.get("user_principal_name"))
        label = _clean_text(item.get("display_name") or upn or uid or "Unknown user")
        ext_id = uid or upn or label
        is_priv = bool(item.get("is_privileged"))
        roles = item.get("privileged_roles") or []
        reason = (
            "Privileged account (%s) has no registered MFA method" % ", ".join(str(r) for r in roles)
            if is_priv and roles
            else "Privileged account has no registered MFA method"
            if is_priv
            else "No registered MFA method"
        )
        entities.append(
            _entity(
                "user:%s" % ext_id,
                "user",
                ext_id,
                label,
                "failing",
                reason,
                {
                    "user_principal_name": upn or None,
                    "is_privileged": is_priv,
                    "privileged_roles": list(roles),
                },
            )
        )
    failing_count = len(entities)
    total_count = max(total, passing + failing_count)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": max(0, passing),
        "failing_count": failing_count,
        "total_count": total_count,
    }


def _extract_entra_ca(evidence: Dict[str, Any]) -> Dict[str, Any]:
    policies = evidence.get("policies") or []
    qualifying = evidence.get("qualifying_policies") or []
    qualifying_ids = {str(p.get("id")) for p in qualifying if isinstance(p, dict) and p.get("id")}
    entities: List[Dict[str, Any]] = []
    if qualifying:
        for policy in policies:
            if not isinstance(policy, dict):
                continue
            pid = _clean_text(policy.get("id") or policy.get("display_name") or "policy")
            label = _clean_text(policy.get("display_name") or pid)
            if str(policy.get("id")) in qualifying_ids:
                entities.append(
                    _entity(
                        "policy:%s" % pid,
                        "conditional_access_policy",
                        pid,
                        label,
                        "passing",
                        "",
                        {"state": policy.get("state"), "requires_mfa": True, "covers_all": True},
                    )
                )
        return {
            "entities": entities[:MAX_EXTRACTED_ENTITIES],
            "passing_count": len(qualifying),
            "failing_count": 0,
            "total_count": max(int(evidence.get("policy_count") or 0), len(qualifying)),
        }

    # No qualifying Conditional Access policy exists.
    for policy in policies:
        if not isinstance(policy, dict):
            continue
        pid = _clean_text(policy.get("id") or policy.get("display_name") or "policy")
        label = _clean_text(policy.get("display_name") or pid)
        reasons: List[str] = []
        state = str(policy.get("state") or "unknown")
        if state != "enabled":
            reasons.append("policy state is %s (must be enabled)" % state)
        if not policy.get("covers_all_users_and_apps"):
            reasons.append("does not cover all users and all cloud apps")
        if not policy.get("requires_mfa"):
            reasons.append("grant controls do not require MFA")
        entities.append(
            _entity(
                "policy:%s" % pid,
                "conditional_access_policy",
                pid,
                label,
                "failing",
                "; ".join(reasons) or "Policy does not enforce MFA for all users and apps",
                {"state": state},
            )
        )
    if not entities:
        entities.append(
            _entity(
                "policy:tenant_mfa_ca",
                "conditional_access_policy",
                "tenant_mfa_ca",
                "Tenant Conditional Access MFA Policy",
                "failing",
                "No enabled Conditional Access policy enforces MFA for all users and apps",
            )
        )
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": 0,
        "failing_count": len(entities),
        "total_count": len(entities),
    }


def _extract_entra_privileged_roles(evidence: Dict[str, Any]) -> Dict[str, Any]:
    assignments = evidence.get("privileged_assignments") or []
    disabled_list = evidence.get("disabled_accounts_with_privileged_role") or []
    entities: List[Dict[str, Any]] = []
    failing_count = 0
    passing_count = 0

    source = assignments if assignments else disabled_list
    for item in source:
        if not isinstance(item, dict):
            continue
        uid = _clean_text(item.get("id"))
        role = _clean_text(item.get("role") or "Privileged Role")
        upn = _clean_text(item.get("user_principal_name"))
        display = _clean_text(item.get("display_name") or upn or uid or "Unknown account")
        ext_id = "%s:%s" % (uid or upn or display, role)
        label = "%s (%s)" % (display, role)
        if item.get("account_enabled") is False:
            failing_count += 1
            entities.append(
                _entity(
                    "role_assignment:%s" % ext_id,
                    "role_assignment",
                    ext_id,
                    label,
                    "failing",
                    "Disabled account still holds privileged role %s" % role,
                    {"user_id": uid or None, "user_principal_name": upn or None, "role": role},
                )
            )
        else:
            passing_count += 1
            entities.append(
                _entity(
                    "role_assignment:%s" % ext_id,
                    "role_assignment",
                    ext_id,
                    label,
                    "passing",
                    "",
                    {"user_id": uid or None, "user_principal_name": upn or None, "role": role},
                )
            )

    total = max(int(evidence.get("privileged_assignment_count") or 0), passing_count + failing_count)
    # Place failing entities first so callers inspecting top items see failures first.
    entities.sort(key=lambda e: (0 if e["status"] == "failing" else 1, e["resource_label"].lower()))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": max(failing_count, len(disabled_list)),
        "total_count": total,
    }


def _extract_entra_stale_accounts(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("active_users") or 0)
    threshold = int(evidence.get("stale_after_days") or 90)
    stale = evidence.get("stale_accounts") or []
    entities: List[Dict[str, Any]] = []
    for item in stale:
        if not isinstance(item, dict):
            continue
        uid = _clean_text(item.get("id"))
        upn = _clean_text(item.get("user_principal_name"))
        label = _clean_text(item.get("display_name") or upn or uid or "Unknown user")
        ext_id = uid or upn or label
        days = item.get("days_since_sign_in")
        if days is not None:
            reason = "No sign-in for %d days (threshold %d days)" % (int(days), threshold)
        else:
            reason = "No recorded sign-in activity within %d days" % threshold
        entities.append(
            _entity(
                "user:%s" % ext_id,
                "user",
                ext_id,
                label,
                "failing",
                reason,
                {
                    "user_principal_name": upn or None,
                    "last_sign_in": item.get("last_sign_in"),
                    "days_since_sign_in": days,
                },
            )
        )
    failing_count = max(int(evidence.get("stale_account_count") or 0), len(entities))
    passing_count = max(0, total - failing_count)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, failing_count),
    }


def _extract_intune_devices(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("devices_evaluated") or 0)
    passing = int(evidence.get("compliant_devices") or 0)
    non_compliant = evidence.get("non_compliant_devices") or []
    in_grace = evidence.get("in_grace_period_devices") or []
    entities: List[Dict[str, Any]] = []

    for item in non_compliant:
        if not isinstance(item, dict):
            continue
        did = _clean_text(item.get("id"))
        name = _clean_text(item.get("device_name") or did or "Unknown device")
        ext_id = did or name
        state = _clean_text(item.get("compliance_state") or "noncompliant")
        entities.append(
            _entity(
                "device:%s" % ext_id,
                "device",
                ext_id,
                name,
                "failing",
                "Device compliance state is %s" % state,
                {
                    "operating_system": item.get("operating_system"),
                    "compliance_state": state,
                    "last_sync": item.get("last_sync"),
                },
            )
        )

    for item in in_grace:
        if not isinstance(item, dict):
            continue
        did = _clean_text(item.get("id"))
        name = _clean_text(item.get("device_name") or did or "Unknown device")
        ext_id = did or name
        entities.append(
            _entity(
                "device:%s" % ext_id,
                "device",
                ext_id,
                name,
                "failing",
                "Device is in compliance grace period",
                {
                    "operating_system": item.get("operating_system"),
                    "compliance_state": item.get("compliance_state") or "inGracePeriod",
                    "last_sync": item.get("last_sync"),
                },
            )
        )

    nc_count = int(evidence.get("non_compliant_device_count") or len(non_compliant))
    gp_count = int(evidence.get("in_grace_period_device_count") or len(in_grace))
    failing_count = max(nc_count + gp_count, len(entities))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": max(0, passing),
        "failing_count": failing_count,
        "total_count": max(total, passing + failing_count),
    }


def _extract_github_branch_protection(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("repositories_checked") or 0)
    findings = evidence.get("findings") or []
    compliant = evidence.get("compliant_repositories") or []
    entities: List[Dict[str, Any]] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        repo = _clean_text(item.get("repository") or "unknown")
        entities.append(
            _entity(
                "repo:%s" % repo,
                "repository",
                repo,
                repo,
                "failing",
                _clean_text(item.get("reason") or "Default branch lacks required protection", 400),
                {
                    "default_branch": item.get("default_branch"),
                    "private": bool(item.get("private", False)),
                },
            )
        )
    for repo_name in compliant:
        repo = _clean_text(repo_name)
        if repo:
            entities.append(_entity("repo:%s" % repo, "repository", repo, repo, "passing", ""))

    failing_count = len(findings)
    passing_count = len(compliant)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, passing_count + failing_count),
    }


def _extract_github_org_two_factor(evidence: Dict[str, Any]) -> Dict[str, Any]:
    org_name = _clean_text(evidence.get("organization") or "github-org")
    setting = evidence.get("two_factor_requirement_enabled")
    if setting is True:
        return {
            "entities": [_entity("org:%s" % org_name, "organization", org_name, org_name, "passing", "")],
            "passing_count": 1,
            "failing_count": 0,
            "total_count": 1,
        }
    if setting is False:
        return {
            "entities": [
                _entity(
                    "org:%s" % org_name,
                    "organization",
                    org_name,
                    org_name,
                    "failing",
                    "GitHub organization does not enforce two-factor authentication",
                )
            ],
            "passing_count": 0,
            "failing_count": 1,
            "total_count": 1,
        }
    return {"entities": [], "passing_count": 0, "failing_count": 0, "total_count": 0}


def _extract_github_dependabot(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("repositories_checked") or 0)
    without_alerts = evidence.get("repositories_without_alerts") or []
    with_alerts = evidence.get("repositories_with_alerts") or []
    entities: List[Dict[str, Any]] = []

    for item in without_alerts:
        if not isinstance(item, dict):
            continue
        repo = _clean_text(item.get("repository") or "unknown")
        entities.append(
            _entity(
                "repo:%s" % repo,
                "repository",
                repo,
                repo,
                "failing",
                _clean_text(item.get("reason") or "Dependabot alerts are not enabled", 400),
                {"private": bool(item.get("private", False))},
            )
        )
    for repo_name in with_alerts:
        repo = _clean_text(repo_name)
        if repo:
            entities.append(_entity("repo:%s" % repo, "repository", repo, repo, "passing", ""))

    failing_count = len(without_alerts)
    passing_count = len(with_alerts)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, passing_count + failing_count),
    }


def _extract_cloudflare_zones(evidence: Dict[str, Any], default_reason: str) -> Dict[str, Any]:
    total = int(evidence.get("zones_checked") or 0)
    findings = evidence.get("findings") or []
    compliant = evidence.get("compliant_zones") or []
    entities: List[Dict[str, Any]] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        zone_name = _clean_text(item.get("zone") or item.get("zone_id") or "unknown")
        zone_id = _clean_text(item.get("zone_id") or zone_name)
        meta = {
            k: v
            for k, v in item.items()
            if k in ("zone_id", "min_tls_version", "always_use_https") and v is not None
        }
        entities.append(
            _entity(
                "zone:%s" % zone_id,
                "zone",
                zone_id,
                zone_name,
                "failing",
                _clean_text(item.get("reason") or default_reason, 400),
                meta,
            )
        )
    for item in compliant:
        if isinstance(item, dict):
            zone_name = _clean_text(item.get("zone") or item.get("zone_id") or "unknown")
            zone_id = _clean_text(item.get("zone_id") or zone_name)
            meta = {k: v for k, v in item.items() if k in ("zone_id", "min_tls_version") and v is not None}
            entities.append(_entity("zone:%s" % zone_id, "zone", zone_id, zone_name, "passing", "", meta))
        elif isinstance(item, str) and item.strip():
            z = _clean_text(item)
            entities.append(_entity("zone:%s" % z, "zone", z, z, "passing", ""))

    failing_count = len(findings)
    passing_count = len(compliant)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, passing_count + failing_count),
    }


def _extract_entra_password_policy(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("domains_checked") or 0)
    compliant = evidence.get("compliant_domains") or []
    non_compliant = evidence.get("non_compliant_domains") or []
    entities: List[Dict[str, Any]] = []

    for item in non_compliant:
        if not isinstance(item, dict):
            continue
        domain = _clean_text(item.get("domain") or "unknown")
        reasons = item.get("reasons") or []
        reason = "; ".join(str(r) for r in reasons if r) or "Domain or tenant password policy failed baseline"
        entities.append(
            _entity(
                "domain:%s" % domain,
                "domain",
                domain,
                domain,
                "failing",
                reason,
                {
                    "authentication_type": item.get("authentication_type"),
                    "password_validity_period_days": item.get("password_validity_period_days"),
                },
            )
        )
    for domain_name in compliant:
        domain = _clean_text(domain_name)
        if domain:
            entities.append(_entity("domain:%s" % domain, "domain", domain, domain, "passing", ""))

    failing_count = max(int(evidence.get("non_compliant_domain_count") or 0), len(non_compliant))
    passing_count = max(int(evidence.get("compliant_domain_count") or 0), len(compliant))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, passing_count + failing_count),
    }


def _extract_github_secret_scanning(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("repositories_checked") or 0)
    without = evidence.get("repositories_without_secret_scanning") or []
    with_scan = evidence.get("repositories_with_secret_scanning") or []
    entities: List[Dict[str, Any]] = []

    for item in without:
        if not isinstance(item, dict):
            continue
        repo = _clean_text(item.get("repository") or item.get("full_name") or "unknown")
        entities.append(
            _entity(
                "repo:%s" % repo,
                "repository",
                repo,
                repo,
                "failing",
                _clean_text(item.get("reason") or "Secret scanning is not enabled", 400),
                {
                    "private": bool(item.get("private", False)),
                    "push_protection_status": item.get("push_protection_status"),
                },
            )
        )
    for repo_name in with_scan:
        repo = _clean_text(repo_name)
        if repo:
            entities.append(_entity("repo:%s" % repo, "repository", repo, repo, "passing", ""))

    failing_count = max(int(evidence.get("repositories_without_secret_scanning_count") or 0), len(without))
    passing_count = max(int(evidence.get("repositories_with_secret_scanning_count") or 0), len(with_scan))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, passing_count + failing_count),
    }


def _extract_standard_entities(evidence: Dict[str, Any], default_type: str = "resource") -> Dict[str, Any]:
    """Extract normalized entities from the canonical `evidence["entities"]` list.

    Shared by AWS checks and all modular plugin checks that emit
    `entities: [{id, name, resource_type, status, reason, ...}]` alongside
    `passing_count`, `failing_count`, and `total`.
    """
    raw_entities = evidence.get("entities") or []
    entities: List[Dict[str, Any]] = []
    passing_count = 0
    failing_count = 0

    for item in raw_entities:
        if not isinstance(item, dict):
            continue
        rtype = _clean_text(item.get("resource_type") or default_type, 80)
        ext_id = _clean_text(item.get("id") or item.get("external_id") or item.get("name") or "unknown", 200)
        label = _clean_text(item.get("name") or item.get("resource_label") or ext_id, 240)
        raw_status = str(item.get("status") or "").strip().lower()
        status = "passing" if raw_status in ("passing", "pass", "compliant") else "failing"
        if status == "passing":
            passing_count += 1
        else:
            failing_count += 1
        resource_key = _clean_text(item.get("resource_key") or ("%s:%s" % (rtype, ext_id)), 240)
        meta = {
            k: v
            for k, v in item.items()
            if k not in ("id", "external_id", "name", "resource_label", "resource_key", "resource_type", "status", "reason")
            and v is not None
        }
        entities.append(
            _entity(
                resource_key,
                rtype,
                ext_id,
                label,
                status,
                _clean_text(item.get("reason") or "", 400),
                meta,
            )
        )

    reported_passing = evidence.get("passing_count")
    if reported_passing is None:
        reported_passing = evidence.get("compliant_count")
    if reported_passing is None:
        reported_passing = evidence.get("encrypted_count")
    if reported_passing is None:
        reported_passing = evidence.get("qualifying_trail_count")
    if reported_passing is not None:
        passing_count = max(int(reported_passing), passing_count)

    reported_failing = evidence.get("failing_count")
    if reported_failing is not None:
        failing_count = max(int(reported_failing), failing_count)

    total = max(int(evidence.get("total") or 0), passing_count + failing_count)
    entities.sort(key=lambda e: (0 if e["status"] == "failing" else 1, e["resource_label"].lower()))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": total,
    }


def _extract_aws_entities(evidence: Dict[str, Any], default_type: str) -> Dict[str, Any]:
    return _extract_standard_entities(evidence, default_type)


def _extract_okta_mfa(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("active_users") or 0)
    passing = int(evidence.get("mfa_enrolled_users") or 0)
    missing = evidence.get("users_without_mfa") or []
    entities: List[Dict[str, Any]] = []

    if evidence.get("has_active_mfa_policy") is False:
        entities.append(
            _entity(
                "policy:okta_mfa_policy",
                "okta_policy",
                "okta_mfa_policy",
                "Okta MFA Enrollment Policy",
                "failing",
                "No active Okta MFA enrollment or sign-on policy is enabled",
            )
        )

    for item in missing:
        if not isinstance(item, dict):
            continue
        uid = _clean_text(item.get("id"))
        login = _clean_text(item.get("login") or item.get("email"))
        label = _clean_text(item.get("display_name") or login or uid or "Unknown user")
        ext_id = uid or login or label
        entities.append(
            _entity(
                "user:%s" % ext_id,
                "user",
                ext_id,
                label,
                "failing",
                "Active Okta user has no active MFA factor enrolled",
                {"login": login or None, "email": item.get("email") or None},
            )
        )

    failing_count = max(int(evidence.get("users_without_mfa_count") or 0), len(entities))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": max(0, passing),
        "failing_count": failing_count,
        "total_count": max(total, passing + failing_count),
    }


def _extract_okta_admin_roles(evidence: Dict[str, Any]) -> Dict[str, Any]:
    admins = evidence.get("super_admins") or []
    reasons = evidence.get("failure_reasons") or []
    entities: List[Dict[str, Any]] = []
    passing_count = 0
    failing_count = 0

    for item in admins:
        if not isinstance(item, dict):
            continue
        uid = _clean_text(item.get("id"))
        login = _clean_text(item.get("login") or item.get("email"))
        label = _clean_text(item.get("display_name") or login or uid or "Super Admin")
        ext_id = uid or login or label
        user_reasons: List[str] = []
        if item.get("mfa_enrolled") is False:
            user_reasons.append("Super Admin lacks an active MFA factor")
        if str(item.get("status") or "ACTIVE").upper() != "ACTIVE":
            user_reasons.append("Super Admin account status is %s" % item.get("status"))
        if user_reasons:
            failing_count += 1
            entities.append(
                _entity(
                    "super_admin:%s" % ext_id,
                    "super_admin",
                    ext_id,
                    label,
                    "failing",
                    "; ".join(user_reasons),
                    {"login": login or None},
                )
            )
        else:
            passing_count += 1
            entities.append(
                _entity(
                    "super_admin:%s" % ext_id,
                    "super_admin",
                    ext_id,
                    label,
                    "passing",
                    "",
                    {"login": login or None},
                )
            )

    if reasons and failing_count == 0:
        failing_count = 1
        entities.insert(
            0,
            _entity(
                "okta:super_admin_threshold",
                "role_policy",
                "super_admin_threshold",
                "Okta Super Admin Count",
                "failing",
                "; ".join(str(r) for r in reasons),
            ),
        )

    total = max(int(evidence.get("super_admin_count") or 0), passing_count + failing_count)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": total,
    }


def _extract_okta_inactive_users(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("active_users") or 0)
    stale = evidence.get("stale_users") or []
    entities: List[Dict[str, Any]] = []

    for item in stale:
        if not isinstance(item, dict):
            continue
        uid = _clean_text(item.get("id"))
        login = _clean_text(item.get("login") or item.get("email"))
        label = _clean_text(item.get("display_name") or login or uid or "Unknown user")
        ext_id = uid or login or label
        entities.append(
            _entity(
                "user:%s" % ext_id,
                "user",
                ext_id,
                label,
                "failing",
                _clean_text(item.get("reason") or "Inactive beyond threshold", 400),
                {
                    "login": login or None,
                    "last_login": item.get("last_login"),
                    "days_since_login": item.get("days_since_login"),
                },
            )
        )

    failing_count = max(int(evidence.get("stale_user_count") or 0), len(entities))
    passing_count = max(0, total - failing_count)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, failing_count),
    }


def _extract_gws_2sv(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("active_users") or 0)
    passing = int(evidence.get("compliant_users") or 0)
    findings = evidence.get("findings") or []
    entities: List[Dict[str, Any]] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        email = _clean_text(item.get("primary_email") or "unknown")
        entities.append(
            _entity(
                "user:%s" % email,
                "user",
                email,
                email,
                "failing",
                _clean_text(item.get("reason") or "2SV not enrolled and enforced", 400),
                {
                    "is_enrolled_in_2sv": bool(item.get("is_enrolled_in_2sv", False)),
                    "is_enforced_in_2sv": bool(item.get("is_enforced_in_2sv", False)),
                    "is_admin": bool(item.get("is_admin", False)),
                },
            )
        )

    failing_count = max(int(evidence.get("non_compliant_count") or 0), len(entities))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": max(0, passing),
        "failing_count": failing_count,
        "total_count": max(total, passing + failing_count),
    }


def _extract_gws_super_admins(evidence: Dict[str, Any]) -> Dict[str, Any]:
    admins = evidence.get("super_admins") or []
    findings = evidence.get("findings") or []
    entities: List[Dict[str, Any]] = []
    passing_count = 0
    failing_count = 0

    for item in admins:
        if not isinstance(item, dict):
            continue
        email = _clean_text(item.get("primary_email") or "unknown")
        if item.get("is_enrolled_in_2sv") is False:
            failing_count += 1
            entities.append(
                _entity(
                    "super_admin:%s" % email,
                    "super_admin",
                    email,
                    email,
                    "failing",
                    "Super Administrator is not enrolled in 2SV",
                )
            )
        else:
            passing_count += 1
            entities.append(
                _entity("super_admin:%s" % email, "super_admin", email, email, "passing", "")
            )

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if finding.get("primary_email") is None:
            failing_count += 1
            entities.insert(
                0,
                _entity(
                    "gws:super_admin_threshold",
                    "role_policy",
                    "super_admin_threshold",
                    "Google Workspace Super Admin Count",
                    "failing",
                    _clean_text(finding.get("reason") or "Super Administrator count out of bounds", 400),
                ),
            )

    total = max(int(evidence.get("super_admin_count") or 0), passing_count + failing_count)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": total,
    }


def _extract_jira_change_tracking(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("issues_evaluated") or 0)
    findings = evidence.get("findings") or []
    compliant = evidence.get("compliant_issues") or []
    entities: List[Dict[str, Any]] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        key = _clean_text(item.get("key") or "unknown")
        summary = _clean_text(item.get("summary") or key)
        label = "%s: %s" % (key, summary) if summary and summary != key else key
        entities.append(
            _entity(
                "issue:%s" % key,
                "jira_issue",
                key,
                label,
                "failing",
                _clean_text(item.get("reason") or "Change issue lacks assignment or approval", 400),
                {"status": item.get("status"), "assignee": item.get("assignee")},
            )
        )
    for key_raw in compliant:
        key = _clean_text(key_raw)
        if key:
            entities.append(_entity("issue:%s" % key, "jira_issue", key, key, "passing", ""))

    failing_count = max(int(evidence.get("finding_count") or 0), len(findings))
    passing_count = max(int(evidence.get("compliant_count") or 0), len(compliant))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": max(total, passing_count + failing_count),
    }


def _extract_slack_security(evidence: Dict[str, Any]) -> Dict[str, Any]:
    total = int(evidence.get("members_evaluated") or 0)
    passing = int(evidence.get("with_2fa_count") or 0)
    findings = evidence.get("findings") or []
    entities: List[Dict[str, Any]] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        mid = _clean_text(item.get("id") or item.get("name") or "unknown")
        label = _clean_text(item.get("real_name") or item.get("email") or item.get("name") or mid)
        entities.append(
            _entity(
                "member:%s" % mid,
                "slack_member",
                mid,
                label,
                "failing",
                _clean_text(item.get("reason") or "Two-factor authentication is not enabled", 400),
                {
                    "name": item.get("name") or None,
                    "email": item.get("email") or None,
                    "is_admin": bool(item.get("is_admin", False)),
                },
            )
        )

    failing_count = max(int(evidence.get("without_2fa_count") or 0), len(entities))
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": max(0, passing),
        "failing_count": failing_count,
        "total_count": max(total, passing + failing_count),
    }


def extract_vendor_entities(check_module: str, payload: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Extract normalized entities and counts from a vendor check snapshot payload."""
    if not isinstance(payload, dict):
        return {"entities": [], "passing_count": 0, "failing_count": 0, "total_count": 0}
    evidence = payload.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}

    if check_module == "entra_mfa_coverage":
        return _extract_entra_mfa(evidence)
    if check_module == "entra_conditional_access":
        return _extract_entra_ca(evidence)
    if check_module == "entra_privileged_roles":
        return _extract_entra_privileged_roles(evidence)
    if check_module == "entra_stale_accounts":
        return _extract_entra_stale_accounts(evidence)
    if check_module == "intune_device_compliance":
        return _extract_intune_devices(evidence)
    if check_module == "github_branch_protection":
        return _extract_github_branch_protection(evidence)
    if check_module == "github_org_two_factor":
        return _extract_github_org_two_factor(evidence)
    if check_module == "github_dependabot_alerts":
        return _extract_github_dependabot(evidence)
    if check_module == "cloudflare_tls_minimum":
        return _extract_cloudflare_zones(evidence, "Zone does not meet minimum TLS 1.2 requirements")
    if check_module == "cloudflare_waf_managed_rules":
        return _extract_cloudflare_zones(evidence, "Zone has no managed WAF ruleset deployed")
    if check_module == "cloudflare_always_use_https":
        return _extract_cloudflare_zones(evidence, "Zone does not enforce Always Use HTTPS")
    if check_module == "entra_password_policy":
        return _extract_entra_password_policy(evidence)
    if check_module == "github_secret_scanning":
        return _extract_github_secret_scanning(evidence)
    if check_module == "aws_iam_mfa_root":
        return _extract_aws_entities(evidence, "iam_user")
    if check_module == "aws_s3_public_access":
        return _extract_aws_entities(evidence, "s3_bucket")
    if check_module == "aws_cloudtrail_enabled":
        return _extract_aws_entities(evidence, "cloudtrail")
    if check_module == "aws_rds_encryption":
        return _extract_aws_entities(evidence, "rds_instance")
    if check_module == "okta_mfa_enforcement":
        return _extract_okta_mfa(evidence)
    if check_module == "okta_admin_roles":
        return _extract_okta_admin_roles(evidence)
    if check_module == "okta_inactive_users":
        return _extract_okta_inactive_users(evidence)
    if check_module == "gws_two_step_verification":
        return _extract_gws_2sv(evidence)
    if check_module == "gws_super_admins":
        return _extract_gws_super_admins(evidence)
    if check_module == "jira_change_tracking":
        return _extract_jira_change_tracking(evidence)
    if check_module == "slack_workspace_security":
        return _extract_slack_security(evidence)

    if isinstance(evidence.get("entities"), list):
        return _extract_standard_entities(evidence)

    return {"entities": [], "passing_count": 0, "failing_count": 0, "total_count": 0}


def extract_monitor_entities(monitor_result: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize failing records from an internal monitor evaluation."""
    entities: List[Dict[str, Any]] = []
    for item in monitor_result.get("failing") or []:
        if not isinstance(item, dict):
            continue
        kind = _clean_text(item.get("kind") or "record", 80)
        ext_id = _clean_text(item.get("id") or "unknown", 200)
        label = _clean_text(item.get("label") or ext_id, 240)
        reason = _clean_text(item.get("reason") or "", 400)
        entities.append(
            _entity(
                "%s:%s" % (kind, ext_id),
                kind,
                ext_id,
                label,
                "failing",
                reason,
            )
        )
    total = int(monitor_result.get("population") or 0)
    failing_count = int(monitor_result.get("failing_count") or len(entities))
    passing_count = max(0, total - failing_count)
    return {
        "entities": entities[:MAX_EXTRACTED_ENTITIES],
        "passing_count": passing_count,
        "failing_count": failing_count,
        "total_count": total,
    }


def apply_exceptions(
    entities: List[Dict[str, Any]],
    active_exceptions: List[Dict[str, Any]],
    raw_failing_count: int,
) -> Tuple[List[Dict[str, Any]], int, int]:
    """Overlay active unexpired exceptions onto failing entities.

    Returns (annotated_entities, remaining_failing_count, snoozed_count).
    """
    by_key: Dict[str, Dict[str, Any]] = {}
    for exc in active_exceptions:
        key = str(exc.get("resource_key") or "")
        if key and key not in by_key:
            by_key[key] = exc

    annotated: List[Dict[str, Any]] = []
    snoozed_count = 0
    for item in entities:
        copy = dict(item)
        if copy.get("status") == "failing" and copy.get("resource_key") in by_key:
            exc = by_key[copy["resource_key"]]
            copy["status"] = "snoozed"
            copy["exception"] = {
                "id": exc["id"],
                "reason": exc["reason"],
                "expires_at": exc["expires_at"],
                "created_by_name": exc["created_by_name"],
                "created_at": exc["created_at"],
            }
            snoozed_count += 1
        annotated.append(copy)

    remaining_failing = max(0, int(raw_failing_count) - snoozed_count)
    # Order failing first, then snoozed, then passing.
    rank = {"failing": 0, "snoozed": 1, "passing": 2}
    annotated.sort(key=lambda e: (rank.get(e["status"], 3), e["resource_label"].lower()))
    return annotated, remaining_failing, snoozed_count


def sync_monitored_resources(
    store: AppStore,
    org_id: str,
    provider: str,
    entities: List[Dict[str, Any]],
) -> int:
    """Upsert real discovered vendor entities into monitored_resources.

    Callers must invoke this only for non-demo runs so fictional demo entities
    never enter the org's resource inventory.
    """
    if not entities:
        return 0
    seen_at = utc_now()
    count = 0
    with store.read(org_id=org_id) as connection:
        for item in entities:
            resource_type = _clean_text(item.get("resource_type"), 80)
            external_id = _clean_text(item.get("external_id"), 200)
            display_name = _clean_text(item.get("resource_label") or external_id, 240)
            if not resource_type or not external_id:
                continue
            row_id = "res_%s" % uuid.uuid4().hex[:16]
            metadata = dict(item.get("metadata") or {})
            connection.execute(
                "INSERT INTO monitored_resources ("
                "  id, org_id, provider, resource_type, external_id, display_name, metadata, last_seen_at"
                ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (org_id, provider, resource_type, external_id) DO UPDATE "
                "SET display_name = EXCLUDED.display_name, metadata = EXCLUDED.metadata, "
                "    last_seen_at = EXCLUDED.last_seen_at",
                (row_id, org_id, provider, resource_type, external_id, display_name, Jsonb(metadata), seen_at),
            )
            count += 1
        connection.commit()
    return count
