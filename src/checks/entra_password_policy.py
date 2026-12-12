"""PCI DSS 8.3.6 / SOC 2 CC6.1: Entra ID domain password and lockout policy.

Evaluates verified Microsoft Entra ID domains and the tenant authentication
and password rule policy. Checks that verified domains do not carry invalid
password validity or notification settings, that minimum password length meets
the 12-character baseline when reported, and that Entra banned password
protection and smart lockout are enabled within safe bounds.

Truth boundary: Microsoft Graph does not expose a configurable minimum password
length on standard cloud-only Entra ID tenants (which enforce an 8-character
built-in minimum supplemented by banned-password protection, smart lockout, and
MFA). When minimum length is explicitly reported by the directory or policy it
must be at least 12 characters; when omitted, this check evaluates banned
password protection, smart lockout thresholds, and verified domain settings,
and records that disclosure in evidence.

Vendor documentation:
https://learn.microsoft.com/en-us/graph/api/domain-list
https://learn.microsoft.com/en-us/graph/api/authenticationmethodspolicy-get
"""

from typing import Any, Dict, List, Optional, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed

CONTROL_ID = "8.3.6"
CHECK_MODULE = "entra_password_policy"
MIN_PASSWORD_LENGTH = 12
MAX_LOCKOUT_THRESHOLD = 10
MIN_LOCKOUT_DURATION_SECONDS = 60
NO_EXPIRY_SENTINEL = 2147483647
SCOPE = (
    "Verified Microsoft Entra ID domains and tenant password rule settings "
    "(minimum length baseline, banned password protection, and smart lockout)"
)
ENDPOINTS = [
    "GET /v1.0/domains",
    "GET /v1.0/policies/authenticationMethodsPolicy",
    "GET /v1.0/settings",
]
NOTE = (
    "Evaluates verified Entra ID domains alongside banned password protection and "
    "smart lockout settings. When minimum password length is reported, it must be "
    "at least 12 characters; standard cloud-only Entra tenants do not expose a "
    "configurable length field in Graph and pair password protection with MFA."
)


def _as_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _extract_rule_settings(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizes password rule fields from Graph policy or directory settings."""
    rules: Dict[str, Any] = {}
    nested = policy.get("passwordRuleSettings")
    if isinstance(nested, dict):
        rules.update(nested)
    for key in (
        "minPasswordLength",
        "minimumPasswordLength",
        "enableBannedPasswordCheck",
        "bannedPasswordProtectionEnabled",
        "bannedPasswordCheckOnPremisesMode",
        "lockoutThreshold",
        "lockoutDurationInSeconds",
    ):
        if key in policy and key not in rules:
            rules[key] = policy[key]
    raw_values = policy.get("values")
    if isinstance(raw_values, list):
        key_map = {
            "MinPasswordLength": "minPasswordLength",
            "MinimumPasswordLength": "minPasswordLength",
            "EnableBannedPasswordCheck": "enableBannedPasswordCheck",
            "BannedPasswordCheckOnPremisesMode": "bannedPasswordCheckOnPremisesMode",
            "LockoutThreshold": "lockoutThreshold",
            "LockoutDurationInSeconds": "lockoutDurationInSeconds",
        }
        for entry in raw_values:
            if not isinstance(entry, dict):
                continue
            mapped = key_map.get(str(entry.get("name", "")))
            if mapped and mapped not in rules:
                rules[mapped] = entry.get("value")
    return rules


def _evaluate_policy(policy: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    rules = _extract_rule_settings(policy)
    min_length = _as_int(rules.get("minPasswordLength"))
    if min_length is None:
        min_length = _as_int(rules.get("minimumPasswordLength"))

    banned_check = _as_bool(rules.get("enableBannedPasswordCheck"))
    if banned_check is None:
        banned_check = _as_bool(rules.get("bannedPasswordProtectionEnabled"))

    on_prem_mode = rules.get("bannedPasswordCheckOnPremisesMode")
    lockout_threshold = _as_int(rules.get("lockoutThreshold"))
    lockout_duration = _as_int(rules.get("lockoutDurationInSeconds"))

    findings: List[str] = []
    if min_length is not None and min_length < MIN_PASSWORD_LENGTH:
        findings.append(
            "Minimum password length is %d characters (requires at least %d)"
            % (min_length, MIN_PASSWORD_LENGTH)
        )
    if banned_check is not True:
        findings.append("Banned password protection is not enabled")
    if lockout_threshold is None or lockout_threshold <= 0 or lockout_threshold > MAX_LOCKOUT_THRESHOLD:
        findings.append(
            "Smart lockout threshold is %s (must be between 1 and %d invalid attempts)"
            % ("unset" if lockout_threshold is None else lockout_threshold, MAX_LOCKOUT_THRESHOLD)
        )
    if lockout_duration is None or lockout_duration < MIN_LOCKOUT_DURATION_SECONDS:
        findings.append(
            "Smart lockout duration is %s (must be at least %d seconds)"
            % ("unset" if lockout_duration is None else "%d seconds" % lockout_duration, MIN_LOCKOUT_DURATION_SECONDS)
        )

    summary = {
        "min_password_length": min_length,
        "enable_banned_password_check": banned_check,
        "banned_password_on_premises_mode": str(on_prem_mode) if on_prem_mode is not None else None,
        "lockout_threshold": lockout_threshold,
        "lockout_duration_seconds": lockout_duration,
        "policy_migration_state": policy.get("policyMigrationState"),
    }
    return summary, findings


def _evaluate_domain(domain: Dict[str, Any]) -> List[str]:
    reasons: List[str] = []
    raw_validity = domain.get("passwordValidityPeriodInDays")
    raw_window = domain.get("passwordNotificationWindowInDays")

    validity = _as_int(raw_validity)
    window = _as_int(raw_window)

    if raw_validity is not None and (validity is None or validity <= 0):
        reasons.append("Password validity period is invalid (%s)" % raw_validity)
    if raw_window is not None and (window is None or window <= 0):
        reasons.append("Password notification window is invalid (%s)" % raw_window)
    if (
        validity is not None
        and validity > 0
        and validity != NO_EXPIRY_SENTINEL
        and window is not None
        and window > 0
        and window >= validity
    ):
        reasons.append(
            "Password notification window (%d days) is not shorter than validity period (%d days)"
            % (window, validity)
        )

    domain_min_length = _as_int(domain.get("minPasswordLength"))
    if domain_min_length is None:
        domain_min_length = _as_int(domain.get("minimumPasswordLength"))
    if domain_min_length is not None and domain_min_length < MIN_PASSWORD_LENGTH:
        reasons.append(
            "Domain minimum password length is %d characters (requires at least %d)"
            % (domain_min_length, MIN_PASSWORD_LENGTH)
        )
    return reasons


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        domains = client.list_domains()
        if not isinstance(domains, list):
            raise ValueError("Expected a domain list from Microsoft Graph")
        for item in domains:
            if not isinstance(item, dict):
                raise ValueError("Expected each domain entry to be a JSON object")

        verified_domains = [domain for domain in domains if domain.get("isVerified") is True]
        unverified_excluded = len(domains) - len(verified_domains)
        if not verified_domains:
            evidence = {
                "scope": SCOPE,
                "domains_listed_total": len(domains),
                "domains_checked": 0,
                "unverified_domains_excluded": unverified_excluded,
                "compliant_domain_count": 0,
                "compliant_domains": [],
                "non_compliant_domain_count": 0,
                "non_compliant_domains": [],
                "policy_finding_count": 0,
                "policy_findings": [],
                "lists_truncated": False,
                "endpoints": ENDPOINTS,
                "note": NOTE,
            }
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No verified Entra ID domains were returned, so there is nothing to evaluate; check the token scope",
                summary="Nothing to evaluate; check the token scope",
            )

        policy = client.get_authentication_methods_policy()
        if not isinstance(policy, dict):
            raise ValueError("Expected an authentication methods policy object from Microsoft Graph")

        policy_summary, policy_findings = _evaluate_policy(policy)

        compliant_domains: List[str] = []
        non_compliant_domains: List[Dict[str, Any]] = []
        for domain in verified_domains:
            domain_id = str(domain.get("id", "unknown"))
            domain_reasons = _evaluate_domain(domain)
            combined_reasons = domain_reasons + list(policy_findings)
            if combined_reasons:
                non_compliant_domains.append({
                    "domain": domain_id,
                    "authentication_type": str(domain.get("authenticationType") or "unknown"),
                    "password_validity_period_days": domain.get("passwordValidityPeriodInDays"),
                    "password_notification_window_days": domain.get("passwordNotificationWindowInDays"),
                    "reasons": combined_reasons,
                })
            else:
                compliant_domains.append(domain_id)

        total = len(verified_domains)
        listed_compliant, compliant_truncated = capped(compliant_domains)
        listed_non_compliant, non_compliant_truncated = capped(non_compliant_domains)
        listed_policy_findings, policy_truncated = capped(policy_findings)

        evidence = {
            "scope": SCOPE,
            "domains_listed_total": len(domains),
            "domains_checked": total,
            "unverified_domains_excluded": unverified_excluded,
            "compliant_domain_count": len(compliant_domains),
            "compliant_domains": listed_compliant,
            "non_compliant_domain_count": len(non_compliant_domains),
            "non_compliant_domains": listed_non_compliant,
            "policy_finding_count": len(policy_findings),
            "policy_findings": listed_policy_findings,
            "policy_summary": policy_summary,
            "lists_truncated": compliant_truncated or non_compliant_truncated or policy_truncated,
            "endpoints": ENDPOINTS,
            "note": NOTE,
        }

        if non_compliant_domains or policy_findings:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d verified Entra ID domains failed password policy checks"
                % (len(non_compliant_domains), total),
            )
        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d verified Entra ID domains meet password and lockout policy baselines" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Entra ID password policy could not be checked",
        )
