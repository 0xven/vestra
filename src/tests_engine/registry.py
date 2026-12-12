"""Unified Continuous Tests Registry combining vendor checks, internal monitors, and entity exceptions."""

import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.appstore import monitors as monitor_api
from src.appstore.errors import ConflictError, NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from src.catalog import load_catalogs
from src.integrations.registry import CHECK_PROVIDERS
from src.runner import CHECK_REGISTRY, build_schedule
from src.tests_engine.entities import apply_exceptions, extract_monitor_entities, extract_vendor_entities

VALID_KINDS = ("vendor_check", "internal_monitor")
VALID_STATUSES = (
    "passing",
    "failing",
    "check_failed",
    "stale",
    "snoozed",
    "awaiting_first_run",
    "no_data",
)
MAX_EXCEPTION_DAYS = 365
LIST_ENTITIES_LIMIT = 25

# Rich server-owned metadata for registered vendor checks.
# Legacy 24 checks are declared inline; modular check modules export `CHECK_METADATA`
# which is automatically merged into `TEST_METADATA` via `sync_check_metadata()`.
TEST_METADATA: Dict[str, Dict[str, Any]] = {
    "entra_mfa_coverage": {
        "title": "Entra ID MFA registration coverage",
        "description": (
            "Verifies that every active Microsoft Entra ID member account has at least one multi-factor "
            "authentication method registered."
        ),
        "category": "Identity & Access",
        "provider": "entra",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Microsoft Entra admin center and navigate to Protection > Authentication methods > User registration details.",
            "Identify each listed member account missing MFA, prioritizing privileged administrators first.",
            "Require MFA registration through a registration campaign or Conditional Access policy and verify enrollment.",
            "Re-run the Entra ID checks in Vestra to confirm 100% active member coverage.",
        ],
    },
    "entra_conditional_access": {
        "title": "Entra ID Conditional Access enforces MFA",
        "description": (
            "Verifies that an enabled Conditional Access policy applies to all users and all cloud apps "
            "and requires multi-factor authentication as a grant control."
        ),
        "category": "Identity & Access",
        "provider": "entra",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Microsoft Entra admin center and go to Protection > Conditional Access > Policies.",
            "Create or update a policy targeting All users and All cloud apps with Require multifactor authentication enabled.",
            "Switch the policy state from Report-only or Off to On after confirming emergency access exclusions.",
            "Re-run the Entra ID checks in Vestra to record the enforced policy snapshot.",
        ],
    },
    "entra_privileged_roles": {
        "title": "Disabled accounts hold no Entra ID privileged roles",
        "description": (
            "Inventories Entra ID privileged directory role assignments and fails when any disabled user "
            "account still holds an active privileged role."
        ),
        "category": "Identity & Access",
        "provider": "entra",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Microsoft Entra admin center and review Identity > Roles & admins for each flagged role.",
            "Remove every privileged directory role assignment still attached to a disabled account.",
            "Update your offboarding runbook so role revocation happens alongside account disablement.",
            "Re-run the Entra ID checks in Vestra to verify zero disabled privileged accounts remain.",
        ],
    },
    "entra_stale_accounts": {
        "title": "Entra ID inactive accounts within 90 day window",
        "description": (
            "Detects enabled Microsoft Entra ID member accounts with no recorded sign-in activity "
            "within the last 90 days."
        ),
        "category": "Identity & Access",
        "provider": "entra",
        "sla_hours": 72,
        "remediation_steps": [
            "Review each dormant account with its manager or HR to confirm whether the user is still active.",
            "Disable or delete accounts belonging to departed personnel or unused identities in Microsoft Entra ID.",
            "If an account is legitimately on leave or reserved, document a time-bound exception with an expiry date.",
            "Re-run the Entra ID checks in Vestra after disabling inactive accounts.",
        ],
    },
    "intune_device_compliance": {
        "title": "Intune managed devices are compliant",
        "description": (
            "Verifies that every Microsoft Intune managed endpoint reports compliant against assigned "
            "organization compliance policies."
        ),
        "category": "Endpoint Security",
        "provider": "entra",
        "sla_hours": 48,
        "remediation_steps": [
            "Open the Microsoft Intune admin center and inspect Devices > Monitor > Noncompliant devices.",
            "Review the failing policy rules for each non-compliant or grace-period endpoint (encryption, OS version, anti-malware).",
            "Work with device owners to apply updates, sync the device with Intune, or retire lost and decommissioned hardware.",
            "Re-run the Entra ID checks in Vestra once devices sync back as compliant.",
        ],
    },
    "github_branch_protection": {
        "title": "GitHub default branches require pull request review",
        "description": (
            "Verifies that every non-archived GitHub repository protects its default branch with at least "
            "one approving review, required status checks, and blocked force pushes."
        ),
        "category": "Code & SDLC",
        "provider": "github",
        "sla_hours": 48,
        "remediation_steps": [
            "Open each flagged repository in GitHub and go to Settings > Branches (or Rules > Rulesets).",
            "Enable a branch protection rule on the default branch requiring at least 1 approving pull request review.",
            "Add at least one required CI status check and ensure force pushes are disabled.",
            "Archive any unmaintained repositories that no longer receive commits, then re-run GitHub checks.",
        ],
    },
    "github_org_two_factor": {
        "title": "GitHub organization requires two-factor authentication",
        "description": (
            "Verifies that the configured GitHub organization enforces two-factor authentication for all "
            "organization members."
        ),
        "category": "Code & SDLC",
        "provider": "github",
        "sla_hours": 24,
        "remediation_steps": [
            "Sign in to GitHub as an organization owner and open Organization Settings > Authentication security.",
            "Notify members without 2FA enabled so they enroll before enforcement removes them.",
            "Enable Require two-factor authentication for everyone in the organization and save.",
            "Re-run the GitHub checks in Vestra with an owner-scoped read token to verify enforcement.",
        ],
    },
    "github_dependabot_alerts": {
        "title": "GitHub Dependabot vulnerability alerts enabled",
        "description": (
            "Verifies that GitHub Dependabot vulnerability alerts are enabled across every active "
            "non-archived repository in the organization."
        ),
        "category": "Code & SDLC",
        "provider": "github",
        "sla_hours": 72,
        "remediation_steps": [
            "Open Organization Settings > Code security and analysis in GitHub, or each flagged repository's Security settings.",
            "Enable Dependabot alerts for all active repositories and set it as default for new repositories.",
            "Archive obsolete repositories that are no longer maintained.",
            "Re-run the GitHub checks in Vestra to confirm full alert coverage.",
        ],
    },
    "cloudflare_tls_minimum": {
        "title": "Cloudflare zones enforce TLS 1.2 or higher",
        "description": (
            "Verifies that every active Cloudflare zone enforces a minimum TLS version of 1.2 or higher "
            "and enables Always Use HTTPS."
        ),
        "category": "Network & Edge",
        "provider": "cloudflare",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Cloudflare dashboard for each flagged zone and navigate to SSL/TLS > Edge Certificates.",
            "Set Minimum TLS Version to TLS 1.2 (or TLS 1.3 where client compatibility permits).",
            "Enable Always Use HTTPS on the same page to prevent plaintext fallback.",
            "Re-run the Cloudflare checks in Vestra to capture fresh edge configuration evidence.",
        ],
    },
    "cloudflare_waf_managed_rules": {
        "title": "Cloudflare zones deploy managed WAF rulesets",
        "description": (
            "Verifies that every active Cloudflare zone has at least one enabled managed WAF ruleset "
            "deployed in the managed firewall phase."
        ),
        "category": "Network & Edge",
        "provider": "cloudflare",
        "sla_hours": 48,
        "remediation_steps": [
            "Open the Cloudflare dashboard for each flagged zone and navigate to Security > WAF > Managed rules.",
            "Deploy the Cloudflare Managed Ruleset (and OWASP Core Ruleset where applicable) with the rule enabled.",
            "Confirm the managed entry point ruleset executes at least one active managed ruleset.",
            "Re-run the Cloudflare checks in Vestra to record the deployed WAF evidence.",
        ],
    },
    "cloudflare_always_use_https": {
        "title": "Cloudflare zones redirect all HTTP traffic to HTTPS",
        "description": (
            "Verifies that Always Use HTTPS is enabled on every active Cloudflare zone so edge requests "
            "redirect from plaintext HTTP to HTTPS."
        ),
        "category": "Network & Edge",
        "provider": "cloudflare",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Cloudflare dashboard for each flagged zone and navigate to SSL/TLS > Edge Certificates.",
            "Toggle Always Use HTTPS to On so all incoming HTTP requests redirect to HTTPS.",
            "Verify downstream services do not rely on unencrypted HTTP callbacks.",
            "Re-run the Cloudflare checks in Vestra to confirm every active zone redirects HTTP to HTTPS.",
        ],
    },
    "entra_password_policy": {
        "title": "Entra ID password and smart lockout policy meets baseline",
        "description": (
            "Verifies that verified Microsoft Entra ID domains and tenant password rule settings "
            "enable banned password protection, enforce smart lockout bounds, and meet the 12-character baseline."
        ),
        "category": "Identity & Access",
        "provider": "entra",
        "sla_hours": 48,
        "remediation_steps": [
            "Open the Microsoft Entra admin center and navigate to Protection > Authentication methods > Password protection.",
            "Enable smart lockout with a threshold of 10 or fewer invalid attempts and a lockout duration of at least 60 seconds.",
            "Enable custom banned password protection and verify password validity windows on every verified domain.",
            "Re-run the Entra ID checks in Vestra to confirm password policy compliance.",
        ],
    },
    "github_secret_scanning": {
        "title": "GitHub secret scanning enabled on active repositories",
        "description": (
            "Verifies that GitHub secret scanning is enabled across every active non-archived "
            "repository in the organization and tracks push protection adoption."
        ),
        "category": "Code & SDLC",
        "provider": "github",
        "sla_hours": 48,
        "remediation_steps": [
            "Open Organization Settings > Code security and analysis in GitHub or each flagged repository's Security settings.",
            "Enable Secret scanning and Secret scanning push protection for every active repository.",
            "Archive legacy repositories that are no longer maintained.",
            "Re-run the GitHub checks in Vestra to verify secret scanning coverage.",
        ],
    },
    "aws_iam_mfa_root": {
        "title": "AWS root account and console IAM users require MFA",
        "description": (
            "Verifies that the AWS root account enforces MFA, holds zero active root access keys, "
            "and every console-enabled IAM user has an MFA device registered."
        ),
        "category": "Cloud Infrastructure",
        "provider": "aws",
        "sla_hours": 24,
        "remediation_steps": [
            "Sign in to the AWS Management Console as the root user and enable a hardware or virtual MFA device under Security credentials.",
            "Delete any active access keys attached to the AWS root account.",
            "Require every console-enabled IAM user listed in findings to register an MFA device or remove console password access.",
            "Re-run the AWS checks in Vestra to confirm full root and console user MFA coverage.",
        ],
    },
    "aws_s3_public_access": {
        "title": "AWS S3 buckets enforce Block Public Access",
        "description": (
            "Verifies that every S3 bucket in the AWS account enables all four S3 Block Public Access "
            "controls (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets)."
        ),
        "category": "Cloud Infrastructure",
        "provider": "aws",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Amazon S3 console and inspect each flagged bucket's Permissions > Block public access settings.",
            "Enable all four Block Public Access controls at the bucket level (and at the AWS account level where possible).",
            "Move any intentionally public static assets behind a dedicated CloudFront distribution with origin access control.",
            "Re-run the AWS checks in Vestra to confirm all buckets block public access.",
        ],
    },
    "aws_cloudtrail_enabled": {
        "title": "AWS CloudTrail multi-region logging is active",
        "description": (
            "Verifies that at least one AWS CloudTrail trail is configured as multi-region and "
            "is actively delivering management event logs."
        ),
        "category": "Cloud Infrastructure",
        "provider": "aws",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the AWS CloudTrail console and navigate to Trails.",
            "Create a multi-region trail (or convert an existing trail to multi-region) writing to an encrypted, access-controlled S3 bucket.",
            "Ensure trail logging is turned On and enable log file integrity validation.",
            "Re-run the AWS checks in Vestra to confirm active multi-region audit logging.",
        ],
    },
    "aws_rds_encryption": {
        "title": "AWS RDS database instances encrypt storage at rest",
        "description": (
            "Verifies that every Amazon RDS database instance in the configured AWS region "
            "has storage encryption at rest enabled."
        ),
        "category": "Cloud Infrastructure",
        "provider": "aws",
        "sla_hours": 72,
        "remediation_steps": [
            "Open the Amazon RDS console and identify each unencrypted DB instance listed in findings.",
            "Create a snapshot of the unencrypted instance, copy the snapshot with KMS encryption enabled, and restore an encrypted replacement instance.",
            "Cut application traffic over to the encrypted RDS instance and decommission the unencrypted instance.",
            "Re-run the AWS checks in Vestra to confirm all RDS instances encrypt storage at rest.",
        ],
    },
    "okta_mfa_enforcement": {
        "title": "Okta enforces MFA policies and active user enrollment",
        "description": (
            "Verifies that an active Okta MFA enrollment or sign-on policy exists and every active "
            "Okta user has at least one active non-question MFA factor enrolled."
        ),
        "category": "Identity & Access",
        "provider": "okta",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Okta Admin Console and go to Security > Authenticators and Authentication Policies.",
            "Ensure at least one active MFA enrollment and sign-on policy requires phishing-resistant or OTP factors.",
            "Enroll every listed active user in an approved MFA factor and disable security-question-only enrollment.",
            "Re-run the Okta checks in Vestra to confirm 100% active user MFA coverage.",
        ],
    },
    "okta_admin_roles": {
        "title": "Okta Super Admin accounts follow least privilege and MFA",
        "description": (
            "Verifies that active Okta Super Administrators stay within least-privilege bounds "
            "(1 to 5 accounts) and every Super Admin has an active MFA factor enrolled."
        ),
        "category": "Identity & Access",
        "provider": "okta",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Okta Admin Console and navigate to Security > Administrators.",
            "Downgrade excess Super Admin accounts to scoped roles such as Read-Only or Help Desk Administrator so at most 5 remain.",
            "Ensure every remaining Super Admin account is active and enrolled in an active MFA factor.",
            "Re-run the Okta checks in Vestra to confirm Super Admin least privilege.",
        ],
    },
    "okta_inactive_users": {
        "title": "Okta inactive accounts within 90 day window",
        "description": (
            "Detects active Okta user accounts with no recorded sign-in activity within the last "
            "90 days or accounts that have never signed in."
        ),
        "category": "Identity & Access",
        "provider": "okta",
        "sla_hours": 72,
        "remediation_steps": [
            "Review each inactive Okta account with its manager or HR to confirm employment status.",
            "Suspend or deactivate dormant accounts for departed staff and unused identities in Okta.",
            "Document a time-bound exception with an expiry date for any account on approved leave.",
            "Re-run the Okta checks in Vestra to confirm zero stale active accounts remain.",
        ],
    },
    "gws_two_step_verification": {
        "title": "Google Workspace users have 2-Step Verification enforced",
        "description": (
            "Verifies that every active non-suspended Google Workspace user has 2-Step Verification "
            "both enrolled and enforced."
        ),
        "category": "Identity & Access",
        "provider": "gws",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Google Admin console and navigate to Security > Authentication > 2-step verification.",
            "Turn on enforcement for every organizational unit containing active staff accounts.",
            "Require each listed user without 2SV enrollment to enroll a security key or authenticator app.",
            "Re-run the Google Workspace checks in Vestra to confirm full 2SV coverage.",
        ],
    },
    "gws_super_admins": {
        "title": "Google Workspace Super Admins follow least privilege and 2SV",
        "description": (
            "Verifies that active Google Workspace Super Administrators stay within least-privilege "
            "bounds (1 to 5 accounts) and every Super Administrator is enrolled in 2SV."
        ),
        "category": "Identity & Access",
        "provider": "gws",
        "sla_hours": 24,
        "remediation_steps": [
            "Open the Google Admin console and go to Account > Admin roles > Super Admin.",
            "Remove Super Admin privileges from accounts that can operate with delegated admin roles so at most 5 remain.",
            "Verify every Super Admin account is enrolled in 2-Step Verification with hardware or app-based factors.",
            "Re-run the Google Workspace checks in Vestra to confirm Super Admin governance.",
        ],
    },
    "jira_change_tracking": {
        "title": "Jira change issues are assigned and approved",
        "description": (
            "Verifies that recent change and release issues in the configured Jira project "
            "have an assignee and carry an approved or reviewed status."
        ),
        "category": "Change Management",
        "provider": "jira",
        "sla_hours": 48,
        "remediation_steps": [
            "Open the configured Jira change management project and inspect each flagged issue.",
            "Assign an accountable owner to every unassigned change or release ticket.",
            "Complete peer review or CAB approval and transition the ticket to an approved or reviewed status before release.",
            "Re-run the Jira checks in Vestra to confirm change tracking evidence.",
        ],
    },
    "slack_workspace_security": {
        "title": "Slack active human members have 2FA enabled",
        "description": (
            "Verifies that every active non-bot human member in the Slack workspace has "
            "two-factor authentication enabled."
        ),
        "category": "Collaboration & Access",
        "provider": "slack",
        "sla_hours": 48,
        "remediation_steps": [
            "Open Slack Workspace Settings > Authentication and require workspace-wide two-factor authentication or SAML SSO.",
            "Follow up with each listed member who has not yet enabled 2FA on their Slack account.",
            "Deactivate former staff accounts that still appear as active workspace members.",
            "Re-run the Slack checks in Vestra to confirm 100% active member 2FA coverage.",
        ],
    },
}


def _extract_module_metadata(module_name: str, check_fn: Any) -> Optional[Dict[str, Any]]:
    """Read `CHECK_METADATA` from a registered check callable or its defining module."""
    raw = getattr(check_fn, "CHECK_METADATA", None)
    if not isinstance(raw, dict):
        mod_name = getattr(check_fn, "__module__", None)
        mod = sys.modules.get(mod_name) if isinstance(mod_name, str) else None
        raw = getattr(mod, "CHECK_METADATA", None) if mod is not None else None
    if not isinstance(raw, dict):
        return None
    provider = str(raw.get("provider") or CHECK_PROVIDERS.get(module_name) or "")
    steps = raw.get("remediation_steps")
    return {
        "title": str(raw.get("title") or module_name.replace("_", " ").capitalize()),
        "description": str(raw.get("description") or ""),
        "category": str(raw.get("category") or "Cloud Infrastructure"),
        "provider": provider,
        "sla_hours": int(raw.get("sla_hours") or 48),
        "remediation_steps": [str(step) for step in steps] if isinstance(steps, (list, tuple)) else [],
    }


def sync_check_metadata(registry: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
    """Merge `CHECK_METADATA` from all registered check modules into `TEST_METADATA`."""
    target = CHECK_REGISTRY if registry is None else registry
    for module_name, check_fn in target.items():
        if module_name in TEST_METADATA:
            continue
        extracted = _extract_module_metadata(module_name, check_fn)
        if extracted is not None:
            TEST_METADATA[module_name] = extracted
    return TEST_METADATA


def _metadata_for_module(module: str) -> Dict[str, Any]:
    meta = TEST_METADATA.get(module)
    if meta is not None:
        return meta
    check_fn = CHECK_REGISTRY.get(module)
    if check_fn is not None:
        extracted = _extract_module_metadata(module, check_fn)
        if extracted is not None:
            return extracted
    return {
        "title": module.replace("_", " ").capitalize(),
        "description": "Automated compliance check module %s." % module,
        "category": "Cloud Infrastructure",
        "provider": str(CHECK_PROVIDERS.get(module) or ""),
        "sla_hours": 48,
        "remediation_steps": [
            "Inspect the failing resources reported by this check in Vestra.",
            "Apply the required configuration fix in the connected provider.",
            "Re-run the connector sync in Vestra to verify compliance.",
        ],
    }


sync_check_metadata()

_MONITOR_CATEGORIES: Dict[str, str] = {
    "policy_acknowledgements_current": "Governance & Policy",
    "policies_reviewed_annually": "Governance & Policy",
    "security_training_current": "People & Access",
    "background_checks_cleared": "People & Access",
    "offboarding_completed": "People & Access",
    "access_grants_within_expiry": "Identity & Access",
    "access_reviews_current": "Identity & Access",
    "access_review_remediation": "Identity & Access",
    "risks_reviewed_annually": "Risk & Vendors",
    "critical_vendors_assured": "Risk & Vendors",
    "vulnerabilities_within_sla": "Vulnerability & Incident",
    "incident_reviews": "Vulnerability & Incident",
    "incidents_not_stuck": "Vulnerability & Incident",
    "assets_have_owners": "Governance & Policy",
    "controls_have_owners": "Governance & Policy",
    "exercise_backup_restore_test": "Business Continuity",
    "exercise_disaster_recovery_test": "Business Continuity",
    "exercise_incident_response_tabletop": "Business Continuity",
    "exercise_business_continuity_walkthrough": "Business Continuity",
}


def _parse_iso(stamp: Any) -> Optional[datetime]:
    if not stamp:
        return None
    raw = str(stamp).strip()
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso_utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _is_snapshot_stale(snapshot: Dict[str, Any], now: datetime) -> bool:
    checked_at = _parse_iso(snapshot.get("checked_at"))
    if checked_at is None:
        return True
    try:
        window = int(snapshot.get("stale_after_hours") or 48)
    except (TypeError, ValueError):
        return True
    return now - checked_at > timedelta(hours=window)


def _format_exception(row: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    record = dict(row)
    record["org_id"] = str(record["org_id"])
    expires_dt = _parse_iso(record.get("expires_at"))
    is_revoked = bool(record.get("revoked_at"))
    is_expired = expires_dt is None or expires_dt <= now
    record["is_revoked"] = is_revoked
    record["is_expired"] = is_expired
    record["is_active"] = (not is_revoked) and (not is_expired)
    return record


def _load_exceptions(
    store: AppStore,
    org_id: str,
    now: datetime,
    *,
    test_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    clauses = ["org_id = %s"]
    params: List[Any] = [org_id]
    if test_id is not None:
        clauses.append("test_id = %s")
        params.append(test_id)
    query = (
        "SELECT * FROM entity_exceptions WHERE "
        + " AND ".join(clauses)
        + " ORDER BY created_at DESC, id DESC"
    )
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, params).fetchall()
    return [_format_exception(row, now) for row in rows]


def _latest_snapshots_by_module(
    store: AppStore,
    org_id: str,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Return (real_by_module, demo_by_module) for every check module in one connection."""
    real_query = """
        SELECT es.*, cr.trigger AS run_trigger
        FROM evidence_snapshots es
        JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
        JOIN (
            SELECT es2.check_module, MAX(es2.id) AS latest_id
            FROM evidence_snapshots es2
            JOIN check_runs cr2 ON cr2.id = es2.run_id AND cr2.org_id = es2.org_id
            WHERE es2.org_id = %s AND cr2.trigger != 'demo'
            GROUP BY es2.check_module
        ) latest ON latest.latest_id = es.id
        WHERE es.org_id = %s
    """
    demo_query = """
        SELECT es.*, cr.trigger AS run_trigger
        FROM evidence_snapshots es
        JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
        JOIN (
            SELECT es2.check_module, MAX(es2.id) AS latest_id
            FROM evidence_snapshots es2
            JOIN check_runs cr2 ON cr2.id = es2.run_id AND cr2.org_id = es2.org_id
            WHERE es2.org_id = %s AND cr2.trigger = 'demo'
            GROUP BY es2.check_module
        ) latest ON latest.latest_id = es.id
        WHERE es.org_id = %s
    """
    with store.read(org_id=org_id) as connection:
        real_rows = connection.execute(real_query, (org_id, org_id)).fetchall()
        demo_rows = connection.execute(demo_query, (org_id, org_id)).fetchall()
    return (
        {str(row["check_module"]): dict(row) for row in real_rows},
        {str(row["check_module"]): dict(row) for row in demo_rows},
    )


def _recent_module_snapshots(store: AppStore, org_id: str, check_module: str, limit: int = 12) -> List[Dict[str, Any]]:
    query = """
        SELECT es.id, es.run_id, es.control_id, es.check_module, es.status, es.checked_at,
               es.summary, es.error, es.evidence_sha256, es.stale_after_hours,
               cr.trigger AS run_trigger
        FROM evidence_snapshots es
        JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
        WHERE es.org_id = %s AND es.check_module = %s
        ORDER BY es.id DESC
        LIMIT %s
    """
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, (org_id, check_module, limit)).fetchall()
    items = []
    for row in rows:
        item = dict(row)
        item["is_demo"] = item.get("run_trigger") == "demo"
        items.append(item)
    return items


def _vendor_controls_map() -> Dict[str, List[Dict[str, str]]]:
    schedule = build_schedule(load_catalogs())
    mapping: Dict[str, List[Dict[str, str]]] = {}
    for module in CHECK_REGISTRY:
        targets = schedule.get(module) or []
        mapping[module] = [
            {"framework": target.framework_id, "control_id": target.control_id}
            for target in targets
        ]
    return mapping


def _build_vendor_test_item(
    module: str,
    controls: List[Dict[str, str]],
    real_snap: Optional[Dict[str, Any]],
    demo_snap: Optional[Dict[str, Any]],
    active_exceptions: List[Dict[str, Any]],
    config: Dict[str, Any],
    now: datetime,
    *,
    include_all_entities: bool = False,
) -> Dict[str, Any]:
    meta = _metadata_for_module(module)
    check_cfg = (config.get("checks") or {}).get(module, {})
    default_interval = int(check_cfg.get("interval_hours", 24))
    default_stale = int(check_cfg.get("stale_after_hours", default_interval * 2))

    snapshot = real_snap if real_snap is not None else demo_snap
    is_demo_only = real_snap is None and demo_snap is not None

    if snapshot is None:
        return {
            "id": module,
            "kind": "vendor_check",
            "title": meta["title"],
            "description": meta["description"],
            "category": meta["category"],
            "provider": meta["provider"],
            "status": "awaiting_first_run",
            "is_demo_only": False,
            "sample_based": False,
            "counts_as_proof": False,
            "controls": controls,
            "last_run_at": None,
            "stale_after_hours": default_stale,
            "sla_hours": meta["sla_hours"],
            "passing_count": 0,
            "failing_count": 0,
            "snoozed_count": 0,
            "active_exception_count": len(active_exceptions),
            "total_count": 0,
            "remediation_steps": list(meta["remediation_steps"]),
            "entities": [],
            "summary": "Awaiting first check run",
            "latest_snapshot_id": None,
        }

    stale = _is_snapshot_stale(snapshot, now)
    extracted = extract_vendor_entities(module, snapshot.get("payload"))
    annotated, remaining_failing, snoozed_count = apply_exceptions(
        extracted["entities"], active_exceptions, extracted["failing_count"]
    )
    raw_status = str(snapshot.get("status") or "check_failed")

    if raw_status == "check_failed":
        status = "check_failed"
    elif stale:
        status = "stale"
    elif raw_status == "pass":
        status = "passing"
    else:
        if extracted["failing_count"] > 0 and remaining_failing == 0 and snoozed_count > 0:
            status = "snoozed"
        else:
            status = "failing"

    # Truth boundary: only fresh, real, passing vendor checks count as audit proof.
    counts_as_proof = (status == "passing") and (not is_demo_only)

    if include_all_entities:
        visible_entities = annotated
    else:
        visible_entities = [e for e in annotated if e["status"] in ("failing", "snoozed")][:LIST_ENTITIES_LIMIT]

    summary = str(snapshot.get("summary") or "")
    if status == "snoozed":
        summary = "%d failing item(s) snoozed under active exceptions (%s)" % (
            snoozed_count,
            summary or "exceptions active",
        )
    elif is_demo_only and summary:
        summary = "Demo preview only: %s" % summary

    return {
        "id": module,
        "kind": "vendor_check",
        "title": meta["title"],
        "description": meta["description"],
        "category": meta["category"],
        "provider": meta["provider"],
        "status": status,
        "is_demo_only": is_demo_only,
        "sample_based": False,
        "counts_as_proof": counts_as_proof,
        "controls": controls,
        "last_run_at": snapshot.get("checked_at"),
        "stale_after_hours": int(snapshot.get("stale_after_hours") or default_stale),
        "sla_hours": meta["sla_hours"],
        "passing_count": extracted["passing_count"],
        "failing_count": remaining_failing,
        "snoozed_count": snoozed_count,
        "active_exception_count": len(active_exceptions),
        "total_count": extracted["total_count"],
        "remediation_steps": list(meta["remediation_steps"]),
        "entities": visible_entities,
        "summary": summary,
        "latest_snapshot_id": int(snapshot["id"]) if snapshot.get("id") is not None else None,
    }


def _build_monitor_test_item(
    monitor_result: Dict[str, Any],
    active_exceptions: List[Dict[str, Any]],
    *,
    include_all_entities: bool = False,
) -> Dict[str, Any]:
    monitor_id = str(monitor_result["id"])
    controls: List[Dict[str, str]] = []
    for framework, codes in (monitor_result.get("criteria") or {}).items():
        for code in codes:
            controls.append({"framework": str(framework), "control_id": str(code)})

    extracted = extract_monitor_entities(monitor_result)
    annotated, remaining_failing, snoozed_count = apply_exceptions(
        extracted["entities"], active_exceptions, extracted["failing_count"]
    )
    raw_status = str(monitor_result.get("status") or "no_data")
    sample_based = bool(monitor_result.get("sample_based"))
    total = int(monitor_result.get("population") or 0)

    if raw_status == "no_data":
        status = "no_data"
    elif raw_status == "passing":
        status = "passing"
    else:
        if extracted["failing_count"] > 0 and remaining_failing == 0 and snoozed_count > 0:
            status = "snoozed"
        else:
            status = "failing"

    # Truth boundary: sample-backed, empty, failing, or snoozed monitors never count as proof.
    counts_as_proof = (status == "passing") and total > 0 and (not sample_based)

    if status == "no_data":
        summary = "No records in scope to evaluate"
    elif status == "passing":
        summary = "All %d record(s) meet the requirement" % total
    elif status == "snoozed":
        summary = "%d failing record(s) snoozed under active exceptions" % snoozed_count
    else:
        summary = "%d of %d record(s) require attention" % (remaining_failing, total)

    remediation = [
        "Open the corresponding Vestra register and inspect each flagged record.",
        "Complete the required review, acknowledgement, remediation, or ownership assignment.",
        "For temporary documented waivers, create a time-bound exception with an expiry date.",
    ]

    visible_entities = annotated if include_all_entities else annotated[:LIST_ENTITIES_LIMIT]

    return {
        "id": monitor_id,
        "kind": "internal_monitor",
        "title": str(monitor_result["title"]),
        "description": str(monitor_result["description"]),
        "category": _MONITOR_CATEGORIES.get(monitor_id, "Governance & Policy"),
        "provider": "nullexpert",
        "status": status,
        "is_demo_only": False,
        "sample_based": sample_based,
        "counts_as_proof": counts_as_proof,
        "controls": controls,
        "last_run_at": monitor_result.get("evaluated_at"),
        "stale_after_hours": None,
        "sla_hours": 72,
        "passing_count": extracted["passing_count"],
        "failing_count": remaining_failing,
        "snoozed_count": snoozed_count,
        "active_exception_count": len(active_exceptions),
        "total_count": total,
        "remediation_steps": remediation,
        "entities": visible_entities,
        "summary": summary,
        "latest_snapshot_id": None,
    }


def summarize_unified_tests(tests: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {status: 0 for status in VALID_STATUSES}
    proof_count = 0
    for item in tests:
        st = str(item.get("status") or "")
        if st in counts:
            counts[st] += 1
        if item.get("counts_as_proof"):
            proof_count += 1
    return {
        "total": len(tests),
        "proof_count": proof_count,
        **counts,
    }


def list_unified_tests(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    *,
    kind: Optional[str] = None,
    status: Optional[str] = None,
    provider: Optional[str] = None,
    framework: Optional[str] = None,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Return all unified tests (24 vendor checks + internal monitors when actor can read monitors)."""
    actor.require("evidence:read")

    if kind is not None and kind not in VALID_KINDS:
        raise ValidationError(
            "Invalid kind '%s'" % kind,
            detail={"field": "kind", "allowed": list(VALID_KINDS)},
        )
    if status is not None and status not in VALID_STATUSES:
        raise ValidationError(
            "Invalid status '%s'" % status,
            detail={"field": "status", "allowed": list(VALID_STATUSES)},
        )

    moment = now or datetime.now(timezone.utc)
    all_exceptions = _load_exceptions(store, org_id, moment)
    active_by_test: Dict[str, List[Dict[str, Any]]] = {}
    for exc in all_exceptions:
        if exc["is_active"]:
            active_by_test.setdefault(str(exc["test_id"]), []).append(exc)

    items: List[Dict[str, Any]] = []

    if kind in (None, "vendor_check"):
        real_snaps, demo_snaps = _latest_snapshots_by_module(store, org_id)
        controls_map = _vendor_controls_map()
        for module in CHECK_REGISTRY:
            items.append(
                _build_vendor_test_item(
                    module,
                    controls_map.get(module, []),
                    real_snaps.get(module),
                    demo_snaps.get(module),
                    active_by_test.get(module, []),
                    config,
                    moment,
                )
            )

    if kind in (None, "internal_monitor") and actor.can("monitors:read"):
        monitor_results = monitor_api.list_monitors(store, actor, org_id, now=moment)
        for mon in monitor_results:
            items.append(_build_monitor_test_item(mon, active_by_test.get(str(mon["id"]), [])))

    if provider is not None:
        items = [item for item in items if item["provider"] == provider]
    if framework is not None:
        fw = str(framework).split("::", 1)[0]
        items = [
            item
            for item in items
            if any(str(c["framework"]).split("::", 1)[0] == fw for c in item["controls"])
        ]
    if status is not None:
        items = [item for item in items if item["status"] == status]

    return items


def get_unified_test(
    store: AppStore,
    actor: Actor,
    org_id: str,
    config: Dict[str, Any],
    test_id: str,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Return full detail for one vendor check or internal monitor, with entities, exceptions, and snapshots."""
    actor.require("evidence:read")
    moment = now or datetime.now(timezone.utc)

    if test_id in CHECK_REGISTRY:
        real_snaps, demo_snaps = _latest_snapshots_by_module(store, org_id)
        controls_map = _vendor_controls_map()
        exceptions = _load_exceptions(store, org_id, moment, test_id=test_id)
        active = [exc for exc in exceptions if exc["is_active"]]
        detail = _build_vendor_test_item(
            test_id,
            controls_map.get(test_id, []),
            real_snaps.get(test_id),
            demo_snaps.get(test_id),
            active,
            config,
            moment,
            include_all_entities=True,
        )
        detail["exceptions"] = exceptions
        detail["recent_snapshots"] = _recent_module_snapshots(store, org_id, test_id)
        return detail

    if test_id in monitor_api.MONITORS_BY_ID:
        if not actor.can("monitors:read"):
            raise PermissionError_(
                "Role '%s' lacks permission 'monitors:read'" % actor.role,
                detail={"permission": "monitors:read"},
            )
        mon_result = monitor_api.get_monitor(store, actor, org_id, test_id, now=moment)
        exceptions = _load_exceptions(store, org_id, moment, test_id=test_id)
        active = [exc for exc in exceptions if exc["is_active"]]
        detail = _build_monitor_test_item(mon_result, active, include_all_entities=True)
        detail["exceptions"] = exceptions
        detail["recent_snapshots"] = []
        return detail

    raise NotFoundError("Unknown test '%s'" % str(test_id)[:80])


def create_exception(
    store: AppStore,
    actor: Actor,
    org_id: str,
    test_id: str,
    resource_key: str,
    resource_label: str,
    reason: str,
    expires_at: str,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Create a time-bound audited exception (snooze) for one failing resource on a test."""
    actor.require("evidence:write")

    if test_id not in CHECK_REGISTRY and test_id not in monitor_api.MONITORS_BY_ID:
        raise NotFoundError("Unknown test '%s'" % str(test_id)[:80])

    if not isinstance(resource_key, str) or not 1 <= len(resource_key.strip()) <= 240:
        raise ValidationError(
            "'resource_key' must be a non-empty string up to 240 characters",
            detail={"field": "resource_key"},
        )
    if not isinstance(resource_label, str) or not 1 <= len(resource_label.strip()) <= 240:
        raise ValidationError(
            "'resource_label' must be a non-empty string up to 240 characters",
            detail={"field": "resource_label"},
        )
    if not isinstance(reason, str) or not 5 <= len(reason.strip()) <= 1000:
        raise ValidationError(
            "'reason' must be between 5 and 1000 characters",
            detail={"field": "reason"},
        )
    if not isinstance(expires_at, str) or not expires_at.strip():
        raise ValidationError("'expires_at' must be a valid ISO-8601 timestamp", detail={"field": "expires_at"})

    moment = now or datetime.now(timezone.utc)
    expires_dt = _parse_iso(expires_at)
    if expires_dt is None:
        raise ValidationError("'expires_at' must be a valid ISO-8601 timestamp", detail={"field": "expires_at"})
    if expires_dt <= moment:
        raise ValidationError("'expires_at' must be in the future", detail={"field": "expires_at"})
    if expires_dt > moment + timedelta(days=MAX_EXCEPTION_DAYS):
        raise ValidationError(
            "'expires_at' cannot be more than %d days in the future" % MAX_EXCEPTION_DAYS,
            detail={"field": "expires_at"},
        )

    exc_id = "exc_%s" % uuid.uuid4().hex[:16]
    clean_key = resource_key.strip()
    clean_label = resource_label.strip()
    clean_reason = reason.strip()
    created_at = _iso_utc(moment)
    normalized_expires = _iso_utc(expires_dt)

    with store.write(
        actor,
        "tests.create_exception",
        "entity_exception",
        exc_id,
        org_id=org_id,
        summary="Snoozed %s on %s until %s" % (clean_label[:80], test_id, normalized_expires[:10]),
        detail={
            "test_id": test_id,
            "resource_key": clean_key,
            "resource_label": clean_label,
            "expires_at": normalized_expires,
        },
    ) as connection:
        row = connection.execute(
            "INSERT INTO entity_exceptions ("
            "  id, org_id, test_id, resource_key, resource_label, reason,"
            "  created_by_user_id, created_by_name, created_at, expires_at"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
            (
                exc_id,
                org_id,
                test_id,
                clean_key,
                clean_label,
                clean_reason,
                actor.user_id,
                actor.name,
                created_at,
                normalized_expires,
            ),
        ).fetchone()
    return _format_exception(row, moment)


def revoke_exception(
    store: AppStore,
    actor: Actor,
    org_id: str,
    exception_id: str,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Revoke an active entity exception so the resource immediately returns to failing."""
    actor.require("evidence:write")
    moment = now or datetime.now(timezone.utc)
    revoked_at = _iso_utc(moment)

    with store.write(
        actor,
        "tests.revoke_exception",
        "entity_exception",
        exception_id,
        org_id=org_id,
        summary="Revoked test exception %s" % str(exception_id)[:80],
    ) as connection:
        existing = connection.execute(
            "SELECT * FROM entity_exceptions WHERE org_id = %s AND id = %s",
            (org_id, exception_id),
        ).fetchone()
        if existing is None:
            raise NotFoundError("Unknown exception '%s'" % str(exception_id)[:80])
        if existing["revoked_at"] is not None:
            raise ConflictError("Exception '%s' is already revoked" % str(exception_id)[:80])
        row = connection.execute(
            "UPDATE entity_exceptions "
            "SET revoked_at = %s, revoked_by_user_id = %s, revoked_by_name = %s "
            "WHERE org_id = %s AND id = %s "
            "RETURNING *",
            (revoked_at, actor.user_id, actor.name, org_id, exception_id),
        ).fetchone()
    return _format_exception(row, moment)
