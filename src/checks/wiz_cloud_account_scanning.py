"""PCI DSS 12.5.1 / SOC 2 CC7.1: Wiz cloud account inventory and scanning coverage.

Verifies that every cloud account registered in Wiz is enabled, in a healthy
CONNECTED state, and has completed a security scan within the last 7 days.

An empty cloud account inventory returns `check_failed` rather than a false
pass so missing `read:cloud_accounts` permissions never read as compliant.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "12.5.1"
CHECK_MODULE = "wiz_cloud_account_scanning"
MAX_SCAN_AGE_DAYS = 7
HEALTHY_STATUSES = frozenset({"CONNECTED", "ENABLED"})
SCOPE = "Connection health and recent scan freshness (within 7 days) across all Wiz cloud accounts"
ENDPOINTS = [
    "POST /graphql (cloudAccounts)",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Wiz cloud accounts are connected and scanned within 7 days",
    "description": (
        "Verifies that every cloud account registered in Wiz is enabled, connected, "
        "and has completed a posture scan within the last 7 days."
    ),
    "category": "Cloud Security Posture",
    "provider": "wiz",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Wiz console and navigate to Settings > Cloud Accounts to inspect each flagged connector.",
        "Restore IAM role trust or API permissions for any disconnected, disabled, or errored cloud account.",
        "Trigger a fresh Wiz scan for accounts whose last scan exceeds 7 days and verify completion.",
        "Re-run the Wiz checks in Vestra to confirm full cloud account scanning coverage.",
    ],
}


def _parse_iso(stamp: Any) -> Optional[datetime]:
    if not stamp:
        return None
    text = str(stamp).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=MAX_SCAN_AGE_DAYS)
    try:
        accounts = client.list_cloud_accounts()
        if not isinstance(accounts, list) or not all(isinstance(a, dict) for a in accounts):
            raise IntegrationError("Wiz cloud accounts lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for account in accounts:
            acct_id = str(account.get("id") or account.get("externalId") or "unknown")
            acct_name = str(account.get("name") or acct_id)
            provider_name = str(account.get("cloudProvider") or "UNKNOWN")
            raw_status = str(account.get("status") or "UNKNOWN").strip().upper()
            enabled = account.get("enabled")
            last_scanned_raw = account.get("lastScannedAt")
            last_scanned_dt = _parse_iso(last_scanned_raw)

            reasons: List[str] = []
            if enabled is False:
                reasons.append("cloud account scanning is disabled")
            if raw_status not in HEALTHY_STATUSES:
                reasons.append("connector status is %s" % raw_status)
            if last_scanned_dt is None:
                reasons.append("no completed scan timestamp recorded")
            elif last_scanned_dt < cutoff:
                age_days = max(0, int((now - last_scanned_dt).total_seconds() // 86400))
                reasons.append("last scan was %d days ago (limit %d days)" % (age_days, MAX_SCAN_AGE_DAYS))

            entity = {
                "id": acct_id,
                "name": acct_name,
                "resource_type": "wiz_cloud_account",
                "cloud_provider": provider_name,
                "external_id": account.get("externalId"),
                "account_status": raw_status,
                "last_scanned_at": last_scanned_raw,
            }
            if reasons:
                entity["status"] = "failing"
                entity["reason"] = "; ".join(reasons)
                failing_entities.append(entity)
            else:
                entity["status"] = "passing"
                entity["reason"] = ""
                passing_entities.append(entity)

        total = len(accounts)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "endpoints": list(ENDPOINTS),
            "max_scan_age_days": MAX_SCAN_AGE_DAYS,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No Wiz cloud accounts were returned, so scanning coverage cannot be evaluated; verify read:cloud_accounts scope",
                summary="Nothing to evaluate; no Wiz cloud accounts returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Wiz cloud account(s) are unhealthy or have stale scans"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Wiz cloud account(s) are connected and scanned within %d days"
            % (total, MAX_SCAN_AGE_DAYS),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Wiz cloud account scanning coverage could not be checked",
        )
