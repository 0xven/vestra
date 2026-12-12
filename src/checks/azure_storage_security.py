"""PCI DSS 4.2.1, 7.3.1 / SOC 2 CC6.6, CC6.7: Azure Storage accounts enforce HTTPS, TLS 1.2+, and private blobs.

Lists every Storage Account in the configured Azure subscription and verifies:
  - properties.supportsHttpsTrafficOnly is True
  - properties.minimumTlsVersion is TLS1_2 or TLS1_3
  - properties.allowBlobPublicAccess is False

An empty Storage Account list returns `check_failed` so missing Reader role
assignments never read as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "4.2.1"
CHECK_MODULE = "azure_storage_security"
SCOPE = (
    "Azure Storage accounts in the configured subscription "
    "(HTTPS-only traffic, minimum TLS 1.2+, and anonymous blob public access disabled)"
)
ENDPOINTS = [
    "GET /subscriptions/{subscription_id}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01",
]
ALLOWED_TLS_VERSIONS = frozenset({"TLS1_2", "TLS1_3"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Azure Storage accounts enforce HTTPS, TLS 1.2+, and private blobs",
    "description": (
        "Verifies that every Microsoft Azure Storage Account in the subscription requires "
        "HTTPS-only traffic, enforces TLS 1.2 or higher, and disables anonymous public blob access."
    ),
    "category": "Cloud Infrastructure",
    "provider": "azure",
    "sla_hours": 24,
    "remediation_steps": [
        "Open the Azure portal and navigate to Storage accounts > Configuration for each flagged account.",
        "Set Secure transfer required to Enabled and Minimum TLS version to Version 1.2 (or higher).",
        "Set Allow Blob anonymous access to Disabled and save the configuration.",
        "Re-run the Microsoft Azure checks in Vestra to verify every Storage Account is compliant.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        accounts = client.list_storage_accounts()
        if not isinstance(accounts, list) or not all(isinstance(a, dict) for a in accounts):
            raise IntegrationError(
                "Azure Storage Account lookup did not return a valid list",
                kind="malformed_response",
            )

        subscription_id = str(getattr(client, "subscription_id", "") or "")
        if len(accounts) == 0:
            evidence = {
                "scope": SCOPE,
                "subscription_id": subscription_id,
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
                error="No Azure Storage accounts were returned for this subscription; verify Reader role assignment and subscription_id",
                summary="Nothing to evaluate; no Azure Storage accounts returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for acct in accounts:
            name = str(acct.get("name") or "unknown")
            acct_id = str(acct.get("id") or name)
            location = str(acct.get("location") or "")
            props = acct.get("properties") if isinstance(acct.get("properties"), dict) else {}

            https_only = props.get("supportsHttpsTrafficOnly") is True
            min_tls = str(props.get("minimumTlsVersion") or "unknown")
            public_blob_allowed = props.get("allowBlobPublicAccess") is not False

            reasons: List[str] = []
            if not https_only:
                reasons.append("HTTPS-only transfer is not enforced")
            if min_tls not in ALLOWED_TLS_VERSIONS:
                reasons.append("minimum TLS version is %s (must be TLS1_2 or higher)" % min_tls)
            if public_blob_allowed:
                reasons.append("anonymous public blob access is allowed or unset")

            entity = {
                "id": acct_id,
                "name": name,
                "resource_type": "azure_storage_account",
                "status": "failing" if reasons else "passing",
                "reason": "; ".join(reasons),
                "location": location,
                "supports_https_only": https_only,
                "minimum_tls_version": min_tls,
                "allow_blob_public_access": public_blob_allowed,
            }
            if reasons:
                failing_entities.append(entity)
            else:
                passing_entities.append(entity)

        total = len(accounts)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "subscription_id": subscription_id,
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
                summary="%d of %d Azure Storage accounts failed HTTPS, TLS, or public blob controls"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Azure Storage accounts enforce HTTPS, TLS 1.2+, and private blob access" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Azure Storage Account security posture could not be checked",
        )
