"""PCI DSS 7.3.1 / SOC 2 CC6.6: S3 buckets enforce Block Public Access.

Lists every S3 bucket visible to the AWS account (`s3:ListAllMyBuckets`) and
reads its Block Public Access configuration (`s3:GetPublicAccessBlock`).
A bucket passes only when all four flags are strictly enabled:
  - BlockPublicAcls
  - IgnorePublicAcls
  - BlockPublicPolicy
  - RestrictPublicBuckets

A bucket with no Public Access Block configuration (S3 returns 404
NoSuchPublicAccessBlockConfiguration) is a hard failure. An empty bucket list
returns `check_failed` so an unscoped credential never reads as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "7.3.1"
CHECK_MODULE = "aws_s3_public_access"
SCOPE = (
    "Block Public Access configuration across every S3 bucket in the AWS account "
    "(all four flags must be enabled)"
)
ENDPOINTS = [
    "S3 ListAllMyBuckets",
    "S3 GetPublicAccessBlock",
]
REQUIRED_FLAGS = (
    ("block_public_acls", "BlockPublicAcls"),
    ("ignore_public_acls", "IgnorePublicAcls"),
    ("block_public_policy", "BlockPublicPolicy"),
    ("restrict_public_buckets", "RestrictPublicBuckets"),
)


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        buckets = client.list_s3_public_access()
        if not isinstance(buckets, list) or not all(isinstance(b, dict) for b in buckets):
            raise IntegrationError(
                "AWS S3 public access lookup did not return a valid bucket list",
                kind="malformed_response",
            )

        failing_items: List[Dict[str, Any]] = []
        compliant_entities: List[Dict[str, Any]] = []

        for bucket in buckets:
            name = str(bucket.get("bucket") or "unknown")
            configured = bucket.get("configured") is not False
            missing_flags = [
                label
                for key, label in REQUIRED_FLAGS
                if bucket.get(key) is not True
            ]
            flags_snapshot = {
                key: bucket.get(key) is True for key, _label in REQUIRED_FLAGS
            }

            if not configured or missing_flags:
                reason = (
                    "S3 Block Public Access is not configured on this bucket"
                    if not configured
                    else "S3 Block Public Access is incomplete; disabled flags: %s"
                    % ", ".join(missing_flags)
                )
                failing_items.append({
                    "id": name,
                    "name": name,
                    "bucket": name,
                    "resource_type": "s3_bucket",
                    "status": "failing",
                    "configured": configured,
                    "missing_flags": missing_flags,
                    **flags_snapshot,
                    "reason": reason,
                })
            else:
                compliant_entities.append({
                    "id": name,
                    "name": name,
                    "bucket": name,
                    "resource_type": "s3_bucket",
                    "status": "passing",
                    "configured": True,
                    **flags_snapshot,
                    "reason": "",
                })

        total = len(buckets)
        all_entities = failing_items + compliant_entities
        listed_failing, failing_truncated = capped(failing_items)
        listed_compliant, compliant_truncated = capped(compliant_entities)
        listed_entities, entities_truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "buckets_checked": total,
            "compliant_count": len(compliant_entities),
            "failing_count": len(failing_items),
            "compliant_buckets": listed_compliant,
            "failing_items": listed_failing,
            "entities": listed_entities,
            "lists_truncated": failing_truncated or compliant_truncated or entities_truncated,
            "endpoints": ENDPOINTS,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No S3 buckets were returned, so there is nothing to evaluate; verify AWS permissions or account scope",
                summary="Nothing to evaluate; no S3 buckets returned",
            )

        if failing_items:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d S3 buckets do not enforce full Block Public Access"
                % (len(failing_items), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d S3 buckets enforce all four Block Public Access controls" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "AWS S3 Block Public Access posture could not be checked",
        )
