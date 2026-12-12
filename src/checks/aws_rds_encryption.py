"""PCI DSS 3.5.1 / SOC 2 CC6.1: AWS RDS database instances encrypt storage at rest.

Lists RDS DB instances in the configured region (`rds:DescribeDBInstances`) and
verifies that every instance has `storage_encrypted == True`. An empty instance
list returns `check_failed` rather than silently passing so an unpopulated
region or missing read permission is surfaced honestly.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "3.5.1"
CHECK_MODULE = "aws_rds_encryption"
SCOPE = (
    "Storage encryption at rest across every AWS RDS DB instance in the "
    "configured region"
)
ENDPOINTS = [
    "RDS DescribeDBInstances",
]


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        instances = client.list_rds_instances()
        if not isinstance(instances, list) or not all(isinstance(db, dict) for db in instances):
            raise IntegrationError(
                "AWS RDS instance lookup did not return a valid DB instance list",
                kind="malformed_response",
            )

        failing_items: List[Dict[str, Any]] = []
        compliant_entities: List[Dict[str, Any]] = []

        for db in instances:
            identifier = str(db.get("db_instance_identifier") or "unknown")
            arn = str(db.get("arn") or identifier)
            engine = str(db.get("engine") or "unknown")
            encrypted = db.get("storage_encrypted") is True
            publicly_accessible = db.get("publicly_accessible") is True

            entry = {
                "id": identifier,
                "name": identifier,
                "db_instance_identifier": identifier,
                "arn": arn,
                "engine": engine,
                "resource_type": "rds_instance",
                "storage_encrypted": encrypted,
                "publicly_accessible": publicly_accessible,
                "kms_key_id": db.get("kms_key_id"),
                "status": "passing" if encrypted else "failing",
                "reason": "" if encrypted else "RDS DB instance storage is not encrypted at rest",
            }
            if encrypted:
                compliant_entities.append(entry)
            else:
                failing_items.append(entry)

        total = len(instances)
        all_entities = failing_items + compliant_entities
        listed_failing, failing_truncated = capped(failing_items)
        listed_compliant, compliant_truncated = capped(compliant_entities)
        listed_entities, entities_truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "region": str(getattr(client, "region", "")),
            "total": total,
            "instances_checked": total,
            "encrypted_count": len(compliant_entities),
            "unencrypted_count": len(failing_items),
            "failing_count": len(failing_items),
            "compliant_instances": listed_compliant,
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
                error=(
                    "No RDS DB instances were returned in this region, so encryption at rest "
                    "could not be evidenced; confirm RDS region scope or IAM permissions"
                ),
                summary="Nothing to evaluate; no RDS DB instances returned",
            )

        if failing_items:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d RDS DB instance(s) do not have storage encryption enabled"
                % (len(failing_items), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d RDS DB instance(s) encrypt storage at rest" % total,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "AWS RDS encryption at rest could not be checked",
        )
