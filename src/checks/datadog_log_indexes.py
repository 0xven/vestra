"""PCI DSS 10.5.1 / SOC 2 CC7.2: Datadog log indexes retain at least 90 days online.

Reads Datadog log index configurations (`GET /api/v1/logs/config/indexes`) and
verifies that every index retains logs for at least 90 days immediately online
(supporting PCI DSS 10.5.1's 3-month immediate availability requirement; 12-month
archive retention in cold storage should be confirmed separately). An empty
index list returns `check_failed`.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "10.5.1"
CHECK_MODULE = "datadog_log_indexes"
MIN_RETENTION_DAYS = 90
SCOPE = (
    "Datadog log index retention configuration; every index must retain logs for "
    "at least 90 days immediately available online (confirm 12-month archive storage separately)"
)
ENDPOINTS = ["GET /api/v1/logs/config/indexes"]

CHECK_METADATA: Dict[str, Any] = {
    "title": "Datadog log indexes meet 90-day online retention baseline",
    "description": (
        "Verifies that every configured Datadog log index retains audit and operational "
        "logs for at least 90 days immediately available for security analysis."
    ),
    "category": "Observability & Logging",
    "provider": "datadog",
    "sla_hours": 72,
    "remediation_steps": [
        "Open Datadog Logs > Configuration > Indexes and review each flagged log index.",
        "Increase the retention period to at least 90 days for every index carrying security or production telemetry.",
        "Confirm Datadog Log Archives are also forwarding copies to immutable cloud storage for 12-month retention.",
        "Re-run the Datadog checks in Vestra to confirm log index retention compliance.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        indexes = client.list_log_indexes()
        if not isinstance(indexes, list) or not all(isinstance(idx, dict) for idx in indexes):
            raise IntegrationError("Datadog log index lookup did not return a valid list", kind="malformed_response")

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for idx in indexes:
            name = str(idx.get("name") or "unknown")
            raw_days = idx.get("num_retention_days")
            try:
                days = int(raw_days) if raw_days is not None and not isinstance(raw_days, bool) else None
            except (TypeError, ValueError):
                days = None

            if days is None or days < MIN_RETENTION_DAYS:
                reason = (
                    "Log index retention days is unset or invalid"
                    if days is None
                    else "Log index retention is %d days (minimum %d days required)" % (days, MIN_RETENTION_DAYS)
                )
                failing_entities.append({
                    "id": name,
                    "name": name,
                    "resource_type": "datadog_log_index",
                    "status": "failing",
                    "num_retention_days": days,
                    "is_rate_limited": bool(idx.get("is_rate_limited", False)),
                    "reason": reason,
                })
            else:
                passing_entities.append({
                    "id": name,
                    "name": name,
                    "resource_type": "datadog_log_index",
                    "status": "passing",
                    "num_retention_days": days,
                    "is_rate_limited": bool(idx.get("is_rate_limited", False)),
                    "reason": "",
                })

        total = len(indexes)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "minimum_retention_days": MIN_RETENTION_DAYS,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": truncated,
            "endpoints": ENDPOINTS,
        }

        if total == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error="No Datadog log indexes were returned; verify Application key read permissions for logs configuration",
                summary="Nothing to evaluate; no Datadog log indexes returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d Datadog log index(es) retain logs for fewer than %d days"
                % (len(failing_entities), total, MIN_RETENTION_DAYS),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Datadog log index(es) retain logs for at least %d days"
            % (total, MIN_RETENTION_DAYS),
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Datadog log index retention could not be checked",
        )
