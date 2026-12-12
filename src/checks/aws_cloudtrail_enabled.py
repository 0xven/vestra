"""PCI DSS 10.2.1 / SOC 2 CC7.2: AWS CloudTrail multi-region audit logging is active.

Describes trails (`cloudtrail:DescribeTrails`) and inspects live logging status
(`cloudtrail:GetTrailStatus`). Passes only when at least one trail is both
multi-region (`is_multi_region == True`) and actively logging
(`is_logging == True`). When no trails exist in the account, this check fails
because account-wide API audit logging is absent.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "10.2.1"
CHECK_MODULE = "aws_cloudtrail_enabled"
SCOPE = (
    "AWS CloudTrail trails in the configured account and region; at least one "
    "multi-region trail must be actively logging"
)
ENDPOINTS = [
    "CloudTrail DescribeTrails",
    "CloudTrail GetTrailStatus",
]


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        trails = client.list_cloudtrails()
        if not isinstance(trails, list) or not all(isinstance(t, dict) for t in trails):
            raise IntegrationError(
                "AWS CloudTrail lookup did not return a valid trail list",
                kind="malformed_response",
            )

        qualifying: List[Dict[str, Any]] = []
        non_qualifying: List[Dict[str, Any]] = []

        for trail in trails:
            name = str(trail.get("name") or trail.get("trail_arn") or "unknown")
            arn = str(trail.get("trail_arn") or name)
            is_multi_region = trail.get("is_multi_region") is True
            is_logging = trail.get("is_logging") is True
            log_validation = trail.get("log_file_validation_enabled") is True
            home_region = str(trail.get("home_region") or getattr(client, "region", ""))

            reasons: List[str] = []
            if not is_multi_region:
                reasons.append("trail is not multi-region")
            if not is_logging:
                reasons.append("trail is not actively logging")

            entry = {
                "id": arn,
                "name": name,
                "trail_arn": arn,
                "home_region": home_region,
                "s3_bucket_name": trail.get("s3_bucket_name"),
                "resource_type": "cloudtrail",
                "is_multi_region": is_multi_region,
                "is_logging": is_logging,
                "log_file_validation_enabled": log_validation,
                "status": "passing" if not reasons else "failing",
                "reason": "; ".join(reasons),
            }
            if not reasons:
                qualifying.append(entry)
            else:
                non_qualifying.append(entry)

        total = len(trails)
        if qualifying:
            failing_items: List[Dict[str, Any]] = []
            all_entities = qualifying + non_qualifying
        elif non_qualifying:
            failing_items = list(non_qualifying)
            all_entities = list(non_qualifying)
        else:
            missing_entry = {
                "id": "cloudtrail:account",
                "name": "Account CloudTrail Coverage",
                "resource_type": "cloudtrail",
                "is_multi_region": False,
                "is_logging": False,
                "log_file_validation_enabled": False,
                "status": "failing",
                "reason": "No CloudTrail trails are configured in the account",
            }
            failing_items = [missing_entry]
            all_entities = [missing_entry]

        listed_failing, failing_truncated = capped(failing_items)
        listed_qualifying, qualifying_truncated = capped(qualifying)
        listed_entities, entities_truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "trails_checked": total,
            "qualifying_trail_count": len(qualifying),
            "failing_count": len(failing_items),
            "qualifying_trails": listed_qualifying,
            "failing_items": listed_failing,
            "entities": listed_entities,
            "lists_truncated": failing_truncated or qualifying_truncated or entities_truncated,
            "endpoints": ENDPOINTS,
        }

        if qualifying:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "pass",
                checked_at,
                evidence,
                summary="%d multi-region CloudTrail trail(s) actively logging" % len(qualifying),
            )

        summary = (
            "No CloudTrail trails are configured in this AWS account"
            if total == 0
            else "None of %d CloudTrail trail(s) is both multi-region and actively logging" % total
        )
        return CheckResult(
            control_id,
            CHECK_MODULE,
            "fail",
            checked_at,
            evidence,
            summary=summary,
        )
    except Exception as exc:  # Every failure becomes visible evidence; the runner continues.
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "AWS CloudTrail logging status could not be checked",
        )
