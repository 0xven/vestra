"""PCI DSS 7.3.1 / SOC 2 CC6.6: GCP Cloud Storage buckets enforce public access prevention.

Lists every Cloud Storage bucket in the configured GCP project and inspects both
its bucket-level IAM configuration and IAM policy bindings. A bucket passes only
when:
  - iamConfiguration.publicAccessPrevention is "enforced"
  - iamConfiguration.uniformBucketLevelAccess.enabled is True
  - No IAM policy binding grants access to allUsers or allAuthenticatedUsers

An empty bucket list returns `check_failed` so missing project permissions never
read as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "7.3.1"
CHECK_MODULE = "gcp_gcs_public_access"
SCOPE = (
    "Cloud Storage buckets in the configured Google Cloud project "
    "(public access prevention enforced, uniform bucket-level access enabled, and no public IAM bindings)"
)
ENDPOINTS = [
    "GET /storage/v1/b?project={project_id}&projection=full",
    "GET /storage/v1/b/{bucket}/iam",
]
PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "GCP Cloud Storage buckets block public access",
    "description": (
        "Verifies that every Cloud Storage bucket in the configured Google Cloud project "
        "enforces public access prevention, enables uniform bucket-level access, and has no "
        "allUsers or allAuthenticatedUsers IAM bindings."
    ),
    "category": "Cloud Infrastructure",
    "provider": "gcp",
    "sla_hours": 24,
    "remediation_steps": [
        "Open Google Cloud Console > Cloud Storage > Buckets and inspect each flagged bucket.",
        "Under Permissions, enforce Public access prevention and enable Uniform bucket-level access.",
        "Remove any IAM bindings granting roles to allUsers or allAuthenticatedUsers on private buckets.",
        "Re-run the Google Cloud Platform checks in Vestra to confirm all buckets block public access.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        buckets = client.list_storage_buckets()
        if not isinstance(buckets, list) or not all(isinstance(b, dict) for b in buckets):
            raise IntegrationError(
                "GCP Cloud Storage lookup did not return a valid bucket list",
                kind="malformed_response",
            )

        project_id = str(getattr(client, "project_id", "") or "")
        if len(buckets) == 0:
            evidence = {
                "scope": SCOPE,
                "project_id": project_id,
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
                error="No Cloud Storage buckets were returned for this GCP project; verify project_id and storage.buckets.list scope",
                summary="Nothing to evaluate; no Cloud Storage buckets returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for bucket in buckets:
            name = str(bucket.get("name") or bucket.get("id") or "unknown")
            bucket_id = str(bucket.get("id") or name)
            location = str(bucket.get("location") or "")
            iam_cfg = bucket.get("iamConfiguration") if isinstance(bucket.get("iamConfiguration"), dict) else {}
            pap = str(iam_cfg.get("publicAccessPrevention") or "inherited").lower()
            ubla_cfg = iam_cfg.get("uniformBucketLevelAccess")
            ubla_enabled = isinstance(ubla_cfg, dict) and ubla_cfg.get("enabled") is True

            iam_policy = client.get_bucket_iam_policy(name)
            if not isinstance(iam_policy, dict):
                raise IntegrationError(
                    "GCP bucket IAM policy response was malformed for bucket %s" % name,
                    kind="malformed_response",
                )
            bindings = iam_policy.get("bindings") or []
            if not isinstance(bindings, list):
                raise IntegrationError(
                    "GCP bucket IAM bindings were malformed for bucket %s" % name,
                    kind="malformed_response",
                )

            public_principals: List[str] = []
            for binding in bindings:
                if not isinstance(binding, dict):
                    continue
                members = binding.get("members") or []
                if not isinstance(members, list):
                    continue
                for member in members:
                    member_str = str(member)
                    if member_str in PUBLIC_MEMBERS and member_str not in public_principals:
                        public_principals.append(member_str)

            reasons: List[str] = []
            if pap != "enforced":
                reasons.append("publicAccessPrevention is %s (must be enforced)" % pap)
            if not ubla_enabled:
                reasons.append("uniform bucket-level access is not enabled")
            if public_principals:
                reasons.append("IAM policy grants public access to %s" % ", ".join(public_principals))

            entity = {
                "id": bucket_id,
                "name": name,
                "resource_type": "gcs_bucket",
                "status": "failing" if reasons else "passing",
                "reason": "; ".join(reasons),
                "location": location,
                "public_access_prevention": pap,
                "uniform_bucket_level_access": ubla_enabled,
                "public_principals": public_principals,
            }
            if reasons:
                failing_entities.append(entity)
            else:
                passing_entities.append(entity)

        total = len(buckets)
        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)

        evidence = {
            "scope": SCOPE,
            "project_id": project_id,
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
                summary="%d of %d Cloud Storage buckets do not block public access" % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Cloud Storage buckets enforce public access prevention and private IAM" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "GCP Cloud Storage public access posture could not be checked",
        )
