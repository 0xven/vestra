"""PCI DSS 3.5.1, 4.2.1, 10.2.1 / SOC 2 CC6.7, CC7.2, A1.2: MongoDB Atlas cluster security.

Inspects MongoDB Atlas project clusters and database auditing configuration to
verify:
  1. Every active cluster enforces TLS 1.2 or higher.
  2. Every active cluster configures encryption at rest with KMS (AWS/GCP/AZURE).
  3. Every active cluster enables cloud backup.
  4. Project-level database auditing is enabled.
"""

from typing import Any, Dict, List, Tuple

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "3.5.1"
CHECK_MODULE = "mongodb_atlas_cluster_security"
SCOPE = (
    "Active MongoDB Atlas clusters must enforce TLS 1.2 or higher, enable KMS encryption at rest "
    "and cloud backups, and project-level database auditing must be enabled"
)
ENDPOINTS = [
    "GET /api/atlas/v2/groups/{group_id}/clusters",
    "GET /api/atlas/v2/groups/{group_id}/auditLog",
]

CHECK_METADATA: Dict[str, Any] = {
    "title": "MongoDB Atlas clusters enforce TLS 1.2+, encryption at rest, backups, and auditing",
    "description": (
        "Verifies that every active MongoDB Atlas cluster enforces TLS 1.2 or higher, enables "
        "KMS encryption at rest and cloud backup, and that project database auditing is active."
    ),
    "category": "Data Platforms",
    "provider": "mongodb_atlas",
    "sla_hours": 48,
    "remediation_steps": [
        "Open MongoDB Atlas and inspect each flagged cluster under Database > Configuration > Additional Settings.",
        "Set the minimum TLS protocol to TLS 1.2 or higher and enable Continuous Cloud Backup.",
        "Configure customer-managed encryption at rest (KMS) and enable Database Auditing under Security > Advanced.",
        "Re-run the MongoDB Atlas checks in Vestra to confirm cluster security compliance.",
    ],
}

ALLOWED_TLS_VERSIONS = frozenset({"TLS1_2", "TLS1_3", "1.2", "1.3", "TLS1.2", "TLS1.3"})
KMS_PROVIDERS = frozenset({"AWS", "GCP", "AZURE"})


def _extract_tls_version(cluster: Dict[str, Any]) -> str:
    raw = cluster.get("minimumEnabledTlsProtocol")
    if not raw and isinstance(cluster.get("advancedConfiguration"), dict):
        raw = cluster["advancedConfiguration"].get("minimumEnabledTlsProtocol")
    return str(raw or "").strip().upper()


def _backup_enabled(cluster: Dict[str, Any]) -> bool:
    for key in ("backupEnabled", "providerBackupEnabled", "pitEnabled"):
        if cluster.get(key) is True:
            return True
    return False


def _kms_encryption_enabled(cluster: Dict[str, Any]) -> Tuple[bool, str]:
    provider = str(cluster.get("encryptionAtRestProvider") or "NONE").strip().upper()
    if provider in KMS_PROVIDERS:
        return True, provider
    if cluster.get("encryption_at_rest_enabled") is True:
        return True, provider or "ENABLED"
    return False, provider or "NONE"


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        clusters = client.list_clusters()
        if not isinstance(clusters, list) or not all(isinstance(c, dict) for c in clusters):
            raise IntegrationError(
                "MongoDB Atlas cluster lookup did not return a valid list",
                kind="malformed_response",
            )
        audit_cfg = client.get_auditing_configuration()
        if not isinstance(audit_cfg, dict):
            raise IntegrationError(
                "MongoDB Atlas auditing configuration lookup did not return a valid object",
                kind="malformed_response",
            )

        group_id = str(getattr(client, "group_id", "") or "unknown")
        auditing_enabled = audit_cfg.get("enabled") is True
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []
        active_clusters = 0

        if auditing_enabled:
            passing_entities.append({
                "id": "project_audit_log",
                "name": "Atlas Project Database Auditing",
                "resource_type": "atlas_audit_log",
                "status": "passing",
                "reason": "",
                "auditing_enabled": True,
            })
        else:
            failing_entities.append({
                "id": "project_audit_log",
                "name": "Atlas Project Database Auditing",
                "resource_type": "atlas_audit_log",
                "status": "failing",
                "reason": "MongoDB Atlas project database auditing is not enabled",
                "auditing_enabled": False,
            })

        for cluster in clusters:
            state_name = str(cluster.get("stateName") or "IDLE").strip().upper()
            if state_name in ("DELETED", "DELETING"):
                continue
            active_clusters += 1
            cluster_id = str(cluster.get("id") or cluster.get("name") or "unknown").strip()
            cluster_name = str(cluster.get("name") or cluster_id).strip()
            tls_version = _extract_tls_version(cluster)
            kms_ok, enc_provider = _kms_encryption_enabled(cluster)
            backup_ok = _backup_enabled(cluster)

            reasons: List[str] = []
            if tls_version not in ALLOWED_TLS_VERSIONS:
                reasons.append(
                    "minimum TLS protocol is %s (must be TLS 1.2 or higher)" % (tls_version or "unset")
                )
            if not kms_ok:
                reasons.append(
                    "KMS encryption at rest is not configured (encryptionAtRestProvider=%s)" % enc_provider
                )
            if not backup_ok:
                reasons.append("cloud backup is not enabled")

            entity_common = {
                "id": cluster_id,
                "name": cluster_name,
                "resource_type": "atlas_cluster",
                "minimum_tls_protocol": tls_version or "unset",
                "encryption_at_rest_provider": enc_provider,
                "backup_enabled": backup_ok,
            }
            if reasons:
                failing_entities.append({
                    **entity_common,
                    "status": "failing",
                    "reason": "; ".join(reasons),
                })
            else:
                passing_entities.append({
                    **entity_common,
                    "status": "passing",
                    "reason": "",
                })

        total = len(failing_entities) + len(passing_entities)
        all_entities = failing_entities + passing_entities
        listed_entities, entities_truncated = capped(all_entities)

        evidence: Dict[str, Any] = {
            "scope": SCOPE,
            "group_id": group_id,
            "auditing_enabled": auditing_enabled,
            "clusters_checked": active_clusters,
            "total": total,
            "passing_count": len(passing_entities),
            "failing_count": len(failing_entities),
            "entities": listed_entities,
            "lists_truncated": entities_truncated,
            "endpoints": list(ENDPOINTS),
        }

        if active_clusters == 0:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "check_failed",
                checked_at,
                evidence,
                error=(
                    "No active MongoDB Atlas clusters were returned for project %s; verify Service Account "
                    "permissions or project ID" % group_id
                ),
                summary="Nothing to evaluate; no active MongoDB Atlas clusters returned",
            )

        if failing_entities:
            return CheckResult(
                control_id,
                CHECK_MODULE,
                "fail",
                checked_at,
                evidence,
                summary="%d of %d MongoDB Atlas cluster and auditing security checks failed"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d MongoDB Atlas clusters enforce TLS 1.2+, KMS encryption, backups, and project auditing"
            % active_clusters,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "MongoDB Atlas cluster security posture could not be checked",
        )
