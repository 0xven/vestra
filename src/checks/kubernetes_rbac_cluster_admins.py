"""PCI DSS 7.2.4 / SOC 2 CC6.3: Kubernetes RBAC restricts cluster-admin bindings.

Lists every RBAC ClusterRoleBinding in the cluster and evaluates all bindings
referencing the `cluster-admin` ClusterRole:
  - Built-in Kubernetes control-plane bindings (such as `cluster-admin` bound
    exclusively to `system:masters`) are recognized as compliant system bindings.
  - Any binding granting `cluster-admin` to `system:anonymous`,
    `system:unauthenticated`, `system:authenticated`, or a `default`
    ServiceAccount fails immediately.
  - Total non-system subjects bound to `cluster-admin` must not exceed
    MAX_CLUSTER_ADMIN_SUBJECTS (3).

An empty ClusterRoleBinding list returns `check_failed` so missing RBAC list
permissions never read as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "7.2.4"
CHECK_MODULE = "kubernetes_rbac_cluster_admins"
MAX_CLUSTER_ADMIN_SUBJECTS = 3
SCOPE = (
    "Kubernetes RBAC ClusterRoleBindings referencing cluster-admin "
    "(no anonymous/authenticated/default-SA grants and at most 3 non-system subjects)"
)
ENDPOINTS = [
    "GET /apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=200",
]
DANGEROUS_SUBJECT_NAMES = frozenset({
    "system:anonymous",
    "system:unauthenticated",
    "system:authenticated",
})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Kubernetes RBAC restricts cluster-admin bindings",
    "description": (
        "Verifies that Kubernetes ClusterRoleBindings do not grant cluster-admin to "
        "anonymous, unauthenticated, all-authenticated, or default ServiceAccount subjects "
        "and keep non-system cluster-admin subjects within least-privilege limits."
    ),
    "category": "Cloud Infrastructure",
    "provider": "kubernetes",
    "sla_hours": 24,
    "remediation_steps": [
        "Run kubectl get clusterrolebindings -o wide and inspect every binding referencing cluster-admin.",
        "Remove any binding granting cluster-admin to system:authenticated, system:unauthenticated, system:anonymous, or default ServiceAccounts.",
        "Replace broad cluster-admin bindings with namespace-scoped RoleBindings or least-privilege ClusterRoles so at most 3 non-system subjects remain.",
        "Re-run the Kubernetes checks in Vestra to confirm RBAC least privilege.",
    ],
}


def _subject_label(subject: Dict[str, Any]) -> str:
    kind = str(subject.get("kind") or "Subject")
    name = str(subject.get("name") or "unknown")
    namespace = str(subject.get("namespace") or "")
    if namespace:
        return "%s:%s/%s" % (kind, namespace, name)
    return "%s:%s" % (kind, name)


def _is_builtin_system_subject(subject: Dict[str, Any]) -> bool:
    name = str(subject.get("name") or "")
    if name in DANGEROUS_SUBJECT_NAMES:
        return False
    return name == "system:masters" or name.startswith("system:")


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        bindings = client.list_cluster_role_bindings()
        if not isinstance(bindings, list) or not all(isinstance(b, dict) for b in bindings):
            raise IntegrationError(
                "Kubernetes ClusterRoleBinding lookup did not return a valid list",
                kind="malformed_response",
            )

        if len(bindings) == 0:
            evidence = {
                "scope": SCOPE,
                "total": 0,
                "bindings_inspected": 0,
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
                error="No Kubernetes ClusterRoleBindings were returned; verify clusterrolebindings list RBAC permission",
                summary="Nothing to evaluate; no Kubernetes ClusterRoleBindings returned",
            )

        cluster_admin_bindings: List[Dict[str, Any]] = []
        non_system_subjects_total = 0

        for binding in bindings:
            role_ref = binding.get("roleRef") if isinstance(binding.get("roleRef"), dict) else {}
            if str(role_ref.get("name") or "") != "cluster-admin":
                continue
            cluster_admin_bindings.append(binding)

        evaluated: List[Dict[str, Any]] = []
        for binding in cluster_admin_bindings:
            metadata = binding.get("metadata") if isinstance(binding.get("metadata"), dict) else {}
            bname = str(metadata.get("name") or "unknown")
            buid = str(metadata.get("uid") or bname)
            subjects = binding.get("subjects")
            if not isinstance(subjects, list):
                subjects = []

            dangerous_hits: List[str] = []
            non_system_hits: List[str] = []
            all_subject_labels: List[str] = []

            for subj in subjects:
                if not isinstance(subj, dict):
                    continue
                label = _subject_label(subj)
                all_subject_labels.append(label)
                sname = str(subj.get("name") or "")
                skind = str(subj.get("kind") or "")
                if sname in DANGEROUS_SUBJECT_NAMES:
                    dangerous_hits.append(label)
                elif skind == "ServiceAccount" and sname == "default":
                    dangerous_hits.append(label)
                elif not _is_builtin_system_subject(subj):
                    non_system_hits.append(label)

            non_system_subjects_total += len(non_system_hits)
            evaluated.append({
                "id": buid,
                "name": bname,
                "subjects": all_subject_labels,
                "dangerous_hits": dangerous_hits,
                "non_system_hits": non_system_hits,
                "is_builtin": (bname == "cluster-admin" or bname.startswith("system:")) and not dangerous_hits and not non_system_hits,
            })

        exceeds_limit = non_system_subjects_total > MAX_CLUSTER_ADMIN_SUBJECTS
        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for item in evaluated:
            reasons: List[str] = []
            if item["dangerous_hits"]:
                reasons.append(
                    "grants cluster-admin to disallowed broad or default subjects: %s"
                    % ", ".join(item["dangerous_hits"])
                )
            if exceeds_limit and item["non_system_hits"]:
                reasons.append(
                    "cluster has %d non-system cluster-admin subjects (limit %d)"
                    % (non_system_subjects_total, MAX_CLUSTER_ADMIN_SUBJECTS)
                )

            entity = {
                "id": item["id"],
                "name": item["name"],
                "resource_type": "kubernetes_rbac_binding",
                "status": "failing" if reasons else "passing",
                "reason": "; ".join(reasons),
                "subjects": item["subjects"],
                "non_system_subject_count": len(item["non_system_hits"]),
                "builtin_system_binding": item["is_builtin"],
            }
            if reasons:
                failing_entities.append(entity)
            else:
                passing_entities.append(entity)

        if not evaluated:
            passing_entities.append({
                "id": "k8s:cluster_admin_bindings",
                "name": "ClusterRoleBindings (no cluster-admin grants)",
                "resource_type": "kubernetes_rbac_binding",
                "status": "passing",
                "reason": "",
                "subjects": [],
                "non_system_subject_count": 0,
                "builtin_system_binding": False,
            })

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "bindings_inspected": len(bindings),
            "cluster_admin_binding_count": len(cluster_admin_bindings),
            "non_system_cluster_admin_subjects": non_system_subjects_total,
            "max_cluster_admin_subjects": MAX_CLUSTER_ADMIN_SUBJECTS,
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
                summary="%d of %d Kubernetes cluster-admin binding(s) violate RBAC least privilege"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="Kubernetes RBAC cluster-admin bindings comply with least privilege (%d non-system subject(s))"
            % non_system_subjects_total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Kubernetes RBAC cluster-admin posture could not be checked",
        )
