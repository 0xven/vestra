"""PCI DSS 2.2.4 / SOC 2 CC6.6, CC6.8: Kubernetes namespaces and pods enforce Pod Security hardening.

Lists namespaces (`GET /api/v1/namespaces`) and pods (`GET /api/v1/pods`) while
excluding Kubernetes control-plane system namespaces (`kube-system`,
`kube-public`, `kube-node-lease`). Verifies:
  1. Every workload namespace sets `pod-security.kubernetes.io/enforce` to
     `"restricted"` or `"baseline"`.
  2. Every active workload pod forbids host namespaces (`hostNetwork`,
     `hostPID`, `hostIPC`), disables privileged containers and privilege
     escalation (`allowPrivilegeEscalation`), and enforces `runAsNonRoot: true`.

When no non-system namespaces or pods are returned, returns `check_failed` so
missing RBAC list permissions never read as a pass.
"""

from typing import Any, Dict, List

from src.checks.base import CheckResult, utc_now
from src.checks.support import capped, check_failed
from src.integrations.base import IntegrationError

CONTROL_ID = "2.2.4"
CHECK_MODULE = "kubernetes_pod_security"
SCOPE = (
    "Non-system Kubernetes namespaces (Pod Security Admission enforce label) "
    "and active workload pods (non-root, non-privileged, no host namespaces)"
)
ENDPOINTS = [
    "GET /api/v1/namespaces?limit=200",
    "GET /api/v1/pods?limit=200",
]
SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
ALLOWED_PSS_PROFILES = frozenset({"restricted", "baseline"})
TERMINATED_PHASES = frozenset({"Succeeded", "Failed"})

CHECK_METADATA: Dict[str, Any] = {
    "title": "Kubernetes namespaces and pods enforce Pod Security hardening",
    "description": (
        "Verifies that non-system Kubernetes namespaces enforce Pod Security Admission "
        "(baseline or restricted) and active workload pods prohibit privileged containers, "
        "host namespaces, privilege escalation, and root execution."
    ),
    "category": "Cloud Infrastructure",
    "provider": "kubernetes",
    "sla_hours": 24,
    "remediation_steps": [
        "Label every workload namespace with pod-security.kubernetes.io/enforce=restricted (or baseline where required).",
        "Update flagged Pod and Deployment specs to set hostNetwork, hostPID, and hostIPC to false.",
        "Set securityContext.runAsNonRoot=true, privileged=false, and allowPrivilegeEscalation=false on all containers.",
        "Re-run the Kubernetes checks in Vestra to confirm Pod Security compliance.",
    ],
}


def run(client: Any, control_id: str = CONTROL_ID) -> CheckResult:
    checked_at = utc_now()
    try:
        namespaces = client.list_namespaces()
        if not isinstance(namespaces, list) or not all(isinstance(n, dict) for n in namespaces):
            raise IntegrationError(
                "Kubernetes namespace lookup did not return a valid list",
                kind="malformed_response",
            )
        pods = client.list_pods()
        if not isinstance(pods, list) or not all(isinstance(p, dict) for p in pods):
            raise IntegrationError(
                "Kubernetes pod lookup did not return a valid list",
                kind="malformed_response",
            )

        workload_namespaces: List[Dict[str, Any]] = []
        for ns in namespaces:
            meta = ns.get("metadata") if isinstance(ns.get("metadata"), dict) else {}
            ns_name = str(meta.get("name") or "")
            if not ns_name or ns_name in SYSTEM_NAMESPACES:
                continue
            workload_namespaces.append(ns)

        workload_pods: List[Dict[str, Any]] = []
        for pod in pods:
            meta = pod.get("metadata") if isinstance(pod.get("metadata"), dict) else {}
            ns_name = str(meta.get("namespace") or "default")
            if ns_name in SYSTEM_NAMESPACES:
                continue
            status = pod.get("status") if isinstance(pod.get("status"), dict) else {}
            phase = str(status.get("phase") or "")
            if phase in TERMINATED_PHASES:
                continue
            workload_pods.append(pod)

        if len(workload_namespaces) == 0 and len(workload_pods) == 0:
            evidence = {
                "scope": SCOPE,
                "total": 0,
                "namespaces_checked": 0,
                "pods_checked": 0,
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
                error="No non-system Kubernetes namespaces or pods were returned; verify namespaces and pods list RBAC permissions",
                summary="Nothing to evaluate; no non-system Kubernetes namespaces or pods returned",
            )

        failing_entities: List[Dict[str, Any]] = []
        passing_entities: List[Dict[str, Any]] = []

        for ns in workload_namespaces:
            meta = ns.get("metadata") if isinstance(ns.get("metadata"), dict) else {}
            ns_name = str(meta.get("name") or "unknown")
            labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
            enforce = str(labels.get("pod-security.kubernetes.io/enforce") or "").strip().lower()
            ok = enforce in ALLOWED_PSS_PROFILES
            reason = (
                ""
                if ok
                else (
                    "namespace lacks pod-security.kubernetes.io/enforce label (must be baseline or restricted)"
                    if not enforce
                    else "pod-security.kubernetes.io/enforce is %s (must be baseline or restricted)" % enforce
                )
            )
            entity = {
                "id": "ns/%s" % ns_name,
                "name": ns_name,
                "resource_type": "kubernetes_namespace",
                "status": "passing" if ok else "failing",
                "reason": reason,
                "pss_enforce": enforce or "unset",
            }
            if ok:
                passing_entities.append(entity)
            else:
                failing_entities.append(entity)

        for pod in workload_pods:
            meta = pod.get("metadata") if isinstance(pod.get("metadata"), dict) else {}
            ns_name = str(meta.get("namespace") or "default")
            pod_name = str(meta.get("name") or "unknown")
            full_name = "%s/%s" % (ns_name, pod_name)
            spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
            pod_sc = spec.get("securityContext") if isinstance(spec.get("securityContext"), dict) else {}
            pod_non_root = pod_sc.get("runAsNonRoot") is True

            reasons: List[str] = []
            if spec.get("hostNetwork") is True:
                reasons.append("hostNetwork is enabled")
            if spec.get("hostPID") is True:
                reasons.append("hostPID is enabled")
            if spec.get("hostIPC") is True:
                reasons.append("hostIPC is enabled")

            containers: List[Dict[str, Any]] = []
            for key in ("containers", "initContainers"):
                raw_list = spec.get(key)
                if isinstance(raw_list, list):
                    containers.extend(c for c in raw_list if isinstance(c, dict))

            for container in containers:
                cname = str(container.get("name") or "container")
                csc = container.get("securityContext") if isinstance(container.get("securityContext"), dict) else {}
                if csc.get("privileged") is True:
                    reasons.append("container '%s' runs privileged" % cname)
                if csc.get("allowPrivilegeEscalation") is True:
                    reasons.append("container '%s' allows privilege escalation" % cname)
                container_non_root = csc.get("runAsNonRoot")
                if container_non_root is False or (container_non_root is not True and not pod_non_root):
                    reasons.append("container '%s' does not enforce runAsNonRoot" % cname)

            entity = {
                "id": full_name,
                "name": full_name,
                "resource_type": "kubernetes_pod",
                "status": "failing" if reasons else "passing",
                "reason": "; ".join(reasons),
                "namespace": ns_name,
                "container_count": len(containers),
            }
            if reasons:
                failing_entities.append(entity)
            else:
                passing_entities.append(entity)

        all_entities = failing_entities + passing_entities
        listed_entities, truncated = capped(all_entities)
        total = len(all_entities)

        evidence = {
            "scope": SCOPE,
            "total": total,
            "namespaces_checked": len(workload_namespaces),
            "pods_checked": len(workload_pods),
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
                summary="%d of %d Kubernetes namespace/pod security controls failed"
                % (len(failing_entities), total),
            )

        return CheckResult(
            control_id,
            CHECK_MODULE,
            "pass",
            checked_at,
            evidence,
            summary="All %d Kubernetes workload namespaces and pods enforce Pod Security hardening" % total,
        )
    except Exception as exc:
        return check_failed(
            control_id,
            CHECK_MODULE,
            checked_at,
            SCOPE,
            exc,
            "Kubernetes Pod Security posture could not be checked",
        )
