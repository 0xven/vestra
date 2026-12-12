"""Kubernetes API server read-only connector.

Written against the Kubernetes REST API reference documentation:
  https://kubernetes.io/docs/reference/kubernetes-api/

Endpoints used, all read-only:
  GET /version
  GET /api/v1/namespaces?limit=1 (probe) and ?limit=200 (inventory)
  GET /apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit=200
  GET /api/v1/pods?limit=200

Authentication uses a read-only Kubernetes ServiceAccount Bearer token. The
configured `api_server_url` is strictly validated with `validate_public_https_url`
to refuse non-HTTPS URLs, embedded credentials, query strings, IP literals,
cloud metadata endpoints, and private or local hostnames.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_url

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_KUBERNETES_TOKEN"
MAX_PAGES = 50
DEFAULT_PAGE_LIMIT = 200

SPEC = ProviderSpec(
    id="kubernetes",
    name="Kubernetes",
    vendor="Cloud Native Computing Foundation",
    docs_url="https://kubernetes.io/docs/reference/kubernetes-api/",
    auth="bearer_token",
    api_root="https://{api_server_url}",
    required_scopes=[
        "get /version",
        "list namespaces",
        "list clusterrolebindings",
        "list pods",
    ],
    capabilities=[
        "cluster version and namespace discovery",
        "RBAC cluster-admin binding review",
        "Pod Security Standards and container hardening posture",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["api_server_url"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Cloud Infrastructure",
    "summary": (
        "Reads Kubernetes API server version, namespace Pod Security Admission labels, "
        "RBAC ClusterRoleBindings, and Pod container securityContext settings."
    ),
    "setup_steps": [
        "Create a dedicated Kubernetes ServiceAccount (for example vestra-readonly) in an administrative namespace.",
        "Create a read-only ClusterRole granting get and list verbs on namespaces, clusterrolebindings, and pods, and bind it to the ServiceAccount.",
        "Issue a time-bounded ServiceAccount token using kubectl create token or your cluster identity provider.",
        "Enter the public HTTPS Kubernetes API server URL (for example https://k8s.acme.example.com:6443) without a query string or private IP.",
        "Paste the ServiceAccount token below and run Test connection in Vestra to verify cluster reachability.",
    ],
    "config_fields": [
        {
            "name": "api_server_url",
            "label": "Kubernetes API server URL",
            "placeholder": "https://k8s.acme.example.com:6443",
            "required": True,
            "help_text": "Public HTTPS base URL for your Kubernetes API server (optional port permitted; no private IPs or query strings).",
        },
    ],
    "secret_fields": [
        {
            "name": "bearer_token",
            "label": "ServiceAccount bearer token",
            "placeholder": "Paste read-only Kubernetes ServiceAccount token",
            "help_text": (
                "Write-only read-only ServiceAccount bearer token stored encrypted with pgcrypto. "
                "Never returned after save."
            ),
        },
    ],
}


def validate_api_server_url(api_server_url: str) -> str:
    """Validate and normalize a public HTTPS Kubernetes API server base URL (SSRF guard)."""
    return validate_public_https_url(
        api_server_url,
        label="Kubernetes api_server_url",
        allow_path=True,
        allow_port=True,
    )


class KubernetesClient:
    """Read-only HTTPS client for the Kubernetes REST API."""

    def __init__(
        self,
        api_server_url: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        self.api_server_url = validate_api_server_url(api_server_url)
        self._inventory_cache: Optional[Any] = None
        if http is not None:
            self._http = http
            return

        auth = BearerTokenAuth(
            None if token_value else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        auth.headers()
        headers = {
            "Accept": "application/json",
            "User-Agent": "Vestra-Compliance/0.3",
        }
        self._http = JsonHttpClient(self.api_server_url, headers, auth=auth)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        cache = self._inventory_cache
        if cache is None:
            return loader()
        return cache.get_or_fetch(SPEC.id, "%s:%s" % (self.api_server_url, key), loader)

    def _list_k8s_resource(self, path: str, label: str, limit: int = DEFAULT_PAGE_LIMIT) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        continue_token: Optional[str] = None
        seen_tokens: Set[str] = set()

        for _page in range(MAX_PAGES):
            params: Dict[str, Any] = {"limit": max(1, min(int(limit), 500))}
            if continue_token:
                params["continue"] = continue_token
            payload = self._http.get(path, params)
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a Kubernetes list object for %s" % label, kind="malformed_response")
            raw_items = payload.get("items")
            if raw_items is None:
                raw_items = []
            if not isinstance(raw_items, list) or not all(isinstance(entry, dict) for entry in raw_items):
                raise IntegrationError("Expected object items in Kubernetes %s list" % label, kind="malformed_response")
            items.extend(raw_items)

            metadata = payload.get("metadata")
            next_token = metadata.get("continue") if isinstance(metadata, dict) else None
            if not next_token:
                return items
            if not isinstance(next_token, str) or next_token in seen_tokens:
                raise IntegrationError(
                    "Kubernetes returned an invalid or duplicate continue token for %s" % label,
                    kind="malformed_response",
                )
            seen_tokens.add(next_token)
            continue_token = next_token

        raise IntegrationError(
            "Kubernetes %s list exceeded %d pages; refusing to evaluate a partial inventory" % (label, MAX_PAGES),
            kind="pagination_limit",
        )

    def get_version(self) -> Dict[str, Any]:
        """Read Kubernetes cluster server version via GET /version."""
        payload = self._http.get("/version")
        if not isinstance(payload, dict) or not payload.get("gitVersion"):
            raise IntegrationError("Expected a version object from Kubernetes /version", kind="malformed_response")
        return payload

    def probe_namespaces(self) -> Dict[str, Any]:
        """Minimal namespace list probe via GET /api/v1/namespaces?limit=1."""
        payload = self._http.get("/api/v1/namespaces", {"limit": 1})
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise IntegrationError("Expected a namespace list object from Kubernetes", kind="malformed_response")
        return payload

    def list_namespaces(self) -> List[Dict[str, Any]]:
        """List all namespaces in the cluster across all pages."""
        return list(
            self._cached(
                "namespaces",
                lambda: self._list_k8s_resource("/api/v1/namespaces", "namespaces"),
            )
        )

    def list_cluster_role_bindings(self) -> List[Dict[str, Any]]:
        """List all RBAC ClusterRoleBindings across all pages."""
        return list(
            self._cached(
                "cluster_role_bindings",
                lambda: self._list_k8s_resource(
                    "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
                    "clusterrolebindings",
                ),
            )
        )

    def list_pods(self) -> List[Dict[str, Any]]:
        """List all Pods across all namespaces."""
        return list(
            self._cached(
                "pods",
                lambda: self._list_k8s_resource("/api/v1/pods", "pods"),
            )
        )


class DemoClient:
    """Deterministic Kubernetes fixtures for demo runs. Never used as live audit proof."""

    api_server_url = "https://demo-k8s.vestra.example"

    def get_version(self) -> Dict[str, Any]:
        return {
            "major": "1",
            "minor": "31",
            "gitVersion": "v1.31.2",
            "platform": "linux/amd64",
        }

    def probe_namespaces(self) -> Dict[str, Any]:
        return {
            "kind": "NamespaceList",
            "items": [{"metadata": {"name": "production"}}],
        }

    def list_namespaces(self) -> List[Dict[str, Any]]:
        return [
            {"metadata": {"name": "kube-system", "labels": {}}},
            {
                "metadata": {
                    "name": "production",
                    "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                }
            },
            {
                "metadata": {
                    "name": "payments",
                    "labels": {"pod-security.kubernetes.io/enforce": "baseline"},
                }
            },
            {
                "metadata": {
                    "name": "staging",
                    "labels": {},
                }
            },
        ]

    def list_cluster_role_bindings(self) -> List[Dict[str, Any]]:
        return [
            {
                "metadata": {"name": "cluster-admin"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                "subjects": [{"kind": "Group", "name": "system:masters"}],
            },
            {
                "metadata": {"name": "platform-sre-cluster-admin"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                "subjects": [{"kind": "User", "name": "sre-lead@example.test"}],
            },
            {
                "metadata": {"name": "staging-broad-admin"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                "subjects": [{"kind": "Group", "name": "system:authenticated"}],
            },
            {
                "metadata": {"name": "vestra-readonly-binding"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "vestra-readonly"},
                "subjects": [{"kind": "ServiceAccount", "name": "vestra-reader", "namespace": "ops"}],
            },
        ]

    def list_pods(self) -> List[Dict[str, Any]]:
        return [
            {
                "metadata": {"name": "checkout-api-0", "namespace": "production"},
                "status": {"phase": "Running"},
                "spec": {
                    "hostNetwork": False,
                    "hostPID": False,
                    "hostIPC": False,
                    "securityContext": {"runAsNonRoot": True},
                    "containers": [
                        {
                            "name": "api",
                            "securityContext": {
                                "privileged": False,
                                "allowPrivilegeEscalation": False,
                                "runAsNonRoot": True,
                            },
                        }
                    ],
                },
            },
            {
                "metadata": {"name": "ledger-worker-0", "namespace": "payments"},
                "status": {"phase": "Running"},
                "spec": {
                    "hostNetwork": False,
                    "hostPID": False,
                    "hostIPC": False,
                    "securityContext": {"runAsNonRoot": True},
                    "containers": [
                        {
                            "name": "worker",
                            "securityContext": {
                                "privileged": False,
                                "allowPrivilegeEscalation": False,
                            },
                        }
                    ],
                },
            },
            {
                "metadata": {"name": "debug-shell-0", "namespace": "staging"},
                "status": {"phase": "Running"},
                "spec": {
                    "hostNetwork": True,
                    "hostPID": False,
                    "hostIPC": False,
                    "securityContext": {"runAsNonRoot": False},
                    "containers": [
                        {
                            "name": "debug",
                            "securityContext": {
                                "privileged": True,
                                "allowPrivilegeEscalation": True,
                            },
                        }
                    ],
                },
            },
        ]


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> KubernetesClient:
    """Build a live KubernetesClient from provider settings and an optional token."""
    raw = dict(settings or {})
    cfg = raw.get("kubernetes") if isinstance(raw.get("kubernetes"), Mapping) and "api_server_url" not in raw else raw

    api_server_url = str(cfg.get("api_server_url") or "").strip()
    if not api_server_url:
        raise ProviderNotConfiguredError("Kubernetes requires an api_server_url.")

    resolved_secret = secret_value if secret_value is not None else raw.get("_secret_value", cfg.get("_secret_value"))
    if resolved_secret is not None:
        cleaned_secret = str(resolved_secret).strip()
        if not cleaned_secret:
            raise ProviderNotConfiguredError("Kubernetes bearer token is empty.")
        return KubernetesClient(api_server_url, token_value=cleaned_secret)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return KubernetesClient(api_server_url, token_env_var=token_env_var)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run strictly read-only /version and /api/v1/namespaces?limit=1 probes."""
    version = client.get_version()
    ns_payload = client.probe_namespaces()
    items = ns_payload.get("items") if isinstance(ns_payload, dict) else []
    git_version = str(version.get("gitVersion") or "unknown")
    platform = str(version.get("platform") or "")
    details = {
        "api_server_url": str(getattr(client, "api_server_url", "")),
        "git_version": git_version,
        "platform": platform,
        "namespaces_sampled": len(items) if isinstance(items, list) else 0,
    }
    message = "Connected to Kubernetes %s (%d namespace(s) sampled)." % (
        git_version,
        details["namespaces_sampled"],
    )
    return message, details
