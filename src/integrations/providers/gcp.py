"""Google Cloud Platform read-only connector.

Written against the Google Cloud REST API documentation:
  https://cloud.google.com/resource-manager/reference/rest/v1/projects/get
  https://cloud.google.com/storage/docs/json_api/v1
  https://cloud.google.com/logging/docs/reference/v2/rest/v2/projects.sinks/list

Endpoints used, all read-only:
  GET  https://cloudresourcemanager.googleapis.com/v1/projects/{project_id}
  POST https://cloudresourcemanager.googleapis.com/v1/projects/{project_id}:getIamPolicy
  GET  https://storage.googleapis.com/storage/v1/b?project={project_id}&projection=full
  GET  https://storage.googleapis.com/storage/v1/b/{bucket}/iam
  GET  https://logging.googleapis.com/v2/projects/{project_id}/sinks

Authentication uses an OAuth 2.0 bearer access token scoped read-only. Every
request runs over HTTPS through JsonHttpClient with redirect refusal, bounded
response size, and credential redaction.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_GCP_ACCESS_TOKEN"
CRM_API_ROOT = "https://cloudresourcemanager.googleapis.com"
STORAGE_API_ROOT = "https://storage.googleapis.com"
LOGGING_API_ROOT = "https://logging.googleapis.com"
MAX_PAGES = 50

# Official GCP project IDs are 6-30 lowercase letters, digits, or hyphens,
# starting with a lowercase letter and not ending with a hyphen.
_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")

SPEC = ProviderSpec(
    id="gcp",
    name="Google Cloud Platform",
    vendor="Google LLC",
    docs_url="https://cloud.google.com/storage/docs/json_api/v1",
    auth="oauth2_bearer",
    api_root=CRM_API_ROOT,
    required_scopes=[
        "https://www.googleapis.com/auth/cloud-platform.read-only",
    ],
    capabilities=[
        "project metadata verification",
        "Cloud Storage public access prevention and IAM review",
        "Cloud Audit Logs and logging sink inspection",
    ],
    required_env=[DEFAULT_TOKEN_ENV_VAR],
    required_config=["project_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Cloud Infrastructure",
    "summary": (
        "Reads Google Cloud Platform project metadata, Cloud Storage bucket public access "
        "prevention and IAM policies, and Cloud Audit Logs export configuration."
    ),
    "setup_steps": [
        "Open the Google Cloud console and select the target GCP project in audit scope.",
        "Grant a dedicated compliance service account the Viewer and Security Reviewer read-only IAM roles.",
        "Generate an OAuth 2.0 access token scoped to https://www.googleapis.com/auth/cloud-platform.read-only.",
        "Enter your GCP project ID and paste the OAuth 2.0 access token below, then run Test connection in Vestra.",
    ],
    "config_fields": [
        {
            "name": "project_id",
            "label": "GCP project ID",
            "placeholder": "acme-prod-001",
            "required": True,
            "help_text": "Lowercase Google Cloud project ID (6 to 30 characters, letters, digits, and hyphens).",
        },
    ],
    "secret_fields": [
        {
            "name": "access_token",
            "label": "OAuth 2.0 access token",
            "placeholder": "Paste GCP read-only OAuth 2.0 access token",
            "help_text": (
                "Write-only OAuth 2.0 access token with cloud-platform.read-only scope. "
                "Stored encrypted with pgcrypto and never returned after save."
            ),
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_project_id(project_id: str) -> str:
    """Validate a GCP project ID to prevent path traversal or URL injection."""
    if not isinstance(project_id, str):
        raise IntegrationError("GCP project_id must be a string", kind="invalid_config")
    cleaned = project_id.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Google Cloud Platform requires a project_id.")
    if not _PROJECT_ID_RE.match(cleaned):
        raise IntegrationError(
            "GCP project_id must be 6 to 30 lowercase letters, digits, or hyphens starting with a letter",
            kind="invalid_config",
        )
    return cleaned


def _validate_bucket_name(bucket_name: str) -> str:
    cleaned = str(bucket_name or "").strip()
    if not cleaned or ".." in cleaned or "/" in cleaned or not _BUCKET_NAME_RE.match(cleaned):
        raise IntegrationError("GCP Cloud Storage bucket name is invalid", kind="invalid_request")
    return cleaned


class GcpClient:
    """Read-only HTTPS client for Google Cloud Resource Manager, Storage, and Logging APIs."""

    def __init__(
        self,
        project_id: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        *,
        crm_http: Optional[JsonHttpClient] = None,
        storage_http: Optional[JsonHttpClient] = None,
        logging_http: Optional[JsonHttpClient] = None,
    ) -> None:
        self.project_id = validate_project_id(project_id)
        self._inventory_cache: Optional[Any] = None

        if crm_http is not None and storage_http is not None and logging_http is not None:
            self._crm_http = crm_http
            self._storage_http = storage_http
            self._logging_http = logging_http
            return

        auth = BearerTokenAuth(
            None if token_value else token_env_var,
            SPEC.name,
            direct_value=token_value,
        )
        # Validate credential availability at construction without network calls.
        auth.headers()
        base_headers = {
            "Accept": "application/json",
            "User-Agent": "Vestra-Compliance/0.3",
        }
        self._crm_http = crm_http or JsonHttpClient(CRM_API_ROOT, base_headers, auth=auth)
        self._storage_http = storage_http or JsonHttpClient(STORAGE_API_ROOT, base_headers, auth=auth)
        self._logging_http = logging_http or JsonHttpClient(LOGGING_API_ROOT, base_headers, auth=auth)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        cache = self._inventory_cache
        if cache is None:
            return loader()
        return cache.get_or_fetch(SPEC.id, "%s:%s" % (self.project_id, key), loader)

    def probe_project(self) -> Dict[str, Any]:
        """Verify read-only project access via GET /v1/projects/{project_id}."""
        payload = self._crm_http.get("/v1/projects/%s" % _q(self.project_id))
        if not isinstance(payload, dict) or not payload.get("projectId"):
            raise IntegrationError("Expected a GCP project object from Resource Manager", kind="malformed_response")
        return payload

    def list_storage_buckets(self) -> List[Dict[str, Any]]:
        """List all Cloud Storage buckets in the configured project across all pages."""

        def _load() -> List[Dict[str, Any]]:
            buckets: List[Dict[str, Any]] = []
            page_token: Optional[str] = None
            seen_tokens: Set[str] = set()
            for _page in range(MAX_PAGES):
                params: Dict[str, Any] = {
                    "project": self.project_id,
                    "projection": "full",
                    "maxResults": 200,
                }
                if page_token:
                    params["pageToken"] = page_token
                payload = self._storage_http.get("/storage/v1/b", params)
                if not isinstance(payload, dict):
                    raise IntegrationError("Expected a bucket list object from Cloud Storage", kind="malformed_response")
                raw_items = payload.get("items")
                if raw_items is not None:
                    if not isinstance(raw_items, list) or not all(isinstance(b, dict) for b in raw_items):
                        raise IntegrationError("Expected bucket objects in Cloud Storage response", kind="malformed_response")
                    buckets.extend(raw_items)
                next_token = payload.get("nextPageToken")
                if not next_token:
                    return buckets
                if not isinstance(next_token, str) or next_token in seen_tokens:
                    raise IntegrationError("Cloud Storage returned an invalid or duplicate nextPageToken", kind="malformed_response")
                seen_tokens.add(next_token)
                page_token = next_token
            raise IntegrationError(
                "Cloud Storage bucket list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return list(self._cached("storage_buckets", _load))

    def get_bucket_iam_policy(self, bucket_name: str) -> Dict[str, Any]:
        """Read the IAM policy for a single Cloud Storage bucket."""
        clean_bucket = _validate_bucket_name(bucket_name)
        payload = self._storage_http.get("/storage/v1/b/%s/iam" % _q(clean_bucket))
        if not isinstance(payload, dict):
            raise IntegrationError("Expected an IAM policy object for Cloud Storage bucket", kind="malformed_response")
        return payload

    def get_project_iam_policy(self) -> Dict[str, Any]:
        """Read the project IAM policy (including Cloud Audit Logs auditConfigs)."""

        def _load() -> Dict[str, Any]:
            payload, _headers = self._crm_http.post_json(
                "/v1/projects/%s:getIamPolicy" % _q(self.project_id),
                {"options": {"requestedPolicyVersion": 3}},
            )
            if not isinstance(payload, dict):
                raise IntegrationError("Expected an IAM policy object from Resource Manager", kind="malformed_response")
            return payload

        return dict(self._cached("project_iam_policy", _load))

    def list_log_sinks(self) -> List[Dict[str, Any]]:
        """List all Cloud Logging sinks configured for the project."""

        def _load() -> List[Dict[str, Any]]:
            sinks: List[Dict[str, Any]] = []
            page_token: Optional[str] = None
            seen_tokens: Set[str] = set()
            for _page in range(MAX_PAGES):
                params: Dict[str, Any] = {"pageSize": 200}
                if page_token:
                    params["pageToken"] = page_token
                payload = self._logging_http.get(
                    "/v2/projects/%s/sinks" % _q(self.project_id),
                    params,
                )
                if not isinstance(payload, dict):
                    raise IntegrationError("Expected a sink list object from Cloud Logging", kind="malformed_response")
                raw_sinks = payload.get("sinks")
                if raw_sinks is not None:
                    if not isinstance(raw_sinks, list) or not all(isinstance(s, dict) for s in raw_sinks):
                        raise IntegrationError("Expected sink objects in Cloud Logging response", kind="malformed_response")
                    sinks.extend(raw_sinks)
                next_token = payload.get("nextPageToken")
                if not next_token:
                    return sinks
                if not isinstance(next_token, str) or next_token in seen_tokens:
                    raise IntegrationError("Cloud Logging returned an invalid or duplicate nextPageToken", kind="malformed_response")
                seen_tokens.add(next_token)
                page_token = next_token
            raise IntegrationError(
                "Cloud Logging sink list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
                kind="pagination_limit",
            )

        return list(self._cached("log_sinks", _load))


class DemoClient:
    """Deterministic GCP fixtures for demo runs. Never used as live audit proof."""

    project_id = "vestra-demo-prod"

    def probe_project(self) -> Dict[str, Any]:
        return {
            "projectId": self.project_id,
            "projectNumber": "987654321012",
            "name": "Vestra Demo Production",
            "lifecycleState": "ACTIVE",
        }

    def list_storage_buckets(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "vestra-demo-audit-logs",
                "name": "vestra-demo-audit-logs",
                "location": "US",
                "iamConfiguration": {
                    "publicAccessPrevention": "enforced",
                    "uniformBucketLevelAccess": {"enabled": True},
                },
            },
            {
                "id": "vestra-demo-app-backups",
                "name": "vestra-demo-app-backups",
                "location": "US-CENTRAL1",
                "iamConfiguration": {
                    "publicAccessPrevention": "enforced",
                    "uniformBucketLevelAccess": {"enabled": True},
                },
            },
            {
                "id": "vestra-demo-public-uploads",
                "name": "vestra-demo-public-uploads",
                "location": "US",
                "iamConfiguration": {
                    "publicAccessPrevention": "inherited",
                    "uniformBucketLevelAccess": {"enabled": False},
                },
            },
        ]

    def get_bucket_iam_policy(self, bucket_name: str) -> Dict[str, Any]:
        if bucket_name == "vestra-demo-public-uploads":
            return {
                "bindings": [
                    {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
                ]
            }
        return {
            "bindings": [
                {"role": "roles/storage.objectAdmin", "members": ["serviceAccount:app@vestra-demo-prod.iam.gserviceaccount.com"]},
            ]
        }

    def get_project_iam_policy(self) -> Dict[str, Any]:
        return {
            "version": 3,
            "etag": "demo-etag-001",
            "bindings": [
                {"role": "roles/viewer", "members": ["serviceAccount:vestra@vestra-demo-prod.iam.gserviceaccount.com"]},
            ],
            "auditConfigs": [
                {
                    "service": "allServices",
                    "auditLogConfigs": [
                        {"logType": "ADMIN_READ"},
                        {"logType": "DATA_READ"},
                        {"logType": "DATA_WRITE"},
                    ],
                }
            ],
        }

    def list_log_sinks(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "vestra-audit-archive",
                "destination": "storage.googleapis.com/vestra-demo-audit-logs",
                "filter": "",
                "disabled": False,
            }
        ]


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> GcpClient:
    """Build a live GcpClient from provider settings and an optional access token."""
    raw = dict(settings or {})
    cfg = raw.get("gcp") if isinstance(raw.get("gcp"), Mapping) and "project_id" not in raw else raw
    project_id = str(cfg.get("project_id") or "").strip()
    if not project_id:
        raise ProviderNotConfiguredError("Google Cloud Platform requires a project_id.")

    resolved_secret = secret_value if secret_value is not None else raw.get("_secret_value", cfg.get("_secret_value"))
    if resolved_secret is not None:
        cleaned_secret = str(resolved_secret).strip()
        if not cleaned_secret:
            raise ProviderNotConfiguredError("Google Cloud Platform access token is empty.")
        return GcpClient(project_id, token_value=cleaned_secret)
    token_env_var = str(cfg.get("token_env_var") or DEFAULT_TOKEN_ENV_VAR)
    return GcpClient(project_id, token_env_var=token_env_var)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only GCP project probe."""
    project = client.probe_project()
    project_id = str(project.get("projectId") or getattr(client, "project_id", ""))
    project_name = str(project.get("name") or project_id)
    lifecycle = str(project.get("lifecycleState") or "UNKNOWN")
    project_number = str(project.get("projectNumber") or "")
    details = {
        "project_id": project_id,
        "project_number": project_number,
        "project_name": project_name,
        "lifecycle_state": lifecycle,
    }
    message = "Connected to Google Cloud Platform project '%s' (%s)." % (project_id, lifecycle)
    return message, details
