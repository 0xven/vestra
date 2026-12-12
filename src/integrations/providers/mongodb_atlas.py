"""MongoDB Atlas Admin API v2 connector.

Written against the MongoDB Atlas Administration API v2 documentation:
https://www.mongodb.com/docs/atlas/reference/api-resources-spec/v2/

Endpoints used, all read-only:
  POST https://cloud.mongodb.com/api/oauth/token (OAuth 2.0 client_credentials)
  GET  /api/atlas/v2/groups/{group_id}
  GET  /api/atlas/v2/groups/{group_id}/accessList
  GET  /api/atlas/v2/groups/{group_id}/clusters
  GET  /api/atlas/v2/groups/{group_id}/auditLog

Authentication uses a MongoDB Atlas Service Account via OAuth 2.0 client
credentials (`OAuth2ClientCredentialsAuth` with HTTP Basic token exchange).
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, TypeVar

from src.integrations.auth import OAuth2ClientCredentialsAuth, read_secret
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient, validate_public_https_url

T = TypeVar("T")

API_ROOT = "https://cloud.mongodb.com"
TOKEN_URL = "https://cloud.mongodb.com/api/oauth/token"
ATLAS_ACCEPT = "application/vnd.atlas.2025-03-12+json"
USER_AGENT = "Vestra-Compliance/0.3"
DEFAULT_CREDENTIAL_ENV_VAR = "NULLEXPERT_MONGODB_ATLAS_CLIENT_CREDENTIAL"
MAX_PAGES = 25
ITEMS_PER_PAGE = 100

_GROUP_ID_RE = re.compile(r"^[a-fA-F0-9]{24}$")
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,128}$")

SPEC = ProviderSpec(
    id="mongodb_atlas",
    name="MongoDB Atlas",
    vendor="MongoDB, Inc.",
    docs_url="https://www.mongodb.com/docs/atlas/reference/api-resources-spec/v2/",
    auth="oauth2_client_credentials",
    api_root=API_ROOT,
    required_scopes=["Project Read Only"],
    capabilities=[
        "project metadata verification",
        "IP access list exposure review",
        "cluster TLS, encryption, backup, and audit log inspection",
    ],
    required_env=[DEFAULT_CREDENTIAL_ENV_VAR],
    required_config=["group_id", "client_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Data Platforms",
    "summary": (
        "Reads MongoDB Atlas project IP access lists, cluster TLS and encryption settings, "
        "cloud backup configuration, and database auditing status."
    ),
    "setup_steps": [
        "Open MongoDB Atlas and navigate to Organization Access Manager > Applications > Service Accounts.",
        "Create a Service Account for Vestra and assign it the Project Read Only role on your target project.",
        "Copy the Service Account Client ID and credential, plus the 24-character Project (Group) ID from Project Settings.",
        "Enter the Project ID, Client ID, and Service Account credential below.",
        "Run Test connection in Vestra to exchange an OAuth 2.0 token and verify read-only Atlas Admin API v2 access.",
    ],
    "config_fields": [
        {
            "name": "group_id",
            "label": "Project (Group) ID",
            "placeholder": "507f1f77bcf86cd799439011",
            "required": True,
            "help_text": "24-character hexadecimal MongoDB Atlas Project (Group) ID from Project Settings.",
        },
        {
            "name": "client_id",
            "label": "Service Account Client ID",
            "placeholder": "mdb_sa_id_example",
            "required": True,
            "help_text": "MongoDB Atlas OAuth 2.0 Service Account Client ID assigned Project Read Only access.",
        },
    ],
    "secret_fields": [
        {
            "name": "client_credential",
            "label": "Service Account credential",
            "placeholder": "Paste MongoDB Atlas Service Account credential",
            "help_text": "Write-only MongoDB Atlas OAuth 2.0 Service Account credential stored encrypted with pgcrypto. Never returned after save.",
        },
    ],
}


def validate_group_id(group_id: str) -> str:
    """Validate a 24-character hexadecimal MongoDB Atlas Project (Group) ID."""
    if not isinstance(group_id, str):
        raise IntegrationError("MongoDB Atlas group_id must be a string", kind="invalid_config")
    cleaned = group_id.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("MongoDB Atlas requires a configured group_id.")
    if not _GROUP_ID_RE.match(cleaned):
        raise IntegrationError(
            "MongoDB Atlas group_id must be a 24-character hexadecimal project identifier",
            kind="invalid_config",
        )
    return cleaned.lower()


def validate_client_id(client_id: str) -> str:
    """Validate a MongoDB Atlas Service Account Client ID."""
    if not isinstance(client_id, str):
        raise IntegrationError("MongoDB Atlas client_id must be a string", kind="invalid_config")
    cleaned = client_id.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("MongoDB Atlas requires a configured client_id.")
    if not _CLIENT_ID_RE.match(cleaned):
        raise IntegrationError(
            "MongoDB Atlas client_id contains unsupported characters",
            kind="invalid_config",
        )
    return cleaned


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


class MongoDBAtlasClient:
    """Strictly read-only HTTPS MongoDB Atlas Admin API v2 client."""

    def __init__(
        self,
        group_id: str,
        client_id: str,
        credential_env_var: str = DEFAULT_CREDENTIAL_ENV_VAR,
        credential_value: Optional[str] = None,
        *,
        api_root: str = API_ROOT,
        token_url: str = TOKEN_URL,
        http: Optional[JsonHttpClient] = None,
        cache: Optional[Any] = None,
    ) -> None:
        self.group_id = validate_group_id(group_id)
        self.client_id = validate_client_id(client_id)
        self.api_root = validate_public_https_url(api_root, label="MongoDB Atlas API URL")
        self.token_url = validate_public_https_url(token_url, label="MongoDB Atlas token URL")
        self._cache = cache

        if http is not None and credential_value is None:
            self._http = http
            return

        # Verify credential availability eagerly without performing network I/O.
        if credential_value is not None:
            if not str(credential_value).strip():
                raise ProviderNotConfiguredError("MongoDB Atlas credential value is empty.")
        else:
            read_secret(credential_env_var, SPEC.name)

        auth = OAuth2ClientCredentialsAuth(
            self.token_url,
            self.client_id,
            None if credential_value is not None else credential_env_var,
            SPEC.name,
            direct_value=credential_value,
            form_encoded=True,
            use_basic_auth=True,
        )
        headers = {
            "Accept": ATLAS_ACCEPT,
            "User-Agent": USER_AGENT,
        }
        self._http = http or JsonHttpClient(self.api_root, headers, auth=auth)

    def attach_cache(self, cache: Optional[Any]) -> None:
        self._cache = cache

    def _cached(self, key: str, loader: Callable[[], T]) -> T:
        if self._cache is not None and hasattr(self._cache, "get_or_fetch"):
            return self._cache.get_or_fetch(SPEC.id, key, loader)
        return loader()

    def _get_paginated(self, path: str) -> List[Dict[str, Any]]:
        collected: List[Dict[str, Any]] = []
        for page_num in range(1, MAX_PAGES + 1):
            payload = self._http.get(path, {"pageNum": page_num, "itemsPerPage": ITEMS_PER_PAGE})
            if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                raise IntegrationError(
                    "Expected a MongoDB Atlas response containing a results list",
                    kind="malformed_response",
                )
            batch = payload["results"]
            for entry in batch:
                if not isinstance(entry, dict):
                    raise IntegrationError(
                        "Expected JSON objects in MongoDB Atlas results list",
                        kind="malformed_response",
                    )
                collected.append(entry)
            total_count = payload.get("totalCount")
            has_next_link = any(
                isinstance(link, dict) and str(link.get("rel") or "").lower() == "next"
                for link in (payload.get("links") or [])
            )
            if not batch:
                return collected
            if not has_next_link and (total_count is None or len(collected) >= int(total_count)):
                return collected
            if len(batch) < ITEMS_PER_PAGE and not has_next_link:
                return collected
        raise IntegrationError(
            "MongoDB Atlas list response exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def get_group(self) -> Dict[str, Any]:
        """Return project metadata via GET /api/atlas/v2/groups/{group_id}."""
        def _load() -> Dict[str, Any]:
            payload = self._http.get("/api/atlas/v2/groups/%s" % _q(self.group_id))
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a MongoDB Atlas project object", kind="malformed_response")
            return payload

        return self._cached("group:%s" % self.group_id, _load)

    def list_access_list(self) -> List[Dict[str, Any]]:
        """Return project IP access list entries via GET /api/atlas/v2/groups/{group_id}/accessList."""
        return self._cached(
            "access_list:%s" % self.group_id,
            lambda: self._get_paginated("/api/atlas/v2/groups/%s/accessList" % _q(self.group_id)),
        )

    def list_clusters(self) -> List[Dict[str, Any]]:
        """Return project clusters via GET /api/atlas/v2/groups/{group_id}/clusters."""
        return self._cached(
            "clusters:%s" % self.group_id,
            lambda: self._get_paginated("/api/atlas/v2/groups/%s/clusters" % _q(self.group_id)),
        )

    def get_auditing_configuration(self) -> Dict[str, Any]:
        """Return project database auditing configuration via GET /api/atlas/v2/groups/{group_id}/auditLog."""
        def _load() -> Dict[str, Any]:
            try:
                payload = self._http.get("/api/atlas/v2/groups/%s/auditLog" % _q(self.group_id))
            except IntegrationError as exc:
                if exc.status == 404:
                    return {"enabled": False, "status": "not_configured"}
                raise
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a MongoDB Atlas auditLog object", kind="malformed_response")
            return payload

        return self._cached("audit_log:%s" % self.group_id, _load)


class DemoClient:
    """Deterministic MongoDB Atlas fixtures for demo runs. Never used as live proof."""

    group_id = "507f1f77bcf86cd799439011"
    client_id = "mdb_sa_id_demo"

    def get_group(self) -> Dict[str, Any]:
        return {
            "id": self.group_id,
            "name": "Vestra Production Data",
            "orgId": "507f1f77bcf86cd799439099",
            "clusterCount": 2,
        }

    def list_access_list(self) -> List[Dict[str, Any]]:
        return [
            {
                "cidrBlock": "198.51.100.0/24",
                "comment": "Production NAT gateway egress",
                "groupId": self.group_id,
            },
            {
                "awsSecurityGroup": "sg-0a1b2c3d4e5f67890",
                "comment": "App VPC peering security group",
                "groupId": self.group_id,
            },
            {
                "cidrBlock": "0.0.0.0/0",
                "comment": "Temporary debugging rule left open",
                "groupId": self.group_id,
            },
        ]

    def list_clusters(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "atlas-cluster-prod-1",
                "name": "payments-primary",
                "stateName": "IDLE",
                "backupEnabled": True,
                "encryptionAtRestProvider": "AWS",
                "minimumEnabledTlsProtocol": "TLS1_2",
            },
            {
                "id": "atlas-cluster-analytics-2",
                "name": "analytics-staging",
                "stateName": "IDLE",
                "backupEnabled": False,
                "encryptionAtRestProvider": "NONE",
                "minimumEnabledTlsProtocol": "TLS1_1",
            },
        ]

    def get_auditing_configuration(self) -> Dict[str, Any]:
        return {
            "enabled": True,
            "auditAuthorizationSuccess": True,
        }


DemoMongoDBAtlasClient = DemoClient


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Minimal read-only connection probe using GET /api/atlas/v2/groups/{group_id}."""
    group = client.get_group()
    group_id = str(group.get("id") or getattr(client, "group_id", "") or "")
    project_name = str(group.get("name") or "")
    org_id = str(group.get("orgId") or "")
    cluster_count = int(group.get("clusterCount") or 0)
    details = {
        "group_id": group_id,
        "project_name": project_name,
        "org_id": org_id,
        "cluster_count": cluster_count,
    }
    message = "Connected to MongoDB Atlas project '%s' (%d cluster(s))." % (
        project_name or group_id or "unknown",
        cluster_count,
    )
    return message, details


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> MongoDBAtlasClient:
    """Build a live MongoDBAtlasClient from provider settings or full app config."""
    cfg: Mapping[str, Any] = settings or {}
    if "group_id" not in cfg and isinstance(cfg.get("mongodb_atlas"), Mapping):
        cfg = cfg["mongodb_atlas"]

    group_id = str(cfg.get("group_id") or "").strip()
    client_id = str(cfg.get("client_id") or "").strip()
    if not group_id or not client_id:
        raise ProviderNotConfiguredError("MongoDB Atlas requires group_id and client_id.")

    api_root = str(cfg.get("api_root") or API_ROOT).strip()
    token_url = str(cfg.get("token_url") or TOKEN_URL).strip()
    cache = cfg.get("_cache")
    resolved_secret = secret_value if secret_value is not None else cfg.get("_secret_value")
    if resolved_secret is not None:
        return MongoDBAtlasClient(
            group_id,
            client_id,
            credential_value=str(resolved_secret),
            api_root=api_root,
            token_url=token_url,
            cache=cache,
        )
    env_var = str(cfg.get("credential_env_var") or DEFAULT_CREDENTIAL_ENV_VAR)
    return MongoDBAtlasClient(
        group_id,
        client_id,
        credential_env_var=env_var,
        api_root=api_root,
        token_url=token_url,
        cache=cache,
    )
