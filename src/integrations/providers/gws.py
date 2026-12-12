"""Google Workspace Admin SDK Directory API connector.

Written against the Google Workspace Admin SDK Directory API reference:
https://developers.google.com/admin-sdk/directory/reference/rest/v1/users/list

Endpoints used, all read-only:
  GET /admin/directory/v1/users?customer={customer_id}&maxResults=1
  GET /admin/directory/v1/users?customer={customer_id}&maxResults=500

Auth is an OAuth 2.0 access token sent as a bearer credential with read-only
Directory API scopes. Every request runs through the shared GET-only
JsonHttpClient with HTTPS enforcement, redirect refusal, 32 MiB response cap,
and credential redaction.
"""

from typing import Any, Dict, List, Optional, Set

from src.integrations.auth import BearerTokenAuth
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

GWS_SPEC = ProviderSpec(
    id="gws",
    name="Google Workspace",
    vendor="Google LLC",
    docs_url="https://developers.google.com/admin-sdk/directory/reference/rest/v1/users/list",
    auth="oauth2_bearer",
    api_root="https://admin.googleapis.com",
    required_scopes=[
        "https://www.googleapis.com/auth/admin.directory.user.readonly",
        "https://www.googleapis.com/auth/admin.directory.domain.readonly",
    ],
    capabilities=[
        "directory user inventory",
        "two-step verification enrollment and enforcement",
        "super administrator role inventory",
    ],
    required_env=["NULLEXPERT_GWS_ACCESS_TOKEN"],
    required_config=["customer_id"],
)

# Alias matching the module-level SPEC convention used by other providers.
SPEC = GWS_SPEC

DEFAULT_TOKEN_ENV_VAR = "NULLEXPERT_GWS_ACCESS_TOKEN"
DEFAULT_MAX_SUPER_ADMINS = 5
USERS_PATH = "/admin/directory/v1/users"
# Hard ceiling on directory user pages (500 users per page). Hitting it raises
# instead of returning a partial inventory that could falsely look like a pass.
MAX_PAGES = 50


def _normalize_user(raw: Dict[str, Any]) -> Dict[str, Any]:
    name = raw.get("name")
    full_name = name.get("fullName") if isinstance(name, dict) else None
    return {
        "id": str(raw.get("id", "")),
        "primaryEmail": str(raw.get("primaryEmail", "")),
        "fullName": str(full_name) if full_name else None,
        "isEnrolledIn2Sv": raw.get("isEnrolledIn2Sv") is True,
        "isEnforcedIn2Sv": raw.get("isEnforcedIn2Sv") is True,
        "isAdmin": raw.get("isAdmin") is True,
        "isDelegatedAdmin": raw.get("isDelegatedAdmin") is True,
        "lastLoginTime": raw.get("lastLoginTime"),
        "suspended": raw.get("suspended") is True,
        "archived": raw.get("archived") is True,
    }


def _extract_users_page(payload: Any) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict):
        raise IntegrationError(
            "Expected a directory user list object from Google Workspace",
            kind="malformed_response",
        )
    users = payload.get("users")
    if users is None:
        return []
    if not isinstance(users, list) or not all(isinstance(item, dict) for item in users):
        raise IntegrationError(
            "Expected a list of user objects from Google Workspace",
            kind="malformed_response",
        )
    return users


class GoogleWorkspaceClient:
    """Read-only Google Workspace Admin Directory API client."""

    def __init__(
        self,
        customer_id: str,
        token_env_var: str = DEFAULT_TOKEN_ENV_VAR,
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
        max_super_admins: int = DEFAULT_MAX_SUPER_ADMINS,
    ) -> None:
        cleaned_customer = str(customer_id or "").strip()
        if not cleaned_customer:
            raise ProviderNotConfiguredError("Google Workspace customer_id is not configured.")
        self.customer_id = cleaned_customer
        self.max_super_admins = int(max_super_admins)
        if http is not None:
            self._http = http
        else:
            headers = {
                "Accept": "application/json",
                "User-Agent": "Vestra-Compliance/2.0",
            }
            auth = BearerTokenAuth(
                None if token_value else token_env_var,
                GWS_SPEC.name,
                direct_value=token_value,
            )
            headers.update(auth.headers())
            self._http = JsonHttpClient(GWS_SPEC.api_root, headers)

    def probe_directory(self) -> Dict[str, Any]:
        """Read-only reachability probe against the directory users endpoint."""
        payload = self._http.get(
            USERS_PATH,
            {"customer": self.customer_id, "maxResults": 1},
        )
        users = _extract_users_page(payload)
        return {
            "kind": str(payload.get("kind") or "admin#directory#users"),
            "customer_id": self.customer_id,
            "users_sampled": len(users),
            "users": [_normalize_user(user) for user in users],
        }

    def list_users(self, max_results: int = 500) -> List[Dict[str, Any]]:
        """Return every directory user across all nextPageToken pages."""
        page_size = max(1, min(int(max_results), 500))
        all_users: List[Dict[str, Any]] = []
        page_token: Optional[str] = None
        seen_tokens: Set[str] = set()

        for _page in range(MAX_PAGES):
            params: Dict[str, Any] = {
                "customer": self.customer_id,
                "maxResults": page_size,
            }
            if page_token:
                params["pageToken"] = page_token
            payload = self._http.get(USERS_PATH, params)
            raw_users = _extract_users_page(payload)
            all_users.extend(_normalize_user(user) for user in raw_users)

            next_token = payload.get("nextPageToken")
            if not next_token:
                return all_users
            if not isinstance(next_token, str):
                raise IntegrationError(
                    "Google Workspace returned a non-string nextPageToken",
                    kind="malformed_response",
                )
            if next_token in seen_tokens:
                raise IntegrationError(
                    "Google Workspace returned a repeated nextPageToken",
                    kind="malformed_response",
                )
            seen_tokens.add(next_token)
            page_token = next_token

        raise IntegrationError(
            "Google Workspace user list exceeded %d pages; refusing to evaluate a partial inventory" % MAX_PAGES,
            kind="pagination_limit",
        )

    def list_active_users(self, max_results: int = 500) -> List[Dict[str, Any]]:
        """Return active, non-suspended, non-archived Google Workspace users."""
        return [
            user
            for user in self.list_users(max_results=max_results)
            if not user["suspended"] and not user["archived"]
        ]


class DemoGoogleWorkspaceClient:
    """Deterministic fixtures. Only used behind an explicit demo trigger."""

    customer_id = "my_customer"
    max_super_admins = DEFAULT_MAX_SUPER_ADMINS

    _FIXTURE_USERS: List[Dict[str, Any]] = [
        {
            "id": "gws-user-01",
            "primaryEmail": "alex.admin@example.test",
            "fullName": "Alex Admin",
            "isEnrolledIn2Sv": True,
            "isEnforcedIn2Sv": True,
            "isAdmin": True,
            "isDelegatedAdmin": False,
            "lastLoginTime": "2026-11-28T14:22:00.000Z",
            "suspended": False,
            "archived": False,
        },
        {
            "id": "gws-user-02",
            "primaryEmail": "priya.secops@example.test",
            "fullName": "Priya SecOps",
            "isEnrolledIn2Sv": True,
            "isEnforcedIn2Sv": True,
            "isAdmin": True,
            "isDelegatedAdmin": False,
            "lastLoginTime": "2026-11-27T09:10:00.000Z",
            "suspended": False,
            "archived": False,
        },
        {
            "id": "gws-user-03",
            "primaryEmail": "maya.eng@example.test",
            "fullName": "Maya Engineer",
            "isEnrolledIn2Sv": True,
            "isEnforcedIn2Sv": True,
            "isAdmin": False,
            "isDelegatedAdmin": True,
            "lastLoginTime": "2026-11-28T11:05:00.000Z",
            "suspended": False,
            "archived": False,
        },
        {
            "id": "gws-user-04",
            "primaryEmail": "devon.finance@example.test",
            "fullName": "Devon Finance",
            "isEnrolledIn2Sv": True,
            "isEnforcedIn2Sv": False,
            "isAdmin": False,
            "isDelegatedAdmin": False,
            "lastLoginTime": "2026-11-26T16:40:00.000Z",
            "suspended": False,
            "archived": False,
        },
        {
            "id": "gws-user-05",
            "primaryEmail": "contractor.ops@example.test",
            "fullName": "Contractor Ops",
            "isEnrolledIn2Sv": False,
            "isEnforcedIn2Sv": False,
            "isAdmin": False,
            "isDelegatedAdmin": False,
            "lastLoginTime": "2026-11-20T08:15:00.000Z",
            "suspended": False,
            "archived": False,
        },
        {
            "id": "gws-user-06",
            "primaryEmail": "former.staff@example.test",
            "fullName": "Former Staff",
            "isEnrolledIn2Sv": False,
            "isEnforcedIn2Sv": False,
            "isAdmin": False,
            "isDelegatedAdmin": False,
            "lastLoginTime": "2026-06-12T10:00:00.000Z",
            "suspended": True,
            "archived": False,
        },
    ]

    def probe_directory(self) -> Dict[str, Any]:
        sample = [dict(self._FIXTURE_USERS[0])]
        return {
            "kind": "admin#directory#users",
            "customer_id": self.customer_id,
            "users_sampled": len(sample),
            "users": sample,
        }

    def list_users(self, max_results: int = 500) -> List[Dict[str, Any]]:
        return [dict(user) for user in self._FIXTURE_USERS]

    def list_active_users(self, max_results: int = 500) -> List[Dict[str, Any]]:
        return [
            dict(user)
            for user in self._FIXTURE_USERS
            if not user["suspended"] and not user["archived"]
        ]


def build_gws_client(
    config: Optional[Dict[str, Any]] = None,
    secret_value: Optional[str] = None,
) -> GoogleWorkspaceClient:
    """Build a live GoogleWorkspaceClient from provider settings and optional credential."""
    raw = dict(config or {})
    settings = raw.get("gws") if isinstance(raw.get("gws"), dict) else raw
    customer_id = str(settings.get("customer_id", "") or "").strip()
    if not customer_id:
        raise ProviderNotConfiguredError("Google Workspace needs a customer_id.")

    resolved_secret = secret_value
    if resolved_secret is None:
        stored = settings.get("_secret_value")
        if stored:
            resolved_secret = str(stored)

    raw_max_admins = settings.get("max_super_admins", DEFAULT_MAX_SUPER_ADMINS)
    try:
        max_super_admins = int(raw_max_admins)
    except (TypeError, ValueError) as exc:
        raise IntegrationError(
            "Google Workspace max_super_admins must be an integer",
            kind="configuration_error",
        ) from exc

    if resolved_secret:
        return GoogleWorkspaceClient(
            customer_id,
            token_value=str(resolved_secret),
            max_super_admins=max_super_admins,
        )

    token_env_var = str(settings.get("token_env_var", DEFAULT_TOKEN_ENV_VAR) or DEFAULT_TOKEN_ENV_VAR)
    return GoogleWorkspaceClient(
        customer_id,
        token_env_var=token_env_var,
        max_super_admins=max_super_admins,
    )
