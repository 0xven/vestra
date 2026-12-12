"""Microsoft Azure Resource Manager read-only connector.

Written against the Azure Resource Manager REST API documentation:
  https://learn.microsoft.com/en-us/rest/api/azure/
  https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/get
  https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/list
  https://learn.microsoft.com/en-us/rest/api/monitor/activity-log-alerts/list-by-subscription-id

Endpoints used, all read-only:
  POST https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token
  GET  https://management.azure.com/subscriptions/{subscription_id}?api-version=2022-12-01
  GET  https://management.azure.com/subscriptions/{subscription_id}/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01
  GET  https://management.azure.com/subscriptions/{subscription_id}/providers/Microsoft.Insights/activityLogAlerts?api-version=2020-10-01

Authentication uses OAuth 2.0 client_credentials against Microsoft Entra ID
scoped to https://management.azure.com/.default. All requests run over HTTPS
through JsonHttpClient with redirect refusal and credential redaction.
"""

import re
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from src.integrations.auth import OAuth2ClientCredentialsAuth, read_secret
from src.integrations.base import IntegrationError, ProviderNotConfiguredError, ProviderSpec
from src.integrations.http import JsonHttpClient

DEFAULT_CREDENTIAL_ENV_VAR = "NULLEXPERT_AZURE_CLIENT_CREDENTIAL"
ARM_API_ROOT = "https://management.azure.com"
LOGIN_HOST = "https://login.microsoftonline.com"
ARM_SCOPE = "https://management.azure.com/.default"
MAX_PAGES = 50

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

SPEC = ProviderSpec(
    id="azure",
    name="Microsoft Azure",
    vendor="Microsoft Corporation",
    docs_url="https://learn.microsoft.com/en-us/rest/api/azure/",
    auth="oauth2_client_credentials",
    api_root=ARM_API_ROOT,
    required_scopes=[
        "https://management.azure.com/.default",
        "Microsoft.Resources/subscriptions/read",
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Insights/activityLogAlerts/read",
    ],
    capabilities=[
        "subscription verification",
        "Storage Account TLS and public blob access posture",
        "Azure Monitor Activity Log alert review",
    ],
    required_env=[DEFAULT_CREDENTIAL_ENV_VAR],
    required_config=["tenant_id", "client_id", "subscription_id"],
)

SETUP_SCHEMA: Dict[str, Any] = {
    "category": "Cloud Infrastructure",
    "summary": (
        "Reads Microsoft Azure subscription metadata, Storage Account HTTPS and public blob "
        "access settings, and Azure Monitor Activity Log alert rules."
    ),
    "setup_steps": [
        "Open Microsoft Entra ID and create an App Registration dedicated to Vestra read-only compliance checks.",
        "Assign the built-in Reader role to the application service principal on the target Azure subscription.",
        "Copy the Directory (tenant) ID, Application (client) ID, and Azure Subscription ID.",
        "Create an application client credential under Certificates & credentials and copy its value.",
        "Enter the IDs and credential below, then run Test connection in Vestra to verify Azure Resource Manager reachability.",
    ],
    "config_fields": [
        {
            "name": "tenant_id",
            "label": "Directory (tenant) ID",
            "placeholder": "00000000-0000-0000-0000-000000000000",
            "required": True,
            "help_text": "Microsoft Entra tenant UUID hosting the Azure subscription.",
        },
        {
            "name": "client_id",
            "label": "Application (client) ID",
            "placeholder": "11111111-1111-1111-1111-111111111111",
            "required": True,
            "help_text": "Service principal application UUID assigned the Reader role.",
        },
        {
            "name": "subscription_id",
            "label": "Subscription ID",
            "placeholder": "22222222-2222-2222-2222-222222222222",
            "required": True,
            "help_text": "Target Azure subscription UUID to evaluate.",
        },
    ],
    "secret_fields": [
        {
            "name": "client_credential",
            "label": "Client credential",
            "placeholder": "Paste Azure service principal client credential",
            "help_text": (
                "Write-only OAuth 2.0 client credential stored encrypted with pgcrypto. "
                "Never returned after save."
            ),
        },
    ],
}


def _q(value: str) -> str:
    return urllib.parse.quote(str(value), safe="")


def validate_azure_uuid(value: str, label: str) -> str:
    """Validate an Azure UUID (tenant_id, client_id, or subscription_id)."""
    if not isinstance(value, str):
        raise IntegrationError("Azure %s must be a UUID string" % label, kind="invalid_config")
    cleaned = value.strip()
    if not cleaned:
        raise ProviderNotConfiguredError("Microsoft Azure requires a %s." % label)
    if not _UUID_RE.match(cleaned):
        raise IntegrationError(
            "Azure %s must be a valid UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)" % label,
            kind="invalid_config",
        )
    return cleaned.lower()


class AzureClient:
    """Read-only HTTPS client for Microsoft Azure Resource Manager."""

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        subscription_id: str,
        credential_env_var: str = DEFAULT_CREDENTIAL_ENV_VAR,
        credential_value: Optional[str] = None,
        *,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        self.tenant_id = validate_azure_uuid(tenant_id, "tenant_id")
        self.client_id = validate_azure_uuid(client_id, "client_id")
        self.subscription_id = validate_azure_uuid(subscription_id, "subscription_id")
        self._inventory_cache: Optional[Any] = None
        self.client_secret_env_var: Optional[str] = None if credential_value else credential_env_var

        if http is not None:
            self._http = http
            return

        if credential_value is None:
            # Verify env var is set at construction without performing any network call.
            read_secret(credential_env_var, SPEC.name)

        token_url = "%s/%s/oauth2/v2.0/token" % (LOGIN_HOST, _q(self.tenant_id))
        auth = OAuth2ClientCredentialsAuth(
            token_url=token_url,
            client_id=self.client_id,
            env_var=None if credential_value else credential_env_var,
            provider=SPEC.name,
            direct_value=credential_value,
            scope=ARM_SCOPE,
            form_encoded=True,
        )
        headers = {
            "Accept": "application/json",
            "User-Agent": "Vestra-Compliance/0.3",
        }
        self._http = JsonHttpClient(ARM_API_ROOT, headers, auth=auth)

    def attach_cache(self, cache: Any) -> None:
        self._inventory_cache = cache

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        cache = self._inventory_cache
        if cache is None:
            return loader()
        return cache.get_or_fetch(SPEC.id, "%s:%s" % (self.subscription_id, key), loader)

    def _list_arm_collection(self, initial_path: str, params: Dict[str, Any], label: str) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        current_path = initial_path
        current_params: Optional[Dict[str, Any]] = params
        seen_links: Set[str] = set()

        for _page in range(MAX_PAGES):
            payload = self._http.get(current_path, current_params)
            if not isinstance(payload, dict):
                raise IntegrationError("Expected a JSON object for Azure %s" % label, kind="malformed_response")
            values = payload.get("value")
            if values is None:
                values = []
            if not isinstance(values, list) or not all(isinstance(item, dict) for item in values):
                raise IntegrationError("Expected a list of objects for Azure %s" % label, kind="malformed_response")
            items.extend(values)

            next_link = payload.get("nextLink")
            if not next_link:
                return items
            if not isinstance(next_link, str) or next_link in seen_links:
                raise IntegrationError(
                    "Azure returned an invalid or duplicate nextLink for %s" % label,
                    kind="malformed_response",
                )
            seen_links.add(next_link)
            current_path, current_params = next_link, None

        raise IntegrationError(
            "Azure %s exceeded %d pages; refusing to evaluate a partial inventory" % (label, MAX_PAGES),
            kind="pagination_limit",
        )

    def probe_subscription(self) -> Dict[str, Any]:
        """Verify read-only subscription access via GET /subscriptions/{subscription_id}."""
        payload = self._http.get(
            "/subscriptions/%s" % _q(self.subscription_id),
            {"api-version": "2022-12-01"},
        )
        if not isinstance(payload, dict) or not payload.get("subscriptionId"):
            raise IntegrationError("Expected a subscription object from Azure Resource Manager", kind="malformed_response")
        return payload

    def list_storage_accounts(self) -> List[Dict[str, Any]]:
        """List all Storage Accounts in the configured Azure subscription."""
        return list(
            self._cached(
                "storage_accounts",
                lambda: self._list_arm_collection(
                    "/subscriptions/%s/providers/Microsoft.Storage/storageAccounts" % _q(self.subscription_id),
                    {"api-version": "2023-05-01"},
                    "storage accounts",
                ),
            )
        )

    def list_activity_log_alerts(self) -> List[Dict[str, Any]]:
        """List all Azure Monitor Activity Log alert rules in the configured subscription."""
        return list(
            self._cached(
                "activity_log_alerts",
                lambda: self._list_arm_collection(
                    "/subscriptions/%s/providers/Microsoft.Insights/activityLogAlerts" % _q(self.subscription_id),
                    {"api-version": "2020-10-01"},
                    "activity log alerts",
                ),
            )
        )


class DemoClient:
    """Deterministic Azure fixtures for demo runs. Never used as live audit proof."""

    tenant_id = "00000000-1111-2222-3333-444444444444"
    client_id = "11111111-2222-3333-4444-555555555555"
    subscription_id = "22222222-3333-4444-5555-666666666666"

    def probe_subscription(self) -> Dict[str, Any]:
        return {
            "id": "/subscriptions/%s" % self.subscription_id,
            "subscriptionId": self.subscription_id,
            "displayName": "Vestra Demo Production",
            "state": "Enabled",
            "tenantId": self.tenant_id,
        }

    def list_storage_accounts(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "/subscriptions/%s/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stvestraprod01" % self.subscription_id,
                "name": "stvestraprod01",
                "location": "eastus",
                "properties": {
                    "supportsHttpsTrafficOnly": True,
                    "minimumTlsVersion": "TLS1_2",
                    "allowBlobPublicAccess": False,
                },
            },
            {
                "id": "/subscriptions/%s/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stvestralogs01" % self.subscription_id,
                "name": "stvestralogs01",
                "location": "eastus",
                "properties": {
                    "supportsHttpsTrafficOnly": True,
                    "minimumTlsVersion": "TLS1_2",
                    "allowBlobPublicAccess": False,
                },
            },
            {
                "id": "/subscriptions/%s/resourceGroups/rg-legacy/providers/Microsoft.Storage/storageAccounts/stvestralegacy01" % self.subscription_id,
                "name": "stvestralegacy01",
                "location": "westus2",
                "properties": {
                    "supportsHttpsTrafficOnly": False,
                    "minimumTlsVersion": "TLS1_0",
                    "allowBlobPublicAccess": True,
                },
            },
        ]

    def list_activity_log_alerts(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "/subscriptions/%s/resourceGroups/rg-secops/providers/Microsoft.Insights/activityLogAlerts/alert-policy-assignments" % self.subscription_id,
                "name": "alert-policy-assignments",
                "location": "global",
                "properties": {
                    "enabled": True,
                    "scopes": ["/subscriptions/%s" % self.subscription_id],
                    "condition": {
                        "allOf": [
                            {"field": "category", "equals": "Administrative"},
                            {"field": "operationName", "equals": "Microsoft.Authorization/policyAssignments/write"},
                        ]
                    },
                    "actions": {
                        "actionGroups": [
                            {"actionGroupId": "/subscriptions/%s/resourceGroups/rg-secops/providers/Microsoft.Insights/actionGroups/secops-oncall" % self.subscription_id}
                        ]
                    },
                },
            },
            {
                "id": "/subscriptions/%s/resourceGroups/rg-secops/providers/Microsoft.Insights/activityLogAlerts/alert-security-solutions" % self.subscription_id,
                "name": "alert-security-solutions",
                "location": "global",
                "properties": {
                    "enabled": True,
                    "scopes": ["/subscriptions/%s" % self.subscription_id],
                    "condition": {
                        "allOf": [
                            {"field": "category", "equals": "Security"},
                        ]
                    },
                    "actions": {
                        "actionGroups": [
                            {"actionGroupId": "/subscriptions/%s/resourceGroups/rg-secops/providers/Microsoft.Insights/actionGroups/secops-oncall" % self.subscription_id}
                        ]
                    },
                },
            },
        ]


def build_client(settings: Mapping[str, Any], secret_value: Optional[str] = None) -> AzureClient:
    """Build a live AzureClient from provider settings and an optional credential value."""
    raw = dict(settings or {})
    cfg = raw.get("azure") if isinstance(raw.get("azure"), Mapping) and "subscription_id" not in raw else raw

    tenant_id = str(cfg.get("tenant_id") or "").strip()
    client_id = str(cfg.get("client_id") or "").strip()
    subscription_id = str(cfg.get("subscription_id") or "").strip()
    if not tenant_id or not client_id or not subscription_id:
        raise ProviderNotConfiguredError(
            "Microsoft Azure requires tenant_id, client_id, and subscription_id."
        )

    resolved_secret = secret_value if secret_value is not None else raw.get("_secret_value", cfg.get("_secret_value"))
    if resolved_secret is not None:
        cleaned_secret = str(resolved_secret).strip()
        if not cleaned_secret:
            raise ProviderNotConfiguredError("Microsoft Azure client credential is empty.")
        return AzureClient(
            tenant_id,
            client_id,
            subscription_id,
            credential_value=cleaned_secret,
        )
    env_var = str(cfg.get("credential_env_var") or DEFAULT_CREDENTIAL_ENV_VAR)
    return AzureClient(tenant_id, client_id, subscription_id, credential_env_var=env_var)


def probe_connection(client: Any) -> Tuple[str, Dict[str, Any]]:
    """Run a strictly read-only Azure subscription probe."""
    sub = client.probe_subscription()
    sub_id = str(sub.get("subscriptionId") or getattr(client, "subscription_id", ""))
    display_name = str(sub.get("displayName") or sub_id)
    state = str(sub.get("state") or "Unknown")
    tenant_id = str(sub.get("tenantId") or getattr(client, "tenant_id", ""))
    details = {
        "subscription_id": sub_id,
        "display_name": display_name,
        "state": state,
        "tenant_id": tenant_id,
    }
    message = "Connected to Microsoft Azure subscription '%s' (%s)." % (display_name, state)
    return message, details
