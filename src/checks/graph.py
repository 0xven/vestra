"""Minimal Microsoft Graph client with explicit, bounded failures."""

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.integrations import http as _http
from src.integrations.base import IntegrationError

#  Directory roles treated as privileged for every Entra check that needs the
#  distinction (currently entra_mfa_coverage and entra_privileged_roles). One
#  definition, so the two checks cannot silently drift apart on what counts as
#  privileged.
PRIVILEGED_ROLE_NAMES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "Security Administrator",
    "Authentication Administrator",
    "Privileged Authentication Administrator",
    "Conditional Access Administrator",
}


class GraphError(RuntimeError):
    pass


#  Throttled or briefly unavailable answers are retried this many times in all,
#  waiting at most MAX_RETRY_AFTER seconds each (the Retry-After header, capped).
MAX_ATTEMPTS = 3
MAX_RETRY_AFTER = 30


class GraphClient:
    GRAPH_ROOT = "https://graph.microsoft.com/v1.0"
    GRAPH_HOST_PREFIX = "https://graph.microsoft.com/"

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret_env_var: Optional[str] = None,
        client_secret_value: Optional[str] = None,
        timeout: int = 30,
        sleep=time.sleep,
    ) -> None:
        self._sleep = sleep
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret_env_var = client_secret_env_var
        self.client_secret_value = client_secret_value
        self.timeout = timeout
        self._access_token: Optional[str] = None
        self._token_expires_at = 0.0

    def _token(self) -> str:
        if self._access_token and time.time() < self._token_expires_at - 60:
            return self._access_token
        if self.client_secret_value:
            secret = self.client_secret_value
        elif self.client_secret_env_var:
            secret = os.environ.get(self.client_secret_env_var)
        else:
            secret = None
        if not secret:
            raise GraphError(
                "Missing Entra client secret (no direct value and no %s environment variable)"
                % (self.client_secret_env_var or "configured")
            )
        if not self.tenant_id or "YOUR_" in self.tenant_id or not self.client_id or "YOUR_" in self.client_id:
            raise GraphError("Entra tenant_id and client_id are not configured")

        token_url = "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % urllib.parse.quote(self.tenant_id)
        body = urllib.parse.urlencode(
            {
                "client_id": self.client_id,
                "client_secret": secret,
                "scope": "https://graph.microsoft.com/.default",
                "grant_type": "client_credentials",
            }
        ).encode("utf-8")
        request = urllib.request.Request(token_url, data=body, method="POST")
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
        payload = self._request_json(request, "Entra authentication")
        token = payload.get("access_token")
        if not token:
            raise GraphError("Entra authentication returned no access token")
        self._access_token = str(token)
        self._token_expires_at = time.time() + int(payload.get("expires_in", 3599))
        return self._access_token

    def _request_json(self, request: urllib.request.Request, operation: str) -> Dict[str, Any]:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                with _http.open_url(request, self.timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 503) and attempt < MAX_ATTEMPTS:
                    self._sleep(self._retry_delay(exc, attempt))
                    continue
                try:
                    details = json.loads(exc.read().decode("utf-8"))
                    message = details.get("error", {}).get("message", "HTTP %d" % exc.code)
                except (ValueError, AttributeError):
                    message = "HTTP %d" % exc.code
                raise GraphError("%s failed: %s" % (operation, message)) from exc
            except IntegrationError as exc:
                raise GraphError("%s failed: %s" % (operation, exc)) from exc
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                raise GraphError("%s failed: %s" % (operation, exc)) from exc
        raise GraphError("%s failed: retries exhausted" % operation)

    @staticmethod
    def _retry_delay(exc: urllib.error.HTTPError, attempt: int) -> float:
        header = None
        try:
            header = exc.headers.get("Retry-After") if exc.headers is not None else None
        except AttributeError:
            header = None
        try:
            return float(min(max(int(header), 0), MAX_RETRY_AFTER))
        except (TypeError, ValueError):
            return float(min(2 ** attempt, MAX_RETRY_AFTER))

    def get_all(self, path: str, params: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        if not path.startswith("/"):
            raise ValueError("Graph paths must start with '/'")
        url = self.GRAPH_ROOT + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        values: List[Dict[str, Any]] = []
        pages = 0
        while url:
            pages += 1
            if pages > 1000:
                raise GraphError("Graph pagination exceeded 1000 pages")
            request = urllib.request.Request(url, method="GET")
            request.add_header("Authorization", "Bearer %s" % self._token())
            request.add_header("Accept", "application/json")
            payload = self._request_json(request, "Microsoft Graph request")
            page_values = payload.get("value")
            if not isinstance(page_values, list):
                raise GraphError("Microsoft Graph response did not contain a value list")
            values.extend(page_values)
            next_link = payload.get("@odata.nextLink")
            url = str(next_link) if next_link else ""
            if url and not url.startswith(self.GRAPH_HOST_PREFIX):
                raise GraphError("Microsoft Graph returned a pagination link outside graph.microsoft.com; refusing to follow it")
        return values



    def get_object(self, path: str, params: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if not path.startswith("/"):
            raise ValueError("Graph paths must start with '/'")
        url = self.GRAPH_ROOT + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, method="GET")
        request.add_header("Authorization", "Bearer %s" % self._token())
        request.add_header("Accept", "application/json")
        payload = self._request_json(request, "Microsoft Graph request")
        if not isinstance(payload, dict):
            raise GraphError("Microsoft Graph response was not a JSON object")
        return payload

    def list_domains(self) -> List[Dict[str, Any]]:
        return self.get_all("/domains")

    def get_authentication_methods_policy(self) -> Dict[str, Any]:
        policy = self.get_object("/policies/authenticationMethodsPolicy")
        try:
            settings = self.get_all("/settings")
        except GraphError:
            settings = []
        return _attach_password_rule_settings(policy, settings)


PASSWORD_RULE_SETTINGS_TEMPLATE_ID = "5cf42378-d67d-4f36-ba46-e8b86229381d"


def _parse_graph_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _parse_graph_int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _attach_password_rule_settings(
    policy: Dict[str, Any],
    directory_settings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Merges Graph /v1.0/settings Password Rule Settings onto an auth policy dict."""
    merged = dict(policy)
    if isinstance(merged.get("passwordRuleSettings"), dict):
        return merged
    extracted: Dict[str, Any] = {}
    for item in directory_settings:
        if not isinstance(item, dict):
            continue
        is_password_rules = (
            item.get("templateId") == PASSWORD_RULE_SETTINGS_TEMPLATE_ID
            or str(item.get("displayName", "")).strip().lower() == "password rule settings"
        )
        if not is_password_rules:
            continue
        for entry in item.get("values") or []:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", ""))
            raw = entry.get("value")
            if name == "LockoutThreshold":
                parsed_int = _parse_graph_int(raw)
                if parsed_int is not None:
                    extracted["lockoutThreshold"] = parsed_int
            elif name == "LockoutDurationInSeconds":
                parsed_int = _parse_graph_int(raw)
                if parsed_int is not None:
                    extracted["lockoutDurationInSeconds"] = parsed_int
            elif name == "EnableBannedPasswordCheck":
                parsed_bool = _parse_graph_bool(raw)
                if parsed_bool is not None:
                    extracted["enableBannedPasswordCheck"] = parsed_bool
            elif name == "BannedPasswordCheckOnPremisesMode" and raw is not None:
                extracted["bannedPasswordCheckOnPremisesMode"] = str(raw)
            elif name in ("MinPasswordLength", "MinimumPasswordLength"):
                parsed_int = _parse_graph_int(raw)
                if parsed_int is not None:
                    extracted["minPasswordLength"] = parsed_int
    if extracted:
        merged["passwordRuleSettings"] = extracted
    return merged


class DemoGraphClient:
    """Deterministic fictional directory data, used only for an explicit demo run.

    It lives beside the live client and is registered as Entra's demo client, the
    way the GitHub and Cloudflare demo clients are. Nothing here reaches a network.
    """

    def get_all(self, path: str, params: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        if path == "/users":
            # Sign-in timestamps are computed relative to "now" rather than fixed
            # calendar dates, so this fixture stays meaningful (some accounts
            # recent, one genuinely stale) no matter when a demo run happens.
            def _ago(days: int) -> Dict[str, str]:
                when = datetime.now(timezone.utc) - timedelta(days=days)
                return {"lastSignInDateTime": when.isoformat(timespec="seconds").replace("+00:00", "Z")}

            return [
                {"id": "usr-001", "displayName": "Ari Patel", "userPrincipalName": "ari@example.test", "accountEnabled": True, "userType": "Member",
                 "signInActivity": _ago(4)},
                {"id": "usr-002", "displayName": "Mina Chen", "userPrincipalName": "mina@example.test", "accountEnabled": True, "userType": "Member",
                 "signInActivity": _ago(2)},
                {"id": "usr-003", "displayName": "Nolan Brooks", "userPrincipalName": "nolan@example.test", "accountEnabled": True, "userType": "Member",
                 "signInActivity": _ago(1)},
                {"id": "usr-004", "displayName": "Rae Okafor", "userPrincipalName": "rae@example.test", "accountEnabled": True, "userType": "Member",
                 # Stale: older than the lookback window used by entra_stale_accounts.
                 "signInActivity": _ago(115)},
                {"id": "usr-005", "displayName": "Deactivated user", "userPrincipalName": "off@example.test", "accountEnabled": False, "userType": "Member",
                 "signInActivity": _ago(145)},
                # Disabled but never had its privileged role assignment removed: the
                # concrete, automatable finding entra_privileged_roles looks for.
                {"id": "usr-006", "displayName": "Former Security Lead", "userPrincipalName": "former-lead@example.test", "accountEnabled": False, "userType": "Member",
                 "signInActivity": _ago(175)},
            ]
        if path == "/deviceManagement/managedDevices":
            # Sync timestamps are relative to "now" for the same reason as the
            # sign-ins above. Fictional hardware: four compliant, one in its
            # grace period, one non-compliant, so the check shows its finding.
            def _synced(hours: int) -> str:
                when = datetime.now(timezone.utc) - timedelta(hours=hours)
                return when.isoformat(timespec="seconds").replace("+00:00", "Z")

            return [
                {"id": "dev-001", "deviceName": "LT-ARI-01", "operatingSystem": "Windows", "complianceState": "compliant", "lastSyncDateTime": _synced(3)},
                {"id": "dev-002", "deviceName": "LT-MINA-02", "operatingSystem": "macOS", "complianceState": "compliant", "lastSyncDateTime": _synced(6)},
                {"id": "dev-003", "deviceName": "LT-NOLAN-03", "operatingSystem": "Windows", "complianceState": "compliant", "lastSyncDateTime": _synced(9)},
                {"id": "dev-004", "deviceName": "PH-ARI-04", "operatingSystem": "iOS", "complianceState": "compliant", "lastSyncDateTime": _synced(12)},
                {"id": "dev-005", "deviceName": "LT-RAE-05", "operatingSystem": "Windows", "complianceState": "inGracePeriod", "lastSyncDateTime": _synced(30)},
                {"id": "dev-006", "deviceName": "LT-OLD-06", "operatingSystem": "Windows", "complianceState": "noncompliant", "lastSyncDateTime": _synced(24 * 21)},
            ]
        if path == "/reports/authenticationMethods/userRegistrationDetails":
            return [
                {"id": "usr-001", "isMfaRegistered": True, "methodsRegistered": ["microsoftAuthenticatorPush"]},
                {"id": "usr-002", "isMfaRegistered": True, "methodsRegistered": ["fido2SecurityKey"]},
                {"id": "usr-003", "isMfaRegistered": True, "methodsRegistered": ["microsoftAuthenticatorPush"]},
                {"id": "usr-004", "isMfaRegistered": False, "methodsRegistered": []},
            ]
        if path == "/roleManagement/directory/roleAssignments":
            return [
                {"principalId": "usr-004", "roleDefinition": {"displayName": "Security Administrator"}},
                {"principalId": "usr-001", "roleDefinition": {"displayName": "User Administrator"}},
                {"principalId": "usr-006", "roleDefinition": {"displayName": "Global Administrator"}},
            ]
        if path == "/identity/conditionalAccess/policies":
            return [
                {
                    "id": "ca-001", "displayName": "Require MFA for all cloud apps", "state": "enabled",
                    "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}},
                    "grantControls": {"builtInControls": ["mfa"], "operator": "OR"},
                },
                {
                    "id": "ca-002", "displayName": "Legacy pilot policy (report-only)", "state": "enabledForReportingButNotEnforced",
                    "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}},
                    "grantControls": {"builtInControls": ["mfa"], "operator": "OR"},
                },
            ]
        if path == "/domains":
            return self.list_domains()
        if path == "/settings":
            return [
                {
                    "id": "setting-pwd-001",
                    "displayName": "Password Rule Settings",
                    "templateId": PASSWORD_RULE_SETTINGS_TEMPLATE_ID,
                    "values": [
                        {"name": "LockoutThreshold", "value": "10"},
                        {"name": "LockoutDurationInSeconds", "value": "60"},
                        {"name": "EnableBannedPasswordCheck", "value": "True"},
                        {"name": "BannedPasswordCheckOnPremisesMode", "value": "Enforce"},
                    ],
                },
            ]
        raise RuntimeError("DemoGraphClient has no fixture for %s" % path)

    def list_domains(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": "example.test",
                "isDefault": True,
                "isInitial": False,
                "isVerified": True,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": 90,
                "passwordNotificationWindowInDays": 14,
            },
            {
                "id": "example.onmicrosoft.com",
                "isDefault": False,
                "isInitial": True,
                "isVerified": True,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": 90,
                "passwordNotificationWindowInDays": 14,
            },
            {
                "id": "unverified.example.test",
                "isDefault": False,
                "isInitial": False,
                "isVerified": False,
                "authenticationType": "Managed",
                "passwordValidityPeriodInDays": None,
                "passwordNotificationWindowInDays": None,
            },
        ]

    def get_authentication_methods_policy(self) -> Dict[str, Any]:
        return {
            "id": "authenticationMethodsPolicy",
            "policyMigrationState": "migrationComplete",
            "authenticationMethodConfigurations": [
                {"id": "MicrosoftAuthenticator", "state": "enabled"},
                {"id": "Fido2", "state": "enabled"},
            ],
            "passwordRuleSettings": {
                "minPasswordLength": 12,
                "enableBannedPasswordCheck": True,
                "bannedPasswordCheckOnPremisesMode": "Enforce",
                "lockoutThreshold": 10,
                "lockoutDurationInSeconds": 60,
            },
        }
