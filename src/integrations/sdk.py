"""Connector SDK: setup schemas and read-only live connection diagnostics.

Builds on top of `PROVIDERS` and `CHECK_PROVIDERS` from
`src.integrations.registry` without altering registry contracts. Connection
probes are strictly read-only, redact credential material from every error
message, and never write to `evidence_snapshots`.
"""

import copy
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from src.appstore.store import utc_now
from src.checks.graph import GraphError
from src.integrations.base import CredentialError, IntegrationError, ProviderNotConfiguredError
from src.integrations.registry import CHECK_PROVIDERS, PROVIDERS

_BEARER_PATTERN = re.compile(r"(?i)\b(?:Bearer|SSWS|Basic|ApiToken)\s+\S+")
_TOKEN_TOKEN_PATTERN = re.compile(r"(?i)\bToken\s+token=\S+")
_SIGV4_PATTERN = re.compile(r"(?i)AWS4-HMAC-SHA256\s+[^\r\n]+")
_SECRET_KV_PATTERN = re.compile(
    r"(?i)(client_secret|access_token|api_key|apikey|app_key|application_key|password|token|secret_access_key|signature)=([^&\s]+)"
)
_AUTH_HEADER_PATTERN = re.compile(
    r"(?i)((?:authorization|dd-api-key|dd-application-key|fastly-key|circle-token|x-api-key|private-token)\s*:\s*)[^\r\n]+"
)


def _check_modules_for_provider(provider_id: str) -> List[str]:
    return sorted(module for module, pid in CHECK_PROVIDERS.items() if pid == provider_id)


def _compose_setup_schema(provider_id: str, spec: Any, plugin_schema: Dict[str, Any]) -> Dict[str, Any]:
    """Build a normalized Connector SDK setup schema from a provider plugin's `SETUP_SCHEMA` + `ProviderSpec`."""
    raw = copy.deepcopy(plugin_schema)
    return {
        "provider_id": provider_id,
        "name": str(raw.get("name") or spec.name),
        "category": str(raw.get("category") or "Integrations"),
        "auth_kind": str(raw.get("auth_kind") or spec.auth),
        "summary": str(raw.get("summary") or ""),
        "docs_url": str(raw.get("docs_url") or spec.docs_url),
        "required_scopes": list(raw.get("required_scopes") if raw.get("required_scopes") is not None else spec.required_scopes),
        "setup_steps": list(raw.get("setup_steps") or []),
        "config_fields": list(raw.get("config_fields") or []),
        "secret_fields": list(raw.get("secret_fields") or []),
        "check_modules": _check_modules_for_provider(provider_id),
    }


def _build_legacy_setup_schemas() -> Dict[str, Dict[str, Any]]:
    entra_spec = PROVIDERS["entra"].spec
    github_spec = PROVIDERS["github"].spec
    cloudflare_spec = PROVIDERS["cloudflare"].spec
    aws_spec = PROVIDERS["aws"].spec
    okta_spec = PROVIDERS["okta"].spec
    gws_spec = PROVIDERS["gws"].spec
    jira_spec = PROVIDERS["jira"].spec
    slack_spec = PROVIDERS["slack"].spec

    return {
        "entra": {
            "provider_id": "entra",
            "name": entra_spec.name,
            "category": "Identity & Device Management",
            "auth_kind": entra_spec.auth,
            "summary": (
                "Reads Microsoft Entra ID users, MFA registration, Conditional Access policies, "
                "privileged roles, sign-in activity, domain password rules, and Microsoft Intune device compliance."
            ),
            "docs_url": entra_spec.docs_url,
            "required_scopes": list(entra_spec.required_scopes),
            "setup_steps": [
                "Open the Microsoft Entra admin center and create a new App Registration under Identity > Applications.",
                "Copy the Directory (tenant) ID and Application (client) ID from the app overview page.",
                "Under API permissions, add Microsoft Graph Application permissions: Directory.Read.All, Policy.Read.All, AuditLog.Read.All, UserAuthenticationMethod.Read.All, and DeviceManagementManagedDevices.Read.All.",
                "Select Grant admin consent for your tenant so all five read-only Graph permissions are active.",
                "Under Certificates & secrets, create a client secret, paste the value below, and run Test connection.",
            ],
            "config_fields": [
                {
                    "name": "tenant_id",
                    "label": "Directory (tenant) ID",
                    "placeholder": "00000000-0000-0000-0000-000000000000",
                    "required": True,
                    "help_text": "Microsoft Entra tenant UUID from App Registrations > Overview.",
                },
                {
                    "name": "client_id",
                    "label": "Application (client) ID",
                    "placeholder": "11111111-1111-1111-1111-111111111111",
                    "required": True,
                    "help_text": "Application client UUID assigned to the read-only Entra app registration.",
                },
            ],
            "secret_fields": [
                {
                    "name": "client_secret",
                    "label": "Client secret",
                    "placeholder": "Paste Entra app registration client secret",
                    "help_text": "Write-only OAuth2 client secret stored encrypted with pgcrypto. Never returned after save.",
                },
            ],
            "check_modules": _check_modules_for_provider("entra"),
        },
        "github": {
            "provider_id": "github",
            "name": github_spec.name,
            "category": "Source Control & CI/CD",
            "auth_kind": github_spec.auth,
            "summary": (
                "Reads GitHub organization two-factor enforcement, default branch protection rules, "
                "Dependabot vulnerability alert status, and repository secret scanning posture."
            ),
            "docs_url": github_spec.docs_url,
            "required_scopes": list(github_spec.required_scopes),
            "setup_steps": [
                "Sign in as a GitHub organization owner so two-factor enforcement can be read from the organization endpoint.",
                "Create a fine-grained personal access token scoped to your organization with read-only permissions for Repository Administration, Repository Metadata, and Organization Administration (or a classic token with repo and admin:org read access).",
                "Enter your exact GitHub organization slug and paste the token below.",
                "Run Test connection to verify read-only organization and repository reachability before syncing.",
            ],
            "config_fields": [
                {
                    "name": "organization",
                    "label": "GitHub organization",
                    "placeholder": "acme-corp",
                    "required": True,
                    "help_text": "Exact GitHub organization slug from https://github.com/<organization>.",
                },
            ],
            "secret_fields": [
                {
                    "name": "token",
                    "label": "Personal access token",
                    "placeholder": "github_pat_...",
                    "help_text": "Write-only read-only GitHub token from an organization owner. Stored encrypted with pgcrypto.",
                },
            ],
            "check_modules": _check_modules_for_provider("github"),
        },
        "cloudflare": {
            "provider_id": "cloudflare",
            "name": cloudflare_spec.name,
            "category": "Edge Security & DNS",
            "auth_kind": cloudflare_spec.auth,
            "summary": (
                "Reads Cloudflare zone inventory, minimum TLS version settings, Always Use HTTPS enforcement, "
                "and managed WAF ruleset deployments."
            ),
            "docs_url": cloudflare_spec.docs_url,
            "required_scopes": list(cloudflare_spec.required_scopes),
            "setup_steps": [
                "Open the Cloudflare dashboard and navigate to My Profile > API Tokens, then choose Create Token.",
                "Create a custom read-only API token with Zone:Read, Zone Settings:Read, and Zone WAF:Read permissions.",
                "Scope the token to all zones in your account or to the specific production zones in audit scope.",
                "Paste the API token below and run Test connection to confirm zone discovery.",
            ],
            "config_fields": [],
            "secret_fields": [
                {
                    "name": "api_token",
                    "label": "API token",
                    "placeholder": "Paste Cloudflare read-only API token",
                    "help_text": "Write-only Cloudflare API token with Zone:Read, Zone Settings:Read, and Zone WAF:Read. Stored encrypted with pgcrypto.",
                },
            ],
            "check_modules": _check_modules_for_provider("cloudflare"),
        },
        "aws": {
            "provider_id": "aws",
            "name": aws_spec.name,
            "category": "Cloud Infrastructure",
            "auth_kind": aws_spec.auth,
            "summary": (
                "Reads AWS IAM root and console user MFA posture, S3 Block Public Access settings, "
                "CloudTrail multi-region audit logging status, and RDS storage encryption posture."
            ),
            "docs_url": aws_spec.docs_url,
            "required_scopes": list(aws_spec.required_scopes),
            "setup_steps": [
                "Open the AWS IAM console and create a dedicated read-only IAM user or role for Vestra.",
                "Attach an inline or managed policy granting only the listed read-only IAM, S3, CloudTrail, and RDS actions.",
                "Create an access key for the compliance identity and note the AWS region and Access Key ID.",
                "Enter the region, Access Key ID, and Secret Access Key below, then run Test connection.",
            ],
            "config_fields": [
                {
                    "name": "region",
                    "label": "AWS region",
                    "placeholder": "us-east-1",
                    "required": True,
                    "help_text": "Primary AWS region to evaluate for CloudTrail and RDS (for example us-east-1).",
                },
                {
                    "name": "access_key_id",
                    "label": "Access key ID",
                    "placeholder": "AKIAIOSFODNN7EXAMPLE",
                    "required": True,
                    "help_text": "IAM access key ID for the read-only compliance credential.",
                },
                {
                    "name": "account_id",
                    "label": "AWS account ID (optional)",
                    "placeholder": "123456789012",
                    "required": False,
                    "help_text": "Optional 12-digit AWS account identifier for display and cross-checking.",
                },
            ],
            "secret_fields": [
                {
                    "name": "secret_access_key",
                    "label": "Secret access key",
                    "placeholder": "Paste AWS IAM secret access key",
                    "help_text": "Write-only AWS secret access key stored encrypted with pgcrypto. Never returned after save.",
                },
            ],
            "check_modules": _check_modules_for_provider("aws"),
        },
        "okta": {
            "provider_id": "okta",
            "name": okta_spec.name,
            "category": "Identity & Access",
            "auth_kind": okta_spec.auth,
            "summary": (
                "Reads Okta active user inventory, MFA enrollment and sign-on policies, "
                "Super Admin role assignments, and inactive account posture."
            ),
            "docs_url": okta_spec.docs_url,
            "required_scopes": list(okta_spec.required_scopes),
            "setup_steps": [
                "Open the Okta Admin Console and navigate to Security > API > Tokens (or Applications for a scoped OAuth token).",
                "Create a read-only API token from a Read-Only Administrator account or an OAuth token with okta.users.read, okta.roles.read, okta.policies.read, and okta.factors.read.",
                "Enter your bare Okta organization domain (such as acme.okta.com) without https:// or paths.",
                "Paste the token below and run Test connection to verify read-only Okta API reachability.",
            ],
            "config_fields": [
                {
                    "name": "domain",
                    "label": "Okta domain",
                    "placeholder": "acme.okta.com",
                    "required": True,
                    "help_text": "Bare Okta organization hostname without https:// or trailing path.",
                },
            ],
            "secret_fields": [
                {
                    "name": "api_token",
                    "label": "API token",
                    "placeholder": "Paste Okta SSWS API token or Bearer token",
                    "help_text": "Write-only Okta API token stored encrypted with pgcrypto. Never returned after save.",
                },
            ],
            "check_modules": _check_modules_for_provider("okta"),
        },
        "gws": {
            "provider_id": "gws",
            "name": gws_spec.name,
            "category": "Identity & Productivity",
            "auth_kind": gws_spec.auth,
            "summary": (
                "Reads Google Workspace directory users to verify two-step verification enrollment "
                "and enforcement, plus Super Administrator least-privilege counts."
            ),
            "docs_url": gws_spec.docs_url,
            "required_scopes": list(gws_spec.required_scopes),
            "setup_steps": [
                "Enable the Admin SDK API in Google Cloud and authorize read-only Directory API scopes for your Workspace domain.",
                "Grant admin.directory.user.readonly and admin.directory.domain.readonly scopes to the OAuth credential.",
                "Enter your Google Workspace customer ID (or my_customer for the authenticated tenant).",
                "Paste the OAuth 2.0 bearer access token below and run Test connection.",
            ],
            "config_fields": [
                {
                    "name": "customer_id",
                    "label": "Customer ID",
                    "placeholder": "my_customer",
                    "required": True,
                    "help_text": "Google Workspace customer ID (for example C0123abcd or my_customer).",
                },
            ],
            "secret_fields": [
                {
                    "name": "access_token",
                    "label": "OAuth 2.0 access token",
                    "placeholder": "Paste Google Workspace read-only OAuth bearer token",
                    "help_text": "Write-only OAuth 2.0 bearer token stored encrypted with pgcrypto. Never returned after save.",
                },
            ],
            "check_modules": _check_modules_for_provider("gws"),
        },
        "jira": {
            "provider_id": "jira",
            "name": jira_spec.name,
            "category": "Change Management & Ticketing",
            "auth_kind": jira_spec.auth,
            "summary": (
                "Reads Jira Cloud change and release issues to verify assignment and approval tracking, "
                "and optionally creates remediation tickets when requested."
            ),
            "docs_url": jira_spec.docs_url,
            "required_scopes": list(jira_spec.required_scopes),
            "setup_steps": [
                "Open Atlassian Account Settings > Security > API tokens and create a scoped token for compliance integration.",
                "Identify your Jira Cloud HTTPS site URL, the service account email, and the change management project key.",
                "Enter the site URL, account email, project key, and API token below.",
                "Run Test connection to verify read access to the configured Jira project.",
            ],
            "config_fields": [
                {
                    "name": "site_url",
                    "label": "Jira site URL",
                    "placeholder": "https://acme.atlassian.net",
                    "required": True,
                    "help_text": "HTTPS base URL for your Jira Cloud workspace.",
                },
                {
                    "name": "email",
                    "label": "Atlassian account email",
                    "placeholder": "compliance-bot@acme.com",
                    "required": True,
                    "help_text": "Email address associated with the Jira API token.",
                },
                {
                    "name": "project_key",
                    "label": "Project key",
                    "placeholder": "CHG",
                    "required": True,
                    "help_text": "Jira project key containing change and release issues (for example CHG or SEC).",
                },
            ],
            "secret_fields": [
                {
                    "name": "api_token",
                    "label": "API token",
                    "placeholder": "Paste Atlassian Jira API token",
                    "help_text": "Write-only Jira API token stored encrypted with pgcrypto. Never returned after save.",
                },
            ],
            "check_modules": _check_modules_for_provider("jira"),
        },
        "slack": {
            "provider_id": "slack",
            "name": slack_spec.name,
            "category": "Collaboration & Alerting",
            "auth_kind": slack_spec.auth,
            "summary": (
                "Reads Slack workspace member two-factor authentication status and dispatches "
                "outbound compliance drift alerts to a configured channel."
            ),
            "docs_url": slack_spec.docs_url,
            "required_scopes": list(slack_spec.required_scopes),
            "setup_steps": [
                "Create a Slack app in your workspace and add Bot Token Scopes team:read and users:read (plus chat:write if sending alerts).",
                "Install the app into your workspace and copy the Bot User OAuth Token (xoxb-...).",
                "Copy the target Slack channel ID for compliance notifications (for example C0123456789).",
                "Enter the channel ID and bot token below, then run Test connection.",
            ],
            "config_fields": [
                {
                    "name": "channel_id",
                    "label": "Alert channel ID",
                    "placeholder": "C0123456789",
                    "required": True,
                    "help_text": "Slack channel ID used for outbound compliance drift notifications.",
                },
            ],
            "secret_fields": [
                {
                    "name": "bot_token",
                    "label": "Bot user OAuth token",
                    "placeholder": "xoxb-...",
                    "help_text": "Write-only Slack bot token stored encrypted with pgcrypto. Never returned after save.",
                },
            ],
            "check_modules": _check_modules_for_provider("slack"),
        },
    }


def _build_setup_schemas() -> Dict[str, Dict[str, Any]]:
    legacy = _build_legacy_setup_schemas()
    schemas: Dict[str, Dict[str, Any]] = {}
    for provider_id, provider in PROVIDERS.items():
        if provider.setup_schema is not None:
            schemas[provider_id] = _compose_setup_schema(provider_id, provider.spec, provider.setup_schema)
        elif provider_id in legacy:
            schemas[provider_id] = legacy[provider_id]
    return schemas


CONNECTOR_SETUP_SCHEMAS: Dict[str, Dict[str, Any]] = _build_setup_schemas()


def get_connector_setup_schema(provider_id: str) -> Optional[Dict[str, Any]]:
    """Return a deep copy of the setup schema for a live provider, with fresh check_modules."""
    provider = PROVIDERS.get(provider_id)
    if provider is not None and provider.setup_schema is not None:
        return _compose_setup_schema(provider_id, provider.spec, provider.setup_schema)
    schema = CONNECTOR_SETUP_SCHEMAS.get(provider_id)
    if schema is None:
        return None
    copied = copy.deepcopy(schema)
    copied["check_modules"] = _check_modules_for_provider(provider_id)
    return copied


def list_connector_setup_schemas() -> List[Dict[str, Any]]:
    """Return setup schemas for all live providers in registry order."""
    schemas: List[Dict[str, Any]] = []
    for provider_id in PROVIDERS:
        schema = get_connector_setup_schema(provider_id)
        if schema is not None:
            schemas.append(schema)
    return schemas


def redact_secret(text: str, secret_value: Optional[str] = None) -> str:
    """Scrub exact secret substrings and credential headers from diagnostic messages."""
    cleaned = str(text or "")
    if secret_value:
        variants = {secret_value, secret_value.strip(), urllib.parse.quote(secret_value, safe="")}
        # For paired secrets (`a:b` or `a\nb`), scrub each component individually too.
        stripped = secret_value.strip()
        parts: List[str] = []
        if "\n" in stripped or "\r" in stripped:
            parts.extend(line.strip() for line in stripped.splitlines() if line.strip())
        elif ":" in stripped:
            parts.extend(part.strip() for part in stripped.split(":", 1) if part.strip())
        for part in parts:
            if len(part) >= 4:
                variants.add(part)
                variants.add(urllib.parse.quote(part, safe=""))
        for variant in sorted((v for v in variants if v), key=len, reverse=True):
            cleaned = cleaned.replace(variant, "[redacted]")
    cleaned = _SIGV4_PATTERN.sub("[redacted]", cleaned)
    cleaned = _TOKEN_TOKEN_PATTERN.sub("Token token=[redacted]", cleaned)
    cleaned = _BEARER_PATTERN.sub("Bearer [redacted]", cleaned)
    cleaned = _SECRET_KV_PATTERN.sub(r"\1=[redacted]", cleaned)
    cleaned = _AUTH_HEADER_PATTERN.sub(r"\1[redacted]", cleaned)
    cleaned = " ".join(cleaned.splitlines()).strip()
    return cleaned[:400]


def _extract_http_status(exc: BaseException) -> Optional[int]:
    if isinstance(exc, IntegrationError) and exc.status is not None:
        return int(exc.status)
    cause = getattr(exc, "__cause__", None)
    if isinstance(cause, urllib.error.HTTPError):
        return int(cause.code)
    if isinstance(exc, urllib.error.HTTPError):
        return int(exc.code)
    return None


def _probe_github(client: Any) -> Dict[str, Any]:
    org_info = client.get_organization()
    repositories = client.list_repositories()
    org_login = org_info.get("login") if isinstance(org_info, dict) else None
    two_factor_readable = (
        isinstance(org_info, dict) and org_info.get("two_factor_requirement_enabled") is not None
    )
    return {
        "organization": str(org_login or getattr(client, "organization", "")),
        "repositories_found": len(repositories),
        "org_two_factor_readable": two_factor_readable,
    }


def _probe_cloudflare(client: Any) -> Dict[str, Any]:
    zones = client.list_zones()
    active_count = sum(1 for zone in zones if isinstance(zone, dict) and zone.get("status") == "active")
    return {
        "zones_found": len(zones),
        "active_zones": active_count,
    }


def _probe_entra(client: Any) -> Dict[str, Any]:
    token = client._token()
    probe_url = "%s/users?%s" % (
        client.GRAPH_ROOT,
        urllib.parse.urlencode({"$select": "id", "$top": "1"}),
    )
    request = urllib.request.Request(probe_url, method="GET")
    request.add_header("Authorization", "Bearer %s" % token)
    request.add_header("Accept", "application/json")
    payload = client._request_json(request, "Microsoft Graph connection probe")
    values = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(values, list):
        raise GraphError("Microsoft Graph connection probe did not return a user list")
    return {
        "tenant_id": str(getattr(client, "tenant_id", "")),
        "token_acquired": True,
        "directory_probe_ok": True,
        "sample_users_read": len(values),
    }


def _probe_aws(client: Any) -> Dict[str, Any]:
    identity = client.probe_identity()
    return {
        "account": str(identity.get("account") or getattr(client, "account_id", "") or ""),
        "arn": str(identity.get("arn") or ""),
        "user_id": str(identity.get("user_id") or ""),
        "region": str(identity.get("region") or getattr(client, "region", "")),
    }


def _probe_okta(client: Any) -> Dict[str, Any]:
    org = client.probe_org()
    return {
        "domain": str(getattr(client, "domain", "")),
        "org_id": str(org.get("id") or ""),
        "company_name": str(org.get("companyName") or ""),
        "status": str(org.get("status") or ""),
    }


def _probe_gws(client: Any) -> Dict[str, Any]:
    probe = client.probe_directory()
    return {
        "customer_id": str(probe.get("customer_id") or getattr(client, "customer_id", "")),
        "users_sampled": int(probe.get("users_sampled") or 0),
    }


def _probe_jira(client: Any) -> Dict[str, Any]:
    project = client.probe_project()
    return {
        "site_url": str(getattr(client, "site_url", "")),
        "project_key": str(project.get("key") or getattr(client, "project_key", "")),
        "project_name": str(project.get("name") or ""),
    }


def _probe_slack(client: Any) -> Dict[str, Any]:
    auth_info = client.probe_auth()
    return {
        "team": str(auth_info.get("team") or ""),
        "team_id": str(auth_info.get("team_id") or ""),
        "user": str(auth_info.get("user") or ""),
        "channel_id": str(getattr(client, "channel_id", "")),
    }


def test_provider_connection(
    provider_id: str,
    config: Optional[Dict[str, Any]],
    secret_value: Optional[str],
) -> Dict[str, Any]:
    """Perform a minimal, strictly read-only live probe for one connector.

    Never writes evidence snapshots or modifies compliance state. All provider,
    auth, and transport failures are returned as structured diagnostics with
    any secret substring redacted.
    """
    started = time.monotonic()
    checked_at = utc_now()

    def _latency_ms() -> int:
        return max(0, int((time.monotonic() - started) * 1000))

    provider = PROVIDERS.get(provider_id)
    if provider is None:
        return {
            "ok": False,
            "provider": str(provider_id),
            "checked_at": checked_at,
            "latency_ms": _latency_ms(),
            "message": "Unknown provider '%s'." % str(provider_id),
            "error": "Unknown provider '%s'." % str(provider_id),
            "details": {"error_kind": "unknown_provider"},
        }

    secret_text = str(secret_value) if secret_value is not None else ""
    if not secret_text.strip():
        msg = "%s secret credential is required to test the connection." % provider.spec.name
        return {
            "ok": False,
            "provider": provider_id,
            "checked_at": checked_at,
            "latency_ms": _latency_ms(),
            "message": msg,
            "error": msg,
            "details": {"error_kind": "provider_not_configured"},
        }

    settings: Dict[str, Any] = dict(config or {})
    settings["_secret_value"] = secret_text

    try:
        client = provider.build(settings)
        if provider.probe is not None:
            probe_out = provider.probe(client)
            if isinstance(probe_out, tuple) and len(probe_out) == 2:
                message = str(probe_out[0])
                details = dict(probe_out[1] or {})
            elif isinstance(probe_out, dict):
                details = dict(probe_out)
                message = str(details.pop("message", "Connected to %s." % provider.spec.name))
            else:
                raise IntegrationError(
                    "%s connection probe returned an unexpected payload" % provider.spec.name,
                    kind="malformed_response",
                )
        elif provider_id == "github":
            details = _probe_github(client)
            message = "Connected to GitHub organization '%s' (%d repositories readable)." % (
                details["organization"],
                details["repositories_found"],
            )
        elif provider_id == "cloudflare":
            details = _probe_cloudflare(client)
            message = "Connected to Cloudflare (%d zones readable, %d active)." % (
                details["zones_found"],
                details["active_zones"],
            )
        elif provider_id == "entra":
            details = _probe_entra(client)
            message = "Connected to Microsoft Entra ID and verified Microsoft Graph read access."
        elif provider_id == "aws":
            details = _probe_aws(client)
            message = "Connected to AWS account %s in %s via STS GetCallerIdentity." % (
                details["account"] or "unknown",
                details["region"] or "unknown",
            )
        elif provider_id == "okta":
            details = _probe_okta(client)
            message = "Connected to Okta organization '%s' (%s)." % (
                details["company_name"] or details["domain"],
                details["domain"],
            )
        elif provider_id == "gws":
            details = _probe_gws(client)
            message = "Connected to Google Workspace customer '%s' (%d directory user(s) sampled)." % (
                details["customer_id"],
                details["users_sampled"],
            )
        elif provider_id == "jira":
            details = _probe_jira(client)
            message = "Connected to Jira project '%s' (%s)." % (
                details["project_key"],
                details["project_name"] or details["site_url"],
            )
        elif provider_id == "slack":
            details = _probe_slack(client)
            message = "Connected to Slack workspace '%s' (channel %s)." % (
                details["team"] or details["team_id"] or "unknown",
                details["channel_id"] or "default",
            )
        else:
            raise ProviderNotConfiguredError("No connection probe is implemented for '%s'." % provider_id)
        return {
            "ok": True,
            "provider": provider_id,
            "checked_at": checked_at,
            "latency_ms": _latency_ms(),
            "message": message,
            "error": None,
            "details": details,
        }
    except Exception as exc:
        safe_error = redact_secret(str(exc) or type(exc).__name__, secret_text)
        http_status = _extract_http_status(exc)
        if isinstance(exc, ProviderNotConfiguredError):
            error_kind = "provider_not_configured"
        elif isinstance(exc, CredentialError):
            error_kind = "credential_error"
        elif isinstance(exc, IntegrationError):
            error_kind = exc.kind
        elif isinstance(exc, GraphError):
            error_kind = "credential_error" if http_status in (400, 401, 403) else "graph_error"
        else:
            error_kind = type(exc).__name__

        details: Dict[str, Any] = {"error_kind": error_kind}
        if http_status is not None:
            details["http_status"] = http_status
        return {
            "ok": False,
            "provider": provider_id,
            "checked_at": checked_at,
            "latency_ms": _latency_ms(),
            "message": "%s connection test failed: %s" % (provider.spec.name, safe_error),
            "error": safe_error,
            "details": details,
        }
