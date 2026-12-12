"""Provider registry.

One place that answers three questions for every integration: what is it, how
does a live client get built from configuration, and what deterministic client
stands in for it during a demo run.

A provider listed here is declared. A control is only monitored when a check
module for it is also registered in `src.runner.CHECK_REGISTRY`.
"""

import os
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from src.checks.graph import DemoGraphClient, GraphClient
from src.integrations.base import ProviderNotConfiguredError, ProviderSpec
from src.integrations.providers import (
    auth0,
    aws,
    azure,
    bamboohr,
    bitbucket,
    circleci,
    cloudflare,
    crowdstrike,
    datadog,
    digitalocean,
    fastly,
    gcp,
    github,
    gitlab,
    gws,
    jamf,
    jira,
    jumpcloud,
    kandji,
    kubernetes,
    linear,
    mcp,
    mongodb_atlas,
    okta,
    onelogin,
    pagerduty,
    rippling,
    sentinelone,
    sentry,
    slack,
    snowflake,
    snyk,
    stripe,
    vercel,
    wiz,
)

ENTRA_SPEC = ProviderSpec(
    id="entra",
    name="Microsoft Entra ID",
    vendor="Microsoft Corporation",
    docs_url="https://learn.microsoft.com/en-us/graph/api/overview",
    auth="oauth2_client_credentials",
    api_root="https://graph.microsoft.com/v1.0",
    required_scopes=[
        "Directory.Read.All", "Policy.Read.All", "AuditLog.Read.All", "UserAuthenticationMethod.Read.All",
        "DeviceManagementManagedDevices.Read.All",
    ],
    capabilities=[
        "user inventory", "MFA registration state", "directory role assignments",
        "conditional access policy review", "stale account detection",
        "managed device compliance state",
    ],
    required_env=["PCI_MVP_ENTRA_CLIENT_SECRET"],
    required_config=["tenant_id", "client_id"],
)


def _build_entra(settings: Dict[str, Any]) -> Any:
    tenant = str(settings.get("tenant_id", "") or "")
    client_id = str(settings.get("client_id", "") or "")
    if not tenant or not client_id:
        raise ProviderNotConfiguredError("Microsoft Entra ID needs tenant_id and client_id.")
    secret_value = settings.get("_secret_value")
    if secret_value:
        return GraphClient(tenant, client_id, client_secret_value=str(secret_value))
    return GraphClient(tenant, client_id, client_secret_env_var=str(settings.get("client_secret_env_var", "PCI_MVP_ENTRA_CLIENT_SECRET")))


def _build_github(settings: Dict[str, Any]) -> Any:
    organization = str(settings.get("organization", "") or "")
    if not organization:
        raise ProviderNotConfiguredError("GitHub needs an organization.")
    secret_value = settings.get("_secret_value")
    if secret_value:
        return github.GitHubClient(organization, token_value=str(secret_value))
    return github.GitHubClient(organization, str(settings.get("token_env_var", "NULLEXPERT_GITHUB_TOKEN")))


def _build_cloudflare(settings: Dict[str, Any]) -> Any:
    secret_value = settings.get("_secret_value")
    if secret_value:
        return cloudflare.CloudflareClient(token_value=str(secret_value))
    return cloudflare.CloudflareClient(str(settings.get("token_env_var", "NULLEXPERT_CLOUDFLARE_API_TOKEN")))


def _build_aws(settings: Dict[str, Any]) -> Any:
    return aws.build_aws_client(settings)


def _build_okta(settings: Dict[str, Any]) -> Any:
    return okta.build_okta_client(settings)


def _build_gws(settings: Dict[str, Any]) -> Any:
    return gws.build_gws_client(settings)


def _build_jira(settings: Dict[str, Any]) -> Any:
    return jira.build_jira_client(settings)


def _build_slack(settings: Dict[str, Any]) -> Any:
    return slack.build_slack_client(settings)


class _Provider(NamedTuple):
    spec: ProviderSpec
    # The dict passed to `build` is a provider settings sub-dict (e.g. the
    # `{"tenant_id": ..., "client_id": ...}` block) plus `_secret_value`, not
    # the whole app config, when called from the org-scoped path.
    build: Callable[[Dict[str, Any]], Any]
    demo: Callable[[], Any]
    # Optional self-contained plugin metadata & read-only probe hook.
    # New providers declare SETUP_SCHEMA and probe_connection(client) -> (message, details).
    setup_schema: Optional[Dict[str, Any]] = None
    probe: Optional[Callable[[Any], Tuple[str, Dict[str, Any]]]] = None


#  Every provider has a demo client. A demo run that silently fell back to a live
#  client for one provider was a real defect, so the registry has no hole to fall
#  through.
PROVIDERS: Dict[str, _Provider] = {
    "entra": _Provider(ENTRA_SPEC, _build_entra, DemoGraphClient),
    "github": _Provider(github.SPEC, _build_github, github.DemoGitHubClient),
    "cloudflare": _Provider(cloudflare.SPEC, _build_cloudflare, cloudflare.DemoCloudflareClient),
    "aws": _Provider(aws.SPEC, _build_aws, aws.DemoAwsClient),
    "okta": _Provider(okta.SPEC, _build_okta, okta.DemoOktaClient),
    "gws": _Provider(gws.SPEC, _build_gws, gws.DemoGoogleWorkspaceClient),
    "jira": _Provider(jira.SPEC, _build_jira, jira.DemoJiraClient),
    "slack": _Provider(slack.SPEC, _build_slack, slack.DemoSlackClient),
    "gcp": _Provider(gcp.SPEC, gcp.build_client, gcp.DemoClient, gcp.SETUP_SCHEMA, gcp.probe_connection),
    "azure": _Provider(azure.SPEC, azure.build_client, azure.DemoClient, azure.SETUP_SCHEMA, azure.probe_connection),
    "digitalocean": _Provider(digitalocean.SPEC, digitalocean.build_client, digitalocean.DemoClient, digitalocean.SETUP_SCHEMA, digitalocean.probe_connection),
    "vercel": _Provider(vercel.SPEC, vercel.build_client, vercel.DemoClient, vercel.SETUP_SCHEMA, vercel.probe_connection),
    "kubernetes": _Provider(kubernetes.SPEC, kubernetes.build_client, kubernetes.DemoClient, kubernetes.SETUP_SCHEMA, kubernetes.probe_connection),
    "auth0": _Provider(auth0.SPEC, auth0.build_client, auth0.DemoClient, auth0.SETUP_SCHEMA, auth0.probe_connection),
    "jumpcloud": _Provider(jumpcloud.SPEC, jumpcloud.build_client, jumpcloud.DemoClient, jumpcloud.SETUP_SCHEMA, jumpcloud.probe_connection),
    "onelogin": _Provider(onelogin.SPEC, onelogin.build_client, onelogin.DemoClient, onelogin.SETUP_SCHEMA, onelogin.probe_connection),
    "gitlab": _Provider(gitlab.SPEC, gitlab.build_client, gitlab.DemoClient, gitlab.SETUP_SCHEMA, gitlab.probe_connection),
    "bitbucket": _Provider(bitbucket.SPEC, bitbucket.build_client, bitbucket.DemoClient, bitbucket.SETUP_SCHEMA, bitbucket.probe_connection),
    "circleci": _Provider(circleci.SPEC, circleci.build_client, circleci.DemoClient, circleci.SETUP_SCHEMA, circleci.probe_connection),
    "fastly": _Provider(fastly.SPEC, fastly.build_client, fastly.DemoClient, fastly.SETUP_SCHEMA, fastly.probe_connection),
    "datadog": _Provider(datadog.SPEC, datadog.build_client, datadog.DemoClient, datadog.SETUP_SCHEMA, datadog.probe_connection),
    "sentry": _Provider(sentry.SPEC, sentry.build_client, sentry.DemoClient, sentry.SETUP_SCHEMA, sentry.probe_connection),
    "snyk": _Provider(snyk.SPEC, snyk.build_client, snyk.DemoClient, snyk.SETUP_SCHEMA, snyk.probe_connection),
    "crowdstrike": _Provider(crowdstrike.SPEC, crowdstrike.build_client, crowdstrike.DemoClient, crowdstrike.SETUP_SCHEMA, crowdstrike.probe_connection),
    "sentinelone": _Provider(sentinelone.SPEC, sentinelone.build_client, sentinelone.DemoClient, sentinelone.SETUP_SCHEMA, sentinelone.probe_connection),
    "wiz": _Provider(wiz.SPEC, wiz.build_client, wiz.DemoClient, wiz.SETUP_SCHEMA, wiz.probe_connection),
    "kandji": _Provider(kandji.SPEC, kandji.build_client, kandji.DemoClient, kandji.SETUP_SCHEMA, kandji.probe_connection),
    "jamf": _Provider(jamf.SPEC, jamf.build_client, jamf.DemoClient, jamf.SETUP_SCHEMA, jamf.probe_connection),
    "bamboohr": _Provider(bamboohr.SPEC, bamboohr.build_client, bamboohr.DemoClient, bamboohr.SETUP_SCHEMA, bamboohr.probe_connection),
    "rippling": _Provider(rippling.SPEC, rippling.build_client, rippling.DemoClient, rippling.SETUP_SCHEMA, rippling.probe_connection),
    "linear": _Provider(linear.SPEC, linear.build_client, linear.DemoClient, linear.SETUP_SCHEMA, linear.probe_connection),
    "pagerduty": _Provider(pagerduty.SPEC, pagerduty.build_client, pagerduty.DemoClient, pagerduty.SETUP_SCHEMA, pagerduty.probe_connection),
    "snowflake": _Provider(snowflake.SPEC, snowflake.build_client, snowflake.DemoClient, snowflake.SETUP_SCHEMA, snowflake.probe_connection),
    "mongodb_atlas": _Provider(mongodb_atlas.SPEC, mongodb_atlas.build_client, mongodb_atlas.DemoClient, mongodb_atlas.SETUP_SCHEMA, mongodb_atlas.probe_connection),
    "stripe": _Provider(stripe.SPEC, stripe.build_client, stripe.DemoClient, stripe.SETUP_SCHEMA, stripe.probe_connection),
    "mcp": _Provider(mcp.SPEC, mcp.build_client, mcp.DemoClient, mcp.SETUP_SCHEMA, mcp.probe_connection),
}

#  Which provider supplies the client for each registered check module.
CHECK_PROVIDERS: Dict[str, str] = {
    "entra_mfa_coverage": "entra",
    "entra_conditional_access": "entra",
    "entra_privileged_roles": "entra",
    "entra_stale_accounts": "entra",
    "entra_password_policy": "entra",
    "intune_device_compliance": "entra",
    "github_branch_protection": "github",
    "github_org_two_factor": "github",
    "github_dependabot_alerts": "github",
    "github_secret_scanning": "github",
    "cloudflare_tls_minimum": "cloudflare",
    "cloudflare_waf_managed_rules": "cloudflare",
    "cloudflare_always_use_https": "cloudflare",
    "aws_iam_mfa_root": "aws",
    "aws_s3_public_access": "aws",
    "aws_cloudtrail_enabled": "aws",
    "aws_rds_encryption": "aws",
    "okta_mfa_enforcement": "okta",
    "okta_admin_roles": "okta",
    "okta_inactive_users": "okta",
    "gws_two_step_verification": "gws",
    "gws_super_admins": "gws",
    "jira_change_tracking": "jira",
    "slack_workspace_security": "slack",
    "gcp_gcs_public_access": "gcp",
    "gcp_audit_logging": "gcp",
    "azure_storage_security": "azure",
    "azure_activity_log_alerts": "azure",
    "digitalocean_firewalls": "digitalocean",
    "digitalocean_database_security": "digitalocean",
    "vercel_team_sso_access": "vercel",
    "vercel_project_deployment_protection": "vercel",
    "kubernetes_rbac_cluster_admins": "kubernetes",
    "kubernetes_pod_security": "kubernetes",
    "auth0_mfa_policy": "auth0",
    "auth0_attack_protection": "auth0",
    "jumpcloud_user_mfa": "jumpcloud",
    "jumpcloud_device_encryption": "jumpcloud",
    "onelogin_mfa_users": "onelogin",
    "onelogin_inactive_users": "onelogin",
    "gitlab_branch_protection": "gitlab",
    "gitlab_group_two_factor": "gitlab",
    "bitbucket_branch_restrictions": "bitbucket",
    "bitbucket_workspace_access": "bitbucket",
    "circleci_context_restrictions": "circleci",
    "fastly_tls_configuration": "fastly",
    "fastly_waf_and_logging": "fastly",
    "datadog_security_monitoring": "datadog",
    "datadog_log_indexes": "datadog",
    "sentry_org_security_controls": "sentry",
    "snyk_critical_vulnerabilities": "snyk",
    "snyk_project_coverage": "snyk",
    "crowdstrike_sensor_coverage": "crowdstrike",
    "crowdstrike_open_detections": "crowdstrike",
    "sentinelone_agent_health": "sentinelone",
    "wiz_critical_issues": "wiz",
    "wiz_cloud_account_scanning": "wiz",
    "kandji_device_encryption": "kandji",
    "kandji_os_compliance": "kandji",
    "jamf_filevault_encryption": "jamf",
    "jamf_endpoint_compliance": "jamf",
    "bamboohr_workforce_offboarding": "bamboohr",
    "rippling_employee_lifecycle": "rippling",
    "linear_change_tracking": "linear",
    "pagerduty_oncall_coverage": "pagerduty",
    "pagerduty_incident_response": "pagerduty",
    "snowflake_mfa_and_network_policy": "snowflake",
    "snowflake_accountadmin_least_privilege": "snowflake",
    "mongodb_atlas_network_access": "mongodb_atlas",
    "mongodb_atlas_cluster_security": "mongodb_atlas",
    "stripe_webhook_tls_security": "stripe",
    "mcp_server_governance": "mcp",
    "mcp_tool_evidence_check": "mcp",
}


def provider_for_check(module: str) -> Optional[str]:
    return CHECK_PROVIDERS.get(module)


def declared_providers() -> List[Dict[str, Any]]:
    return [provider.spec.as_dict() for provider in PROVIDERS.values()]


def _attach_cache(client: Any, cache: Optional[Any]) -> Any:
    if cache is None:
        return client
    attach = getattr(client, "attach_cache", None)
    if callable(attach):
        attach(cache)
    else:
        try:
            setattr(client, "_inventory_cache", cache)
        except AttributeError:
            pass
    return client


def build_client(
    provider_id: str,
    config: Dict[str, Any],
    demo: bool = False,
    org_id: Optional[str] = None,
    store: Optional[Any] = None,
    passphrase: Optional[str] = None,
    cache: Optional[Any] = None,
) -> Any:
    provider = PROVIDERS.get(provider_id)
    if provider is None:
        raise ProviderNotConfiguredError("No provider is registered for '%s'." % provider_id)
    if demo:
        return _attach_cache(provider.demo(), cache)
    if org_id is not None and store is not None:
        from src.appstore import connectors as connectors_api
        settings = connectors_api.get_credentials_for_check(store, org_id, provider_id, passphrase or "")
        if settings is None:
            raise ProviderNotConfiguredError(
                "%s has no credentials configured for this organization." % provider.spec.name
            )
        if not settings.get("_secret_value"):
            raise ProviderNotConfiguredError(
                "%s has no credentials configured for this organization." % provider.spec.name
            )
        if cache is not None:
            settings = dict(settings)
            settings["_cache"] = cache
        return _attach_cache(provider.build(settings), cache)
    raw_settings = config.get(provider_id, {})
    if cache is not None:
        raw_settings = dict(raw_settings)
        raw_settings["_cache"] = cache
    return _attach_cache(provider.build(raw_settings), cache)


def provider_configured(
    provider_id: str,
    config: Dict[str, Any],
    org_id: Optional[str] = None,
    store: Optional[Any] = None,
    passphrase: Optional[str] = None,
) -> bool:
    """True when a live client for this provider has a credential to use.

    Building a live client never makes a network call, so this stays honest
    about what it actually checks: required config and a credential value
    are present, not that the vendor API is reachable or the credential is
    valid.
    """
    try:
        client = build_client(provider_id, config, demo=False, org_id=org_id, store=store, passphrase=passphrase)
    except ProviderNotConfiguredError:
        return False
    if org_id is not None and store is not None:
        return True  # build_client already proved a stored row with a secret set exists.
    secret_env_var = getattr(client, "client_secret_env_var", None)
    if secret_env_var is not None:
        return bool(os.environ.get(secret_env_var, "").strip())
    return True
