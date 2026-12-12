"""Load the catalog, execute registered checks, and preserve every result."""

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple, Union

from src.appstore import evidence, readiness_history
from src.appstore.store import Actor, AppStore
from src.catalog import control_modules, load_catalog, load_catalogs
from src.checks.base import CheckResult, utc_now
from src.checks import (
    auth0_attack_protection,
    auth0_mfa_policy,
    aws_cloudtrail_enabled,
    aws_iam_mfa_root,
    aws_rds_encryption,
    aws_s3_public_access,
    azure_activity_log_alerts,
    azure_storage_security,
    bamboohr_workforce_offboarding,
    bitbucket_branch_restrictions,
    bitbucket_workspace_access,
    circleci_context_restrictions,
    cloudflare_always_use_https,
    cloudflare_tls_minimum,
    cloudflare_waf_managed_rules,
    crowdstrike_open_detections,
    crowdstrike_sensor_coverage,
    datadog_log_indexes,
    datadog_security_monitoring,
    digitalocean_database_security,
    digitalocean_firewalls,
    entra_conditional_access,
    entra_mfa_coverage,
    entra_password_policy,
    entra_privileged_roles,
    entra_stale_accounts,
    fastly_tls_configuration,
    fastly_waf_and_logging,
    gcp_audit_logging,
    gcp_gcs_public_access,
    github_branch_protection,
    github_dependabot_alerts,
    github_org_two_factor,
    github_secret_scanning,
    gitlab_branch_protection,
    gitlab_group_two_factor,
    gws_super_admins,
    gws_two_step_verification,
    intune_device_compliance,
    jamf_endpoint_compliance,
    jamf_filevault_encryption,
    jira_change_tracking,
    jumpcloud_device_encryption,
    jumpcloud_user_mfa,
    kandji_device_encryption,
    kandji_os_compliance,
    kubernetes_pod_security,
    kubernetes_rbac_cluster_admins,
    linear_change_tracking,
    mcp_server_governance,
    mcp_tool_evidence_check,
    mongodb_atlas_cluster_security,
    mongodb_atlas_network_access,
    okta_admin_roles,
    okta_inactive_users,
    okta_mfa_enforcement,
    onelogin_inactive_users,
    onelogin_mfa_users,
    pagerduty_incident_response,
    pagerduty_oncall_coverage,
    rippling_employee_lifecycle,
    sentinelone_agent_health,
    sentry_org_security_controls,
    slack_workspace_security,
    snowflake_accountadmin_least_privilege,
    snowflake_mfa_and_network_policy,
    snyk_critical_vulnerabilities,
    snyk_project_coverage,
    stripe_webhook_tls_security,
    vercel_project_deployment_protection,
    vercel_team_sso_access,
    wiz_cloud_account_scanning,
    wiz_critical_issues,
)
from src.appstore.errors import PermissionError_
from src.config import is_production, load_config, resolve_connector_passphrase
from src.integrations.base import IntegrationError
from src.integrations.cache import ProviderInventoryCache
from src.integrations.registry import build_client, provider_for_check


CHECK_REGISTRY = {
    "entra_mfa_coverage": entra_mfa_coverage.run,
    "entra_conditional_access": entra_conditional_access.run,
    "entra_privileged_roles": entra_privileged_roles.run,
    "entra_stale_accounts": entra_stale_accounts.run,
    "entra_password_policy": entra_password_policy.run,
    "github_branch_protection": github_branch_protection.run,
    "cloudflare_tls_minimum": cloudflare_tls_minimum.run,
    "github_org_two_factor": github_org_two_factor.run,
    "github_dependabot_alerts": github_dependabot_alerts.run,
    "github_secret_scanning": github_secret_scanning.run,
    "cloudflare_waf_managed_rules": cloudflare_waf_managed_rules.run,
    "cloudflare_always_use_https": cloudflare_always_use_https.run,
    "intune_device_compliance": intune_device_compliance.run,
    "aws_iam_mfa_root": aws_iam_mfa_root.run,
    "aws_s3_public_access": aws_s3_public_access.run,
    "aws_cloudtrail_enabled": aws_cloudtrail_enabled.run,
    "aws_rds_encryption": aws_rds_encryption.run,
    "okta_mfa_enforcement": okta_mfa_enforcement.run,
    "okta_admin_roles": okta_admin_roles.run,
    "okta_inactive_users": okta_inactive_users.run,
    "gws_two_step_verification": gws_two_step_verification.run,
    "gws_super_admins": gws_super_admins.run,
    "jira_change_tracking": jira_change_tracking.run,
    "slack_workspace_security": slack_workspace_security.run,
    "gcp_gcs_public_access": gcp_gcs_public_access.run,
    "gcp_audit_logging": gcp_audit_logging.run,
    "azure_storage_security": azure_storage_security.run,
    "azure_activity_log_alerts": azure_activity_log_alerts.run,
    "digitalocean_firewalls": digitalocean_firewalls.run,
    "digitalocean_database_security": digitalocean_database_security.run,
    "vercel_team_sso_access": vercel_team_sso_access.run,
    "vercel_project_deployment_protection": vercel_project_deployment_protection.run,
    "kubernetes_rbac_cluster_admins": kubernetes_rbac_cluster_admins.run,
    "kubernetes_pod_security": kubernetes_pod_security.run,
    "auth0_mfa_policy": auth0_mfa_policy.run,
    "auth0_attack_protection": auth0_attack_protection.run,
    "jumpcloud_user_mfa": jumpcloud_user_mfa.run,
    "jumpcloud_device_encryption": jumpcloud_device_encryption.run,
    "onelogin_mfa_users": onelogin_mfa_users.run,
    "onelogin_inactive_users": onelogin_inactive_users.run,
    "gitlab_branch_protection": gitlab_branch_protection.run,
    "gitlab_group_two_factor": gitlab_group_two_factor.run,
    "bitbucket_branch_restrictions": bitbucket_branch_restrictions.run,
    "bitbucket_workspace_access": bitbucket_workspace_access.run,
    "circleci_context_restrictions": circleci_context_restrictions.run,
    "fastly_tls_configuration": fastly_tls_configuration.run,
    "fastly_waf_and_logging": fastly_waf_and_logging.run,
    "datadog_security_monitoring": datadog_security_monitoring.run,
    "datadog_log_indexes": datadog_log_indexes.run,
    "sentry_org_security_controls": sentry_org_security_controls.run,
    "snyk_critical_vulnerabilities": snyk_critical_vulnerabilities.run,
    "snyk_project_coverage": snyk_project_coverage.run,
    "crowdstrike_sensor_coverage": crowdstrike_sensor_coverage.run,
    "crowdstrike_open_detections": crowdstrike_open_detections.run,
    "sentinelone_agent_health": sentinelone_agent_health.run,
    "wiz_critical_issues": wiz_critical_issues.run,
    "wiz_cloud_account_scanning": wiz_cloud_account_scanning.run,
    "kandji_device_encryption": kandji_device_encryption.run,
    "kandji_os_compliance": kandji_os_compliance.run,
    "jamf_filevault_encryption": jamf_filevault_encryption.run,
    "jamf_endpoint_compliance": jamf_endpoint_compliance.run,
    "bamboohr_workforce_offboarding": bamboohr_workforce_offboarding.run,
    "rippling_employee_lifecycle": rippling_employee_lifecycle.run,
    "linear_change_tracking": linear_change_tracking.run,
    "pagerduty_oncall_coverage": pagerduty_oncall_coverage.run,
    "pagerduty_incident_response": pagerduty_incident_response.run,
    "snowflake_mfa_and_network_policy": snowflake_mfa_and_network_policy.run,
    "snowflake_accountadmin_least_privilege": snowflake_accountadmin_least_privilege.run,
    "mongodb_atlas_network_access": mongodb_atlas_network_access.run,
    "mongodb_atlas_cluster_security": mongodb_atlas_cluster_security.run,
    "stripe_webhook_tls_security": stripe_webhook_tls_security.run,
    "mcp_server_governance": mcp_server_governance.run,
    "mcp_tool_evidence_check": mcp_tool_evidence_check.run,
}


def registered_modules() -> List[str]:
    return sorted(CHECK_REGISTRY.keys())


class Target(NamedTuple):
    """One catalog control a check module's result is recorded against."""

    framework_id: str
    control_id: str


CatalogPairs = Union[Mapping[str, Dict[str, Any]], Iterable[Tuple[str, Dict[str, Any]]]]


def build_schedule(catalogs: CatalogPairs, registered: Optional[Iterable[str]] = None) -> Dict[str, List[Target]]:
    """Which controls each registered module's result is recorded against.

    Returns `{module: [Target(framework_id, control_id), ...]}` across every
    catalog, in catalog order. A module that no control maps to is absent: it is
    not run. A module that is only declared (not in `registered`, which defaults
    to `CHECK_REGISTRY`) is absent too.

    Evidence is keyed by control id alone, so a control id that appears under the
    same module in two catalogs is scheduled once (the first catalog wins) rather
    than recorded twice against one key. No shipped catalog reuses an id.
    """
    live = set(CHECK_REGISTRY if registered is None else registered)
    pairs = catalogs.items() if isinstance(catalogs, Mapping) else catalogs
    schedule: Dict[str, List[Target]] = {}
    for framework_id, catalog in pairs:
        for family in catalog["requirement_families"]:
            for control in family.get("controls", []):
                control_id = str(control["control_id"])
                for module in control_modules(control):
                    if module not in live:
                        continue
                    targets = schedule.setdefault(module, [])
                    if all(target.control_id != control_id for target in targets):
                        targets.append(Target(str(framework_id), control_id))
    return schedule


def _load_catalogs_for_run(catalog_paths: Optional[List[str]]) -> List[Tuple[str, Dict[str, Any]]]:
    """`(framework_id, catalog)` for the default catalogs or an explicit list of files.

    An explicit path is named by the framework id the catalog index gives that
    file, or by the file's stem when the index does not list it.
    """
    if catalog_paths is None:
        return list(load_catalogs().items())
    try:
        index = json.loads(Path("catalogs/index.json").read_text(encoding="utf-8"))
        ids = {str(Path(entry["path"])): str(entry["id"]) for entry in index["frameworks"]}
    except (OSError, ValueError, KeyError, TypeError):
        ids = {}
    return [(ids.get(str(Path(path)), Path(path).stem), load_catalog(path)) for path in catalog_paths]


def _results_for_module(module: str, targets: List[Target], client_for: Any) -> List[CheckResult]:
    """Runs `module` once and returns one result per target, each stamped with that target's control id.

    The module reports one verdict about the vendor; the copies differ only in
    `control_id`. A connector that cannot be built, a crash, and a module that
    breaks the check contract each still produce a visible `check_failed` result
    for every target, so no mapped control is silently skipped.
    """
    try:
        result = CHECK_REGISTRY[module](client_for(module))
        if result.check_module != module:
            # Evidence is looked up by (control, module). A result filed under
            # another name would never be found, and the control would read as
            # unmonitored with nothing to say why.
            raise RuntimeError("returned a result for check module '%s'" % result.check_module)
    except Exception as exc:
        configuration_problem = isinstance(exc, IntegrationError)
        result_evidence: Dict[str, Any] = {"exception_type": type(exc).__name__}
        if configuration_problem:
            result_evidence.update(exc.as_evidence())
        failed_at = utc_now()
        return [
            CheckResult(
                target.control_id,
                module,
                "check_failed",
                failed_at,
                dict(result_evidence),
                error=str(exc) or type(exc).__name__,
                summary=(
                    "%s could not run because its provider is not connected" % module
                    if configuration_problem
                    else "%s crashed before completing" % module
                ),
            )
            for target in targets
        ]
    return [replace(result, control_id=target.control_id) for target in targets]


def resolve_clients(
    config: Dict[str, Any],
    overrides: Optional[Dict[str, Any]] = None,
    demo: bool = False,
    org_id: Optional[str] = None,
    store: Optional[AppStore] = None,
    passphrase: Optional[str] = None,
    cache: Optional[ProviderInventoryCache] = None,
):
    """Returns a callable that lazily produces the client a check module needs.

    Clients are built once per provider per run. A provider that cannot be built
    raises the same error every time it is asked for, so one misconfiguration
    produces one clear piece of evidence per affected check rather than repeated
    connection attempts.
    """
    supplied = dict(overrides or {})
    built: Dict[str, Any] = {}
    failures: Dict[str, Exception] = {}

    def client_for(module: str) -> Any:
        provider_id = provider_for_check(module)
        if provider_id is None:
            raise IntegrationError(
                "Check module '%s' is not mapped to a provider" % module, kind="unmapped_check"
            )
        if provider_id in supplied:
            return supplied[provider_id]
        if provider_id in failures:
            raise failures[provider_id]
        if provider_id not in built:
            try:
                built[provider_id] = build_client(
                    provider_id,
                    config,
                    demo=demo,
                    org_id=org_id,
                    store=store,
                    passphrase=passphrase,
                    cache=cache,
                )
            except Exception as exc:
                failures[provider_id] = exc
                raise
        return built[provider_id]

    return client_for


def run_checks(
    config: Dict[str, Any],
    store: AppStore,
    org_id: str,
    catalog_paths: Optional[List[str]] = None,
    trigger: str = "manual",
    client_overrides: Optional[Dict[str, Any]] = None,
    demo: bool = False,
    providers: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """`demo` is one switch for the whole run.

    It used to be three parameters, one of which named a single provider, and a
    caller that set some but not all of them got a demo run that reached for real
    credentials. `client_overrides` remains for tests that inject a fake client.

    Every result is scoped to `org_id` in storage, and each org's evidence is
    stored, and later read back, only for that org.
    """
    if demo:
        # A demo run is always recorded as one, whatever the caller passed, so its
        # fictional results can never be stored as a manual or scheduled run and
        # counted as proof (the truth boundary in AGENTS.md).
        trigger = "demo"
    if (demo or trigger == "demo") and is_production(config):
        # Demo evidence is deterministic fiction; a production database must
        # never hold it, whichever entry point asked (HTTP, CLI, a script).
        raise PermissionError_("Demo check runs are disabled in production")
    # Each registered module runs once per run, whatever number of controls and
    # catalogs map to it, and its verdict is recorded against every one of them
    # (spec D3). `checks_attempted` and `checks_completed` count those snapshots.
    schedule = build_schedule(_load_catalogs_for_run(catalog_paths))
    if providers is not None:
        allowed = set(providers)
        schedule = {module: targets for module, targets in schedule.items() if provider_for_check(module) in allowed}
    attempted = sum(len(targets) for targets in schedule.values())

    passphrase = resolve_connector_passphrase(config)
    inventory_cache = ProviderInventoryCache()
    client_for = resolve_clients(
        config,
        client_overrides,
        demo=demo,
        org_id=org_id,
        store=store,
        passphrase=passphrase,
        cache=inventory_cache,
    )
    actor = Actor.system()

    run = evidence.start_run(store, actor, org_id, trigger, attempted)
    results: List[Dict[str, Any]] = []
    has_errors = False
    try:
        for module, targets in schedule.items():
            check_config = config.get("checks", {}).get(module, {})
            interval = int(check_config.get("interval_hours", 24))
            stale_after = int(check_config.get("stale_after_hours", interval * 2))
            for result in _results_for_module(module, targets, client_for):
                evidence.record_result(store, actor, org_id, run, result, interval, stale_after)
                results.append(result.as_dict())
                has_errors = has_errors or result.status == "check_failed"
    finally:
        evidence.finish_run(store, actor, org_id, run["id"], len(results), has_errors)
    _record_readiness(store, org_id, "demo_check_run" if demo or trigger == "demo" else "check_run")
    return {"run": run, "results": results, "has_errors": has_errors}


def _record_readiness(store: AppStore, org_id: str, trigger: str) -> None:
    """One readiness history row per framework, after the run's evidence is in.

    The run already happened and its evidence is stored, so a history write
    that fails must never turn a completed run into a failed one. It is logged
    to stderr (stdout carries the CLI's JSON) and the run carries on.
    """
    try:
        readiness_history.record(store, org_id, trigger, registered=registered_modules())
    except Exception as exc:
        print("[runner] readiness snapshot not recorded: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Vestra control checks")
    parser.add_argument("--config", help="Path to config.yaml")
    parser.add_argument("--catalogs", help="Comma-separated catalog paths (default: every shipped catalog)")
    parser.add_argument("--providers", help="Comma-separated provider IDs to scope this run to")
    parser.add_argument("--demo", action="store_true", help="Use deterministic local demo provider clients")
    parser.add_argument("--org", required=True, help="Org id to scope this run to")
    args = parser.parse_args()
    config = load_config(args.config)
    if args.demo and is_production(config):
        print("Demo check runs are disabled in production", file=sys.stderr)
        sys.exit(1)
    storage = config.get("storage", {})
    # Same non-superuser role the dashboard's runtime path uses (RUNBOOK.md's
    # storage section explains why: a superuser connection bypasses RLS).
    store = AppStore(str(storage["postgres_app_dsn"]))
    catalog_paths = args.catalogs.split(",") if args.catalogs else None
    providers_filter = [p.strip() for p in args.providers.split(",") if p.strip()] if args.providers else None
    outcome = run_checks(
        config,
        store,
        args.org,
        catalog_paths,
        trigger="demo" if args.demo else "manual",
        demo=args.demo,
        providers=providers_filter,
    )
    print(json.dumps(outcome, indent=2))
    if outcome["has_errors"]:
        sys.exit(2)


if __name__ == "__main__":
    main()
