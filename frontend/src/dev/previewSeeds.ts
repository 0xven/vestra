/**
 * Sample payloads for the dev-only design preview.
 *
 * Everything here is invented sample data for visual review. It is never
 * audit evidence: every run is `trigger: "demo"` and the dashboard reports
 * `mode: "demo"`, the same markers the real API uses for demo runs.
 *
 * Counts are derived from the control list below rather than typed in, so
 * the dashboard's headline figures stay internally consistent.
 */

import type {
  ComplianceDashboard,
  DashboardControl,
  DemoCheckRunResponse,
  IntegrationFramework,
  RecentCheckRun,
  RecentEvidenceSnapshot,
} from "../lib/complianceApi";
import type { Framework, ReadinessHistory, ReadinessPoint } from "../lib/appApi";

const NOW = new Date();
const hoursAgo = (hours: number) => new Date(NOW.getTime() - hours * 3_600_000).toISOString();
const sha = (seed: string) => Array.from({ length: 64 }, (_, index) =>
  "0123456789abcdef"[(seed.charCodeAt(index % seed.length) + index * 7) % 16]).join("");

/** Policies seeded into `FakePolicyApi`, one or more per lifecycle state. */
export const PREVIEW_POLICIES: Array<{ title: string; status: string; owner?: string }> = [
  { title: "Information Security Policy", status: "published", owner: "venkatesh" },
  { title: "Access Control Policy", status: "published", owner: "alex-kennedy" },
  { title: "Acceptable Use Policy", status: "published", owner: "priya-raman" },
  { title: "Incident Response Plan", status: "needs_review", owner: "priya-raman" },
  { title: "Vendor Management Policy", status: "in_review", owner: "priya-raman" },
  { title: "Data Retention Policy", status: "approved", owner: "alex-kennedy" },
  { title: "Encryption Standard", status: "draft", owner: "priya-raman" },
  { title: "Business Continuity Plan", status: "draft", owner: "venkatesh" },
  { title: "Clean Desk Policy", status: "published", owner: "alex-kennedy" },
];

/** Seeded policies the preview archives after insert, so the archived view has content. */
export const PREVIEW_ARCHIVED_POLICIES = ["clean-desk-policy"];

type ControlSeed = {
  id: string; summary: string; module: string | null; kind: DashboardControl["status"];
  state: DashboardControl["state"]; hoursAgo?: number; result?: string; error?: string;
  futureDated?: boolean; newInV4?: boolean; family: string;
};

const CONTROL_SEEDS: ControlSeed[] = [
  { family: "1", id: "1.2.1", summary: "Configuration standards for network security controls are defined, implemented, and maintained", module: null, kind: "manual", state: "manual" },
  { family: "3", id: "3.2.1", summary: "Account data storage is kept to a minimum through retention and disposal policies", module: null, kind: "manual", state: "manual" },
  { family: "4", id: "4.2.1", summary: "Strong cryptography protects cardholder data during transmission over open, public networks", module: "cloudflare_tls_minimum", kind: "automatable", state: "check_failed", hoursAgo: 3, error: "Cloudflare API returned HTTP 403 for zone settings. Confirm the token has Zone:Read." },
  { family: "6", id: "6.2.1", summary: "Bespoke and custom software is developed securely", module: "github_branch_protection", kind: "hybrid", state: "pass", hoursAgo: 2, result: "12 of 12 default branches require reviews and status checks." },
  { family: "7", id: "7.2.4", summary: "User accounts and access privileges are reviewed at least once every six months", module: "entra_privileged_roles", kind: "hybrid", state: "fail", hoursAgo: 2, result: "3 privileged role assignments have no recorded review in the last six months.", newInV4: true },
  { family: "8", id: "8.2.6", summary: "Inactive user accounts are removed or disabled within 90 days of inactivity", module: "entra_stale_accounts", kind: "automatable", state: "stale", hoursAgo: 60, result: "2 accounts inactive for more than 90 days.", newInV4: true },
  { family: "8", id: "8.3.6", summary: "Passwords meet minimum complexity when used as the only authentication factor", module: "entra_password_policy", kind: "automatable", state: "not_monitored", futureDated: true, newInV4: true },
  { family: "8", id: "8.4.2", summary: "Multi-factor authentication is implemented for all access into the cardholder data environment", module: "entra_mfa_coverage", kind: "automatable", state: "pass", hoursAgo: 2, result: "All 48 active member accounts have a registered MFA method.", futureDated: true, newInV4: true },
  { family: "8", id: "8.4.3", summary: "Multi-factor authentication is implemented for all remote network access", module: "entra_conditional_access", kind: "automatable", state: "pass", hoursAgo: 2, result: "Conditional Access requires MFA for every external sign-in." },
  { family: "9", id: "9.1.1", summary: "Security policies and operational procedures for Requirement 9 are documented and in use", module: null, kind: "manual", state: "manual" },
  { family: "12", id: "12.1.1", summary: "An overall information security policy is established, published, maintained, and disseminated", module: null, kind: "manual", state: "manual" },
  { family: "12", id: "12.8.1", summary: "A list of all third-party service providers with which account data is shared is maintained", module: null, kind: "manual", state: "manual" },
];

const FAMILY_TITLES: Record<string, string> = {
  "1": "Install and maintain network security controls",
  "3": "Protect stored account data",
  "4": "Protect cardholder data with strong cryptography during transmission",
  "6": "Develop and maintain secure systems and software",
  "7": "Restrict access to system components by business need to know",
  "8": "Identify users and authenticate access to system components",
  "9": "Restrict physical access to cardholder data",
  "12": "Support information security with organizational policies and programs",
};

function toControl(seed: ControlSeed): DashboardControl {
  const monitored = seed.hoursAgo !== undefined;
  const status = seed.state === "check_failed" ? "check_failed" : seed.state === "fail" ? "fail" : "pass";
  return {
    control_id: seed.id,
    summary: seed.summary,
    status: seed.kind,
    check_module: seed.module,
    check_modules: seed.module ? [seed.module] : [],
    checks: [],
    monitors: [],
    notes: seed.module && !monitored ? "Declared check module, not yet registered." : "",
    state: seed.state,
    latest: monitored ? {
      state: seed.state,
      status,
      checked_at: hoursAgo(seed.hoursAgo!),
      summary: seed.result ?? "",
      error: seed.error ?? null,
      evidence_sha256: sha(seed.id),
    } : null,
    ...(seed.futureDated ? { future_dated: true } : {}),
    ...(seed.newInV4 ? { new_in_v4: true } : {}),
  };
}

function buildRuns(): RecentCheckRun[] {
  return [2, 26, 50].map((age, index) => ({
    id: 300 - index,
    run_key: `demo-${hoursAgo(age).slice(0, 13)}`,
    trigger: "demo" as const,
    started_at: hoursAgo(age),
    finished_at: hoursAgo(age - 0.02),
    status: index === 0 ? "completed_with_errors" as const : "completed" as const,
    checks_attempted: 6,
    checks_completed: index === 0 ? 5 : 6,
  }));
}

function buildSnapshots(controls: DashboardControl[]): RecentEvidenceSnapshot[] {
  let id = 900;
  return controls.filter(control => control.latest && control.check_module).map(control => ({
    id: id--,
    run_id: 300,
    is_demo: true,
    control_id: control.control_id,
    check_module: control.check_module!,
    status: control.latest!.status,
    checked_at: control.latest!.checked_at,
    evidence_sha256: control.latest!.evidence_sha256,
    error: control.latest!.error,
    summary: control.latest!.summary,
    expected_interval_hours: 24,
    stale_after_hours: 48,
    created_at: control.latest!.checked_at,
  }));
}

export function buildPreviewDashboard(): ComplianceDashboard {
  const controls = CONTROL_SEEDS.map(toControl);
  const count = (state: DashboardControl["state"]) => controls.filter(control => control.state === state).length;
  const automatedCapable = controls.filter(control => control.status !== "manual").length;
  const monitored = controls.filter(control => control.latest).length;
  const passing = count("pass");
  const alerts = controls.filter(control => ["fail", "check_failed", "stale"].includes(control.state));
  const families = Object.entries(FAMILY_TITLES).map(([number, title]) => {
    const members = controls.filter((_, index) => CONTROL_SEEDS[index]!.family === number);
    return {
      id: `req_${number}`, number, title, phase: "Build and maintain",
      controls: members,
      attention: members.filter(control => alerts.includes(control)).length,
    };
  });
  const snapshots = buildSnapshots(controls);

  return {
    generated_at: NOW.toISOString(),
    meta: {
      framework: "PCI DSS",
      framework_full_name: "Payment Card Industry Data Security Standard",
      version: "4.0.1",
      version_published: "2024-06-11",
      publisher: "PCI Security Standards Council, LLC",
      source_url: "https://www.pcisecuritystandards.org/standards/pci-dss/",
      retired_versions: [{ version: "4.0", retired_on: "2024-12-31" }],
      future_dated_requirements_effective_on: "2025-03-31",
      announcements: [{
        date: "2024-12-31",
        title: "PCI DSS v4.0 retired",
        detail: "v4.0.1 is the only active version.",
        url: "https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1",
      }],
    },
    metrics: {
      total_controls: controls.length,
      automated_capable: automatedCapable,
      monitored_controls: monitored,
      automated_coverage_percent: Math.round((automatedCapable / controls.length) * 100),
      monitor_health_percent: monitored ? Math.round((passing / monitored) * 100) : 0,
      manual_controls: count("manual"),
      attention_controls: alerts.length,
    },
    state_counts: {
      pass: passing,
      fail: count("fail"),
      check_failed: count("check_failed"),
      stale: count("stale"),
      not_monitored: count("not_monitored"),
      manual: count("manual"),
    },
    families,
    controls,
    alerts,
    evidence_count: snapshots.length * 3,
    recent_runs: buildRuns(),
    recent_snapshots: snapshots,
    mode: "demo",
  };
}

export function buildPreviewCheckRun(): DemoCheckRunResponse {
  const dashboard = buildPreviewDashboard();
  return {
    outcome: {
      run: { id: 301, run_key: `demo-${NOW.toISOString().slice(0, 16)}`, started_at: NOW.toISOString() },
      results: dashboard.recent_snapshots.map(snapshot => ({
        control_id: `PCI-${snapshot.control_id}`,
        check_module: snapshot.check_module,
        status: snapshot.status,
        checked_at: NOW.toISOString(),
        error: snapshot.error,
        summary: snapshot.summary,
      })),
      has_errors: dashboard.recent_snapshots.some(snapshot => snapshot.status === "check_failed"),
    },
    dashboard,
  };
}

/**
 * Sample readiness history for one framework: recorded days over the last 30,
 * with the gaps a real history has, ending today at the framework's current
 * figure so the chart and the readiness headline agree. Each day's percent is
 * derived from its ready-of-applicable counts the way the backend derives it.
 * Days are marked as recorded after demo runs or by the daily snapshot.
 */
export function buildPreviewReadinessHistory(frameworkId: string, framework: Framework | undefined): ReadinessHistory {
  const key = frameworkId.split("::")[0] ?? frameworkId;
  const total = framework?.control_applicable ?? 0;
  if (!framework || total === 0) return { framework_id: key, days: 30, history: [] };
  const recorded = [29, 27, 26, 23, 21, 20, 16, 14, 13, 9, 7, 6, 3, 1, 0];
  const start = Math.max(0, framework.control_ready - Math.max(2, Math.round(total * 0.2)));
  const history: ReadinessPoint[] = recorded.map((age, index) => {
    const progress = index / (recorded.length - 1);
    const passing = Math.min(framework.control_ready, start + Math.round((framework.control_ready - start) * progress));
    const day = new Date(Date.UTC(NOW.getUTCFullYear(), NOW.getUTCMonth(), NOW.getUTCDate() - age));
    return {
      date: day.toISOString().slice(0, 10),
      percent: Math.round((passing / total) * 100),
      passing,
      total,
      trigger: index % 3 === 1 ? "scheduled" : "demo_check_run",
    };
  });
  return { framework_id: key, days: 30, history };
}

/** Every live provider and badge state the directory can render, matching backend auth kinds. */
export const PREVIEW_INTEGRATIONS: IntegrationFramework = {
  providers: [
    { id: "entra", name: "Microsoft Entra ID", vendor: "Microsoft", docs_url: "https://learn.microsoft.com/graph",
      auth: "oauth2_client_credentials", api_root: "https://graph.microsoft.com",
      required_scopes: ["User.Read.All", "Policy.Read.All", "RoleManagement.Read.Directory", "DeviceManagementManagedDevices.Read.All"],
      capabilities: ["MFA coverage", "Conditional Access", "Privileged roles", "Stale accounts", "Password policy", "Intune device compliance"],
      required_config: ["tenant_id", "client_id"],
      check_modules: ["entra_mfa_coverage", "entra_conditional_access", "entra_privileged_roles", "entra_stale_accounts", "entra_password_policy", "intune_device_compliance"],
      registered_check_modules: ["entra_mfa_coverage", "entra_conditional_access", "entra_privileged_roles", "entra_stale_accounts", "entra_password_policy", "intune_device_compliance"],
      configured: true, state: "verified" },
    { id: "github", name: "GitHub", vendor: "GitHub, Inc.", docs_url: "https://docs.github.com/en/rest/branches/branch-protection",
      auth: "bearer_token", api_root: "https://api.github.com",
      required_scopes: ["repo:read", "administration:read", "metadata:read", "organization_administration:read"],
      capabilities: ["Branch protection", "Org 2FA", "Dependabot alerts", "Secret scanning"],
      required_config: ["organization"],
      check_modules: ["github_branch_protection", "github_org_two_factor", "github_dependabot_alerts", "github_secret_scanning"],
      registered_check_modules: ["github_branch_protection", "github_org_two_factor", "github_dependabot_alerts", "github_secret_scanning"],
      configured: true, state: "verified" },
    { id: "cloudflare", name: "Cloudflare", vendor: "Cloudflare, Inc.", docs_url: "https://developers.cloudflare.com/api",
      auth: "bearer_token", api_root: "https://api.cloudflare.com/client/v4",
      required_scopes: ["Zone:Read", "Zone Settings:Read", "Zone WAF:Read"],
      capabilities: ["TLS minimum version", "Always Use HTTPS", "Managed WAF rules"],
      required_config: [],
      check_modules: ["cloudflare_tls_minimum", "cloudflare_waf_managed_rules", "cloudflare_always_use_https"],
      registered_check_modules: ["cloudflare_tls_minimum", "cloudflare_waf_managed_rules", "cloudflare_always_use_https"],
      configured: true, state: "check_failed" },
    { id: "aws", name: "Amazon Web Services", vendor: "Amazon Web Services, Inc.", docs_url: "https://docs.aws.amazon.com/IAM/latest/APIReference/",
      auth: "aws_sigv4", api_root: "https://iam.amazonaws.com",
      required_scopes: ["iam:GetAccountSummary", "s3:GetAccountPublicAccessBlock", "cloudtrail:DescribeTrails", "rds:DescribeDBInstances"],
      capabilities: ["Root MFA", "S3 Public Access Block", "CloudTrail logging", "RDS encryption"],
      required_config: ["access_key_id", "region"],
      check_modules: ["aws_iam_mfa_root", "aws_s3_public_access", "aws_cloudtrail_enabled", "aws_rds_encryption"],
      registered_check_modules: ["aws_iam_mfa_root", "aws_s3_public_access", "aws_cloudtrail_enabled", "aws_rds_encryption"],
      configured: false, state: "registered" },
    { id: "okta", name: "Okta", vendor: "Okta, Inc.", docs_url: "https://developer.okta.com/docs/reference/",
      auth: "ssws_or_bearer", api_root: "https://{domain}/api/v1",
      required_scopes: ["okta.users.read", "okta.policies.read", "okta.roles.read"],
      capabilities: ["MFA enforcement", "Admin role hygiene", "Inactive users"],
      required_config: ["domain"],
      check_modules: ["okta_mfa_enforcement", "okta_admin_roles", "okta_inactive_users"],
      registered_check_modules: ["okta_mfa_enforcement", "okta_admin_roles", "okta_inactive_users"],
      configured: false, state: "registered" },
    { id: "gws", name: "Google Workspace", vendor: "Google", docs_url: "https://developers.google.com/admin-sdk/directory",
      auth: "oauth2_bearer", api_root: "https://admin.googleapis.com/admin/directory/v1",
      required_scopes: ["https://www.googleapis.com/auth/admin.directory.user.readonly"],
      capabilities: ["2-Step Verification", "Super Admin inventory"],
      required_config: ["customer_id"],
      check_modules: ["gws_two_step_verification", "gws_super_admins"],
      registered_check_modules: ["gws_two_step_verification", "gws_super_admins"],
      configured: false, state: "registered" },
    { id: "jira", name: "Jira", vendor: "Atlassian", docs_url: "https://developer.atlassian.com/cloud/jira/platform/rest/v3/",
      auth: "basic_token", api_root: "https://{domain}/rest/api/3",
      required_scopes: ["read:jira-work", "write:jira-work"],
      capabilities: ["Change tracking", "Remediation tickets"],
      required_config: ["domain", "email", "project_key"],
      check_modules: ["jira_change_tracking"],
      registered_check_modules: ["jira_change_tracking"],
      configured: false, state: "registered" },
    { id: "slack", name: "Slack", vendor: "Slack Technologies", docs_url: "https://api.slack.com/web",
      auth: "bearer_token", api_root: "https://slack.com/api",
      required_scopes: ["team:read", "users:read"],
      capabilities: ["Workspace security", "Alert webhooks"],
      required_config: [],
      check_modules: ["slack_workspace_security"],
      registered_check_modules: ["slack_workspace_security"],
      configured: false, state: "registered" },
    ...([
      ["gcp", "Google Cloud Platform", "Google", "https://cloud.google.com/docs", "oauth2_bearer", "https://storage.googleapis.com", ["project_id"], ["gcp_gcs_public_access", "gcp_audit_logging"]],
      ["azure", "Microsoft Azure", "Microsoft", "https://learn.microsoft.com/en-us/rest/api/azure/", "oauth2_client_credentials", "https://management.azure.com", ["tenant_id", "client_id", "subscription_id"], ["azure_storage_security", "azure_activity_log_alerts"]],
      ["digitalocean", "DigitalOcean", "DigitalOcean", "https://docs.digitalocean.com/reference/api/", "bearer_token", "https://api.digitalocean.com", [], ["digitalocean_firewalls", "digitalocean_database_security"]],
      ["vercel", "Vercel", "Vercel", "https://vercel.com/docs/rest-api", "bearer_token", "https://api.vercel.com", ["team_id"], ["vercel_team_sso_access", "vercel_project_deployment_protection"]],
      ["kubernetes", "Kubernetes", "Cloud Native Computing Foundation", "https://kubernetes.io/docs/reference/kubernetes-api/", "bearer_token", "https://{api_server_url}", ["api_server_url"], ["kubernetes_rbac_cluster_admins", "kubernetes_pod_security"]],
      ["auth0", "Auth0", "Okta", "https://auth0.com/docs/api/management/v2", "oauth2_client_credentials", "https://{domain}/api/v2", ["domain", "client_id"], ["auth0_mfa_policy", "auth0_attack_protection"]],
      ["jumpcloud", "JumpCloud", "JumpCloud", "https://docs.jumpcloud.com/api/1.0/index.html", "api_key_header", "https://console.jumpcloud.com/api", [], ["jumpcloud_user_mfa", "jumpcloud_device_encryption"]],
      ["onelogin", "OneLogin", "OneLogin", "https://developers.onelogin.com/api-docs/2/", "oauth2_client_credentials", "https://api.{region}.onelogin.com", ["region", "client_id"], ["onelogin_mfa_users", "onelogin_inactive_users"]],
      ["gitlab", "GitLab", "GitLab", "https://docs.gitlab.com/ee/api/rest/", "api_key_header", "https://gitlab.com/api/v4", ["base_url", "group_path"], ["gitlab_branch_protection", "gitlab_group_two_factor"]],
      ["bitbucket", "Bitbucket", "Atlassian", "https://developer.atlassian.com/cloud/bitbucket/rest/", "bearer_token", "https://api.bitbucket.org/2.0", ["workspace"], ["bitbucket_branch_restrictions", "bitbucket_workspace_access"]],
      ["circleci", "CircleCI", "CircleCI", "https://circleci.com/docs/api/v2/", "api_key_header", "https://circleci.com/api/v2", ["org_slug"], ["circleci_context_restrictions"]],
      ["fastly", "Fastly", "Fastly", "https://www.fastly.com/documentation/reference/api/", "api_key_header", "https://api.fastly.com", [], ["fastly_tls_configuration", "fastly_waf_and_logging"]],
      ["datadog", "Datadog", "Datadog", "https://docs.datadoghq.com/api/latest/", "api_key_header", "https://api.datadoghq.com", ["site"], ["datadog_security_monitoring", "datadog_log_indexes"]],
      ["sentry", "Sentry", "Sentry", "https://docs.sentry.io/api/", "bearer_token", "https://sentry.io/api/0", ["organization_slug"], ["sentry_org_security_controls"]],
      ["snyk", "Snyk", "Snyk", "https://apidocs.snyk.io/", "api_key_header", "https://api.snyk.io/rest", ["org_id"], ["snyk_critical_vulnerabilities", "snyk_project_coverage"]],
      ["crowdstrike", "CrowdStrike", "CrowdStrike", "https://falcon.crowdstrike.com/documentation", "oauth2_client_credentials", "https://api.crowdstrike.com", ["cloud_region", "client_id"], ["crowdstrike_sensor_coverage", "crowdstrike_open_detections"]],
      ["sentinelone", "SentinelOne", "SentinelOne", "https://usea1-partners.sentinelone.net/api-doc/overview", "api_key_header", "https://{console_url}/web/api/v2.1", ["console_url"], ["sentinelone_agent_health"]],
      ["wiz", "Wiz", "Wiz", "https://docs.wiz.io/", "oauth2_client_credentials", "https://{api_endpoint}", ["api_endpoint", "client_id"], ["wiz_critical_issues", "wiz_cloud_account_scanning"]],
      ["kandji", "Kandji", "Kandji", "https://api-docs.kandji.io/", "bearer_token", "https://{subdomain}.api.kandji.io", ["subdomain"], ["kandji_device_encryption", "kandji_os_compliance"]],
      ["jamf", "Jamf Pro", "Jamf", "https://developer.jamf.com/jamf-pro/", "oauth2_client_credentials", "https://{domain}", ["domain", "client_id"], ["jamf_filevault_encryption", "jamf_endpoint_compliance"]],
      ["bamboohr", "BambooHR", "BambooHR", "https://documentation.bamboohr.com/reference", "basic_token", "https://api.bamboohr.com/api/gateway.php/{company_domain}", ["company_domain"], ["bamboohr_workforce_offboarding"]],
      ["rippling", "Rippling", "Rippling", "https://developer.rippling.com/docs/rippling-api/", "bearer_token", "https://api.rippling.com", [], ["rippling_employee_lifecycle"]],
      ["linear", "Linear", "Linear", "https://developers.linear.app/docs/graphql/", "api_key_header", "https://api.linear.app/graphql", ["team_key"], ["linear_change_tracking"]],
      ["pagerduty", "PagerDuty", "PagerDuty", "https://developer.pagerduty.com/api-reference/", "api_key_header", "https://api.pagerduty.com", [], ["pagerduty_oncall_coverage", "pagerduty_incident_response"]],
      ["snowflake", "Snowflake", "Snowflake", "https://docs.snowflake.com/en/developer-guide/sql-api/index", "bearer_token", "https://{account_identifier}.snowflakecomputing.com", ["account_identifier", "warehouse", "role"], ["snowflake_mfa_and_network_policy", "snowflake_accountadmin_least_privilege"]],
      ["mongodb_atlas", "MongoDB Atlas", "MongoDB", "https://www.mongodb.com/docs/atlas/api/atlas-admin-api/", "oauth2_client_credentials", "https://cloud.mongodb.com/api/atlas/v2", ["group_id", "client_id"], ["mongodb_atlas_network_access", "mongodb_atlas_cluster_security"]],
      ["stripe", "Stripe", "Stripe", "https://docs.stripe.com/api", "bearer_token", "https://api.stripe.com", [], ["stripe_webhook_tls_security"]],
      ["mcp", "External MCP Server", "Model Context Protocol", "https://modelcontextprotocol.io/specification/2025-03-26", "bearer_token", "https://{server_url}", ["server_url"], ["mcp_server_governance", "mcp_tool_evidence_check"]],
    ] as const).map(([id, name, vendor, docs_url, auth, api_root, required_config, checks]) => ({
      id,
      name,
      vendor,
      docs_url,
      auth,
      api_root,
      required_scopes: ["read-only"],
      capabilities: [...checks],
      required_config: [...required_config],
      check_modules: [...checks],
      registered_check_modules: [...checks],
      configured: false,
      state: "registered" as const,
    })),
  ],
  registered_check_modules: [
    "auth0_attack_protection", "auth0_mfa_policy",
    "aws_cloudtrail_enabled", "aws_iam_mfa_root", "aws_rds_encryption", "aws_s3_public_access",
    "azure_activity_log_alerts", "azure_storage_security",
    "bamboohr_workforce_offboarding", "bitbucket_branch_restrictions", "bitbucket_workspace_access",
    "circleci_context_restrictions",
    "cloudflare_always_use_https", "cloudflare_tls_minimum", "cloudflare_waf_managed_rules",
    "crowdstrike_open_detections", "crowdstrike_sensor_coverage",
    "datadog_log_indexes", "datadog_security_monitoring",
    "digitalocean_database_security", "digitalocean_firewalls",
    "entra_conditional_access", "entra_mfa_coverage", "entra_password_policy",
    "entra_privileged_roles", "entra_stale_accounts",
    "fastly_tls_configuration", "fastly_waf_and_logging",
    "gcp_audit_logging", "gcp_gcs_public_access",
    "github_branch_protection", "github_dependabot_alerts", "github_org_two_factor", "github_secret_scanning",
    "gitlab_branch_protection", "gitlab_group_two_factor",
    "gws_super_admins", "gws_two_step_verification", "intune_device_compliance",
    "jamf_endpoint_compliance", "jamf_filevault_encryption", "jira_change_tracking",
    "jumpcloud_device_encryption", "jumpcloud_user_mfa",
    "kandji_device_encryption", "kandji_os_compliance",
    "kubernetes_pod_security", "kubernetes_rbac_cluster_admins",
    "linear_change_tracking", "mcp_server_governance", "mcp_tool_evidence_check",
    "mongodb_atlas_cluster_security", "mongodb_atlas_network_access",
    "okta_admin_roles", "okta_inactive_users", "okta_mfa_enforcement",
    "onelogin_inactive_users", "onelogin_mfa_users",
    "pagerduty_incident_response", "pagerduty_oncall_coverage",
    "rippling_employee_lifecycle", "sentinelone_agent_health", "sentry_org_security_controls",
    "slack_workspace_security", "snowflake_accountadmin_least_privilege", "snowflake_mfa_and_network_policy",
    "snyk_critical_vulnerabilities", "snyk_project_coverage", "stripe_webhook_tls_security",
    "vercel_project_deployment_protection", "vercel_team_sso_access",
    "wiz_cloud_account_scanning", "wiz_critical_issues",
  ],
  generated_at: NOW.toISOString(),
};

/** Admin-side writes replayed at startup so the org profile and audit log are populated. */
export const PREVIEW_ADMIN_WRITES: Array<{ method: string; url: string; body: unknown }> = [
  { method: "PATCH", url: "/api/v1/admin/org-settings", body: {
    company_name: "Harbor Lane Payments", legal_entity: "Harbor Lane Payments, Inc.", primary_domain: "harborlane.example",
    support_email: "security@harborlane.example", timezone: "America/New_York" } },
  { method: "POST", url: "/api/v1/admin/users", body: { name: "Maya Ortiz", email: "maya@harborlane.example", role: "owner", title: "IT Manager" } },
  { method: "POST", url: "/api/v1/admin/users", body: { name: "Sam Whitfield", email: "sam@harborlane.example", role: "employee", title: "Support Specialist" } },
  { method: "PATCH", url: "/api/v1/admin/users/sam-whitfield", body: { title: "Senior Support Specialist" } },
  { method: "PUT", url: "/api/v1/admin/connectors/entra", body: { config: { tenant_id: "00000000-0000-0000-0000-000000000000", client_id: "sample-client" } } },
];
