/**
 * Operational metadata for all 36 live server-backed connectors registered in
 * src/integrations/registry.py and src/integrations/sdk.py.
 * Intune device compliance is read through Microsoft Entra ID via Microsoft
 * Graph and is never modeled as a separate connector.
 */

export type ConnectorCategory =
  | "Cloud"
  | "Identity"
  | "Code & CI"
  | "Edge & Observability"
  | "Security"
  | "Endpoint & HRIS"
  | "Workflow & Ops"
  | "Data & MCP";

export type SyncCadence = "Manual" | "Hourly" | "Every 6 hours" | "Daily";

export type ConnectorIconKey =
  | "aws"
  | "gcp"
  | "azure"
  | "digitalocean"
  | "vercel"
  | "kubernetes"
  | "entra"
  | "okta"
  | "gws"
  | "auth0"
  | "jumpcloud"
  | "onelogin"
  | "github"
  | "gitlab"
  | "bitbucket"
  | "circleci"
  | "cloudflare"
  | "fastly"
  | "datadog"
  | "sentry"
  | "snyk"
  | "crowdstrike"
  | "sentinelone"
  | "wiz"
  | "kandji"
  | "jamf"
  | "bamboohr"
  | "rippling"
  | "jira"
  | "linear"
  | "slack"
  | "pagerduty"
  | "snowflake"
  | "mongodb_atlas"
  | "stripe"
  | "mcp";

export const CONNECTOR_CATEGORIES: readonly ConnectorCategory[] = [
  "Cloud",
  "Identity",
  "Code & CI",
  "Edge & Observability",
  "Security",
  "Endpoint & HRIS",
  "Workflow & Ops",
  "Data & MCP",
] as const;

export const SYNC_CADENCES: readonly SyncCadence[] = [
  "Manual",
  "Hourly",
  "Every 6 hours",
  "Daily",
] as const;

export interface ConnectorWebhookSupport {
  supported: boolean;
  endpoint: string;
  signatureHeader: string;
  secretPrefix: string;
  note: string;
}

export interface ConnectorMeta {
  slug: string;
  providerId: ConnectorIconKey;
  name: string;
  category: ConnectorCategory;
  icon: ConnectorIconKey;
  authKind: string;
  authLabel: string;
  readOnlyScopes: readonly string[];
  probeSummary: string;
  probeSample: string;
  syncCadences: readonly SyncCadence[];
  webhookSupport: ConnectorWebhookSupport;
  outboundCapabilities: readonly string[];
  specialNote?: string;
}

const SHARED_WEBHOOK_SUPPORT: ConnectorWebhookSupport = {
  supported: true,
  endpoint: "POST /api/v1/webhooks/ingest/{webhook_id}",
  signatureHeader: "X-Vestra-Signature: sha256=<hex>",
  secretPrefix: "vst_whsec_",
  note: "Verifies constant-time HMAC-SHA256 signatures against a SHA-256 hashed secret and appends every delivery to webhook_deliveries.",
};

function makeProbeSample(provider: string, message: string, details: Record<string, unknown>): string {
  return JSON.stringify({ ok: true, provider, message, details }, null, 2);
}

export const CONNECTOR_META_LIST: readonly ConnectorMeta[] = [
  // Cloud (6)
  {
    slug: "aws",
    providerId: "aws",
    name: "AWS",
    category: "Cloud",
    icon: "aws",
    authKind: "aws_sigv4",
    authLabel: "AWS SigV4 read-only IAM",
    readOnlyScopes: [
      "sts:GetCallerIdentity",
      "iam:GetAccountSummary",
      "iam:ListUsers",
      "iam:ListMFADevices",
      "s3:ListAllMyBuckets",
      "s3:GetPublicAccessBlock",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "rds:DescribeDBInstances",
    ],
    probeSummary: "Calls STS GetCallerIdentity with stdlib SigV4 signing, refusing HTTP redirects.",
    probeSample: makeProbeSample(
      "aws",
      "Connected to AWS account 123456789012 in us-east-1 via STS GetCallerIdentity.",
      { account: "123456789012", arn: "arn:aws:iam::123456789012:user/vestra-readonly", region: "us-east-1" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "gcp",
    providerId: "gcp",
    name: "Google Cloud Platform",
    category: "Cloud",
    icon: "gcp",
    authKind: "oauth2_bearer",
    authLabel: "OAuth 2.0 read-only Bearer",
    readOnlyScopes: ["cloud-platform.read-only"],
    probeSummary: "Reads GET /v1/projects/{project_id} from Cloud Resource Manager over HTTPS.",
    probeSample: makeProbeSample(
      "gcp",
      "Connected to Google Cloud project 'acme-prod-01'.",
      { project_id: "acme-prod-01", lifecycle_state: "ACTIVE" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "azure",
    providerId: "azure",
    name: "Microsoft Azure",
    category: "Cloud",
    icon: "azure",
    authKind: "oauth2_client_credentials",
    authLabel: "OAuth 2.0 client credentials",
    readOnlyScopes: [
      "management.azure.com/.default",
      "Microsoft.Resources/subscriptions/read",
      "Microsoft.Storage/storageAccounts/read",
      "Microsoft.Insights/activityLogAlerts/read",
    ],
    probeSummary: "Acquires an ARM OAuth 2.0 token and reads GET /subscriptions/{subscription_id}.",
    probeSample: makeProbeSample(
      "azure",
      "Connected to Microsoft Azure subscription 'Acme Production'.",
      { subscription_id: "00000000-0000-0000-0000-000000000000", state: "Enabled" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "digitalocean",
    providerId: "digitalocean",
    name: "DigitalOcean",
    category: "Cloud",
    icon: "digitalocean",
    authKind: "bearer_token",
    authLabel: "Read-only personal access token",
    readOnlyScopes: ["account:read", "droplet:read", "firewall:read", "database:read"],
    probeSummary: "Reads GET /v2/account over HTTPS to verify token validity and read scope.",
    probeSample: makeProbeSample(
      "digitalocean",
      "Connected to DigitalOcean account (active).",
      { status: "active", droplet_limit: 25 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "vercel",
    providerId: "vercel",
    name: "Vercel",
    category: "Cloud",
    icon: "vercel",
    authKind: "bearer_token",
    authLabel: "Scoped Bearer token",
    readOnlyScopes: ["team:read", "members:read", "projects:read"],
    probeSummary: "Reads GET /v2/teams/{team_id} to verify team visibility and read-only scope.",
    probeSample: makeProbeSample(
      "vercel",
      "Connected to Vercel team 'acme-web'.",
      { team_id: "team_acme1234", slug: "acme-web" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "kubernetes",
    providerId: "kubernetes",
    name: "Kubernetes",
    category: "Cloud",
    icon: "kubernetes",
    authKind: "bearer_token",
    authLabel: "Read-only ServiceAccount Bearer token",
    readOnlyScopes: ["get /version", "list namespaces", "list clusterrolebindings", "list pods"],
    probeSummary: "Reads GET /version and GET /api/v1/namespaces?limit=1 on the SSRF-validated API server URL.",
    probeSample: makeProbeSample(
      "kubernetes",
      "Connected to Kubernetes API server v1.31.2.",
      { git_version: "v1.31.2", namespaces_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },

  // Identity (6)
  {
    slug: "microsoft-entra-id",
    providerId: "entra",
    name: "Microsoft Entra ID",
    category: "Identity",
    icon: "entra",
    authKind: "oauth2_client_credentials",
    authLabel: "OAuth 2.0 client credentials",
    readOnlyScopes: [
      "Directory.Read.All",
      "Policy.Read.All",
      "AuditLog.Read.All",
      "UserAuthenticationMethod.Read.All",
      "DeviceManagementManagedDevices.Read.All",
    ],
    probeSummary: "Acquires an OAuth 2.0 token and reads GET /v1.0/users?$select=id&$top=1 from Microsoft Graph.",
    probeSample: makeProbeSample(
      "entra",
      "Connected to Microsoft Entra ID and verified Microsoft Graph read access.",
      {
        tenant_id: "00000000-0000-0000-0000-000000000000",
        token_acquired: true,
        directory_probe_ok: true,
        sample_users_read: 1,
      },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
    specialNote: "Includes Microsoft Intune managed device compliance read through Microsoft Graph, not a separate connector.",
  },
  {
    slug: "okta",
    providerId: "okta",
    name: "Okta",
    category: "Identity",
    icon: "okta",
    authKind: "ssws_or_bearer",
    authLabel: "SSWS API token or OAuth Bearer",
    readOnlyScopes: ["okta.users.read", "okta.roles.read", "okta.policies.read", "okta.factors.read"],
    probeSummary: "Reads GET /api/v1/org on the validated bare Okta hostname over HTTPS with redirects refused.",
    probeSample: makeProbeSample(
      "okta",
      "Connected to Okta organization 'Acme Payments' (acme.okta.example).",
      { domain: "acme.okta.example", org_id: "00o1a2b3c4d5e6f7g8h9", company_name: "Acme Payments", status: "ACTIVE" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "google-workspace",
    providerId: "gws",
    name: "Google Workspace",
    category: "Identity",
    icon: "gws",
    authKind: "oauth2_bearer",
    authLabel: "OAuth 2.0 read-only Bearer",
    readOnlyScopes: ["admin.directory.user.readonly", "admin.directory.domain.readonly"],
    probeSummary: "Samples one directory user via GET /admin/directory/v1/users?maxResults=1 for the configured customer ID.",
    probeSample: makeProbeSample(
      "gws",
      "Connected to Google Workspace customer 'my_customer' (1 directory user(s) sampled).",
      { customer_id: "my_customer", users_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "auth0",
    providerId: "auth0",
    name: "Auth0",
    category: "Identity",
    icon: "auth0",
    authKind: "oauth2_client_credentials",
    authLabel: "OAuth 2.0 Management API client credentials",
    readOnlyScopes: [
      "read:tenant_settings",
      "read:guardian_factors",
      "read:guardian_enrollments",
      "read:attack_protection",
      "read:users",
    ],
    probeSummary: "Exchanges client credentials and reads GET /api/v2/tenants/settings on the validated Auth0 tenant.",
    probeSample: makeProbeSample(
      "auth0",
      "Connected to Auth0 tenant 'acme-auth.example'.",
      { domain: "acme-auth.example", friendly_name: "Acme Auth" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "jumpcloud",
    providerId: "jumpcloud",
    name: "JumpCloud",
    category: "Identity",
    icon: "jumpcloud",
    authKind: "api_key_header",
    authLabel: "Read-only API key (x-api-key)",
    readOnlyScopes: ["systemusers:read", "systems:read", "systeminsights:read"],
    probeSummary: "Reads GET /api/systemusers?limit=1 to verify read-only directory access.",
    probeSample: makeProbeSample(
      "jumpcloud",
      "Connected to JumpCloud directory (1 user sampled).",
      { users_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "onelogin",
    providerId: "onelogin",
    name: "OneLogin",
    category: "Identity",
    icon: "onelogin",
    authKind: "oauth2_client_credentials",
    authLabel: "OAuth 2.0 client credentials",
    readOnlyScopes: ["read:users", "read:mfa_devices"],
    probeSummary: "Acquires a regional OneLogin OAuth token and samples GET /api/2/users?limit=1.",
    probeSample: makeProbeSample(
      "onelogin",
      "Connected to OneLogin (us region, 1 user sampled).",
      { region: "us", users_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },

  // Code & CI (4)
  {
    slug: "github",
    providerId: "github",
    name: "GitHub",
    category: "Code & CI",
    icon: "github",
    authKind: "bearer_token",
    authLabel: "Fine-grained or classic PAT",
    readOnlyScopes: ["repo:read", "administration:read", "metadata:read", "organization_administration:read"],
    probeSummary: "Reads organization metadata and active repositories over HTTPS GET without modifying settings.",
    probeSample: makeProbeSample(
      "github",
      "Connected to GitHub organization 'acme-corp' (18 repositories readable).",
      { organization: "acme-corp", repositories_found: 18, org_two_factor_readable: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
    specialNote: "Organization two-factor enforcement requires a token issued by an organization owner; Vestra sends GET requests only.",
  },
  {
    slug: "gitlab",
    providerId: "gitlab",
    name: "GitLab",
    category: "Code & CI",
    icon: "gitlab",
    authKind: "api_key_header",
    authLabel: "Read-only token (PRIVATE-TOKEN)",
    readOnlyScopes: ["read:api", "read:repository"],
    probeSummary: "Reads GET /api/v4/groups/{group_path} on the validated GitLab base URL.",
    probeSample: makeProbeSample(
      "gitlab",
      "Connected to GitLab group 'acme-engineering'.",
      { group_path: "acme-engineering", require_two_factor_authentication: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "bitbucket",
    providerId: "bitbucket",
    name: "Bitbucket",
    category: "Code & CI",
    icon: "bitbucket",
    authKind: "bearer_token",
    authLabel: "Workspace read-only access token",
    readOnlyScopes: ["workspace:read", "repository:read", "repository_admin:read", "membership:read"],
    probeSummary: "Reads GET /2.0/workspaces/{workspace} to verify private workspace metadata access.",
    probeSample: makeProbeSample(
      "bitbucket",
      "Connected to Bitbucket workspace 'acme-eng'.",
      { workspace: "acme-eng", is_private: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "circleci",
    providerId: "circleci",
    name: "CircleCI",
    category: "Code & CI",
    icon: "circleci",
    authKind: "api_key_header",
    authLabel: "API token (Circle-Token)",
    readOnlyScopes: ["me:read", "context:read", "organization:read"],
    probeSummary: "Reads GET /api/v2/me to verify read-only access to organization contexts.",
    probeSample: makeProbeSample(
      "circleci",
      "Connected to CircleCI organization 'gh/acme-corp'.",
      { org_slug: "gh/acme-corp", login: "vestra-readonly" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },

  // Edge & Observability (4)
  {
    slug: "cloudflare",
    providerId: "cloudflare",
    name: "Cloudflare",
    category: "Edge & Observability",
    icon: "cloudflare",
    authKind: "bearer_token",
    authLabel: "Scoped API token",
    readOnlyScopes: ["Zone:Read", "Zone Settings:Read", "Zone WAF:Read"],
    probeSummary: "Lists readable zones and counts active zones before saving credentials to the vault.",
    probeSample: makeProbeSample(
      "cloudflare",
      "Connected to Cloudflare (6 zones readable, 6 active).",
      { zones_found: 6, active_zones: 6 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "fastly",
    providerId: "fastly",
    name: "Fastly",
    category: "Edge & Observability",
    icon: "fastly",
    authKind: "api_key_header",
    authLabel: "Read-only API key (Fastly-Key)",
    readOnlyScopes: ["global:read"],
    probeSummary: "Reads GET /current_customer over HTTPS to verify global read scope.",
    probeSample: makeProbeSample(
      "fastly",
      "Connected to Fastly customer 'Acme Edge'.",
      { customer_name: "Acme Edge", has_config_panel: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "datadog",
    providerId: "datadog",
    name: "Datadog",
    category: "Edge & Observability",
    icon: "datadog",
    authKind: "api_key_header",
    authLabel: "Paired API + Application keys",
    readOnlyScopes: ["security_monitoring_rules:read", "logs_indexes:read"],
    probeSummary: "Calls GET /api/v1/validate on the selected official Datadog regional site.",
    probeSample: makeProbeSample(
      "datadog",
      "Connected to Datadog site 'datadoghq.com'.",
      { site: "datadoghq.com", valid: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "sentry",
    providerId: "sentry",
    name: "Sentry",
    category: "Edge & Observability",
    icon: "sentry",
    authKind: "bearer_token",
    authLabel: "Organization auth token",
    readOnlyScopes: ["org:read", "project:read"],
    probeSummary: "Reads GET /api/0/organizations/{organization_slug}/ to inspect 2FA and scrubbing settings.",
    probeSample: makeProbeSample(
      "sentry",
      "Connected to Sentry organization 'acme-apps'.",
      { organization_slug: "acme-apps", require_2fa: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },

  // Security (4)
  {
    slug: "snyk",
    providerId: "snyk",
    name: "Snyk",
    category: "Security",
    icon: "snyk",
    authKind: "api_key_header",
    authLabel: "Snyk API token",
    readOnlyScopes: ["org.read", "org.project.read", "org.issue.read"],
    probeSummary: "Reads GET /rest/orgs/{org_id}?version=2024-10-15 on the configured Snyk region.",
    probeSample: makeProbeSample(
      "snyk",
      "Connected to Snyk organization 'acme-sec'.",
      { org_id: "00000000-0000-0000-0000-000000000001", region: "us" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "crowdstrike",
    providerId: "crowdstrike",
    name: "CrowdStrike",
    category: "Security",
    icon: "crowdstrike",
    authKind: "oauth2_client_credentials",
    authLabel: "Falcon OAuth 2.0 API client",
    readOnlyScopes: ["hosts:read", "alerts:read", "detections:read"],
    probeSummary: "Exchanges OAuth credentials and reads GET /devices/queries/devices/v1?limit=1 in the chosen Falcon region.",
    probeSample: makeProbeSample(
      "crowdstrike",
      "Connected to CrowdStrike Falcon (us-1).",
      { cloud_region: "us-1", hosts_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "sentinelone",
    providerId: "sentinelone",
    name: "SentinelOne",
    category: "Security",
    icon: "sentinelone",
    authKind: "api_key_header",
    authLabel: "Read-only ApiToken",
    readOnlyScopes: ["agents:read", "threats:read", "system:read"],
    probeSummary: "Reads GET /web/api/v2.1/system/info on the SSRF-validated management console URL.",
    probeSample: makeProbeSample(
      "sentinelone",
      "Connected to SentinelOne management console.",
      { latest_agent_version: "24.2.1", console_reachable: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "wiz",
    providerId: "wiz",
    name: "Wiz",
    category: "Security",
    icon: "wiz",
    authKind: "oauth2_client_credentials",
    authLabel: "OAuth 2.0 service account",
    readOnlyScopes: ["read:issues", "read:cloud_accounts"],
    probeSummary: "Acquires an OAuth token and runs a read-only GraphQL cloudAccounts(first: 1) query.",
    probeSample: makeProbeSample(
      "wiz",
      "Connected to Wiz GraphQL API (cloud accounts readable).",
      { cloud_accounts_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },

  // Endpoint & HRIS (4)
  {
    slug: "kandji",
    providerId: "kandji",
    name: "Kandji",
    category: "Endpoint & HRIS",
    icon: "kandji",
    authKind: "bearer_token",
    authLabel: "Read-only Bearer API token",
    readOnlyScopes: ["Device list", "Device details", "Device parameters"],
    probeSummary: "Reads GET /api/v1/devices?limit=1 on the validated Kandji tenant API subdomain.",
    probeSample: makeProbeSample(
      "kandji",
      "Connected to Kandji MDM (1 device sampled).",
      { subdomain: "acme", devices_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "jamf",
    providerId: "jamf",
    name: "Jamf Pro",
    category: "Endpoint & HRIS",
    icon: "jamf",
    authKind: "oauth2_client_credentials",
    authLabel: "OAuth 2.0 API Role client",
    readOnlyScopes: ["Read Computers", "Read Jamf Pro Server Objects"],
    probeSummary: "Exchanges OAuth credentials and reads GET /api/v1/jamf-pro-version on the validated Jamf host.",
    probeSample: makeProbeSample(
      "jamf",
      "Connected to Jamf Pro 11.9.0.",
      { domain: "acme.jamfcloud.example", version: "11.9.0" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "bamboohr",
    providerId: "bamboohr",
    name: "BambooHR",
    category: "Endpoint & HRIS",
    icon: "bamboohr",
    authKind: "basic_token",
    authLabel: "HTTPS Basic API key",
    readOnlyScopes: ["Employee Directory Read", "Custom Reports Read"],
    probeSummary: "Reads GET /v1/employees/directory for the validated BambooHR company domain.",
    probeSample: makeProbeSample(
      "bamboohr",
      "Connected to BambooHR directory for 'acme'.",
      { company_domain: "acme", directory_readable: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "rippling",
    providerId: "rippling",
    name: "Rippling",
    category: "Endpoint & HRIS",
    icon: "rippling",
    authKind: "bearer_token",
    authLabel: "Scoped read-only Bearer token",
    readOnlyScopes: ["companies:read", "employees:read"],
    probeSummary: "Reads GET /platform/api/companies/current to verify read-only workforce access.",
    probeSample: makeProbeSample(
      "rippling",
      "Connected to Rippling workspace 'Acme Corp'.",
      { company_name: "Acme Corp" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },

  // Workflow & Ops (4)
  {
    slug: "jira",
    providerId: "jira",
    name: "Jira",
    category: "Workflow & Ops",
    icon: "jira",
    authKind: "basic_token",
    authLabel: "Atlassian HTTPS Basic token",
    readOnlyScopes: ["read:jira-work", "read:jira-user"],
    probeSummary: "Reads GET /rest/api/3/project/{project_key} to verify read access to the configured change project.",
    probeSample: makeProbeSample(
      "jira",
      "Connected to Jira project 'CHG' (Production Changes).",
      { site_url: "acme.atlassian.net", project_key: "CHG", project_name: "Production Changes" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [
      "Jira remediation tickets: optionally dispatches issues via POST /rest/api/3/issue (write:jira-work) on user or MCP compliance_ops action, falling back to tracked internal Vestra tickets when unconfigured.",
    ],
  },
  {
    slug: "linear",
    providerId: "linear",
    name: "Linear",
    category: "Workflow & Ops",
    icon: "linear",
    authKind: "api_key_header",
    authLabel: "Personal or OAuth API key",
    readOnlyScopes: ["read"],
    probeSummary: "Runs a strictly read-only GraphQL viewer and organization query against Linear.",
    probeSample: makeProbeSample(
      "linear",
      "Connected to Linear organization 'Acme Engineering' (team ENG).",
      { team_key: "ENG", organization: "Acme Engineering" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "slack",
    providerId: "slack",
    name: "Slack",
    category: "Workflow & Ops",
    icon: "slack",
    authKind: "bearer_token",
    authLabel: "Bot User OAuth token",
    readOnlyScopes: ["team:read", "users:read"],
    probeSummary: "Calls auth.test to verify workspace identity and target alert channel configuration.",
    probeSample: makeProbeSample(
      "slack",
      "Connected to Slack workspace 'Acme Security' (channel C0123456789).",
      { team: "Acme Security", team_id: "T0123456789", user: "vestra-bot", channel_id: "C0123456789" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [
      "Slack drift alerts: optionally dispatches Block Kit compliance failure notifications via chat.postMessage (chat:write) to the configured channel.",
    ],
  },
  {
    slug: "pagerduty",
    providerId: "pagerduty",
    name: "PagerDuty",
    category: "Workflow & Ops",
    icon: "pagerduty",
    authKind: "api_key_header",
    authLabel: "Read-only REST API token",
    readOnlyScopes: ["abilities:read", "escalation_policies:read", "oncalls:read", "services:read", "incidents:read"],
    probeSummary: "Reads GET /abilities and GET /escalation_policies?limit=1 to verify on-call visibility.",
    probeSample: makeProbeSample(
      "pagerduty",
      "Connected to PagerDuty (escalation policies readable).",
      { policies_sampled: 1 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },

  // Data & MCP (4)
  {
    slug: "snowflake",
    providerId: "snowflake",
    name: "Snowflake",
    category: "Data & MCP",
    icon: "snowflake",
    authKind: "bearer_token",
    authLabel: "OAuth or Key-Pair JWT Bearer",
    readOnlyScopes: ["SQL_API:READ", "MONITOR USAGE", "SHOW USERS", "SHOW NETWORK POLICIES", "SHOW GRANTS"],
    probeSummary: "Executes a read-only SELECT CURRENT_ACCOUNT() check through the Snowflake SQL API.",
    probeSample: makeProbeSample(
      "snowflake",
      "Connected to Snowflake account 'acme-us-east'.",
      { account_identifier: "acme-us-east", warehouse: "SECURITY_RO_WH" },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "mongodb-atlas",
    providerId: "mongodb_atlas",
    name: "MongoDB Atlas",
    category: "Data & MCP",
    icon: "mongodb_atlas",
    authKind: "oauth2_client_credentials",
    authLabel: "Atlas OAuth 2.0 service account",
    readOnlyScopes: ["Project Read Only"],
    probeSummary: "Acquires an Atlas OAuth token and reads GET /api/atlas/v2/groups/{group_id}.",
    probeSample: makeProbeSample(
      "mongodb_atlas",
      "Connected to MongoDB Atlas project 'Production Data'.",
      { group_id: "507f1f77bcf86cd799439011", cluster_count: 3 },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "stripe",
    providerId: "stripe",
    name: "Stripe",
    category: "Data & MCP",
    icon: "stripe",
    authKind: "bearer_token",
    authLabel: "Restricted read-only API key",
    readOnlyScopes: ["rak_account_read", "rak_webhook_endpoint_read"],
    probeSummary: "Reads GET /v1/account with a restricted key scoped solely to account and webhook metadata.",
    probeSample: makeProbeSample(
      "stripe",
      "Connected to Stripe account 'acct_1AcmeExample'.",
      { account_id: "acct_1AcmeExample", webhooks_readable: true },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
  },
  {
    slug: "external-mcp-server",
    providerId: "mcp",
    name: "External MCP Server",
    category: "Data & MCP",
    icon: "mcp",
    authKind: "bearer_token",
    authLabel: "Streamable HTTP Bearer token",
    readOnlyScopes: ["mcp:initialize", "mcp:tools:list", "mcp:tools:call:read_only", "mcp:resources:list"],
    probeSummary: "Runs MCP initialize, notifications/initialized, and tools/list over SSRF-validated HTTPS with a strict read-only annotation guard.",
    probeSample: makeProbeSample(
      "mcp",
      "Connected to external MCP server 'acme-security-mcp' v1.4.0 (MCP 2025-03-26).",
      {
        server_name: "acme-security-mcp",
        protocol_version: "2025-03-26",
        tool_count: 4,
        read_only_tool_count: 3,
      },
    ),
    syncCadences: SYNC_CADENCES,
    webhookSupport: SHARED_WEBHOOK_SUPPORT,
    outboundCapabilities: [],
    specialNote: "Outbound federated MCP connector: enforces X-Vestra-Federation-Hop loop protection and refuses any tool marked destructive or non-read-only before tools/call.",
  },
] as const;

export const CONNECTOR_META: Readonly<Record<string, ConnectorMeta>> = Object.fromEntries(
  CONNECTOR_META_LIST.map((entry) => [entry.slug, entry]),
);

export function getConnectorMeta(slug: string): ConnectorMeta {
  const entry = CONNECTOR_META[slug];
  if (!entry) throw new Error(`unknown connector metadata: ${slug}`);
  return entry;
}

export interface ConnectorOperationCard {
  id: string;
  eyebrow: string;
  title: string;
  body: string;
  code: string;
}

export const CONNECTOR_OPERATIONS: readonly ConnectorOperationCard[] = [
  {
    id: "sync-schedules",
    eyebrow: "SCHEDULED COLLECTION",
    title: "Per-connector sync cadences",
    body: "Run checks on demand or configure Manual, Hourly, Every 6 hours, or Daily schedules per connector with failure alerting.",
    code: "cadence: manual | hourly | every_6h | daily",
  },
  {
    id: "hmac-webhooks",
    eyebrow: "INBOUND WEBHOOKS",
    title: "Constant-time HMAC-SHA256 verification",
    body: "Authenticate inbound change events with SHA-256 hashed secrets (vst_whsec_) and log every accepted or rejected delivery.",
    code: "X-Vestra-Signature: sha256=<hex>",
  },
  {
    id: "slack-alerts",
    eyebrow: "DRIFT NOTIFICATIONS",
    title: "Slack Block Kit failure alerts",
    body: "Send structured drift alerts to your security channel when a scheduled check fails or regresses from passing.",
    code: "POST /api/v1/integrations/alerts/test",
  },
  {
    id: "jira-tickets",
    eyebrow: "REMEDIATION DISPATCH",
    title: "Jira tickets with honest fallback",
    body: "Dispatch failing entities straight to Jira Cloud, or record a tracked internal Vestra ticket when Jira is not configured.",
    code: "POST /api/v1/integrations/tickets",
  },
] as const;
