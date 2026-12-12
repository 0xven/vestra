/**
 * In-memory stand-in for the Wave 1 MVP workflow endpoints:
 *   - Workspace onboarding checklist (/api/v1/onboarding*)
 *   - Unified continuous tests engine & background jobs (/api/v1/tests*, /api/v1/jobs*)
 *   - Connector SDK setup catalog, connection probe, and provider sync (/api/v1/connectors/*)
 *   - Audit PBC seeding and deterministic ZIP package export (/api/v1/audits/{id}/seed-requests|export)
 *   - Buyer Trust Center NDA, access requests, and expiring share tokens
 *
 * Kept strictly free of `vitest` imports so `dev/designPreview.ts` can load it
 * in the browser (KLR-079).
 */

import { readActingAs } from "./actingAs";
import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { currentRole, permissionsForRole } from "./fakeRoles";

export type FakeResponse = Response;

const ORG_ID = "org-1";
const NOW = "2026-10-29T10:00:00Z";

const DEFAULT_NDA_TITLE = "Confidentiality and Security Documentation Access Agreement";
const DEFAULT_NDA_BODY = [
  "By accepting this agreement, you and your organization agree that all security reports, policies, audit artifacts, and related compliance materials shared through this Trust Center constitute Confidential Information of the disclosing organization.",
  "1. Permitted Purpose. You may use the Confidential Information solely to evaluate the security, privacy, and compliance posture of the disclosing organization in connection with a current or prospective business relationship.",
  "2. Non-Disclosure. You will protect the Confidential Information with at least reasonable care and will not disclose, forward, publish, or redistribute it to any third party, except to employees or advisors bound by confidentiality obligations who have a need to know for the Permitted Purpose.",
  "3. No License and Return. All rights in the Confidential Information remain with the disclosing organization. Upon written request or termination of evaluation, you will delete or destroy downloaded copies.",
  "4. Term. These confidentiality obligations remain in effect for two (2) years from the date of acceptance.",
].join("\n\n");
const DEFAULT_NDA_SHA256 = "6e41c2390b1091f2a76f95f97d31e4444a38789502d2f997497e310c0e653b7f";

// Minimal valid empty ZIP archive (22-byte End of Central Directory record).
const MINIMAL_ZIP_BYTES = new Uint8Array([
  0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]);

interface FakeTestEntity {
  resource_key: string;
  resource_type: string;
  external_id: string;
  resource_label: string;
  status: "passing" | "failing" | "snoozed";
  reason: string;
  metadata: Record<string, unknown>;
}

interface FakeException {
  id: string;
  org_id: string;
  test_id: string;
  resource_key: string;
  resource_label: string;
  reason: string;
  created_by_user_id: string;
  created_by_name: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  revoked_by_user_id: string | null;
  revoked_by_name: string | null;
}

interface FakeSnapshot {
  id: number;
  run_id: number;
  control_id: string;
  check_module: string;
  status: "pass" | "fail" | "check_failed";
  checked_at: string;
  summary: string;
  error: string | null;
  evidence_sha256: string;
  stale_after_hours: number;
  run_trigger: "manual" | "scheduled" | "demo";
  is_demo: boolean;
}

interface FakeTestSeed {
  id: string;
  kind: "vendor_check" | "internal_monitor";
  title: string;
  description: string;
  category: string;
  provider: string;
  raw_status: "passing" | "failing" | "check_failed" | "stale" | "awaiting_first_run" | "no_data";
  is_demo_only: boolean;
  sample_based: boolean;
  controls: Array<{ framework: string; control_id: string }>;
  last_run_at: string | null;
  stale_after_hours: number | null;
  sla_hours: number;
  passing_count: number;
  total_count: number;
  remediation_steps: string[];
  entities: FakeTestEntity[];
  summary: string;
  latest_snapshot_id: number | null;
  recent_snapshots: FakeSnapshot[];
}

interface FakeJob {
  id: string;
  org_id: string;
  kind: string;
  payload: Record<string, unknown>;
  status: "queued" | "running" | "succeeded" | "failed" | "cancelled";
  result: Record<string, unknown> | null;
  error: string | null;
  created_by_user_id: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  run_at: string;
  attempts: number;
  max_attempts: number;
  locked_by: string | null;
  locked_until: string | null;
}

interface FakeConnectorRecord {
  provider_id: string;
  name: string;
  category: string;
  auth_kind: string;
  summary: string;
  docs_url: string;
  required_scopes: string[];
  setup_steps: string[];
  config_fields: Array<{ name: string; label: string; placeholder: string; required: boolean; help_text: string }>;
  secret_fields: Array<{ name: string; label: string; placeholder: string; help_text: string }>;
  check_modules: string[];
  configured: boolean;
  state: "declared_only" | "registered" | "configured" | "check_failed" | "verified";
  config: Record<string, string>;
  secret_set: boolean;
  secret_hint: string | null;
  last_tested_at: string | null;
  last_test_ok: boolean | null;
  last_test_error: string | null;
  last_sync_at: string | null;
  key_version: number;
  check_counts: { total: number; monitored: number; passing: number; failing: number; errored: number };
  last_real_check_at: string | null;
}

interface FakeNdaState {
  id: string | null;
  version: number;
  title: string;
  body: string;
  body_sha256: string;
  require_nda: boolean;
  updated_by_user_id: string | null;
  updated_at: string | null;
  is_default: boolean;
}

interface FakeShareToken {
  id: string;
  request_id: string;
  raw_token: string;
  allowed_document_ids: string[];
  expires_at: string;
  max_downloads: number;
  download_count: number;
  revoked_at: string | null;
  created_at: string;
}

interface FakeTrustAccessRequest {
  id: string;
  requester_name: string;
  requester_email: string;
  company: string;
  reason: string;
  requested_document_ids: string[];
  nda_version: number | null;
  nda_sha256: string | null;
  nda_accepted_at: string | null;
  status: "pending" | "approved" | "denied" | "revoked";
  decided_by_user_id: string | null;
  decided_by_name: string | null;
  decided_at: string | null;
  decision_note: string;
  created_at: string;
}

interface FakeAuditRequest {
  id: number;
  code: string;
  title: string;
  control_id: string;
  status: "open" | "submitted" | "accepted" | "rejected" | "not_required";
}

interface MvpState {
  onboardingDismissedAt: string | null;
  tests: FakeTestSeed[];
  exceptions: FakeException[];
  jobs: FakeJob[];
  connectors: FakeConnectorRecord[];
  nda: FakeNdaState;
  trustSlug: string;
  accessRequests: FakeTrustAccessRequest[];
  shareTokens: FakeShareToken[];
  seededAudits: Map<string, FakeAuditRequest[]>;
  nextExceptionId: number;
  nextJobId: number;
  nextRunId: number;
  nextSnapshotId: number;
  nextRequestId: number;
  nextTokenId: number;
}

const TRUST_DOCUMENTS: Record<string, {
  id: string;
  title: string;
  category: string;
  description: string;
  expires_at: string | null;
  files: Array<{ file_id: number; filename: string; content_type: string; size_bytes: number; sha256: string }>;
}> = {
  "doc-soc2-bridge": {
    id: "doc-soc2-bridge",
    title: "SOC 2 Type II Report",
    category: "Audit report",
    description: "Independent examination report covering Trust Services Criteria.",
    expires_at: "2027-06-30T00:00:00Z",
    files: [{
      file_id: 901,
      filename: "soc2-type2-report.pdf",
      content_type: "application/pdf",
      size_bytes: 245760,
      sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff",
    }],
  },
  "doc-pentest-2026": {
    id: "doc-pentest-2026",
    title: "Annual Penetration Test Summary",
    category: "Security assessment",
    description: "Executive summary and remediation verification from external testing.",
    expires_at: "2027-03-15T00:00:00Z",
    files: [{
      file_id: 902,
      filename: "pentest-executive-summary-2026.pdf",
      content_type: "application/pdf",
      size_bytes: 128400,
      sha256: "ffeeddccbbaa0099887766554433221109f8e7d6c5b4a39281706f5e4d3c2b1a",
    }],
  },
  "network-diagram": {
    id: "network-diagram",
    title: "Cardholder Data Network Architecture",
    category: "Architecture",
    description: "Segmented production network topology and firewall boundaries.",
    expires_at: "2027-01-31T00:00:00Z",
    files: [{
      file_id: 903,
      filename: "network-architecture-2026.pdf",
      content_type: "application/pdf",
      size_bytes: 94210,
      sha256: "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    }],
  },
};

function makeInitialState(): MvpState {
  const connectors: FakeConnectorRecord[] = [
    {
      provider_id: "entra",
      name: "Microsoft Entra ID",
      category: "Identity & Device Management",
      auth_kind: "oauth2_client_credentials",
      summary: "Reads Microsoft Entra ID users, MFA registration, Conditional Access policies, privileged roles, sign-in activity, and Microsoft Intune device compliance.",
      docs_url: "https://learn.microsoft.com/en-us/graph/api/overview",
      required_scopes: [
        "Directory.Read.All",
        "Policy.Read.All",
        "AuditLog.Read.All",
        "UserAuthenticationMethod.Read.All",
        "DeviceManagementManagedDevices.Read.All",
      ],
      setup_steps: [
        "Open the Microsoft Entra admin center and create a new App Registration under Identity > Applications.",
        "Copy the Directory (tenant) ID and Application (client) ID from the app overview page.",
        "Under API permissions, add Microsoft Graph Application permissions: Directory.Read.All, Policy.Read.All, AuditLog.Read.All, UserAuthenticationMethod.Read.All, and DeviceManagementManagedDevices.Read.All.",
        "Select Grant admin consent for your tenant so all five read-only Graph permissions are active.",
        "Under Certificates & secrets, create a client secret, paste the value below, and run Test connection.",
      ],
      config_fields: [
        {
          name: "tenant_id",
          label: "Directory (tenant) ID",
          placeholder: "00000000-0000-0000-0000-000000000000",
          required: true,
          help_text: "Microsoft Entra tenant UUID from App Registrations > Overview.",
        },
        {
          name: "client_id",
          label: "Application (client) ID",
          placeholder: "11111111-1111-1111-1111-111111111111",
          required: true,
          help_text: "Application client UUID assigned to the read-only Entra app registration.",
        },
      ],
      secret_fields: [
        {
          name: "client_secret",
          label: "Client secret",
          placeholder: "Paste Entra app registration client secret",
          help_text: "Write-only OAuth2 client secret stored encrypted with pgcrypto. Never returned after save.",
        },
      ],
      check_modules: [
        "entra_conditional_access",
        "entra_mfa_coverage",
        "entra_password_policy",
        "entra_privileged_roles",
        "entra_stale_accounts",
        "intune_device_compliance",
      ],
      configured: true,
      state: "verified",
      config: { tenant_id: "11111111-2222-3333-4444-555555555555", client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
      secret_set: true,
      secret_hint: "7c2e",
      last_tested_at: NOW,
      last_test_ok: true,
      last_test_error: null,
      last_sync_at: NOW,
      key_version: 1,
      check_counts: { total: 6, monitored: 4, passing: 3, failing: 1, errored: 0 },
      last_real_check_at: NOW,
    },
    {
      provider_id: "github",
      name: "GitHub",
      category: "Source Control & CI/CD",
      auth_kind: "bearer_token",
      summary: "Reads GitHub organization two-factor enforcement, default branch protection rules, and repository Dependabot vulnerability alert status.",
      docs_url: "https://docs.github.com/en/rest/branches/branch-protection",
      required_scopes: ["repo:read", "administration:read", "metadata:read", "organization_administration:read"],
      setup_steps: [
        "Sign in as a GitHub organization owner so two-factor enforcement can be read from the organization endpoint.",
        "Create a fine-grained personal access token scoped to your organization with read-only permissions for Repository Administration, Repository Metadata, and Organization Administration.",
        "Enter your exact GitHub organization slug and paste the token below.",
        "Run Test connection to verify read-only organization and repository reachability before syncing.",
      ],
      config_fields: [
        {
          name: "organization",
          label: "GitHub organization",
          placeholder: "acme-corp",
          required: true,
          help_text: "Exact GitHub organization slug from https://github.com/<organization>.",
        },
      ],
      secret_fields: [
        {
          name: "token",
          label: "Personal access token",
          placeholder: "github_pat_...",
          help_text: "Write-only read-only GitHub token from an organization owner. Stored encrypted with pgcrypto.",
        },
      ],
      check_modules: [
        "github_branch_protection",
        "github_dependabot_alerts",
        "github_org_two_factor",
        "github_secret_scanning",
      ],
      configured: true,
      state: "verified",
      config: { organization: "vestra-demo" },
      secret_set: true,
      secret_hint: "9f41",
      last_tested_at: NOW,
      last_test_ok: true,
      last_test_error: null,
      last_sync_at: NOW,
      key_version: 1,
      check_counts: { total: 4, monitored: 3, passing: 2, failing: 1, errored: 0 },
      last_real_check_at: NOW,
    },
    {
      provider_id: "cloudflare",
      name: "Cloudflare",
      category: "Edge Security & DNS",
      auth_kind: "bearer_token",
      summary: "Reads Cloudflare zone inventory, minimum TLS version settings, Always Use HTTPS enforcement, and managed WAF ruleset deployments.",
      docs_url: "https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/",
      required_scopes: ["Zone:Read", "Zone Settings:Read", "Zone WAF:Read"],
      setup_steps: [
        "Open the Cloudflare dashboard and navigate to My Profile > API Tokens, then choose Create Token.",
        "Create a custom read-only API token with Zone:Read, Zone Settings:Read, and Zone WAF:Read permissions.",
        "Scope the token to all zones in your account or to the specific production zones in audit scope.",
        "Paste the API token below and run Test connection to confirm zone discovery.",
      ],
      config_fields: [],
      secret_fields: [
        {
          name: "api_token",
          label: "API token",
          placeholder: "Paste Cloudflare read-only API token",
          help_text: "Write-only Cloudflare API token with Zone:Read, Zone Settings:Read, and Zone WAF:Read. Stored encrypted with pgcrypto.",
        },
      ],
      check_modules: [
        "cloudflare_always_use_https",
        "cloudflare_tls_minimum",
        "cloudflare_waf_managed_rules",
      ],
      configured: false,
      state: "registered",
      config: {},
      secret_set: false,
      secret_hint: null,
      last_tested_at: null,
      last_test_ok: null,
      last_test_error: null,
      last_sync_at: null,
      key_version: 1,
      check_counts: { total: 3, monitored: 0, passing: 0, failing: 0, errored: 0 },
      last_real_check_at: null,
    },
    {
      provider_id: "aws",
      name: "AWS",
      category: "Cloud Infrastructure",
      auth_kind: "aws_sigv4",
      summary: "Reads AWS IAM root and console user MFA posture, S3 Block Public Access settings, CloudTrail multi-region audit logging status, and RDS storage encryption posture.",
      docs_url: "https://docs.aws.amazon.com/IAM/latest/APIReference/welcome.html",
      required_scopes: [
        "iam:GetAccountSummary",
        "iam:ListUsers",
        "iam:ListMFADevices",
        "s3:ListAllMyBuckets",
        "s3:GetPublicAccessBlock",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "rds:DescribeDBInstances",
      ],
      setup_steps: [
        "Open the AWS IAM console and create a dedicated read-only IAM user or role for Vestra.",
        "Attach an inline or managed policy granting only the listed read-only IAM, S3, CloudTrail, and RDS actions.",
        "Create an access key for the compliance identity and note the AWS region and Access Key ID.",
        "Enter the region, Access Key ID, and Secret Access Key below, then run Test connection.",
      ],
      config_fields: [
        {
          name: "region",
          label: "AWS region",
          placeholder: "us-east-1",
          required: true,
          help_text: "Primary AWS region to evaluate for CloudTrail and RDS (for example us-east-1).",
        },
        {
          name: "access_key_id",
          label: "Access key ID",
          placeholder: "AKIAIOSFODNN7EXAMPLE",
          required: true,
          help_text: "IAM access key ID for the read-only compliance credential.",
        },
        {
          name: "account_id",
          label: "AWS account ID (optional)",
          placeholder: "123456789012",
          required: false,
          help_text: "Optional 12-digit AWS account identifier for display and cross-checking.",
        },
      ],
      secret_fields: [
        {
          name: "secret_access_key",
          label: "Secret access key",
          placeholder: "Paste AWS IAM secret access key",
          help_text: "Write-only AWS secret access key stored encrypted with pgcrypto. Never returned after save.",
        },
      ],
      check_modules: [
        "aws_cloudtrail_enabled",
        "aws_iam_mfa_root",
        "aws_rds_encryption",
        "aws_s3_public_access",
      ],
      configured: false,
      state: "registered",
      config: {},
      secret_set: false,
      secret_hint: null,
      last_tested_at: null,
      last_test_ok: null,
      last_test_error: null,
      last_sync_at: null,
      key_version: 1,
      check_counts: { total: 4, monitored: 0, passing: 0, failing: 0, errored: 0 },
      last_real_check_at: null,
    },
    {
      provider_id: "okta",
      name: "Okta",
      category: "Identity & Access",
      auth_kind: "ssws_or_bearer",
      summary: "Reads Okta active user inventory, MFA enrollment and sign-on policies, Super Admin role assignments, and inactive account posture.",
      docs_url: "https://developer.okta.com/docs/reference/",
      required_scopes: [
        "okta.users.read",
        "okta.roles.read",
        "okta.policies.read",
        "okta.factors.read",
      ],
      setup_steps: [
        "Open the Okta Admin Console and navigate to Security > API > Tokens (or Applications for a scoped OAuth token).",
        "Create a read-only API token from a Read-Only Administrator account or an OAuth token with okta.users.read, okta.roles.read, okta.policies.read, and okta.factors.read.",
        "Enter your bare Okta organization domain (such as acme.okta.com) without https:// or paths.",
        "Paste the token below and run Test connection to verify read-only Okta API reachability.",
      ],
      config_fields: [
        {
          name: "domain",
          label: "Okta domain",
          placeholder: "acme.okta.com",
          required: true,
          help_text: "Bare Okta organization hostname without https:// or trailing path.",
        },
      ],
      secret_fields: [
        {
          name: "api_token",
          label: "API token",
          placeholder: "Paste Okta SSWS API token or Bearer token",
          help_text: "Write-only Okta API token stored encrypted with pgcrypto. Never returned after save.",
        },
      ],
      check_modules: [
        "okta_admin_roles",
        "okta_inactive_users",
        "okta_mfa_enforcement",
      ],
      configured: false,
      state: "registered",
      config: {},
      secret_set: false,
      secret_hint: null,
      last_tested_at: null,
      last_test_ok: null,
      last_test_error: null,
      last_sync_at: null,
      key_version: 1,
      check_counts: { total: 3, monitored: 0, passing: 0, failing: 0, errored: 0 },
      last_real_check_at: null,
    },
    {
      provider_id: "gws",
      name: "Google Workspace",
      category: "Identity & Productivity",
      auth_kind: "oauth2_bearer",
      summary: "Reads Google Workspace directory users to verify two-step verification enrollment and enforcement, plus Super Administrator least-privilege counts.",
      docs_url: "https://developers.google.com/admin-sdk/directory/reference/rest/v1/users/list",
      required_scopes: [
        "https://www.googleapis.com/auth/admin.directory.user.readonly",
        "https://www.googleapis.com/auth/admin.directory.domain.readonly",
      ],
      setup_steps: [
        "Enable the Admin SDK API in Google Cloud and authorize read-only Directory API scopes for your Workspace domain.",
        "Grant admin.directory.user.readonly and admin.directory.domain.readonly scopes to the OAuth credential.",
        "Enter your Google Workspace customer ID (or my_customer for the authenticated tenant).",
        "Paste the OAuth 2.0 bearer access token below and run Test connection.",
      ],
      config_fields: [
        {
          name: "customer_id",
          label: "Customer ID",
          placeholder: "my_customer",
          required: true,
          help_text: "Google Workspace customer ID (for example C0123abcd or my_customer).",
        },
      ],
      secret_fields: [
        {
          name: "access_token",
          label: "OAuth 2.0 access token",
          placeholder: "Paste Google Workspace read-only OAuth bearer token",
          help_text: "Write-only OAuth 2.0 bearer token stored encrypted with pgcrypto. Never returned after save.",
        },
      ],
      check_modules: [
        "gws_super_admins",
        "gws_two_step_verification",
      ],
      configured: false,
      state: "registered",
      config: {},
      secret_set: false,
      secret_hint: null,
      last_tested_at: null,
      last_test_ok: null,
      last_test_error: null,
      last_sync_at: null,
      key_version: 1,
      check_counts: { total: 2, monitored: 0, passing: 0, failing: 0, errored: 0 },
      last_real_check_at: null,
    },
    {
      provider_id: "jira",
      name: "Jira",
      category: "Change Management & Ticketing",
      auth_kind: "basic_token",
      summary: "Reads Jira Cloud change and release issues to verify assignment and approval tracking, and optionally creates remediation tickets when requested.",
      docs_url: "https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/",
      required_scopes: ["read:jira-work", "read:jira-user"],
      setup_steps: [
        "Open Atlassian Account Settings > Security > API tokens and create a scoped token for compliance integration.",
        "Identify your Jira Cloud HTTPS site URL, the service account email, and the change management project key.",
        "Enter the site URL, account email, project key, and API token below.",
        "Run Test connection to verify read access to the configured Jira project.",
      ],
      config_fields: [
        {
          name: "site_url",
          label: "Jira site URL",
          placeholder: "https://acme.atlassian.net",
          required: true,
          help_text: "HTTPS base URL for your Jira Cloud workspace.",
        },
        {
          name: "email",
          label: "Atlassian account email",
          placeholder: "compliance-bot@acme.com",
          required: true,
          help_text: "Email address associated with the Jira API token.",
        },
        {
          name: "project_key",
          label: "Project key",
          placeholder: "CHG",
          required: true,
          help_text: "Jira project key containing change and release issues (for example CHG or SEC).",
        },
      ],
      secret_fields: [
        {
          name: "api_token",
          label: "API token",
          placeholder: "Paste Atlassian Jira API token",
          help_text: "Write-only Jira API token stored encrypted with pgcrypto. Never returned after save.",
        },
      ],
      check_modules: [
        "jira_change_tracking",
      ],
      configured: false,
      state: "registered",
      config: {},
      secret_set: false,
      secret_hint: null,
      last_tested_at: null,
      last_test_ok: null,
      last_test_error: null,
      last_sync_at: null,
      key_version: 1,
      check_counts: { total: 1, monitored: 0, passing: 0, failing: 0, errored: 0 },
      last_real_check_at: null,
    },
    {
      provider_id: "slack",
      name: "Slack",
      category: "Collaboration & Alerting",
      auth_kind: "bearer_token",
      summary: "Reads Slack workspace member two-factor authentication status and dispatches outbound compliance drift alerts to a configured channel.",
      docs_url: "https://api.slack.com/web",
      required_scopes: ["team:read", "users:read"],
      setup_steps: [
        "Create a Slack app in your workspace and add Bot Token Scopes team:read and users:read (plus chat:write if sending alerts).",
        "Install the app into your workspace and copy the Bot User OAuth Token (xoxb-...).",
        "Copy the target Slack channel ID for compliance notifications (for example C0123456789).",
        "Enter the channel ID and bot token below, then run Test connection.",
      ],
      config_fields: [
        {
          name: "channel_id",
          label: "Alert channel ID",
          placeholder: "C0123456789",
          required: true,
          help_text: "Slack channel ID used for outbound compliance drift notifications.",
        },
      ],
      secret_fields: [
        {
          name: "bot_token",
          label: "Bot user OAuth token",
          placeholder: "xoxb-...",
          help_text: "Write-only Slack bot token stored encrypted with pgcrypto. Never returned after save.",
        },
      ],
      check_modules: [
        "slack_workspace_security",
      ],
      configured: false,
      state: "registered",
      config: {},
      secret_set: false,
      secret_hint: null,
      last_tested_at: null,
      last_test_ok: null,
      last_test_error: null,
      last_sync_at: null,
      key_version: 1,
      check_counts: { total: 1, monitored: 0, passing: 0, failing: 0, errored: 0 },
      last_real_check_at: null,
    },
    ...((): FakeConnectorRecord[] => {
      const specs: Array<{
        id: string;
        name: string;
        category: string;
        auth_kind: string;
        summary: string;
        docs_url: string;
        scopes: string[];
        config_fields: FakeConnectorRecord["config_fields"];
        secret_field: { name: string; label: string; placeholder: string; help_text: string };
        checks: string[];
      }> = [
        { id: "gcp", name: "Google Cloud Platform", category: "Cloud Infrastructure", auth_kind: "oauth2_bearer", summary: "Reads GCP Cloud Storage public access prevention and Cloud Audit Logs coverage.", docs_url: "https://cloud.google.com/docs/authentication", scopes: ["storage.buckets.list", "logging.sinks.list"], config_fields: [{ name: "project_id", label: "GCP Project ID", placeholder: "acme-prod-1234", required: true, help_text: "Target Google Cloud project identifier." }], secret_field: { name: "access_token", label: "OAuth 2.0 access token", placeholder: "ya29...", help_text: "Read-only GCP bearer token stored encrypted server-side." }, checks: ["gcp_gcs_public_access", "gcp_audit_logging"] },
        { id: "azure", name: "Microsoft Azure", category: "Cloud Infrastructure", auth_kind: "oauth2_client_credentials", summary: "Reads Azure Storage TLS/HTTPS security and Activity Log alert rules.", docs_url: "https://learn.microsoft.com/en-us/rest/api/azure/", scopes: ["Reader"], config_fields: [{ name: "tenant_id", label: "Tenant ID", placeholder: "00000000-0000-0000-0000-000000000000", required: true, help_text: "Microsoft Entra tenant GUID." }, { name: "client_id", label: "Client ID", placeholder: "11111111-1111-1111-1111-111111111111", required: true, help_text: "Service principal application ID." }, { name: "subscription_id", label: "Subscription ID", placeholder: "22222222-2222-2222-2222-222222222222", required: true, help_text: "Azure subscription GUID." }], secret_field: { name: "client_credential", label: "Client credential", placeholder: "Paste Azure client secret", help_text: "Read-only service principal credential stored encrypted server-side." }, checks: ["azure_storage_security", "azure_activity_log_alerts"] },
        { id: "digitalocean", name: "DigitalOcean", category: "Cloud Infrastructure", auth_kind: "bearer_token", summary: "Reads DigitalOcean cloud firewalls and managed database security posture.", docs_url: "https://docs.digitalocean.com/reference/api/api-reference/", scopes: ["read"], config_fields: [], secret_field: { name: "api_token", label: "Personal access token", placeholder: "dop_v1_...", help_text: "Read-only DigitalOcean token." }, checks: ["digitalocean_firewalls", "digitalocean_database_security"] },
        { id: "vercel", name: "Vercel", category: "Cloud Infrastructure", auth_kind: "bearer_token", summary: "Reads Vercel team SSO enforcement and project deployment protection.", docs_url: "https://vercel.com/docs/rest-api", scopes: ["team:read", "projects:read"], config_fields: [{ name: "team_id", label: "Team ID", placeholder: "team_...", required: true, help_text: "Vercel team identifier." }], secret_field: { name: "api_token", label: "Vercel API token", placeholder: "Paste Vercel read-only token", help_text: "Scoped read-only Vercel token." }, checks: ["vercel_team_sso_access", "vercel_project_deployment_protection"] },
        { id: "kubernetes", name: "Kubernetes", category: "Cloud Infrastructure", auth_kind: "bearer_token", summary: "Reads Kubernetes cluster-admin RBAC bindings and Pod Security Standards labels.", docs_url: "https://kubernetes.io/docs/reference/kubernetes-api/", scopes: ["rbac:list", "namespaces:list"], config_fields: [{ name: "api_server_url", label: "API Server URL", placeholder: "https://k8s.acme.example", required: true, help_text: "Public HTTPS Kubernetes API server endpoint." }], secret_field: { name: "service_account_token", label: "Service account token", placeholder: "Paste read-only bearer token", help_text: "Read-only Kubernetes ClusterRole token." }, checks: ["kubernetes_rbac_cluster_admins", "kubernetes_pod_security"] },
        { id: "auth0", name: "Auth0", category: "Identity & Access", auth_kind: "oauth2_client_credentials", summary: "Reads Auth0 tenant MFA policies and attack protection configuration.", docs_url: "https://auth0.com/docs/api/management/v2", scopes: ["read:guardian_factors", "read:attack_protection"], config_fields: [{ name: "domain", label: "Auth0 domain", placeholder: "acme.us.auth0.com", required: true, help_text: "Auth0 tenant domain." }, { name: "client_id", label: "Client ID", placeholder: "Paste M2M client ID", required: true, help_text: "Auth0 Management API M2M client ID." }], secret_field: { name: "client_credential", label: "Client credential", placeholder: "Paste M2M client secret", help_text: "Write-only Auth0 M2M credential." }, checks: ["auth0_mfa_policy", "auth0_attack_protection"] },
        { id: "jumpcloud", name: "JumpCloud", category: "Identity & Access", auth_kind: "api_key_header", summary: "Reads JumpCloud user MFA enrollment and managed device disk encryption.", docs_url: "https://docs.jumpcloud.com/api/1.0/index.html", scopes: ["systemusers:read", "systems:read"], config_fields: [{ name: "org_id", label: "Organization ID", placeholder: "Optional JumpCloud Org ID", required: false, help_text: "Required for multi-tenant JumpCloud consoles." }], secret_field: { name: "api_key", label: "JumpCloud API key", placeholder: "Paste read-only API key", help_text: "Read-only JumpCloud x-api-key credential." }, checks: ["jumpcloud_user_mfa", "jumpcloud_device_encryption"] },
        { id: "onelogin", name: "OneLogin", category: "Identity & Access", auth_kind: "oauth2_client_credentials", summary: "Reads OneLogin user MFA registration and inactive account hygiene.", docs_url: "https://developers.onelogin.com/api-docs/2/getting-started/dev-overview", scopes: ["read_users"], config_fields: [{ name: "region", label: "Region", placeholder: "us", required: true, help_text: "OneLogin API shard (us or eu)." }, { name: "client_id", label: "Client ID", placeholder: "Paste OneLogin client ID", required: true, help_text: "Read-only API credential client ID." }], secret_field: { name: "client_credential", label: "Client credential", placeholder: "Paste OneLogin client secret", help_text: "Read-only API credential secret." }, checks: ["onelogin_mfa_users", "onelogin_inactive_users"] },
        { id: "gitlab", name: "GitLab", category: "Source Control & CI/CD", auth_kind: "api_key_header", summary: "Reads GitLab protected branch rules and group two-factor authentication.", docs_url: "https://docs.gitlab.com/ee/api/rest/", scopes: ["read_api"], config_fields: [{ name: "base_url", label: "GitLab Base URL", placeholder: "https://gitlab.com", required: true, help_text: "HTTPS URL of GitLab.com or self-managed instance." }, { name: "group_path", label: "Group path", placeholder: "acme-engineering", required: true, help_text: "Top-level GitLab group slug." }], secret_field: { name: "api_token", label: "GitLab token", placeholder: "glpat-...", help_text: "Read-only GitLab token with read_api scope." }, checks: ["gitlab_branch_protection", "gitlab_group_two_factor"] },
        { id: "bitbucket", name: "Bitbucket", category: "Source Control & CI/CD", auth_kind: "bearer_token", summary: "Reads Bitbucket branch restrictions and workspace access permissions.", docs_url: "https://developer.atlassian.com/cloud/bitbucket/rest/", scopes: ["repository:read", "account:read"], config_fields: [{ name: "workspace", label: "Workspace slug", placeholder: "acme-workspace", required: true, help_text: "Bitbucket Cloud workspace slug." }], secret_field: { name: "api_token", label: "Workspace access token", placeholder: "Paste read-only token", help_text: "Read-only Bitbucket workspace token." }, checks: ["bitbucket_branch_restrictions", "bitbucket_workspace_access"] },
        { id: "circleci", name: "CircleCI", category: "Source Control & CI/CD", auth_kind: "api_key_header", summary: "Reads CircleCI context security group restrictions.", docs_url: "https://circleci.com/docs/api/v2/", scopes: ["context:read"], config_fields: [{ name: "org_slug", label: "Organization slug", placeholder: "gh/acme-corp", required: true, help_text: "CircleCI org slug (for example gh/acme-corp)." }], secret_field: { name: "api_token", label: "CircleCI token", placeholder: "Paste Circle-Token", help_text: "Read-only CircleCI personal or org API token." }, checks: ["circleci_context_restrictions"] },
        { id: "fastly", name: "Fastly", category: "Edge Security & DNS", auth_kind: "api_key_header", summary: "Reads Fastly TLS configuration, WAF deployment, and real-time logging.", docs_url: "https://www.fastly.com/documentation/reference/api/", scopes: ["global:read"], config_fields: [], secret_field: { name: "api_key", label: "Fastly API token", placeholder: "Paste Fastly-Key", help_text: "Read-only Fastly API token." }, checks: ["fastly_tls_configuration", "fastly_waf_and_logging"] },
        { id: "datadog", name: "Datadog", category: "Observability & Logging", auth_kind: "api_key_header", summary: "Reads Datadog Cloud SIEM security monitoring rules and log retention indexes.", docs_url: "https://docs.datadoghq.com/api/latest/", scopes: ["security_monitoring_rules_read", "logs_read_index_data"], config_fields: [{ name: "site", label: "Datadog site", placeholder: "datadoghq.com", required: true, help_text: "Official Datadog site domain." }], secret_field: { name: "api_keys", label: "API key and App key", placeholder: "api_key:app_key", help_text: "Paired DD-API-KEY:DD-APPLICATION-KEY stored encrypted server-side." }, checks: ["datadog_security_monitoring", "datadog_log_indexes"] },
        { id: "sentry", name: "Sentry", category: "Observability & Logging", auth_kind: "bearer_token", summary: "Reads Sentry organization 2FA and data-scrubbing security settings.", docs_url: "https://docs.sentry.io/api/", scopes: ["org:read"], config_fields: [{ name: "organization_slug", label: "Organization slug", placeholder: "acme-corp", required: true, help_text: "Sentry organization slug." }], secret_field: { name: "auth_token", label: "Sentry auth token", placeholder: "sntrys_...", help_text: "Read-only Sentry auth token." }, checks: ["sentry_org_security_controls"] },
        { id: "snyk", name: "Snyk", category: "Security & Vulnerability", auth_kind: "api_key_header", summary: "Reads Snyk critical open vulnerabilities and project scanning coverage.", docs_url: "https://apidocs.snyk.io/", scopes: ["org.project.read", "org.read"], config_fields: [{ name: "org_id", label: "Snyk Org ID", placeholder: "00000000-0000-0000-0000-000000000000", required: true, help_text: "Snyk organization UUID." }], secret_field: { name: "api_token", label: "Snyk API token", placeholder: "Paste read-only Snyk token", help_text: "Read-only Snyk service account token." }, checks: ["snyk_critical_vulnerabilities", "snyk_project_coverage"] },
        { id: "crowdstrike", name: "CrowdStrike", category: "Endpoint & Threat Protection", auth_kind: "oauth2_client_credentials", summary: "Reads CrowdStrike Falcon sensor coverage and open critical detections.", docs_url: "https://falcon.crowdstrike.com/documentation", scopes: ["Hosts:Read", "Detections:Read"], config_fields: [{ name: "cloud_region", label: "Cloud region", placeholder: "us-1", required: true, help_text: "Falcon cloud (us-1, us-2, eu-1, or us-gov-1)." }, { name: "client_id", label: "Client ID", placeholder: "Paste Falcon client ID", required: true, help_text: "CrowdStrike OAuth2 client ID." }], secret_field: { name: "client_credential", label: "Client credential", placeholder: "Paste Falcon client secret", help_text: "Read-only CrowdStrike OAuth2 credential." }, checks: ["crowdstrike_sensor_coverage", "crowdstrike_open_detections"] },
        { id: "sentinelone", name: "SentinelOne", category: "Endpoint & Threat Protection", auth_kind: "api_key_header", summary: "Reads SentinelOne endpoint agent health and active threat status.", docs_url: "https://usea1-partners.sentinelone.net/api-doc/overview", scopes: ["Agents:Read"], config_fields: [{ name: "console_url", label: "Console URL", placeholder: "https://acme.sentinelone.net", required: true, help_text: "HTTPS URL of your SentinelOne management console." }], secret_field: { name: "api_token", label: "SentinelOne API token", placeholder: "Paste read-only ApiToken", help_text: "Read-only Viewer service user API token." }, checks: ["sentinelone_agent_health"] },
        { id: "wiz", name: "Wiz", category: "Cloud Security Posture", auth_kind: "oauth2_client_credentials", summary: "Reads Wiz critical cloud security issues and connected account scanning.", docs_url: "https://docs.wiz.io/", scopes: ["read:issues", "read:cloud_accounts"], config_fields: [{ name: "api_endpoint", label: "GraphQL API Endpoint", placeholder: "https://api.us1.app.wiz.io/graphql", required: true, help_text: "Wiz regional GraphQL endpoint." }, { name: "client_id", label: "Client ID", placeholder: "Paste Wiz client ID", required: true, help_text: "Wiz service account client ID." }], secret_field: { name: "client_credential", label: "Client credential", placeholder: "Paste Wiz client secret", help_text: "Read-only Wiz service account credential." }, checks: ["wiz_critical_issues", "wiz_cloud_account_scanning"] },
        { id: "kandji", name: "Kandji", category: "Device Management (MDM)", auth_kind: "bearer_token", summary: "Reads Kandji FileVault disk encryption and OS version compliance.", docs_url: "https://api-docs.kandji.io/", scopes: ["devices:read"], config_fields: [{ name: "subdomain", label: "Kandji subdomain", placeholder: "acme", required: true, help_text: "Subdomain from https://<subdomain>.api.kandji.io." }], secret_field: { name: "api_token", label: "Kandji API token", placeholder: "Paste read-only bearer token", help_text: "Read-only Kandji API token." }, checks: ["kandji_device_encryption", "kandji_os_compliance"] },
        { id: "jamf", name: "Jamf Pro", category: "Device Management (MDM)", auth_kind: "oauth2_client_credentials", summary: "Reads Jamf Pro FileVault encryption and managed macOS compliance.", docs_url: "https://developer.jamf.com/jamf-pro/reference/classic-api", scopes: ["Read Computers"], config_fields: [{ name: "domain", label: "Jamf domain", placeholder: "acme.jamfcloud.com", required: true, help_text: "Jamf Pro hostname." }, { name: "client_id", label: "Client ID", placeholder: "Paste Jamf API client ID", required: true, help_text: "Jamf Pro API Role client ID." }], secret_field: { name: "client_credential", label: "Client credential", placeholder: "Paste Jamf client secret", help_text: "Read-only Jamf Pro API credential." }, checks: ["jamf_filevault_encryption", "jamf_endpoint_compliance"] },
        { id: "bamboohr", name: "BambooHR", category: "People & HRIS", auth_kind: "basic_token", summary: "Reads BambooHR workforce directory and offboarding status records.", docs_url: "https://documentation.bamboohr.com/reference", scopes: ["employees:read"], config_fields: [{ name: "company_domain", label: "Company domain", placeholder: "acme", required: true, help_text: "BambooHR subdomain slug." }], secret_field: { name: "api_key", label: "BambooHR API key", placeholder: "Paste read-only API key", help_text: "Read-only BambooHR API key." }, checks: ["bamboohr_workforce_offboarding"] },
        { id: "rippling", name: "Rippling", category: "People & HRIS", auth_kind: "bearer_token", summary: "Reads Rippling employee lifecycle and termination offboarding compliance.", docs_url: "https://developer.rippling.com/docs/rippling-api/", scopes: ["employees:read"], config_fields: [], secret_field: { name: "api_token", label: "Rippling API token", placeholder: "Paste read-only bearer token", help_text: "Read-only Rippling platform API token." }, checks: ["rippling_employee_lifecycle"] },
        { id: "linear", name: "Linear", category: "Change Management & Ticketing", auth_kind: "api_key_header", summary: "Reads Linear engineering team change tracking and approval workflow hygiene.", docs_url: "https://developers.linear.app/docs/graphql/working-with-the-graphql-api", scopes: ["read"], config_fields: [{ name: "team_key", label: "Team key", placeholder: "ENG", required: true, help_text: "Linear team key (for example ENG or SEC)." }], secret_field: { name: "api_key", label: "Linear API key", placeholder: "lin_api_...", help_text: "Read-only Linear personal or service API key." }, checks: ["linear_change_tracking"] },
        { id: "pagerduty", name: "PagerDuty", category: "Incident Response", auth_kind: "api_key_header", summary: "Reads PagerDuty on-call escalation coverage and incident response hygiene.", docs_url: "https://developer.pagerduty.com/api-reference/", scopes: ["escalation_policies:read", "incidents:read"], config_fields: [], secret_field: { name: "api_key", label: "PagerDuty API key", placeholder: "Paste read-only REST API key", help_text: "Read-only PagerDuty REST API v2 key." }, checks: ["pagerduty_oncall_coverage", "pagerduty_incident_response"] },
        { id: "snowflake", name: "Snowflake", category: "Data Platforms", auth_kind: "bearer_token", summary: "Reads Snowflake MFA enforcement, network policies, and ACCOUNTADMIN least privilege.", docs_url: "https://docs.snowflake.com/en/developer-guide/sql-api/index", scopes: ["ACCOUNT_USAGE:read"], config_fields: [{ name: "account_identifier", label: "Account identifier", placeholder: "xy12345.us-east-1", required: true, help_text: "Snowflake account locator or org-account identifier." }, { name: "warehouse", label: "Warehouse", placeholder: "COMPLIANCE_WH", required: true, help_text: "Read-only Snowflake compute warehouse." }, { name: "role", label: "Role", placeholder: "COMPLIANCE_READER", required: true, help_text: "Read-only Snowflake role." }], secret_field: { name: "api_token", label: "Snowflake bearer token", placeholder: "Paste OAuth or key-pair JWT", help_text: "Read-only Snowflake SQL API bearer token." }, checks: ["snowflake_mfa_and_network_policy", "snowflake_accountadmin_least_privilege"] },
        { id: "mongodb_atlas", name: "MongoDB Atlas", category: "Data Platforms", auth_kind: "oauth2_client_credentials", summary: "Reads MongoDB Atlas IP access lists and managed cluster encryption/backup posture.", docs_url: "https://www.mongodb.com/docs/atlas/api/atlas-admin-api/", scopes: ["Project Read Only"], config_fields: [{ name: "group_id", label: "Project (Group) ID", placeholder: "507f1f77bcf86cd799439011", required: true, help_text: "MongoDB Atlas 24-character project ID." }, { name: "client_id", label: "Service Account Client ID", placeholder: "Paste Atlas client ID", required: true, help_text: "Atlas OAuth2 service account client ID." }], secret_field: { name: "client_credential", label: "Client credential", placeholder: "Paste Atlas client secret", help_text: "Read-only Atlas service account credential." }, checks: ["mongodb_atlas_network_access", "mongodb_atlas_cluster_security"] },
        { id: "stripe", name: "Stripe", category: "Payments & Billing", auth_kind: "bearer_token", summary: "Reads Stripe webhook endpoints to verify HTTPS/TLS delivery hygiene.", docs_url: "https://docs.stripe.com/api", scopes: ["rak_webhook_endpoints_read"], config_fields: [], secret_field: { name: "api_key", label: "Stripe restricted key", placeholder: "Paste Stripe restricted read-only key", help_text: "Restricted read-only Stripe API key." }, checks: ["stripe_webhook_tls_security"] },
        { id: "mcp", name: "External MCP Server", category: "AI & MCP Federation", auth_kind: "bearer_token", summary: "Federates an external HTTPS Model Context Protocol (MCP 2025-03-26) server for read-only governance and evidence collection.", docs_url: "https://modelcontextprotocol.io/specification/2025-03-26", scopes: ["initialize", "tools/list", "tools/call (readOnlyHint)"], config_fields: [{ name: "server_url", label: "MCP Server URL", placeholder: "https://mcp.acme.example/mcp", required: true, help_text: "Public HTTPS Streamable HTTP MCP endpoint." }, { name: "compliance_tool_name", label: "Compliance evidence tool (optional)", placeholder: "compliance_posture_check", required: false, help_text: "Optional read-only tool name to invoke for evidence collection." }, { name: "expected_protocol_version", label: "Expected protocol version (optional)", placeholder: "2025-03-26", required: false, help_text: "Optional minimum MCP protocol version." }], secret_field: { name: "api_token", label: "Bearer API token", placeholder: "Paste external MCP server token", help_text: "Write-only Bearer token for the external MCP server." }, checks: ["mcp_server_governance", "mcp_tool_evidence_check"] },
      ];
      return specs.map(spec => ({
        provider_id: spec.id,
        name: spec.name,
        category: spec.category,
        auth_kind: spec.auth_kind,
        summary: spec.summary,
        docs_url: spec.docs_url,
        required_scopes: spec.scopes,
        setup_steps: [
          `Open ${spec.name} administration and create a dedicated read-only API credential.`,
          `Grant only the read-only scopes listed below (${spec.scopes.join(", ")}).`,
          "Enter the required configuration fields and write-only credential below.",
          "Run Test Connection to verify read-only reachability, then run Sync Now.",
        ],
        config_fields: spec.config_fields,
        secret_fields: [spec.secret_field],
        check_modules: spec.checks,
        configured: false,
        state: "registered",
        config: {},
        secret_set: false,
        secret_hint: null,
        last_tested_at: null,
        last_test_ok: null,
        last_test_error: null,
        last_sync_at: null,
        key_version: 1,
        check_counts: { total: spec.checks.length, monitored: 0, passing: 0, failing: 0, errored: 0 },
        last_real_check_at: null,
      }));
    })(),
  ];

  const tests: FakeTestSeed[] = [
    {
      id: "entra_mfa_coverage",
      kind: "vendor_check",
      title: "Entra ID MFA registration coverage",
      description: "Verifies that every active Microsoft Entra ID member account has at least one multi-factor authentication method registered.",
      category: "Identity & Access",
      provider: "entra",
      raw_status: "failing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "8.4.2" }, { framework: "soc2", control_id: "CC6.1" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 24,
      passing_count: 23,
      total_count: 24,
      remediation_steps: [
        "Open the Microsoft Entra admin center and navigate to Protection > Authentication methods > User registration details.",
        "Identify each listed member account missing MFA, prioritizing privileged administrators first.",
        "Require MFA registration through a registration campaign or Conditional Access policy and verify enrollment.",
        "Re-run the Entra ID checks in Vestra to confirm 100% active member coverage.",
      ],
      entities: [
        {
          resource_key: "user:u-svc-ops",
          resource_type: "user",
          external_id: "u-svc-ops",
          resource_label: "Jordan Patel (jordan@example.test)",
          status: "failing",
          reason: "No registered MFA method",
          metadata: { user_principal_name: "jordan@example.test", is_privileged: false, privileged_roles: [] },
        },
      ],
      summary: "23 of 24 active member accounts have MFA registered; 1 account is missing MFA.",
      latest_snapshot_id: 101,
      recent_snapshots: [{
        id: 101, run_id: 12, control_id: "8.4.2", check_module: "entra_mfa_coverage", status: "fail",
        checked_at: NOW, summary: "23 of 24 active member accounts have MFA registered; 1 account is missing MFA.",
        error: null, evidence_sha256: "9f2c4a1b7e5d03886655fbb1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4",
        stale_after_hours: 48, run_trigger: "manual", is_demo: false,
      }],
    },
    {
      id: "entra_conditional_access",
      kind: "vendor_check",
      title: "Entra ID Conditional Access enforces MFA",
      description: "Verifies that an enabled Conditional Access policy applies to all users and all cloud apps and requires multi-factor authentication as a grant control.",
      category: "Identity & Access",
      provider: "entra",
      raw_status: "passing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "8.4.3" }, { framework: "soc2", control_id: "CC6.6" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 24,
      passing_count: 1,
      total_count: 1,
      remediation_steps: [
        "Open the Microsoft Entra admin center and go to Protection > Conditional Access > Policies.",
        "Create or update a policy targeting All users and All cloud apps with Require multifactor authentication enabled.",
        "Switch the policy state from Report-only or Off to On after confirming emergency access exclusions.",
        "Re-run the Entra ID checks in Vestra to record the enforced policy snapshot.",
      ],
      entities: [{
        resource_key: "policy:ca-all-users-mfa",
        resource_type: "conditional_access_policy",
        external_id: "ca-all-users-mfa",
        resource_label: "Require MFA for all users",
        status: "passing",
        reason: "",
        metadata: { state: "enabled", requires_mfa: true, covers_all: true },
      }],
      summary: "1 enabled Conditional Access policy enforces MFA for all users and cloud apps.",
      latest_snapshot_id: 102,
      recent_snapshots: [{
        id: 102, run_id: 12, control_id: "8.4.3", check_module: "entra_conditional_access", status: "pass",
        checked_at: NOW, summary: "1 enabled Conditional Access policy enforces MFA for all users and cloud apps.",
        error: null, evidence_sha256: "2b3c4d5e6f708192a3b49f2c4a1b7e5d03886655fbb1c2d3e4f5a6b7c8d9e0f1",
        stale_after_hours: 48, run_trigger: "manual", is_demo: false,
      }],
    },
    {
      id: "entra_privileged_roles",
      kind: "vendor_check",
      title: "Disabled accounts hold no Entra ID privileged roles",
      description: "Inventories Entra ID privileged directory role assignments and fails when any disabled user account still holds an active privileged role.",
      category: "Identity & Access",
      provider: "entra",
      raw_status: "passing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "7.2.4" }, { framework: "soc2", control_id: "CC6.3" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 24,
      passing_count: 3,
      total_count: 3,
      remediation_steps: [
        "Open the Microsoft Entra admin center and review Identity > Roles & admins for each flagged role.",
        "Remove every privileged directory role assignment still attached to a disabled account.",
      ],
      entities: [],
      summary: "All 3 privileged directory role assignments belong to enabled accounts.",
      latest_snapshot_id: 103,
      recent_snapshots: [],
    },
    {
      id: "entra_stale_accounts",
      kind: "vendor_check",
      title: "Entra ID inactive accounts within 90 day window",
      description: "Detects enabled Microsoft Entra ID member accounts with no recorded sign-in activity within the last 90 days.",
      category: "Identity & Access",
      provider: "entra",
      raw_status: "passing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "8.2.6" }, { framework: "soc2", control_id: "CC6.2" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 72,
      passing_count: 24,
      total_count: 24,
      remediation_steps: [
        "Review each dormant account with its manager or HR to confirm whether the user is still active.",
        "Disable or delete accounts belonging to departed personnel or unused identities in Microsoft Entra ID.",
      ],
      entities: [],
      summary: "Zero enabled member accounts have been inactive for more than 90 days.",
      latest_snapshot_id: 104,
      recent_snapshots: [],
    },
    {
      id: "intune_device_compliance",
      kind: "vendor_check",
      title: "Intune managed devices are compliant",
      description: "Verifies that every Microsoft Intune managed endpoint reports compliant against assigned organization compliance policies.",
      category: "Endpoint Security",
      provider: "entra",
      raw_status: "awaiting_first_run",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "soc2", control_id: "CC6.8" }],
      last_run_at: null,
      stale_after_hours: 48,
      sla_hours: 48,
      passing_count: 0,
      total_count: 0,
      remediation_steps: [
        "Open the Microsoft Intune admin center and inspect Devices > Monitor > Noncompliant devices.",
        "Work with device owners to apply updates, sync the device with Intune, or retire decommissioned hardware.",
      ],
      entities: [],
      summary: "Awaiting first check run",
      latest_snapshot_id: null,
      recent_snapshots: [],
    },
    {
      id: "github_branch_protection",
      kind: "vendor_check",
      title: "GitHub default branches require pull request review",
      description: "Verifies that every non-archived GitHub repository protects its default branch with at least one approving review, required status checks, and blocked force pushes.",
      category: "Code & SDLC",
      provider: "github",
      raw_status: "failing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "6.2.1" }, { framework: "soc2", control_id: "CC8.1" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 48,
      passing_count: 5,
      total_count: 6,
      remediation_steps: [
        "Open each flagged repository in GitHub and go to Settings > Branches (or Rules > Rulesets).",
        "Enable a branch protection rule on the default branch requiring at least 1 approving pull request review.",
        "Add at least one required CI status check and ensure force pushes are disabled.",
      ],
      entities: [{
        resource_key: "repo:nullexpert-demo/legacy-billing",
        resource_type: "repository",
        external_id: "nullexpert-demo/legacy-billing",
        resource_label: "nullexpert-demo/legacy-billing",
        status: "failing",
        reason: "Default branch 'main' does not require pull request reviews",
        metadata: { default_branch: "main" },
      }],
      summary: "5 of 6 repositories enforce default branch protection; 1 repository requires branch protection.",
      latest_snapshot_id: 105,
      recent_snapshots: [],
    },
    {
      id: "github_org_two_factor",
      kind: "vendor_check",
      title: "GitHub organization requires two-factor authentication",
      description: "Verifies that the configured GitHub organization enforces two-factor authentication for all organization members.",
      category: "Code & SDLC",
      provider: "github",
      raw_status: "passing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "soc2", control_id: "CC6.1" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 24,
      passing_count: 1,
      total_count: 1,
      remediation_steps: [
        "Sign in to GitHub as an organization owner and open Organization Settings > Authentication security.",
        "Enable Require two-factor authentication for everyone in the organization and save.",
      ],
      entities: [],
      summary: "GitHub organization enforces two-factor authentication for all members.",
      latest_snapshot_id: 106,
      recent_snapshots: [],
    },
    {
      id: "github_dependabot_alerts",
      kind: "vendor_check",
      title: "GitHub Dependabot vulnerability alerts enabled",
      description: "Verifies that GitHub Dependabot vulnerability alerts are enabled across every active non-archived repository in the organization.",
      category: "Code & SDLC",
      provider: "github",
      raw_status: "passing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "soc2", control_id: "CC7.1" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 72,
      passing_count: 6,
      total_count: 6,
      remediation_steps: [
        "Open Organization Settings > Code security and analysis in GitHub and enable Dependabot alerts.",
      ],
      entities: [],
      summary: "Dependabot vulnerability alerts are enabled on all 6 active repositories.",
      latest_snapshot_id: 107,
      recent_snapshots: [],
    },
    {
      id: "cloudflare_tls_minimum",
      kind: "vendor_check",
      title: "Cloudflare zones enforce TLS 1.2 or higher",
      description: "Verifies that every active Cloudflare zone enforces a minimum TLS version of 1.2 or higher and enables Always Use HTTPS.",
      category: "Network & Edge",
      provider: "cloudflare",
      raw_status: "passing",
      is_demo_only: true,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "4.2.1" }, { framework: "soc2", control_id: "CC6.7" }],
      last_run_at: NOW,
      stale_after_hours: 48,
      sla_hours: 24,
      passing_count: 2,
      total_count: 2,
      remediation_steps: [
        "Open the Cloudflare dashboard for each flagged zone and set Minimum TLS Version to TLS 1.2 or higher.",
      ],
      entities: [],
      summary: "Demo preview only: 2 sample zones enforce TLS 1.2 or higher.",
      latest_snapshot_id: 108,
      recent_snapshots: [{
        id: 108, run_id: 11, control_id: "4.2.1", check_module: "cloudflare_tls_minimum", status: "pass",
        checked_at: NOW, summary: "2 sample zones enforce TLS 1.2 or higher.",
        error: null, evidence_sha256: "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        stale_after_hours: 48, run_trigger: "demo", is_demo: true,
      }],
    },
    {
      id: "cloudflare_waf_managed_rules",
      kind: "vendor_check",
      title: "Cloudflare zones deploy managed WAF rulesets",
      description: "Verifies that every active Cloudflare zone has at least one enabled managed WAF ruleset deployed in the managed firewall phase.",
      category: "Network & Edge",
      provider: "cloudflare",
      raw_status: "awaiting_first_run",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "6.4.2" }, { framework: "soc2", control_id: "CC6.6" }],
      last_run_at: null,
      stale_after_hours: 48,
      sla_hours: 48,
      passing_count: 0,
      total_count: 0,
      remediation_steps: [
        "Open Security > WAF > Managed rules in Cloudflare and deploy the Cloudflare Managed Ruleset.",
      ],
      entities: [],
      summary: "Awaiting first check run",
      latest_snapshot_id: null,
      recent_snapshots: [],
    },
    {
      id: "cloudflare_always_use_https",
      kind: "vendor_check",
      title: "Cloudflare zones redirect all HTTP traffic to HTTPS",
      description: "Verifies that Always Use HTTPS is enabled on every active Cloudflare zone so edge requests redirect from plaintext HTTP to HTTPS.",
      category: "Network & Edge",
      provider: "cloudflare",
      raw_status: "awaiting_first_run",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "pci-dss-4", control_id: "4.2.1" }, { framework: "soc2", control_id: "CC6.7" }],
      last_run_at: null,
      stale_after_hours: 48,
      sla_hours: 24,
      passing_count: 0,
      total_count: 0,
      remediation_steps: [
        "Open SSL/TLS > Edge Certificates in Cloudflare and toggle Always Use HTTPS to On.",
      ],
      entities: [],
      summary: "Awaiting first check run",
      latest_snapshot_id: null,
      recent_snapshots: [],
    },
    {
      id: "policy_acknowledgements_current",
      kind: "internal_monitor",
      title: "Policy acknowledgements are current",
      description: "Every active person has acknowledged the latest revision of each policy assigned to them.",
      category: "Governance & Policy",
      provider: "nullexpert",
      raw_status: "failing",
      is_demo_only: false,
      sample_based: false,
      controls: [{ framework: "soc2", control_id: "CC1.1" }, { framework: "soc2", control_id: "CC2.2" }],
      last_run_at: NOW,
      stale_after_hours: null,
      sla_hours: 72,
      passing_count: 11,
      total_count: 12,
      remediation_steps: [
        "Open the corresponding Vestra register and inspect each flagged record.",
        "Complete the required review, acknowledgement, remediation, or ownership assignment.",
        "For temporary documented waivers, create a time-bound exception with an expiry date.",
      ],
      entities: [{
        resource_key: "person:u-bob",
        resource_type: "person",
        external_id: "u-bob",
        resource_label: "Bob Stone",
        status: "failing",
        reason: "Has not acknowledged Acceptable use (overdue since 2026-10-22)",
        metadata: {},
      }],
      summary: "1 of 12 record(s) require attention",
      latest_snapshot_id: null,
      recent_snapshots: [],
    },
    {
      id: "assets_have_owners",
      kind: "internal_monitor",
      title: "Assets have owners",
      description: "Every in-scope asset names an owner.",
      category: "Governance & Policy",
      provider: "nullexpert",
      raw_status: "passing",
      is_demo_only: false,
      sample_based: true,
      controls: [{ framework: "soc2", control_id: "CC6.1" }],
      last_run_at: NOW,
      stale_after_hours: null,
      sla_hours: 72,
      passing_count: 5,
      total_count: 5,
      remediation_steps: [
        "Open the Assets register and assign an accountable owner to every in-scope asset.",
      ],
      entities: [],
      summary: "All 5 record(s) meet the requirement",
      latest_snapshot_id: null,
      recent_snapshots: [],
    },
  ];

  const accessRequests: FakeTrustAccessRequest[] = [
    {
      id: "tar_pending001",
      requester_name: "Maya Lin",
      requester_email: "maya.lin@northbridge.example",
      company: "Northbridge Financial",
      reason: "Annual vendor security review ahead of enterprise renewal.",
      requested_document_ids: ["doc-soc2-bridge", "doc-pentest-2026"],
      nda_version: 0,
      nda_sha256: DEFAULT_NDA_SHA256,
      nda_accepted_at: NOW,
      status: "pending",
      decided_by_user_id: null,
      decided_by_name: null,
      decided_at: null,
      decision_note: "",
      created_at: NOW,
    },
    {
      id: "tar_approved002",
      requester_name: "Samir Rao",
      requester_email: "samir@harborhealth.example",
      company: "Harbor Health",
      reason: "Procurement compliance onboarding.",
      requested_document_ids: ["doc-soc2-bridge"],
      nda_version: 0,
      nda_sha256: DEFAULT_NDA_SHA256,
      nda_accepted_at: NOW,
      status: "approved",
      decided_by_user_id: "venkatesh",
      decided_by_name: "Venkatesh C",
      decided_at: NOW,
      decision_note: "Approved for procurement review.",
      created_at: NOW,
    },
  ];

  const shareTokens: FakeShareToken[] = [
    {
      id: "tst_seed002",
      request_id: "tar_approved002",
      raw_token: "sample-share-token-harbor",
      allowed_document_ids: ["doc-soc2-bridge"],
      expires_at: "2027-11-12T10:00:00Z",
      max_downloads: 25,
      download_count: 1,
      revoked_at: null,
      created_at: NOW,
    },
  ];

  return {
    onboardingDismissedAt: null,
    tests,
    exceptions: [],
    jobs: [],
    connectors,
    nda: {
      id: null,
      version: 0,
      title: DEFAULT_NDA_TITLE,
      body: DEFAULT_NDA_BODY,
      body_sha256: DEFAULT_NDA_SHA256,
      require_nda: true,
      updated_by_user_id: null,
      updated_at: null,
      is_default: true,
    },
    trustSlug: "sample-company",
    accessRequests,
    shareTokens,
    seededAudits: new Map(),
    nextExceptionId: 1,
    nextJobId: 1,
    nextRunId: 20,
    nextSnapshotId: 200,
    nextRequestId: 3,
    nextTokenId: 3,
  };
}

let state: MvpState = makeInitialState();

export function resetMvpFake(): void {
  state = makeInitialState();
}

function activeActor() {
  const id = readActingAs();
  const user = [...FAKE_USERS, FAKE_AUDITOR].find(item => item.id === id) ?? FAKE_USERS[0]!;
  const role = currentRole(user.id, user.role);
  return { ...user, role, permissions: new Set(permissionsForRole(role)) };
}

function isoNow(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function addDaysIso(days: number): string {
  const date = new Date(Date.now() + days * 86_400_000);
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function asObject(body: unknown): Record<string, unknown> {
  if (body && typeof body === "object" && !Array.isArray(body)) return body as Record<string, unknown>;
  if (typeof body === "string" && body.trim()) {
    try {
      const parsed = JSON.parse(body);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
    } catch {
      return {};
    }
  }
  return {};
}

function isUnknownPublicSlug(slug: string): boolean {
  const cleaned = slug.trim().toLowerCase();
  return !cleaned || cleaned === "unknown" || cleaned === "unpublished" || cleaned === "missing" || cleaned === "does-not-exist";
}

function shapeOnboarding() {
  const configuredCount = state.connectors.filter(item => item.configured).length;
  const steps = [
    {
      id: "frameworks_scoped",
      title: "Scope your compliance frameworks",
      description: "Assign a framework owner or save your SOC 2 program scope with applicable controls.",
      completed: true,
      cta_label: "Open frameworks",
      href: "/frameworks",
      detail: "2 owned frameworks and SOC 2 program scope saved.",
    },
    {
      id: "connector_configured",
      title: "Connect a cloud or identity provider",
      description: "Store encrypted credentials for Microsoft Entra ID, GitHub, or Cloudflare.",
      completed: configuredCount > 0,
      cta_label: "Configure integrations",
      href: "/integrations",
      detail: configuredCount > 0
        ? `${configuredCount} connector${configuredCount === 1 ? "" : "s"} configured with encrypted credentials.`
        : "No connector credentials stored yet.",
    },
    {
      id: "policies_published",
      title: "Publish your first security policy",
      description: "Draft, approve, and publish at least one non-sample policy for your organization.",
      completed: false,
      cta_label: "Manage policies",
      href: "/policies",
      detail: "Only sample policies exist. Publish a real organization policy.",
    },
    {
      id: "team_onboarded",
      title: "Add your compliance team",
      description: "Add at least two active team members to support ownership and approval separation.",
      completed: true,
      cta_label: "Invite team",
      href: "/personnel",
      detail: "4 active team members onboarded.",
    },
    {
      id: "live_checks_run",
      title: "Run live automated checks",
      description: "Run a manual or scheduled check against connected providers to record real evidence.",
      completed: false,
      cta_label: "Run live checks",
      href: "/monitoring",
      detail: "Only demo check runs exist. Demo runs do not count as live evidence.",
    },
    {
      id: "trust_center_published",
      title: "Publish your Trust Center",
      description: "Set a public slug and publish your Trust Center so customers can review live posture.",
      completed: false,
      cta_label: "Configure Trust Center",
      href: "/trust-center",
      detail: "Not published with a public address slug yet.",
    },
  ];
  const completedCount = steps.filter(step => step.completed).length;
  return {
    completed_count: completedCount,
    total_count: steps.length,
    percent: Math.round((completedCount * 100) / steps.length),
    all_complete: completedCount === steps.length,
    dismissed: state.onboardingDismissedAt !== null,
    dismissed_at: state.onboardingDismissedAt,
    has_demo_only_runs: true,
    steps,
  };
}

function shapeException(item: FakeException) {
  const isRevoked = item.revoked_at !== null;
  const expiresMs = Date.parse(item.expires_at);
  const isExpired = !Number.isFinite(expiresMs) || expiresMs <= Date.now();
  return {
    ...item,
    is_revoked: isRevoked,
    is_expired: isExpired,
    is_active: !isRevoked && !isExpired,
  };
}

function shapeTest(seed: FakeTestSeed, includeDetail: boolean) {
  const allExceptions = state.exceptions
    .filter(item => item.test_id === seed.id)
    .map(shapeException);
  const activeExceptions = allExceptions.filter(item => item.is_active);
  const activeByKey = new Map(activeExceptions.map(item => [item.resource_key, item]));

  let snoozedCount = 0;
  const rawFailingCount = seed.entities.filter(entity => entity.status === "failing").length;
  const annotated = seed.entities.map(entity => {
    const match = entity.status === "failing" ? activeByKey.get(entity.resource_key) : undefined;
    if (!match) return { ...entity };
    snoozedCount += 1;
    return {
      ...entity,
      status: "snoozed" as const,
      exception: {
        id: match.id,
        reason: match.reason,
        expires_at: match.expires_at,
        created_by_name: match.created_by_name,
        created_at: match.created_at,
      },
    };
  });

  const remainingFailing = Math.max(0, rawFailingCount - snoozedCount);
  const status = seed.raw_status === "failing" && rawFailingCount > 0 && remainingFailing === 0 && snoozedCount > 0
    ? "snoozed"
    : seed.raw_status;

  const countsAsProof = seed.kind === "vendor_check"
    ? status === "passing" && !seed.is_demo_only
    : status === "passing" && seed.total_count > 0 && !seed.sample_based;

  const summary = status === "snoozed"
    ? `${snoozedCount} failing item(s) snoozed under active exceptions`
    : seed.summary;

  const base = {
    id: seed.id,
    kind: seed.kind,
    title: seed.title,
    description: seed.description,
    category: seed.category,
    provider: seed.provider,
    status,
    is_demo_only: seed.is_demo_only,
    sample_based: seed.sample_based,
    counts_as_proof: countsAsProof,
    controls: seed.controls,
    last_run_at: seed.last_run_at,
    stale_after_hours: seed.stale_after_hours,
    sla_hours: seed.sla_hours,
    passing_count: seed.passing_count,
    failing_count: remainingFailing,
    snoozed_count: snoozedCount,
    active_exception_count: activeExceptions.length,
    total_count: seed.total_count,
    remediation_steps: seed.remediation_steps,
    entities: includeDetail
      ? annotated
      : annotated.filter(entity => entity.status === "failing" || entity.status === "snoozed").slice(0, 25),
    summary,
    latest_snapshot_id: seed.latest_snapshot_id,
  };

  if (!includeDetail) return base;
  return {
    ...base,
    exceptions: allExceptions,
    recent_snapshots: seed.recent_snapshots,
  };
}

function summarizeTests(items: Array<ReturnType<typeof shapeTest>>) {
  const counts = {
    passing: 0,
    failing: 0,
    check_failed: 0,
    stale: 0,
    snoozed: 0,
    awaiting_first_run: 0,
    no_data: 0,
  };
  let proofCount = 0;
  for (const item of items) {
    if (item.status in counts) counts[item.status as keyof typeof counts] += 1;
    if (item.counts_as_proof) proofCount += 1;
  }
  return { total: items.length, proof_count: proofCount, ...counts };
}

function shapeTokenSummary(token: FakeShareToken) {
  return {
    id: token.id,
    request_id: token.request_id,
    allowed_document_ids: token.allowed_document_ids,
    expires_at: token.expires_at,
    max_downloads: token.max_downloads,
    download_count: token.download_count,
    revoked_at: token.revoked_at,
    created_at: token.created_at,
  };
}

function shapeTrustAccessRequest(item: FakeTrustAccessRequest) {
  const tokens = state.shareTokens
    .filter(token => token.request_id === item.id)
    .map(shapeTokenSummary);
  const nowMs = Date.now();
  const activeCount = tokens.filter(token => token.revoked_at === null && Date.parse(token.expires_at) > nowMs).length;
  return {
    ...item,
    active_token_count: activeCount,
    tokens,
  };
}

function shapeSeededAudit(auditId: string, requests: FakeAuditRequest[]) {
  const shapedRequests = requests.map(req => ({
    id: req.id,
    audit_id: auditId,
    code: req.code,
    title: req.title,
    description: "",
    control_id: req.control_id,
    owner_user_id: "venkatesh",
    owner_name: "Venkatesh C",
    status: req.status,
    due_at: null,
    submitted_at: req.status === "open" ? null : NOW,
    decided_at: req.status === "accepted" ? NOW : null,
    decided_by_name: req.status === "accepted" ? "Alex Kennedy" : null,
    decision_note: "",
    prepared_manifest: null,
    document_count: 0,
    documents: [],
    can: {
      attach: { allowed: req.status === "open" || req.status === "rejected", reason: "" },
      submit: { allowed: false, reason: "Attach at least one document before submitting" },
      decide: { allowed: req.status === "submitted", reason: req.status === "submitted" ? "" : "Only a submitted request can be decided" },
    },
  }));
  const openCount = shapedRequests.filter(req => req.status === "open" || req.status === "rejected").length;
  const acceptedCount = shapedRequests.filter(req => req.status === "accepted").length;
  return {
    id: auditId,
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS 4.0.1",
    name: "PCI DSS 4.0 annual assessment",
    auditor_org: "Ridgeline Audit",
    auditor_contact: "sam@ridgeline.example",
    status: "fieldwork" as const,
    next_status: "remediation" as const,
    period_start: "2026-04-01T00:00:00Z",
    period_end: "2026-09-30T00:00:00Z",
    lead_user_id: "venkatesh",
    lead_name: "Venkatesh C",
    closed_at: null,
    origin: "sample" as const,
    requests: shapedRequests,
    request_total: shapedRequests.length,
    request_open: openCount,
    request_submitted: shapedRequests.filter(req => req.status === "submitted").length,
    request_accepted: acceptedCount,
    request_rejected: shapedRequests.filter(req => req.status === "rejected").length,
    completion_percent: shapedRequests.length ? Math.round((acceptedCount * 100) / shapedRequests.length) : 0,
    can: {
      advance: { allowed: true, reason: "" },
      add_request: { allowed: true, reason: "" },
      edit: { allowed: true, reason: "" },
    },
  };
}

export function syncFakeMvpConnector(
  providerId: string,
  patch: { config: Record<string, unknown>; secret_set: boolean; secret_hint: string | null },
) {
  const connector = state.connectors.find(item => item.provider_id === providerId);
  if (!connector) return;
  connector.config = Object.fromEntries(
    Object.entries(patch.config).map(([key, val]) => [key, String(val ?? "")]),
  );
  connector.secret_set = patch.secret_set;
  connector.secret_hint = patch.secret_hint;
  const hasConfig = Object.values(patch.config).some(val => String(val ?? "").trim().length > 0);
  const configured = patch.secret_set || hasConfig;
  connector.configured = configured;
  if (!configured) {
    connector.state = "registered";
    connector.last_tested_at = null;
    connector.last_test_ok = null;
    connector.last_test_error = null;
  } else if (connector.state === "registered" || connector.state === "declared_only") {
    connector.state = "configured";
  }
}

export function getFakeSeededAuditRequests(auditId: string) {
  const requests = state.seededAudits.get(auditId);
  return requests ? shapeSeededAudit(auditId, requests).requests : null;
}

export function handleMvpRequest(method: string, url: string, rawBody?: unknown): FakeResponse | null {
  const upperMethod = method.toUpperCase();
  const parsed = new URL(url, "http://localhost");
  const path = parsed.pathname;
  const body = asObject(rawBody);
  const actor = activeActor();

  // ------------------------------------------------------------------ Onboarding
  if (path === "/api/v1/onboarding" && upperMethod === "GET") {
    return json(shapeOnboarding());
  }
  if (path === "/api/v1/onboarding/dismiss" && upperMethod === "POST") {
    if (!actor.permissions.has("org_settings:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot manage onboarding settings`, 403);
    }
    state.onboardingDismissedAt = isoNow();
    return json(shapeOnboarding());
  }
  if (path === "/api/v1/onboarding/restore" && upperMethod === "POST") {
    if (!actor.permissions.has("org_settings:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot manage onboarding settings`, 403);
    }
    state.onboardingDismissedAt = null;
    return json(shapeOnboarding());
  }

  // --------------------------------------------------- Unified Tests & Jobs
  if (path === "/api/v1/tests" && upperMethod === "GET") {
    if (!actor.permissions.has("evidence:read")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'evidence:read'`, 403);
    }
    const kind = parsed.searchParams.get("kind");
    const statusFilter = parsed.searchParams.get("status");
    const provider = parsed.searchParams.get("provider");
    const framework = parsed.searchParams.get("framework")?.split("::")[0] ?? null;

    let items = state.tests
      .filter(item => item.kind !== "internal_monitor" || actor.permissions.has("monitors:read"))
      .map(item => shapeTest(item, false));
    if (kind) items = items.filter(item => item.kind === kind);
    if (provider) items = items.filter(item => item.provider === provider);
    if (framework) {
      items = items.filter(item => item.controls.some(ctrl => ctrl.framework.split("::")[0] === framework));
    }
    if (statusFilter) items = items.filter(item => item.status === statusFilter);
    return json({ tests: items, summary: summarizeTests(items) });
  }

  if (path === "/api/v1/tests/run" && upperMethod === "POST") {
    if (!actor.permissions.has("evidence:write")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'evidence:write'`, 403);
    }
    const mode = typeof body.mode === "string" ? body.mode.trim().toLowerCase() : "live";
    if (mode !== "live" && mode !== "demo") {
      return fail("validation_failed", "'mode' must be 'live' or 'demo'", 422);
    }
    const providers = Array.isArray(body.providers) ? body.providers.map(String) : null;
    const testIds = Array.isArray(body.test_ids) ? body.test_ids.map(String) : null;
    const now = isoNow();
    const runId = state.nextRunId++;
    const jobId = `job_${String(state.nextJobId++).padStart(6, "0")}`;

    const matchingTests = state.tests.filter(item => {
      if (item.kind !== "vendor_check") return false;
      if (testIds && testIds.length > 0 && !testIds.includes(item.id)) return false;
      if (providers && providers.length > 0 && !providers.includes(item.provider)) return false;
      return true;
    });

    for (const item of matchingTests) {
      const snapId = state.nextSnapshotId++;
      item.last_run_at = now;
      item.latest_snapshot_id = snapId;
      if (item.raw_status === "awaiting_first_run") {
        item.raw_status = "passing";
        item.passing_count = Math.max(1, item.passing_count);
        item.total_count = Math.max(1, item.total_count);
        item.is_demo_only = mode === "demo";
        item.summary = mode === "demo"
          ? `Demo preview only: ${item.title} passed`
          : `${item.title} verified on ${now.slice(0, 10)}`;
      }
      item.recent_snapshots.unshift({
        id: snapId,
        run_id: runId,
        control_id: item.controls[0]?.control_id ?? "CC6.1",
        check_module: item.id,
        status: item.raw_status === "failing" ? "fail" : "pass",
        checked_at: now,
        summary: item.summary,
        error: null,
        evidence_sha256: `${String(snapId).padStart(8, "0")}abcdef0123456789abcdef0123456789abcdef0123456789abcdef01`,
        stale_after_hours: item.stale_after_hours ?? 48,
        run_trigger: mode === "demo" ? "demo" : "manual",
        is_demo: mode === "demo",
      });
    }

    const job: FakeJob = {
      id: jobId,
      org_id: ORG_ID,
      kind: "tests.run",
      payload: {
        mode,
        ...(providers ? { providers } : {}),
        ...(testIds ? { test_ids: testIds } : {}),
      },
      status: "succeeded",
      result: {
        mode,
        is_demo: mode === "demo",
        run_id: runId,
        run_key: `${mode}-${now.slice(0, 10)}-${runId}`,
        checks_recorded: matchingTests.length,
        has_errors: false,
        status_counts: {
          pass: matchingTests.filter(item => item.raw_status === "passing").length,
          fail: matchingTests.filter(item => item.raw_status === "failing").length,
        },
        providers,
        resources_synced: mode === "demo" ? 0 : matchingTests.length,
      },
      error: null,
      created_by_user_id: actor.id,
      created_at: now,
      started_at: now,
      finished_at: now,
      run_at: now,
      attempts: 1,
      max_attempts: 3,
      locked_by: null,
      locked_until: null,
    };
    state.jobs.unshift(job);
    return json({ job }, 202);
  }

  const revokeExceptionMatch = /^\/api\/v1\/tests\/exceptions\/([^/]+)\/revoke$/.exec(path);
  if (revokeExceptionMatch && upperMethod === "POST") {
    if (!actor.permissions.has("evidence:write")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'evidence:write'`, 403);
    }
    const excId = decodeURIComponent(revokeExceptionMatch[1]!);
    const found = state.exceptions.find(item => item.id === excId);
    if (!found) return fail("not_found", `Unknown test exception '${excId}'`, 404);
    if (found.revoked_at) return fail("conflict", "Exception is already revoked", 409);
    found.revoked_at = isoNow();
    found.revoked_by_user_id = actor.id;
    found.revoked_by_name = actor.name;
    return json({ exception: shapeException(found) });
  }

  const createExceptionMatch = /^\/api\/v1\/tests\/([^/]+)\/exceptions$/.exec(path);
  if (createExceptionMatch && upperMethod === "POST") {
    if (!actor.permissions.has("evidence:write")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'evidence:write'`, 403);
    }
    const testId = decodeURIComponent(createExceptionMatch[1]!);
    const target = state.tests.find(item => item.id === testId);
    if (!target) return fail("not_found", `Unknown test '${testId}'`, 404);
    const resourceKey = String(body.resource_key ?? "").trim();
    const resourceLabel = String(body.resource_label ?? resourceKey).trim();
    const reason = String(body.reason ?? "").trim();
    const expiresAt = String(body.expires_at ?? "").trim();
    if (!resourceKey) return fail("validation_failed", "'resource_key' is required", 422);
    if (reason.length < 5) return fail("validation_failed", "'reason' must be between 5 and 1000 characters", 422);
    const expiresMs = Date.parse(expiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
      return fail("validation_failed", "'expires_at' must be a valid future ISO-8601 timestamp", 422);
    }
    const created: FakeException = {
      id: `exc_${String(state.nextExceptionId++).padStart(6, "0")}`,
      org_id: ORG_ID,
      test_id: testId,
      resource_key: resourceKey,
      resource_label: resourceLabel || resourceKey,
      reason,
      created_by_user_id: actor.id,
      created_by_name: actor.name,
      created_at: isoNow(),
      expires_at: new Date(expiresMs).toISOString().replace(/\.\d{3}Z$/, "Z"),
      revoked_at: null,
      revoked_by_user_id: null,
      revoked_by_name: null,
    };
    state.exceptions.unshift(created);
    return json({ exception: shapeException(created) }, 201);
  }

  const singleTestMatch = /^\/api\/v1\/tests\/([^/]+)$/.exec(path);
  if (singleTestMatch && upperMethod === "GET") {
    if (!actor.permissions.has("evidence:read")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'evidence:read'`, 403);
    }
    const testId = decodeURIComponent(singleTestMatch[1]!);
    const found = state.tests.find(item => item.id === testId);
    if (!found) return fail("not_found", `Unknown test '${testId}'`, 404);
    if (found.kind === "internal_monitor" && !actor.permissions.has("monitors:read")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'monitors:read'`, 403);
    }
    return json({ test: shapeTest(found, true) });
  }

  if (path === "/api/v1/jobs" && upperMethod === "GET") {
    if (!actor.permissions.has("evidence:read")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'evidence:read'`, 403);
    }
    const rawLimit = parsed.searchParams.get("limit");
    const limit = rawLimit ? Number(rawLimit) : 30;
    if (!Number.isInteger(limit) || limit < 1) {
      return fail("validation_failed", "'limit' must be a positive integer", 422);
    }
    const kind = parsed.searchParams.get("kind");
    const statusFilter = parsed.searchParams.get("status");
    let jobs = [...state.jobs];
    if (kind) jobs = jobs.filter(item => item.kind === kind);
    if (statusFilter) jobs = jobs.filter(item => item.status === statusFilter);
    return json({ jobs: jobs.slice(0, Math.min(limit, 200)) });
  }

  const singleJobMatch = /^\/api\/v1\/jobs\/([^/]+)$/.exec(path);
  if (singleJobMatch && upperMethod === "GET") {
    if (!actor.permissions.has("evidence:read")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'evidence:read'`, 403);
    }
    const jobId = decodeURIComponent(singleJobMatch[1]!);
    const found = state.jobs.find(item => item.id === jobId);
    if (!found) return fail("not_found", `Unknown background job '${jobId}'`, 404);
    return json({ job: found });
  }

  // ------------------------------------------------ Connectors SDK v2
  if (path === "/api/v1/connectors/catalog" && upperMethod === "GET") {
    if (!actor.permissions.has("integrations:read")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'integrations:read'`, 403);
    }
    return json({
      connectors: state.connectors.map(item => ({
        ...item,
        config: { ...item.config },
        check_counts: { ...item.check_counts },
      })),
      total_live_providers: state.connectors.length,
      total_registered_checks: state.connectors.reduce((sum, item) => sum + item.check_modules.length, 0),
    });
  }

  const connectorActionMatch = /^\/api\/v1\/connectors\/([^/]+)\/(test|sync)$/.exec(path);
  if (connectorActionMatch && upperMethod === "POST") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'connectors:manage'`, 403);
    }
    const providerId = decodeURIComponent(connectorActionMatch[1]!);
    const action = connectorActionMatch[2]!;
    const connector = state.connectors.find(item => item.provider_id === providerId);
    if (!connector) return fail("not_found", `Unknown connector provider '${providerId}'`, 404);

    if (action === "test") {
      const hasConfigOverride = body.config !== undefined && body.config !== null;
      const hasSecretOverride = body.secret !== undefined && body.secret !== null;
      const usingSaved = !hasConfigOverride && !hasSecretOverride;
      const effectiveSecret = hasSecretOverride ? String(body.secret) : connector.secret_set ? "saved" : "";
      const now = isoNow();

      if (!effectiveSecret.trim()) {
        const errorMsg = `${connector.name} secret credential is required to test the connection.`;
        if (usingSaved && connector.secret_set) {
          connector.last_tested_at = now;
          connector.last_test_ok = false;
          connector.last_test_error = errorMsg;
        }
        return json({
          test: {
            ok: false,
            provider: providerId,
            checked_at: now,
            latency_ms: 14,
            message: errorMsg,
            error: errorMsg,
            details: { error_kind: "provider_not_configured" },
          },
          tested_saved_credentials: usingSaved,
        });
      }

      const probeByProvider: Record<string, { message: string; details: Record<string, unknown> }> = {
        entra: {
          message: "Connected to Microsoft Entra ID and verified Microsoft Graph read access.",
          details: { tenant_id: connector.config.tenant_id || "sample-tenant", token_acquired: true, directory_probe_ok: true, sample_users_read: 1 },
        },
        github: {
          message: `Connected to GitHub organization '${connector.config.organization || "vestra-demo"}' (6 repositories readable).`,
          details: { organization: connector.config.organization || "vestra-demo", repositories_found: 6, org_two_factor_readable: true },
        },
        cloudflare: {
          message: "Connected to Cloudflare (2 zones readable, 2 active).",
          details: { zones_found: 2, active_zones: 2 },
        },
        aws: {
          message: `Connected to AWS in region '${connector.config.region || "us-east-1"}' via STS GetCallerIdentity.`,
          details: { region: connector.config.region || "us-east-1", account_id: connector.config.account_id || "123456789012" },
        },
        okta: {
          message: `Connected to Okta tenant '${connector.config.domain || "acme.okta.com"}' and verified directory read access.`,
          details: { domain: connector.config.domain || "acme.okta.com", sample_users_read: 1 },
        },
        gws: {
          message: `Connected to Google Workspace customer '${connector.config.customer_id || "my_customer"}'.`,
          details: { customer_id: connector.config.customer_id || "my_customer", sample_users_read: 1 },
        },
        jira: {
          message: `Connected to Jira project '${connector.config.project_key || "CHG"}' at '${connector.config.site_url || "https://acme.atlassian.net"}'.`,
          details: { project_key: connector.config.project_key || "CHG", project_readable: true },
        },
        slack: {
          message: "Connected to Slack workspace and verified team and member read access.",
          details: { channel_id: connector.config.channel_id || "C0123456789", auth_ok: true },
        },
        mcp: {
          message: "Connected to External MCP Server 'acme-security-mcp' v1.4.0 (MCP 2025-03-26; 3 read-only tools of 4 total).",
          details: {
            server_name: "acme-security-mcp",
            server_version: "1.4.0",
            protocol_version: "2025-03-26",
            tool_count: 4,
            read_only_tool_count: 3,
            resource_count: 2,
          },
        },
      };
      const probe = probeByProvider[providerId] ?? {
        message: `Connected to ${connector.name}.`,
        details: {},
      };
      if (usingSaved) {
        connector.last_tested_at = now;
        connector.last_test_ok = true;
        connector.last_test_error = null;
      }
      return json({
        test: {
          ok: true,
          provider: providerId,
          checked_at: now,
          latency_ms: 82,
          message: probe.message,
          error: null,
          details: probe.details,
        },
        tested_saved_credentials: usingSaved,
      });
    }

    // action === "sync"
    const rawMode = typeof body.mode === "string" ? body.mode.trim().toLowerCase() : "live";
    if (rawMode !== "live" && rawMode !== "demo") {
      return fail("validation_failed", "'mode' must be 'live' or 'demo'", 422);
    }
    const isDemo = rawMode === "demo";
    const now = isoNow();
    const runId = state.nextRunId++;
    const results = connector.check_modules.map(module => {
      const testRow = state.tests.find(item => item.id === module);
      const status = testRow?.raw_status === "failing" ? "fail" : "pass";
      if (testRow && !isDemo) {
        testRow.last_run_at = now;
        testRow.is_demo_only = false;
        if (testRow.raw_status === "awaiting_first_run") {
          testRow.raw_status = "passing";
          testRow.passing_count = 2;
          testRow.total_count = 2;
          testRow.summary = `${testRow.title} verified on ${now.slice(0, 10)}`;
        }
      }
      return {
        control_id: testRow?.controls[0]?.control_id ?? "CC6.1",
        check_module: module,
        status,
        checked_at: now,
        error: null,
        summary: testRow?.summary || `${module} completed`,
      };
    });
    if (!isDemo) {
      connector.last_sync_at = now;
      connector.last_real_check_at = now;
      connector.state = "verified";
      connector.check_counts = {
        total: connector.check_modules.length,
        monitored: connector.check_modules.length,
        passing: results.filter(row => row.status === "pass").length,
        failing: results.filter(row => row.status === "fail").length,
        errored: 0,
      };
    }
    return json({
      provider: providerId,
      mode: rawMode,
      is_demo: isDemo,
      run: {
        id: runId,
        run_key: `${isDemo ? "demo" : "manual"}-${providerId}-${runId}`,
        trigger: isDemo ? "demo" : "manual",
        started_at: now,
        finished_at: now,
        status: "completed",
        checks_attempted: results.length,
        checks_completed: results.length,
      },
      has_errors: false,
      snapshots_recorded: results.length,
      check_modules: [...connector.check_modules],
      counts: {
        pass: results.filter(row => row.status === "pass").length,
        fail: results.filter(row => row.status === "fail").length,
        check_failed: 0,
      },
      results,
    });
  }

  // ------------------------------------------------ Audit Package & PBC Seeding
  const auditSeedMatch = /^\/api\/v1\/audits\/([^/]+)\/seed-requests$/.exec(path);
  if (auditSeedMatch && upperMethod === "POST") {
    if (!actor.permissions.has("audits:write")) {
      return fail("forbidden", `Role '${actor.role}' lacks permission 'audits:write'`, 403);
    }
    const auditId = decodeURIComponent(auditSeedMatch[1]!);
    const existing = state.seededAudits.get(auditId);
    if (existing) {
      return json({
        created_count: 0,
        skipped_count: existing.length,
        audit: shapeSeededAudit(auditId, existing),
      });
    }
    const seeded: FakeAuditRequest[] = [
      { id: 1, code: "IR-001", title: "Evidence for 1.2.1: Network security control configuration standards", control_id: "pci-dss-4-1.2.1", status: "accepted" },
      { id: 2, code: "IR-002", title: "Evidence for 3.2.1: Account data storage is minimized", control_id: "pci-dss-4-3.2.1", status: "open" },
      { id: 3, code: "IR-003", title: "Evidence for 8.4.2: Multi-factor authentication for all access", control_id: "pci-dss-4-8.4.2", status: "open" },
      { id: 4, code: "IR-004", title: "Evidence for 8.3.6: Minimum password complexity when a password is the only factor", control_id: "pci-dss-4-8.3.6", status: "open" },
      { id: 5, code: "IR-005", title: "Evidence for 9.1.1: Security policies and procedures for Requirement 9", control_id: "pci-dss-4-9.1.1", status: "open" },
    ];
    state.seededAudits.set(auditId, seeded);
    return json({
      created_count: 4,
      skipped_count: 1,
      audit: shapeSeededAudit(auditId, seeded),
    });
  }

  const auditExportMatch = /^\/api\/v1\/audits\/([^/]+)\/export$/.exec(path);
  if (auditExportMatch && upperMethod === "GET") {
    if (!actor.permissions.has("audits:read") && !actor.permissions.has("audits:review_assigned")) {
      return fail("forbidden", `Role '${actor.role}' cannot export audit packages`, 403);
    }
    const auditId = decodeURIComponent(auditExportMatch[1]!);
    const safeSlug = auditId.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-|-$/g, "") || "audit";
    return new Response(new Blob([MINIMAL_ZIP_BYTES], { type: "application/zip" }), {
      status: 200,
      headers: {
        "Content-Type": "application/zip",
        "Content-Disposition": `attachment; filename="vestra-audit-${safeSlug}-package.zip"`,
      },
    });
  }

  const auditFileMatch = /^\/api\/v1\/audits\/([^/]+)\/requests\/(\d+)\/files\/(\d+)$/.exec(path);
  if (auditFileMatch && upperMethod === "GET") {
    if (!actor.permissions.has("audits:read") && !actor.permissions.has("audits:review_assigned")) {
      return fail("forbidden", `Role '${actor.role}' cannot download audit request files`, 403);
    }
    const fileId = auditFileMatch[3]!;
    const sampleBody = `Vestra sample audit evidence artifact #${fileId} (design preview only).\n`;
    return new Response(new Blob([sampleBody], { type: "text/plain;charset=utf-8" }), {
      status: 200,
      headers: {
        "Content-Type": "text/plain;charset=utf-8",
        "Content-Disposition": `attachment; filename="vestra-audit-file-${fileId}.txt"`,
      },
    });
  }

  // ------------------------------------------------ Public Trust Center Access
  const publicNdaMatch = /^\/api\/v1\/public\/trust\/([^/]+)\/nda$/.exec(path);
  if (publicNdaMatch && upperMethod === "GET") {
    const slug = decodeURIComponent(publicNdaMatch[1]!);
    if (isUnknownPublicSlug(slug)) return fail("not_found", "Trust Center not found", 404);
    return json({
      nda: {
        require_nda: state.nda.require_nda,
        title: state.nda.title,
        version: state.nda.version,
        body: state.nda.body,
        body_sha256: state.nda.body_sha256,
      },
    });
  }

  const publicReqMatch = /^\/api\/v1\/public\/trust\/([^/]+)\/requests$/.exec(path);
  if (publicReqMatch && upperMethod === "POST") {
    const slug = decodeURIComponent(publicReqMatch[1]!);
    if (isUnknownPublicSlug(slug)) return fail("not_found", "Trust Center not found", 404);
    const requesterName = String(body.requester_name ?? "").trim();
    const requesterEmail = String(body.requester_email ?? "").trim().toLowerCase();
    const company = String(body.company ?? "").trim();
    const reason = String(body.reason ?? "").trim();
    const requestedDocIds = Array.isArray(body.requested_document_ids)
      ? body.requested_document_ids.map(item => String(item).trim()).filter(Boolean)
      : [];
    const ndaAccepted = Boolean(body.nda_accepted);

    if (!requesterName) return fail("validation_failed", "Requester name is required", 422);
    if (!requesterEmail || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(requesterEmail)) {
      return fail("validation_failed", "Enter a valid email address", 422);
    }
    if (!company) return fail("validation_failed", "Company name is required", 422);
    if (requestedDocIds.length === 0) {
      return fail("validation_failed", "Select at least one document to request", 422);
    }
    if (state.nda.require_nda && !ndaAccepted) {
      return fail("validation_failed", "You must accept the confidentiality agreement before requesting access", 422);
    }

    const now = isoNow();
    const requestId = `tar_${String(state.nextRequestId++).padStart(6, "0")}`;
    state.accessRequests.unshift({
      id: requestId,
      requester_name: requesterName,
      requester_email: requesterEmail,
      company,
      reason,
      requested_document_ids: [...new Set(requestedDocIds)],
      nda_version: ndaAccepted ? state.nda.version : null,
      nda_sha256: ndaAccepted ? state.nda.body_sha256 : null,
      nda_accepted_at: ndaAccepted ? now : null,
      status: "pending",
      decided_by_user_id: null,
      decided_by_name: null,
      decided_at: null,
      decision_note: "",
      created_at: now,
    });
    return json({ request_id: requestId, status: "pending", submitted_at: now }, 201);
  }

  const publicShareFileMatch = /^\/api\/v1\/public\/trust\/([^/]+)\/share\/([^/]+)\/files\/(\d+)$/.exec(path);
  if (publicShareFileMatch && upperMethod === "GET") {
    const slug = decodeURIComponent(publicShareFileMatch[1]!);
    const rawToken = decodeURIComponent(publicShareFileMatch[2]!);
    const fileId = Number(publicShareFileMatch[3]!);
    if (isUnknownPublicSlug(slug)) return fail("not_found", "Trust Center not found", 404);
    const token = state.shareTokens.find(item => item.raw_token === rawToken);
    if (!token) return fail("not_found", "This share link is invalid, expired, or has been revoked", 404);
    if (token.revoked_at) return fail("forbidden", "This share link has been revoked", 403);
    if (Date.parse(token.expires_at) <= Date.now()) return fail("forbidden", "This share link has expired", 403);
    if (token.download_count >= token.max_downloads) return fail("forbidden", "Download limit reached for this share link", 403);
    const doc = token.allowed_document_ids
      .map(docId => TRUST_DOCUMENTS[docId])
      .find(item => item?.files.some(file => file.file_id === fileId));
    const fileMeta = doc?.files.find(file => file.file_id === fileId);
    if (!fileMeta) return fail("not_found", "File not available on this share link", 404);
    token.download_count += 1;
    const sampleBytes = new TextEncoder().encode(`Vestra sample shared document: ${fileMeta.filename}\n`);
    return new Response(new Blob([sampleBytes], { type: fileMeta.content_type }), {
      status: 200,
      headers: {
        "Content-Type": fileMeta.content_type,
        "Content-Disposition": `attachment; filename="${fileMeta.filename}"`,
      },
    });
  }

  const publicShareMatch = /^\/api\/v1\/public\/trust\/([^/]+)\/share\/([^/]+)$/.exec(path);
  if (publicShareMatch && upperMethod === "GET") {
    const slug = decodeURIComponent(publicShareMatch[1]!);
    const rawToken = decodeURIComponent(publicShareMatch[2]!);
    if (isUnknownPublicSlug(slug)) return fail("not_found", "Trust Center not found", 404);
    const token = state.shareTokens.find(item => item.raw_token === rawToken);
    if (!token) return fail("not_found", "This share link is invalid, expired, or has been revoked", 404);
    if (token.revoked_at) return fail("forbidden", "This share link has been revoked", 403);
    if (Date.parse(token.expires_at) <= Date.now()) return fail("forbidden", "This share link has expired", 403);
    const requestRow = state.accessRequests.find(item => item.id === token.request_id);
    if (!requestRow || requestRow.status !== "approved") {
      return fail("forbidden", "This share link has been revoked", 403);
    }
    const documents = token.allowed_document_ids.map(docId => {
      const known = TRUST_DOCUMENTS[docId];
      if (known) return known;
      return {
        id: docId,
        title: `Shared document (${docId})`,
        category: "Compliance evidence",
        description: "Published Trust Center artifact.",
        expires_at: null,
        files: [],
      };
    });
    return json({
      company_name: "Vestra Sample Org",
      expires_at: token.expires_at,
      max_downloads: token.max_downloads,
      download_count: token.download_count,
      remaining_downloads: Math.max(0, token.max_downloads - token.download_count),
      documents,
    });
  }

  // ------------------------------------------------ Operator Trust Center NDA & Queue
  if (path === "/api/v1/trust-center/nda" && upperMethod === "GET") {
    if (!actor.permissions.has("trust_center:read")) {
      return fail("forbidden", `Role '${actor.role}' cannot view the Trust Center NDA`, 403);
    }
    return json({ nda: { ...state.nda } });
  }

  if (path === "/api/v1/trust-center/nda" && upperMethod === "PUT") {
    if (!actor.permissions.has("trust_center:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot edit the Trust Center NDA`, 403);
    }
    const title = String(body.title ?? "").trim();
    const ndaBody = String(body.body ?? "").trim();
    const requireNda = body.require_nda === undefined ? true : Boolean(body.require_nda);
    if (!title) return fail("validation_failed", "NDA title is required", 422);
    if (!ndaBody) return fail("validation_failed", "NDA body is required", 422);
    const nextVersion = state.nda.version + 1;
    state.nda = {
      id: `nda_v${nextVersion}`,
      version: nextVersion,
      title,
      body: ndaBody,
      body_sha256: DEFAULT_NDA_SHA256,
      require_nda: requireNda,
      updated_by_user_id: actor.id,
      updated_at: isoNow(),
      is_default: false,
    };
    return json({ nda: { ...state.nda } });
  }

  if (path === "/api/v1/trust-center/access-requests" && upperMethod === "GET") {
    if (!actor.permissions.has("trust_center:read")) {
      return fail("forbidden", `Role '${actor.role}' cannot view Trust Center access requests`, 403);
    }
    const statusFilter = parsed.searchParams.get("status");
    const list = statusFilter
      ? state.accessRequests.filter(item => item.status === statusFilter)
      : state.accessRequests;
    return json({ requests: list.map(shapeTrustAccessRequest) });
  }

  const trustDecisionMatch = /^\/api\/v1\/trust-center\/access-requests\/([^/]+)\/(approve|deny|revoke)$/.exec(path);
  if (trustDecisionMatch && upperMethod === "POST") {
    if (!actor.permissions.has("trust_center:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot manage Trust Center access requests`, 403);
    }
    const reqId = decodeURIComponent(trustDecisionMatch[1]!);
    const action = trustDecisionMatch[2]!;
    const found = state.accessRequests.find(item => item.id === reqId);
    if (!found) return fail("not_found", `No access request '${reqId}'`, 404);
    const note = typeof body.note === "string" ? body.note.trim() : "";
    const now = isoNow();

    if (action === "approve") {
      if (found.status !== "pending") {
        return fail("conflict", `Only a pending access request can be approved. Current status is '${found.status}'.`, 409);
      }
      const expiresDays = typeof body.expires_days === "number" ? body.expires_days : 14;
      const maxDownloads = typeof body.max_downloads === "number" ? body.max_downloads : 25;
      if (!Number.isInteger(expiresDays) || expiresDays < 1 || expiresDays > 365) {
        return fail("validation_failed", "Expiration must be between 1 and 365 days", 422);
      }
      if (!Number.isInteger(maxDownloads) || maxDownloads < 1 || maxDownloads > 1000) {
        return fail("validation_failed", "Download limit must be between 1 and 1000", 422);
      }
      const expiresAt = addDaysIso(expiresDays);
      const tokenSeq = state.nextTokenId++;
      const rawToken = `share_tok_${reqId}_${tokenSeq}`;
      state.shareTokens.unshift({
        id: `tst_${String(tokenSeq).padStart(6, "0")}`,
        request_id: found.id,
        raw_token: rawToken,
        allowed_document_ids: [...found.requested_document_ids],
        expires_at: expiresAt,
        max_downloads: maxDownloads,
        download_count: 0,
        revoked_at: null,
        created_at: now,
      });
      found.status = "approved";
      found.decided_by_user_id = actor.id;
      found.decided_by_name = actor.name;
      found.decided_at = now;
      found.decision_note = note;
      return json({
        request: shapeTrustAccessRequest(found),
        share_token: rawToken,
        share_path: `/trust/${state.trustSlug}?share=${rawToken}`,
        expires_at: expiresAt,
      });
    }

    if (action === "deny") {
      if (found.status !== "pending") {
        return fail("conflict", `Only a pending access request can be denied. Current status is '${found.status}'.`, 409);
      }
      found.status = "denied";
      found.decided_by_user_id = actor.id;
      found.decided_by_name = actor.name;
      found.decided_at = now;
      found.decision_note = note;
      return json({ request: shapeTrustAccessRequest(found) });
    }

    // action === "revoke"
    if (found.status !== "approved") {
      return fail("conflict", `Only an approved access request can be revoked. Current status is '${found.status}'.`, 409);
    }
    for (const token of state.shareTokens) {
      if (token.request_id === found.id && token.revoked_at === null) {
        token.revoked_at = now;
      }
    }
    found.status = "revoked";
    found.decided_by_user_id = actor.id;
    found.decided_by_name = actor.name;
    found.decided_at = now;
    found.decision_note = note;
    return json({ request: shapeTrustAccessRequest(found) });
  }

  return null;
}

/** Fetch-compatible handler wrapper for composition in `combinedFetch` and `designPreview.ts`. */
export async function mvpHandler(input: string, init?: RequestInit): Promise<Response> {
  const method = (init?.method ?? "GET").toUpperCase();
  const response = handleMvpRequest(method, String(input), init?.body);
  if (response) return response;
  return fail("not_found", `No fake MVP route for ${method} ${String(input)}`, 404);
}
