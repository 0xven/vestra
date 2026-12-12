/**
 * In-memory stand-in for the Wave 2 Vestra API endpoints:
 *   - Cross-Framework Common Controls (/api/v1/common-controls*)
 *   - Per-connector sync schedules (/api/v1/integrations/schedules*)
 *   - Inbound webhooks & delivery audit log (/api/v1/integrations/webhooks*)
 *   - Remediation tickets (/api/v1/remediation-tickets*)
 *   - Outbound Slack drift alerts (/api/v1/integrations/alerts/slack)
 *   - Vestra MCP Studio catalog, scoped tokens, and playground (/api/v1/mcp/*)
 *   - Live OpenAPI 3.1.0 specification (/api/v1/openapi.json)
 *
 * Kept strictly browser-safe (no test-runner imports) so `dev/designPreview.ts`
 * can load it in the browser.
 */

import { readActingAs } from "./actingAs";
import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { currentRole, permissionsForRole } from "./fakeRoles";

export type FakeWave2Response = Response;

const ORG_ID = "org-1";
const BASE_URL = "http://127.0.0.1:8000";
const NOW = "2026-10-30T10:00:00Z";

const KNOWN_PROVIDERS = new Set([
  "entra", "github", "cloudflare", "aws", "okta", "gws", "jira", "slack",
  "gcp", "azure", "digitalocean", "vercel", "kubernetes",
  "auth0", "jumpcloud", "onelogin", "gitlab", "bitbucket", "circleci",
  "fastly", "datadog", "sentry", "snyk", "crowdstrike", "sentinelone",
  "wiz", "kandji", "jamf", "bamboohr", "rippling",
  "linear", "pagerduty", "snowflake", "mongodb_atlas", "stripe", "mcp",
]);

const VALID_CADENCES = new Set(["manual", "hourly", "every_6h", "daily"]);
const CADENCE_HOURS: Record<string, number> = { hourly: 1, every_6h: 6, daily: 24 };
const VALID_TICKET_STATUSES = new Set(["open", "in_progress", "resolved", "dismissed"]);
const VALID_TICKET_PROVIDERS = new Set(["jira", "vestra"]);
const VALID_ALERT_SEVERITIES = new Set(["info", "warning", "high", "critical"]);
const VALID_READINESS_FILTERS = new Set(["ready", "partial", "gap", "unmapped", "excluded"]);
const VALID_MCP_SCOPES = new Set(["read_only", "compliance_ops"]);

interface FakeControlMeta {
  id: string;
  code: string;
  title: string;
  framework_id: string;
  framework_name: string;
  implementation_status: "not_started" | "in_progress" | "implemented" | "not_applicable";
  readiness: "ready" | "partial" | "gap" | "unproven" | "excluded";
  monitoring_state: "manual" | "declared_only" | "awaiting_first_run" | "passing" | "failing" | "check_failed" | "stale" | "unknown";
  check_modules: string[];
  proving_evidence_count: number;
  proving_policy_count: number;
  in_scope: boolean;
  proving_documents: Array<{ id: string; title: string; status: string; expires_at: string | null }>;
  proving_policies: Array<{ id: string; title: string; status: string }>;
}

interface FakeCommonControlRow {
  id: string;
  org_id: string;
  code: string;
  title: string;
  domain: string;
  description: string;
  owner_user_id: string | null;
  origin: "user" | "catalog" | "sample";
  created_at: string;
  updated_at: string;
  control_ids: string[];
}

interface FakeScheduleRow {
  provider_id: string;
  cadence: "manual" | "hourly" | "every_6h" | "daily";
  enabled: boolean;
  alert_on_failure: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  updated_by_user_id: string | null;
  updated_at: string;
}

interface FakeWebhookRow {
  id: string;
  provider_id: string;
  label: string;
  secret_hint: string;
  active: boolean;
  event_count: number;
  last_received_at: string | null;
  created_by_user_id: string | null;
  created_at: string;
  revoked_at: string | null;
}

interface FakeWebhookDeliveryRow {
  id: number;
  webhook_id: string;
  provider_id: string;
  event_type: string;
  signature_valid: boolean;
  status: string;
  summary: string;
  received_at: string;
}

interface FakeTicketRow {
  id: string;
  test_id: string;
  resource_key: string;
  provider: "jira" | "vestra";
  external_key: string;
  external_url: string;
  title: string;
  status: "open" | "in_progress" | "resolved" | "dismissed";
  is_demo: boolean;
  created_by_user_id: string | null;
  created_by_name: string;
  created_at: string;
  updated_at: string;
}

interface FakeMcpTokenRow {
  id: string;
  org_id: string;
  name: string;
  token_prefix: string;
  scope: "read_only" | "compliance_ops";
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_by_user_id: string | null;
  created_by_name: string;
  created_at: string;
}

interface Wave2State {
  commonControls: FakeCommonControlRow[];
  schedules: Map<string, FakeScheduleRow>;
  webhooks: FakeWebhookRow[];
  deliveries: FakeWebhookDeliveryRow[];
  tickets: FakeTicketRow[];
  mcpTokens: FakeMcpTokenRow[];
  nextCcSeq: number;
  nextWebhookSeq: number;
  nextDeliveryId: number;
  nextTicketSeq: number;
  nextTokenSeq: number;
}

const DOC_IAM_REVIEW = {
  id: "doc-iam-mfa-2026",
  title: "Workforce MFA Enrollment Audit Export",
  status: "current",
  expires_at: "2027-06-30T00:00:00Z",
};
const DOC_NET_ARCH = {
  id: "network-diagram",
  title: "Cardholder Data Network Architecture",
  status: "current",
  expires_at: "2027-01-31T00:00:00Z",
};
const POL_ACCESS = { id: "access-control-policy", title: "Access Control Policy", status: "published" };
const POL_CHANGE = { id: "change-management-policy", title: "Change Management Policy", status: "published" };
const POL_LOGGING = { id: "logging-monitoring-policy", title: "Logging and Monitoring Policy", status: "published" };

const CONTROL_CATALOG: FakeControlMeta[] = [
  {
    id: "pci-dss-4-1.2.1",
    code: "1.2.1",
    title: "Network security control configuration standards",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "manual",
    check_modules: [],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_NET_ARCH],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "pci-dss-4-3.2.1",
    code: "3.2.1",
    title: "Account data storage is minimized",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "not_started",
    readiness: "gap",
    monitoring_state: "manual",
    check_modules: [],
    proving_evidence_count: 0,
    proving_policy_count: 0,
    in_scope: true,
    proving_documents: [],
    proving_policies: [],
  },
  {
    id: "pci-dss-4-3.5.1",
    code: "3.5.1",
    title: "Stored account data is rendered unreadable using strong cryptography",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["aws_rds_encryption"],
    proving_evidence_count: 0,
    proving_policy_count: 0,
    in_scope: true,
    proving_documents: [],
    proving_policies: [],
  },
  {
    id: "pci-dss-4-4.2.1",
    code: "4.2.1",
    title: "Strong cryptography and security protocols protect transmissions over open networks",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["cloudflare_tls_minimum", "cloudflare_always_use_https"],
    proving_evidence_count: 0,
    proving_policy_count: 0,
    in_scope: true,
    proving_documents: [],
    proving_policies: [],
  },
  {
    id: "pci-dss-4-6.2.1",
    code: "6.2.1",
    title: "Bespoke and custom software are developed securely with peer review",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "failing",
    check_modules: ["github_branch_protection"],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_CHANGE],
  },
  {
    id: "pci-dss-4-6.4.2",
    code: "6.4.2",
    title: "Automated technical solution detects and prevents web-based attacks",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "not_started",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["cloudflare_waf_managed_rules"],
    proving_evidence_count: 0,
    proving_policy_count: 0,
    in_scope: true,
    proving_documents: [],
    proving_policies: [],
  },
  {
    id: "pci-dss-4-6.5.1",
    code: "6.5.1",
    title: "Changes to all system components follow formal change control procedures",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["jira_change_tracking"],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_CHANGE],
  },
  {
    id: "pci-dss-4-7.2.4",
    code: "7.2.4",
    title: "User accounts and related access privileges are reviewed at least every six months",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["entra_privileged_roles", "okta_admin_roles", "gws_super_admins"],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_IAM_REVIEW],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "pci-dss-4-7.3.1",
    code: "7.3.1",
    title: "Access control systems restrict access based on need to know and deny all by default",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "not_started",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["aws_s3_public_access"],
    proving_evidence_count: 0,
    proving_policy_count: 0,
    in_scope: true,
    proving_documents: [],
    proving_policies: [],
  },
  {
    id: "pci-dss-4-8.2.6",
    code: "8.2.6",
    title: "Inactive user accounts are removed or disabled within 90 days of inactivity",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["entra_stale_accounts", "okta_inactive_users"],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_IAM_REVIEW],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "pci-dss-4-8.3.6",
    code: "8.3.6",
    title: "Minimum password length and complexity requirements are enforced",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["entra_password_policy"],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "pci-dss-4-8.4.2",
    code: "8.4.2",
    title: "Multi-factor authentication is implemented for all access into the cardholder environment",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "failing",
    check_modules: ["entra_mfa_coverage", "aws_iam_mfa_root", "okta_mfa_enforcement", "gws_two_step_verification"],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_IAM_REVIEW],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "pci-dss-4-8.4.3",
    code: "8.4.3",
    title: "Multi-factor authentication is implemented for all remote network access",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["entra_conditional_access", "okta_mfa_enforcement"],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_IAM_REVIEW],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "pci-dss-4-9.1.1",
    code: "9.1.1",
    title: "Security policies and procedures for Requirement 9 are documented and in use",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "not_started",
    readiness: "gap",
    monitoring_state: "manual",
    check_modules: [],
    proving_evidence_count: 0,
    proving_policy_count: 0,
    in_scope: true,
    proving_documents: [],
    proving_policies: [],
  },
  {
    id: "pci-dss-4-10.2.1",
    code: "10.2.1",
    title: "Audit logs are enabled and active for all system components and cardholder data",
    framework_id: `pci-dss-4::${ORG_ID}`,
    framework_name: "PCI DSS v4.0.1",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["aws_cloudtrail_enabled"],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_LOGGING],
  },
  {
    id: "soc2-CC1.1",
    code: "CC1.1",
    title: "The entity demonstrates a commitment to integrity and ethical values",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: [],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "soc2-CC6.1",
    code: "CC6.1",
    title: "Logical access security software, infrastructure, and architectures protect information assets",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: [
      "entra_mfa_coverage",
      "entra_password_policy",
      "github_org_two_factor",
      "github_secret_scanning",
      "aws_iam_mfa_root",
      "aws_rds_encryption",
      "okta_mfa_enforcement",
      "gws_two_step_verification",
      "slack_workspace_security",
    ],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_IAM_REVIEW],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "soc2-CC6.2",
    code: "CC6.2",
    title: "Prior to issuing credentials, the entity registers and authorizes new users and removes access when no longer required",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["entra_stale_accounts", "okta_inactive_users"],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_IAM_REVIEW],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "soc2-CC6.3",
    code: "CC6.3",
    title: "Role-based access and least privilege govern authorization, modification, and removal of access",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["entra_privileged_roles", "okta_admin_roles", "gws_super_admins"],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_IAM_REVIEW],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "soc2-CC6.6",
    code: "CC6.6",
    title: "Logical access security measures protect against threats from sources outside system boundaries",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["entra_conditional_access", "cloudflare_waf_managed_rules", "aws_s3_public_access"],
    proving_evidence_count: 1,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [DOC_NET_ARCH],
    proving_policies: [POL_ACCESS],
  },
  {
    id: "soc2-CC6.7",
    code: "CC6.7",
    title: "Transmission and movement of information are restricted to authorized users and protected in transit",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["cloudflare_tls_minimum", "cloudflare_always_use_https"],
    proving_evidence_count: 0,
    proving_policy_count: 0,
    in_scope: true,
    proving_documents: [],
    proving_policies: [],
  },
  {
    id: "soc2-CC7.1",
    code: "CC7.1",
    title: "Configuration and vulnerability detection procedures identify new vulnerabilities promptly",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["github_dependabot_alerts"],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_CHANGE],
  },
  {
    id: "soc2-CC7.2",
    code: "CC7.2",
    title: "System components are monitored for anomalies indicative of malicious acts or failures",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "in_progress",
    readiness: "gap",
    monitoring_state: "awaiting_first_run",
    check_modules: ["aws_cloudtrail_enabled"],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_LOGGING],
  },
  {
    id: "soc2-CC8.1",
    code: "CC8.1",
    title: "Infrastructure, data, software, and procedure changes are authorized, tested, and approved",
    framework_id: `soc2::${ORG_ID}`,
    framework_name: "SOC 2",
    implementation_status: "implemented",
    readiness: "ready",
    monitoring_state: "passing",
    check_modules: ["github_branch_protection", "jira_change_tracking"],
    proving_evidence_count: 0,
    proving_policy_count: 1,
    in_scope: true,
    proving_documents: [],
    proving_policies: [POL_CHANGE],
  },
];

const CONTROL_BY_ID = new Map(CONTROL_CATALOG.map(item => [item.id, item]));
const CONTROLS_BY_CODE = new Map<string, string[]>();
for (const ctrl of CONTROL_CATALOG) {
  const existing = CONTROLS_BY_CODE.get(ctrl.code) ?? [];
  existing.push(ctrl.id);
  CONTROLS_BY_CODE.set(ctrl.code, existing);
}

const DEFAULT_COMMON_CONTROL_TEMPLATES: ReadonlyArray<{
  code: string;
  title: string;
  domain: string;
  description: string;
  control_codes: readonly string[];
}> = [
  {
    code: "CC-IAM-01",
    title: "Multi-Factor Authentication Enforcement",
    domain: "Identity & Access",
    description: "Enforce phishing-resistant or strong multi-factor authentication for all interactive workforce, administrative, and remote access.",
    control_codes: ["8.4.2", "CC6.1"],
  },
  {
    code: "CC-IAM-02",
    title: "Conditional Access & Perimeter Enforcement",
    domain: "Identity & Access",
    description: "Require risk-aware conditional access policies across cloud applications and remote access boundaries.",
    control_codes: ["8.4.3", "CC6.6"],
  },
  {
    code: "CC-IAM-03",
    title: "Privileged Access & Least Privilege Review",
    domain: "Identity & Access",
    description: "Restrict administrative privileges to active authorized personnel and review privileged assignments on a recurring cadence.",
    control_codes: ["7.2.4", "CC6.3"],
  },
  {
    code: "CC-IAM-04",
    title: "Inactive Account Deprovisioning",
    domain: "Identity & Access",
    description: "Promptly disable or remove dormant, terminated, and stale accounts to eliminate orphaned access paths.",
    control_codes: ["8.2.6", "CC6.2"],
  },
  {
    code: "CC-IAM-05",
    title: "Password Complexity & Authentication Standards",
    domain: "Identity & Access",
    description: "Enforce minimum password length, complexity, and lockout protections wherever password-based authentication is permitted.",
    control_codes: ["8.3.6", "CC6.1"],
  },
  {
    code: "CC-SDLC-01",
    title: "Source Code Review & Change Management",
    domain: "Code & SDLC",
    description: "Require peer review, status checks, and tracked approvals before production code or infrastructure changes are merged and deployed.",
    control_codes: ["6.2.1", "6.5.1", "CC8.1"],
  },
  {
    code: "CC-NET-01",
    title: "Encryption in Transit & Edge TLS",
    domain: "Network & Edge",
    description: "Protect all data transmitted over public and untrusted networks with TLS 1.2 or higher and mandatory HTTPS enforcement.",
    control_codes: ["4.2.1", "CC6.7"],
  },
  {
    code: "CC-NET-02",
    title: "Web Application Firewall & Public Access Controls",
    domain: "Network & Edge",
    description: "Inspect public web traffic with managed WAF rulesets and block unintended public exposure on cloud storage and network boundaries.",
    control_codes: ["6.4.2", "7.3.1", "CC6.6"],
  },
  {
    code: "CC-LOG-01",
    title: "Audit Logging & Security Monitoring",
    domain: "Logging & Operations",
    description: "Capture tamper-evident audit logs across production infrastructure and continuously monitor for anomalous activity.",
    control_codes: ["10.2.1", "CC7.2"],
  },
  {
    code: "CC-DATA-01",
    title: "Data at Rest Encryption & Vulnerability Detection",
    domain: "Data & Vulnerability",
    description: "Encrypt sensitive data at rest with managed keys and continuously scan repositories and dependencies for security vulnerabilities.",
    control_codes: ["3.5.1", "CC6.1", "CC7.1"],
  },
];

const READ_ONLY_ANNOTATIONS = (title: string) => ({
  title,
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

const OPS_ANNOTATIONS = (title: string) => ({
  title,
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: true,
});

const MCP_TOOLS_CATALOG = [
  {
    name: "list_frameworks_readiness",
    description: "Return derived compliance readiness across PCI DSS and SOC 2 frameworks using only verified non-demo checks and non-sample evidence.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("List framework readiness"),
    inputSchema: {
      type: "object",
      properties: {
        framework_id: { type: "string", description: "Optional framework id or key filter (for example 'pci-dss-4' or 'soc2')." },
      },
      additionalProperties: false,
    },
    example_args: {},
  },
  {
    name: "list_failing_tests",
    description: "List failing or errored automated compliance checks and internal monitors with truth-boundary provenance flags.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("List failing tests"),
    inputSchema: {
      type: "object",
      properties: {
        framework: { type: "string", description: "Optional framework filter (for example 'pci-dss-4' or 'soc2')." },
        provider: { type: "string", description: "Optional connector provider id (for example 'entra', 'github', 'cloudflare')." },
        kind: { type: "string", enum: ["vendor_check", "internal_monitor"], description: "Optional test kind filter." },
        include_stale: { type: "boolean", description: "Include stale tests in addition to failing and check_failed tests." },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Maximum number of tests to return (default 50)." },
      },
      additionalProperties: false,
    },
    example_args: { include_stale: false },
  },
  {
    name: "get_test_remediation",
    description: "Get detailed remediation steps, failing entities, active exceptions, and recent evidence snapshots for a single compliance test.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("Get test remediation"),
    inputSchema: {
      type: "object",
      properties: {
        test_id: { type: "string", description: "Test identifier (check module name or monitor id)." },
      },
      required: ["test_id"],
      additionalProperties: false,
    },
    example_args: { test_id: "entra_mfa_coverage" },
  },
  {
    name: "list_controls_status",
    description: "List controls with derived readiness, implementation status, owner, and proving artifact counts, filtered by framework or readiness.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("List controls status"),
    inputSchema: {
      type: "object",
      properties: {
        framework_id: { type: "string", description: "Optional framework id or short key ('pci-dss-4' or 'soc2')." },
        readiness: { type: "string", enum: ["ready", "partial", "gap", "unproven", "excluded"], description: "Optional derived readiness filter." },
        implementation_status: { type: "string", enum: ["not_started", "in_progress", "implemented", "not_applicable"], description: "Optional implementation status filter." },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Maximum number of controls to return (default 50, max 100)." },
      },
      additionalProperties: false,
    },
    example_args: { readiness: "gap", limit: 20 },
  },
  {
    name: "list_connectors_health",
    description: "Return live connector configuration state, diagnostic test results, and real check pass/fail counts without exposing any secrets.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("List connectors health"),
    inputSchema: {
      type: "object",
      properties: {
        provider: { type: "string", description: "Optional provider id filter." },
      },
      additionalProperties: false,
    },
    example_args: {},
  },
  {
    name: "search_evidence_and_policies",
    description: "Search organization policies, evidence documents, and answer library entries by keyword while flagging sample data and proof eligibility.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("Search evidence and policies"),
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Search query string." },
        types: { type: "array", items: { type: "string", enum: ["document", "policy", "answer"] }, description: "Optional list of record types to search." },
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Maximum number of matches to return (default 20, max 50)." },
      },
      required: ["query"],
      additionalProperties: false,
    },
    example_args: { query: "access control", limit: 10 },
  },
  {
    name: "get_audit_readiness_summary",
    description: "Summarize active audits, open or rejected PBC information requests, framework readiness, and workspace onboarding progress.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("Get audit readiness summary"),
    inputSchema: {
      type: "object",
      properties: {
        audit_id: { type: "string", description: "Optional audit id to focus the summary on a single audit." },
      },
      additionalProperties: false,
    },
    example_args: {},
  },
  {
    name: "list_common_controls",
    description: "List cross-framework common controls with derived readiness, mapped framework requirements, and deduplicated proving artifacts.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("List common controls"),
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Optional domain filter." },
      },
      additionalProperties: false,
    },
    example_args: {},
  },
  {
    name: "get_connector_setup_guide",
    description: "Return setup steps, required read-only scopes, and non-secret config field schema for a registered connector.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("Get connector setup guide"),
    inputSchema: {
      type: "object",
      properties: {
        provider_id: { type: "string", description: "Connector provider identifier." },
      },
      required: ["provider_id"],
      additionalProperties: false,
    },
    example_args: { provider_id: "github" },
  },
  {
    name: "list_monitored_resources",
    description: "List normalized monitored resources and passing or failing status across connected providers.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("List monitored resources"),
    inputSchema: {
      type: "object",
      properties: {
        provider: { type: "string", description: "Optional provider filter." },
      },
      additionalProperties: false,
    },
    example_args: {},
  },
  {
    name: "get_audit_package_manifest",
    description: "Inspect the non-demo audit evidence manifest and SHA-256 checksum coverage for an audit.",
    required_scope: "read_only" as const,
    annotations: READ_ONLY_ANNOTATIONS("Get audit package manifest"),
    inputSchema: {
      type: "object",
      properties: {
        audit_id: { type: "string", description: "Target audit identifier." },
      },
      required: ["audit_id"],
      additionalProperties: false,
    },
    example_args: { audit_id: "audit-pci-2026" },
  },
  {
    name: "trigger_connector_sync",
    description: "Trigger a compliance check sync for a registered connector provider. Requires compliance_ops scope.",
    required_scope: "compliance_ops" as const,
    annotations: OPS_ANNOTATIONS("Trigger connector sync"),
    inputSchema: {
      type: "object",
      properties: {
        provider: { type: "string", description: "Registered connector provider id (for example 'entra', 'github', 'cloudflare')." },
        mode: { type: "string", enum: ["live", "demo"], description: "Execution mode: 'live' (default) or 'demo' (blocked in production)." },
      },
      required: ["provider"],
      additionalProperties: false,
    },
    example_args: { provider: "github", mode: "live" },
  },
  {
    name: "create_remediation_ticket",
    description: "Create a tracked remediation ticket (external Jira issue when configured, or an audited Vestra security task) for a failing test. Requires compliance_ops scope.",
    required_scope: "compliance_ops" as const,
    annotations: OPS_ANNOTATIONS("Create remediation ticket"),
    inputSchema: {
      type: "object",
      properties: {
        test_id: { type: "string", description: "Failing test id to attach to the remediation ticket." },
        title: { type: "string", description: "Optional ticket summary (defaults to the test title)." },
        description: { type: "string", description: "Optional detailed remediation notes." },
        control_id: { type: "string", description: "Optional control code or id." },
        resource_key: { type: "string", description: "Optional failing resource identifier." },
        provider: { type: "string", enum: ["jira", "vestra"], description: "Ticket tracking provider: 'jira' or 'vestra'." },
        due_days: { type: "integer", minimum: 1, maximum: 365, description: "Due date offset in days (default 14)." },
      },
      additionalProperties: false,
    },
    example_args: { test_id: "entra_mfa_coverage", due_days: 7 },
  },
  {
    name: "test_connector_connection",
    description: "Run a read-only diagnostic probe using server-side saved credentials for a configured connector. Requires compliance_ops scope.",
    required_scope: "compliance_ops" as const,
    annotations: OPS_ANNOTATIONS("Test connector connection"),
    inputSchema: {
      type: "object",
      properties: {
        provider_id: { type: "string", description: "Registered connector provider id." },
      },
      required: ["provider_id"],
      additionalProperties: false,
    },
    example_args: { provider_id: "github" },
  },
  {
    name: "create_test_exception",
    description: "Create a time-boxed snooze exception (up to 90 days) for a failing monitored resource. Requires compliance_ops scope.",
    required_scope: "compliance_ops" as const,
    annotations: OPS_ANNOTATIONS("Create test exception"),
    inputSchema: {
      type: "object",
      properties: {
        test_id: { type: "string", description: "Test identifier." },
        resource_key: { type: "string", description: "Monitored resource key." },
        reason: { type: "string", description: "Justification and compensating control." },
        expires_days: { type: "integer", minimum: 1, maximum: 90, description: "Expiry in days (max 90)." },
      },
      required: ["test_id", "resource_key", "reason"],
      additionalProperties: false,
    },
    example_args: { test_id: "entra_mfa_coverage", resource_key: "user:u-svc-ops", reason: "Hardware key scheduled", expires_days: 14 },
  },
];

const MCP_RESOURCES = [
  {
    uri: "vestra://readiness",
    name: "Framework Readiness",
    description: "Derived PCI DSS and SOC 2 readiness plus unified test summary counts.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://tests/failing",
    name: "Failing Compliance Tests",
    description: "Current failing and check_failed vendor checks and internal monitors.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://connectors",
    name: "Live Connectors Health",
    description: "Non-secret health and check status for every registered connector.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://audits",
    name: "Audits and Open PBC Requests",
    description: "Active audit periods, open PBC information requests, and onboarding progress.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://common-controls",
    name: "Common Controls Matrix",
    description: "Canonical cross-framework common controls with derived readiness.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://connectors/catalog",
    name: "Connectors Setup Catalog",
    description: "Non-secret setup schemas, scopes, and registered check modules across all live connectors.",
    mimeType: "application/json",
  },
];

const MCP_RESOURCE_TEMPLATES = [
  {
    uriTemplate: "vestra://connectors/{provider_id}",
    name: "Connector Detail",
    description: "Live connector health, scopes, and check summary for a single provider.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "vestra://tests/{test_id}",
    name: "Test Detail and Remediation",
    description: "Entity findings, active exceptions, and remediation guidance for one test.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "vestra://frameworks/{framework_id}",
    name: "Framework Controls Readiness",
    description: "Controls and derived readiness metrics for a specific framework.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "vestra://common-controls/{code}",
    name: "Common Control Detail",
    description: "Mapped framework requirements and proving artifacts for a canonical common control.",
    mimeType: "application/json",
  },
];

const MCP_PROMPTS = [
  {
    name: "audit_gap_brief",
    description: "Generate an executive audit gap brief from live framework readiness, failing tests, and open PBC requests while separating real proof from demo/sample records.",
    arguments: [
      { name: "framework_id", description: "Optional framework id or key (for example 'pci-dss-4' or 'soc2').", required: false },
    ],
  },
  {
    name: "remediation_plan",
    description: "Generate a prioritized remediation plan for a specific failing compliance test using live failing entities, control mappings, and recommended remediation steps.",
    arguments: [
      { name: "test_id", description: "Compliance test id (check module name or monitor id).", required: true },
    ],
  },
  {
    name: "connector_onboarding_guide",
    description: "Produce a least-privilege connector onboarding runbook with required read-only scopes and post-sync verification steps.",
    arguments: [
      { name: "provider_id", description: "Connector provider identifier.", required: true },
    ],
  },
  {
    name: "cross_framework_gap_analysis",
    description: "Analyze overlapping PCI DSS and SOC 2 gaps via Common Controls to prioritize high-leverage remediation work.",
    arguments: [
      { name: "domain", description: "Optional security domain filter.", required: false },
    ],
  },
];

function isoNow(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function addHoursIso(hours: number): string {
  return new Date(Date.now() + hours * 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function addDaysIso(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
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

function activeActor() {
  const id = readActingAs();
  const user = [...FAKE_USERS, FAKE_AUDITOR].find(item => item.id === id) ?? FAKE_USERS[0]!;
  const role = currentRole(user.id, user.role);
  return { ...user, role, permissions: new Set(permissionsForRole(role)) };
}

function resolveControlIdsForCodes(codes: readonly string[]): string[] {
  const result: string[] = [];
  const seen = new Set<string>();
  for (const code of codes) {
    for (const cid of CONTROLS_BY_CODE.get(code) ?? []) {
      if (!seen.has(cid)) {
        seen.add(cid);
        result.push(cid);
      }
    }
  }
  return result;
}

function makeInitialState(): Wave2State {
  // Seed first 4 canonical common controls so the workspace starts realistic
  // while leaving 6 additional templates ready for POST /common-controls/seed.
  const initialTemplates = [
    DEFAULT_COMMON_CONTROL_TEMPLATES[0]!, // CC-IAM-01 (partial)
    DEFAULT_COMMON_CONTROL_TEMPLATES[1]!, // CC-IAM-02 (ready)
    DEFAULT_COMMON_CONTROL_TEMPLATES[5]!, // CC-SDLC-01 (partial)
    DEFAULT_COMMON_CONTROL_TEMPLATES[6]!, // CC-NET-01 (gap)
  ];
  const commonControls: FakeCommonControlRow[] = initialTemplates.map((tpl, idx) => ({
    id: `${tpl.code.toLowerCase()}::${ORG_ID}`,
    org_id: ORG_ID,
    code: tpl.code,
    title: tpl.title,
    domain: tpl.domain,
    description: tpl.description,
    owner_user_id: idx < 2 ? "venkatesh" : "priya-raman",
    origin: "catalog",
    created_at: NOW,
    updated_at: NOW,
    control_ids: resolveControlIdsForCodes(tpl.control_codes),
  }));

  const schedules = new Map<string, FakeScheduleRow>([
    [
      "entra",
      {
        provider_id: "entra",
        cadence: "every_6h",
        enabled: true,
        alert_on_failure: true,
        last_run_at: NOW,
        next_run_at: "2026-10-30T16:00:00Z",
        updated_by_user_id: "venkatesh",
        updated_at: NOW,
      },
    ],
    [
      "github",
      {
        provider_id: "github",
        cadence: "daily",
        enabled: true,
        alert_on_failure: true,
        last_run_at: NOW,
        next_run_at: "2026-10-31T10:00:00Z",
        updated_by_user_id: "venkatesh",
        updated_at: NOW,
      },
    ],
    [
      "cloudflare",
      {
        provider_id: "cloudflare",
        cadence: "manual",
        enabled: false,
        alert_on_failure: false,
        last_run_at: null,
        next_run_at: null,
        updated_by_user_id: "venkatesh",
        updated_at: NOW,
      },
    ],
  ]);

  const webhooks: FakeWebhookRow[] = [
    {
      id: "wh_seed_github01",
      provider_id: "github",
      label: "GitHub org branch protection events",
      secret_hint: "a4f9",
      active: true,
      event_count: 14,
      last_received_at: NOW,
      created_by_user_id: "venkatesh",
      created_at: NOW,
      revoked_at: null,
    },
    {
      id: "wh_seed_entra02",
      provider_id: "entra",
      label: "Entra Conditional Access policy alerts",
      secret_hint: "91c2",
      active: true,
      event_count: 5,
      last_received_at: "2026-10-29T18:15:00Z",
      created_by_user_id: "venkatesh",
      created_at: NOW,
      revoked_at: null,
    },
  ];

  const deliveries: FakeWebhookDeliveryRow[] = [
    {
      id: 2,
      webhook_id: "wh_seed_github01",
      provider_id: "github",
      event_type: "branch_protection_rule",
      signature_valid: true,
      status: "accepted",
      summary: "branch_protection_rule; action=edited; repo=vestra-demo/legacy-billing",
      received_at: NOW,
    },
    {
      id: 1,
      webhook_id: "wh_seed_entra02",
      provider_id: "entra",
      event_type: "policy.conditional_access.updated",
      signature_valid: true,
      status: "accepted",
      summary: "policy.conditional_access.updated; resource=Require MFA for all users",
      received_at: "2026-10-29T18:15:00Z",
    },
  ];

  const tickets: FakeTicketRow[] = [
    {
      id: "tkt_seed0001",
      test_id: "entra_mfa_coverage",
      resource_key: "user:u-svc-ops",
      provider: "vestra",
      external_key: "VST-4B9E10",
      external_url: "",
      title: "Enroll MFA for Jordan Patel (jordan@example.test)",
      status: "open",
      is_demo: false,
      created_by_user_id: "venkatesh",
      created_by_name: "Venkatesh C",
      created_at: NOW,
      updated_at: NOW,
    },
    {
      id: "tkt_seed0002",
      test_id: "github_branch_protection",
      resource_key: "repo:vestra-demo/legacy-billing",
      provider: "jira",
      external_key: "VST-8C2A1F",
      external_url: "",
      title: "Require PR reviews on vestra-demo/legacy-billing main branch",
      status: "in_progress",
      is_demo: false,
      created_by_user_id: "priya-raman",
      created_by_name: "Priya Raman",
      created_at: NOW,
      updated_at: NOW,
    },
  ];

  const mcpTokens: FakeMcpTokenRow[] = [
    {
      id: "mcptok_seed0001",
      org_id: ORG_ID,
      name: "Claude Desktop (Compliance Read-Only)",
      token_prefix: "vst_mcp_8kQ2m9",
      scope: "read_only",
      expires_at: "2027-01-28T10:00:00Z",
      last_used_at: NOW,
      revoked_at: null,
      created_by_user_id: "venkatesh",
      created_by_name: "Venkatesh C",
      created_at: NOW,
    },
    {
      id: "mcptok_seed0002",
      org_id: ORG_ID,
      name: "Cursor Automation (Ops)",
      token_prefix: "vst_mcp_3pR7n4",
      scope: "compliance_ops",
      expires_at: "2027-01-28T10:00:00Z",
      last_used_at: null,
      revoked_at: null,
      created_by_user_id: "venkatesh",
      created_by_name: "Venkatesh C",
      created_at: NOW,
    },
  ];

  return {
    commonControls,
    schedules,
    webhooks,
    deliveries,
    tickets,
    mcpTokens,
    nextCcSeq: 1,
    nextWebhookSeq: 3,
    nextDeliveryId: 3,
    nextTicketSeq: 3,
    nextTokenSeq: 3,
  };
}

let state: Wave2State = makeInitialState();

export function resetWave2Fake(): void {
  state = makeInitialState();
}

// ------------------------------------------------------------------ shapers

function lookupOwnerName(userId: string | null): string | null {
  if (!userId) return null;
  const user = [...FAKE_USERS, FAKE_AUDITOR].find(item => item.id === userId);
  return user ? user.name : null;
}

function shapeCommonControl(row: FakeCommonControlRow) {
  const mappedControls: Array<{
    id: string;
    code: string;
    title: string;
    framework_id: string;
    framework_name: string;
    implementation_status: string;
    readiness: string;
    monitoring_state: string;
    check_modules: string[];
    proving_evidence_count: number;
    proving_policy_count: number;
    in_scope: boolean;
  }> = [];
  const frameworksSeen = new Set<string>();
  const checkModulesSeen: string[] = [];
  const checkModulesSet = new Set<string>();
  const docsById = new Map<string, { id: string; title: string; status: string; expires_at: string | null }>();
  const policiesById = new Map<string, { id: string; title: string; status: string }>();

  for (const cid of row.control_ids) {
    const meta = CONTROL_BY_ID.get(cid);
    if (!meta) continue;
    frameworksSeen.add(meta.framework_name);
    mappedControls.push({
      id: meta.id,
      code: meta.code,
      title: meta.title,
      framework_id: meta.framework_id,
      framework_name: meta.framework_name,
      implementation_status: meta.implementation_status,
      readiness: meta.readiness,
      monitoring_state: meta.monitoring_state,
      check_modules: [...meta.check_modules],
      proving_evidence_count: meta.proving_evidence_count,
      proving_policy_count: meta.proving_policy_count,
      in_scope: meta.in_scope,
    });
    for (const mod of meta.check_modules) {
      if (!checkModulesSet.has(mod)) {
        checkModulesSet.add(mod);
        checkModulesSeen.push(mod);
      }
    }
    for (const doc of meta.proving_documents) {
      docsById.set(doc.id, doc);
    }
    for (const pol of meta.proving_policies) {
      policiesById.set(pol.id, pol);
    }
  }

  mappedControls.sort(
    (a, b) =>
      a.framework_name.localeCompare(b.framework_name)
      || a.code.localeCompare(b.code)
      || a.id.localeCompare(b.id),
  );
  const frameworksCovered = [...frameworksSeen].sort();

  let readiness: "ready" | "partial" | "gap" | "unmapped" | "excluded" = "unmapped";
  let applicableCount = 0;
  let readyCount = 0;
  if (mappedControls.length > 0) {
    const applicable = mappedControls.filter(item => item.readiness !== "excluded" && item.in_scope);
    if (applicable.length === 0) {
      readiness = "excluded";
    } else {
      applicableCount = applicable.length;
      readyCount = applicable.filter(item => item.readiness === "ready").length;
      readiness = readyCount === applicableCount ? "ready" : readyCount > 0 ? "partial" : "gap";
    }
  }

  return {
    id: row.id,
    org_id: row.org_id,
    code: row.code,
    title: row.title,
    domain: row.domain,
    description: row.description,
    owner_user_id: row.owner_user_id,
    owner_name: lookupOwnerName(row.owner_user_id),
    origin: row.origin,
    created_at: row.created_at,
    updated_at: row.updated_at,
    frameworks_covered: frameworksCovered,
    mapped_controls: mappedControls,
    readiness,
    mapped_count: mappedControls.length,
    applicable_count: applicableCount,
    ready_count: readyCount,
    proving_evidence_count: docsById.size,
    proving_policy_count: policiesById.size,
    check_modules: checkModulesSeen,
    proving_documents: [...docsById.values()].sort((a, b) => a.title.localeCompare(b.title)),
    proving_policies: [...policiesById.values()].sort((a, b) => a.title.localeCompare(b.title)),
  };
}

function summarizeCommonControls(items: Array<ReturnType<typeof shapeCommonControl>>) {
  const counts = { ready: 0, partial: 0, gap: 0, unmapped: 0, excluded: 0 };
  let totalLinks = 0;
  const uniqueControls = new Set<string>();
  let crossFrameworkCount = 0;
  let automatedCount = 0;

  for (const item of items) {
    counts[item.readiness] += 1;
    totalLinks += item.mapped_controls.length;
    for (const ctrl of item.mapped_controls) uniqueControls.add(ctrl.id);
    if (item.frameworks_covered.length >= 2) crossFrameworkCount += 1;
    if (item.check_modules.length > 0) automatedCount += 1;
  }

  const total = items.length;
  const applicable = total - counts.unmapped - counts.excluded;
  const readinessPercent = applicable > 0 ? Math.round((counts.ready / applicable) * 100) : 0;

  return {
    total,
    ready: counts.ready,
    partial: counts.partial,
    gap: counts.gap,
    unmapped: counts.unmapped,
    excluded: counts.excluded,
    readiness_percent: readinessPercent,
    mapped_controls_count: totalLinks,
    unique_controls_mapped: uniqueControls.size,
    cross_framework_count: crossFrameworkCount,
    automated_count: automatedCount,
  };
}

function shapeWebhook(row: FakeWebhookRow) {
  return {
    ...row,
    ingest_path: `/api/v1/webhooks/ingest/${row.id}`,
  };
}

function shapeTicket(row: FakeTicketRow) {
  const externalSynced = Boolean(row.external_url) && !row.external_key.startsWith("VST-");
  return {
    ...row,
    external_synced: externalSynced,
  };
}

function shapeMcpToken(row: FakeMcpTokenRow) {
  let status: "active" | "revoked" | "expired" = "active";
  if (row.revoked_at !== null) {
    status = "revoked";
  } else if (Date.parse(row.expires_at) <= Date.now()) {
    status = "expired";
  }
  return {
    id: row.id,
    org_id: row.org_id,
    name: row.name,
    token_prefix: row.token_prefix,
    scope: row.scope,
    status,
    expires_at: row.expires_at,
    last_used_at: row.last_used_at,
    revoked_at: row.revoked_at,
    created_by_user_id: row.created_by_user_id,
    created_by_name: row.created_by_name,
    created_at: row.created_at,
  };
}

function mcpClientConfigTemplates(endpointUrl: string, orgId: string) {
  const placeholder = "<YOUR_VST_MCP_TOKEN>";
  return {
    claude_desktop: {
      label: "Claude Desktop",
      transport: "stdio",
      config: {
        mcpServers: {
          vestra: {
            command: "python3",
            args: ["-m", "src.mcp_server.stdio", "--org", orgId, "--token-env", "VESTRA_MCP_TOKEN"],
            env: { VESTRA_MCP_TOKEN: placeholder },
          },
        },
      },
    },
    claude_code: {
      label: "Claude Code",
      transport: "streamable_http",
      config: {
        mcpServers: {
          vestra: {
            type: "http",
            url: endpointUrl,
            headers: { Authorization: `Bearer ${placeholder}` },
          },
        },
      },
    },
    cursor: {
      label: "Cursor",
      transport: "streamable_http",
      config: {
        mcpServers: {
          vestra: {
            url: endpointUrl,
            headers: { Authorization: `Bearer ${placeholder}` },
          },
        },
      },
    },
    antigravity: {
      label: "Antigravity",
      transport: "streamable_http",
      config: {
        mcpServers: {
          vestra: {
            serverUrl: endpointUrl,
            headers: { Authorization: `Bearer ${placeholder}` },
          },
        },
      },
    },
    vscode: {
      label: "VS Code",
      transport: "streamable_http",
      config: {
        servers: {
          vestra: {
            type: "http",
            url: endpointUrl,
            headers: { Authorization: `Bearer ${placeholder}` },
          },
        },
      },
    },
    http: {
      label: "Streamable HTTP (curl)",
      transport: "streamable_http",
      endpoint_url: endpointUrl,
      curl: `curl -sS -X POST '${endpointUrl}' -H 'Content-Type: application/json' -H 'Authorization: Bearer ${placeholder}' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
    },
  };
}

function buildMcpToolPayload(
  toolName: string,
  args: Record<string, unknown>,
  actor: ReturnType<typeof activeActor>,
): Record<string, unknown> {
  if (toolName === "list_frameworks_readiness") {
    const fwFilter = typeof args.framework_id === "string" ? args.framework_id.trim() : "";
    const all = [
      {
        id: `pci-dss-4::${ORG_ID}`,
        name: "PCI DSS",
        version: "4.0.1",
        status: "in_scope",
        owner_name: "Venkatesh C",
        readiness_percent: 42,
        control_total: 128,
        control_applicable: 120,
        control_ready: 50,
        control_excluded: 8,
        monitored_controls: 11,
        failing_controls: 2,
        unowned_controls: 14,
      },
      {
        id: `soc2::${ORG_ID}`,
        name: "SOC 2",
        version: "2017 (revised 2022)",
        status: "in_scope",
        owner_name: "Alex Kennedy",
        readiness_percent: 67,
        control_total: 61,
        control_applicable: 33,
        control_ready: 22,
        control_excluded: 28,
        monitored_controls: 10,
        failing_controls: 1,
        unowned_controls: 3,
      },
    ];
    const frameworks = fwFilter
      ? all.filter(item => item.id === fwFilter || item.id.startsWith(`${fwFilter}::`))
      : all;
    return {
      frameworks,
      total: frameworks.length,
      evidence_counts: { real_snapshots: 8, demo_snapshots: 1 },
      truth_note: "Readiness counts only real non-demo check runs, current non-sample documents, approved or published non-sample policies, and real-data monitors.",
    };
  }

  if (toolName === "list_failing_tests") {
    const failing = [
      {
        id: "entra_mfa_coverage",
        kind: "vendor_check",
        title: "Entra ID MFA registration coverage",
        category: "Identity & Access",
        provider: "entra",
        status: "failing",
        is_demo_only: false,
        sample_based: false,
        counts_as_proof: true,
        controls: [{ framework: "pci-dss-4", control_id: "8.4.2" }, { framework: "soc2", control_id: "CC6.1" }],
        last_run_at: NOW,
        failing_count: 1,
        total_count: 24,
        summary: "23 of 24 active member accounts have MFA registered; 1 account is missing MFA.",
        remediation_steps: [
          "Open Microsoft Entra admin center and review User registration details.",
          "Require MFA registration for Jordan Patel (jordan@example.test) and re-run Entra ID checks.",
        ],
        entities: [{
          resource_key: "user:u-svc-ops",
          resource_type: "user",
          external_id: "u-svc-ops",
          resource_label: "Jordan Patel (jordan@example.test)",
          status: "failing",
          reason: "No registered MFA method",
        }],
      },
      {
        id: "github_branch_protection",
        kind: "vendor_check",
        title: "GitHub default branches require pull request review",
        category: "Code & SDLC",
        provider: "github",
        status: "failing",
        is_demo_only: false,
        sample_based: false,
        counts_as_proof: true,
        controls: [{ framework: "pci-dss-4", control_id: "6.2.1" }, { framework: "soc2", control_id: "CC8.1" }],
        last_run_at: NOW,
        failing_count: 1,
        total_count: 6,
        summary: "5 of 6 repositories enforce default branch protection; 1 repository requires branch protection.",
        remediation_steps: [
          "Enable branch protection requiring pull request reviews on vestra-demo/legacy-billing main branch.",
        ],
        entities: [{
          resource_key: "repo:vestra-demo/legacy-billing",
          resource_type: "repository",
          external_id: "vestra-demo/legacy-billing",
          resource_label: "vestra-demo/legacy-billing",
          status: "failing",
          reason: "Default branch 'main' does not require pull request reviews",
        }],
      },
    ];
    const providerFilter = typeof args.provider === "string" ? args.provider.trim() : "";
    const filtered = providerFilter ? failing.filter(item => item.provider === providerFilter) : failing;
    return {
      tests: filtered,
      total: filtered.length,
      returned: filtered.length,
      summary: { total: 24, passing: 18, failing: 2, check_failed: 0, stale: 0, awaiting_first_run: 4 },
    };
  }

  if (toolName === "get_test_remediation") {
    const testId = typeof args.test_id === "string" && args.test_id.trim() ? args.test_id.trim() : "entra_mfa_coverage";
    return {
      id: testId,
      kind: "vendor_check",
      title: testId === "github_branch_protection"
        ? "GitHub default branches require pull request review"
        : "Entra ID MFA registration coverage",
      description: "Automated continuous compliance check.",
      category: testId.startsWith("github") ? "Code & SDLC" : "Identity & Access",
      provider: testId.split("_")[0] ?? "entra",
      status: "failing",
      is_demo_only: false,
      sample_based: false,
      counts_as_proof: true,
      controls: [{ framework: "pci-dss-4", control_id: "8.4.2" }, { framework: "soc2", control_id: "CC6.1" }],
      last_run_at: NOW,
      sla_hours: 24,
      passing_count: 23,
      failing_count: 1,
      snoozed_count: 0,
      total_count: 24,
      summary: "23 of 24 active accounts pass; 1 entity requires remediation.",
      remediation_steps: [
        "Inspect the failing entity in the source provider console.",
        "Apply the required policy or control setting and trigger a live Vestra sync.",
      ],
      failing_entities: [{
        resource_key: "user:u-svc-ops",
        resource_label: "Jordan Patel (jordan@example.test)",
        status: "failing",
        reason: "No registered MFA method",
      }],
      failing_entities_total: 1,
      entities: [],
      entities_total: 1,
      exceptions: [],
      recent_snapshots: [],
    };
  }

  if (toolName === "list_controls_status") {
    const readinessFilter = typeof args.readiness === "string" ? args.readiness.trim() : "";
    const limit = typeof args.limit === "number" ? Math.min(100, Math.max(1, args.limit)) : 50;
    const filtered = CONTROL_CATALOG.filter(item => !readinessFilter || item.readiness === readinessFilter);
    const slice = filtered.slice(0, limit).map(item => ({
      id: item.id,
      framework_id: item.framework_id,
      code: item.code,
      title: item.title,
      implementation_status: item.implementation_status,
      readiness: item.readiness,
      monitoring_state: item.monitoring_state,
      owner_name: "Venkatesh C",
      proving_evidence_count: item.proving_evidence_count,
      proving_policy_count: item.proving_policy_count,
      check_modules: item.check_modules,
      monitor_blockers: [],
    }));
    return { controls: slice, total: filtered.length, returned: slice.length };
  }

  if (toolName === "list_connectors_health") {
    const providerFilter = typeof args.provider === "string" ? args.provider.trim() : "";
    const all = [
      { provider_id: "entra", name: "Microsoft Entra ID", category: "Identity & Device Management", configured: true, state: "verified", secret_set: true, last_tested_at: NOW, last_test_ok: true, last_test_error: null, last_sync_at: NOW, last_real_check_at: NOW, check_modules: ["entra_mfa_coverage", "entra_conditional_access", "entra_privileged_roles", "entra_stale_accounts", "entra_password_policy", "intune_device_compliance"], check_counts: { total: 6, monitored: 4, passing: 3, failing: 1, errored: 0 } },
      { provider_id: "github", name: "GitHub", category: "Source Control & CI/CD", configured: true, state: "verified", secret_set: true, last_tested_at: NOW, last_test_ok: true, last_test_error: null, last_sync_at: NOW, last_real_check_at: NOW, check_modules: ["github_branch_protection", "github_org_two_factor", "github_dependabot_alerts", "github_secret_scanning"], check_counts: { total: 4, monitored: 3, passing: 2, failing: 1, errored: 0 } },
      { provider_id: "cloudflare", name: "Cloudflare", category: "Edge Security & DNS", configured: false, state: "registered", secret_set: false, last_tested_at: null, last_test_ok: null, last_test_error: null, last_sync_at: null, last_real_check_at: null, check_modules: ["cloudflare_tls_minimum", "cloudflare_waf_managed_rules", "cloudflare_always_use_https"], check_counts: { total: 3, monitored: 0, passing: 0, failing: 0, errored: 0 } },
      { provider_id: "aws", name: "Amazon Web Services", category: "Cloud Infrastructure", configured: false, state: "registered", secret_set: false, last_tested_at: null, last_test_ok: null, last_test_error: null, last_sync_at: null, last_real_check_at: null, check_modules: ["aws_iam_mfa_root", "aws_s3_public_access", "aws_cloudtrail_enabled", "aws_rds_encryption"], check_counts: { total: 4, monitored: 0, passing: 0, failing: 0, errored: 0 } },
      { provider_id: "okta", name: "Okta", category: "Identity & Access", configured: false, state: "registered", secret_set: false, last_tested_at: null, last_test_ok: null, last_test_error: null, last_sync_at: null, last_real_check_at: null, check_modules: ["okta_mfa_enforcement", "okta_admin_roles", "okta_inactive_users"], check_counts: { total: 3, monitored: 0, passing: 0, failing: 0, errored: 0 } },
      { provider_id: "gws", name: "Google Workspace", category: "Identity & Productivity", configured: false, state: "registered", secret_set: false, last_tested_at: null, last_test_ok: null, last_test_error: null, last_sync_at: null, last_real_check_at: null, check_modules: ["gws_two_step_verification", "gws_super_admins"], check_counts: { total: 2, monitored: 0, passing: 0, failing: 0, errored: 0 } },
      { provider_id: "jira", name: "Jira", category: "Change Management & Ticketing", configured: false, state: "registered", secret_set: false, last_tested_at: null, last_test_ok: null, last_test_error: null, last_sync_at: null, last_real_check_at: null, check_modules: ["jira_change_tracking"], check_counts: { total: 1, monitored: 0, passing: 0, failing: 0, errored: 0 } },
      { provider_id: "slack", name: "Slack", category: "Collaboration & Alerting", configured: false, state: "registered", secret_set: false, last_tested_at: null, last_test_ok: null, last_test_error: null, last_sync_at: null, last_real_check_at: null, check_modules: ["slack_workspace_security"], check_counts: { total: 1, monitored: 0, passing: 0, failing: 0, errored: 0 } },
    ];
    const connectors = providerFilter ? all.filter(item => item.provider_id === providerFilter) : all;
    return {
      connectors,
      total: connectors.length,
      total_registered_checks: connectors.reduce((sum, item) => sum + item.check_counts.total, 0),
    };
  }

  if (toolName === "search_evidence_and_policies") {
    const query = typeof args.query === "string" ? args.query.trim() : "";
    const results = [
      {
        type: "policy",
        id: "access-control-policy",
        title: "Access Control Policy",
        status: "published",
        origin: "user",
        is_sample: false,
        counts_as_proof: true,
        snippet: "Establishes least-privilege access, mandatory MFA, and quarterly privileged role reviews.",
        updated_at: NOW,
      },
      {
        type: "document",
        id: "doc-iam-mfa-2026",
        title: "Workforce MFA Enrollment Audit Export",
        category: "Access evidence",
        status: "current",
        origin: "user",
        is_sample: false,
        counts_as_proof: true,
        expires_at: "2027-06-30T00:00:00Z",
        snippet: "Exported MFA registration state across workforce identity accounts.",
        updated_at: NOW,
      },
    ];
    return { query, types: ["document", "policy", "answer"], results, total: results.length, returned: results.length };
  }

  if (toolName === "get_audit_readiness_summary") {
    return {
      audits: [
        {
          id: "audit-pci-2026",
          name: "PCI DSS 4.0.1 Annual Assessment",
          framework_id: `pci-dss-4::${ORG_ID}`,
          framework_name: "PCI DSS v4.0.1",
          status: "fieldwork",
          period_start: "2026-04-01T00:00:00Z",
          period_end: "2026-09-30T00:00:00Z",
          completion_percent: 60,
          request_total: 10,
          request_open: 3,
          request_submitted: 1,
          request_accepted: 6,
          request_rejected: 0,
        },
      ],
      open_pbc_requests: [
        {
          audit_id: "audit-pci-2026",
          audit_name: "PCI DSS 4.0.1 Annual Assessment",
          request_id: 101,
          code: "PBC-08.4",
          title: "Workforce MFA registration coverage export",
          status: "open",
          due_at: "2026-11-15T00:00:00Z",
          owner_name: "Venkatesh C",
        },
      ],
      open_pbc_total: 3,
      frameworks: [
        { id: `pci-dss-4::${ORG_ID}`, name: "PCI DSS", readiness_percent: 42, control_ready: 50, control_applicable: 120, failing_controls: 2 },
        { id: `soc2::${ORG_ID}`, name: "SOC 2", readiness_percent: 67, control_ready: 22, control_applicable: 33, failing_controls: 1 },
      ],
      onboarding: {
        completed_count: 3,
        total_steps: 6,
        all_completed: false,
        steps: [
          { id: "frameworks_scoped", title: "Scope your compliance frameworks", completed: true, detail: "PCI DSS and SOC 2 scoped." },
          { id: "connector_configured", title: "Connect a cloud or identity provider", completed: true, detail: "2 connectors configured." },
        ],
      },
    };
  }

  if (toolName === "trigger_connector_sync") {
    const provider = typeof args.provider === "string" && args.provider.trim() ? args.provider.trim() : "github";
    const mode = args.mode === "demo" ? "demo" : "live";
    const isDemo = mode === "demo";
    return {
      provider,
      mode,
      is_demo: isDemo,
      counts_as_proof: !isDemo,
      run: { id: 42, trigger: isDemo ? "demo" : "manual", started_at: isoNow() },
      has_errors: false,
      snapshots_recorded: 3,
      check_modules: provider === "github"
        ? ["github_branch_protection", "github_dependabot_alerts", "github_org_two_factor"]
        : [`${provider}_check`],
      counts: { pass: 2, fail: 1, check_failed: 0 },
    };
  }

  // create_remediation_ticket
  const testId = typeof args.test_id === "string" && args.test_id.trim() ? args.test_id.trim() : "entra_mfa_coverage";
  const title = typeof args.title === "string" && args.title.trim() ? args.title.trim() : `Remediate: ${testId}`;
  const provider = args.provider === "vestra" ? "vestra" : "jira";
  const seq = state.nextTicketSeq++;
  const now = isoNow();
  const row: FakeTicketRow = {
    id: `tkt_mcp${String(seq).padStart(4, "0")}`,
    test_id: testId,
    resource_key: typeof args.resource_key === "string" ? args.resource_key.trim() : "",
    provider,
    external_key: `VST-M${String(seq).padStart(4, "0")}`,
    external_url: "",
    title,
    status: "open",
    is_demo: false,
    created_by_user_id: actor.id,
    created_by_name: actor.name,
    created_at: now,
    updated_at: now,
  };
  state.tickets.unshift(row);
  return {
    backend: "vestra",
    test_id: testId,
    control_id: typeof args.control_id === "string" ? args.control_id : "",
    ticket: {
      ...shapeTicket(row),
      sync_note: provider === "jira"
        ? "Tracked internally in Vestra (Jira connector is not configured)."
        : "Tracked internally in Vestra.",
    },
  };
}

function buildOpenApiSpec() {
  const routes: Array<[string, string, string, string[]]> = [
    ["GET", "/api/v1/common-controls", "permissioned", ["controls:read"]],
    ["POST", "/api/v1/common-controls", "permissioned", ["controls:write"]],
    ["POST", "/api/v1/common-controls/seed", "permissioned", ["controls:write"]],
    ["GET", "/api/v1/common-controls/{common_control_id}", "permissioned", ["controls:read"]],
    ["PATCH", "/api/v1/common-controls/{common_control_id}", "permissioned", ["controls:write"]],
    ["DELETE", "/api/v1/common-controls/{common_control_id}", "permissioned", ["controls:write"]],
    ["POST", "/api/v1/common-controls/{common_control_id}/links", "permissioned", ["controls:write"]],
    ["DELETE", "/api/v1/common-controls/{common_control_id}/links/{control_id}", "permissioned", ["controls:write"]],
    ["GET", "/api/v1/integrations/schedules", "permissioned", ["integrations:read"]],
    ["PUT", "/api/v1/integrations/schedules/{provider}", "permissioned", ["connectors:manage"]],
    ["GET", "/api/v1/integrations/webhooks", "permissioned", ["connectors:manage"]],
    ["POST", "/api/v1/integrations/webhooks", "permissioned", ["connectors:manage"]],
    ["POST", "/api/v1/integrations/webhooks/{webhook_id}/revoke", "permissioned", ["connectors:manage"]],
    ["GET", "/api/v1/integrations/webhooks/deliveries", "permissioned", ["connectors:manage"]],
    ["POST", "/api/v1/webhooks/ingest/{webhook_id}", "public", []],
    ["GET", "/api/v1/remediation-tickets", "permissioned", ["evidence:read"]],
    ["POST", "/api/v1/remediation-tickets", "permissioned", ["evidence:write"]],
    ["PATCH", "/api/v1/remediation-tickets/{ticket_id}", "permissioned", ["evidence:write"]],
    ["POST", "/api/v1/integrations/alerts/slack", "permissioned", ["evidence:write"]],
    ["POST", "/api/v1/mcp", "public", []],
    ["GET", "/api/v1/mcp/catalog", "permissioned", ["integrations:read"]],
    ["GET", "/api/v1/mcp/tokens", "permissioned", ["connectors:manage"]],
    ["POST", "/api/v1/mcp/tokens", "permissioned", ["connectors:manage"]],
    ["POST", "/api/v1/mcp/tokens/{token_id}/revoke", "permissioned", ["connectors:manage"]],
    ["POST", "/api/v1/mcp/playground", "permissioned", ["connectors:manage"]],
    ["GET", "/api/v1/openapi.json", "authenticated", []],
  ];

  const paths: Record<string, Record<string, unknown>> = {};
  const tagsSeen = new Set<string>();
  for (const [method, pattern, tier, perms] of routes) {
    const tag = (pattern.replace(/^\/api\/v1\//, "").split("/")[0] || "general").split(".")[0]!;
    tagsSeen.add(tag);
    const opId = `${method.toLowerCase()}_${pattern
      .replace(/^\/api\/v1\//, "")
      .replace(/\{([^}]+)\}/g, "by_$1")
      .replace(/[^a-zA-Z0-9]+/g, "_")
      .replace(/^_|_$/g, "")}`;
    const security = pattern === "/api/v1/mcp" && method === "POST"
      ? [{ mcpBearerAuth: [] }]
      : tier === "public"
        ? []
        : [{ cookieAuth: [] }];
    paths[pattern] = paths[pattern] ?? {};
    paths[pattern]![method.toLowerCase()] = {
      operationId: opId,
      summary: `${method} ${pattern}`,
      tags: [tag],
      security,
      responses: {
        "200": { description: "Successful response", content: { "application/json": { schema: { type: "object" } } } },
      },
      "x-access-tier": tier,
      "x-permissions": perms,
      "x-required-permissions": perms,
    };
  }

  return {
    openapi: "3.1.0",
    info: {
      title: "Vestra Compliance API",
      version: "2.0.0",
      description: "Continuous compliance monitoring, evidence collection, and audit readiness.",
    },
    servers: [{ url: BASE_URL }],
    tags: [...tagsSeen].sort().map(name => ({ name })),
    paths,
    components: {
      securitySchemes: {
        cookieAuth: {
          type: "apiKey",
          in: "cookie",
          name: "vestra_session",
          description: "Session cookie issued on sign-in or SSO callback.",
        },
        mcpBearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "vst_mcp_token",
          description: "Scoped organization MCP bearer token.",
        },
      },
      schemas: {
        ErrorResponse: {
          type: "object",
          required: ["error", "message"],
          properties: {
            error: { type: "string" },
            message: { type: "string" },
            detail: { type: "object" },
          },
        },
      },
    },
  };
}

// ------------------------------------------------------------------ router

export function handleWave2Request(
  method: string,
  url: string,
  rawBody?: unknown,
): FakeWave2Response | null {
  const upperMethod = method.toUpperCase();
  const parsed = new URL(url, "http://localhost");
  const path = parsed.pathname;
  const body = asObject(rawBody);
  const actor = activeActor();

  // ------------------------------------------------ Common Controls
  if (path === "/api/v1/common-controls" && upperMethod === "GET") {
    if (!actor.permissions.has("controls:read")) {
      return fail("forbidden", `Role '${actor.role}' cannot view common controls`, 403);
    }
    const domainFilter = parsed.searchParams.get("domain")?.trim() || null;
    const readinessFilter = parsed.searchParams.get("readiness")?.trim() || null;
    if (readinessFilter && !VALID_READINESS_FILTERS.has(readinessFilter)) {
      return fail("validation_failed", `Unknown readiness filter '${readinessFilter}'`, 422);
    }
    let items = state.commonControls
      .filter(row => !domainFilter || row.domain === domainFilter)
      .sort((a, b) => a.domain.localeCompare(b.domain) || a.code.localeCompare(b.code))
      .map(shapeCommonControl);
    if (readinessFilter) {
      items = items.filter(item => item.readiness === readinessFilter);
    }
    return json({ common_controls: items, summary: summarizeCommonControls(items) });
  }

  if (path === "/api/v1/common-controls/seed" && upperMethod === "POST") {
    if (!actor.permissions.has("controls:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot seed common controls`, 403);
    }
    const now = isoNow();
    let created = 0;
    let existing = 0;
    let linksCreated = 0;

    for (const tpl of DEFAULT_COMMON_CONTROL_TEMPLATES) {
      const targetIds = resolveControlIdsForCodes(tpl.control_codes);
      let row = state.commonControls.find(item => item.code === tpl.code);
      if (!row) {
        row = {
          id: `${tpl.code.toLowerCase()}::${ORG_ID}`,
          org_id: ORG_ID,
          code: tpl.code,
          title: tpl.title,
          domain: tpl.domain,
          description: tpl.description,
          owner_user_id: null,
          origin: "catalog",
          created_at: now,
          updated_at: now,
          control_ids: [...targetIds],
        };
        state.commonControls.push(row);
        created += 1;
        linksCreated += targetIds.length;
      } else {
        existing += 1;
        for (const cid of targetIds) {
          if (!row.control_ids.includes(cid)) {
            row.control_ids.push(cid);
            linksCreated += 1;
          }
        }
      }
    }

    const items = [...state.commonControls]
      .sort((a, b) => a.domain.localeCompare(b.domain) || a.code.localeCompare(b.code))
      .map(shapeCommonControl);
    return json({
      created,
      existing,
      links_created: linksCreated,
      total_templates: DEFAULT_COMMON_CONTROL_TEMPLATES.length,
      common_controls: items,
      summary: summarizeCommonControls(items),
    });
  }

  if (path === "/api/v1/common-controls" && upperMethod === "POST") {
    if (!actor.permissions.has("controls:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot create common controls`, 403);
    }
    const code = typeof body.code === "string" ? body.code.trim() : "";
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const domain = typeof body.domain === "string" ? body.domain.trim() : "";
    const description = typeof body.description === "string" ? body.description.trim() : "";
    const ownerUserId = typeof body.owner_user_id === "string" && body.owner_user_id.trim()
      ? body.owner_user_id.trim()
      : null;

    if (!code) return fail("validation_failed", "'code' is required", 422);
    if (!title) return fail("validation_failed", "'title' is required", 422);
    if (!domain) return fail("validation_failed", "'domain' is required", 422);
    if (state.commonControls.some(item => item.code === code)) {
      return fail("conflict", `A common control with code '${code}' already exists`, 409);
    }

    const controlIds: string[] = [];
    if (body.control_ids !== undefined && body.control_ids !== null) {
      if (!Array.isArray(body.control_ids)) {
        return fail("validation_failed", "'control_ids' must be a list of strings", 422);
      }
      for (const raw of body.control_ids) {
        const cid = typeof raw === "string" ? raw.trim() : "";
        if (!cid) return fail("validation_failed", "'control_ids' must contain non-empty strings", 422);
        if (!CONTROL_BY_ID.has(cid)) return fail("not_found", `No control with id '${cid}'`, 404);
        if (!controlIds.includes(cid)) controlIds.push(cid);
      }
    }

    const now = isoNow();
    const row: FakeCommonControlRow = {
      id: `cc-${String(state.nextCcSeq++).padStart(6, "0")}`,
      org_id: ORG_ID,
      code,
      title,
      domain,
      description,
      owner_user_id: ownerUserId,
      origin: "user",
      created_at: now,
      updated_at: now,
      control_ids: controlIds,
    };
    state.commonControls.push(row);
    return json({ common_control: shapeCommonControl(row) }, 201);
  }

  const ccUnlinkMatch = /^\/api\/v1\/common-controls\/([^/]+)\/links\/([^/]+)$/.exec(path);
  if (ccUnlinkMatch && upperMethod === "DELETE") {
    if (!actor.permissions.has("controls:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot unlink controls`, 403);
    }
    const ccId = decodeURIComponent(ccUnlinkMatch[1]!);
    const controlId = decodeURIComponent(ccUnlinkMatch[2]!);
    const row = state.commonControls.find(item => item.id === ccId);
    if (!row) return fail("not_found", `No common control with id '${ccId}'`, 404);
    const idx = row.control_ids.indexOf(controlId);
    if (idx === -1) {
      return fail("not_found", `Control '${controlId}' is not linked to common control '${ccId}'`, 404);
    }
    row.control_ids.splice(idx, 1);
    row.updated_at = isoNow();
    return json({ common_control: shapeCommonControl(row) });
  }

  const ccLinksMatch = /^\/api\/v1\/common-controls\/([^/]+)\/links$/.exec(path);
  if (ccLinksMatch && upperMethod === "POST") {
    if (!actor.permissions.has("controls:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot link controls`, 403);
    }
    const ccId = decodeURIComponent(ccLinksMatch[1]!);
    const row = state.commonControls.find(item => item.id === ccId);
    if (!row) return fail("not_found", `No common control with id '${ccId}'`, 404);

    const incoming: string[] = [];
    if (Array.isArray(body.control_ids)) {
      for (const raw of body.control_ids) {
        if (typeof raw !== "string" || !raw.trim()) {
          return fail("validation_failed", "Each control_id must be a non-empty string", 422);
        }
        incoming.push(raw.trim());
      }
    } else if (typeof body.control_id === "string" && body.control_id.trim()) {
      incoming.push(body.control_id.trim());
    } else {
      return fail("validation_failed", "Either 'control_id' or 'control_ids' is required", 422);
    }

    for (const cid of incoming) {
      if (!CONTROL_BY_ID.has(cid)) {
        return fail("not_found", `No control with id '${cid}'`, 404);
      }
    }
    for (const cid of incoming) {
      if (!row.control_ids.includes(cid)) row.control_ids.push(cid);
    }
    row.updated_at = isoNow();
    return json({ common_control: shapeCommonControl(row) });
  }

  const ccSingleMatch = /^\/api\/v1\/common-controls\/([^/]+)$/.exec(path);
  if (ccSingleMatch) {
    const ccId = decodeURIComponent(ccSingleMatch[1]!);
    const row = state.commonControls.find(item => item.id === ccId);
    if (upperMethod === "GET") {
      if (!actor.permissions.has("controls:read")) {
        return fail("forbidden", `Role '${actor.role}' cannot view common controls`, 403);
      }
      if (!row) return fail("not_found", `No common control with id '${ccId}'`, 404);
      return json({ common_control: shapeCommonControl(row) });
    }
    if (upperMethod === "PATCH") {
      if (!actor.permissions.has("controls:write")) {
        return fail("forbidden", `Role '${actor.role}' cannot update common controls`, 403);
      }
      if (!row) return fail("not_found", `No common control with id '${ccId}'`, 404);
      const allowed = ["code", "title", "domain", "description", "owner_user_id"];
      if (!allowed.some(key => key in body)) {
        return fail("validation_failed", "No supported fields to update", 422);
      }
      if ("code" in body) {
        const nextCode = typeof body.code === "string" ? body.code.trim() : "";
        if (!nextCode) return fail("validation_failed", "'code' is required", 422);
        if (nextCode !== row.code && state.commonControls.some(item => item.code === nextCode)) {
          return fail("conflict", `A common control with code '${nextCode}' already exists`, 409);
        }
        row.code = nextCode;
      }
      if ("title" in body) {
        const nextTitle = typeof body.title === "string" ? body.title.trim() : "";
        if (!nextTitle) return fail("validation_failed", "'title' is required", 422);
        row.title = nextTitle;
      }
      if ("domain" in body) {
        const nextDomain = typeof body.domain === "string" ? body.domain.trim() : "";
        if (!nextDomain) return fail("validation_failed", "'domain' is required", 422);
        row.domain = nextDomain;
      }
      if ("description" in body) {
        row.description = typeof body.description === "string" ? body.description.trim() : "";
      }
      if ("owner_user_id" in body) {
        row.owner_user_id = typeof body.owner_user_id === "string" && body.owner_user_id.trim()
          ? body.owner_user_id.trim()
          : null;
      }
      row.updated_at = isoNow();
      return json({ common_control: shapeCommonControl(row) });
    }
    if (upperMethod === "DELETE") {
      if (!actor.permissions.has("controls:write")) {
        return fail("forbidden", `Role '${actor.role}' cannot delete common controls`, 403);
      }
      if (!row) return fail("not_found", `No common control with id '${ccId}'`, 404);
      state.commonControls = state.commonControls.filter(item => item.id !== ccId);
      return json({ deleted: true, id: ccId, code: row.code });
    }
  }

  // ------------------------------------------------ Integration Schedules
  if (path === "/api/v1/integrations/schedules" && upperMethod === "GET") {
    if (!actor.permissions.has("integrations:read")) {
      return fail("forbidden", `Role '${actor.role}' cannot view integration schedules`, 403);
    }
    const schedules = [...state.schedules.values()].sort((a, b) => a.provider_id.localeCompare(b.provider_id));
    return json({ schedules });
  }

  const scheduleMatch = /^\/api\/v1\/integrations\/schedules\/([^/]+)$/.exec(path);
  if (scheduleMatch && upperMethod === "PUT") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot manage integration schedules`, 403);
    }
    const provider = decodeURIComponent(scheduleMatch[1]!).trim().toLowerCase();
    if (!KNOWN_PROVIDERS.has(provider)) {
      return fail("validation_failed", `Unknown provider '${provider}'`, 422);
    }
    const cadence = typeof body.cadence === "string" ? body.cadence.trim() : "";
    if (!VALID_CADENCES.has(cadence)) {
      return fail("validation_failed", "'cadence' must be one of manual, hourly, every_6h, daily", 422);
    }
    const enabled = body.enabled === undefined ? true : Boolean(body.enabled);
    const alertOnFailure = body.alert_on_failure === undefined ? true : Boolean(body.alert_on_failure);
    const now = isoNow();
    const hours = CADENCE_HOURS[cadence];
    const existing = state.schedules.get(provider);
    const updated: FakeScheduleRow = {
      provider_id: provider,
      cadence: cadence as FakeScheduleRow["cadence"],
      enabled,
      alert_on_failure: alertOnFailure,
      last_run_at: existing?.last_run_at ?? null,
      next_run_at: enabled && hours ? addHoursIso(hours) : null,
      updated_by_user_id: actor.id,
      updated_at: now,
    };
    state.schedules.set(provider, updated);
    return json({ schedule: updated });
  }

  // ------------------------------------------------ Integration Webhooks
  if (path === "/api/v1/integrations/webhooks/deliveries" && upperMethod === "GET") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot view webhook deliveries`, 403);
    }
    const rawLimit = parsed.searchParams.get("limit");
    let limit = 50;
    if (rawLimit !== null) {
      if (!/^\d+$/.test(rawLimit) || Number(rawLimit) < 1) {
        return fail("validation_failed", "'limit' must be a positive whole number", 422);
      }
      limit = Math.min(200, Number(rawLimit));
    }
    return json({ deliveries: state.deliveries.slice(0, limit) });
  }

  if (path === "/api/v1/integrations/webhooks" && upperMethod === "GET") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot view webhooks`, 403);
    }
    return json({ webhooks: state.webhooks.map(shapeWebhook) });
  }

  if (path === "/api/v1/integrations/webhooks" && upperMethod === "POST") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot create webhooks`, 403);
    }
    const providerId = typeof body.provider_id === "string" ? body.provider_id.trim().toLowerCase() : "";
    const label = typeof body.label === "string" ? body.label.trim() : "";
    if (!KNOWN_PROVIDERS.has(providerId)) {
      return fail("validation_failed", `Unknown provider '${providerId}'`, 422);
    }
    if (!label) return fail("validation_failed", "'label' cannot be empty", 422);
    const seq = state.nextWebhookSeq++;
    const suffix = String(seq).padStart(4, "0");
    const rawSecret = `vst_whsec_preview_${providerId}_${suffix}_9f2c`;
    const row: FakeWebhookRow = {
      id: `wh_fake_${suffix}`,
      provider_id: providerId,
      label,
      secret_hint: rawSecret.slice(-4),
      active: true,
      event_count: 0,
      last_received_at: null,
      created_by_user_id: actor.id,
      created_at: isoNow(),
      revoked_at: null,
    };
    state.webhooks.unshift(row);
    const shaped = shapeWebhook(row);
    return json(
      {
        webhook: shaped,
        secret: rawSecret,
        ingest_path: shaped.ingest_path,
        verification: {
          secret_header: "X-Vestra-Webhook-Secret",
          signature_header: "X-Vestra-Signature",
          signature_format: "sha256=HMAC_SHA256(key=sha256_hex(secret), msg=raw_body)",
        },
      },
      201,
    );
  }

  const webhookRevokeMatch = /^\/api\/v1\/integrations\/webhooks\/([^/]+)\/revoke$/.exec(path);
  if (webhookRevokeMatch && upperMethod === "POST") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot revoke webhooks`, 403);
    }
    const webhookId = decodeURIComponent(webhookRevokeMatch[1]!);
    const found = state.webhooks.find(item => item.id === webhookId);
    if (!found) return fail("not_found", `Webhook '${webhookId}' not found`, 404);
    found.active = false;
    found.revoked_at = found.revoked_at ?? isoNow();
    return json({ webhook: shapeWebhook(found) });
  }

  // ------------------------------------------------ Remediation Tickets
  if (path === "/api/v1/remediation-tickets" && upperMethod === "GET") {
    if (!actor.permissions.has("evidence:read")) {
      return fail("forbidden", `Role '${actor.role}' cannot view remediation tickets`, 403);
    }
    const testId = parsed.searchParams.get("test_id")?.trim() || null;
    const filtered = testId ? state.tickets.filter(item => item.test_id === testId) : state.tickets;
    return json({ tickets: filtered.map(shapeTicket) });
  }

  if (path === "/api/v1/remediation-tickets" && upperMethod === "POST") {
    if (!actor.permissions.has("evidence:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot create remediation tickets`, 403);
    }
    const testId = typeof body.test_id === "string" ? body.test_id.trim() : "";
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const resourceKey = typeof body.resource_key === "string" ? body.resource_key.trim() : "";
    const provider = typeof body.provider === "string" && body.provider.trim()
      ? body.provider.trim().toLowerCase()
      : "jira";
    const isDemo = body.is_demo === undefined ? false : Boolean(body.is_demo);

    if (!testId) return fail("validation_failed", "'test_id' cannot be empty", 422);
    if (!title) return fail("validation_failed", "'title' cannot be empty", 422);
    if (!VALID_TICKET_PROVIDERS.has(provider)) {
      return fail("validation_failed", "'provider' must be one of jira, vestra", 422);
    }

    const seq = state.nextTicketSeq++;
    const now = isoNow();
    const row: FakeTicketRow = {
      id: `tkt_fake_${String(seq).padStart(6, "0")}`,
      test_id: testId,
      resource_key: resourceKey,
      provider: provider as FakeTicketRow["provider"],
      external_key: `VST-${String(seq).padStart(6, "0")}`,
      external_url: "",
      title,
      status: "open",
      is_demo: isDemo,
      created_by_user_id: actor.id,
      created_by_name: actor.name,
      created_at: now,
      updated_at: now,
    };
    state.tickets.unshift(row);
    const syncNote = isDemo
      ? "Demo ticket tracked internally in Vestra."
      : provider === "jira"
        ? "Tracked internally in Vestra (Jira connector is not configured)."
        : "Tracked internally in Vestra.";
    const shaped = { ...shapeTicket(row), sync_note: syncNote };
    return json({ ticket: shaped, external_synced: false, sync_note: syncNote }, 201);
  }

  const ticketPatchMatch = /^\/api\/v1\/remediation-tickets\/([^/]+)$/.exec(path);
  if (ticketPatchMatch && upperMethod === "PATCH") {
    if (!actor.permissions.has("evidence:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot update remediation tickets`, 403);
    }
    const ticketId = decodeURIComponent(ticketPatchMatch[1]!);
    const nextStatus = typeof body.status === "string" ? body.status.trim() : "";
    if (!VALID_TICKET_STATUSES.has(nextStatus)) {
      return fail("validation_failed", "'status' must be one of open, in_progress, resolved, dismissed", 422);
    }
    const found = state.tickets.find(item => item.id === ticketId);
    if (!found) return fail("not_found", `Remediation ticket '${ticketId}' not found`, 404);
    found.status = nextStatus as FakeTicketRow["status"];
    found.updated_at = isoNow();
    return json({ ticket: shapeTicket(found) });
  }

  // ------------------------------------------------ Slack Drift Alert
  if (path === "/api/v1/integrations/alerts/slack" && upperMethod === "POST") {
    if (!actor.permissions.has("evidence:write")) {
      return fail("forbidden", `Role '${actor.role}' cannot dispatch Slack alerts`, 403);
    }
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const summary = typeof body.summary === "string" ? body.summary.trim() : "";
    const severity = typeof body.severity === "string" && body.severity.trim()
      ? body.severity.trim().toLowerCase()
      : "info";
    if (!title) return fail("validation_failed", "'title' cannot be empty", 422);
    if (!summary) return fail("validation_failed", "'summary' cannot be empty", 422);
    if (!VALID_ALERT_SEVERITIES.has(severity)) {
      return fail("validation_failed", "'severity' must be one of info, warning, high, critical", 422);
    }
    return json({
      alert: {
        delivered: false,
        provider: "slack",
        severity,
        title,
        reason: "Slack connector is not configured",
      },
    });
  }

  // ------------------------------------------------ MCP Studio
  if (path === "/api/v1/mcp/catalog" && upperMethod === "GET") {
    if (!actor.permissions.has("integrations:read")) {
      return fail("forbidden", `Role '${actor.role}' cannot view the MCP catalog`, 403);
    }
    const endpointUrl = `${BASE_URL}/api/v1/mcp`;
    return json({
      protocol_version: "2025-03-26",
      server_info: { name: "Vestra", version: "2.0.0" },
      endpoint_url: endpointUrl,
      scopes: [
        {
          id: "read_only",
          label: "Read-only",
          description: "Read compliance readiness, failing tests, controls, connectors, documents, policies, and audits.",
        },
        {
          id: "compliance_ops",
          label: "Compliance Ops",
          description: "Includes read-only tools plus triggering connector syncs and creating remediation tickets.",
        },
      ],
      tools: MCP_TOOLS_CATALOG,
      resources: MCP_RESOURCES,
      resource_templates: MCP_RESOURCE_TEMPLATES,
      prompts: MCP_PROMPTS,
      client_configs: mcpClientConfigTemplates(endpointUrl, ORG_ID),
    });
  }

  if (path === "/api/v1/mcp/tokens" && upperMethod === "GET") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot list MCP tokens`, 403);
    }
    return json({ tokens: state.mcpTokens.map(shapeMcpToken) });
  }

  if (path === "/api/v1/mcp/tokens" && upperMethod === "POST") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot create MCP tokens`, 403);
    }
    const name = typeof body.name === "string" ? body.name.trim() : "";
    const scope = typeof body.scope === "string" ? body.scope.trim() : "read_only";
    const expiresDays = body.expires_days === undefined ? 90 : body.expires_days;

    if (!name || name.length > 120) {
      return fail("validation_failed", "Token name must be between 1 and 120 characters", 422);
    }
    if (!VALID_MCP_SCOPES.has(scope)) {
      return fail("validation_failed", `Invalid scope '${scope}'`, 422);
    }
    if (typeof expiresDays !== "number" || !Number.isInteger(expiresDays) || expiresDays < 1 || expiresDays > 365) {
      return fail("validation_failed", "'expires_days' must be between 1 and 365", 422);
    }

    const seq = state.nextTokenSeq++;
    const suffix = String(seq).padStart(4, "0");
    const rawToken = `vst_mcp_tok${suffix}_preview_secret_7b4e9c2a1d`;
    const row: FakeMcpTokenRow = {
      id: `mcptok_fake_${suffix}`,
      org_id: ORG_ID,
      name,
      token_prefix: rawToken.slice(0, 14),
      scope: scope as FakeMcpTokenRow["scope"],
      expires_at: addDaysIso(expiresDays),
      last_used_at: null,
      revoked_at: null,
      created_by_user_id: actor.id,
      created_by_name: actor.name,
      created_at: isoNow(),
    };
    state.mcpTokens.unshift(row);
    return json({ token: shapeMcpToken(row), raw_token: rawToken }, 201);
  }

  const mcpRevokeMatch = /^\/api\/v1\/mcp\/tokens\/([^/]+)\/revoke$/.exec(path);
  if (mcpRevokeMatch && upperMethod === "POST") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot revoke MCP tokens`, 403);
    }
    const tokenId = decodeURIComponent(mcpRevokeMatch[1]!);
    const found = state.mcpTokens.find(item => item.id === tokenId);
    if (!found) return fail("not_found", `Unknown MCP token '${tokenId}'`, 404);
    if (found.revoked_at !== null) {
      return fail("conflict", `MCP token '${tokenId}' is already revoked`, 409);
    }
    found.revoked_at = isoNow();
    return json({ token: shapeMcpToken(found) });
  }

  if (path === "/api/v1/mcp/playground" && upperMethod === "POST") {
    if (!actor.permissions.has("connectors:manage")) {
      return fail("forbidden", `Role '${actor.role}' cannot run the MCP playground`, 403);
    }
    const rpcMethod = typeof body.method === "string" ? body.method.trim() : "";
    if (!rpcMethod) return fail("validation_failed", "Field 'method' is required", 422);
    const reqId = body.id ?? "playground";
    const params = (body.params && typeof body.params === "object" && !Array.isArray(body.params)
      ? body.params
      : {}) as Record<string, unknown>;

    const canOps = actor.permissions.has("connectors:manage") && actor.permissions.has("evidence:write");
    let scope: "read_only" | "compliance_ops" = canOps ? "compliance_ops" : "read_only";
    if (body.scope !== undefined && body.scope !== null) {
      const requested = String(body.scope);
      if (!VALID_MCP_SCOPES.has(requested)) {
        return fail("validation_failed", `Invalid scope '${requested}'`, 422);
      }
      scope = requested === "compliance_ops" && !canOps ? "read_only" : (requested as "read_only" | "compliance_ops");
    }

    if (rpcMethod === "initialize") {
      return json({
        jsonrpc: "2.0",
        id: reqId,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: { name: "Vestra", version: "2.0.0" },
          instructions: "Vestra compliance MCP server. Only verified non-demo check runs and non-sample records count as audit proof.",
        },
      });
    }

    if (rpcMethod === "ping") {
      return json({ jsonrpc: "2.0", id: reqId, result: {} });
    }

    if (rpcMethod === "tools/list") {
      return json({
        jsonrpc: "2.0",
        id: reqId,
        result: {
          tools: MCP_TOOLS_CATALOG.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })),
        },
      });
    }

    if (rpcMethod === "tools/call") {
      const toolName = typeof params.name === "string" ? params.name.trim() : "";
      if (!toolName) {
        return json({ jsonrpc: "2.0", id: reqId, error: { code: -32602, message: "Invalid params: 'name' must be a non-empty string" } });
      }
      const entry = MCP_TOOLS_CATALOG.find(item => item.name === toolName);
      if (!entry) {
        return json({ jsonrpc: "2.0", id: reqId, error: { code: -32602, message: `Unknown MCP tool '${toolName}'` } });
      }
      if (entry.required_scope === "compliance_ops" && scope !== "compliance_ops") {
        return json({
          jsonrpc: "2.0",
          id: reqId,
          error: {
            code: -32001,
            message: `Tool '${toolName}' requires 'compliance_ops' scope (current scope is '${scope}')`,
            data: { required_scope: "compliance_ops", scope },
          },
        });
      }
      const toolArgs = (params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? params.arguments
        : {}) as Record<string, unknown>;
      const payload = buildMcpToolPayload(toolName, toolArgs, actor);
      return json({
        jsonrpc: "2.0",
        id: reqId,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload) }],
          structuredContent: payload,
          isError: false,
        },
      });
    }

    if (rpcMethod === "resources/list") {
      return json({ jsonrpc: "2.0", id: reqId, result: { resources: MCP_RESOURCES } });
    }

    if (rpcMethod === "resources/read") {
      const uri = typeof params.uri === "string" ? params.uri.trim() : "";
      if (!MCP_RESOURCES.some(item => item.uri === uri)) {
        return json({ jsonrpc: "2.0", id: reqId, error: { code: -32602, message: `Unknown MCP resource '${uri}'` } });
      }
      const toolForUri = uri === "vestra://readiness"
        ? "list_frameworks_readiness"
        : uri === "vestra://tests/failing"
          ? "list_failing_tests"
          : uri === "vestra://connectors"
            ? "list_connectors_health"
            : "get_audit_readiness_summary";
      const data = buildMcpToolPayload(toolForUri, {}, actor);
      return json({
        jsonrpc: "2.0",
        id: reqId,
        result: {
          contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data) }],
        },
      });
    }

    if (rpcMethod === "prompts/list") {
      return json({ jsonrpc: "2.0", id: reqId, result: { prompts: MCP_PROMPTS } });
    }

    if (rpcMethod === "prompts/get") {
      const promptName = typeof params.name === "string" ? params.name.trim() : "";
      if (!MCP_PROMPTS.some(item => item.name === promptName)) {
        return json({ jsonrpc: "2.0", id: reqId, error: { code: -32602, message: `Unknown MCP prompt '${promptName}'` } });
      }
      const promptArgs = (params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? params.arguments
        : {}) as Record<string, unknown>;
      if (promptName === "remediation_plan") {
        const testId = typeof promptArgs.test_id === "string" ? promptArgs.test_id.trim() : "";
        if (!testId) {
          return json({ jsonrpc: "2.0", id: reqId, error: { code: -32602, message: "'test_id' is required for remediation_plan" } });
        }
        const detail = buildMcpToolPayload("get_test_remediation", { test_id: testId }, actor);
        return json({
          jsonrpc: "2.0",
          id: reqId,
          result: {
            description: `Prioritized Vestra remediation plan for test '${testId}'.`,
            messages: [{
              role: "user",
              content: {
                type: "text",
                text: `Create a prioritized remediation plan for Vestra test '${testId}'.\n\n${JSON.stringify(detail, null, 2)}`,
              },
            }],
          },
        });
      }
      const readiness = buildMcpToolPayload("list_frameworks_readiness", promptArgs, actor);
      return json({
        jsonrpc: "2.0",
        id: reqId,
        result: {
          description: "Structured Vestra audit gap brief grounded in live org readiness and failing tests.",
          messages: [{
            role: "user",
            content: {
              type: "text",
              text: `Prepare a concise Vestra audit gap brief separating real proof from demo records.\n\n${JSON.stringify(readiness, null, 2)}`,
            },
          }],
        },
      });
    }

    return json({ jsonrpc: "2.0", id: reqId, error: { code: -32601, message: `Method not found: ${rpcMethod}` } });
  }

  // ------------------------------------------------ OpenAPI 3.1.0 Spec
  if (path === "/api/v1/openapi.json" && upperMethod === "GET") {
    return json(buildOpenApiSpec());
  }

  return null;
}

/** Fetch-compatible handler wrapper for composition in test harnesses and `designPreview.ts`. */
export async function wave2Handler(input: string, init?: RequestInit): Promise<Response> {
  const method = (init?.method ?? "GET").toUpperCase();
  const response = handleWave2Request(method, String(input), init?.body);
  if (response) return response;
  return fail("not_found", `No fake Wave 2 route for ${method} ${String(input)}`, 404);
}
