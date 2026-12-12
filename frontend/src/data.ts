import type { AutomatedTest, Integration } from "./types";

// Map directory slugs to server provider IDs where they differ.
export const DIRECTORY_TO_SERVER_ID: Record<string, string> = {
  "google-workspace": "gws",
  "mongodb-atlas": "mongodb_atlas",
  "entra-id": "entra",
};

export const SERVER_TO_DIRECTORY_ID: Record<string, string> = {
  gws: "google-workspace",
  mongodb_atlas: "mongodb-atlas",
};

export const toServerProviderId = (id: string): string => DIRECTORY_TO_SERVER_ID[id] ?? id;
export const toDirectoryId = (providerId: string): string => SERVER_TO_DIRECTORY_ID[providerId] ?? providerId;

export const integrations: Integration[] = [
  // Browsable Vestra connector directory. Providers backed by registered
  // server-side connectors collect live evidence when configured; see the
  // connector framework reference on the knowledge base. Everything else is a
  // planned directory entry, and the page says so.
  { id: "aws", name: "Amazon Web Services", mark: "AWS", color: "#f59e0b", group: "Cloud infrastructure", categories: ["Access", "Inventory", "Task creation", "Vulnerabilities"] },
  { id: "azure", name: "Microsoft Azure", mark: "AZ", color: "#0078d4", group: "Cloud infrastructure", categories: ["Access", "Inventory", "Vulnerabilities"] },
  { id: "gcp", name: "Google Cloud Platform", mark: "GC", color: "#1a73e8", group: "Cloud infrastructure", categories: ["Access", "Inventory", "Vulnerabilities"] },
  { id: "cloudflare", name: "Cloudflare", mark: "CF", color: "#f97316", group: "Cloud infrastructure", categories: ["Access", "Inventory", "Vulnerabilities"] },
  { id: "digitalocean", name: "DigitalOcean", mark: "DO", color: "#0080ff", group: "Cloud infrastructure", categories: ["Inventory"] },
  { id: "heroku", name: "Heroku", mark: "HK", color: "#6762a6", group: "Cloud infrastructure", categories: ["Access", "Inventory"] },
  { id: "oracle-cloud", name: "Oracle Cloud", mark: "OC", color: "#c74634", group: "Cloud infrastructure", categories: ["Access", "Inventory"] },
  { id: "vercel", name: "Vercel", mark: "VC", color: "#111827", group: "Cloud infrastructure", categories: ["Access", "Inventory"] },
  { id: "fastly", name: "Fastly", mark: "FA", color: "#e8203a", group: "Cloud infrastructure", categories: ["Inventory"] },
  { id: "kubernetes", name: "Kubernetes", mark: "K8", color: "#326ce5", group: "Cloud infrastructure", categories: ["Inventory", "Vulnerabilities"] },

  { id: "entra", name: "Microsoft Entra ID", mark: "M", color: "#2563eb", group: "Identity and access", categories: ["Access", "Groups", "People", "Single sign-on"] },
  { id: "okta", name: "Okta", mark: "OK", color: "#1564c0", group: "Identity and access", categories: ["Access", "Groups", "People", "Single sign-on"] },
  { id: "google-workspace", name: "Google Workspace", mark: "GW", color: "#ea4335", group: "Identity and access", categories: ["Access", "Groups", "People"] },
  { id: "jumpcloud", name: "JumpCloud", mark: "JC", color: "#1a91d6", group: "Identity and access", categories: ["Access", "People", "Single sign-on"] },
  { id: "onelogin", name: "OneLogin", mark: "OL", color: "#1c1f2b", group: "Identity and access", categories: ["Access", "Single sign-on"] },
  { id: "auth0", name: "Auth0", mark: "A0", color: "#eb5424", group: "Identity and access", categories: ["Access", "Single sign-on"] },
  { id: "duo", name: "Cisco Duo", mark: "DU", color: "#6bbf4b", group: "Identity and access", categories: ["Access"] },
  { id: "onepassword", name: "1Password", mark: "1P", color: "#1a8cff", group: "Identity and access", categories: ["Access", "People"] },
  { id: "hashicorp-vault", name: "HashiCorp Vault", mark: "HV", color: "#ffcf25", group: "Identity and access", categories: ["Access"] },

  { id: "crowdstrike", name: "CrowdStrike", mark: "CS", color: "#df1c2f", group: "Devices and endpoints", categories: ["Access", "Inventory", "Vulnerabilities"] },
  { id: "jamf", name: "Jamf Pro", mark: "JF", color: "#3b7dd8", group: "Devices and endpoints", categories: ["Devices", "Inventory"] },
  { id: "kandji", name: "Kandji", mark: "KA", color: "#5b4bff", group: "Devices and endpoints", categories: ["Devices", "Inventory"] },
  { id: "intune", name: "Microsoft Intune", mark: "IN", color: "#0078d4", group: "Devices and endpoints", categories: ["Devices", "Inventory"] },
  { id: "sentinelone", name: "SentinelOne", mark: "S1", color: "#6b21a8", group: "Devices and endpoints", categories: ["Devices", "Vulnerabilities"] },
  { id: "defender", name: "Microsoft Defender", mark: "DF", color: "#0f6cbd", group: "Devices and endpoints", categories: ["Devices", "Vulnerabilities"] },
  { id: "mosyle", name: "Mosyle", mark: "MO", color: "#1f7ae0", group: "Devices and endpoints", categories: ["Devices"] },
  { id: "automox", name: "Automox", mark: "AM", color: "#12c48b", group: "Devices and endpoints", categories: ["Devices", "Vulnerabilities"] },

  { id: "github", name: "GitHub", mark: "GH", color: "#18181b", group: "Code and development", categories: ["Access", "Inventory", "Task creation", "Task tracking"] },
  { id: "gitlab", name: "GitLab", mark: "GL", color: "#fc6d26", group: "Code and development", categories: ["Access", "Inventory", "Task tracking"] },
  { id: "bitbucket", name: "Bitbucket", mark: "BB", color: "#0052cc", group: "Code and development", categories: ["Access", "Inventory"] },
  { id: "azure-devops", name: "Azure DevOps", mark: "AD", color: "#0078d7", group: "Code and development", categories: ["Access", "Task tracking"] },
  { id: "circleci", name: "CircleCI", mark: "CI", color: "#343434", group: "Code and development", categories: ["Access", "Task tracking"] },
  { id: "jenkins", name: "Jenkins", mark: "JE", color: "#d33833", group: "Code and development", categories: ["Access", "Task tracking"] },
  { id: "snyk", name: "Snyk", mark: "SN", color: "#4c4a73", group: "Code and development", categories: ["Vulnerabilities"] },
  { id: "semgrep", name: "Semgrep", mark: "SG", color: "#1b6ac9", group: "Code and development", categories: ["Vulnerabilities"] },
  { id: "sonarqube", name: "SonarQube", mark: "SQ", color: "#4e9bcd", group: "Code and development", categories: ["Vulnerabilities"] },

  { id: "wiz", name: "Wiz", mark: "WZ", color: "#3423a6", group: "Security and vulnerabilities", categories: ["Inventory", "Vulnerabilities"] },
  { id: "tenable", name: "Tenable", mark: "TE", color: "#0d3d5c", group: "Security and vulnerabilities", categories: ["Vulnerabilities"] },
  { id: "qualys", name: "Qualys", mark: "QU", color: "#ed2e26", group: "Security and vulnerabilities", categories: ["Vulnerabilities"] },
  { id: "rapid7", name: "Rapid7", mark: "R7", color: "#e8501e", group: "Security and vulnerabilities", categories: ["Vulnerabilities"] },
  { id: "orca", name: "Orca Security", mark: "OR", color: "#2a3ea0", group: "Security and vulnerabilities", categories: ["Inventory", "Vulnerabilities"] },
  { id: "prisma-cloud", name: "Prisma Cloud", mark: "PC", color: "#fa582d", group: "Security and vulnerabilities", categories: ["Inventory", "Vulnerabilities"] },
  { id: "hackerone", name: "HackerOne", mark: "H1", color: "#494649", group: "Security and vulnerabilities", categories: ["Vulnerabilities"] },
  { id: "intruder", name: "Intruder", mark: "IT", color: "#1e2a5a", group: "Security and vulnerabilities", categories: ["Vulnerabilities"] },

  { id: "datadog", name: "Datadog", mark: "DD", color: "#632ca6", group: "Observability and logging", categories: ["Access", "Monitoring"] },
  { id: "splunk", name: "Splunk", mark: "SP", color: "#e8500f", group: "Observability and logging", categories: ["Monitoring"] },
  { id: "sumologic", name: "Sumo Logic", mark: "SU", color: "#1a1a4b", group: "Observability and logging", categories: ["Monitoring"] },
  { id: "newrelic", name: "New Relic", mark: "NR", color: "#00ac69", group: "Observability and logging", categories: ["Monitoring"] },
  { id: "grafana", name: "Grafana", mark: "GF", color: "#f46800", group: "Observability and logging", categories: ["Monitoring"] },
  { id: "elastic", name: "Elastic", mark: "EL", color: "#0b64dd", group: "Observability and logging", categories: ["Monitoring"] },
  { id: "sentry", name: "Sentry", mark: "SE", color: "#4b3f72", group: "Observability and logging", categories: ["Access", "Monitoring"] },
  { id: "pagerduty", name: "PagerDuty", mark: "PD", color: "#06ac38", group: "Observability and logging", categories: ["Monitoring", "Notifications"] },

  { id: "jira", name: "Jira", mark: "JI", color: "#2563eb", group: "Ticketing and projects", categories: ["Access", "Task creation", "Task tracking"] },
  { id: "linear", name: "Linear", mark: "LI", color: "#5e6ad2", group: "Ticketing and projects", categories: ["Access", "Task creation", "Task tracking"] },
  { id: "asana", name: "Asana", mark: "AS", color: "#f06a6a", group: "Ticketing and projects", categories: ["Task creation", "Task tracking"] },
  { id: "clickup", name: "ClickUp", mark: "CU", color: "#7b68ee", group: "Ticketing and projects", categories: ["Task creation", "Task tracking"] },
  { id: "monday", name: "monday.com", mark: "MD", color: "#ff3d57", group: "Ticketing and projects", categories: ["Task creation", "Task tracking"] },
  { id: "servicenow", name: "ServiceNow", mark: "SV", color: "#0d7c66", group: "Ticketing and projects", categories: ["Task creation", "Task tracking"] },
  { id: "shortcut", name: "Shortcut", mark: "SH", color: "#4f46e5", group: "Ticketing and projects", categories: ["Task tracking"] },

  { id: "workday", name: "Workday", mark: "WD", color: "#0875e1", group: "People and HR", categories: ["People"] },
  { id: "bamboohr", name: "BambooHR", mark: "BH", color: "#6ec028", group: "People and HR", categories: ["People"] },
  { id: "rippling", name: "Rippling", mark: "RP", color: "#f0b429", group: "People and HR", categories: ["Devices", "People"] },
  { id: "gusto", name: "Gusto", mark: "GU", color: "#f45d48", group: "People and HR", categories: ["People"] },
  { id: "hibob", name: "HiBob", mark: "HB", color: "#e2295e", group: "People and HR", categories: ["People"] },
  { id: "personio", name: "Personio", mark: "PE", color: "#0d2f6e", group: "People and HR", categories: ["People"] },
  { id: "deel", name: "Deel", mark: "DL", color: "#1a1a1a", group: "People and HR", categories: ["People"] },
  { id: "adp", name: "ADP", mark: "AP", color: "#d0271d", group: "People and HR", categories: ["People"] },

  { id: "snowflake", name: "Snowflake", mark: "SF", color: "#29b5e8", group: "Data platforms", categories: ["Access", "Inventory"] },
  { id: "bigquery", name: "BigQuery", mark: "BQ", color: "#4285f4", group: "Data platforms", categories: ["Access", "Inventory"] },
  { id: "databricks", name: "Databricks", mark: "DB", color: "#ff3621", group: "Data platforms", categories: ["Access", "Inventory"] },
  { id: "mongodb-atlas", name: "MongoDB Atlas", mark: "MG", color: "#13aa52", group: "Data platforms", categories: ["Access", "Inventory"] },
  { id: "redshift", name: "Amazon Redshift", mark: "RS", color: "#8c4fff", group: "Data platforms", categories: ["Access", "Inventory"] },

  { id: "slack", name: "Slack", mark: "SL", color: "#7c3aed", group: "Communication", categories: ["Notifications"] },
  { id: "teams", name: "Microsoft Teams", mark: "TM", color: "#5059c9", group: "Communication", categories: ["Notifications"] },
  { id: "zoom", name: "Zoom", mark: "ZM", color: "#2d8cff", group: "Communication", categories: ["Access"] },

  { id: "confluence", name: "Confluence", mark: "CO", color: "#0f6fde", group: "Business systems", categories: ["Access"] },
  { id: "notion", name: "Notion", mark: "NO", color: "#111827", group: "Business systems", categories: ["Access"] },
  { id: "salesforce", name: "Salesforce", mark: "SC", color: "#00a1e0", group: "Business systems", categories: ["Access"] },
  { id: "hubspot", name: "HubSpot", mark: "HS", color: "#ff5c35", group: "Business systems", categories: ["Access", "Trust Center"] },
  { id: "zendesk", name: "Zendesk", mark: "ZD", color: "#03363d", group: "Business systems", categories: ["Access"] },
  { id: "docusign", name: "DocuSign", mark: "DS", color: "#ffcc22", group: "Business systems", categories: ["Access"] },
  { id: "stripe", name: "Stripe", mark: "ST", color: "#635bff", group: "Business systems", categories: ["Access"] },
  { id: "netsuite", name: "NetSuite", mark: "NS", color: "#1c5c9c", group: "Business systems", categories: ["Access"] },
  { id: "openai", name: "OpenAI", mark: "OA", color: "#111827", group: "Business systems", categories: ["Access"] },
  { id: "anthropic", name: "Anthropic", mark: "AN", color: "#d97757", group: "Business systems", categories: ["Access"] },
  { id: "mcp", name: "External MCP Server", mark: "MC", color: "#4f46e5", group: "Business systems", categories: ["AI & MCP Federation", "Monitoring"] },
];

export const automatedTests: AutomatedTest[] = [
  { id: "public-ssh", name: "Public SSH denied (AWS)", description: "Verifies EC2 security groups restrict inbound SSH traffic from the public internet.", category: "Network", source: "Amazon Web Services", owner: "Engineering", state: "overdue", resources: 5, failing: 3, lastRun: "15m ago", frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"] },
  { id: "mfa", name: "MFA enforced for privileged access", description: "Checks active privileged accounts for registered and enforced multi-factor authentication.", category: "Access", source: "Microsoft Entra ID", owner: "Security", state: "failing", resources: 24, failing: 1, lastRun: "4m ago", frameworks: ["PCI DSS 4.0.1", "SOC 2"] },
  { id: "root-mfa", name: "Root account MFA enabled (AWS)", description: "Checks that the AWS root account has an MFA device enabled.", category: "Access", source: "Amazon Web Services", owner: "Cloud", state: "passing", resources: 1, failing: 0, lastRun: "18m ago", frameworks: ["PCI DSS 4.0.1", "SOC 2", "ISO 27001:2022"] },
  { id: "storage-public", name: "Storage blocks public access", description: "Detects buckets and blob containers that allow anonymous public access.", category: "Infrastructure", source: "AWS + Azure", owner: "Cloud", state: "passing", resources: 68, failing: 0, lastRun: "28m ago", frameworks: ["PCI DSS 4.0.1", "SOC 2"] },
  { id: "stale-users", name: "Inactive accounts disabled", description: "Flags enabled user accounts with no sign-in activity for more than 90 days.", category: "Access", source: "Microsoft Entra ID", owner: "IT", state: "failing", resources: 622, failing: 8, lastRun: "1h ago", frameworks: ["PCI DSS 4.0.1"] },
  { id: "audit-logs", name: "Cloud audit logging enabled", description: "Verifies activity and administrative logs are enabled across in-scope cloud subscriptions.", category: "Logging", source: "AWS + Azure", owner: "Security", state: "passing", resources: 27, failing: 0, lastRun: "42m ago", frameworks: ["PCI DSS 4.0.1", "SOC 2"] },
  { id: "disk-encryption", name: "Production disks encrypted", description: "Checks encryption-at-rest settings for production volumes and managed databases.", category: "Infrastructure", source: "Amazon Web Services", owner: "Cloud", state: "passing", resources: 93, failing: 0, lastRun: "33m ago", frameworks: ["PCI DSS 4.0.1", "ISO 27001:2022"] },
  { id: "endpoint", name: "Endpoint security agent installed", description: "Checks enrolled devices for a healthy endpoint protection agent.", category: "Devices", source: "CrowdStrike", owner: "IT", state: "failing", resources: 720, failing: 12, lastRun: "2h ago", frameworks: ["PCI DSS 4.0.1", "SOC 2"] },
  { id: "ca-policy", name: "Conditional Access policies enforced", description: "Detects disabled or report-only policies that protect privileged access.", category: "Access", source: "Microsoft Entra ID", owner: "Security", state: "passing", resources: 16, failing: 0, lastRun: "1h ago", frameworks: ["PCI DSS 4.0.1"] },
  { id: "branch-protection", name: "Protected branches require reviews", description: "Verifies protected branches require review and status checks before merge.", category: "Code", source: "GitHub", owner: "Engineering", state: "passing", resources: 41, failing: 0, lastRun: "3h ago", frameworks: ["SOC 2", "ISO 27001:2022"] },
];
