import type { Check, Integration } from "./claims";

type Topic =
  | "mfa" | "access" | "priv" | "life" | "pw" | "logging" | "monitor" | "enc" | "transit"
  | "change" | "endpoint" | "backup" | "vuln" | "net" | "secrets" | "data" | "sdlc" | "config";

type Controls = Check["controls"];

const TOPICS: Record<Topic, Controls> = {
  mfa: { pci: ["8.4.2"], soc2: ["CC6.1"], iso: ["A.8.5"] },
  access: { pci: ["7.2.2"], soc2: ["CC6.3"], iso: ["A.5.15"] },
  priv: { pci: ["7.2.4"], soc2: ["CC6.3"], iso: ["A.8.2"] },
  life: { pci: ["8.2.6"], soc2: ["CC6.2"], iso: ["A.5.18"] },
  pw: { pci: ["8.3.6"], soc2: ["CC6.1"], iso: ["A.5.17"] },
  logging: { pci: ["10.2.1"], soc2: ["CC7.2"], iso: ["A.8.15"] },
  monitor: { pci: ["10.4.1"], soc2: ["CC7.2"], iso: ["A.8.16"] },
  enc: { pci: ["3.5.1"], soc2: ["CC6.7"], iso: ["A.8.24"] },
  transit: { pci: ["4.2.1"], soc2: ["CC6.7"], iso: ["A.8.24"] },
  change: { pci: ["6.5.1"], soc2: ["CC8.1"], iso: ["A.8.32"] },
  endpoint: { pci: ["5.2.1"], soc2: ["CC6.8"], iso: ["A.8.7", "A.8.1"] },
  backup: { soc2: ["A1.2"], iso: ["A.8.13"] },
  vuln: { pci: ["11.3.1"], soc2: ["CC7.1"], iso: ["A.8.8"] },
  net: { pci: ["1.2.1"], soc2: ["CC6.6"], iso: ["A.8.20"] },
  secrets: { pci: ["8.6.2"], soc2: ["CC6.1"], iso: ["A.8.4"] },
  data: { pci: ["3.2.1"], soc2: ["CC6.5"], iso: ["A.8.10"] },
  sdlc: { pci: ["6.2.4"], soc2: ["CC8.1"], iso: ["A.8.28"] },
  config: { pci: ["2.2.1"], soc2: ["CC6.8"], iso: ["A.8.9"] },
};

type Row = readonly [key: string, title: string, reads: string, failsWhen: string, topic: Topic];

interface ProviderDef {
  name: string;
  slug: string;
  category: string;
  rows: readonly Row[];
}

/*
 * Fictional, dev-only previews for unbuilt providers only, so they never
 * duplicate or contradict the 36 live server-backed connectors in claims.ts.
 * test/showcase.test.ts verifies zero overlap with live checks and zero
 * standalone Microsoft Intune provider.
 */
const PROVIDERS: readonly ProviderDef[] = [
  {
    name: "1Password",
    slug: "1password",
    category: "Password management",
    rows: [
      ["account-2fa", "Members must use two-factor authentication", "Reads account authentication policy.", "Two-factor authentication is not required.", "mfa"],
      ["sso-required", "SSO is enforced for members", "Reads unlock and sign-in SSO configuration.", "Members can sign in without SSO.", "mfa"],
      ["vault-access", "Vault access follows groups", "Reads vault permissions assigned to individual users.", "Production vaults grant access to individuals instead of groups.", "access"],
      ["owner-count", "Owners and admins are limited", "Counts members with owner and admin roles.", "More than five users are owners or admins.", "priv"],
      ["audit-events", "Events reporting is streamed", "Reads Events API integration status.", "No events integration is configured.", "logging"],
      ["service-account-tokens", "Service account tokens are scoped", "Reads service accounts and vault grants.", "A service account has write access to every vault.", "secrets"],
    ],
  },
  {
    name: "Terraform Cloud",
    slug: "terraform-cloud",
    category: "Developer platform",
    rows: [
      ["org-2fa", "Organization requires two-factor authentication", "Reads organization authentication policy.", "Two-factor authentication is not enforced.", "mfa"],
      ["workspace-approval", "Workspaces require apply approval", "Reads auto-apply setting per workspace.", "Production workspaces auto-apply.", "change"],
      ["sentinel-policies", "Policy checks are enforced", "Reads policy sets and enforcement levels.", "No policy set is applied to production workspaces.", "change"],
      ["variable-sensitive", "Secret variables are marked sensitive", "Reads variables whose names suggest secrets.", "A key-like variable is not sensitive.", "secrets"],
      ["state-access", "State access is restricted", "Reads workspace remote state sharing and team access.", "State is shared with the whole organization.", "access"],
      ["drift-detection", "Drift detection runs", "Reads health assessment settings.", "Health assessments are off for production workspaces.", "monitor"],
    ],
  },
  {
    name: "Heroku",
    slug: "heroku",
    category: "Developer platform",
    rows: [
      ["team-2fa", "Team requires two-factor authentication", "Reads team settings for 2FA enforcement.", "Two-factor authentication is not enforced.", "mfa"],
      ["ssl-certs", "Apps serve valid TLS certificates", "Reads domains and SNI endpoint certificates.", "A custom domain has an expired or missing certificate.", "transit"],
      ["postgres-ssl", "Postgres connections require SSL", "Reads Heroku Postgres plan and sslmode in config.", "A database URL does not require sslmode.", "transit"],
      ["postgres-backups", "Postgres backups are scheduled", "Reads backup schedules for databases.", "A production database has no scheduled backup.", "backup"],
      ["private-spaces", "Production apps run in Private Spaces", "Reads app space membership.", "A production app runs in the common runtime.", "net"],
    ],
  },
  {
    name: "Atlassian Confluence",
    slug: "atlassian-confluence",
    category: "Documentation",
    rows: [
      ["site-sso", "SSO is enforced", "Reads authentication policy for the Atlassian organization.", "Users can sign in with a password.", "mfa"],
      ["anonymous-access", "Anonymous access is disabled", "Reads global permissions for anonymous users.", "Anonymous users can view content.", "access"],
      ["public-links", "Public links are disabled", "Reads public link setting.", "Public links are enabled.", "data"],
      ["page-restrictions", "Policy pages have change history", "Reads page version history and restrictions on policy spaces.", "Policy pages can be edited by all users.", "change"],
    ],
  },
  {
    name: "Zoom",
    slug: "zoom",
    category: "Communication",
    rows: [
      ["sso-required", "SSO is required for sign-in", "Reads account SSO settings.", "Users can sign in with a Zoom password.", "mfa"],
      ["meeting-passcode", "Meetings require a passcode", "Reads meeting security settings.", "Passcodes are not required.", "access"],
      ["waiting-room", "Waiting room is enabled by default", "Reads meeting security settings.", "Waiting room is off.", "access"],
      ["recording-cloud-controls", "Cloud recordings are access-controlled", "Reads recording sharing and passcode settings.", "Recordings are shared publicly by default.", "data"],
    ],
  },
];

function expand(p: ProviderDef): Check[] {
  return p.rows.map(([key, title, reads, failsWhen, topic]): Check => ({
    id: `${p.slug}-${key}`,
    title,
    provider: p.name,
    tier: "live",
    controls: TOPICS[topic],
    reads,
    failsWhen,
  }));
}

export const SHOWCASE_CHECKS: Check[] = PROVIDERS.flatMap(expand);

/** One integration per showcase provider that the base list does not already name. */
export function showcaseIntegrations(existing: readonly Integration[]): Integration[] {
  const names: ReadonlySet<string> = new Set(existing.map((i) => i.name));
  return PROVIDERS.filter((p) => !names.has(p.name)).map(
    (p): Integration => ({
      slug: p.slug,
      name: p.name,
      category: p.category,
      tier: "live",
      checkIds: SHOWCASE_CHECKS.filter((c) => c.provider === p.name).map((c) => c.id),
    }),
  );
}
