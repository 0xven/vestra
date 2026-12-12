/**
 * Structured data for all seven homepage sections on site/src/pages/index.astro.
 * Every framework count, check count, and connector count is derived from
 * claims.ts and derived.ts so nothing drifts from the shipped backend.
 */
import { BRAND } from "./brand";
import { COMMON_CONTROL_SEED_COUNT, MONITOR_COUNT } from "./claims";
import {
  framework,
  frameworkCountText,
  joinedLiveFrameworks,
  liveChecks,
  liveFrameworks,
  liveIntegrations,
  sharedChecks,
} from "./derived";
import {
  MCP_PROMPTS,
  MCP_PROTOCOL_VERSION,
  MCP_RESOURCES,
  MCP_RESOURCE_TEMPLATES,
  MCP_TOKEN_PLACEHOLDER,
  MCP_TOKEN_PREFIX,
  MCP_TOOLS,
} from "./mcp";
import { SAMPLE_LABEL } from "./readings";
import { CTA_PRIMARY, CTA_SECONDARY, GITHUB_URL, LICENSE_NAME, REPLY_TIME } from "./site";

const checkCount = liveChecks().length;
const integrationCount = liveIntegrations().length;
const frameworkCount = liveFrameworks().length;
const sharedCheckCount = sharedChecks().length;
const liveFrameworksText = joinedLiveFrameworks();

export const HOME_META = {
  title: `${BRAND} | Open-Source Proof-Gated Compliance Infrastructure`,
  description: `Open-source compliance proven by evidence, never by checkboxes. Connect ${integrationCount} read-only connectors across ${liveFrameworksText}, expose scoped posture to AI agents over bidirectional MCP, and deliver SHA-256 verified audit packages.`,
} as const;

/* ------------------------------------------------------------------ */
/* Section 1: #hero                                                    */
/* ------------------------------------------------------------------ */

export const HOME_HERO = {
  kicker: `APACHE-2.0 OPEN SOURCE · PROOF-GATED COMPLIANCE · MCP ${MCP_PROTOCOL_VERSION}`,
  title: "Compliance proven by evidence, never by checkboxes.",
  subheadline: `Self-host with Docker Compose or run hosted. Connect ${integrationCount} read-only connectors to run ${checkCount} automated checks across ${liveFrameworksText}, connect AI agents over bidirectional MCP, and deliver SHA-256 verified audit packages and live Trust Centers.`,
  primaryCta: { label: CTA_PRIMARY, href: "/contact?kind=demo" },
  secondaryCta: { label: CTA_SECONDARY, href: "#platform" },
  openSourceCta: { label: `View on GitHub (${LICENSE_NAME})`, href: GITHUB_URL },
  tertiaryLink: { label: `Inspect all ${checkCount} live checks`, href: "/integrations#connectors" },
  sampleBadge: SAMPLE_LABEL,
} as const;

export interface HeroConsoleRow {
  label: string;
  value: string;
  mono?: boolean;
  tone?: "pass" | "fail" | "stale" | "neutral";
}

export interface HeroConsoleTab {
  id: "checks-ledger" | "common-controls" | "mcp-server" | "trust-center";
  label: string;
  consoleUrl: string;
  eyebrow: string;
  title: string;
  status: string;
  statusTone: "pass" | "fail" | "stale" | "neutral";
  summary: string;
  rows: readonly HeroConsoleRow[];
  footnote: string;
}

export const HERO_CONSOLE_TABS: readonly HeroConsoleTab[] = [
  {
    id: "checks-ledger",
    label: "Checks Ledger",
    consoleUrl: "app.vestra.example/tests/aws_s3_public_access",
    eyebrow: "AUTOMATED CHECK RUN",
    title: "aws_s3_public_access · S3 public access blocked",
    status: "Failing",
    statusTone: "fail",
    summary: "13 passing / 14 buckets inspected in us-east-1.",
    rows: [
      { label: "Trigger", value: "scheduled · counts_as_proof: true", mono: true },
      { label: "Mapped controls", value: "PCI 7.3.1 · SOC 2 CC6.6", mono: true },
      { label: "Failing entity", value: "s3://acme-exports-staging (BlockPublicPolicy=false)", mono: true, tone: "fail" },
      { label: "Integrity hash", value: "evidence_sha256: 7d2f...a91c", mono: true },
    ],
    footnote: "Demo runs (trigger = 'demo') are isolated and never counted as audit proof.",
  },
  {
    id: "common-controls",
    label: "Common Controls",
    consoleUrl: "app.vestra.example/common-controls/CC-IAM-01",
    eyebrow: "CROSS-FRAMEWORK SPINE",
    title: "CC-IAM-01 · Multi-Factor Authentication Enforcement",
    status: "Ready",
    statusTone: "pass",
    summary: "One canonical control mapped across both active catalogs.",
    rows: [
      { label: "Mapped controls", value: "PCI DSS 8.4.2 · SOC 2 CC6.1", mono: true },
      { label: "Check snapshot", value: "okta_mfa_enforcement (non-demo · sha256: 9f4c...2a1b)", mono: true, tone: "pass" },
      { label: "Linked policy", value: "Access Control Policy v3 (published)", tone: "pass" },
      { label: "Write gate", value: "Verified on read · zero sample records", mono: true },
    ],
    footnote: "Readiness recomputes on read whenever a check regresses or a document expires.",
  },
  {
    id: "mcp-server",
    label: "MCP Server",
    consoleUrl: "app.vestra.example/api/v1/mcp",
    eyebrow: `BIDIRECTIONAL MCP ${MCP_PROTOCOL_VERSION}`,
    title: "POST /api/v1/mcp -> tools/call (list_failing_tests)",
    status: "200 OK",
    statusTone: "pass",
    summary: "Scoped Bearer token returning structured failing entities to an IDE agent.",
    rows: [
      { label: "Authorization", value: `Bearer ${MCP_TOKEN_PLACEHOLDER} (scope: read_only)`, mono: true },
      { label: "Surface", value: `${MCP_TOOLS.length} tools · ${MCP_RESOURCES.length} resources · ${MCP_RESOURCE_TEMPLATES.length} templates · ${MCP_PROMPTS.length} prompts`, mono: true },
      { label: "Outbound MCP", value: "Federated mcp connector with read-only annotation guard", mono: true, tone: "pass" },
      { label: "Transport", value: "Streamable HTTP + local stdio", mono: true },
    ],
    footnote: "Write actions require compliance_ops scope and matching organization permissions.",
  },
  {
    id: "trust-center",
    label: "Trust Center",
    consoleUrl: "app.vestra.example/trust/acme-payments",
    eyebrow: "AUDIT ZIP & BUYER TRUST CENTER",
    title: "vestra-audit-soc2-2026-package.zip",
    status: "SHA-256 Verified",
    statusTone: "pass",
    summary: "Deterministic auditor archive and reference-backed buyer portal.",
    rows: [
      { label: "Manifest files", value: "MANIFEST.json · SHA256SUMS.txt · control-matrix.csv", mono: true },
      { label: "Observation", value: "requests/IR-001/observation.json (non-demo only)", mono: true, tone: "pass" },
      { label: "Buyer gate", value: "Clickwrap NDA SHA-256 hash + expiring share links", mono: true },
      { label: "Withholding", value: "Expired or archived documents withheld on read", tone: "pass" },
    ],
    footnote: "Sample records (origin = 'sample') and demo runs are excluded from archives and Trust Centers.",
  },
] as const;

export interface HeroProofTile {
  label: string;
  value: string;
  detail: string;
}

export const HERO_PROOF_STRIP: readonly HeroProofTile[] = [
  {
    label: "Live frameworks",
    value: `${frameworkCount} live catalogs`,
    detail: `${framework("pci-dss").name} ${framework("pci-dss").version} (${frameworkCountText("pci-dss")}) · ${framework("soc-2").name} (${frameworkCountText("soc-2")})`,
  },
  {
    label: "Automated coverage",
    value: `${integrationCount} connectors · ${checkCount} checks`,
    detail: "Cloud, identity, code, edge, security, MDM, HRIS, workflow, data, payments, and outbound MCP",
  },
  {
    label: "Bidirectional MCP",
    value: `MCP ${MCP_PROTOCOL_VERSION} · OpenAPI 3.1`,
    detail: `${MCP_TOOLS.length} tools · ${MCP_RESOURCES.length} resources · ${MCP_RESOURCE_TEMPLATES.length} templates · ${MCP_PROMPTS.length} prompts · ${MCP_TOKEN_PREFIX}`,
  },
  {
    label: "Hardened & open",
    value: `${LICENSE_NAME} · Postgres 16 RLS`,
    detail: "pgcrypto write-only vault · append-only snapshots · SHA-256 audit ZIPs",
  },
] as const;

/* ------------------------------------------------------------------ */
/* Section 2: #integrations                                            */
/* ------------------------------------------------------------------ */

export const HOME_INTEGRATIONS = {
  eyebrow: "CONNECTOR ARCHITECTURE",
  title: "Connect your stack with scoped read access and verified probes.",
  summaryPill: `${integrationCount} live connectors · ${checkCount} automated checks · ${frameworkCount} live frameworks`,
  lede: "Every connector stores secrets in a write-only pgcrypto vault, verifies permissions with a read-only pre-save probe that writes zero fake evidence, and runs on demand or on schedule.",
  footerLink: { label: "Inspect every connector, scope, and check rule", href: "/integrations" },
} as const;

/* ------------------------------------------------------------------ */
/* Section 3: #platform                                                */
/* ------------------------------------------------------------------ */

export interface PlatformPillar {
  id: string;
  span: "wide" | "narrow";
  eyebrow: string;
  title: string;
  headline: string;
  body: string;
  highlights: readonly string[];
  linkLabel: string;
  href: string;
}

export const HOME_PLATFORM = {
  eyebrow: "THE PLATFORM",
  title: "One proof-gated workspace for every compliance, risk, audit, and buyer review.",
  sharedSummary: `${sharedCheckCount} of ${checkCount} automated checks evidence controls across ${liveFrameworksText} simultaneously.`,
  sectionLink: { label: "Explore the full workspace", href: "/product" },
} as const;

export const PLATFORM_PILLARS: readonly PlatformPillar[] = [
  {
    id: "compliance-evidence",
    span: "wide",
    eyebrow: "PROOF GATE & COMMON CONTROLS",
    title: "Compliance & evidence",
    headline: `Proof-gated readiness across ${checkCount} automated checks and ${MONITOR_COUNT} internal record monitors.`,
    body: `Connect read-only checks, current SHA-256 documents, approved policies, and ${MONITOR_COUNT} internal monitors directly to mapped controls and ${COMMON_CONTROL_SEED_COUNT} canonical common controls. Readiness recomputes on read whenever evidence expires or a check regresses.`,
    highlights: [
      "Server rejects implemented status without current non-sample proof",
      `${sharedCheckCount} of ${checkCount} checks map to both ${liveFrameworksText}`,
      "Per-entity failing resources and time-boxed audited snooze exceptions",
    ],
    linkLabel: "Explore evidence management",
    href: "/product#evidence",
  },
  {
    id: "risk-vendor",
    span: "narrow",
    eyebrow: "REGISTERS & MONITORS",
    title: "Risk & vendor oversight",
    headline: "Derived risk scoring, severity-bound remediation windows, and gated vendor assurance.",
    body: "Score risks from likelihood and impact on read, compute vulnerability remediation windows from severity, and gate critical vendor activation on current assurance reports. Access reviews, incidents, and continuity exercises feed internal control monitors.",
    highlights: [
      "Derived likelihood x impact risk scoring",
      "Critical vendor activation requires current assurance",
      "Registers wired directly into internal monitors",
    ],
    linkLabel: "Walk through risk and vendor controls",
    href: "/contact?kind=demo",
  },
  {
    id: "audit-preparation",
    span: "narrow",
    eyebrow: "FIELDWORK & ARCHIVES",
    title: "Audit preparation",
    headline: "Idempotent PBC seeding, frozen manifests, and deterministic Audit Package ZIPs.",
    body: "Seed sequential information requests across your active framework scope, freeze prepared_manifest snapshots at submission, restrict external assessors to assigned engagements, and export a deterministic ZIP with MANIFEST.json and SHA256SUMS.txt.",
    highlights: [
      "Sequential IR-001 PBC request seeding",
      "Scoped audits:review_assigned assessor access",
      "Offline-verifiable SHA256SUMS.txt evidence archive",
    ],
    linkLabel: "Inspect a sample audit package",
    href: "/product#audit-package",
  },
  {
    id: "customer-trust",
    span: "wide",
    eyebrow: "TRUST CENTER & QUESTIONNAIRES",
    title: "Customer trust",
    headline: "Reference-backed Trust Centers with clickwrap NDA and zero AI-guessed questionnaires.",
    body: "Publish a Buyer Trust Center (/trust/{slug}) that resolves live record references on every visit and automatically withholds expired or archived documents. Enforce SHA-256 clickwrap NDA acceptance, issue expiring share links, and answer questionnaires from your approved library.",
    highlights: [
      "Expired or archived artifacts auto-withheld on read",
      "SHA-256 clickwrap NDA acceptance and approval queue",
      "Zero generated questionnaire text: approved library reuse only",
    ],
    linkLabel: "Explore the Trust Center",
    href: "/product#trust-center",
  },
] as const;

export const PROOF_GATE_RULES: readonly { trigger: string; outcome: string }[] = [
  { trigger: "Demo check run", outcome: "Ignored (awaiting_first_run)" },
  { trigger: "Sample record", outcome: "Excluded (origin = 'sample')" },
  { trigger: "Draft policy", outcome: "Rejected (requires approved or published)" },
  { trigger: "Expired document", outcome: "Drops to unproven on read" },
  { trigger: "Empty vendor response", outcome: "Recorded as check_failed, never pass" },
  { trigger: "Failing real-data monitor", outcome: "Hard blocker on implemented status" },
] as const;

/* ------------------------------------------------------------------ */
/* Section 4: #mcp                                                     */
/* ------------------------------------------------------------------ */

export const HOME_MCP = {
  eyebrow: `BIDIRECTIONAL MCP ${MCP_PROTOCOL_VERSION}`,
  title: "Compliance state inside your IDE, CI pipeline, and federated MCP servers.",
  lede: `Serve ${MCP_TOOLS.length} tools, ${MCP_RESOURCES.length} resources, ${MCP_RESOURCE_TEMPLATES.length} URI templates, and ${MCP_PROMPTS.length} prompts over Streamable HTTP (POST /api/v1/mcp) or local stdio using scoped ${MCP_TOKEN_PREFIX} tokens, and audit external MCP servers through Vestra's outbound read-only MCP connector.`,
  sampleBadge: "Illustrative sample output",
} as const;

/* ------------------------------------------------------------------ */
/* Section 5: #architecture                                            */
/* ------------------------------------------------------------------ */

export interface ComparisonRow {
  dimension: string;
  checkboxGrc: string;
  vestra: string;
}

export interface ArchitectureCard {
  id: string;
  tag: string;
  title: string;
  body: string;
  proofSpec: string;
}

export const HOME_ARCHITECTURE = {
  eyebrow: "ARCHITECTURAL INTEGRITY",
  title: "Built to prove every status and isolate every tenant.",
  lede: "A compliance platform holds your most sensitive posture data. Vestra enforces tenant isolation, append-only evidence, and encrypted secrets at the database and protocol layers, with every line of check code inspectable under Apache-2.0.",
  honestAssurance: `Every control above runs in production code today. ${BRAND} does not hold a SOC 2 report or an ISO 27001 certificate.`,
  securityLink: { label: "Inspect the full security architecture", href: "/security" },
} as const;

export const GRC_COMPARISON: readonly ComparisonRow[] = [
  {
    dimension: "Control status",
    checkboxGrc: "Self-attested toggles remain green after evidence expires.",
    vestra: "Derived on read; server rejects implemented claims without current non-sample proof and blocks on failing real monitors.",
  },
  {
    dimension: "Demo & sample hygiene",
    checkboxGrc: "Seed fixtures blend with production records to inflate readiness.",
    vestra: "Strict truth boundary; demo check runs and sample records never count toward readiness or audit exports.",
  },
  {
    dimension: "Evidence integrity",
    checkboxGrc: "Mutable rows and overwritten screenshot uploads.",
    vestra: "Append-only evidence_snapshots and audit_events with canonical SHA-256 digests and read-time binary verification.",
  },
  {
    dimension: "Multi-tenant isolation",
    checkboxGrc: "Application WHERE filters vulnerable to a single missed clause.",
    vestra: "PostgreSQL 16 FORCE ROW LEVEL SECURITY with per-transaction app.current_org and pool RESET ALL.",
  },
  {
    dimension: "Engineering & auditor handoff",
    checkboxGrc: "Portal-only spreadsheets, closed-source black-box checks, and stale PDF trust pages.",
    vestra: `Apache-2.0 open source, bidirectional MCP ${MCP_PROTOCOL_VERSION}, OpenAPI 3.1, HMAC-SHA256 webhooks, deterministic Audit ZIPs, and live Trust Centers.`,
  },
] as const;

export const SECURITY_ARCHITECTURE_CARDS: readonly ArchitectureCard[] = [
  {
    id: "force-rls",
    tag: "POSTGRES 16 / FORCE RLS",
    title: "Database-enforced row level security",
    body: "Every tenant table enforces PostgreSQL row level security bound to SET LOCAL app.current_org under a non-superuser role with no TRUNCATE and pool RESET ALL.",
    proofSpec: "rolsuper: false · rolbypassrls: false · pool: RESET ALL",
  },
  {
    id: "append-only",
    tag: "APPEND-ONLY / SHA-256",
    title: "Evidence that cannot be rewritten",
    body: "Automated snapshots and audit events accept inserts only. The runtime role holds no UPDATE or DELETE grants on either table.",
    proofSpec: "evidence_snapshots: INSERT ONLY · audit_events: INSERT ONLY",
  },
  {
    id: "pgcrypto-vault",
    tag: "PGCRYPTO / WRITE-ONLY",
    title: "Write-only connector credential vault",
    body: "Connector credentials encrypt at rest with pgp_sym_encrypt under a server-held key. Browsers receive at most a 4-character suffix hint; MCP health reads never decrypt secrets.",
    proofSpec: "pgp_sym_encrypt · last-4 hint only · zero browser exposure",
  },
  {
    id: "sigv4-storage",
    tag: "S3 / R2 / SHA-256",
    title: "Zero-dependency SigV4 content store",
    body: "Evidence binaries store by SHA-256 content address on local disk or S3 / Cloudflare R2 via Python stdlib SigV4, refusing HTTP redirects and re-verifying SHA-256 on every read.",
    proofSpec: "<org_uuid>/<sha256[:2]>/<sha256> · read-time verify",
  },
  {
    id: "openapi-31",
    tag: "OPENAPI 3.1.0",
    title: "Introspected API specification without drift",
    body: "GET /api/v1/openapi.json is generated directly from the permission-gated HTTP router, exposing exact auth tiers, parameters, and payload bounds.",
    proofSpec: "GET /api/v1/openapi.json · router-introspected",
  },
  {
    id: "hardened-auth",
    tag: "SCRYPT / HTTPONLY / TOKENS",
    title: "Hardened sessions and SHA-256 tokens",
    body: "Console sign-in uses scrypt hashing, 8-failure lockout, and HttpOnly SameSite=Lax cookies. MCP tokens, webhook secrets, and NDA share links store only as SHA-256 digests.",
    proofSpec: "scrypt · vst_mcp_ · vst_whsec_ · clickwrap NDA hash",
  },
] as const;

/* ------------------------------------------------------------------ */
/* Section 6: #privacy                                                 */
/* ------------------------------------------------------------------ */

export interface PrivacyTabRow {
  label: string;
  value: string;
  badge?: string;
  mono?: boolean;
}

export interface PrivacyTab {
  id: "rights-inbox" | "notice-versions" | "consent-ledger" | "regulator-clocks";
  label: string;
  eyebrow: string;
  title: string;
  summary: string;
  rows: readonly PrivacyTabRow[];
  unverifiedNotice: string;
}

export const HOME_PRIVACY = {
  eyebrow: "INDIA PRIVACY OPERATIONS",
  title: "DPDP records and regulator filing clocks, without legal overclaims.",
  body: "Track privacy notice revisions frozen by SHA-256, record consent grants and withdrawals against HMAC-SHA256 principal references with zero raw subject identifiers stored at rest, manage DPDP rights requests through proof-enforced transitions, and calculate CERT-In, DPDP, RBI, and SEBI filing clocks on read.",
  sampleLabel: SAMPLE_LABEL,
  unverifiedBadge: "Unverified rule",
  unverifiedNotice: "Deadlines are research grade and not yet confirmed by counsel.",
  actionLink: { label: "Explore India Privacy Operations", href: "/product#india-privacy" },
} as const;

export const PRIVACY_TABS: readonly PrivacyTab[] = [
  {
    id: "rights-inbox",
    label: "Rights Inbox",
    eyebrow: "DPDP RIGHTS WORKFLOW",
    title: "DSR-0001 · Access to account data",
    summary: "Proof-enforced state transitions with org-defined response windows derived on read.",
    rows: [
      { label: "1. Request received", value: "Logged with channel, category, and org-defined due window." },
      { label: "2. Identity verified", value: "Privacy owner confirms requester identity before work starts." },
      { label: "3. Request fulfilled", value: "Mandatory proof note required before closing; rejections require a reason." },
      { label: "Overdue tracking", value: "Computed on read against your configured response window.", mono: true },
    ],
    unverifiedNotice: "Deadlines are research grade and not yet confirmed by counsel.",
  },
  {
    id: "notice-versions",
    label: "Notice Versions",
    eyebrow: "APPEND-ONLY FREEZE",
    title: "Privacy Notice v2.1 (en-IN)",
    summary: "Each published notice version freezes with its language code and SHA-256 digest at creation.",
    rows: [
      { label: "Digest", value: "sha256: d41f8c...8b20", mono: true },
      { label: "Language", value: "en-IN · purpose catalog linked", mono: true },
      { label: "Immutability", value: "Runtime database role holds no UPDATE or DELETE grants." },
      { label: "Audit trail", value: "Linked directly to consent ledger events by version ID." },
    ],
    unverifiedNotice: "Deadlines are research grade and not yet confirmed by counsel.",
  },
  {
    id: "consent-ledger",
    label: "Consent Ledger",
    eyebrow: "ZERO RAW SUBJECT IDS AT REST",
    title: "HMAC-SHA256 principal_ref ledger",
    summary: "Record granted and withdrawn consent events without storing raw email addresses or phone numbers in Postgres.",
    rows: [
      { label: "principal_ref", value: "8f91c2a7...4e10d9b3 (64-char HMAC-SHA256)", mono: true },
      { label: "Key protection", value: "Per-organization pgcrypto HMAC key; raw ID stays in memory only." },
      { label: "Events", value: "granted / withdrawn linked to frozen notice version SHA-256.", mono: true },
      { label: "Integrity", value: "Append-only ledger with read-derived active consent state." },
    ],
    unverifiedNotice: "Deadlines are research grade and not yet confirmed by counsel.",
  },
  {
    id: "regulator-clocks",
    label: "Regulator Clocks",
    eyebrow: "READ-DERIVED FILING CLOCKS",
    title: "CERT-In · DPDP · RBI · SEBI incident clocks",
    summary: "Derived on read from noticed, aware, and detected timestamps plus append-only filing records.",
    rows: [
      { label: "CERT-In", value: "Derived from noticed timestamp and org regulatory profile.", badge: "Unverified rule" },
      { label: "DPDP", value: "Derived from awareness timestamp with append-only filing log.", badge: "Unverified rule" },
      { label: "RBI", value: "Sector incident clock gated by regulated entity profile.", badge: "Unverified rule" },
      { label: "SEBI", value: "Market-infrastructure clock with extension and not_required filings.", badge: "Unverified rule" },
    ],
    unverifiedNotice: "Deadlines are research grade and not yet confirmed by counsel.",
  },
] as const;

/* ------------------------------------------------------------------ */
/* Section 7: #close                                                   */
/* ------------------------------------------------------------------ */

export const HOME_CLOSE = {
  eyebrow: "OPEN SOURCE & DIRECT ENGINEERING ONBOARDING",
  title: "Self-host today, or pilot proof-gated compliance on your own stack.",
  subhead: `Clone under ${LICENSE_NAME}, or talk to a builder who works on ${BRAND}. We reply ${REPLY_TIME}.`,
  assurances: [
    "Apache-2.0 open-source core with 1-command Docker Compose evaluation",
    "30-day managed pilot on your own isolated tenant",
    "Read-only connectors verified with pre-save probes",
    "Direct onboarding with the engineers who write the product",
  ],
  pilotLink: { label: "Or request a 30-day pilot", href: "/contact?kind=pilot" },
  formPanelId: "home-demo-panel",
  formPrefix: "home-demo",
  submitLabel: "Request a demo",
} as const;
