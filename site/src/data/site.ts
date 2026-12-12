import { BRAND } from "./brand";
import { FEATURES } from "./claims";
import type { Tier } from "./claims";
import { liveChecks, liveFrameworks, summarizedLiveProviders } from "./derived";

/** The one reply-time promise used across the site. */
export const REPLY_TIME = "within two business days";

/** Console origin. PUBLIC_CONSOLE_URL overrides it for local runs (the local run script). */
export const CONSOLE_URL: string = (import.meta.env.PUBLIC_CONSOLE_URL as string | undefined) || "https://app.vestra.example";
/** Sign-in buttons go straight to the console login page. */
export const SIGN_IN_URL = `${CONSOLE_URL.replace(/\/$/, "")}/login`;
export const SITE_URL = "https://vestra.example";
export const GITHUB_URL = "https://github.com/0xven/vestra";
export const LICENSE_NAME = "Apache-2.0";

export interface NavLink {
  label: string;
  href: string;
}
export interface NavGroup {
  label: string;
  items: NavLink[];
}

/** The one-line stance of Vestra, used in the footer and metadata. */
export const TAGLINE = "Open-source proof-gated compliance, risk, and customer trust.";

export const CTA_PRIMARY = "Book a demo";
export const CTA_SECONDARY = "Explore platform";

export const NAV: NavLink[] = [
  { label: "Product", href: "/product" },
  { label: "Frameworks", href: "/frameworks" },
  { label: "Integrations", href: "/integrations" },
  { label: "Security", href: "/security" },
  { label: "Pricing", href: "/pricing" },
  { label: "Company", href: "/company" },
];

export const FOOTER: NavGroup[] = [
  {
    label: "Product",
    items: [
      { label: "Overview", href: "/product" },
      { label: "Frameworks", href: "/frameworks" },
      { label: "Integrations", href: "/integrations" },
      { label: "Pricing", href: "/pricing" },
    ],
  },
  {
    label: "Company",
    items: [
      { label: "About", href: "/company" },
      { label: "Security", href: "/security" },
      { label: "Contact", href: "/contact" },
      { label: "Investors", href: "/contact?kind=investor" },
    ],
  },
  {
    label: "Legal",
    items: [
      { label: "Privacy", href: "/privacy" },
      { label: "Terms", href: "/terms" },
    ],
  },
];

/* ------------------------------------------------------------------ */
/* Homepage copy. Claims (tiers, counts, names) come from claims.ts;    */
/* this file holds the prose around them.                              */
/* ------------------------------------------------------------------ */

const list = (items: string[]): string =>
  items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;

export const featureTier = (slug: string): Tier => {
  const f = FEATURES.find((x) => x.slug === slug);
  if (!f) throw new Error(`unknown feature ${slug}`);
  return f.tier;
};

export const EVIDENCE_HOME: { title: string; body: string }[] = [
  {
    title: "Self-hosted Apache-2.0 or managed cloud",
    body: "Self-host the full platform on your own Linux VM with Docker Compose and Postgres 16, or run on a managed hosted tenant we operate.",
  },
  {
    title: "Connector credentials stay encrypted",
    body: "Connector credentials are stored encrypted with pgcrypto under a server-held key, scoped to your organization by row level security, and never sent to a browser.",
  },
  {
    title: "Row level security between organizations",
    body: "Postgres row level security scopes evidence to your organization, so one customer's queries cannot read another's rows.",
  },
  {
    title: "An append-only audit trail",
    body: "Automated evidence is inserted once and never updated, and every change in the workspace writes an audit event.",
  },
];

export const OUR_SECURITY: { title: string; body: string }[] = [
  { title: "Passwords hashed with scrypt", body: "We store a scrypt hash, never the password itself." },
  {
    title: "HttpOnly session cookie with lockout",
    body: "Sessions live in an HttpOnly cookie that scripts cannot read, and repeated failed sign-ins lock the account for a while.",
  },
  {
    title: "TLS at our own reverse proxy",
    body: "Your browser connects over HTTPS. TLS ends at our own reverse proxy, with automatic certificates and HSTS.",
  },
  { title: "Cloudflare hosts this website", body: "This marketing website runs on Cloudflare. It is separate from the service your team signs in to." },
  { title: "No public source maps", body: "We do not publish source maps for the application, so its internals are not handed out." },
];

/** Business copy confirmed by the founder on 2026-10-08. */
export const FIRST_30_DAYS: { week: string; title: string; body: string }[] = [
  {
    week: "Week 1",
    title: "Scope it and plug in",
    body: `We agree your framework and scope on a call, then connect your stack across ${summarizedLiveProviders()} with read-only permissions. No agents to install.`,
  },
  {
    week: "Week 2",
    title: "The first honest runs",
    body: "Checks run against your real systems. Every failure names what was read and why it failed, so your fix list writes itself.",
  },
  {
    week: "Week 3",
    title: "Attach the proof",
    body: "Your policies and documents get linked to the controls they prove. What is still open is visible, named, and owned.",
  },
  {
    week: "Week 4",
    title: "Walk it like an auditor",
    body: "We review readiness together the way an auditor would: every green control traced to its proof, every gap with a next step.",
  },
];

export const ROADMAP_TEASER: string[] = [
  "framework:cis-v8",
  "framework:nist-csf-2",
  "framework:gdpr",
  "integration:1password",
  "integration:servicenow",
  "integration:hashicorp-vault",
];

export interface FaqItem {
  q: string;
  a: string;
}

const liveFwText = list(
  liveFrameworks().map((f) => `${f.name} ${f.version.startsWith("v") ? f.version : ""}`.trim() + ` (${f.controlCount} ${f.unit ?? "controls"})`),
);

export const FAQ: FaqItem[] = [
  {
    q: "What is live today?",
    a: `Live today: ${liveFwText}, and ${liveChecks().length} automated checks across ${summarizedLiveProviders()}. Anything marked In development is being built now. Anything marked Planned is planned and not started.`,
  },
  {
    q: "Can we self-host Vestra for free?",
    a: `Yes. ${BRAND} ships under ${LICENSE_NAME} on GitHub. You can deploy the full console, Postgres 16 database, all live connectors, and the bidirectional MCP server with Docker Compose at zero license cost.`,
  },
  {
    q: "Does a green control mean we will pass the audit?",
    a: `No. Green means ${BRAND} holds proof for that control: a current linked document, an approved policy, a passing check, or a passing control monitor. Your auditor still makes the call, and they can see the proof behind every green.`,
  },
  {
    q: "Do you generate questionnaire answers?",
    a: "No. Answers are written by your team or reused from your approved library, and each one shows its source.",
  },
  {
    q: "Can other customers see our evidence?",
    a: "No. Evidence is scoped to your organization with Postgres row level security, and connector credentials are stored encrypted with pgcrypto under a server-held key.",
  },
  {
    q: "How does a pilot work?",
    a: "A pilot runs for 30 days on your real systems, following the four weeks above. On day 30 you see exactly what is proven and what is not, and you decide whether to continue. No auto-renewal, no surprise invoice.",
  },
  {
    q: "How much does managed hosting cost?",
    a: "Self-hosting under Apache-2.0 is free. For managed hosting and guided onboarding, pricing is agreed per company on the demo call and written down before you commit.",
  },
  {
    q: "How quickly will you reply?",
    a: `A person who builds ${BRAND} replies ${REPLY_TIME}. Not a sales sequence, not a bot.`,
  },
];

/* ------------------------------------------------------------------ */
/* Business copy, confirmed by the founder on 2026-10-08. Terms still  */
/* need a legal read and are listed in PENDING_LEGAL_REVIEW.            */
/* ------------------------------------------------------------------ */

export const PRICING_INCLUDED: { title: string; body: string }[] = [
  {
    title: "Open-source core, zero paywalled checks",
    body: "Every live framework, connector, check, Trust Center, and MCP feature ships in the Apache-2.0 repository. We do not gate automated checks behind an enterprise tier.",
  },
  {
    title: "Onboarding with a human",
    body: "On managed plans, we connect your systems with you, run the first checks together, and walk through every result until it makes sense.",
  },
  {
    title: "Support from the builders",
    body: `Email goes straight to the people who write the product, and we reply ${REPLY_TIME}.`,
  },
];

export const PRICING_INTRO =
  `${BRAND} is open-source under ${LICENSE_NAME}. Self-host the full platform for free with Docker Compose, or choose a managed plan with written scope agreed upfront.`;

export const TERMS_SECTIONS: { title: string; body: string }[] = [
  {
    title: "About these terms",
    body: `These terms cover your use of the vestra.example website. Use of the managed ${BRAND} console is covered by the agreement we sign with your company, and the open-source codebase is licensed under ${LICENSE_NAME}.`,
  },
  {
    title: "What the site is",
    body: "The site describes our product and what is live, in development, or planned. Planned items are plans, not promises, and can change.",
  },
  {
    title: "Acceptable use",
    body: "Do not misuse the site, attempt to break or probe it, or send content through the contact form that is unlawful or harmful.",
  },
  {
    title: "No warranty",
    body: "The site is provided as it is. Nothing on it is legal advice or a guarantee that you will pass an audit.",
  },
  {
    title: "Changes and contact",
    body: "We may update these terms. Questions go through the contact page.",
  },
];

/** Copy that still needs a legal read before it is final. */
export const PENDING_LEGAL_REVIEW: string[] = TERMS_SECTIONS.map((x) => x.body);

export const HOW_STEPS = [
  { step: "Connect", body: "Grant read-only access. Credentials are encrypted on your server." },
  { step: "Ask", body: "Start a reading on demand, or enable scheduled collection for configured connectors." },
  { step: "Read", body: "Inspect what each check reads and when it fails before you run it." },
  { step: "File", body: "Each mapped control gets an append-only evidence row with a SHA-256 fingerprint." },
];
