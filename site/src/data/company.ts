/**
 * Company page copy: why now, roadmap horizons, the founder note, and how the
 * site holds its own claims to the product's rule. Tiers are never typed
 * here: every roadmap entry points at a claim id in claims.ts, and
 * test/company.test.ts fails the build if an id is unknown or a horizon holds
 * the wrong tier.
 */
import { CHECKS, FEATURES, FRAMEWORKS, INTEGRATIONS } from "./claims";
import type { Tier } from "./claims";
import { findClaim } from "./derived";
import { ROADMAP_TEASER } from "./site";

export const THESIS: { tag: string; title: string; body: string }[] = [
  {
    tag: "the problem",
    title: "Security is still proven with screenshots.",
    body: "A spreadsheet says MFA is on. A badge says an integration is connected. Buyers and auditors are asked to trust both, and most of the time nobody can show how either was checked.",
  },
  {
    tag: "why now",
    title: "AI agents are about to change systems faster than people can audit them.",
    body: "Software agents are starting to grant access, change settings, and ship code on their own. Evidence gathered by hand once a year cannot keep up with systems that change every minute. Proof has to be read from the system itself, and recorded each time it is read.",
  },
  {
    tag: "our approach",
    title: "Make every security claim machine-checkable and open to inspection.",
    body: "Read the real system, record what was found, never quietly edit the record, publish the check code under Apache-2.0, and say plainly what is not built yet. Start where buyers already pay for proof, PCI DSS and SOC 2, then carry the same model to AI systems.",
  },
];

export interface HorizonItem {
  id: string;
  name: string;
  kind: string;
  tier: Tier;
}

export interface Horizon {
  key: "now" | "next" | "later";
  label: string;
  blurb: string;
  items: HorizonItem[];
  /** Items not listed one by one, summarized as a count. */
  more: number;
}

const KIND_LABEL = { framework: "Framework", check: "Check", integration: "Integration", feature: "Feature" } as const;

const ref = (id: string): HorizonItem => {
  const c = findClaim(id);
  if (!c) throw new Error(`unknown claim ${id}`);
  return { id, name: c.name, kind: KIND_LABEL[c.kind], tier: c.tier };
};

const allIds = (): string[] => [
  ...FRAMEWORKS.map((f) => `framework:${f.slug}`),
  ...CHECKS.map((c) => `check:${c.id}`),
  ...INTEGRATIONS.map((i) => `integration:${i.slug}`),
  ...FEATURES.map((f) => `feature:${f.slug}`),
];

/** Later items shown by name; the remaining planned items are counted, not listed. */
export const LATER_SHOWN: string[] = [
  "framework:iso-42001",
  "framework:nist-800-53",
  "integration:workday",
  "integration:splunk",
  "feature:auditor-workspace",
];

/**
 * Now: everything in development. Next: the ordered roadmap teaser.
 * Later: every other planned item. No dates anywhere.
 */
export function horizons(): Horizon[] {
  const ids = allIds();
  const inDev = ids.filter((id) => findClaim(id)?.tier === "in_build");
  const later = ids.filter((id) => findClaim(id)?.tier === "roadmap" && !ROADMAP_TEASER.includes(id));
  const laterShown = LATER_SHOWN.filter((id) => later.includes(id));
  return [
    {
      key: "now",
      label: "Now",
      blurb: "Being built today, on top of what is already live.",
      items: inDev.map(ref),
      more: 0,
    },
    {
      key: "next",
      label: "Next",
      blurb: "Planned and in this order. Community and customer requests can move an item up.",
      items: ROADMAP_TEASER.map(ref).filter((i) => i.tier !== "live"),
      more: 0,
    },
    {
      key: "later",
      label: "Later",
      blurb: "Planned and not started, including AI governance.",
      items: laterShown.map(ref),
      more: later.length - laterShown.length,
    },
  ];
}

/**
 * The founder note. It states beliefs and the plan; it makes no claim about
 * the founder's background. Name, bio, and links are left out until the
 * founder supplies them.
 */
export const FOUNDER_NOTE: string[] = [
  "Trust on the internet still runs on screenshots. That worked when systems changed slowly and people made every change. It will not hold when software agents make changes every minute.",
  "Vestra is my answer: read the real system, write down what it found, never quietly edit the record, publish the code under Apache-2.0 so anyone can verify how each check works, and say plainly what is not built yet. This website follows the same rule. It will not build if a check or framework it calls live is missing from the product's code or catalogs.",
  "It is early. One product is live, the roadmap is long, and the order is deliberate. If you want to help build the proof layer for security and AI, as a contributor, an investor, a design partner, or a first customer, I would like to hear from you.",
];

/** How Vestra holds its own public claims to the product's rule. Shown on the home page. */
export const SAME_RULE: { title: string; body: string }[] = [
  {
    title: "Tested against the product",
    body: "This site cannot build if a check or framework it calls live is missing from the product's code or catalogs.",
  },
  {
    title: "Unfinished work is labeled",
    body: "Anything not built carries an In development or Planned marker, on every page where it appears.",
  },
  {
    title: "No certificate claimed",
    body: "Vestra does not hold a SOC 2 report or an ISO 27001 certificate, and this site never implies that it does.",
  },
];
