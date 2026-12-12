import { CHECKS, FEATURES, FRAMEWORKS, INTEGRATIONS, TIER_LABEL } from "./claims";
import type { Check, Framework, Integration, Tier } from "./claims";

export function liveFrameworks(): Framework[] {
  return FRAMEWORKS.filter((f) => f.tier === "live");
}

export function liveChecks(): Check[] {
  return CHECKS.filter((c) => c.tier === "live");
}

export function liveProviders(): string[] {
  return [...new Set(liveChecks().map((c) => c.provider))];
}

export function liveIntegrations(): Integration[] {
  return INTEGRATIONS.filter((i) => i.tier === "live");
}

export function pendingIntegrations(): Integration[] {
  return INTEGRATIONS.filter((i) => i.tier !== "live");
}

export function sharedChecks(): Check[] {
  return liveChecks().filter((c) => Boolean(c.controls.pci?.length && c.controls.soc2?.length));
}

export function checksForIntegration(integration: Integration): Check[] {
  return CHECKS.filter((c) => integration.checkIds.includes(c.id) && c.tier === "live");
}

export function checksForFramework(key: "pci" | "soc2"): Check[] {
  return liveChecks().filter((c) => Boolean(c.controls[key]?.length));
}

export function mappedControlCount(key: "pci" | "soc2"): number {
  const unique = new Set<string>();
  for (const check of liveChecks()) {
    for (const controlId of check.controls[key] ?? []) unique.add(controlId);
  }
  return unique.size;
}

export function totalLiveControls(): number {
  return liveFrameworks().reduce((sum, f) => sum + (f.controlCount ?? 0), 0);
}

export function byTier<T extends { tier: Tier }>(items: T[]): Record<Tier, T[]> {
  const out: Record<Tier, T[]> = { live: [], in_build: [], roadmap: [] };
  for (const item of items) out[item.tier].push(item);
  return out;
}

export interface ClaimRef {
  kind: "framework" | "check" | "integration" | "feature";
  tier: Tier;
  name: string;
}

export function findClaim(id: string): ClaimRef | undefined {
  const sep = id.indexOf(":");
  if (sep < 0) return undefined;
  const kind = id.slice(0, sep);
  const key = id.slice(sep + 1);
  switch (kind) {
    case "framework": {
      const f = FRAMEWORKS.find((x) => x.slug === key);
      return f && { kind, tier: f.tier, name: f.name };
    }
    case "check": {
      const c = CHECKS.find((x) => x.id === key);
      return c && { kind, tier: c.tier, name: c.title };
    }
    case "integration": {
      const i = INTEGRATIONS.find((x) => x.slug === key);
      return i && { kind, tier: i.tier, name: i.name };
    }
    case "feature": {
      const f = FEATURES.find((x) => x.slug === key);
      return f && { kind, tier: f.tier, name: f.title };
    }
    default:
      return undefined;
  }
}

/** Look up a framework by slug; throws so a renamed slug fails the build. */
export function framework(slug: string): Framework {
  const f = FRAMEWORKS.find((x) => x.slug === slug);
  if (!f) throw new Error(`framework ${slug} missing`);
  return f;
}

/** Derived control count text for a framework, for example "128 controls" or "61 criteria". */
export function frameworkCountText(slug: string): string {
  const f = framework(slug);
  return `${f.controlCount ?? 0} ${f.unit ?? "controls"}`;
}

export function formatList(items: string[]): string {
  return items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

export function joinedLiveFrameworks(): string {
  return formatList(liveFrameworks().map((f) => f.name));
}

export function joinedLiveProviders(): string {
  return formatList(liveProviders());
}

/** Compact category-aware summary of live connectors for prose, cards, and hero metadata. */
export function summarizedLiveProviders(): string {
  const count = liveProviders().length;
  return `${count} server-backed connectors across cloud, identity, source control, edge, security, MDM, HRIS, ticketing, data, payments, and MCP`;
}

/** Compact highlight list for tight stat cards and written scope rows. */
export function highlightLiveProviders(): string {
  const count = liveProviders().length;
  return `${count} connectors (AWS, GCP, Azure, Entra ID, Okta, GitHub, Cloudflare, CrowdStrike, Wiz, Snowflake, External MCP, and more)`;
}

/** Lower-case tier label for use inside a sentence, for example "in development". */
export function tierWord(tier: Tier): string {
  return TIER_LABEL[tier].toLowerCase();
}
