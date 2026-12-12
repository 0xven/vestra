import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { SITE_ROOT } from "./repo";

const EXT = /\.(astro|ts|md)$/;
const BANNED = [
  "continuous",
  "on-prem",
  "Fides",
  "Northstar",
  "Varve",
  "Kelra",
  "Vanta",
  "Drata",
  "Secureframe",
  "testimonial",
  "NullExpert",
  "forecast",
  "real-time",
  "always watching",
  "around the clock",
  "live feed",
];

/** Negated forms ("We do not forecast them.") state the stance and are allowed. */
const NEGATED = /\b(?:do not|does not|never|not)\s+forecasts?\b/gi;
export const bannedHits = (text: string): string[] => {
  const lower = text.replace(NEGATED, "").toLowerCase();
  return BANNED.filter((w) => lower.includes(w.toLowerCase()));
};

const BANNED_PATTERNS = [/KLR-\d+/];

function walk(dir: string, out: string[] = []): string[] {
  let entries: string[] = [];
  try {
    entries = readdirSync(dir);
  } catch {
    return out;
  }
  for (const name of entries) {
    if (name === "node_modules") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (EXT.test(name)) out.push(p);
  }
  return out;
}

const files = [...walk(join(SITE_ROOT, "src")), ...walk(join(SITE_ROOT, "server"))];

describe("site copy", () => {
  it("scans some files", () => expect(files.length).toBeGreaterThan(0));
  for (const f of files) {
    const rel = relative(SITE_ROOT, f);
    const text = readFileSync(f, "utf8");
    it(`${rel} has no em dash`, () => expect(text.includes("—")).toBe(false));
    it(`${rel} has no banned words`, () => {
      const hits = bannedHits(text);
      expect(hits, `banned words in ${rel}`).toEqual([]);
    });
    it(`${rel} has no internal decision ids`, () => {
      const hits = BANNED_PATTERNS.filter((re) => re.test(text)).map(String);
      expect(hits, `banned patterns in ${rel}`).toEqual([]);
    });
  }
});

describe("banned word matching", () => {
  it("allows the negated forecast stance", () => expect(bannedHits("We do not forecast them.")).toEqual([]));
  it("rejects a forecast claim", () => expect(bannedHits("We forecast your audit.")).toEqual(["forecast"]));
  it("rejects retired legacy names", () => {
    expect(bannedHits("Varve and Kelra")).toEqual(["Varve", "Kelra"]);
  });
});

describe("tiers and counts come from claims.ts", async () => {
  const { FRAMEWORKS } = await import("../src/data/claims");
  const SKIP = /(^|\/)(claims|derived)\.ts$/;
  const names = FRAMEWORKS.flatMap((f) => [f.name, f.slug]).map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const counts = FRAMEWORKS.flatMap((f) => (f.controlCount === undefined ? [] : [String(f.controlCount)]));
  const tierPhrase = "(?:is|are|stays|remains) (?:live|in development|roadmap)|(?:is|are) on the roadmap|on our roadmap|on the roadmap";
  const LITERAL = [
    new RegExp(`(?:${names.join("|")})[^.\\n]{0,40}?(?:${tierPhrase})`, "i"),
    new RegExp(`\\b(?:${counts.join("|")}) (?:controls|criteria)\\b`),
    /\b(?:six|eleven|11|twenty-four|24|seventy-three|73) (?:live |automated |registered )?checks\b/i,
    /one business day/i,
  ];
  for (const f of files.filter((x) => !SKIP.test(x) && !x.endsWith(".md"))) {
    const rel = relative(SITE_ROOT, f);
    it(`${rel} has no hardcoded tier phrases or control counts`, () => {
      const text = readFileSync(f, "utf8");
      const hits = LITERAL.filter((re) => re.test(text)).map(String);
      expect(hits, rel).toEqual([]);
    });
  }
});
