import { describe, expect, it } from "vitest";
import { FOUNDER_NOTE, LATER_SHOWN, SAME_RULE, horizons } from "../src/data/company";
import { findClaim } from "../src/data/derived";
import { ROADMAP_TEASER } from "../src/data/site";

describe("company page data", () => {
  it("horizons hold the right tiers and never repeat an item", () => {
    const [now, next, later] = horizons();
    expect(now!.items.every((i) => i.tier === "in_build")).toBe(true);
    expect(next!.items.map((i) => i.id)).toEqual(ROADMAP_TEASER);
    expect(next!.items.every((i) => i.tier === "roadmap")).toBe(true);
    expect(later!.items.every((i) => i.tier === "roadmap")).toBe(true);
    const ids = [now, next, later].flatMap((h) => h!.items.map((i) => i.id));
    expect(new Set(ids).size).toBe(ids.length);
    expect(later!.more).toBeGreaterThanOrEqual(0);
  });

  it("every Later item shown by name is a planned claim outside Next", () => {
    for (const id of LATER_SHOWN) {
      expect(findClaim(id)?.tier, id).toBe("roadmap");
      expect(ROADMAP_TEASER).not.toContain(id);
    }
  });

  it("same-rule items claim no certification", () => {
    expect(SAME_RULE.length).toBeGreaterThan(0);
    for (const item of SAME_RULE) {
      const text = `${item.title} ${item.body}`;
      expect(text, item.title).not.toMatch(/\bcertified\b/i);
      for (const m of text.matchAll(/SOC 2 report/gi)) {
        expect(text.slice(Math.max(0, m.index! - 30), m.index!), item.title).toMatch(/does not/i);
      }
    }
  });

  it("the founder note makes no biography claims", () => {
    const text = FOUNDER_NOTE.join(" ").toLowerCase();
    for (const w of ["years", "former", "ex-", "worked at", "phd", "exit", "raised"]) expect(text).not.toContain(w);
  });
});
