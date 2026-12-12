// WCAG 2.1 AA for every text, link, status, button, terminal, and interactive UI
// pair in both Dark Obsidian (:root) and Architectural Daylight (:root[data-theme="light"]),
// read from src/styles/tokens.css so a token change cannot silently break contrast.
import { describe, expect, it } from "vitest";
import { blend, block as parse, ratio, readStyle } from "./color";

interface RgbaToken {
  hex: string;
  alpha: number;
}

function rgbaBlock(css: string, selector: string): Record<string, RgbaToken> {
  const start = css.indexOf(selector);
  if (start < 0) throw new Error(`missing ${selector}`);
  const body = css.slice(css.indexOf("{", start) + 1, css.indexOf("}", start));
  const out: Record<string, RgbaToken> = {};
  for (const m of body.matchAll(
    /--([a-z0-9-]+):\s*rgba\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(0?\.\d+|1(?:\.0+)?)\s*\)/gi,
  )) {
    const hex =
      "#" +
      [m[2], m[3], m[4]]
        .map((n) => Number(n).toString(16).padStart(2, "0"))
        .join("");
    out[m[1]!] = { hex, alpha: Number(m[5]) };
  }
  return out;
}

const css = readStyle("tokens.css");
const darkHex = parse(css, ":root {");
const lightExplicitHex = parse(css, ':root[data-theme="light"]');
const darkRgba = rgbaBlock(css, ":root {");
const lightExplicitRgba = rgbaBlock(css, ':root[data-theme="light"]');

// Light blocks inherit any :root token they do not redefine (such as --term-* and --code-*).
const themes = {
  dark: { hex: darkHex, rgba: darkRgba },
  light: {
    hex: { ...darkHex, ...lightExplicitHex },
    rgba: { ...darkRgba, ...lightExplicitRgba },
  },
} as const;

const SURFACES = ["bg", "surface", "surface-2", "panel", "panel-hover"] as const;
const TEXT = [
  "ink",
  "ink-2",
  "ink-3",
  "accent",
  "accent-strong",
  "link",
  "status-pass",
  "status-fail",
  "status-stale",
  "status-planned",
] as const;

const TERM_SURFACES = ["term-bg", "term-surface", "term-panel"] as const;
const TERM_TEXT = [
  "term-ink",
  "term-ink-2",
  "term-ink-3",
  "term-accent",
  "term-pass",
  "term-stale",
  "term-fail",
] as const;

const CODE_TEXT = [
  "code-ink",
  "code-ink-2",
  "code-ink-3",
  "code-accent",
  "code-pass",
  "code-stale",
  "code-fail",
  "code-planned",
] as const;

const UI_INDICATORS = [
  "accent-fill",
  "status-pass-fill",
  "status-stale-fill",
  "status-fail-fill",
  "border-control",
  "border-accent",
  "focus-ring",
] as const;

const SOFT_SURFACE_PAIRS: readonly [string, readonly string[]][] = [
  ["accent-soft", ["ink", "ink-2", "accent", "link"]],
  ["status-pass-bg", ["ink", "status-pass"]],
  ["status-stale-bg", ["ink", "status-stale"]],
  ["status-fail-bg", ["ink", "status-fail"]],
  ["status-planned-bg", ["ink", "status-planned"]],
];

it("retired --scene-* and --sand* tokens do not exist in tokens.css", () => {
  expect(css).not.toMatch(/--scene-[a-z0-9-]+/i);
  for (const block of [darkHex, lightExplicitHex]) {
    expect(Object.keys(block).filter((k) => k.startsWith("scene-") || k.startsWith("sand"))).toEqual([]);
  }
});

it("light theme never redefines permanent dark --term-* or --code-* ink tokens", () => {
  expect(Object.keys(lightExplicitHex).filter((k) => k.startsWith("term-"))).toEqual([]);
  expect(Object.keys(lightExplicitHex).filter((k) => k.startsWith("code-") && k !== "code-bg")).toEqual([]);
});

it("if an OS light media block exists, it matches the explicit light block", () => {
  if (!css.includes(':root:not([data-theme="dark"])')) return;
  expect(parse(css, ':root:not([data-theme="dark"])')).toEqual(lightExplicitHex);
  expect(rgbaBlock(css, ':root:not([data-theme="dark"])')).toEqual(lightExplicitRgba);
});

describe.each(Object.entries(themes))("%s theme", (_name, t) => {
  it.each(SURFACES.flatMap((s) => TEXT.map((fg) => [fg, s] as const)))(
    "%s on %s is at least 4.5:1",
    (fg, bg) => {
      expect(t.hex[fg], `missing --${fg}`).toBeDefined();
      expect(t.hex[bg], `missing --${bg}`).toBeDefined();
      expect(ratio(t.hex[fg]!, t.hex[bg]!)).toBeGreaterThanOrEqual(4.5);
    },
  );

  it.each(TERM_SURFACES.flatMap((s) => TERM_TEXT.map((fg) => [fg, s] as const)))(
    "terminal %s on %s is at least 4.5:1",
    (fg, bg) => {
      expect(t.hex[fg], `missing --${fg}`).toBeDefined();
      expect(t.hex[bg], `missing --${bg}`).toBeDefined();
      expect(ratio(t.hex[fg]!, t.hex[bg]!)).toBeGreaterThanOrEqual(4.5);
    },
  );

  it.each(CODE_TEXT)("code %s on code-bg is at least 4.5:1", (fg) => {
    expect(t.hex[fg], `missing --${fg}`).toBeDefined();
    expect(t.hex["code-bg"], "missing --code-bg").toBeDefined();
    expect(ratio(t.hex[fg]!, t.hex["code-bg"]!)).toBeGreaterThanOrEqual(4.5);
  });

  it("primary button inversions are at least 4.5:1", () => {
    expect(ratio(t.hex["on-accent"]!, t.hex["accent-solid"]!)).toBeGreaterThanOrEqual(4.5);
    if (t.hex["accent-solid-hover"]) {
      expect(ratio(t.hex["on-accent"]!, t.hex["accent-solid-hover"]!)).toBeGreaterThanOrEqual(4.5);
    }
    expect(ratio(t.hex["on-solid"]!, t.hex["solid"]!)).toBeGreaterThanOrEqual(4.5);
  });

  it.each(SURFACES.flatMap((s) => UI_INDICATORS.map((ui) => [ui, s] as const)))(
    "interactive/status indicator %s on %s is at least 3.0:1",
    (ui, bg) => {
      expect(t.hex[ui], `missing --${ui}`).toBeDefined();
      expect(ratio(t.hex[ui]!, t.hex[bg]!)).toBeGreaterThanOrEqual(3.0);
    },
  );

  it.each(
    SOFT_SURFACE_PAIRS.flatMap(([soft, fgs]) =>
      SURFACES.flatMap((s) => fgs.map((fg) => [fg, soft, s] as const)),
    ),
  )("%s on %s over %s is at least 4.5:1", (fg, soft, s) => {
    const overlay = t.rgba[soft];
    expect(overlay, `missing rgba token --${soft}`).toBeDefined();
    const composited = blend(overlay!.hex, t.hex[s]!, overlay!.alpha);
    expect(ratio(t.hex[fg]!, composited)).toBeGreaterThanOrEqual(4.5);
  });

  it.each(
    SURFACES.flatMap((s) =>
      (["ink", "ink-2", "link", "accent"] as const).map((fg) => [fg, s] as const),
    ),
  )("%s on frosted header-bg over %s is at least 4.5:1", (fg, s) => {
    const header = t.rgba["header-bg"];
    expect(header, "missing rgba token --header-bg").toBeDefined();
    const composited = blend(header!.hex, t.hex[s]!, header!.alpha);
    expect(ratio(t.hex[fg]!, composited)).toBeGreaterThanOrEqual(4.5);
  });
});
