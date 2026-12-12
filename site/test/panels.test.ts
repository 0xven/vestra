// Panel readability, accessibility fallbacks, motion guards, and strict
// zero-inline-style CSP enforcement across styles, Astro templates, and scripts.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";
import { blend, block, ratio, readStyle } from "./color";
import { SITE_ROOT } from "./repo";

const tokens = readStyle("tokens.css");
const base = readStyle("base.css");
const components = readStyle("components.css");
const sections = readStyle("sections.css");
const css = [tokens, base, components, sections].join("\n");

const dark = block(tokens, ":root {");
const light = { ...dark, ...block(tokens, ':root[data-theme="light"]') };
const THEMES = { dark, light } as const;

const alphaMatch = /--panel-alpha:\s*(0\.\d+|1(?:\.0+)?)/.exec(tokens);
const alpha = alphaMatch ? Number(alphaMatch[1]) : 0;

function walk(dir: string, ext: RegExp, out: string[] = []): string[] {
  let entries: string[] = [];
  try {
    entries = readdirSync(dir);
  } catch {
    return out;
  }
  for (const name of entries) {
    if (name === "node_modules" || name === "dist" || name === ".astro") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, ext, out);
    else if (ext.test(name)) out.push(full);
  }
  return out;
}

function stripComments(ts: string): string {
  return ts.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:\\])\/\/.*$/gm, "$1");
}

describe("stylesheet system & accessibility invariants", () => {
  it("panel has opaque fallbacks and --panel-alpha >= 0.88", () => {
    expect(alphaMatch, "missing --panel-alpha in tokens.css").not.toBeNull();
    expect(alpha).toBeGreaterThanOrEqual(0.88);
    expect(css).toMatch(/@supports\s+not\s*\(\s*backdrop-filter:\s*blur\(1px\)\s*\)/);
    expect(css).toMatch(/@media\s*\(\s*prefers-reduced-transparency:\s*reduce\s*\)/);
    expect(css).toMatch(/@media\s*\(\s*forced-colors:\s*active\s*\)/);
  });

  it("honors prefers-reduced-motion and explicit motion-off attribute", () => {
    expect(css).toMatch(/@media\s*\(\s*prefers-reduced-motion:\s*reduce\s*\)/);
    expect(css).toMatch(/html\[data-motion="off"\]/);
  });

  it("defines shared accessibility utilities", () => {
    expect(css).toMatch(/\.sr-only\s*\{[^}]*clip/);
    expect(css).toMatch(/\.skip-link\s*\{/);
    expect(css).toMatch(/\.skip-link:focus\s*\{/);
    expect(css).toMatch(/\[hidden\]\s*\{[^}]*display:\s*none/);
  });

  it("defines both easing tokens and zero define:vars hooks", () => {
    expect(tokens).toContain("--ease-out");
    expect(tokens).toMatch(/--ease-tick:\s*steps\(/);
    expect(css).not.toContain("define:vars");
  });

  it("text on frosted panels stays at least 4.5:1 across dark and light surfaces", () => {
    for (const [name, theme] of Object.entries(THEMES)) {
      for (const surface of ["bg", "surface", "surface-2"] as const) {
        const behind = blend(theme.panel!, theme[surface]!, alpha);
        for (const fg of ["ink", "ink-2", "link"] as const) {
          expect(ratio(theme[fg]!, behind), `${name} ${fg} on panel over ${surface}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    }
  });
});

describe("strict zero-inline-style CSP source guards", () => {
  const astroFiles = walk(join(SITE_ROOT, "src"), /\.astro$/);
  const scriptFiles = walk(join(SITE_ROOT, "src", "scripts"), /\.ts$/);

  it("finds Astro templates and client scripts to audit", () => {
    expect(astroFiles.length).toBeGreaterThan(0);
    expect(scriptFiles.length).toBeGreaterThan(0);
  });

  it("zero <style> tags, style= attributes, or define:vars in site/src/**/*.astro", () => {
    const offenders: string[] = [];
    for (const file of astroFiles) {
      const rel = relative(SITE_ROOT, file);
      const src = readFileSync(file, "utf8");
      if (/<style\b/i.test(src)) offenders.push(`${rel}: <style> tag`);
      if (/\bstyle\s*=/i.test(src)) offenders.push(`${rel}: style= attribute`);
      if (src.includes("define:vars")) offenders.push(`${rel}: define:vars`);
    }
    expect(offenders).toEqual([]);
  });

  it("zero .style. mutations or setAttribute('style', ...) in site/src/scripts/*.ts", () => {
    const offenders: string[] = [];
    for (const file of scriptFiles) {
      const rel = relative(SITE_ROOT, file);
      const code = stripComments(readFileSync(file, "utf8"));
      if (/\.\s*style\s*\./.test(code)) offenders.push(`${rel}: .style. mutation`);
      if (/setAttribute\(\s*["']style["']/.test(code)) offenders.push(`${rel}: setAttribute("style")`);
    }
    expect(offenders).toEqual([]);
  });
});
