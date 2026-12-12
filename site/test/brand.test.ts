import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MARK_PATH } from "../src/data/brand";
import { SITE_ROOT } from "./repo";

const TEXT = /\.(astro|ts|mjs|js|css|md|json|toml|txt|svg|xml)$/;
const SKIP_DIRS = ["node_modules", "dist", ".astro", "test"];
const SKIP_FILES = ["package-lock.json"];

/** Hosts referenced on purpose: analytics beacon, the mail API, standards and licence sources. */
const ALLOWED_HOSTS = new Set([
  "static.cloudflareinsights.com", // Cloudflare Web Analytics script (CSP and Base.astro)
  "cloudflareinsights.com", // Cloudflare Web Analytics beacon endpoint (CSP connect-src)
  "api.resend.com", // transactional mail API the contact form calls
  "schema.org", // JSON-LD context
  "github.com", // font licence texts in public/licenses name their upstream projects
]);

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (!SKIP_DIRS.includes(name)) walk(p, out);
    } else if (TEXT.test(name) && !SKIP_FILES.includes(name)) out.push(p);
  }
  return out;
}

describe("brand", () => {
  it("no nullexpert or varve anywhere and every absolute URL uses vestra.example", () => {
    const files = walk(SITE_ROOT);
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) {
      const t = readFileSync(f, "utf8");
      const lower = t.toLowerCase();
      expect(lower.includes("nullexpert"), f).toBe(false);
      expect(lower.includes("varve"), f).toBe(false);
      for (const m of t.matchAll(/https:\/\/([a-z0-9.-]+)/gi)) {
        const host = m[1]!.toLowerCase();
        const allowed = ALLOWED_HOSTS.has(host) || host === "vestra.example" || host.endsWith(".vestra.example");
        expect(allowed, `${f}: ${host}`).toBe(true);
      }
    }
  });

  it("ships the Vestra mark in the favicon and site identity", () => {
    expect(readFileSync(join(SITE_ROOT, "public/favicon.svg"), "utf8")).toContain(`d="${MARK_PATH}"`);
  });
});
