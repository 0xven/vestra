import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { FRAMEWORKS, INTEGRATIONS } from "../src/data/claims";
import { liveFrameworks } from "../src/data/derived";

const DIST = join(import.meta.dirname, "..", "dist");

/** Built file for a page path, with build.format "directory": `product` -> product/index.html. */
function pageFile(p: string): string {
  return p === "index" ? join(DIST, "index.html") : join(DIST, p, "index.html");
}

const sectionIds = (html: string) => [...html.matchAll(/<section\b[^>]*\bid="([^"]+)"/g)].map((m) => m[1]);
const allIds = (html: string) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const unescape = (s: string) => s.replace(/&#39;/g, "'").replace(/&amp;/g, "&");

function htmlFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) return htmlFiles(full);
    return full.endsWith(".html") ? [full] : [];
  });
}

describe("built site", () => {
  beforeAll(() => {
    if (!existsSync(join(DIST, "index.html"))) {
      throw new Error("dist/index.html is missing: run `npm run build` in site/ first");
    }
  });

  it("home page renders with title and the demo call to action", () => {
    const html = readFileSync(join(DIST, "index.html"), "utf8");
    expect(html).toMatch(/<title>[^<]*Vestra[^<]*<\/title>/);
    expect(html).toContain("Book a demo");
    expect(html).toMatch(/<html[^>]*lang="en"/);
  });

  it("product page keeps both buyer CTAs", () => {
    const html = readFileSync(pageFile("product"), "utf8");
    expect(html).toContain("Book a demo");
    expect(html).toContain("Request a pilot");
  });

  it("every page with a request form also loads the form handler", () => {
    const pages = htmlFiles(DIST).filter((f) => readFileSync(f, "utf8").includes("data-request-form"));
    expect(pages.length).toBeGreaterThan(0);
    for (const f of pages) expect(readFileSync(f, "utf8"), f).toMatch(/_astro\/RequestForm\.astro_astro_type_script[^"]*\.js/);
  });

  it("404 page exists", () => {
    const file = join(DIST, "404.html");
    expect(existsSync(file)).toBe(true);
    expect(readFileSync(file, "utf8")).toContain("Page not found");
  });

  it("no inline scripts", () => {
    const offenders: string[] = [];
    const files = htmlFiles(DIST);
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const html = readFileSync(file, "utf8");
      for (const m of html.matchAll(/<script\b([^>]*)>/gi)) {
        const attrs = m[1] ?? "";
        if (/\bsrc=/.test(attrs)) continue;
        if (/type="application\/ld\+json"/.test(attrs)) continue;
        offenders.push(file);
      }
    }
    expect(offenders).toEqual([]);
  });

  it("catalog counts are present on the frameworks page without JavaScript", () => {
    const frameworks = readFileSync(pageFile("frameworks"), "utf8");
    for (const f of liveFrameworks()) expect(frameworks, f.name).toContain(String(f.controlCount));
    expect(liveFrameworks().length).toBeGreaterThan(0);
  });
});

describe("product page", () => {
  const read = () => readFileSync(pageFile("product"), "utf8");

  it("preserves core sections in order and required feature anchors", () => {
    const html = read();
    const core = ["overview", "record", "states", "features", "close"];
    expect(sectionIds(html).filter((id) => core.includes(id))).toEqual(core);
    const ids = allIds(html);
    for (const anchor of ["automated-checks", "evidence", "trust-center", "questionnaires"]) {
      expect(ids.has(anchor), `missing #${anchor}`).toBe(true);
    }
  });

  it("hero CTAs go to demo and pilot", () => {
    const html = read();
    expect(html).toContain('href="/contact?kind=demo"');
    expect(html).toContain('href="/contact?kind=pilot"');
  });
});

describe("home page", () => {
  const read = () => readFileSync(join(DIST, "index.html"), "utf8");

  it("renders the 7-section architecture with illustrative samples and buyer workflows", () => {
    const html = unescape(read());
    expect(sectionIds(html)).toEqual([
      "hero",
      "integrations",
      "platform",
      "mcp",
      "architecture",
      "privacy",
      "close",
    ]);
    expect(html).toContain("Illustrative sample");
    expect(html).not.toContain("Instruments");
    for (const name of ["Compliance & evidence", "Risk & vendor oversight", "Audit preparation", "Customer trust"]) {
      expect(html).toContain(name);
    }
    expect(html).not.toContain("Supported connectors");
    expect(html).toContain('href="#platform"');
  });

  it("keeps demo dialog and inline home demo panel distinct, with no investor form, founder note, or roadmap", () => {
    const html = read();
    expect(html).not.toContain('name="kind" value="investor"');
    expect(html).toContain('id="demo-request"');
    expect(html).toContain('id="home-demo-panel"');
    expect(html).not.toContain("Talk to the founder");
    expect(html).not.toContain("A note from the founder");
    expect(html).not.toMatch(/id="(roadmap|founder|h-now|h-next|h-later)"/);
  });

  it("has no slash-route labels", () => {
    const text = read().replace(/<[^>]+>/g, " ");
    expect(text).not.toMatch(/(^|\s)\/(thesis|products|roadmap|investors|the proof layer)\b/);
  });

  it("claims no customers, logos, or funding", () => {
    const text = read().replace(/<[^>]+>/g, " ").toLowerCase();
    for (const w of ["trusted by", "customers include", "backed by investors", "funded by", "we raised", "testimonial"]) {
      expect(text).not.toContain(w);
    }
  });
});

describe("Task 5 pages", () => {
  const read = (p: string) => readFileSync(pageFile(p), "utf8");
  const title = (html: string) => /<title>([^<]*)<\/title>/.exec(html)?.[1] ?? "";
  const desc = (html: string) => /<meta name="description" content="([^"]*)"/.exec(html)?.[1] ?? "";
  const PAGES = ["product", "frameworks", "integrations"];

  it("deleted pages are not built", () => {
    for (const p of [
      "product/checks",
      "product/evidence",
      "product/trust-center",
      "product/questionnaires",
      "frameworks/pci-dss",
      "frameworks/soc-2",
      "frameworks/gdpr",
    ]) {
      expect(existsSync(pageFile(p)), p).toBe(false);
    }
  });

  it("frameworks page has top, live, optional more, and cta sections naming every live framework", () => {
    const html = unescape(read("frameworks"));
    const ids = sectionIds(html);
    const hasMore = FRAMEWORKS.some((f) => f.tier !== "live");
    const core = hasMore ? ["top", "live", "more", "cta"] : ["top", "live", "cta"];
    expect(ids.filter((id) => core.includes(id))).toEqual(core);
    expect(liveFrameworks().length).toBeGreaterThan(0);
    for (const f of liveFrameworks()) expect(html, f.name).toContain(f.name);
  });

  it("integrations page has its sections, one block per connector, and names every live integration", () => {
    const html = unescape(read("integrations"));
    const core = ["top", "connectors", "states", "planned", "cta"];
    expect(sectionIds(html).filter((id) => core.includes(id))).toEqual(core);
    const live = INTEGRATIONS.filter((i) => i.tier === "live");
    expect(live.length).toBeGreaterThan(0);
    for (const i of live) {
      expect(html, i.name).toContain(i.name);
      expect(allIds(html).has(`conn-${i.slug}`), i.slug).toBe(true);
    }
  });

  it("frameworks page has no per-framework links", () => {
    expect(read("frameworks")).not.toMatch(/href="\/frameworks\/[^"]+"/);
  });

  it("every remaining product page has a unique title and description", () => {
    const titles = new Set<string>();
    const descs = new Set<string>();
    for (const p of PAGES) {
      const html = read(p);
      expect(title(html), p).not.toBe("");
      expect(desc(html), p).not.toBe("");
      expect(titles.has(title(html)), `dup title ${p}`).toBe(false);
      expect(descs.has(desc(html)), `dup desc ${p}`).toBe(false);
      titles.add(title(html));
      descs.add(desc(html));
    }
  });

  it("product pages link to the demo", () => {
    for (const p of PAGES) expect(read(p), p).toContain("/contact?kind=");
  });
});

describe("company page", () => {
  const read = () => readFileSync(pageFile("company"), "utf8");

  it("has the why, now, roadmap, founder, and work-with-us sections", () => {
    const ids = sectionIds(read());
    for (const id of ["why", "now", "roadmap", "founder", "work-with-us"]) expect(ids, id).toContain(id);
  });

  it("shows Now, Next, and Later horizons", () => {
    const html = read();
    for (const id of ["h-now", "h-next", "h-later"]) expect(html).toContain(`id="${id}"`);
  });

  it("links to the investor and design partner requests", () => {
    const html = read();
    expect(html).toContain('href="/contact?kind=investor"');
    expect(html).toContain('href="/contact?kind=design_partner"');
  });

  it("founder note is unsigned by name and the page has no form", () => {
    const html = read();
    const note = html.slice(html.indexOf('id="founder"'), html.indexOf('id="work-with-us"')).replace(/<[^>]+>/g, " ");
    expect(note).toContain("Founder, Vestra");
    expect(note).not.toMatch(/\b(founded by|CEO|co-?founder)\b/i);
    expect(html).not.toContain('name="kind" value="investor"');
  });

  it("never shows a Live badge for unfinished work", () => {
    expect(read()).not.toMatch(/class="pill live\b/);
  });
});

describe("Task 6 pages", async () => {
  const { PENDING_LEGAL_REVIEW } = await import("../src/data/site");
  const read = (p: string) => readFileSync(pageFile(p), "utf8");
  const title = (html: string) => /<title>([^<]*)<\/title>/.exec(html)?.[1] ?? "";
  const desc = (html: string) => /<meta name="description" content="([^"]*)"/.exec(html)?.[1] ?? "";
  const PAGES = ["security", "pricing", "privacy", "terms"];

  it("terms are marked as pending legal review", () => {
    const src = readFileSync(join(import.meta.dirname, "..", "src", "pages", "terms.astro"), "utf8");
    expect(src).toContain("<!-- needs legal review");
    expect(PENDING_LEGAL_REVIEW.length).toBeGreaterThan(0);
    const html = read("terms").replace(/&#39;/g, "'");
    for (const s of PENDING_LEGAL_REVIEW) expect(html).toContain(s);
    for (const p of ["pricing", "index"]) {
      const pageSrc = readFileSync(join(import.meta.dirname, "..", "src", "pages", `${p}.astro`), "utf8");
      expect(pageSrc, p).not.toContain("placeholder: confirm with founder");
    }
  });

  it("contact page has the form with bundled script", () => {
    const c = read("contact");
    expect(c).toContain("data-request-form");
    expect(c).toContain("Sending this form needs JavaScript");
    expect(c).toMatch(/<script[^>]+type="module"[^>]+src="[^"]+"/);
  });

  it("no page ships interest dialogs", () => {
    for (const f of htmlFiles(DIST)) {
      const html = readFileSync(f, "utf8");
      expect(html, f).not.toContain("data-interest-item");
      expect(html, f).not.toMatch(/<dialog[^>]*interest/i);
    }
  });

  it("element ids are unique on every built page", () => {
    for (const f of htmlFiles(DIST)) {
      const ids = [...readFileSync(f, "utf8").matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
      expect(ids.filter((id, i) => ids.indexOf(id) !== i), f).toEqual([]);
    }
  });

  it("privacy page states the form stores nothing", () => {
    const html = read("privacy");
    expect(html).toContain("not stored");
    expect(html).toContain("cookieless");
    expect(html).toContain("I need this");
    expect(html).toContain("Resend");
    expect(html).toContain("Cloudflare hosts this website");
    expect(html).toContain("email delivery provider");
    for (const field of [
      "name",
      "work email",
      "company",
      "role",
      "frameworks",
      "message or note",
      "item you asked about",
      "time you submitted",
      "country",
      "IP address",
    ]) {
      expect(html, field).toContain(field);
    }
  });

  it("every request form posts to /api/request and ships a disabled submit button", () => {
    let forms = 0;
    for (const file of htmlFiles(DIST)) {
      const html = readFileSync(file, "utf8");
      for (const m of html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/g)) {
        if (!/<form[^>]*\bdata-request-form\b/.test(m[0])) continue;
        forms += 1;
        expect(m[0], file).toMatch(/<form[^>]*\bmethod="post"/);
        expect(m[0], file).toMatch(/<form[^>]*\baction="\/api\/request"/);
        const btn = /<button[^>]*type="submit"[^>]*>/.exec(m[1]!);
        expect(btn?.[0], file).toMatch(/\bdisabled\b/);
      }
    }
    expect(forms).toBeGreaterThan(0);
  });

  it("forms that are not request forms never post: no action, no method, no submit button", () => {
    for (const file of htmlFiles(DIST)) {
      const html = readFileSync(file, "utf8");
      for (const m of html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/g)) {
        if (/<form[^>]*\bdata-request-form\b/.test(m[0])) continue;
        const tag = /<form\b[^>]*>/.exec(m[0])?.[0] ?? "";
        expect(tag, file).not.toMatch(/\baction=/);
        expect(tag, file).not.toMatch(/\bmethod=/);
        expect(m[1], file).not.toMatch(/type="submit"/);
        expect(m[1], file).not.toMatch(/<input[^>]*type="(password|email|file)"/);
      }
    }
  });

  it("redirects the old /resources route to /", () => {
    const text = readFileSync(join(DIST, "_redirects"), "utf8");
    expect(text).toMatch(/^\/resources\s+\/\s+301$/m);
  });

  it("redirects deleted pages to their replacements", () => {
    const text = readFileSync(join(DIST, "_redirects"), "utf8");
    expect(text).toContain("/how-it-works /product 301");
    expect(text).toContain("/about /company 301");
    expect(text).toContain("/roadmap /company#roadmap 301");
    expect(text).toContain("/frameworks/* /frameworks 301");
    expect(text).toContain("/product/checks /product#automated-checks 301");
    expect(text).toContain("/product/evidence /product#evidence 301");
    expect(text).toContain("/product/trust-center /product#trust-center 301");
    expect(text).toContain("/product/questionnaires /product#questionnaires 301");
  });

  it("every redirect target resolves to a built page and anchor", () => {
    const rules = readFileSync(join(DIST, "_redirects"), "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
    expect(rules.length).toBeGreaterThan(0);
    for (const rule of rules) {
      const [from, to, status] = rule.split(/\s+/);
      expect(status, rule).toBe("301");
      expect(from, rule).toMatch(/^\//);
      const [path = "", hash] = (to ?? "").split("#");
      expect(path, rule).toMatch(/^\//);
      const file = path === "/" ? pageFile("index") : pageFile(path.replace(/^\//, ""));
      expect(existsSync(file), `${rule}: target page missing`).toBe(true);
      if (hash) expect(allIds(readFileSync(file, "utf8")).has(hash), `${rule}: anchor missing`).toBe(true);
    }
  });

  it("the dist redirects match public/_redirects", () => {
    const src = readFileSync(join(import.meta.dirname, "..", "public", "_redirects"), "utf8");
    expect(readFileSync(join(DIST, "_redirects"), "utf8")).toBe(src);
  });

  it("production build is not in showcase mode", () => {
    for (const p of ["integrations", "product"]) {
      const html = read(p);
      expect(html, p).not.toContain("Heroku");
      expect(html, p).not.toContain("Atlassian Confluence");
    }
  });

  it("security page states only verified facts and no certification", () => {
    const html = read("security");
    for (const s of ["scrypt", "HttpOnly", "pgcrypto", "row level security", "Cloudflare", "source maps"]) {
      expect(html, s).toContain(s);
    }
    expect(html).not.toMatch(/SOC 2 (Type|certified|compliant)|ISO 27001 certified/i);
  });

  it("pricing links to a contact request", () => {
    expect(read("pricing")).toContain("/contact?kind=demo");
  });

  it("every Task 6 page has a unique title and description", () => {
    const titles = new Set<string>();
    const descs = new Set<string>();
    for (const p of PAGES) {
      const html = read(p);
      expect(title(html), p).not.toBe("");
      expect(desc(html), p).not.toBe("");
      expect(titles.has(title(html)), `dup title ${p}`).toBe(false);
      expect(descs.has(desc(html)), `dup desc ${p}`).toBe(false);
      titles.add(title(html));
      descs.add(desc(html));
    }
  });
});

describe("Task 9: headers, SEO, analytics, Worker config", () => {
  const ROOT = join(import.meta.dirname, "..");
  const all = () => htmlFiles(DIST).filter((f) => !f.endsWith("404.html"));

  it("_headers has CSP with script-src self and style-src self", () => {
    const text = readFileSync(join(DIST, "_headers"), "utf8");
    expect(text).toMatch(/^\/\*$/m);
    expect(text).toContain("Content-Security-Policy:");
    expect(text).toContain("script-src 'self'");
    expect(text).toContain("style-src 'self'");
    expect(text).toContain("frame-ancestors 'none'");
    expect(text).toContain("Strict-Transport-Security: max-age=31536000");
    if (!process.env.PUBLIC_ANALYTICS_TOKEN) expect(text).not.toContain("cloudflareinsights");
  });

  it("every page has canonical, og:title, og:image and twitter tags", () => {
    for (const f of htmlFiles(DIST)) {
      const html = readFileSync(f, "utf8");
      expect(html, f).toMatch(/<link rel="canonical" href="https:\/\/vestra\.example[^"]*"/);
      expect(html, f).toMatch(/<meta property="og:title" content="[^"]+"/);
      expect(html, f).toMatch(/<meta property="og:image" content="https:\/\/vestra\.example\/og\/[a-z0-9-]+\.png"/);
      expect(html, f).toContain('name="twitter:card" content="summary_large_image"');
    }
  });

  it("social images exist and are 1200x630 PNGs", () => {
    for (const n of ["default", "pci-dss", "soc-2", "iso-27001"]) {
      const png = readFileSync(join(DIST, "og", `${n}.png`));
      expect(png.subarray(1, 4).toString()).toBe("PNG");
      expect(png.readUInt32BE(16)).toBe(1200);
      expect(png.readUInt32BE(20)).toBe(630);
    }
  });

  it("home page carries Organization, WebSite, and SoftwareApplication JSON-LD", () => {
    const html = readFileSync(join(DIST, "index.html"), "utf8");
    const m = /<script type="application\/ld\+json">([^<]+)<\/script>/.exec(html);
    expect(m).not.toBeNull();
    const data = JSON.parse(m?.[1] ?? "{}") as { "@graph": { "@type": string; name?: string; url?: string }[] };
    const org = data["@graph"].find((n) => n["@type"] === "Organization");
    expect(org?.name).toBe("Vestra");
    expect(org?.url).toBe("https://vestra.example");
    expect(data["@graph"].map((n) => n["@type"])).toEqual(["Organization", "WebSite", "SoftwareApplication"]);
  });

  it("sitemap excludes 404", () => {
    const names = readdirSync(DIST).filter((n) => /^sitemap.*\.xml$/.test(n));
    expect(names.length).toBeGreaterThan(0);
    const xml = names.map((n) => readFileSync(join(DIST, n), "utf8")).join("\n");
    expect(xml).toContain("https://vestra.example/product");
    expect(xml).not.toContain("404");
    expect(xml).toContain("<loc>https://vestra.example/product</loc>");
    expect(xml).not.toMatch(/<loc>https:\/\/vestra\.example\/[^<]+\/<\/loc>/);
  });

  it("robots.txt points at the sitemap", () => {
    const txt = readFileSync(join(DIST, "robots.txt"), "utf8");
    expect(txt).toContain("Sitemap: https://vestra.example/sitemap-index.xml");
  });

  it("style-src needs no unsafe-inline: no style attributes, no inline style elements", () => {
    const offenders: string[] = [];
    for (const f of htmlFiles(DIST)) {
      const html = readFileSync(f, "utf8");
      if (/<[a-z][^>]*\sstyle=/i.test(html)) offenders.push(`${f}: style attribute`);
      if (/<style\b/i.test(html)) offenders.push(`${f}: <style>`);
    }
    expect(offenders).toEqual([]);
  });

  it("no analytics beacon unless PUBLIC_ANALYTICS_TOKEN was set at build", () => {
    if (process.env.PUBLIC_ANALYTICS_TOKEN) return;
    for (const f of all()) expect(readFileSync(f, "utf8"), f).not.toContain("cloudflareinsights");
  });

  it("wrangler uses 404-page handling, API-first Worker, and the existing bindings", () => {
    const t = readFileSync(join(ROOT, "wrangler.toml"), "utf8");
    expect(t).toMatch(/^name = "vestra-site"/m);
    expect(t).toMatch(/^main = "server\/adapters\/cloudflare\.ts"/m);
    expect(t).toMatch(/^not_found_handling = "404-page"/m);
    expect(t).toMatch(/^html_handling = "drop-trailing-slash"/m);
    expect(t).toMatch(/^run_worker_first = \["\/api\/\*"\]/m);
    expect(t).toMatch(/^directory = "\.\/dist"/m);
    expect(t).toMatch(/^workers_dev = false/m);
    expect(t).toMatch(/^preview_urls = false/m);
    expect(t).toContain('pattern = "vestra.example", custom_domain = true');
    expect(t).toContain('pattern = "www.vestra.example", custom_domain = true');
    expect(t).toContain('namespace_id = "1001"');
    expect(t).toContain("simple = { limit = 5, period = 60 }");
    expect(t).toContain('CONTACT_FROM = "Vestra website <noreply@vestra.example>"');
    expect(t).toContain("RESEND_API_KEY");
    expect(t).toContain("CONTACT_TO");
    expect(t).not.toContain("ALLOW_LOCAL_ORIGINS");
  });
});
