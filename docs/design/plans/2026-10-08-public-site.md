# NullExpert Public Site Implementation Plan

> Note (2026-10-30): point-in-time plan. Its counts (37 SOC 2 controls, 165 controls, six checks) were superseded by KLR-096: 11 registered checks, 61 SOC 2 criteria, 189 mapped controls (128 PCI DSS plus 61 SOC 2). Its `origin` (0xven/TCP_Compliance) predates KLR-116, which made venkatesh-tcp/TCP_Compliance canonical.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build nullexpert.com as a standalone Astro site in `site/` with tiered, test-enforced claims, a Clean Trust visual system, portable forms, and an in-place Cloudflare cutover; then remove the landing code from the console.

**Architecture:** Static Astro output rendered entirely from one typed claims file. Vitest truth tests compare Live claims against `catalogs/*.json` and `CHECK_REGISTRY` in `src/runner.py`. Forms post to `/api/request`, handled by a Web-standard core function wrapped by a thin Cloudflare Worker adapter that also serves static assets.

**Tech Stack:** Astro (exact version pinned, published at least two weeks before install), TypeScript strict, Vitest, `@astrojs/sitemap`, `@fontsource-variable/figtree`, `@fontsource-variable/geist-mono`, Wrangler, Resend HTTP API.

**Spec:** `docs/design/specs/2026-10-08-public-site-design.md` (read it before any task; section numbers below refer to it).

## Global Constraints

- Product name is NullExpert. Never Fides or Northstar.
- No em dash (U+2014) in any site source or content file.
- No "continuous", "self-host", "self-hosted", "on-prem", "on-premises" in site copy (spec 3, 4).
- No testimonials, customer logos, customer counts, or invented statistics. Every product visual carries a visible "sample data" label.
- Competitors are never named in site copy.
- Tiers are exactly `"live" | "in_build" | "roadmap"`, displayed as "Live", "In build", "Roadmap".
- Live frameworks: PCI DSS v4.0.1 (128 controls, catalog id `pci-dss-4`), SOC 2 (37 controls, catalog id `soc2`). In build: ISO 27001:2022. Roadmap: CIS Controls v8, HIPAA Security Rule, NIST CSF 2.0, GDPR, ISO 42001, DORA, NIS2, NIST 800-53, CMMC 2.0.
- Live checks are exactly the six `CHECK_REGISTRY` keys; `entra_password_policy` is In build.
- Colours, type sizes, and motion values are exactly those in spec section 6. Light theme only.
- Fonts come only from the two `@fontsource-variable` packages; no Google Fonts or other CDN at runtime.
- No inline `<script>` and no inline event handlers (CSP `script-src 'self'`). Use Astro's bundled `<script>` processing only (it emits external files); verify no `is:inline` scripts.
- Content max width 1280px; 16px side gutter under 640px; no horizontal scroll from 360px up.
- Every animation is disabled under `prefers-reduced-motion: reduce`.
- Never commit secrets. `RESEND_API_KEY` and `CONTACT_TO` live only in Cloudflare and `site/.dev.vars` (gitignored).
- Deploy (`wrangler deploy`) and pushing to `origin` happen only with the user's explicit go-ahead. Push only to `origin` (0xven/TCP_Compliance); docs-only pushes use `[skip ci]`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` (or the executing model's line).

## Review Focus

1. Unknown or mistyped URL: must return the 404 page with HTTP status 404, not the home page (the old site used SPA fallback). Pinned in Task 9 (wrangler `not_found_handling = "404-page"`) and Task 11 verification.
2. Visitor without JavaScript: header menus still open (native `<details>`), every page's content is visible (reveal styles apply only when `html.js` is set), and forms show a plain note that JavaScript is required to send. Pinned in Task 3 and Task 8.
3. Form failure and repeat clicks: while a submission is pending the submit button is disabled; on a 4xx/5xx the typed values stay in the fields and the error is announced in an `aria-live` region. Pinned in Task 8.
4. "I need this" with an id that is not in the claims file, or for a Live item: the handler answers 400 and sends no email. Pinned in Task 8.
5. A catalog or `CHECK_REGISTRY` change after launch: the site build fails with a message naming the mismatched item, instead of publishing a stale claim. Pinned in Task 2.

---

## File Structure

```
site/
  package.json, package-lock.json, tsconfig.json, astro.config.mjs, vitest.config.ts
  wrangler.toml, .dev.vars.example, .gitignore
  public/favicon.svg, public/robots.txt, public/og/*.png, public/licenses/OFL-*.txt
  src/
    styles/tokens.css        colour, type, space, radius, shadow tokens (spec 6)
    styles/base.css          reset, typography, layout utilities, reveal + reduced motion
    data/claims.ts           frameworks, checks, integrations, features (single source)
    data/derived.ts          counts and lookups computed from claims.ts
    data/glossary.ts         glossary entries
    data/site.ts             nav, footer, CONSOLE_URL, contact copy, placeholder business copy
    content.config.ts        guides + changelog collections
    content/guides/*.md, content/changelog/*.md
    layouts/Base.astro       head, meta, OG, header, footer, analytics flag
    components/              Header, Footer, TierPill, Button, Section, Eyebrow,
                             ProofCard, ProductCard, NumbersStrip, FlowLine,
                             CheckLibrary, IntegrationsOrbit, CompareTable,
                             RequestForm, InterestButton, CtaBand, Faq
    scripts/                 reveal.ts, countup.ts, checkFilter.ts, requestForm.ts, interest.ts
    pages/                   one .astro per route in spec 5, frameworks/[slug].astro, 404.astro
  server/
    core/validation.ts       shared by browser and handler
    core/requestHandler.ts   handle(request, deps)
    core/emailText.ts
    adapters/cloudflare.ts   Worker entry
  config/headers.ts          header definitions; scripts/gen-headers.ts writes dist/_headers
  scripts/check-links.ts     internal link checker over dist/
  test/                      truth.test.ts, copy.test.ts, derived.test.ts, validation.test.ts,
                             requestHandler.test.ts, dist.test.ts, countup.test.ts, checkFilter.test.ts
```

---

### Task 1: Scaffold `site/` with tokens, fonts, layout shell, header, footer, 404

**Files:**
- Create: everything under `site/` listed for config, `src/styles/*`, `src/layouts/Base.astro`, `src/components/{Header,Footer,Button,Eyebrow,Section}.astro`, `src/data/site.ts`, `src/pages/index.astro` (temporary hero only), `src/pages/404.astro`, `public/favicon.svg`, `public/licenses/`
- Modify: root `.gitignore` (add `site/dist/`, `site/.astro/`, `site/.dev.vars`, `site/node_modules/`)
- Test: `site/test/dist.test.ts`

**Interfaces:**
- Produces: `Base.astro` props `{ title: string; description: string; path: string; ogImage?: string }`; `Section.astro` props `{ id: string; eyebrow?: string; tone?: "white" | "mist" | "navy" }`; `Button.astro` props `{ href: string; variant: "primary" | "secondary"; size?: "md" | "lg" }`; `site.ts` exports `CONSOLE_URL = "https://app.nullexpert.com"`, `SITE_URL = "https://nullexpert.com"`, `NAV`, `FOOTER`.
- npm scripts: `dev`, `build` (`astro check && astro build && tsx scripts/gen-headers.ts`, the last part added in Task 9), `test` (`vitest run`), `test:dist` (`vitest run test/dist.test.ts`, needs a prior build), `links` (added Task 9).

- [ ] **Step 1:** `npm view astro time --json` and pick the newest version published at least 14 days before today; `npm create astro@<that> site -- --template minimal --typescript strict --no-git --install`. Pin exact versions (no `^`) in `site/package.json` for astro, vitest, @astrojs/sitemap, both fontsource packages, wrangler, tsx. Copy OFL license texts from `frontend/public/licenses/`.
- [ ] **Step 2: Write the failing test** `site/test/dist.test.ts`:
  - `"home page renders with title and both CTAs"`: reads `dist/index.html`; expects `<title>` contains `NullExpert`, contains `Book a demo` and `Request a pilot`, and `html` has `lang="en"`.
  - `"404 page exists"`: `dist/404.html` exists and contains `Page not found`.
  - `"no inline scripts"`: every `dist/**/*.html` has no `<script>` without a `src` attribute (allow `type="application/ld+json"` only).
- [ ] **Step 3:** `cd site && npm run build && npm run test:dist`. Expected: FAIL (pages not built yet).
- [ ] **Step 4:** Implement tokens (spec 6 exact hex values as CSS custom properties), base styles with `html.js .reveal` gating (set `js` class from a bundled module, never inline), Header (Product, Frameworks, Solutions, Resources menus as `<details>` disclosure with keyboard Escape to close; Pricing; Sign in -> `CONSOLE_URL`; Book a demo -> `/contact?kind=demo`), mobile nav under 900px, Footer (dark navy, every area from spec 5), temporary home hero with headline `Compliance you can verify, not just trust.` and both CTAs (`/contact?kind=demo`, `/contact?kind=pilot`), 404 page.
- [ ] **Step 5:** `npm run build && npm run test:dist`. Expected: PASS, `astro check` 0 errors.
- [ ] **Step 6:** Commit `feat(site): scaffold Astro site with Clean Trust tokens and shell`.

### Task 2: Claims file, derived data, truth and copy tests

**Files:**
- Create: `site/src/data/claims.ts`, `site/src/data/derived.ts`, `site/test/truth.test.ts`, `site/test/copy.test.ts`, `site/test/derived.test.ts`, `site/test/repo.ts` (test helpers that read repo files)

**Interfaces:**
- Produces (`claims.ts`):
  ```ts
  export type Tier = "live" | "in_build" | "roadmap";
  export const TIER_LABEL: Record<Tier, string>; // Live, In build, Roadmap
  export interface Framework { slug: string; name: string; version: string; tier: Tier; catalogId?: string; controlCount?: number; summary: string; whoNeedsIt: string; }
  export interface Check { id: string; module?: string; title: string; provider: string; tier: Tier; controls: { pci?: string[]; soc2?: string[]; iso?: string[] }; reads: string; failsWhen: string; }
  export interface Integration { slug: string; name: string; category: string; tier: Tier; checkIds: string[]; }
  export interface Feature { slug: string; title: string; tier: Tier; summary: string; proof?: string; headline: boolean; }
  export const FRAMEWORKS: Framework[]; CHECKS: Check[]; INTEGRATIONS: Integration[]; FEATURES: Feature[];
  ```
- Produces (`derived.ts`): `liveFrameworks(): Framework[]`, `liveChecks(): Check[]`, `totalLiveControls(): number` (165 today), `byTier<T extends {tier: Tier}>(items: T[]): Record<Tier, T[]>`, `findClaim(id: string): { kind: "framework" | "check" | "integration" | "feature"; tier: Tier; name: string } | undefined` (ids are `framework:<slug>`, `check:<id>`, `integration:<slug>`, `feature:<slug>`).

- [ ] **Step 1: Write the failing tests.**
  - `truth.test.ts`, reading `../catalogs/index.json`, each catalog (`requirement_families[].controls[]` with `control_id`, `check_module`), and the `CHECK_REGISTRY = { ... }` block of `../src/runner.py` (regex over `"(\w+)":` keys inside the braces):
    - `"every catalog has exactly one live framework with matching control count"`; failure message names the slug, the expected and the actual count.
    - `"every live framework points at a catalog in the index"`.
    - `"live check modules equal CHECK_REGISTRY exactly"`; message lists missing and extra modules.
    - `"live check controls match the catalogs"`: for each live check, `controls.pci` equals the sorted `control_id`s in `pci_dss.json` whose `check_module` is that module; same for `soc2`.
    - `"entra_password_policy is in_build, not live"`.
    - `"every live feature and live check has proof or reads/failsWhen text"`; `"non-live frameworks carry no controlCount"`.
    - `"ids are unique and slugs are url-safe"` (`/^[a-z0-9-]+$/`).
  - `copy.test.ts`: walks `site/src/**/*.{astro,ts,md}` and `site/server/**/*.ts`; asserts no `—`, and case-insensitive no `continuous`, `self-host`, `on-prem`, `Fides`, `Northstar`, `Vanta`, `Drata`, `Secureframe`, `testimonial`. (Comments count; keep them clean.)
  - `derived.test.ts`: `totalLiveControls() === 165`; `liveChecks().length === 6`; `findClaim("framework:iso-27001")?.tier === "in_build"`; `findClaim("framework:cis-v8")?.tier === "roadmap"`; `findClaim("nope") === undefined`.
- [ ] **Step 2:** `npm test`. Expected: FAIL (modules missing).
- [ ] **Step 3:** Write `claims.ts` with the tiers in Global Constraints. Check `reads`/`failsWhen` text: take the six from `frontend/src/site/content.ts` `CHECK_DETAIL` (already verified against code, KLR-107). Roadmap checks (at least four each for AWS, Google Workspace, Okta, two more GitHub), roadmap integrations (AWS, Google Workspace, Okta, Jira, Slack, GCP, Azure, Jamf, Intune, 1Password at minimum) and features from spec 3 (four headline, six secondary). Write `derived.ts`.
- [ ] **Step 4:** `npm test`. Expected: PASS.
- [ ] **Step 5:** Temporarily set `tier: "live"` on CIS v8, run `npm test`, confirm a clear failure message, revert. (Proves Review Focus 5.)
- [ ] **Step 6:** Commit `feat(site): claims file with truth tests against catalogs and CHECK_REGISTRY`.

### Task 3: UI primitives and motion scripts

**Files:**
- Create: `src/components/{TierPill,ProofCard,ProductCard,NumbersStrip,FlowLine,CtaBand,Faq}.astro`, `src/scripts/{reveal,countup}.ts`
- Test: `site/test/countup.test.ts`, extend `site/test/dist.test.ts`

**Interfaces:**
- Consumes: `Tier`, `TIER_LABEL` (Task 2).
- Produces: `TierPill` props `{ tier: Tier }`; `ProofCard` props `{ feature: Feature; icon: string }` (renders dashed "how we know" footer with `proof` and a TierPill); `ProductCard` (hero visual, always renders text `sample data`); `NumbersStrip` props `{ items: { value: number; label: string }[] }` renders the final number in HTML and `data-countup`; `FlowLine` props `{ steps: string[] }`; `CtaBand`; `Faq` props `{ items: [string, string][] }` using `<details>`.
- `countup.ts` exports `easeOutCubic(t: number): number` and `frameValue(target: number, elapsedMs: number, durationMs = 1400): number` (integer, clamps at target).
- `reveal.ts` adds `js` to `<html>`, observes `.reveal` with IntersectionObserver (threshold 0.15), adds `is-in`; under reduced motion marks all in at once.

- [ ] **Step 1: Failing tests.** `countup.test.ts`: `frameValue(165, 0) === 0`, `frameValue(165, 1400) === 165`, `frameValue(165, 5000) === 165`, `frameValue(165, 700)` between 120 and 150. dist test `"numbers are present without JavaScript"`: built home contains `>165<` (after Task 4 wires it; mark `it.todo` here, enable in Task 4).
- [ ] **Step 2:** Run, expect FAIL. **Step 3:** Implement. Reveal CSS: `html.js .reveal{opacity:0;transform:translateY(14px)}` -> `.is-in` transitions 700ms `cubic-bezier(.2,.7,.2,1)`; stagger via `.reveal:nth-child(n)` transition delays of 120ms steps (no `style=` attributes and no `define:vars`, which would need `style-src 'unsafe-inline'`; see Task 9). Live pill dot pulse 2s. Card hover lift 4px. All disabled under reduced motion.
- [ ] **Step 4:** Run, expect PASS. **Step 5:** Commit `feat(site): UI primitives, reveal and count-up`.

### Task 4: Homepage (17 sections)

**Files:**
- Create: `src/pages/index.astro` (replace temporary), `src/components/{CheckLibrary,IntegrationsOrbit,CompareTable}.astro`, `src/scripts/checkFilter.ts`
- Modify: `src/data/site.ts` (homepage copy constants: problem, first 30 days, FAQ, where your evidence lives)
- Test: `site/test/checkFilter.test.ts`, extend `dist.test.ts`

**Interfaces:**
- Consumes: Tasks 2 and 3.
- Produces: `CheckLibrary` props `{ checks: Check[]; limit?: number }` with filter buttons for framework (`all|pci|soc2|iso`) and provider; `checkFilter.ts` exports `matches(check: Pick<Check,"controls"|"provider">, f: { framework: "all"|"pci"|"soc2"|"iso"; provider: string | "all" }): boolean`. `CompareTable` props `{ rows: { topic: string; typical: string; nullexpert: string; tier: Tier }[] }`. `IntegrationsOrbit` props `{ integrations: Integration[] }`.

- [ ] **Step 1: Failing tests.** `checkFilter.test.ts`: MFA check matches `pci`, `soc2`, `all`; does not match `iso`; provider filter `GitHub` excludes Entra checks. `dist.test.ts` `"home has all 17 sections in order"`: section ids in order `hero, frameworks, problem, differentiators, numbers, how, checks, integrations, evidence-home, compare, audiences, first-30-days, roadmap, security, guides, faq, cta`; the `guides` section is absent from HTML while all guides are drafts (assert it is not rendered and the remaining 16 keep order). `"home shows tiers and sample label"`: contains `In build`, `Roadmap`, `sample data`; enable the `>165<` test.
- [ ] **Step 2:** Run, expect FAIL. **Step 3:** Build sections per spec 5 list and spec 6 visuals, all copy from `claims.ts`/`site.ts`; hero CTAs as Task 1; differentiators = `FEATURES.filter(f => f.headline)`; numbers = `totalLiveControls()`, `liveChecks().length`, `liveFrameworks().length`; compare rows only about NullExpert behaviours in spec 3; roadmap teaser shows six roadmap items each with `InterestButton` (placeholder link `/contact?kind=interest&item=<id>` until Task 8 swaps in the dialog).
- [ ] **Step 4:** Run, expect PASS. Check in the browser at 390px and 1440px: no horizontal scroll, menus work by keyboard.
- [ ] **Step 5:** Commit `feat(site): homepage`.

### Task 5: Product, how it works, checks, frameworks, integrations, compare, open checks

**Files:**
- Create: `src/pages/product/{index,checks,custom-tests,evidence,trust-center,questionnaires}.astro`, `src/pages/how-it-works.astro`, `src/pages/frameworks/{index,[slug]}.astro`, `src/pages/integrations.astro`, `src/pages/compare.astro`, `src/pages/open-checks.astro`
- Test: extend `dist.test.ts`

**Interfaces:**
- Consumes: Tasks 2 to 4. `frameworks/[slug].astro` uses `getStaticPaths()` over `FRAMEWORKS`.

- [ ] **Step 1: Failing tests.** `"a page exists for every framework"` (for each slug, `dist/frameworks/<slug>/index.html` exists and shows its TierPill text); `"live framework pages show control count from catalog"` (pci-dss page contains `128`, soc-2 page contains `37`); `"roadmap framework pages offer I need this"`; `"checks page lists every check"` (each `CHECKS` title present); `"custom tests page says In build"`; `"open checks page says Roadmap"`.
- [ ] **Step 2:** Run, expect FAIL. **Step 3:** Implement. Product sub-pages describe only behaviour documented in `docs/ai/CURRENT_STATE.md` (evidence documents and files, Trust Center publication and withholding, questionnaires with the answer library and no AI generation, custom test definitions that never run or pass). How it works traces `entra_mfa_coverage` end to end. Framework pages: summary, who needs it, live checks mapped to it (from `Check.controls`), tier, and for non-live an "I need this" button.
- [ ] **Step 4:** Run, expect PASS. **Step 5:** Commit `feat(site): product, frameworks, integrations, compare pages`.

### Task 6: Solutions, roadmap, design partners, changelog, company and legal pages

**Files:**
- Create: `src/pages/solutions/{saas-startups,fintech-payments,healthtech}.astro`, `src/pages/{roadmap,design-partners,changelog,security,pricing,about,privacy,terms}.astro`, `src/content.config.ts` (changelog collection: `title`, `date`, `tierChanges?: string[]`), `src/content/changelog/2026-10-site-launch.md`
- Test: extend `dist.test.ts`

- [ ] **Step 1: Failing tests.** `"roadmap page groups every non-live item by tier"` (every in_build and roadmap claim name appears); `"placeholder business copy is marked"`: pricing, about, design-partners pages contain an HTML comment `<!-- placeholder: confirm with founder -->` and `site.ts` exports `PLACEHOLDERS: string[]` listing each; `"privacy page states the form stores nothing"`.
- [ ] **Step 2:** Run, expect FAIL. **Step 3:** Implement. Healthtech page says HIPAA is Roadmap. Security page states only facts from spec 5 section 9 and CURRENT_STATE (scrypt, HttpOnly cookie, lockout, pgcrypto connector secrets, RLS, append-only audit, Cloudflare in front, no source maps). Privacy: form data is emailed to NullExpert and not stored on the site; cookieless analytics.
- [ ] **Step 4:** Run, expect PASS. **Step 5:** Commit `feat(site): solutions, roadmap, company and legal pages`.

### Task 7: Guides and glossary (drafts)

**Files:**
- Create: `src/content/guides/{soc-2,pci-dss-4,iso-27001,audit-readiness-checklist}.md` (frontmatter `title, description, updated, draft: true`), `src/pages/guides/{index,[slug]}.astro`, `src/data/glossary.ts`, `src/pages/glossary.astro`
- Modify: `src/content.config.ts` (guides collection)
- Test: extend `dist.test.ts`

- [ ] **Step 1: Failing tests.** `"draft guides are not built"` (no `dist/guides/soc-2/` while `draft: true`); `"guides index says guides are coming"` when all are drafts; `"glossary lists at least 25 terms with anchors"`.
- [ ] **Step 2:** Run, expect FAIL. **Step 3:** Write the four guides accurately (PCI from `catalogs/pci_dss.json` `_meta` and families; SOC 2 Type I vs Type II; ISO 27001:2022 structure with 93 Annex A controls; checklist) and glossary terms (control, evidence, Type I, Type II, QSA, ROC, SAQ, scoping, Annex A, Statement of Applicability, trust services criteria, and others). Each guide keeps `draft: true` until compliance review (spec 4).
- [ ] **Step 4:** Run, expect PASS. **Step 5:** Commit `feat(site): guides (draft) and glossary`.

### Task 8: Forms: validation, core handler, Cloudflare adapter, contact page, interest dialog

**Files:**
- Create: `server/core/{validation,requestHandler,emailText}.ts`, `server/adapters/cloudflare.ts`, `src/components/{RequestForm,InterestButton}.astro`, `src/scripts/{requestForm,interest}.ts`, `src/pages/contact.astro`, `site/.dev.vars.example`
- Test: `site/test/validation.test.ts`, `site/test/requestHandler.test.ts`

**Interfaces:**
- `validation.ts`: `export const KINDS = ["demo","pilot","design_partner","contact","interest"] as const; export type Kind`; `export const LIMITS` (same as `frontend/src/lib/requestAccessValidation.ts`, plus `item: 80`); `export interface SiteRequest { kind: Kind; name; email; company; role; message; item?: string; frameworks: string[] }`; `validateSiteRequest(input: unknown, isKnownInterestItem: (id: string) => boolean): { ok: true; value: SiteRequest } | { ok: false; fields: Partial<Record<keyof SiteRequest, string>> }`. Port the email regex, single-line and length rules from the existing module. `frameworks` values must be names from `FRAMEWORKS` plus `"Not sure yet"`. `interest` requires `item` for which `findClaim(item)` is defined and its tier is not `live`.
- `requestHandler.ts`: `export interface Deps { sendEmail(msg: { subject: string; text: string; replyTo: string }): Promise<boolean>; rateLimit(key: string): Promise<boolean>; allowedOrigins: ReadonlySet<string>; allowLocalOrigins: boolean; clientKey(req: Request): string; now(): Date }`; `export async function handle(request: Request, deps: Deps): Promise<Response>`. Routes only `POST /api/request`; `/api/*` otherwise 404 JSON. Same status codes and messages as `frontend/worker/index.ts` (405, 403, 415, 413, 400, 429 with `Retry-After: 60`, honeypot `website` -> 200 without sending, 400 with `fields`, 503 when not configured, 502 on send failure, 200 `{ok:true}`). Subject: `<Kind label>: <name> (<company>)`, interest adds ` [<item>]`.
- `cloudflare.ts`: `Env { ASSETS; RESEND_API_KEY?; CONTACT_TO?; CONTACT_FROM?; REQUEST_LIMITER? }`; builds `Deps` (Resend POST to `https://api.resend.com/emails`, `clientKey` from `CF-Connecting-IP`); `/api/*` -> `handle`, everything else `env.ASSETS.fetch`. Not configured (no key or no `CONTACT_TO`) makes `sendEmail` absent -> handler returns 503.
- Client: `requestForm.ts` posts JSON, disables submit while pending, keeps values on error, maps `fields` to inline errors with `aria-describedby`, announces in `aria-live="polite"`, focuses the first invalid field. `contact.astro` reads `?kind=` and `?item=` (client side) to preselect; `<noscript>` note that sending needs JavaScript. `InterestButton` opens a native `<dialog>` with the short form (email, company, optional note).

- [ ] **Step 1: Failing tests.**
  - `validation.test.ts`: valid demo passes; missing name/email/company fail with messages; `"Bob\nX"` name fails single-line; unknown kind fails; interest without item fails; interest with `framework:pci-dss` (live) fails; interest with `framework:cis-v8` passes; unknown framework option fails; duplicates in `frameworks` are deduped.
  - `requestHandler.test.ts` with a fake `Deps` recording `sendEmail` calls: GET -> 405; Origin `https://evil.example` -> 403 and no send; `text/plain` -> 415; 9 KB body -> 413; invalid JSON -> 400; rate limited -> 429 with `Retry-After: 60`; honeypot filled -> 200 and no send; invalid fields -> 400 with `fields`; interest with unknown item -> 400, no send (Review Focus 4); `sendEmail` resolves false -> 502 and body does not include provider details; valid pilot -> 200 and subject `Pilot request: Ada (Acme)`, `replyTo` is the visitor email; `/api/other` -> 404.
- [ ] **Step 2:** `npm test`, expect FAIL. **Step 3:** Implement. **Step 4:** `npm test`, expect PASS.
- [ ] **Step 5:** `npx wrangler dev` with `.dev.vars`; submit the contact form in the browser; confirm 200 and the email arrives (ask the user to confirm receipt). Also click submit twice quickly and confirm only one request is sent (Review Focus 3).
- [ ] **Step 6:** Commit `feat(site): portable request handler, Cloudflare adapter, forms`.

### Task 9: Security headers, SEO, analytics flag, link checker, wrangler config

**Files:**
- Create: `site/config/headers.ts`, `site/scripts/gen-headers.ts`, `site/scripts/check-links.ts`, `site/public/robots.txt`, `site/public/og/{default,pci-dss,soc-2,iso-27001}.png`, `site/wrangler.toml`
- Modify: `astro.config.mjs` (`site: "https://nullexpert.com"`, sitemap, `trailingSlash: "ignore"`, `build.format: "directory"`), `src/layouts/Base.astro` (canonical, OG/Twitter tags, JSON-LD Organization, analytics script when `PUBLIC_ANALYTICS_TOKEN` is set), `package.json` (`build` runs gen-headers; `links` script)
- Test: extend `dist.test.ts`

**Interfaces:**
- `headers.ts`: `export function securityHeaders(opts: { analytics: boolean }): Record<string, string>`; CSP `default-src 'self'; script-src 'self'[ https://static.cloudflareinsights.com]; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'[ https://cloudflareinsights.com]; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'`; HSTS `max-age=31536000`; `X-Content-Type-Options: nosniff`; `Referrer-Policy: strict-origin-when-cross-origin`; `Permissions-Policy: camera=(), microphone=(), geolocation=()`.
- `wrangler.toml`: name `nullexpert-landing`, `main = "server/adapters/cloudflare.ts"`, same routes, `workers_dev=false`, `preview_urls=false`, `[assets] directory="./dist"`, `run_worker_first=["/api/*"]`, `not_found_handling="404-page"`, same `REQUEST_LIMITER` (namespace `1001`, 5 per 60s), `CONTACT_FROM` var unchanged. Comment lists the two secrets.

- [ ] **Step 1: Failing tests.** `"_headers has CSP with script-src self"`; `"every page has canonical and og:title"`; `"sitemap excludes 404"`; `"style-src needs no unsafe-inline"`: no `style=` attributes and no `<style>` without Astro's bundling in `dist/**/*.html` (if Astro inlines small CSS, set `build.inlineStylesheets: "never"`); `"wrangler uses 404-page handling"` (parse `site/wrangler.toml`, Review Focus 1).
- [ ] **Step 2:** Run, expect FAIL. **Step 3:** Implement. `check-links.ts` walks `dist/**/*.html`, resolves every `href`/`src` starting with `/`, exits 1 listing broken links.
- [ ] **Step 4:** `npm run build && npm run test:dist && npm run links`. Expected: PASS, `0 broken links`.
- [ ] **Step 5:** Commit `feat(site): security headers, SEO, analytics flag, Worker config`.

### Task 10: CI job

**Files:**
- Modify: `.github/workflows/ci.yml` (new `site` job)

- [ ] **Step 1:** Add job `site` on `ubuntu-latest`, Node version from `site/package.json` `engines`, `working-directory: site`, steps `npm ci`, `npm test`, `npm run build`, `npm run test:dist`, `npm run links`. Trigger only when `site/**`, `catalogs/**`, `src/runner.py`, or the workflow file change (use a `dorny/paths-filter` step pinned to a full commit SHA, or a separate workflow with `paths:`; prefer a separate workflow `.github/workflows/site.yml` with `paths:` for simplicity).
- [ ] **Step 2:** `npx --yes actionlint .github/workflows/site.yml` (or `act -n` if available). Expected: no errors.
- [ ] **Step 3:** Commit `ci: site build and truth tests`.

### Task 11: Browser verification, then deploy (user go-ahead)

- [ ] **Step 1:** `npx wrangler dev` (serves dist plus the Worker). In the browser pane check `/`, `/product/checks`, `/frameworks/iso-27001`, `/roadmap`, `/contact` at 390px and 1440px: no horizontal scroll, menus by keyboard, reduced-motion emulation shows everything without animation, zero CSP violations in console messages, `/does-not-exist` returns status 404 (check network panel).
- [ ] **Step 2:** Show the user screenshots of home at both widths and the list of placeholder copy (`PLACEHOLDERS`). Ask for the deploy go-ahead.
- [ ] **Step 3 (after yes):** `cd site && npx wrangler deployments list` (record current version id for rollback), `npm run build && npx wrangler deploy`. Verify `https://nullexpert.com` and `www` load, `/api/request` returns 405 on GET, a real form submit returns 200. Rollback if anything fails: `npx wrangler rollback <recorded id>`.
- [ ] **Step 4:** Update `docs/LANDING_DEPLOY.md` (rename content to the site), `RUNBOOK.md`, `docs/ai/REPOSITORY_MAP.md`, `docs/ai/CURRENT_STATE.md`; set KLR-109 to Accepted and mark KLR-106/107/108 superseded for the public site. Commit `docs: public site cutover`.

### Task 12: Console cleanup

**Files:**
- Delete: `frontend/src/site/`, `frontend/src/landing-main.tsx`, `frontend/landing.html`, `frontend/vite.landing.config.ts`, `frontend/worker/`, `frontend/wrangler.toml`, `frontend/tsconfig.worker.json`, `frontend/src/lib/requestAccessValidation.ts`, `frontend/src/Landing.test.tsx`, `frontend/src/RequestAccessForm.test.tsx`, `frontend/src/consoleUrl.test.ts` and the landing-only styles (`frontend/src/styles/pages/landing.css` and anything only it imports), `frontend/_headers` if landing-only
- Modify: `frontend/package.json` (drop `build:landing`, `preview:landing`, and `@fontsource-variable/geist-mono` if no remaining import), `frontend/tsconfig.json` references, `frontend/src/App.tsx` / `routes.ts` (`/` and `/welcome` redirect to `/login`, or `/dashboard` when signed in), `.gitignore` (`frontend/dist-landing/`), `frontend/bundle-budget.json` if it lists landing chunks
- Test: `frontend/src/App.test.tsx`

- [ ] **Step 1: Failing tests** in `App.test.tsx`: `"signed out visitor at / lands on sign in"`; `"signed in user at / lands on dashboard"`; `"/welcome redirects like /"`.
- [ ] **Step 2:** `cd frontend && npx vitest run src/App.test.tsx`, expect FAIL. **Step 3:** Delete files, change routes. `grep -rn "site/\|landing" frontend/src` must find nothing landing-related.
- [ ] **Step 4:** `npm run typecheck && npx vitest run && npm run build` (and the bundle budget script). Expected: all PASS.
- [ ] **Step 5:** Commit `refactor(console): remove public site code, redirect / to sign in`. Push and redeploy the console only with the user's go-ahead (RUNBOOK upgrade steps).
