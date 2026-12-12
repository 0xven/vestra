# NullExpert public site rebuild: design spec

> Note (2026-10-30): point-in-time spec. Its SOC 2 count (37 controls) was superseded by KLR-096: 61 SOC 2 criteria, 11 registered checks, 189 mapped controls (128 PCI DSS plus 61 SOC 2).

- Date: 2026-10-08
- Status: Draft, awaiting user review
- Decision record: KLR-109 (proposed)
- Supersedes for the public site: KLR-106, KLR-107, KLR-108 (the console keeps KLR-078)

## 1. Goal

Replace nullexpert.com with a standalone, startup grade marketing site that
earns trust and converts two audiences into conversations, while staying
strictly truthful about what the product does today.

Success means:

- A founder or security lead understands in under a minute what NullExpert
  is, why it is different, and what is live today.
- Every claim on the site is either true in the code now or visibly labeled
  as In build or Roadmap, and a test enforces this.
- Visitors can book a demo, request a pilot, apply as a design partner, or
  say "I need this" on any roadmap item, and each lands in the founder's inbox.
- The site is fully separate from app.nullexpert.com and can move to another
  host by replacing one adapter file.

## 2. Audiences and conversions

| Audience | Situation | Primary CTA |
|---|---|---|
| Startup founders and CTOs (10 to 200 people) | A customer deal is blocked on SOC 2, ISO 27001 or PCI DSS | Book a demo |
| Security and compliance leads at mid-size companies | Running a program, unhappy with a tool that shows green without proof | Request a pilot |

Secondary conversions: design partner application, "I need this" on a
roadmap framework, check, or integration, and general contact.

## 3. Positioning

Headline: "Compliance you can verify, not just trust."

Four headline differentiators, each shown with a "how we know" proof line
and its tier:

1. Proof-gated status (Live). A control is implemented only when a linked
   document, policy, or passing check proves it; there is no manual toggle
   (KLR-045, KLR-046).
2. No fake "connected" (Live). Integrations show a derived state
   (declared, registered, configured, check failed, verified); only a
   non-demo run reaches verified (KLR-052).
3. Evidence that can't be rewritten (Live). Evidence rows are append-only
   and every mutation writes an audit event.
4. Open-source checks (Roadmap). The code behind every automated check is
   published so customers and auditors can read what it asserts. This
   publishes check modules only, not the platform.

Secondary differentiators shown lower on the page: checks explained in
plain terms (Live: each states what it reads and when it fails), no
AI-generated questionnaire answers (Live: answers come from the customer's
approved library with sources), custom tests (In build: definitions exist
and never run or pass yet), full evidence export in an open format (In
build: CSV and JSON reports exist today), auditor workspace with provenance
(Roadmap), published pricing (Roadmap).

NullExpert is hosted only on NullExpert infrastructure. The site makes no
self-hosting or on-premises claim anywhere.

## 4. Honesty rules

- Three tiers, used for every framework, check, integration, and feature:
  - Live: present and working in the product code now.
  - In build: actively being built, expected within weeks.
  - Roadmap: planned, not started.
- Initial tier assignments:
  - Live frameworks: PCI DSS v4.0.1 (128 controls), SOC 2 Common Criteria
    plus Availability (37 controls).
  - In build frameworks: ISO 27001:2022 (user starting work 2026-10).
  - Roadmap frameworks: CIS Controls v8, HIPAA Security Rule, NIST CSF 2.0,
    GDPR, ISO 42001, DORA, NIS2, NIST 800-53, CMMC 2.0.
  - Live checks: the six in `CHECK_REGISTRY`.
  - In build checks: `entra_password_policy` (PCI 8.3.6 / SOC 2 CC6.9).
  - Roadmap checks: AWS, Google Workspace, Okta, and further GitHub checks,
    each described by what it would read and when it would fail.
  - Live integrations: Microsoft Entra ID, GitHub, Cloudflare. Others Roadmap.
- No testimonials, customer logos, customer counts, or invented statistics.
  Where social proof would sit, the site shows the design partner offer.
- Every product visual is labeled "sample data".
- Competitors are not named. The comparison page contrasts NullExpert with
  "typical compliance platforms" using only statements about NullExpert that
  can be verified in the code.
- No "continuous" monitoring claim (carried over from KLR-106).
- No em dashes in site copy (AGENTS.md).
- Guides must be reviewed by someone with compliance expertise before they
  are published; until then they ship marked draft and are excluded from the
  build (`draft: true` in frontmatter).

## 5. Information architecture

| Area | Paths |
|---|---|
| Home | `/` |
| Product | `/product`, `/product/checks`, `/product/custom-tests`, `/product/evidence`, `/product/trust-center`, `/product/questionnaires` |
| How it works | `/how-it-works` |
| Differentiators | `/open-checks`, `/compare` |
| Frameworks | `/frameworks`, `/frameworks/[slug]` generated from the claims file for every framework |
| Solutions | `/solutions/saas-startups`, `/solutions/fintech-payments`, `/solutions/healthtech` |
| Integrations | `/integrations` |
| Feedback | `/roadmap`, `/design-partners`, `/changelog` |
| Learn | `/guides`, `/guides/soc-2`, `/guides/pci-dss-4`, `/guides/iso-27001`, `/guides/audit-readiness-checklist`, `/glossary` |
| Company | `/security`, `/pricing`, `/about`, `/contact`, `/privacy`, `/terms` |
| Errors | 404 page |

Header: Product, Frameworks, Solutions, Resources menus, Pricing, plus
"Sign in" (to app.nullexpert.com) and "Book a demo". Footer lists every
area.

### Homepage sections, in order

1. Hero: headline, subline for both audiences, Book a demo and Request a
   pilot buttons, floating product card (sample data).
2. Frameworks strip with tier pills; each links to its framework page.
3. The problem: green checkmarks that prove nothing.
4. Four headline differentiators with proof lines.
5. Real numbers strip: controls mapped, live checks, live frameworks,
   computed at build time.
6. How it works: Connect, checks run, proof attaches, audit ready; one real
   check (MFA coverage) traced end to end.
7. Check library preview: filter by framework and provider, tier shown,
   "reads" and "fails when" per check.
8. Integrations orbit with tiers.
9. Where your evidence lives: NullExpert hosting, per-org encrypted
   connector credentials, row level security between orgs, append-only
   audit trail.
10. Comparison: NullExpert vs typical platforms.
11. Two audience panels: founders (Book a demo) and security leads (Request
    a pilot).
12. Your first 30 days, week by week.
13. Public roadmap teaser with "I need this".
14. Our own security.
15. Guides teaser (three cards; hidden while guides are drafts).
16. FAQ, including "What is live today?".
17. Final CTA band (dark navy): demo or pilot.

Placeholder business copy the user must confirm before launch: pricing
terms, response time promise, 30-day onboarding plan, founder story,
design partner terms.

## 6. Visual system (Clean Trust)

- Light theme only; the final CTA band and footer are dark navy.
- Colour tokens: ink `#0B1530`, ink-2 `#4A5576`, ink-3 `#8590AD`, line
  `#E4E8F3`, mist `#F6F8FF`, cobalt `#2747FF`, emerald `#10B981`. Tier
  colours are reserved: Live `#047857` on `#D1FAE5`, In build `#B45309` on
  `#FEF3C7`, Roadmap `#475569` on `#E2E8F0`. Fail state `#B91C1C` on
  `#FEE2E2` appears only inside sample product visuals. All text pairs meet
  WCAG 2.1 AA.
- The cobalt to emerald gradient appears on at most one accent phrase per
  heading.
- Type: Figtree Variable for UI and headings, Geist Mono Variable for
  numbers, labels, and code, both self-hosted from `@fontsource-variable`
  packages (OFL). Body 16 to 18px, section heads up to 44px, hero h1 up to
  56px, fluid between breakpoints. Content max width 1280px.
- Components: primary (ink) and secondary (outlined) buttons with hover
  lift, tier pills (the Live dot pulses), differentiator cards with a dashed
  "how we know" footer, floating product card, mono route-style eyebrows
  (`/the problem`).
- Motion: scroll reveal (fade and 14px rise, staggered), floating hero
  card, number count-up on first view, animated flow line in How it works,
  integrations orbit, card hover lift. All motion is CSS or
  IntersectionObserver driven and is disabled under
  `prefers-reduced-motion: reduce`.
- Responsive from 360px to 1440px+, 16px side gutter on phones, no
  horizontal scroll. Visible focus rings; every menu works by keyboard.

Reference mockups: `.superpowers/brainstorm/71274-1791448322/content/`
(`visual-system.html`, `homepage-flow.html`).

## 7. Architecture

### 7.1 Project

- New directory `site/`, independent of `frontend/`: own `package.json`,
  `tsconfig.json` (strict), lockfile, and Node scripts. Shares no code
  with the console.
- Astro (exact version pinned at implementation), static output to
  `site/dist/`. No UI framework; interactive pieces are small vanilla
  TypeScript modules loaded only on pages that use them: header menus and
  mobile nav, check library filter, count-up, scroll reveal, request forms
  and the "I need this" dialog.
- Integrations: `@astrojs/sitemap`. Nothing else unless needed.

### 7.2 Claims file

`site/src/data/claims.ts` is the only place a framework, check, integration,
or feature is described. Typed records:

- `Framework { slug, name, version, tier, controlCount?, catalogId?, summary, whoNeedsIt, relatedChecks }`
- `Check { module?, title, provider, tier, frameworks: {pci?, soc2?, iso?}, reads, failsWhen }`
- `Integration { slug, name, category, tier, checks }`
- `Feature { slug, title, tier, summary, proof }`

Pages, the homepage numbers, the frameworks strip, the check library, the
roadmap, and the compare page all render from it.

### 7.3 Truth tests

`site/test/truth.test.ts` (Vitest), run in CI and before every build:

- Reads `catalogs/index.json` and each catalog file. Every Live framework
  has a `catalogId` present in the index, and its `controlCount` equals the
  catalog's control count. Every catalog in the index has a Live framework.
- Parses `CHECK_REGISTRY` keys from `src/runner.py`. The set of Live check
  `module` values equals the registry set exactly. Each Live check's
  framework control ids match the catalogs' mapping for that module.
- No Live item lacks a proof line; no In build or Roadmap item claims a
  control count.
- Copy lint: no em dash, no "continuous", no "self-host" or "on-prem" in
  any page source or content file.

### 7.4 Content

- Guides and changelog are Astro content collections in Markdown with
  typed frontmatter (`title`, `description`, `updated`, `draft`). Drafts
  are excluded from the production build.
- Glossary entries live in a typed data file.

### 7.5 Forms

- `site/server/core/requestHandler.ts`: a pure function
  `handle(request: Request, deps: Deps): Promise<Response>` using only Web
  standard APIs. `Deps` supplies `sendEmail`, `rateLimit(key)`, `allowedOrigins`,
  and `now`. Form kinds: `demo`, `pilot`, `design_partner`, `contact`,
  `interest` (carries the claims item id). Validation is a shared module
  used by both the browser forms and the handler. Checks Origin,
  Content-Type, body size, honeypot, rate limit; sends a plain text email
  through the Resend HTTP API with Reply-To set to the visitor; stores
  nothing.
- `site/server/adapters/cloudflare.ts`: the Worker entry; wires the
  Cloudflare rate limit binding and secrets into `Deps`, and serves static
  assets for every other path.
- Moving hosts means writing one new adapter (for example a Netlify or Node
  function) around the same core.
- Endpoint: `POST /api/request` on the site origin. CSP stays
  `connect-src 'self'; form-action 'self'`.

### 7.6 Headers, SEO, analytics

- Security headers defined once in `site/config/headers.ts` and generated
  into `dist/_headers` at build: strict CSP with `script-src 'self'` (plus
  the analytics origin when enabled), HSTS, `X-Content-Type-Options`,
  `Referrer-Policy`, `Permissions-Policy`, frame-ancestors none.
- Per page title, description, canonical URL, Open Graph and Twitter tags,
  a default social image plus one per framework; `robots.txt`; sitemap.
- Cloudflare Web Analytics, cookieless, behind a single config flag
  (`PUBLIC_ANALYTICS_TOKEN`); no consent banner is needed.

### 7.7 Deploy and cutover

- `site/wrangler.toml` keeps the Worker name `nullexpert-landing`, the
  custom domains `nullexpert.com` and `www.nullexpert.com`, the rate limit
  binding, and `CONTACT_FROM`. The existing secrets `RESEND_API_KEY` and
  `CONTACT_TO` stay on the Worker. DNS does not change.
- Deploy: `npm run build && npx wrangler deploy` from `site/`, run by the
  user or the lead with the user's go-ahead. Rollback: `npx wrangler
  rollback` to the current version.
- CI: new `site` job (install, `astro check`, Vitest, build, internal link
  check), triggered only by changes under `site/`, `catalogs/`, or
  `src/runner.py`.

### 7.8 Console cleanup (after the new site is live)

- Delete `frontend/src/site/`, `frontend/src/landing-main.tsx`,
  `frontend/landing.html`, `frontend/vite.landing.config.ts`,
  `frontend/worker/`, `frontend/wrangler.toml`, `frontend/tsconfig.worker.json`,
  the `build:landing` and `preview:landing` scripts, and the landing tests.
- Console `/` and `/welcome` redirect to sign-in, or to `/dashboard` when
  signed in. Landing-only CSS and the Geist Mono dependency are removed from
  `frontend/` if nothing else uses them.
- Update RUNBOOK, REPOSITORY_MAP, `docs/LANDING_DEPLOY.md`.

## 8. Testing

- Unit: claims file shape, truth tests (7.3), validation, request handler
  (valid submissions per kind, bad Origin, wrong Content-Type, oversize,
  honeypot, rate limited, Resend failure returns 502 without leaking
  details).
- Build: `astro check` clean, production build, internal link checker over
  `dist/` with zero broken links, generated `_headers` contains the CSP.
- Browser verification before cutover: home and five key pages at 390px
  and 1440px, keyboard navigation of menus and forms, reduced motion,
  zero CSP violations in the console, one real form submission to the
  founder's inbox through `wrangler dev`.

## 9. Delivery phases

1. Scaffold `site/`, tokens, fonts, layout shell, header, footer.
2. Claims file and truth tests.
3. Homepage.
4. Product, how it works, checks, frameworks, integrations, compare, open
   checks pages.
5. Solutions, roadmap, design partners, changelog, security, pricing,
   about, contact, legal, 404.
6. Forms core and Cloudflare adapter, headers, SEO, analytics.
7. Guides and glossary (drafts until reviewed).
8. CI job, browser verification, deploy (with user go-ahead).
9. Console cleanup.

## 10. Out of scope

- Building ISO 27001, CIS, custom test execution, open-sourcing checks, or
  any other product capability. Those are separate product tracks; when one
  ships, its tier changes in the claims file.
- Dark mode, internationalization, a blog CMS, stored vote counts, and
  self-serve signup.
