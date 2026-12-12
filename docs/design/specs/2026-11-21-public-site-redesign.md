# Public site redesign: "Shows its work" (2026-11-21)

Status: implemented in `site/` (see KLR-126 in `docs/ai/DECISIONS.md`).
Supersedes the visual rules of KLR-110, KLR-111, and KLR-114 for the public
site, and the homepage audience of KLR-111. Truth rules (KLR-109, KLR-118,
`claims.ts`, the truth tests) are unchanged.

## Direction

NullExpert's distinguishing idea is that it shows what it has actually
checked and what it has not. The site turns that into its visual identity:

- **One rule, everywhere: a solid mark is proven or checked, a hollow mark is
  not.** It appears in the product visuals (a ready control is solid green, a
  failing check is solid rose because a result was recorded, an unproven
  control is hollow amber), in tier markers (In development and Planned are
  hollow), and in lists (what counts as proof is solid, what never counts is
  hollow). The marks are the `.mark` / `.tag` classes in `global.css`.
- **Editorial precision instead of cards.** Hairline rules (`.ruled`,
  `.facts`, the product index), large confident type, generous whitespace.
  Cards are reserved for product visuals (`.frame`) and small illustrative
  panels.
- **Product as proof.** Visuals are modeled on the console's real concepts
  (controls with readiness `ready` / `unproven` / `gap`, checks with "reads"
  and "fails when", append-only evidence with a SHA-256 fingerprint, derived
  integration states). Every check-backed visual reads its data from
  `site/src/data/claims.ts`. Sample values are labeled "Illustrative sample".
- **Light first, calm, high-trust.** A finished dark theme through the same
  tokens (OS setting, or the footer switch stored as `nx-theme`). One inverse
  band per page at most (`<Section tone="band">`).
- Figtree Variable only (KLR-112). Hashes and code use the system monospace
  stack (`code`, `.code`).

Rejected directions: the dark "evidence console" (KLR-110, read as an
engineering project), a centered gradient hero with feature cards and logo
strip (generic), and a company/investor homepage (KLR-111, distracted from the
product).

## Narrative

Homepage (`/`), in order (`<section id>`): `hero` (headline "Compliance that
shows its work.", who it is for, primary CTA Book a demo, the illustrative
readiness ledger, a strip of derived figures), `proof` (the proof rule: what
counts, what never counts), `how` (one real check, MFA coverage, followed from
connector to control), `product` (a ruled index of product areas with tier
markers, and the live connectors), `honesty` (the inverse band: the site holds
its own claims to the same rule), `cta` (two paths: demo, pilot).

Removed from the public site: repository statistics and build history
(`execution.ts`), the founder note and roadmap on the homepage (moved to
`/company`), the investor form on the homepage (the contact form keeps an
"Investor conversation" option and the footer links to it).

## Pages

| Path | Purpose |
| --- | --- |
| `/` | The story above |
| `/product` | Each product area in depth with product visuals; the live check list |
| `/frameworks` | PCI DSS and SOC 2 in depth (derived counts), then the frameworks that are not live, hollow-marked |
| `/integrations` | The three live connectors and the checks each runs; planned integrations, hollow-marked |
| `/security` | How customer evidence is protected; no certificate claimed |
| `/pricing` | Early access pricing, what is included, the 30-day pilot, FAQ |
| `/company` | Why now, where NullExpert is, the roadmap (Now / Next / Later), the founder note, ways to work with us |
| `/contact` | The request form (`?kind=` preselects demo, pilot, design partner, investor, contact) |
| `/privacy`, `/terms` | Plain documents |
| 404 | Short, with ways back |

Header: Product, Frameworks, Integrations, Security, Pricing, Company; Sign in
(console) and Book a demo. Mobile (below 960px): a full-height sheet behind a
menu button. Footer: Product, Company, Legal columns, Sign in, theme switch.

## System

Tokens are in `site/src/styles/tokens.css`; shared vocabulary in
`site/src/styles/global.css`.

- Type: `.display` (home hero only), `h1` (inner page heroes), `h2` (section
  heads, often in `.sec-head.split` with a lede on the right), `h3`. `.lede`
  for intros. Body 17px. Sentence case everywhere; no uppercase micro labels,
  no slash or numbered eyebrows, no gradient text, no italic accent words.
- Color: `--ink`, `--ink-2`, `--ink-3`, `--line`, `--line-strong`, `--canvas`
  (alternate section tint), `--accent` (links, focus). Status colors are
  reserved for meaning: `--proof` (ready, passing), `--stale` (unproven, in
  development), `--fail` (gap, failing), `--road` (planned, neutral).
- Layout: `.wrap` (1240px max), `<Section tone="plain|canvas|band">`,
  `--section-y` rhythm, `--stack` between a head and its content.
- Components: `Button` (primary, secondary, quiet; `arrow`), `PageHero` (inner
  page h1, lede, actions, optional aside), `Closing` (the closing CTA),
  `TierPill` (hollow In development / Planned; Live shows nothing),
  `ProofLedger` (home hero visual), `ProofTrace` (how it works), `Logo`.
- Motion: rich but purposeful, and never required to read anything. Each
  signature moment demonstrates the product's rule: the hero ledger runs a
  one-time verification scan in which proven rows resolve to solid and
  unproven rows stay hollow, and its rows are interactive (selecting one
  updates the record pane); the how-it-works rail draws as the steps enter;
  the evidence stream on `/product` appends rows and never edits them; the
  `MarkField` canvas behind the inverse band fills rings like evidence
  arriving; the theme switch reveals the new theme in a circle from the
  button; pages cross-fade through CSS view transitions.
- Motion contract (implemented in `src/scripts/motion.ts` and the Motion
  block of `global.css`): `data-reveal` on a block fades and rises it in when
  it scrolls into view; `data-reveal-stagger` on a list reveals its children
  in sequence; `data-count` on an element holding an integer counts up to the
  server-rendered value when visible. A pending (hidden or zeroed) state is
  applied by script only to elements below the first viewport and only while
  the document is visible. Without JavaScript, with reduced motion, or in a
  hidden tab, everything renders in its final state. The old load and reveal
  animations hid hero content until they ran; that pattern is banned.

## Hard constraints

- CSP is `script-src 'self'; style-src 'self'`: no inline `<script>` (Astro
  bundles component scripts), no `style=` attributes, no `define:vars`. JSON-LD
  is the only inline script.
- Copy rules enforced by `site/test/copy.test.ts`: no em dash; none of
  continuous, self-host, on-prem, Fides, Northstar, Vanta, Drata, Secureframe,
  testimonial; no `KLR-` ids; no hardcoded control counts ("128 controls"),
  check counts ("11 checks"), or tier phrases next to a framework name ("ISO
  27001 is in development"). Counts and tiers come from `claims.ts` /
  `derived.ts`; unfinished work renders through `TierPill`.
- No customer logos, counts, testimonials, certifications, audit outcomes, or
  performance metrics. Never imply that NullExpert is certified or that the
  product proves compliance on its own. Demo runs never count as proof.
- Showcase mode (`SHOWCASE`, dev only) turns every claim Live: pages must
  render sensibly when every "not live" list is empty.
