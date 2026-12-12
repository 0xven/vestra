# Vestra session log

This is a bounded index of material work. Keep the newest 30 entries here and
archive older entries by month in `archive/YYYY-MM.md`.

## 2026-12-12: Wave 3 Open-Source MVP, 36 live connectors (73 checks), Bidirectional MCP v2 & security hardening (KLR-141)

- Executed full multi-agent open-source readiness, security, integrations, MCP
  v2, frontend UX, public site, and docs overhaul on `sync/consolidated-2026-11-28`:
  - Added Apache-2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`,
    `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, root `THIRD_PARTY_NOTICES.md`,
    1-command local `docker-compose.yml`, `./vestra` wrapper, and refreshed
    `README.md`, `RUNBOOK.md`, `docs/DEPLOY.md`, `docs/LANDING_DEPLOY.md`,
    `docs/README.md`, and `docs/architecture/README.md`. Removed tracked
    private/marketing/research/archive/output/Varve files, scrubbed personal/
    employer placeholders, hardened `.gitignore`/`.dockerignore`/`Dockerfile`/
    `deploy/compose.yaml`/`deploy/Caddyfile`, and pinned `psycopg[binary]==3.3.5`.
  - Built modular self-contained connector plugin architecture (`src/integrations/`)
    scaling to **36 live connectors** and **73 registered checks** (33 PCI DSS
    v4.0.1 controls, 14 SOC 2 criteria) with `ProviderInventoryCache` wired into
    `src/runner.py` and zero new Python deps.
  - Shipped **Bidirectional MCP (`2025-03-26`) v2**: Inbound server upgraded to
    15 annotated tools (11 `read_only`, 4 `compliance_ops`), 6 resources, 4
    resource templates, 4 prompts, JSON-RPC batching, loop guard + `ContextVar`
    hop propagation, and 6 client templates; added outbound federated `mcp`
    connector (`mcp_server_governance`, `mcp_tool_evidence_check`) with
    fail-closed read-only tool guard.
  - Shipped security & platform fixes: BSD/hex IPv4 SSRF guard, multi-header
    trusted-proxy rate limiting + `/api/v1/mcp` & webhook throttling, migration
    `0059_security_rls_hardening.sql`, per-org SSO (`org_id`/`allowed_domains`/
    `require_verified_email`), async password-reset dispatch, savepoint-retry
    user-ID allocator, KLR-103 `purge_samples` fix, scoped reviewer file
    downloads, per-org RLS `run-worker`/`run_due_schedules`/Slack alerts,
    live `/api/integrations` Zod fix, production Custom Test Definitions on
    `/monitoring`, 36-connector Integrations/Admin/MCP Studio UX, and full
    `site/` truth sync.
- Verified: full `ASTRO_TELEMETRY_DISABLED=1 ./vestra verify` **100% GREEN**
  (exit 0, 6m40s): dev migrations through `0059_security_rls_hardening.sql`
  OK; full backend Postgres/RLS suite **2,044/2,044 PASSED** (0 failures, 0
  errors, 0 skipped); frontend typecheck + **409/409** tests + build + **4/4**
  bundle budgets OK; `site/` **760/760** unit + **47/47** dist + **0/455**
  broken links OK; `security-reviewer` **CLEAN**; `scripts/check_ai_context.sh`
  PASS. Committed on `sync/consolidated-2026-11-28` and cut clean single-commit
  local orphan branch `open-source-v1` (not pushed; `/REA/` excluded locally).

## 2026-12-07: Wave 2 Vestra backend, catalog & site truth gate (W2-B-GATE)

- Wired all 9 Wave 2 backend streams into shared registries and HTTP dispatch:
  8 live connectors (`entra`, `github`, `cloudflare`, `aws`, `okta`, `gws`,
  `jira`, `slack`) and 24 live check modules across `src/integrations/registry.py`,
  `src/integrations/sdk.py`, `src/runner.py`, `src/tests_engine/registry.py`,
  `src/tests_engine/entities.py`, `catalogs/pci_dss.json`, and `catalogs/soc2.json`.
- Registered `common_controls`, `integration_ops`, `mcp_server`, and `openapi`
  in `src/api/features/__init__.py` (338 routes in `tests/golden/route_access.json`),
  forwarded `headers`/`raw_body` and public token/HMAC routes in
  `src/dashboard/app.py`, fixed `common_controls.py` route-module permission
  agreement, updated Vestra brand outputs in `audit_package.py`/`calendar.py`/
  `mail.py`, and updated `site/` truth files (`claims.ts`, `site.ts`,
  `company.ts`, `showcase.ts`, and tests).
- Verified: backend gate + truth + public trust suites 111/111 OK, Wave 2 +
  connector + catalog suites 500/500 OK, full backend 1,814-test sweep green
  (2 pre-existing skips), `site/` 331/331 unit + build + 47/47 dist tests OK,
  and `scripts/check_ai_context.sh` passed.

## 2026-12-07: Ground-up Vestra public site & Console Welcome redesign (KLR-140)

- Executed 24 agents across 2 workflows (12-agent executive/market/technical/visual
  research + 12-agent ground-up Astro/CSS/TS/test rebuild + Playwright QA).
  Discarded the legacy `Varve` burgundy/parchment site and built a flagship
  **Vestra** (`vestra.example`) Obsidian Precision + Architectural Daylight
  public site (`tokens.css`/`base.css`/`components.css`/`sections.css`, zero
  inline `<style>`/`style=`/scripts, bundled Figtree Variable + IBM Plex Mono,
  7 interactive homepage sections: 4-tab Hero Console, 8-Connector Explorer,
  4-Pillar Bento, MCP `2025-03-26` Developer Showcase, Proof-Gated Architecture,
  India Privacy Ops, Split Demo Close), upgraded `ConsoleWelcomePage.tsx`, and
  deleted all legacy Varve skies/dither/fonts.
- Verified: `site/` 759/759 unit/contrast/copy/truth tests, `astro check` +
  build, 47/47 dist tests, 434/434 links, 20/20 Playwright viewports (320px to
  1920px dark+light) + 13/13 interactive checks; `frontend/` 400/400 tests +
  build + 4/4 bundle budgets OK.

## 2026-12-07: Wave 2 Vestra rebrand, 8 connectors (24 checks), Common Controls, Webhooks & MCP Server (KLR-139)

- Executed 28 Wave 2 agents (6 architecture design, 12 backend/integrations/MCP,
  10 frontend/Vestra/QA). Rebranded all user-facing product surfaces to
  **Vestra** (`src/brand.py`, `frontend/src/lib/brand.ts`); expanded to 8 live
  connectors (`entra`, `github`, `cloudflare`, `aws`, `okta`, `gws`, `jira`,
  `slack`) and 24 live checks synced across `catalogs/*.json`, `AGENTS.md`, and
  `site/src/data/claims.ts`; added zero-dep SigV4 + `S3FileStore`, OpenAPI 3.1,
  Cross-Framework Common Controls (`0056`), Sync Schedules + HMAC Webhooks +
  Jira/Slack Ops (`0057`), and MCP `2025-03-26` Server (HTTP + stdio) + MCP
  Studio (`/integrations/mcp`, `0058`).
- Verified: backend 223/223 security/RLS/catalog + 293/293 Wave 2/regression +
  199/199 final audit OK; frontend typecheck, 400/400 Vitest tests, build, and
  all 4 bundle budgets OK; `site/` 331/331 truth/copy tests OK; zero `"NullExpert"`
  in product JSX.

## 2026-12-07: Wave 1 Vanta/Drata MVP re-architecture (KLR-138)

- Executed a 16-agent codebase audit workflow, a 10-agent Wave 1 backend
  re-architecture workflow, and an 8-agent Wave 1 frontend/UX workflow (37
  total agents). Shipped bounded Postgres connection pooling (`pool.py`),
  `sessions` `FOR UPDATE` RLS fix & indexes (`0051`), N+1 SQL batching,
  `SKIP LOCKED` jobs & Unified Continuous Tests Engine with entity snoozes
  (`0052`), Connector SDK with live `test_connection`/`sync` (`0053`), scoped
  auditor download ACL fix + Audit Evidence Package ZIP export + PBC seeding,
  Buyer Trust Center clickwrap NDA + access requests + expiring share tokens
  (`0054`), derived 6-step Onboarding + persisted `policy_profile` (`0055`),
  and full console UI + test fakes.
- Verified: 178/178 backend security/RLS/golden tests (2 pre-existing skips),
  221/221 Wave 1 & core backend regression tests, frontend typecheck + 392/392
  Vitest tests + build + bundle budget, and 331/331 `site/` truth tests.

## 2026-12-07: Varve rename reverted in the console (KLR-137)

- Reverted `02c8fba` on `sync/consolidated-2026-11-28` (Personal and Work):
  NullExpert console, old login and landing, dark theme; Codex's Varve site
  kept. Local `config/config.yaml` back to the pre-rename DSNs (Varve copies
  kept as `.bak-varve-2026-12-07`). Expired `fakePeople.ts` date moved to 2099.
- Verified: frontend typecheck, 383 tests. Backend not rerun (tree equals
  `fe2ea6f` plus the fixture date).

## 2026-11-28: All repo copies consolidated in the Work clone

- Compared 0xven, venkatesh-tcp, the Work and Personal clones and the
  2026-11-23 backup with seven audit agents and a verification workflow.
  0xven `feat/india-pack` (`b808699`) is newest and contains everything else.
  Work continues on `sync/consolidated-2026-11-28`; the Personal clone is
  remote `personal-local`; REA research and the backup were copied into
  gitignored `REA/`. Frontend, site and backend (1,587 tests) suites passed.
  Nothing pushed.

## 2026-11-26: Frontend bundle budget

- Fixed CI's over-budget `appApi` chunk by setting its gzip ceiling to 98 KiB
  for the regulator clocks feature (88.59 KiB measured, about 10% headroom).
  Frontend typecheck, 383 tests, production build, bundle budget and AI context
  check passed.

## 2026-11-24: Homepage layout regression coverage

- Fixed hero overlap and header wrapping, restored Figtree and added a repeatable Playwright check. Ten widths passed in both themes.

## 2026-11-24: Public homepage positioning and redesign

- Applied the saved competitor and India-first research to a new homepage. Replaced connector inventory and technical sample with an original sculptural hero, buyer workflows and an illustrative privacy request.

## 2026-11-24: Privacy console layout

- Added navigation between privacy operations, desktop tool panels, mobile inbox records and synthetic preview examples. Verified desktop and mobile workflows, frontend suite and bundle budgets.

## 2026-11-24: Privacy operations console

- Continued the India pack branch from Claude’s personal checkout. Built permission-gated rights requests, notice versions, consent history and response-window settings, with synthetic preview support and workflow tests. Confirmed the existing regulatory profile editor. A live API and PostgreSQL browser run exercised fulfillment, notice publication and consent withdrawal. Fixed a dated Entra test fixture discovered during verification.

## 2026-11-24: India pack handoff doc for Codex

- Wrote `docs/architecture/india-pack.md`: truth boundary, what is done, next
  work in order (DPDP UI first, then the profile editor), full clocks and DPDP
  API shapes, seeded rules, how to run. Self-contained, so `REA/` is not needed.
- Docs only; no code changed.

## 2026-11-23: Work and Codex lines synced to 0xven; India pack first slice (KLR-133)

- Agent: Claude Code (Opus 5.5 lead, five Sonnet sub-agents).
- Sync: `sync/work-2026-11-23` = Work master + `-s ours` merge of rewritten
  0xven master + Codex `codex/site-and-rea-handoff` (REA untracked on this
  line, per the maintainer). PR 0xven/TCP_Compliance#2.
- India pack on `feat/india-pack`, draft PR #3: regulator clocks (0045, API,
  panel, board), DPDP notices, consent ledger, rights inbox (0050, backend).
  Renumbered from 0046 and KLR-126 after Codex took those. Legal and market
  research in git-ignored `REA/research/`; seed corrected from it.
- Verified: frontend 379 tests; 336 of 339 targeted backend tests (3 scratch-DSN
  failures that also fail on the base). Full `verify` not run.

## 2026-11-23: Git checkpoint for cross-agent handoff

- Collected the site redesign, REA research, design exports and AI context on local branch `codex/site-and-rea-handoff`, based on `338c9ae`.

## 2026-11-23: Startup research and India pack spec (REA/)

- Copied the competitor teardown and specs into `REA/`. Added `REA/market/competitive-positioning.md` (competitor homepage claims, Indian rules, INR pricing ideas, India-then-US plan) and `REA/specs/india-extension.md` with `schema_india.sql` (regulator clocks, DPDP consent ledger, residency and log-retention proof). Research only, legal dates unverified. No product code changed.

## 2026-11-23: Product homepage and responsive pricing layout

- Removed instrument catalogs from the landing and product pages. Listed supported connectors and linked the illustrated evidence record to its walkthrough. Fixed theme inheritance and checked pricing contrast in both themes.

## 2026-11-23: Public editorial identity

- Replaced the public mark, fonts and theme, generated matching icons and social previews, and verified the running homepage. See KLR-131.

## 2026-11-23: Console landing, evidence investigation and scoped audit review

- Built and ran the public site, signed-out console and dashboard previews. Connected the public demo walkthrough to its failed TLS record. Added opt-in collection, investigation notes, response windows, audit samples and assigned reviewer decisions.
- Checked real sample-account sign-in and mobile navigation. Isolated Postgres tests, console and site suites, and build verification are summarized in LAST_SESSION.md.

## 2026-11-23: Competitor workflow research

- Compared Vanta, Drata and Secureframe from public primary sources. Recorded buyer, operator and auditor workflows in docs/design/research/2026-11-23-vanta-drata-secureframe.md.

## 2026-11-23: Public site redesign resumed

- Codex committed the conditions-report homepage, reading index, demo dialog, site mark, preferences and shared page styling on site/varve-redesign (464a048).
- REA recovered the legacy theme key from the pre-change built script. Site tests, build, link checker and mobile browser smoke passed. No production actions.

## 2026-11-22: Varve site rebuild, plan Tasks 0 to 4

- Agent: Claude Code (Opus lead; Sonnet and Haiku sub-agents, subagent-driven development). Paused near 90% of the 5-hour usage window; the user's stop line is 97%.
- The user approved the design doc `docs/design/specs/2026-11-22-varve-site-and-rename-design.md` and two plans. The site plan Tasks 0 to 4 are done and reviewed on `site/varve-redesign` (`a626fba` to `57ed6af`): fonts and tokens, global styles, panels, scenes, dithered horizon, Varve brand constants with banned-word tests, and 36 generated dithered skies.
- Site unit tests pass (349); astro check has 0 errors. Dist and home page suites are expected to fail until Tasks 7 to 10 rebuild the pages.
- Nothing pushed, no PR, no deploy. No decisions recorded yet; the rename plan's Task 7 writes them. Resume at site Task 5 using the git-ignored ledger `.superpowers/sdd/2026-11-22-varve-site/progress.md`.

## 2026-11-22: Public site restarted in brainstorming

- Agent: Claude Code (Opus lead; Sonnet and Opus workflow sub-agents). The user rejected the working-tree "shows its work" site and both Codex homepage concepts as generic compliance-startup design. The console is unchanged.
- Saved research in `docs/design/research/`: a survey of 15 compliance sites, a study of 10 Awwwards business sites with a vanta.com teardown, and a six-name shortlist (Varve recommended; first-pass screen, not trademark clearance).
- Working direction: dithered and halftone sky backgrounds, the Almanac type pairing (Newsreader, Hanken Grotesk, IBM Plex Mono; OFL via Fontsource), and direction A "Conditions Report" (not yet confirmed). Rename is pending a name choice.
- Nothing built, and no decisions recorded until a design doc is approved.

## 2026-11-21: Two public homepage concepts for review

- Produced a five-page research and wireframe review in `output/pdf/`. Compared six public references and verified the Entra MFA demo fixture in memory. Concept selection is pending.

## 2026-11-21: Homepage design brief

- Drafted a repository-grounded prompt for startup research and homepage concept review.

## 2026-11-21: Short buyer homepage

- Codex condensed the homepage after reviewing Awwwards and startup references. Detail links replace the repeated evidence explanations and feature listings (KLR-128).

## 2026-11-21: Public site design revision

- Codex revised the homepage, inner page introductions, and shared visual styles. Added a visible local showcase label.

## 2026-11-21: Public site redesign, "Shows its work" (KLR-126)

- Agent: Claude Code (Opus 5.5 lead; Sonnet and Haiku sub-agents). Working tree
  only: not committed, not deployed.
- `site/` rebuilt on a new system (solid mark = checked, hollow = not; light-first
  tokens plus a dark theme; ruled editorial layout; Figtree only): 11 pages
  including the new `/company`, an interactive hero ledger, scroll motion in
  `motion.ts`, redirects `/about` and `/roadmap` to `/company`.
- Homepage lost the investor form, roadmap, founder note, and repository
  statistics; `execution.ts` and its test were deleted. Truth audit corrected
  copy (Cloudflare is DNS only, runs are manual, 48 h staleness, console labels).
- Tests updated: dist, contrast, home, company. Spec:
  `docs/design/specs/2026-11-21-public-site-redesign.md`.

## 2026-11-21: Fewer CI minutes and a root control script (KLR-124, KLR-125)

- Agent: Claude Code (Opus 5.5) on local branch `ci/fewer-minutes` from
  `4335a6a`; merged PR #17 first (dev environment, KLR-123).
- Measured: 40 runs, 130 jobs, about 464 billed Actions minutes in two days.
- `ci.yml`: checks on pull requests only, master runs `docker` only, backend
  2 shards (82 test files, 41 each, none twice); `context.yml` and `site.yml`
  pull requests only. Committed locally; not pushed, per the maintainer.
- Root `./nullexpert` control script (KLR-125), 13 stub tests; tried for real
  (start with database, status, stop with databases). Restored
  `docs/ai/archive/2026-09.md`, emptied by a truncating write in PR #17.
- Local `verify` on master `4335a6a`: all steps passed, 1,492 backend tests.

## 2026-11-21: Dev environment repaired (KLR-123)

- Agent: Claude Code (Opus 5.5 lead, Sonnet implementer, review workflow with
  Opus verifiers) on branch `dev/venv-and-dev-postgres` from `bed3665`.
- Also merged PR #16 (server script `.env` preflight) and pushed `619de06`
  (CURRENT_STATE: no Dependabot, KLR-115).
- `start` failed: system python3 became Homebrew 3.15 without psycopg; the dev
  container was gone (no volume) and another project held 5432. Created `.venv`
  (3.12) and a Postgres 16 dev container on 127.0.0.1:7777 with a named volume;
  local config repointed, migrated, demo seeded, stack verified, then stopped.
- Scripts: `.venv` preferred, `install` builds or repairs it, `dev_postgres.sh`
  idempotent and never removes containers; defaults and example on 7777. Review:
  4 confirmed findings fixed. Usage stop at 99% paused the session once.
