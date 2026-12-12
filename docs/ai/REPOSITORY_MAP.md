# Vestra repository map

## Repository status

Local Git repository with clean open-source packaging (Apache-2.0, KLR-141).
Verify remote, branch, and commit state with `git` before citing it; publish
open-source releases from a fresh clean public repository rather than pushing
historical private branches.

## Root files

| Path | Purpose |
| --- | --- |
| `AGENTS.md` | Canonical cross-agent project instructions |
| `CLAUDE.md` | Claude Code loader for the shared instructions |
| `LICENSE` | Apache License, Version 2.0 (KLR-141) |
| `SECURITY.md` | Private vulnerability disclosure policy and security architecture summary |
| `CONTRIBUTING.md` | Contributor setup, connector plugin guide, and PR checklist |
| `CODE_OF_CONDUCT.md` | Contributor Covenant v2.1 |
| `CHANGELOG.md` | Release history |
| `THIRD_PARTY_NOTICES.md` | Python (`psycopg` LGPL-3.0-only), font (OFL-1.1), JS/CSS, and PCI/AICPA notices |
| `README.md` | Public landing page: 36 connectors / 73 checks, MCP quickstart, dual quickstart, security model |
| `RUNBOOK.md` | Local operations, validation, worker/MCP CLI, env vars, and operating boundaries |
| `catalogs/` | Source of truth for every framework the product models: `index.json`, `pci_dss.json` (PCI DSS v4.0.1, 128 controls, 33 automated), `soc2.json` (61 Trust Services Criteria, 14 automated) |
| `config/config.example.yaml` | Configuration template (including optional S3/R2 and SSO blocks) |
| `pyproject.toml` | Python package metadata (`vestra-compliance`, Apache-2.0, `psycopg[binary]==3.3.5`) and CLI scripts (`vestra`, `vestra-run`, `vestra-mcp`, plus backwards-compatible `nullexpert` aliases) |
| `vestra` / `nullexpert` (root) | Control script (`./vestra` delegates to `./nullexpert`): local stack, dev/test DBs, production `server` wrapper, `config` (KLR-125, KLR-141) |
| `docker-compose.yml` | One-command local evaluation stack on `http://127.0.0.1:8080` (non-production, KLR-141) |
| `scripts/nullexpert.sh` | Single lifecycle script: start (api, web, graceful site preview), stop, restart, pause, resume, status, logs, install (`.venv`, frontend, site), build, seed, demo, verify (incl. site), doctor |
| `scripts/check_ai_context.sh` | Shared context structure check |
| `Dockerfile` | Production image: Node 24 SPA build stage, Python 3.13 runtime (`psycopg[binary]==3.3.5`) as non-root UID 10001 with Vestra OCI labels |
| `deploy/` | Production Docker Compose stack: `compose.yaml` (resource limits, hardening, S3/R2 + `NULLEXPERT_TRUSTED_PROXIES`), `Caddyfile` (`X-Real-IP` forwarding), `.env.example`, `entrypoint.sh`, `scheduler.sh`, `backup.sh`, `restore.sh`, `smoke-test.sh`, `nullexpert-server.sh`, `config/` |
| `.github/` | `ci.yml`, `context.yml`, `site.yml` (push + PR + dispatch), PR template, and issue templates (`config.yml`, `bug_report.md`, `feature_request.md`, `connector_request.md`) |
| `docs/README.md` | Index of all documentation |
| `docs/DEPLOY.md` | Production deployment guide (Docker bundle, backups, restore, upgrades, limits, GHCR pull) |
| `docs/LANDING_DEPLOY.md` | Public site deploy, secrets, rollback, and form endpoint |
| `docs/architecture/` | Architecture package (`00` to `06`), `india-pack.md`, and `adr/` |
| `docs/design/` | Feature specs (`specs/`) and implementation plans (`plans/`) |
| `.run/` | Generated PID files and service logs, ignored by Git |

## Backend

| Path | Purpose |
| --- | --- |
| `src/dashboard/app.py` | HTTP API, SPA serving, deep-link fallback, API boundaries |
| `src/runner.py` | Check registry, execution lifecycle, demo client |
| `src/catalog.py` | Catalog validation and honest state aggregation |
| `src/config.py` | Configuration loading; `NULLEXPERT_*` environment overrides and `ConfigError` (KLR-094) |
| `src/production.py` | Production startup validation: https public URL, explicit non-default database URLs, non-bypassing runtime role, encryption key length (KLR-094) |
| `src/checks/base.py` | Check result contract and time helpers |
| `src/checks/entra_mfa_coverage.py` | Registered check for control 8.4.2 |
| `src/checks/entra_conditional_access.py` | Registered check for control 8.4.3 |
| `src/checks/entra_privileged_roles.py` | Registered check for control 7.2.4 |
| `src/checks/entra_stale_accounts.py` | Registered check for control 8.2.6 |
| `src/checks/github_branch_protection.py` | Registered check for control 6.2.1 |
| `src/checks/cloudflare_tls_minimum.py` | Registered check for control 4.2.1 |
| `src/checks/github_org_two_factor.py` | Registered check for SOC 2 CC6.1 (organization two-factor requirement) |
| `src/checks/github_dependabot_alerts.py` | Registered check for SOC 2 CC7.1 (Dependabot alerts enabled) |
| `src/checks/cloudflare_waf_managed_rules.py` | Registered check for PCI 6.4.2 and SOC 2 CC6.6 (managed WAF ruleset deployed) |
| `src/checks/cloudflare_always_use_https.py` | Registered check for PCI 4.2.1 and SOC 2 CC6.7 (Always Use HTTPS) |
| `src/checks/intune_device_compliance.py` | Registered check for SOC 2 CC6.8 (Intune managed devices compliant) |
| `src/checks/support.py` | Shared helpers for the SOC 2 vendor checks: visible `check_failed` results and scope text |
| `src/appstore/permissions.py` | Permission catalog, labels, built-in role sets, `resolve()` (KLR-080) |
| `src/appstore/readiness_history.py` | Daily readiness snapshots (record after check runs, CLI `snapshot-readiness`), `GET /api/v1/readiness-history` |
| `src/appstore/spreadsheet.py` | `spreadsheet_safe` for every CSV export |
| `src/appstore/roles.py` | Custom roles CRUD, `require_assignable`/`require_manageable` (no escalation) |
| `src/appstore/store.py` | App database connection, migrations, audited write path |
| `src/appstore/policies.py` | Policy lifecycle state machine |
| `src/appstore/auth.py` | Password hashing, sessions, generic OIDC SSO, SSO role mapping, emailed password reset |
| `src/appstore/controls.py` | Controls and derived framework readiness |
| `src/appstore/documents.py` | Evidence documents, expiry, renewal |
| `src/appstore/document_files.py` | Files attached to documents: upload, download, removal |
| `src/appstore/file_store.py` | Content-addressed `LocalFileStore` and zero-dep SigV4 `S3FileStore` (`put`/`open`/`presigned_get`) |
| `src/appstore/uploads.py` | Shared upload checks: type allowlist, byte signatures, size, checksum read |
| `src/appstore/vendor_files.py` | Vendor documents with validity dates and assurance status |
| `src/appstore/audits.py` | Audits, information requests, historical sampling, scoped review and prepared manifests |
| `src/appstore/people.py` | Personnel lifecycle and security tasks |
| `src/appstore/people_import.py` | Personnel CSV import: preview and all-or-nothing commit |
| `src/appstore/notifications.py` | Bell items derived on read, `send_digests` email |
| `src/appstore/calendar.py` | Compliance calendar events and the `.ics` export, derived on read |
| `src/appstore/mail.py` | Shared SMTP `send_mail` (password reset, digests) |
| `src/appstore/access.py` | Access requests and scoped grants |
| `src/appstore/vulnerabilities.py` | Vulnerability register, SLA derived from severity |
| `src/appstore/vendors.py` | Third party register and assessment lifecycle |
| `src/appstore/risks.py` | Risk register, derived scores, treatment approval |
| `src/appstore/answers.py` | Answer library, sources, and library matching |
| `src/appstore/questionnaires.py` | Questionnaires, per-answer approval, promotion |
| `src/appstore/trust_center.py` | Trust Center selection, publication, public projection |
| `src/appstore/ai_systems.py` | AI inventory and its review lifecycle (KLR-077) |
| `src/appstore/roadmap.py` | Roadmap milestones, derived progress and schedule, dependencies |
| `src/appstore/assets.py` | Asset inventory, derived attention, scope decisions |
| `src/appstore/bookmarks.py` | Per-person saved integrations |
| `src/appstore/custom_tests.py` | Custom test definitions, never executed |
| `src/appstore/reports.py` | Report definitions, CSV/JSON builders over live records, kept runs |
| `src/appstore/privacy.py` | Privacy processing activities and activation gates |
| `src/appstore/seed_program.py` | Samples for the program records above |
| `src/appstore/soc2_program.py` | SOC 2 program: scope, report type, derived readiness per category, control matrix export |
| `src/appstore/system_description.py` | DC 200 system description sections, CUECs, subservice organizations, significant changes, Markdown export |
| `src/appstore/incidents.py` | Incident lifecycle, post-incident review, and approval gates |
| `src/appstore/continuity.py` | Continuity and recovery exercises with RTO and RPO targets |
| `src/appstore/access_reviews.py` | User access review campaigns, decisions, and completion gates |
| `src/appstore/monitors.py` | Control monitors: rules declared in code (`MONITORS`), evaluated on read over the org's own records |
| `src/appstore/seed_soc2.py` | Composes the SOC 2 feature seeds |
| `src/appstore/seed_soc2_program.py` | SOC 2 program samples |
| `src/appstore/seed_system_description.py` | System description samples |
| `src/appstore/seed_incidents.py` | Incident samples |
| `src/appstore/regulatory_clocks.py` | India pack regulator clocks: rules, org regulatory profile, incident facts, filings, clocks derived on read (KLR-133) |
| `src/appstore/dpdp.py` | DPDP notices and frozen versions, HMAC-keyed consent ledger, rights-request inbox (KLR-133) |
| `src/appstore/seed_continuity.py` | Continuity exercise samples |
| `src/appstore/seed_access_reviews.py` | Access review samples |
| `src/api/features/` | Per-feature route modules (`ROUTE_PERMISSIONS`, optional `PUBLIC_ROUTES`/`AUTHENTICATED_ROUTES`, `register(router)`): `soc2_program.py`, `system_description.py`, `incidents.py`, `continuity.py`, `access_reviews.py`, `monitors.py`, `regulatory_clocks.py`, `dpdp.py`, `tests_engine.py`, `connectors_v2.py`, `audit_package.py`, `trust_access.py`, `onboarding.py`, `common_controls.py`, `integration_ops.py`, `mcp_server.py`, `openapi.py`; `src/api/routes.py` imports them |
| `src/brand.py` | Centralized **Vestra** product display name, slug, tagline, ICAL PRODID, and MCP server identity (KLR-139) |
| `src/integrations/sigv4.py` | Zero-dependency stdlib AWS Signature Version 4 signer and S3/R2 presigned GET URL generator (KLR-139) |
| `src/integrations/outbound.py` | Outbound Slack compliance drift alerts and Jira Cloud remediation ticket dispatcher (KLR-139) |
| `src/integrations/providers/` | 35 flat self-contained provider plugin modules (plus Entra/Intune via `src/checks/graph.py` = 36 live connectors total, including outbound federated `mcp.py`) with `SPEC`, `SETUP_SCHEMA`, `build_client`, `DemoClient`, and `probe_connection` (KLR-139, KLR-141) |
| `src/mcp_server/` | Model Context Protocol (`2025-03-26`) JSON-RPC 2.0 server v2 (`protocol.py` with batching + loop guard, `tools.py` with 15 annotated tools / 6 static resources / 4 resource templates / 4 prompts, `stdio.py` local CLI transport, KLR-139, KLR-141) |
| `src/appstore/mcp_tokens.py` | Scoped per-org `vst_mcp_...` token issuance, SHA-256 verification, and revocation under RLS (KLR-139) |
| `src/appstore/common_controls.py` | Cross-framework Common Controls ("Test Once, Satisfy Many") and default PCI/SOC 2 seeder (KLR-139) |
| `src/appstore/integration_ops.py` | Per-connector sync schedules, HMAC-SHA256 webhook ingestion, deliveries, and remediation tickets (KLR-139) |
| `src/api/openapi.py` | Live OpenAPI 3.1.0 schema introspector served at `GET /api/v1/openapi.json` (KLR-139) |
| `src/appstore/pool.py` | Zero-dependency bounded Postgres `ConnectionPool` with `DISCARD ALL` reset and `SET LOCAL` RLS safety (KLR-138) |
| `src/api/middleware.py` | Thread-safe token-bucket rate limiter and `X-Request-ID` generator (KLR-138) |
| `src/jobs/` | Postgres `SKIP LOCKED` `background_jobs` queue and per-org RLS worker (`queue.py`, `worker.py`, `run-worker`, `run_due_schedules`, `reclaim_stale_jobs`, KLR-138, KLR-141) |
| `src/tests_engine/` | Unified Continuous Tests Engine merging all 73 registered vendor checks + 19 internal monitors, canonical `evidence["entities"]` extraction, remediation steps, and time-boxed snoozes (`registry.py`, `entities.py`, KLR-138, KLR-141) |
| `src/integrations/sdk.py` | Schema-driven connector setup definitions and read-only `test_provider_connection` probe (`cache.py` adds run-scoped `ProviderInventoryCache`, KLR-138) |
| `src/appstore/audit_package.py` | Deterministic Audit Evidence Package ZIP exporter (`MANIFEST.json`, `SHA256SUMS.txt`, verified files, non-demo snapshots) and PBC request seeder (KLR-138) |
| `src/appstore/trust_access.py` | Buyer Trust Center clickwrap NDA, access request queue, and SHA-256-hashed expiring share tokens (KLR-138) |
| `src/appstore/onboarding.py` | Derived 6-step workspace onboarding checklist excluding demo/sample data (KLR-138) |
| `src/appstore/admin.py` | Administration: user management, organization profile, read-only SSO visibility |
| `src/appstore/seed_risk.py` | Risk operations samples |
| `src/appstore/seed_trust.py` | Answer, questionnaire, and Trust Center samples |
| `src/appstore/seed_people.py` | Personnel, task, and access samples |
| `src/appstore/seed_compliance.py` | Compliance core samples from the catalog; sync-created rows carry `origin='catalog'`, the ISO 27001 placeholder is sample-seed only (KLR-103) |
| `src/appstore/seed.py` | Sample records tagged origin='sample' |
| `src/appstore/errors.py` | Domain errors mapped to HTTP statuses |
| `src/appstore/cli.py` | migrate, seed, sync-catalog, purge, status, passwd, create-admin, create-org, bootstrap, provision-app-role, run-daily, run-worker, mcp-stdio (`--org <id>` required on org-scoped commands) |
| `src/appstore/migrations/` | Versioned Postgres SQL, applied in filename order, `0000` to `0059` (`0041` and `0043` unused; `0051` to `0055` Wave 1 `KLR-138`; `0056` Common Controls, `0057` Integration Ops & Webhooks, `0058` MCP Tokens `KLR-139`; `0059` security RLS hardening `KLR-141`; `0045` regulator clocks and `0050` DPDP operations `KLR-133`) |
| `frontend/src/pages/PublicTrustPage.tsx` | Public `/trust/:slug` page, no sign-in; shares `components/TrustPublicContent.tsx` with the console preview |
| `frontend/src/pages/admin/AdminRolesPage.tsx` | `/admin/roles`: role list, permission grid, duplicate |
| `frontend/src/test/fakeRoles.ts` | Roles fake and session role registry; fixtures `permissionCatalog.json`, `rolePermissions.json` |
| `frontend/src/lib/permissions.ts` | `usePermissions`, `canVisit`, path to permission map (cosmetic gating) |
| `src/api/route_permissions.py` | Route to permission table; PUBLIC and AUTHENTICATED sets (KLR-080) |
| `src/api/router.py` | Path-pattern router; `permission=`/`public=` per route, `strict` mode |
| `src/api/routes.py` | The `/api/v1` route table |
| `src/integrations/base.py` | Provider contract and bounded error types |
| `src/integrations/http.py` | HTTPS-only read-only JSON transport with redaction |
| `src/integrations/auth.py` | Bearer, API-key-header, and OAuth2 client-credentials auth |
| `src/integrations/registry.py` | Provider registry and check-to-provider mapping |
| `src/integrations/providers/github.py` | GitHub client and demo client |
| `src/integrations/providers/cloudflare.py` | Cloudflare client and demo client |
| `src/checks/graph.py` | Read-only Microsoft Graph client |
| `src/appstore/evidence.py` | Org-scoped evidence store (runs, results) in Postgres, RLS-enforced; replaced the deleted `src/storage/` subsystem |
| `src/dashboard/static/` | One page served when `frontend/dist` has no build |

## Public site

| Path | Purpose |
| --- | --- |
| `site/` | Standalone Astro public site with 11 pages, shared sky artwork and theme preferences. It builds separately from the console. |
| `site/src/data/claims.ts` | Every framework, check, integration, and feature with its tier (ids `live` / `in_build` / `roadmap`, labeled Live, In development, Planned); the single source for public claims |
| `site/src/data/derived.ts` | Values derived from claims and catalogs |
| `site/src/data/company.ts` | Copy for `/company`: thesis, product tracks (tier derived from claim ids), Now / Next / Later horizons, founder note, product security facts |
| `site/src/data/showcase.ts` | Dev-only showcase catalog: fictional planned checks per provider and their integrations (hundreds; it must never contradict `claims.ts`); merged in only when `SHOWCASE` is on (KLR-112) |
| `site/src/data/site.ts` | Site-wide settings and business copy (confirmed by the founder 2026-10-08); `PENDING_LEGAL_REVIEW` lists the terms text that still needs a legal read |
| `site/src/pages/` | Astro routes, 11 pages (KLR-126): `/`, `/product`, `/frameworks`, `/integrations`, `/security`, `/pricing`, `/company`, `/contact`, `/privacy`, `/terms`, 404; removed pages 301 (`/about` to `/company`, `/roadmap` to `/company#roadmap`, plus earlier ones) |
| `site/src/components/` | Public shell, navigation, home bulletin, readings index, panels, dialogs and supporting page components |
| `site/src/layouts/Base.astro`, `site/src/styles/` | Base layout; `tokens.css` design tokens and `global.css` |
| `site/src/scripts/` | Browser scripts: `motion.ts` (reveal, stagger, count-up, theme-switch view transition; nothing hidden without JS, under reduced motion, or in a hidden tab), request form (`requestForm.ts`, `requestClient.ts`), header menu |
| `site/server/core/` | Portable form logic: `requestHandler.ts` (`/api/request`), `validation.ts`, `emailText.ts`. Web-standard, no host APIs |
| `site/server/adapters/cloudflare.ts` | Cloudflare Worker entry that wires Resend and the rate limiter into the core handler. Another host needs only a new adapter |
| `site/config/headers.ts`, `site/scripts/gen-headers.ts` | Security headers and CSP; the build writes `dist/_headers` |
| `site/scripts/` | `gen-headers.ts`, `check-links.ts`, `gen-og.ts` |
| `site/test/` | Vitest: truth tests against `catalogs/` and `CHECK_REGISTRY`, copy rules, request handler and validation, `dist.test.ts` for built output |
| `site/public/` | Static files: `_redirects` (301s for removed pages), robots, OG images, font licenses |
| `.github/workflows/site.yml` | CI for `site/`: tests, build, dist tests, links. Runs on changes under `site/`, `catalogs/`, `src/runner.py` |
| `frontend/` | Console only. Public-site code (landing page, `src/site/`, landing Worker, landing build) was removed in 99d36c3 and no longer lives here |

## Frontend

| Path | Purpose |
| --- | --- |
| `frontend/src/main.tsx` | React root, router, query provider, font imports |
| `frontend/src/App.tsx` | Route table and lazy page loading |
| `frontend/src/components/AppShell.tsx` | Navigation, top bar, command palette |
| `frontend/src/components/ui.tsx` | Shared controls, dialogs, drawers, tabs, `Panel` disclosure, status UI |
| `frontend/src/styles.css` | Design tokens, base layouts, responsive rules |
| `frontend/src/styles/foundation.css` | KLR-078 design layer: shell and every shared primitive |
| `frontend/src/styles/pages/*.css` | KLR-078 page-group styles (home, compliance, trust-risk, program, workspace) |
| `frontend/src/routes.ts` | Lazy page registry with preload (hover, focus, idle) for instant navigation |
| `frontend/src/lib/complianceApi.ts` | Validated frontend API contract |
| `frontend/src/lib/motion.ts` | Shared Motion variants (KLR-051) |
| `frontend/src/data.ts` | Static demo product records |
| `frontend/src/types.ts` | Frontend data contracts |
| `frontend/src/pages/` | Product route implementations |
| `frontend/src/pages/admin/AdminUsersPage.tsx` | User creation, role/active changes, password setting |
| `frontend/src/pages/admin/AdminSsoPage.tsx` | Read-only SSO provider visibility |
| `frontend/src/pages/admin/AdminOrgPage.tsx` | Organization profile |
| `frontend/src/pages/admin/AdminAuditLogPage.tsx` | Audit log viewer |
| `frontend/src/pages/RoadmapPage.tsx` | Program roadmap board by phase |
| `frontend/src/pages/ReportsPage.tsx` | Report library and generation flow |
| `frontend/src/pages/MonitoringPage.tsx` | Global monitoring and AI inventory |
| `frontend/src/pages/KnowledgePage.tsx` | Knowledge base index and the connector framework reference |
| `frontend/src/pages/DashboardPage.tsx` | Program posture, every figure derived from an API |
| `frontend/src/pages/OverviewPage.tsx` | My work: this person's tasks, policy assignments, and access decisions |
| `frontend/src/pages/VulnerabilitiesPage.tsx` | Vulnerability register with SLA state |
| `frontend/src/pages/RisksPage.tsx` | Risk register, wired to `/api/v1` |
| `frontend/src/pages/VendorsPage.tsx` | Third party register, wired to `/api/v1` |
| `frontend/src/pages/AnswerLibraryPage.tsx` | Answer library and its sources |
| `frontend/src/pages/QuestionnairesPage.tsx` | Questionnaires, approval, library matches |
| `frontend/src/pages/TrustCenterPage.tsx` | Trust Center selection and public preview |
| `frontend/src/pages/PrivacyPage.tsx` | Privacy processing activities, wired to `/api/v1` |
| `frontend/src/pages/PoliciesPage.tsx` | Policy library, wired to `/api/v1` |
| `frontend/src/pages/ControlsPage.tsx` | Control library, wired to `/api/v1` |
| `frontend/src/pages/FrameworksPage.tsx` | Framework readiness, derived |
| `frontend/src/pages/DocumentsPage.tsx` | Evidence documents |
| `frontend/src/pages/AuditsPage.tsx` | Audits, information requests, historical sampling, scoped review and prepared manifests |
| `frontend/src/pages/PersonnelPage.tsx` | Workforce directory and lifecycle |
| `frontend/src/pages/MyTasksPage.tsx` | Personal tasks and policy attestation |
| `frontend/src/pages/AccessRequestsPage.tsx` | Access request decisions |
| `frontend/src/pages/Soc2Page.tsx` | SOC 2 program: scope, readiness by category, control matrix export |
| `frontend/src/pages/SystemDescriptionPage.tsx` | DC 200 system description, CUECs, subservice organizations |
| `frontend/src/pages/IncidentsPage.tsx` | Incident register and lifecycle |
| `frontend/src/pages/ContinuityPage.tsx` | Continuity and recovery exercises |
| `frontend/src/pages/AccessReviewsPage.tsx` | User access review campaigns |
| `frontend/src/pages/MonitorsPage.tsx` | Control monitors and their results |
| `frontend/src/test/fakePeople.ts` | In-memory people API for tests |
| `frontend/src/test/fakeCompliance.ts` | In-memory compliance API for tests |
| `frontend/src/test/fakeRisk.ts` | In-memory risk operations API for tests |
| `frontend/src/test/fakeTrust.ts` | In-memory customer trust API for tests |
| `frontend/src/test/fakeAdmin.ts` | In-memory administration API for tests |
| `frontend/src/pages/PolicyBuilderPage.tsx` | Prebuilt policy builder |
| `frontend/src/pages/LoginPage.tsx` | Password login, forgot-password request, and SSO provider buttons |
| `frontend/src/pages/ResetPasswordPage.tsx` | Redeems an emailed reset token for a new password |
| `frontend/src/components/LoginHero.tsx` | Animated hero panel shared by every unauthenticated page |
| `frontend/src/lib/appApi.ts` | Typed client for application records |
| `frontend/src/lib/programApi.ts` | Typed client for the KLR-077 program records |
| `frontend/src/lib/soc2ProgramApi.ts` | Typed client for the SOC 2 program (`Soc2Page`) |
| `frontend/src/lib/systemDescriptionApi.ts` | Typed client for the system description (`SystemDescriptionPage`) |
| `frontend/src/lib/incidentsApi.ts` | Typed client for incidents (`IncidentsPage`) |
| `frontend/src/lib/regulatoryApi.ts` | Typed client for regulator clocks; `components/RegulatorClocks.tsx` is the incident panel |
| `frontend/src/lib/continuityApi.ts` | Typed client for continuity exercises (`ContinuityPage`) |
| `frontend/src/lib/accessReviewsApi.ts` | Typed client for access reviews (`AccessReviewsPage`) |
| `frontend/src/lib/monitorsApi.ts` | Typed client for control monitors (`MonitorsPage`) |
| `frontend/src/lib/frameworks.ts` | Framework list, switcher query state, and the default rules (KLR-117): Controls starts on the first framework with controls (`control_total > 0`); the Dashboard headline, switcher, and mapped count use the largest with applicable controls (`control_applicable > 0`) |
| `frontend/src/lib/edition.ts` | `demoSurfaces` switch (`VITE_DEMO_SURFACES`): a production build omits the Tests page and demo event stream (KLR-095) |
| `frontend/src/lib/controlSchemas.ts` | Zod schemas for the control fields both API clients share |
| `frontend/src/lib/appApi.test.ts` | Boundary test: `Control.origin` accepts sample, user, and catalog and rejects anything else |
| `frontend/src/lib/integrationState.ts` | Connector state derived from `/api/integrations` |
| `frontend/src/pages/AiInventoryPage.tsx` | AI inventory, wired to `/api/v1` |
| `frontend/src/test/fakeProgram.ts` | In-memory program records API for tests |
| `frontend/src/lib/authApi.ts` | Login, logout, and SSO discovery client |
| `frontend/src/test/fakeApi.ts` | In-memory API stand-in for tests |
| `frontend/src/test/fakeHttp.ts` | The one response shape every fake returns |
| `frontend/src/test/fakeSession.ts` | Test-set "signed in as" actor, replacing the old actor header |
| `frontend/src/test/actingAs.ts` | Vitest-free actor state the fakes read, so they also run in the browser |
| `frontend/src/dev/designPreview.ts` | Dev-only `?preview=1` mode: every fake behind `window.fetch`, sample admin, corner label |
| `frontend/src/dev/previewSeeds.ts` | Sample policies, dashboard, check run, integrations, and admin writes for the design preview |
| `frontend/src/policyTemplates.ts` | Original policy templates and variable map |
| `frontend/public/licenses/` | Redistributed open-source font licenses |
| `frontend/THIRD_PARTY_NOTICES.md` | Font provenance and license summary |
| `frontend/dist/` | Generated production build, not source of truth |
| `frontend/node_modules/` | Installed dependencies, never edit directly |

## Frontend routes

| Route | Surface |
| --- | --- |
| `/dashboard` | Program posture: readiness, coverage, and open work, all derived |
| `/overview` | My work: the signed-in person's own queue |
| `/roadmap` | Program roadmap grouped by phase |
| `/reports` | Report library and generation |
| `/my-tasks` | Personal security tasks |
| `/access-requests` | Access request review queue |
| `/monitoring` | Recorded backend activity and local demo event stream |
| `/ai-inventory` | AI system inventory and governance state |
| `/vulnerabilities` | Vulnerability register and remediation windows |
| `/policy-builder` | Template library, company profile, generation |
| `/knowledge` | Knowledge base: search over program, standard, controls, policies, documents, answers, connectors, reference articles |
| `/calendar` | Compliance calendar with `.ics` export (KLR-090) |
| `/tests`, `/tests/:testId` | Test catalog, monitoring, evidence, remediation |
| `/integrations`, `/integrations/:integrationId` | Connector catalog and detail |
| `/frameworks` | Framework readiness portfolio |
| `/controls` | Control library |
| `/documents` | Evidence documents |
| `/policies` | Policy lifecycle and employee portal |
| `/audits` | Audit evidence workspace |
| `/risks` | Risk register |
| `/vendors` | Vendor management |
| `/privacy` | Privacy processing activities |
| `/privacy/rights`, `/privacy/notices` | DPDP rights requests, response window, immutable notice versions and consent records |
| `/assets` | Asset inventory |
| `/personnel` | Personnel inventory |
| `/questionnaires` | Security questionnaires, per-answer approval |
| `/answer-library` | Vetted customer answers and their sources |
| `/trust-center` | Trust Center selection and public preview |
| `/soc2` | SOC 2 program: scope, readiness by category, control matrix |
| `/soc2/system-description` | System description DC1 to DC9, CUECs, subservice organizations |
| `/monitors` | Control monitors and their results |
| `/incidents` | Incident register and lifecycle |
| `/regulatory-clocks` | Regulator clock board, regulatory profile, rules table (KLR-133) |
| `/continuity` | Continuity and recovery exercises |
| `/access-reviews` | User access review campaigns |
| `/admin/users` | Administration: user and role management (admin-only) |
| `/admin/sso` | Administration: read-only SSO provider visibility (admin-only) |
| `/admin/organization` | Administration: organization profile (admin-only) |
| `/admin/audit-log` | Administration: audit log viewer (admin-only) |
| `/admin/connectors` | Administration: per-org provider credentials, write-only (admin-only) |
| `/admin/roles` | Administration: custom roles (admin-only) |
| `/login`, `/reset-password`, `/trust/:slug` | Sign-in, password reset, and the public Trust Center; signed out, `/` and unknown paths show sign-in (KLR-109) |

`/admin/*` is the one route-level gate in the app: a signed-in non-admin is
redirected to `/overview`; every other surface gates per-control instead.
Every sidebar link resolves to a real route. The former
`/overview?view=...` placeholders were replaced by `/roadmap`, `/reports`,
`/my-tasks`, and `/access-requests`. `/agent` (the removed Trust agent
prototype) now redirects to `/knowledge`; see KLR-065. `/` and any unknown path
land on `/dashboard` (KLR-066) when signed in.

## Data flow

```text
catalogs/*.json (every shipped catalog, per catalogs/index.json)
       +
Postgres latest evidence snapshots
       +
registered check modules
       -> src/catalog.py
       -> GET /api/dashboard[?framework=]
       -> complianceApi.ts validation
       -> TanStack Query
       -> Overview and Tests UI
```

`POST /api/checks/run` executes the registered backend checks and persists a new
run and snapshot. `GET /api/integrations` reports declared providers.

Application records flow separately:

```text
Persistent pages -> appApi.ts (Zod) -> /api/v1/* -> src/api/routes.py
                 -> src/appstore domain state machines
                 -> AppStore.write() -> Postgres + audit_events
```
Integration API diagnostics call `GET /api/health`. Roadmap, reports, AI
inventory, assets, privacy, custom tests, and saved integrations persist through
`/api/v1` (KLR-077). Tests and Monitoring still combine verified backend data
with labeled demo state.

## Runtime data

- Evidence and application records live in Postgres, not in `data/`: dev containers
  from `scripts/dev_postgres.sh` (dev on 7777 with a named volume), a Docker volume in production. `data/files/`
  holds attached evidence files (`storage.files_dir`). Any `data/*.db` is legacy
  and read by nothing.
- Do not treat current row counts or filenames as durable documentation.
- Do not delete, rewrite, or commit runtime evidence casually.

## Test locations

- `tests/test_mvp.py`: backend config, checks, runner, storage, catalog, and SPA
  serving tests, plus the dashboard payload boundary, the `/api/checks/run`
  endpoint in demo and live mode, and `GET /api/integrations` provider-state
  derivation (registered/configured/verified/check_failed, demo runs excluded).
- `tests/test_entra_checks.py`: conditional access, privileged roles, and
  stale accounts checks (pass/fail cases, demo clients, API-error handling).
- `tests/test_nullexpert_script.py`: sourced Bash lifecycle regressions for readiness,
  listener ownership, early exits, process-group cleanup, stack rollback, stop
  failure propagation, argument safety, source safety, and unbuffered API launch.
- `frontend/src/App.test.tsx`: application workflow integration tests.
- `frontend/src/Program.test.tsx`: AI inventory, roadmap, assets, integration
  directory, custom tests, reports, and privacy against `fakeProgram.ts`.
- `tests/test_ai_systems.py`, `test_roadmap.py`, `test_assets.py`,
  `test_bookmarks.py`, `test_custom_tests.py`, `test_reports.py`,
  `test_privacy.py`: program record rules; `test_http_program.py` drives the
  real HTTP handler (PUT, encoded ids, 401); `test_router.py` param decoding; `test_permissions.py` catalog, roles, router
  coverage and frontend mirror checks; `test_read_scoping.py` own-record and
  history scoping; `test_roles.py` custom roles, triggers, no escalation;
  `test_route_module_agreement.py` route key vs module key; `test_route_access_golden.py` per-role route access
  (`tests/golden/route_access.json`, regenerate with `REGEN_ROUTE_ACCESS=1`).
- `frontend/src/Surfaces.test.tsx`: tasks, access requests,
  monitoring, AI inventory, vulnerability, shell navigation, the integration
  directory's category browse, and the connector framework reference on
  `/knowledge`.
- `frontend/src/PolicyBuilder.test.tsx`: builder flow and template rendering.
- `frontend/src/Compliance.test.tsx`: controls, frameworks, documents, audits.
- `frontend/src/People.test.tsx`: personnel lifecycle, tasks, access requests,
  and the My work queue built from one person's own records.
- `tests/test_people.py`: lifecycle gates, ownership block, task and waiver rules,
  access grant expiry and decisions, and the last-admin and role-rank guards.
- `tests/test_document_files.py`: upload limits and type checks, download
  headers and checksum refusal, draft-only removal, and RLS.
- `tests/test_vendor_files.py`: vendor uploads, validity edits, assurance and
  supersession, terminated-vendor refusals, and the assessment gate.
- `tests/test_calendar.py`: per-source gating, `read_own` scoping, range
  validation, org isolation, and `.ics` escaping and folding.
- `tests/test_people_import.py`: header matching, row actions, manager
  resolution, role errors, whole-file refusals, and RLS.
- `tests/test_db_privileges.py`: the runtime role's table privileges (no
  TRUNCATE; append-only tables stay append-only).
- `tests/test_notifications.py`: bell items per role, overdue ordering, org
  isolation, and `send-digests` (dry run, SMTP send and failure, the CLI).
- `tests/test_sso_role_mapping.py`: rule matching, invalid and malformed
  mappings, the last-admin refusal, audit events, and a run under RLS.
- `frontend/src/Notifications.test.tsx`: the bell badge, panel, and empty and
  error states.
- `tests/test_compliance.py`: control gates including what counts as proof,
  policy mapping and unmapping, derived readiness, document expiry and renewal,
  audit stage gates, and request decisions.
- `tests/test_integrations.py`: transport, auth, redaction, both connectors, and
  registry tests.
- `tests/test_policies.py`: migrations, audit immutability, every lifecycle
  transition, deletion rules, assignments, and a persistence round trip. Also the
  0006 mapping migration, built from a database at the previous schema version,
  and the policy to control mapping seen from both sides.
- `frontend/src/Policies.test.tsx`: library, lifecycle, deletion rules,
  attestation, and session-actor role gating against the fake API.
- `tests/test_auth.py`: password hashing, login lockout, session expiry and
  sliding renewal, the SSO code-exchange flow against a stubbed provider, the
  HTTP-level 401 boundary on `dashboard/app.py`, and the password-reset flow
  (token issuance, redemption, session revocation, and the browser-only gate).
- `tests/test_risk.py`: SLA derivation, remediation and verification gates, vendor
  assessment and termination rules, risk scoring and approval.
- `tests/test_admin.py`: admin-only guards on every write, last-active-admin
  protection on demotion and deactivation, org settings upsert, SSO provider
  visibility without secrets, and an audit event per action.
- `frontend/src/Admin.test.tsx`: Administration nav visibility, the
  non-admin route redirect, user creation, role changes, and the
  last-active-admin refusal.
- `tests/test_trust.py`: answer approval and demotion, library matching,
  questionnaire progress and submission gates, Trust Center withholding and
  publication. Builds one seeded database per class and copies the file per test,
  so the suite runs in seconds rather than minutes.
- `frontend/src/Risk.test.tsx`: vulnerabilities, vendors, risks.
- `frontend/src/Trust.test.tsx`: answer library, questionnaires, Trust Center.
- `frontend/src/lib/complianceApi.test.ts`: API validation and redaction tests.
- `tests/test_production_startup.py`, `test_http_hardening.py`,
  `test_demo_truth_boundary.py`, `test_cli_deploy.py`: production-mode refusals
  and headers, the network allowlist, demo runs never counting as proof, and the
  `provision-app-role`, `bootstrap`, `run-daily` commands (KLR-094, KLR-095).
- `tests/test_catalog_origin.py`: `origin='catalog'` rows survive `purge_samples`,
  no ISO placeholder in real orgs, and 0034 applied after 0044 on an upgraded
  database (KLR-103).
- `tests/test_soc2_transport_hardening.py`: vendor transports (pagination,
  redirect refusal, rate limits) for the SOC 2 checks.
- `site/test/*.test.ts` (run from `site/`): the public site's truth tests against
  `catalogs/` and `CHECK_REGISTRY`, copy rules, request handler, headers, and
  built output.
- `frontend/src/test/setup.ts`: browser API polyfills and cleanup.

## Standard commands

Full lifecycle and verification:

```bash
scripts/nullexpert.sh start
scripts/nullexpert.sh status
scripts/nullexpert.sh pause
scripts/nullexpert.sh resume
scripts/nullexpert.sh stop
scripts/nullexpert.sh verify
```

Individual steps remain available:

```bash
python3 -m src.dashboard.app
cd frontend && npm run dev
cd frontend && npm run typecheck && npm test && npm run build
python3 -m unittest discover -s tests -v
scripts/check_ai_context.sh
```

Expected development endpoints are `http://127.0.0.1:5173` for Vite and
`http://127.0.0.1:5001` for the Python API. Availability is session-specific
and must be checked rather than assumed.

The console welcome page is `frontend/src/pages/ConsoleWelcomePage.tsx`. Observation notes and the review window are in `src/appstore/evidence.py`; daily collection runs from `src/appstore/cli.py`.
