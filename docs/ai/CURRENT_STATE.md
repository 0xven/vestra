# Current project state

Last updated: 2026-12-12. Wave 3 (`KLR-141`: Open-Source MVP, 36 live connectors / 73 registered checks, Bidirectional MCP `2025-03-26` v2, security/RLS hardening `0059`, console/site parity, and OSS governance) is complete, verified 100% green end-to-end (`./vestra verify`), committed on `sync/consolidated-2026-11-28`, and packaged on the clean local orphan branch `open-source-v1` (not pushed).

Product display name: **Vestra** (`src/brand.py`, `frontend/src/lib/brand.ts`, `KLR-139`); licensed under **Apache-2.0** (`LICENSE`, `KLR-141`). Internal infra identifiers (`nullexpert_app` role, `NULLEXPERT_*` env vars, `nullexpert_session` cookie, `./nullexpert` alongside `./vestra`) remain stable for backwards compatibility.

## Working implementation

### Authentication, RBAC, and security hardening

- Real login (`KLR-050`): scrypt hashing, `HttpOnly; SameSite=Lax` cookie (`Secure` in production), 12-hour sliding expiry capped at 7 days, atomic 8-failure / 15-minute lockout, cross-site Fetch Metadata blocking, form-encoded login refusal, browser-bound SSO state cookie (`KLR-120`), and async SMTP password reset dispatch (`KLR-058`, `KLR-141`).
- Generic OIDC SSO (`config.yaml` `sso:`): supports per-provider `org_id` scoping (prevents cross-org linking and enables `allow_signup: true`), `allowed_domains`, `require_verified_email` (default `True`; explicit `False` opt-in for Entra ID userinfo), and `role_mapping` (`KLR-084`, `KLR-141`).
- Shared savepoint-retry user-ID allocator (`admin.py`, `people.py`) eliminates cross-org `users_pkey` 500s and returns uniform `ConflictError` on duplicate email (`KLR-141`).
- Trusted-proxy per-IP rate limiting (`src/dashboard/app.py`): resolves client IP from multi-header `X-Forwarded-For` / `X-Real-IP` only when the peer is in `NULLEXPERT_TRUSTED_PROXIES` (wired in `deploy/compose.yaml` + `deploy/Caddyfile`), with dedicated buckets for login, password reset, public Trust Center, `/api/v1/webhooks/ingest/`, and `/api/v1/mcp` (JSON-RPC `-32029`).
- Migration `0059_security_rls_hardening.sql` drops overly broad public `UPDATE` RLS policies; `mcp_tokens` throttles `last_used_at` updates under org RLS (`KLR-141`).

### Evidence, 36 live connectors, and Bidirectional MCP v2

- **36 live server-backed connectors** and **73 registered check modules** (`src/integrations/providers/*.py`, `src/integrations/registry.py`, `src/runner.py`) evidencing **33 PCI DSS v4.0.1 controls** (65 PCI-mapped checks + 8 SOC-2-only checks) and **14 SOC 2 Trust Services Criteria** (73/73 checks), plus **19 internal control monitors** (`src/appstore/monitors.py`).
- Modular zero-dep connector SDK (`src/integrations/{http,auth,registry,sdk,cache}.py`): stdlib HTTPS-only transport, redirect refusal, BSD/hex/octal IPv4 + strict-TLD SSRF guards (`socket.inet_aton`), `ProviderInventoryCache` wired into `runner.py`, schema-driven setup + live read-only probes, and canonical `evidence["entities"]` extraction.
- **Bidirectional MCP (`2025-03-26`)**:
  - Inbound Server (`POST /api/v1/mcp`, `GET` -> 405 + `MCP-Protocol-Version`, and `vestra-mcp` / `cli mcp-stdio`): **15 annotated tools** (11 `read_only`, 4 `compliance_ops`), **6 static resources**, **4 resource templates**, **4 prompts**, JSON-RPC batching, `ContextVar` federation loop protection (`X-Vestra-Federation-Hop`), and 6 client config templates (`claude_desktop`, `claude_code`, `cursor`, `antigravity`, `vscode`, `stdio`).
  - Outbound Federated `mcp` Connector (`src/integrations/providers/mcp.py`): Streamable HTTP JSON/SSE client with SSRF hardening, fail-closed read-only tool guard (`mcp_server_governance`, `mcp_tool_evidence_check`), and deterministic demo client.
- Background jobs and integration ops (`src/jobs/`, `src/appstore/integration_ops.py`): `SKIP LOCKED` queue, per-org RLS worker loops (`run-worker`, `reclaim_stale_jobs`, `run_due_schedules`), HMAC-SHA256 webhooks enqueueing `trigger="webhook"` sync jobs, and best-effort Slack drift alerts / Jira remediation tickets.

### Application platform, storage, and console

- 338 `/api/v1` routes (`tests/golden/route_access.json`) behind strict route permissions (`src/api/route_permissions.py`); OpenAPI 3.1.0 at `GET /api/v1/openapi.json`; migrations `0000` to `0059` (`0041`/`0043` unused).
- `AppStore` uses bounded connection pooling (`src/appstore/pool.py`) with `DISCARD ALL` and `SET LOCAL app.current_org`. `FileStore` supports content-addressed local disk and built-in zero-dep AWS S3 / Cloudflare R2 / MinIO SigV4 (`NULLEXPERT_STORAGE_BACKEND=s3`, validated at production startup).
- Audits support historical non-demo observation sampling (`trigger != 'demo'`), PBC request seeding, Audit Evidence Package ZIP export (`MANIFEST.json`, `SHA256SUMS.txt`), and scoped external reviewer file downloads (`audits:review_assigned`). Trust Center supports clickwrap NDA, buyer access requests, and SHA-256 share tokens.
- SOC 2 program (`/soc2`), DC 200 system description, Common Controls (`/common-controls`), India pack (`/regulatory-clocks`, `/privacy/rights`, `/privacy/notices`; rules unverified until counsel confirms), Policies + persisted Policy Builder profile, Risks, Vendors, People, Questionnaires, Calendar `.ics`.
- React 19, strict TypeScript, Vite 8, Figtree Variable (`KLR-078`), Zod API boundaries widened for 36+ connectors / 73+ checks, live `/api/integrations` parity fixed, production Custom Test Definitions available in `/monitoring`, 36-connector search/filter Integrations & Admin Connectors UX, and Unified Bidirectional MCP Studio (`/integrations/mcp`).
- KLR-103 `purge_samples()` fixed to reset unproven `origin='catalog'` controls, clear sample owners, and delete sample `common_controls`.

### Public site (`site/`) and OSS packaging

- Standalone Astro site (`site/`, `vestra-site`, `vestra.example`): Obsidian Precision + Architectural Daylight, strict zero-inline-style CSP, synchronized with **36 live connectors, 73 registered checks, 15 MCP tools**, and Apache-2.0 OSS messaging, truth-tested against `catalogs/` and `src/`.
- Root OSS governance & DX: `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, 1-command local `docker-compose.yml`, `./vestra` wrapper, hardened `deploy/compose.yaml` (resource limits + S3/R2 + `NULLEXPERT_TRUSTED_PROXIES`), pinned `psycopg[binary]==3.3.5`, and refreshed `README.md`/`RUNBOOK.md`/`docs/DEPLOY.md`/`docs/LANDING_DEPLOY.md`.

## Verified truth boundary

- Catalogs (`catalogs/index.json`): `pci_dss.json` (PCI DSS v4.0.1, 128 controls, 33 mapped to automated checks) and `soc2.json` (61 AICPA 2017 Trust Services Criteria, 14 mapped to automated checks). Every summary is an original navigation paraphrase, not official PCI SSC or AICPA text.
- All 36 connectors and 73 checks pass deterministically in demo mode; no live non-demo vendor run has been recorded in this local dev workspace. Demo runs never count as audit proof and are refused in production mode (`KLR-095`).

## Latest verification

2026-12-12, `sync/consolidated-2026-11-28` and `open-source-v1` (Wave 3 `KLR-141`), full `ASTRO_TELEMETRY_DISABLED=1 ./vestra verify` **100% GREEN** (exit 0, 6m40s):
- **Backend Python + Postgres/RLS** (`.venv/bin/python` 3.14.11, `psycopg` 3.3.5, Postgres 16 dev `7777` & test `5433`): dev migrations through `0059_security_rls_hardening.sql` OK; full `unittest discover -s tests` **2,044/2,044 PASSED** (0 failures, 0 errors, 0 skipped, 370.1s); runtime contract sweep 0 errors (36 providers, 73 checks, 73/73 demo pass, 0 forbidden words, 0 third-party imports, 0 product em dashes).
- **Frontend (`frontend/`)**: typecheck 0 errors; **36/36 files, 409/409 tests** passed; production build OK; **4/4 bundle budgets** OK (`entry JS 90.94/126`, `largest chunk 80.10/98`, `total JS 474.16/514`, `total CSS 74.49/80` KiB).
- **Public site (`site/`)**: **17/17 files, 760/760 tests** passed; `astro check` + build OK (`prebuild` 290/290); **47/47** dist tests; **0 broken links** (455 checked).
- **Security review & context**: `security-reviewer` verified **CLEAN** (0 blocking issues); `scripts/check_ai_context.sh` PASS; local `/REA/` excluded via `.git/info/exclude` (public `.gitignore` clean).

## Open items & release handoff

1. **Open-source publication**: Push the clean single-commit orphan branch `open-source-v1` (authored by `Venkatesh <267110947+0xven@users.noreply.github.com>`, pointing to `https://github.com/0xven/vestra`) to the fresh public GitHub repository (do NOT flip historical private git history public).
2. Run `deploy/smoke-test.sh` against a freshly built production image (`docker build -t vestra:ci . && deploy/smoke-test.sh vestra:ci`) before publishing the first container tag.
3. Replace `vestra.example` domain placeholders with the final production domain and have counsel review `site/src/data/site.ts` `PENDING_LEGAL_REVIEW` + India pack regulator rules before commercial reliance.

## Active task

2026-12-12: Wave 3 (`KLR-141`) Open-Source MVP & 36-Connector / Bidirectional MCP v2 fully verified (**2,044/2,044** backend Postgres/RLS, **409/409** frontend, **760/760** site), committed on `sync/consolidated-2026-11-28`, and packaged cleanly on local orphan branch `open-source-v1` for `https://github.com/0xven/vestra` (ready to publish).
