# Vestra local runbook

This is the operating guide for the local development stack. Running Vestra in
production for real users is a separate path: see [Production](#production) and
[docs/DEPLOY.md](docs/DEPLOY.md).

## One script for everything

`./vestra` at the repository root (wrapping `./nullexpert`, kept for backwards
compatibility) is the single entry point (`./vestra help`). `start`, `restart`,
`demo`, and `migrate` start the dev database first; `verify` starts both the
dev and test databases; `stop` stops the services and then both databases
(`--keep-db` keeps databases up); `status` includes database state; `db
start|stop|status` manages the databases alone; `server <command>` delegates to
`deploy/nullexpert-server.sh`; `config` lists config file locations without
printing values.

All lifecycle logic lives in `scripts/nullexpert.sh`, which still runs directly:

```bash
./vestra doctor        # check python, node, npm, deps, lsof, curl, catalog index
./vestra install       # create .venv (psycopg==3.3.5), npm ci in frontend/ and site/
./vestra start         # dev mode: Python API (8444), Vite (8443), site preview (4321)
./vestra status        # state, pid, url, and health per service + databases
./vestra pause         # SIGSTOP running services (requests hang until resume)
./vestra resume        # SIGCONT paused services
./vestra restart       # stop then start in the last used mode
./vestra stop          # SIGTERM process groups, then stop dev/test Postgres
./vestra logs -f       # follow api, web, and site logs
./vestra build         # production frontend build into frontend/dist
./vestra start serve   # one server: Python serves frontend/dist on 8444
./vestra seed          # run registered demo checks once (development only)
./vestra demo          # migrate, seed "Vestra Demo" org, run demo checks, start dev
./vestra verify        # frontend, migrations, backend tests, AI context, and site checks
```

`pause`, `resume`, `stop`, and `logs` accept a single service name (`api`,
`web`, or `site`), for example `./vestra pause web`. If `site/node_modules` is
absent on a fresh clone, `start` skips the public site preview gracefully with a
hint so the console and API still start cleanly.

PIDs and logs live in `.run/` (gitignored). Override ports with
`NULLEXPERT_API_PORT` (default `8444`), `NULLEXPERT_WEB_PORT` (default `8443`),
and `NULLEXPERT_SITE_PORT` (default `4321`); host variables default to
`127.0.0.1`. Start verifies process liveness, HTTP health, command marker, and
listening port ownership via `lsof` before moving to the next service, and rolls
back only services created by the failed start attempt.

### One-command Docker local evaluation

To evaluate Vestra in containers without local Python or Node setup:

```bash
docker compose up --build
```

This binds HTTP on `http://127.0.0.1:8080` in `development` mode using local
evaluation credentials (see `docker-compose.yml`). Never expose it to the
internet; use `deploy/compose.yaml` for production.

## Manual start

Without `./vestra`, Python listens on `dashboard.port` (`5001`) and Vite runs on
`5173`, proxying `/api` to `NULLEXPERT_API_PORT` (default `5001`):

```bash
# Terminal 1
.venv/bin/python -m src.dashboard.app            # add --host and --port to override

# Terminal 2
cd frontend && npm ci && npm run dev             # http://127.0.0.1:5173
```

Do not export `NULLEXPERT_ENV=production` in your development shell, or startup
will enforce production checks and refuse development defaults.

## One-server build

```bash
npm --prefix frontend ci
npm --prefix frontend run build
.venv/bin/python -m src.dashboard.app
```

Open <http://127.0.0.1:5001> (or port `8444` under `./vestra start serve`).
Deep links resolve through the SPA fallback; `/api/*` routes never fall through
to the SPA.

A production build (`npm run build`) hides legacy local demo surfaces (the
browser-simulated `/tests` catalog, the Monitoring local demo event stream, and
the demo-data knowledge article; KLR-095). Persistent **Custom Test
Definitions** (`/api/v1/custom-tests`) and the real Unified Continuous Tests
Engine are available in production inside `/monitoring`. To include legacy demo
surfaces in a built bundle, build with `VITE_DEMO_SURFACES=on` (only the exact
value `on` opts in).

## Validation

```bash
./vestra verify
```

Or run individual checks:

```bash
# Frontend
npm --prefix frontend run typecheck
npm --prefix frontend test -- --reporter=verbose
npm --prefix frontend run build
npm --prefix frontend run budget   # gzip budgets in frontend/bundle-budget.json

# Backend (requires test Postgres on 127.0.0.1:5433 via `./vestra db start`)
.venv/bin/python -m unittest discover -s tests -v

# Public site
npm --prefix site test
ASTRO_TELEMETRY_DISABLED=1 npm --prefix site run build
npm --prefix site run test:dist
npm --prefix site run links
```

Backend DB tests clone a migrated template database (`tests/pg_helper.py`:
`migrated_database(dsn)` and `seeded_database(dsn)`), rebuilt automatically when
migration files change. Set a distinct `NULLEXPERT_TEST_POSTGRES_DSN` database
name when running parallel worktrees.

To run the production Docker smoke test locally:

```bash
docker build -t vestra:ci .
deploy/smoke-test.sh vestra:ci
```

### Design preview (dev only, no backend)

```bash
npm --prefix frontend run dev
# open http://127.0.0.1:5173/dashboard?preview=1
```

`?preview=1` intercepts `fetch` with in-memory fakes (`frontend/src/dev/`). Add
`&as=<role or user id>` (for example `?preview=1&as=auditor`) to switch actors.
Use `?preview=0` or the corner Exit link to disable it. None of `frontend/src/dev/`
ships in production builds.

## Application database and migrations

All application records, encrypted connector credentials, background jobs, and
immutable evidence rows live in one PostgreSQL 16 database with
`FORCE ROW LEVEL SECURITY` per organization. `scripts/dev_postgres.sh` manages
`nullexpert-postgres-dev` (port `7777`, named volume `nullexpert_dev_pgdata`)
and throwaway `nullexpert-postgres-test` (port `5433`).

- `storage.postgres_dsn` (`NULLEXPERT_DATABASE_URL`): migration-owner superuser
  role (`nullexpert`). Used only for DDL migrations and operator CLI commands.
- `storage.postgres_app_dsn` (`NULLEXPERT_APP_DATABASE_URL`): runtime role
  (`nullexpert_app`). Used for all API and MCP requests under RLS.

`nullexpert_app` has no `SUPERUSER`, no `BYPASSRLS`, and no `TRUNCATE`,
`TRIGGER`, or `REFERENCES` on any table (`tests/test_db_privileges.py` enforces
explicit least-privilege grants). Migrations run automatically at startup under
a Postgres advisory lock across `src/appstore/migrations/` (`0000` through
`0059`, with `0041` and `0043` unused). Any legacy `data/*.db` files are ignored.

Org-scoped CLI commands require `NULLEXPERT_ORG` (or `--org <id>`):

```bash
export NULLEXPERT_ORG=<org-id>
./vestra migrate
./vestra dbstatus
./vestra samples seed
./vestra samples purge
```

### Loading the control catalogs

`catalogs/index.json` indexes `catalogs/pci_dss.json` (PCI DSS v4.0.1, 128
controls) and `catalogs/soc2.json` (AICPA 2017 Trust Services Criteria, 61
criteria). Sync them idempotently into any organization without seeding sample
records:

```bash
.venv/bin/python -m src.appstore.cli sync-catalog --org <org-id>
```

`samples purge` removes all `origin='sample'` records (including sample common
controls), resets unproven `origin='catalog'` controls back to `not_started`,
clears sample owners, and deactivates sample users still referenced by audit
history so the append-only audit trail stays intact.

## Authentication, RBAC, and SSO

Sessions use `hashlib.scrypt` password hashes and an `HttpOnly; SameSite=Lax`
cookie (`nullexpert_session`, plus `Secure` in production) with 12-hour sliding
expiry and a 7-day absolute cap. Eight failed sign-ins lock an account for 15
minutes (`security.account_locked` audit event; cleared by `passwd`). Every
password failure returns the same generic message.

Cross-site mutations marked `Sec-Fetch-Site: cross-site` or `same-site` are
refused (403); login refuses form-encoded bodies (415); SSO callbacks verify an
`HttpOnly` browser-bound state cookie (`nullexpert_sso_state`).

Built-in roles (`admin`, `approver`, `owner`, `employee`, `auditor`) and custom
per-org roles (`/admin/roles`) are enforced by `src/api/route_permissions.py`
and pinned by `tests/golden/route_access.json`. Regenerate the golden file after
intentional permission changes with:

```bash
REGEN_ROUTE_ACCESS=1 .venv/bin/python -m unittest tests/test_route_access_golden.py
```

### Demo workspace and sample users

`./vestra demo` runs migrations, creates or reuses a `"Vestra Demo"` org saved
in `.run/demo-org`, seeds sample records, runs demo checks once for new orgs,
and starts dev mode. Seeded sample users share a **development-only** password:

```text
nullexpert-dev-only
```

Sample accounts include `alex.kennedy@example.test` (approver),
`priya.raman@example.test` (owner), and `ben.aldridge@example.test` (employee),
plus the seeded sample admin account. Rotate any password via CLI:

```bash
.venv/bin/python -m src.appstore.cli passwd priya.raman@example.test
printf '%s' "$NEW_PASSWORD" | .venv/bin/python -m src.appstore.cli passwd user@example.test --password-stdin
```

Create a clean production-style organization and first admin with `bootstrap`
(refuses once any active admin exists):

```bash
printf '%s' "$ADMIN_PASSWORD" | .venv/bin/python -m src.appstore.cli bootstrap \
  --org-name "Your Company" \
  --admin-email admin@example.com \
  --admin-name "Admin Name" \
  --password-stdin
```

### Single sign-on (OIDC)

Configure any standards-compliant OIDC provider (Okta, Microsoft Entra ID, etc.)
under `sso:` in `config/config.yaml` (or `deploy/config/config.yaml` in Docker;
see `config/config.example.yaml`):

- Required endpoints: `authorize_endpoint`, `token_endpoint`,
  `userinfo_endpoint`, `client_id`, `client_secret_env_var`, `redirect_uri`.
- `org_id` (optional, recommended): scopes SSO email linking to a single
  organization and enables `allow_signup: true` for just-in-time provisioning.
- `allowed_domains` (optional list): restricts sign-in and signup to approved
  email domains.
- `require_verified_email` (default `true`): rejects unverified or missing
  `email_verified` claims. Set `require_verified_email: false` explicitly only
  for providers such as Microsoft Entra ID whose userinfo endpoint omits
  `email_verified` (explicit `email_verified: false` is always refused).
- `role_mapping` (optional): maps an exact, case-sensitive userinfo `groups`
  claim to built-in or custom org roles (`Vestra-Admins` -> `admin`, etc.).
  The last active admin is never demoted.

### Password reset and SMTP digests

Configure `smtp:` in `config.yaml` or `NULLEXPERT_SMTP_*` variables. Password
reset emails dispatch asynchronously on a bounded worker thread when SMTP is
configured to minimize timing side channels. Without SMTP in development, reset
links print to logs (`NULLEXPERT_PUBLIC_URL=http://127.0.0.1:8443` aligns the
link port with Vite); in production, nothing is printed when SMTP is unset.

## Connectors, check runner, and background worker

Vestra registers **36 live read-only connectors** and **73 automated check
modules** (plus **19 internal control monitors**). See [README.md](README.md)
for the complete provider and check matrix.

Real credentials are stored per organization in PostgreSQL, encrypted via
`pgcrypto` under `NULLEXPERT_CONNECTOR_SECRET_KEY` (32+ chars in production;
store safely in a password manager). Manage credentials in `/admin/connectors`,
`/integrations`, or via CLI:

```bash
export NULLEXPERT_CONNECTOR_SECRET_KEY="$(openssl rand -base64 48)"
.venv/bin/python -m src.appstore.cli connector-set github --org <org-id> \
  --set-config '{"organization": "your-github-org"}'
.venv/bin/python -m src.appstore.cli connector-status github --org <org-id>
.venv/bin/python -m src.appstore.cli connector-clear github --org <org-id>
```

Run checks directly from the CLI (optionally scoped with `--providers`):

```bash
.venv/bin/python -m src.runner --org <org-id>                      # live run, all configured providers
.venv/bin/python -m src.runner --org <org-id> --providers aws,okta # scoped live run
.venv/bin/python -m src.runner --org <org-id> --demo               # dev only: deterministic demo fixtures
```

### Background worker, schedules, and daily job

Vestra includes a PostgreSQL `SKIP LOCKED` background job queue (`src/jobs/`)
for connector syncs, webhook-triggered runs, and scheduled collection:

```bash
# Drain queued jobs and due integration schedules once, then exit
.venv/bin/python -m src.appstore.cli run-worker --once

# Run continuous worker loop (reclaims stale locks, drains jobs, executes due schedules)
.venv/bin/python -m src.appstore.cli run-worker --interval 5

# Daily maintenance across all orgs (readiness snapshots, due schedules, digests, session purge)
.venv/bin/python -m src.appstore.cli run-daily [--base-url https://<host>]
```

Per-connector sync schedules (`hourly`, `every_6h`, `daily`), HMAC-SHA256
inbound webhook receivers (which enqueue provider-scoped `tests.run` jobs), and
outbound Slack drift alerts / Jira remediation tickets are managed under
`/integrations`.

### Local MCP stdio server

Run the Model Context Protocol (`2025-03-26`) server over local `stdio` using
either a scoped `vst_mcp_...` token or an explicit org ID (always runs under the
non-superuser RLS runtime DSN):

```bash
export VESTRA_MCP_TOKEN="vst_mcp_YOUR_TOKEN"
.venv/bin/python -m src.appstore.cli mcp-stdio --token-env VESTRA_MCP_TOKEN

# Or directly via the package script / module
.venv/bin/python -m src.mcp_server.stdio --org <org-id> --scope read_only
```

## Object storage (Local disk or S3 / Cloudflare R2)

Evidence and vendor document attachments (up to 10 MiB, verified by byte
signatures and SHA-256 on read) default to local content-addressed storage
(`NULLEXPERT_STORAGE_BACKEND=local`, `NULLEXPERT_FILES_DIR=data/files`).

To store attachments in AWS S3, Cloudflare R2, or MinIO using Vestra's built-in
zero-dependency SigV4 client (`src/integrations/sigv4.py` and
`src/appstore/file_store.py`), set `NULLEXPERT_STORAGE_BACKEND=s3` along with
`NULLEXPERT_S3_BUCKET`, `NULLEXPERT_S3_REGION`, `NULLEXPERT_S3_ENDPOINT`,
`NULLEXPERT_S3_ACCESS_KEY_ID`, and `NULLEXPERT_S3_SECRET_ACCESS_KEY` (optional:
`NULLEXPERT_S3_SESSION_TOKEN`, `NULLEXPERT_S3_PREFIX`, `NULLEXPERT_S3_PATH_STYLE`).

## Production

Production runs with `NULLEXPERT_ENV=production` via `deploy/compose.yaml`
([docs/DEPLOY.md](docs/DEPLOY.md)). Environment variables override `config.yaml`:

| Variable | Overrides / Purpose | Notes |
| --- | --- | --- |
| `NULLEXPERT_ENV` | `environment` | `development` or `production` (invalid values stop startup) |
| `NULLEXPERT_PUBLIC_URL` | `dashboard.public_url` | Required in production; must start with `https://` |
| `NULLEXPERT_DATABASE_URL` | `storage.postgres_dsn` | Migration owner DSN |
| `NULLEXPERT_APP_DATABASE_URL` | `storage.postgres_app_dsn` | Runtime non-superuser role (`nullexpert_app`) |
| `NULLEXPERT_CONNECTOR_SECRET_KEY` | pgcrypto passphrase | Required in production (32+ chars) |
| `NULLEXPERT_STORAGE_BACKEND` | `storage.backend` | `local` (default) or `s3` |
| `NULLEXPERT_FILES_DIR` | `storage.files_dir` | Local attachment root (default `data/files`) |
| `NULLEXPERT_S3_*` | `storage.s3.*` | `BUCKET`, `REGION`, `ENDPOINT`, `ACCESS_KEY_ID`, `SECRET_ACCESS_KEY`, `SESSION_TOKEN`, `PREFIX`, `PATH_STYLE` |
| `NULLEXPERT_HOST`, `NULLEXPERT_PORT` | `dashboard.host`, `dashboard.port` | CLI `--host` / `--port` win |
| `NULLEXPERT_API_ALLOWED_NETWORKS` | `dashboard.api_allowed_networks` | Comma-separated peer IPs/CIDRs allowed to call `/api` |
| `NULLEXPERT_TRUSTED_PROXIES` | `dashboard.trusted_proxies` | Comma-separated proxy IPs/CIDRs trusted for `X-Real-IP` / `X-Forwarded-For` rate limiting |
| `NULLEXPERT_SMTP_*` | `smtp.*` | `HOST`, `PORT`, `USERNAME`, `FROM`, `SECURITY` (`starttls`/`ssl`/`none`), `PASSWORD` |
| `NULLEXPERT_CONFIG` | config file path | Default `config/config.yaml` |
| `NULLEXPERT_APP_DB_PASSWORD` | `provision-app-role` | Runtime role password (16+ chars) |
| `NULLEXPERT_BOOTSTRAP_ADMIN_PASSWORD` | `bootstrap` | Initial admin password (or `--password-stdin`) |
| `VESTRA_MCP_TOKEN` | MCP `stdio` client | Optional env var holding a `vst_mcp_...` Bearer token |

**Production startup checks (`src/production.py`) refuse to start** unless:
- `NULLEXPERT_PUBLIC_URL` is `https://...`
- Both database URLs are explicit and free of known development passwords
- `nullexpert_app` connects and has neither `SUPERUSER` nor `BYPASSRLS`
- `NULLEXPERT_CONNECTOR_SECRET_KEY` is at least 32 characters
- If `NULLEXPERT_STORAGE_BACKEND=s3`, S3 configuration validates cleanly

**Rate limiting:** Built-in per-IP token-bucket rate limiting protects login
(15/60s), forgot-password (10/60s), reset-password (15/60s), public Trust
Center (60/60s), webhook ingest (300/60s), and MCP RPC (120/60s, returning
JSON-RPC `-32029`). Behind Caddy or another reverse proxy, configure
`NULLEXPERT_TRUSTED_PROXIES` to the proxy CIDR so clients are bucketed by real
IP rather than sharing the proxy IP.

## Public site (`site/`)

The public website is a standalone Astro project (`vestra-site`) tested against
`catalogs/` and `CHECK_REGISTRY`. `./vestra start` serves a local preview on
`http://127.0.0.1:4321` with Sign in pointing at `http://127.0.0.1:8443/login`.

```bash
cd site
npm ci
npm run dev
npm test                                  # truth, copy, contrast, handler tests
ASTRO_TELEMETRY_DISABLED=1 npm run build  # prebuild + astro check + build + _headers
npm run test:dist                         # built dist/ verification
npm run links                             # internal link checker
```

See [docs/LANDING_DEPLOY.md](docs/LANDING_DEPLOY.md) for Cloudflare Worker
deployment and local `wrangler dev` form testing.

## Known operating boundaries

- **Standards paraphrases:** `catalogs/pci_dss.json` and `catalogs/soc2.json`
  contain original short navigation paraphrases, not copyrighted PCI SSC or
  AICPA standard text. Service-provider-only PCI requirements and Appendices
  A1 to A3 are not modeled. Confirm mappings with your QSA or auditor.
- **India pack rules:** Regulator clocks ship with `verified_on = NULL`
  (`rule_verified: false`) and placeholder SEBI rows until legal counsel
  confirms applicability and records verification dates.
- **Custom test definitions:** Stored persistently via `/api/v1/custom-tests`
  and manageable in `/monitoring` (including production builds), but never
  auto-executed as proof.
- **Attachments and retention:** Content-addressed blobs (local or S3/R2) are
  never automatically purged; evidence retention schedules are an operator
  decision.
- **Answer suggestions:** Questionnaire suggestions use deterministic stemmed
  term overlap over your approved Answer Library, not an LLM, and never
  auto-fill answers.
- **Single-node deployment default:** `deploy/compose.yaml` targets one Linux
  VM with Postgres 16. Using S3/R2 (`NULLEXPERT_STORAGE_BACKEND=s3`) decouples
  evidence files from local disk when moving toward multi-instance setups.
- **Global user email uniqueness:** `users.email` is unique across a Postgres
  cluster; cross-org ID collisions are handled safely via savepoint retry.
