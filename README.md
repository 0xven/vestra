# Vestra

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/0xven/vestra/actions/workflows/ci.yml/badge.svg)](https://github.com/0xven/vestra/actions/workflows/ci.yml)

**Open-source, proof-gated continuous compliance, risk, and customer trust for
PCI DSS v4.0.1 and SOC 2.**

Vestra is a multi-tenant compliance workspace combining automated checks,
controls, evidence, policies, audits, risks, vendors, people, privacy
operations, questionnaires, a public Trust Center, and bidirectional Model
Context Protocol (MCP) integration. Everything runs on PostgreSQL with
`FORCE ROW LEVEL SECURITY` and an append-only audit and evidence trail. Every
figure on screen is derived from records on read, and demo data is always
explicitly labeled as demo.

> **Truth boundary.** Vestra implements and registers **36 live server-backed
> connectors** and **73 automated check modules** evidencing **33 PCI DSS
> v4.0.1 controls** and **14 SOC 2 Trust Services Criteria**, alongside **19
> internal control monitors**. Every connector ships with a deterministic demo
> client for local testing and evaluation. "Registered" means the provider
> client and check module are implemented and unit-tested, not that they have
> verified your vendor tenant. Demo runs are recorded with `trigger = 'demo'`,
> never count as audit proof, and are refused in production mode.

---

## Contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [MCP quickstart](#mcp-quickstart)
- [Connectors and automated checks](#connectors-and-automated-checks)
- [Deploy to production](#deploy-to-production)
- [Security model](#security-model)
- [Testing and CI](#testing-and-ci)
- [Documentation](#documentation)
- [Contributing and license](#contributing-and-license)

## What it does

| Area | Highlights |
| --- | --- |
| **Frameworks and controls** | PCI DSS v4.0.1 (128 controls across 12 families) and AICPA 2017 Trust Services Criteria for SOC 2 (all 61 criteria across 5 categories, 2022 revised points of focus) driven from `catalogs/`. A control counts as implemented only when a current document, an approved policy, a passing non-demo check, or a passing real-data control monitor proves it. |
| **Common controls** | Cross-framework Common Controls ("test once, satisfy many") mapping shared controls across PCI DSS and SOC 2 with aggregated readiness. |
| **Unified Continuous Tests Engine** | Merges all 73 automated vendor checks and 19 internal control monitors with per-entity findings, remediation steps, time-boxed entity snoozes, production-available custom test definitions (`/monitoring`), and background job execution. |
| **36 live connectors and integration ops** | Schema-driven connector setup, live read-only connection probes, per-connector sync schedules (`hourly`, `every_6h`, `daily`), HMAC-SHA256 webhook ingestion that enqueues provider sync jobs, and outbound Slack drift alerts and Jira remediation tickets. |
| **Bidirectional MCP (`2025-03-26`)** | **Inbound MCP server** over Streamable HTTP (`/api/v1/mcp`) and local `stdio` (`vestra-mcp` / `python3 -m src.mcp_server.stdio`) exposing **15 tools** (11 `read_only`, 4 `compliance_ops`), **6 static resources**, **4 resource templates**, and **4 prompts**, scoped per org with SHA-256-hashed `vst_mcp_...` tokens. **Outbound `mcp` connector** to federate read-only compliance evidence from external HTTPS MCP servers with strict read-only tool guards and federation loop protection. |
| **Evidence and object storage** | Evidence documents with derived expiry and renewal, content-addressed file attachments (PDF, images, spreadsheets, docs) verified by SHA-256 on read, backed by local disk or built-in zero-dependency AWS S3 / Cloudflare R2 / MinIO SigV4 `FileStore`. |
| **Audits and Evidence Package ZIP** | Audit periods, information requests with evidence gates, historical non-demo observation sampling, PBC request seeding, scoped external reviewer access (`audits:review_assigned`), and deterministic Audit Evidence Package ZIP export (`MANIFEST.json`, `SHA256SUMS.txt`, verified files, non-demo snapshots). |
| **Trust Center and NDA workflow** | Public Trust Center at `/trust/{slug}` publishing live references (not copies), clickwrap NDA acceptance, buyer access request queue, and SHA-256-hashed expiring share tokens. |
| **Policies, risk, vendors, people** | Versioned policy lifecycle with segregation of duties, attestation, and 8 original Policy Builder templates; risk register with derived scores; vulnerability SLA tracking; vendor assurance documents; personnel onboarding/offboarding checklists, access grants, CSV import, and access reviews. |
| **SOC 2 operating records** | SOC 2 Type 1 / Type 2 program scoping, DC 200 system description (DC1 to DC9, CUECs, subservice orgs, Markdown export), incidents, and continuity exercises. |
| **India privacy operations** | Regulator notification clocks (CERT-In, RBI, SEBI, DPDP; rules ship unverified until counsel confirms) and DPDP versioned notices, HMAC-keyed consent ledger, and rights-request inbox (`/regulatory-clocks`, `/privacy/rights`, `/privacy/notices`). |
| **OpenAPI 3.1 and daily work** | Live OpenAPI 3.1.0 spec at `GET /api/v1/openapi.json`, derived program dashboard (`/dashboard`), personal queue (`/overview`), notification bell, SMTP daily digests, compliance calendar with `.ics` export, custom RBAC roles, and OIDC SSO with optional per-org scoping and group-to-role mapping. |

## Architecture

```mermaid
flowchart LR
    Browser["React 19 SPA<br/>Vite, TanStack Query, Zod"] -->|"/api/v1 (HttpOnly session)"| API
    Agents["AI Agents / IDEs<br/>MCP 2025-03-26"] -->|"/api/v1/mcp (vst_mcp_ token) or stdio"| MCP
    Visitor["Public visitor"] -->|"/trust/{slug}"| API
    subgraph Server["Python stdlib HTTP server (zero web framework)"]
        API["Strict Router<br/>route_permissions.py"] --> Modules["Domain modules<br/>src/appstore/*"]
        MCP["MCP Server<br/>src/mcp_server/*"] --> Modules
        Worker["Background Worker & Runner<br/>src/jobs/* + src/runner.py"] --> Connectors["36 Read-Only Connectors<br/>src/integrations/providers/*"]
    end
    Modules -->|"nullexpert_app role, FORCE RLS"| PG[("PostgreSQL 16")]
    Worker --> PG
    Modules --> Store[("FileStore<br/>Local disk or S3/R2 SigV4")]
    Connectors -->|"HTTPS, SSRF-guarded, pgcrypto creds"| Vendors["Cloud, IdP, CI, EDR, MDM, HRIS, External MCP"]
```

- **Backend:** Python standard library HTTP server (`ThreadingHTTPServer`), zero web
  framework, single runtime dependency (`psycopg[binary]==3.3.5`).
- **Database:** PostgreSQL 16 with versioned migrations (`0000` to `0059`),
  `FORCE ROW LEVEL SECURITY` per organization (`SET LOCAL app.current_org`),
  bounded connection pooling with `DISCARD ALL`, and a non-superuser runtime role
  (`nullexpert_app`, no `BYPASSRLS`, no `TRUNCATE`, append-only `audit_events`
  and `evidence_snapshots`).
- **Frontend:** React 19, strict TypeScript, Vite 8, Tailwind CSS 4, Base UI,
  TanStack Query, Zod boundary validation, self-hosted Figtree Variable font
  (SIL OFL 1.1), and enforced gzip bundle budgets.
- **Public website:** Standalone Astro site under `site/` with automated truth
  tests verifying every Live claim against `catalogs/` and `CHECK_REGISTRY`.

*Backwards compatibility note:* The user-facing product name is **Vestra**.
Internal infrastructure identifiers (`NULLEXPERT_*` environment variables,
`nullexpert_app` database role, `nullexpert_session` cookie, and `./nullexpert`
alongside `./vestra`) remain unchanged so existing deployments upgrade cleanly.

## Quick start

### Option A: One-command local evaluation with Docker Compose

No local Python or Node installation required. Requires Docker with Compose v2:

```bash
docker compose up --build
```

Open <http://127.0.0.1:8080> once the `app` container is healthy. Then create
your first administrator (or seed a demo organization):

```bash
docker compose exec app bootstrap \
  --org-name "My Organization" \
  --admin-email admin@example.com \
  --admin-name "Admin User"
```

> `docker-compose.yml` is strictly for **local evaluation** on loopback HTTP
> (`127.0.0.1:8080`). For production deployment over HTTPS, use
> `deploy/compose.yaml` (see [docs/DEPLOY.md](docs/DEPLOY.md)).

### Option B: Full local development stack

Prerequisites: Python 3.9+ (3.13 recommended), Node 24 LTS (`frontend/.nvmrc`),
and Docker for local PostgreSQL containers.

`./vestra` (wrapping `./nullexpert` and `scripts/nullexpert.sh`) drives the
entire local stack:

```bash
./vestra doctor     # verify Python, Node, npm, lsof, and catalog index
./vestra install    # create .venv with psycopg, install frontend and site deps
./vestra demo       # start dev Postgres (7777), seed a demo org, start console + API + site
./vestra status     # service states, ports, and database health
./vestra stop       # stop services and databases (dev data is kept; --keep-db leaves DBs up)
./vestra verify     # run frontend, backend, AI context, and site checks
```

Open <http://127.0.0.1:8443> for the console (API on `8444`, public site preview
on `4321`). To skip demo data, create a clean organization and admin directly:

```bash
.venv/bin/python -m src.appstore.cli create-org "Your Company"
.venv/bin/python -m src.appstore.cli create-admin you@example.com "Your Name" --org <org-id>
```

For frontend UI work without a backend, run `npm --prefix frontend run dev` and
open any route with `?preview=1` (add `&as=auditor` to preview another role).
See [RUNBOOK.md](RUNBOOK.md) for all local commands, ports, SSO, SMTP, and
scheduled jobs.

## MCP quickstart

Vestra implements the Model Context Protocol (`2025-03-26`, backwards-compatible
with `2024-11-05`) over both **Streamable HTTP** and **local `stdio`**.

1. Sign in to the console and open **Integrations -> MCP Studio**
   (`/integrations/mcp`) to mint a scoped token (`read_only` or
   `compliance_ops`; tokens use the `vst_mcp_...` prefix and are stored as
   SHA-256 hashes under org RLS).
2. Copy the ready-to-use client configuration from MCP Studio (templates
   provided for `claude_desktop`, `claude_code`, `cursor`, `antigravity`,
   `vscode`, and `stdio`).

Example Streamable HTTP client config:

```json
{
  "mcpServers": {
    "vestra": {
      "url": "https://your-vestra-host.example/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer vst_mcp_YOUR_TOKEN"
      }
    }
  }
}
```

Example local `stdio` transport:

```bash
export VESTRA_MCP_TOKEN="vst_mcp_YOUR_TOKEN"
.venv/bin/python -m src.appstore.cli mcp-stdio --token-env VESTRA_MCP_TOKEN
```

Exposed capabilities:
- **11 `read_only` tools:** `list_frameworks_readiness`, `list_failing_tests`,
  `get_test_remediation`, `list_controls_status`, `list_connectors_health`,
  `search_evidence_and_policies`, `get_audit_readiness_summary`,
  `list_common_controls`, `get_connector_setup_guide`,
  `list_monitored_resources`, `get_audit_package_manifest`
- **4 `compliance_ops` tools:** `trigger_connector_sync`,
  `create_remediation_ticket`, `test_connector_connection`,
  `create_test_exception`
- **6 resources + 4 resource templates:** `vestra://readiness`,
  `vestra://tests/failing`, `vestra://connectors`, `vestra://audits`,
  `vestra://common-controls`, `vestra://connectors/catalog`, plus
  `vestra://connectors/{provider_id}`, `vestra://tests/{test_id}`,
  `vestra://frameworks/{framework_id}`, `vestra://common-controls/{code}`
- **4 prompts:** `audit_gap_brief`, `remediation_plan`,
  `connector_onboarding_guide`, `cross_framework_gap_analysis`

## Connectors and automated checks

All **36 live connectors** and **73 registered check modules** are strictly
read-only, enforce HTTPS, refuse HTTP redirects, validate user-supplied hosts
against SSRF, and ship deterministic demo clients:

| Category | Connector (`id`) | Registered check modules |
| --- | --- | --- |
| **Cloud Infrastructure** (6) | AWS (`aws`) | `aws_iam_mfa_root`, `aws_s3_public_access`, `aws_cloudtrail_enabled`, `aws_rds_encryption` |
| | Google Cloud Platform (`gcp`) | `gcp_gcs_public_access`, `gcp_audit_logging` |
| | Microsoft Azure (`azure`) | `azure_storage_security`, `azure_activity_log_alerts` |
| | DigitalOcean (`digitalocean`) | `digitalocean_firewalls`, `digitalocean_database_security` |
| | Vercel (`vercel`) | `vercel_team_sso_access`, `vercel_project_deployment_protection` |
| | Kubernetes (`kubernetes`) | `kubernetes_rbac_cluster_admins`, `kubernetes_pod_security` |
| **Identity & Access** (6) | Microsoft Entra ID (`entra`, incl. Intune via Graph) | `entra_mfa_coverage`, `entra_conditional_access`, `entra_privileged_roles`, `entra_stale_accounts`, `entra_password_policy`, `intune_device_compliance` |
| | Okta (`okta`) | `okta_mfa_enforcement`, `okta_admin_roles`, `okta_inactive_users` |
| | Google Workspace (`gws`) | `gws_two_step_verification`, `gws_super_admins` |
| | Auth0 (`auth0`) | `auth0_mfa_policy`, `auth0_attack_protection` |
| | JumpCloud (`jumpcloud`) | `jumpcloud_user_mfa`, `jumpcloud_device_encryption` |
| | OneLogin (`onelogin`) | `onelogin_mfa_users`, `onelogin_inactive_users` |
| **Source Control & CI/CD** (4) | GitHub (`github`) | `github_branch_protection`, `github_org_two_factor`, `github_dependabot_alerts`, `github_secret_scanning` |
| | GitLab (`gitlab`) | `gitlab_branch_protection`, `gitlab_group_two_factor` |
| | Bitbucket (`bitbucket`) | `bitbucket_branch_restrictions`, `bitbucket_workspace_access` |
| | CircleCI (`circleci`) | `circleci_context_restrictions` |
| **Edge & Observability** (4) | Cloudflare (`cloudflare`) | `cloudflare_tls_minimum`, `cloudflare_waf_managed_rules`, `cloudflare_always_use_https` |
| | Fastly (`fastly`) | `fastly_tls_configuration`, `fastly_waf_and_logging` |
| | Datadog (`datadog`) | `datadog_log_indexes`, `datadog_security_monitoring` |
| | Sentry (`sentry`) | `sentry_org_security_controls` |
| **Security, EDR & CSPM** (4) | Snyk (`snyk`) | `snyk_critical_vulnerabilities`, `snyk_project_coverage` |
| | CrowdStrike (`crowdstrike`) | `crowdstrike_sensor_coverage`, `crowdstrike_open_detections` |
| | SentinelOne (`sentinelone`) | `sentinelone_agent_health` |
| | Wiz (`wiz`) | `wiz_critical_issues`, `wiz_cloud_account_scanning` |
| **Device Management (MDM)** (2) | Jamf Pro (`jamf`) | `jamf_filevault_encryption`, `jamf_endpoint_compliance` |
| | Kandji (`kandji`) | `kandji_device_encryption`, `kandji_os_compliance` |
| **People & HRIS** (2) | BambooHR (`bamboohr`) | `bamboohr_workforce_offboarding` |
| | Rippling (`rippling`) | `rippling_employee_lifecycle` |
| **Collaboration & Ops** (4) | Jira (`jira`) | `jira_change_tracking` |
| | Slack (`slack`) | `slack_workspace_security` |
| | Linear (`linear`) | `linear_change_tracking` |
| | PagerDuty (`pagerduty`) | `pagerduty_incident_response`, `pagerduty_oncall_coverage` |
| **Data & Payments** (3) | Snowflake (`snowflake`) | `snowflake_mfa_and_network_policy`, `snowflake_accountadmin_least_privilege` |
| | MongoDB Atlas (`mongodb_atlas`) | `mongodb_atlas_network_access`, `mongodb_atlas_cluster_security` |
| | Stripe (`stripe`) | `stripe_webhook_tls_security` |
| **AI & MCP Federation** (1) | External MCP Server (`mcp`) | `mcp_server_governance`, `mcp_tool_evidence_check` |

Run checks from the CLI with `.venv/bin/python -m src.runner --org <id>` (add
`--providers aws,github` to scope by connector, or `--demo` in development only).

## Deploy to production

Production runs via Docker Compose on a Linux VM (`deploy/compose.yaml`):
PostgreSQL 16, Vestra app container (non-root UID 10001, read-only rootfs,
`cap_drop: [ALL]`, resource limits), Caddy automatic HTTPS proxy with
`X-Real-IP` forwarding, daily scheduler, and nightly backup service, with
optional S3 / Cloudflare R2 SigV4 object storage for evidence files.

See **[docs/DEPLOY.md](docs/DEPLOY.md)** for installation, `deploy/.env`
configuration, `deploy/nullexpert-server.sh` operations, backups, restore, and
upgrades. The standalone public website under `site/` deploys separately as a
Cloudflare Worker (see **[docs/LANDING_DEPLOY.md](docs/LANDING_DEPLOY.md)**).

## Security model

- **Strict route authorization:** Every `/api/v1` route is declared in
  `src/api/route_permissions.py` and checked before handlers run. Golden files
  (`tests/golden/route_access.json`) pin the role-by-route matrix.
- **Database isolation:** `FORCE ROW LEVEL SECURITY` per org, non-superuser
  `nullexpert_app` role with explicit least-privilege grants (no `TRUNCATE`),
  and append-only `audit_events` and `evidence_snapshots`.
- **Credential security:** Per-org connector secrets are encrypted server-side
  with `pgcrypto` (`NULLEXPERT_CONNECTOR_SECRET_KEY`), never returned to
  browsers, and redacted from logs and errors.
- **Trusted-proxy rate limiting and CSRF hardening:** Dedicated per-IP rate
  limits on login, password reset, public Trust Center, webhooks, and MCP RPC
  (honoring `X-Real-IP` / `X-Forwarded-For` only from `NULLEXPERT_TRUSTED_PROXIES`),
  cross-site Fetch Metadata blocking, browser-bound SSO state cookies, and
  per-org SSO scoping with verified email enforcement.
- **Fail-closed production mode:** `NULLEXPERT_ENV=production` validates HTTPS
  public URL, non-default database passwords, non-superuser/non-BYPASSRLS
  runtime role, 32+ character encryption key, and S3 storage configuration
  before accepting traffic, and refuses all demo runs and seeding.

To report a security vulnerability privately, see **[SECURITY.md](SECURITY.md)**.

## Testing and CI

```bash
./vestra verify
```

Runs frontend typecheck, Vitest suite, production build, gzip bundle budget,
database migrations, backend `unittest` suite against PostgreSQL, shared context
checks, and public site truth/dist/link checks.

GitHub Actions (`.github/workflows/ci.yml` and `.github/workflows/site.yml`)
validates frontend, sharded PostgreSQL backend tests, shell scripts, Docker
Compose files, Caddyfile, container production smoke test (`deploy/smoke-test.sh`),
and public site truth tests on pushes and pull requests.

## Documentation

| Document | Purpose |
| --- | --- |
| [RUNBOOK.md](RUNBOOK.md) | Local development commands, config, SSO, SMTP, worker/CLI, and product limits |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Production VM installation, S3/R2 storage, backups, restore, and upgrades |
| [docs/LANDING_DEPLOY.md](docs/LANDING_DEPLOY.md) | Public website (`site/`) build, truth checks, and Cloudflare Worker deploy |
| [docs/README.md](docs/README.md) | Full documentation index |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting policy and security architecture |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contributor setup, connector plugin guide, and PR rules |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Third-party dependency, font, and compliance standard notices |

## Contributing and license

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and our
[Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

Vestra is licensed under the **Apache License, Version 2.0**. See
[LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for
full details. Catalog summaries are original navigation paraphrases; verify
control wording and scope with your compliance owner or auditor against the
official PCI SSC and AICPA standards before audit reliance.
