# Contributing to Vestra

Thank you for your interest in contributing to Vestra. This guide covers local
setup, repository conventions, adding connectors or checks, and submitting pull
requests.

All contributors are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Prerequisites

- Python 3.9 or newer (CI and Docker use Python 3.13)
- Node.js 24 LTS (see `frontend/.nvmrc`)
- Docker with Compose v2 (for local PostgreSQL containers or quick evaluation)

## Local Development Setup

Use `./vestra` (or the backwards-compatible `./nullexpert` script) at the
repository root:

```bash
./vestra doctor    # verify Python, Node, npm, lsof, and catalog index
./vestra install   # create .venv with psycopg and install frontend + site deps
./vestra demo      # start dev Postgres (7777), seed a demo org, start console + API
./vestra status    # check running services and databases
./vestra stop      # stop services and databases (preserves dev data)
```

For a one-command containerized local evaluation (no local Python/Node setup):

```bash
docker compose up --build
```

Then open <http://127.0.0.1:8080>. See `docker-compose.yml` for local evaluation
details and `docs/DEPLOY.md` for production deployment.

## Verification

Run the full local verification suite before opening a pull request:

```bash
./vestra verify
```

Or run targeted suites while iterating:

```bash
# Backend tests (requires test Postgres on 127.0.0.1:5433 via `./vestra db start`)
.venv/bin/python -m unittest tests/test_integrations.py tests/test_permissions.py

# Frontend checks
npm --prefix frontend run typecheck
npm --prefix frontend test
npm --prefix frontend run build
npm --prefix frontend run budget

# Public site truth, copy, and link checks
npm --prefix site test
npm --prefix site run build
npm --prefix site run test:dist
npm --prefix site run links
```

## Engineering Rules

1. **Preserve the truth boundary.** Demo data and demo check runs must always be
   labeled as demo and must never count toward real control readiness or audit
   evidence.
2. **Keep connectors strictly read-only.** Evidence checks must only read
   configuration or posture state (GET or read-only query APIs), enforce HTTPS,
   refuse redirects, and use SSRF validation for user-supplied hosts or URLs.
3. **Zero secrets in the repo.** Never commit credentials, tokens, real customer
   evidence, `.env` files, or `config/config.yaml`. Use synthetic dummy strings
   in tests.
4. **Declare every API route.** Every `/api/v1` route must be registered in
   `src/api/route_permissions.py`. If permissions or route access change,
   regenerate the golden matrix:
   ```bash
   REGEN_ROUTE_ACCESS=1 .venv/bin/python -m unittest tests/test_route_access_golden.py
   ```
5. **Least-privilege SQL migrations.** Never grant `ALL` to `nullexpert_app`.
   Grant only the explicit DML privileges required and enable `FORCE ROW LEVEL
   SECURITY` on org-scoped tables.
6. **Product copy style.** Do not use em dashes in product copy, UI labels,
   catalog text, or public site prose. Keep copy direct, factual, and honest.
7. **Bundle budgets and strict TypeScript.** Keep frontend changes strictly
   typed with Zod validation at API boundaries and within `frontend/bundle-budget.json`.

## Adding a New Connector or Automated Check

1. Create a self-contained provider plugin in `src/integrations/providers/<provider_id>.py`
   exporting `SPEC` (`ProviderSpec` with adjacent `id` and `name`), `SETUP_SCHEMA`,
   `build_client`, `DemoClient`, and `probe_connection`.
2. Add check module(s) in `src/checks/<check_module>.py` returning canonical
   `CheckResult` objects with deterministic demo coverage and structured entity
   findings.
3. Register the provider and check mappings in `src/integrations/registry.py`
   (`PROVIDERS` and `CHECK_PROVIDERS`) and `src/runner.py` (`CHECK_REGISTRY`).
4. Map the check module(s) to the applicable controls in `catalogs/pci_dss.json`
   and `catalogs/soc2.json` (`check_modules`).
5. Update `site/src/data/claims.ts`, `site/src/data/connectorMeta.ts`, and
   `site/test/` so the public site truth tests remain synchronized.
6. Add unit tests covering pass, fail, missing credentials, API error, and demo
   execution paths.

## Submitting a Pull Request

- Keep pull requests focused and include tests for new behavior or bug fixes.
- Fill out `.github/pull_request_template.md`.
- Note: files under `docs/ai/` are maintainer memory files; external contributors
  do not need to edit them unless asked during review.
- By submitting a contribution, you agree that it will be licensed under the
  Apache License, Version 2.0 (see `LICENSE`).
