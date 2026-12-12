# Public site deploy (`site/`, Cloudflare Worker)

The Vestra public website is the standalone Astro project in `site/`. It deploys
as a Cloudflare Worker (`vestra-site`, configured in `site/wrangler.toml`) that
serves static assets from `site/dist/` and the contact form endpoint
`POST /api/request`. The console in `frontend/` is deployed separately and
serves no marketing pages.

## Before you deploy

1. Replace placeholder domains (`vestra.example` / `app.vestra.example`) in
   `site/wrangler.toml`, `site/src/data/site.ts`, `site/src/pages/privacy.astro`,
   `site/src/pages/terms.astro`, and `site/scripts/gen-og.ts` (then re-run
   `npm --prefix site run og`) with your real production domain.
2. Complete legal review of `TERMS_SECTIONS` (`PENDING_LEGAL_REVIEW` in
   `site/src/data/site.ts`) before treating `/terms` as final.
3. Verify all Live claims in `site/src/data/claims.ts` match `catalogs/`,
   `src/runner.py`, and `src/integrations/registry.py` (enforced automatically
   during `prebuild`).

## Check and build

```bash
cd site
npm ci
npm test                                  # truth, copy, contrast, and handler tests
ASTRO_TELEMETRY_DISABLED=1 npm run build  # prebuild tests, astro check, astro build, dist/_headers
npm run test:dist                         # verify built dist/ output and CSP headers
npm run links                             # verify all internal links
```

## Deploy

```bash
cd site
ASTRO_TELEMETRY_DISABLED=1 npm run build
npx wrangler deploy
```

`site/wrangler.toml` disables `workers_dev` and `preview_urls`, routing only the
configured custom domains. Run `npx wrangler login` once to authenticate the
Wrangler CLI.

Set Worker secrets from `site/` (never commit secret values):

```bash
cd site
npx wrangler secret put RESEND_API_KEY
npx wrangler secret put CONTACT_TO
```

After deploying, submit a test form request and confirm delivery.

## Rollback

```bash
cd site
npx wrangler deployments list
npx wrangler rollback <version-id>
```

## Form endpoint

Forms submit to `POST /api/request` (kinds: `demo`, `pilot`, `design_partner`,
`investor`, `contact`, `interest`), rate-limited to 5 requests per 60 seconds
per IP via the Cloudflare `REQUEST_LIMITER` binding.

- Portable Web-standard handler: `site/server/core/requestHandler.ts`
- Cloudflare Worker adapter: `site/server/adapters/cloudflare.ts`

Deploying on another host requires only a thin adapter calling
`site/server/core/requestHandler.ts`.

## Local testing

```bash
cd site
cp .dev.vars.example .dev.vars   # gitignored; holds local secret names
npx wrangler dev --ip 127.0.0.1 --port 8787
```

Set `ALLOW_LOCAL_ORIGINS=true` in `site/.dev.vars` for local testing only. Never
enable it in production.

## Optional: Cloudflare Workers Builds

To deploy automatically from your repository on pushes to the default branch,
connect your repository under Cloudflare Dashboard -> Workers & Pages ->
`vestra-site` -> Settings -> Builds:

- **Root directory:** `site`
- **Build command:** `npm ci && ASTRO_TELEMETRY_DISABLED=1 npm run build`
- **Deploy command:** `npx wrangler deploy`
- **Watch paths:** `site/*`

Because `prebuild` executes the truth and copy tests first, any out-of-sync Live
claim fails the build before deployment.

## CI

`.github/workflows/site.yml` runs `npm test`, `npm run build`,
`npm run test:dist`, and `npm run links` on pushes to `main`/`master`, pull
requests, and manual dispatches whenever `site/**`, `catalogs/**`,
`src/runner.py`, `src/integrations/**`, `src/mcp_server/**`,
`src/appstore/monitors.py`, `src/appstore/common_controls.py`,
`docs/ai/DECISIONS.md`, or `.github/workflows/site.yml` change.
