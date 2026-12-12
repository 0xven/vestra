# Data & tenancy foundation — design spec

Status: Approved for planning
Date: 2026-09-03
Sub-project 1 of 6 in the Fides production-SaaS rebuild (see "Rebuild program" below).

## Rebuild program context

The user has decided to rebuild Fides (currently a local-first, single-tenant
prototype — see `docs/ai/PROJECT_CONTEXT.md`) into a production-grade,
multi-tenant SaaS product, with a framework-agnostic compliance catalog
(PCI DSS plus others, not PCI-only) and a real connector framework for
integrations (encrypted credential vault, job-based scheduling, expanding
beyond the current three providers).

The full rebuild was decomposed into six sub-projects, each to be
independently specced and planned:

1. **Data & tenancy foundation** — this document.
2. Framework-agnostic compliance model (catalog schema, control-to-check
   mapping, evidence model generalized beyond PCI).
3. Connector framework & job queue (credential vault, connector SDK,
   scheduler/webhooks, provider catalog expansion).
4. API & app tier rebuild (replace the stdlib HTTP server with a real
   framework, caching layer, reverse proxy/gateway).
5. Frontend integration & remaining prototype surfaces (wire the SPA to the
   new backend; resolve fate of Roadmap, Reports, AI inventory, Assets,
   Privacy, Policy Builder).
6. Deployment/ops (CI/CD, observability, secrets management, horizontal
   scaling).

Sub-projects 2 through 6 are out of scope for this document and will each get
their own spec once this one is implemented or far enough along to build on.

## Problem

Today's data layer cannot support multiple customer organizations:

- Two separate SQLite files (`data/fides_app.db` for application records,
  `data/pci_mvp.db` for evidence), each single-tenant.
- Tenancy is faked via a hardcoded `Environment` concept in
  `src/dashboard/app.py` (a permanent "Demo Login" environment plus one "real
  deployment" environment) rather than real per-customer organizations.
- No table carries an org identifier; nothing prevents cross-tenant data
  mixing because there is only ever one tenant per environment.
- SSO configuration is a single global `sso:` block in `config.yaml`, not
  something a customer organization can configure for itself.

## Goals

- Introduce a real `org` (tenant) concept that every application and
  evidence record belongs to.
- Enforce tenant isolation at the database layer (Postgres Row-Level
  Security) as defense-in-depth behind existing app-layer checks.
- Preserve the append-only guarantee for evidence tables, now enforced by
  Postgres grants rather than a separate file.
- Preserve the existing, already-solid single-tenant auth mechanics (scrypt
  hashing, `HttpOnly` session cookie, lockout, generic OIDC SSO, emailed
  password reset) and extend them to be org-scoped.
- Retire the hardcoded Demo/real `Environment` split entirely; a demo
  experience, if still wanted, becomes an ordinary seeded org.
- Move off SQLite onto Postgres.

## Non-goals

- Migrating any existing SQLite data. This is a clean-slate rebuild; current
  data is explicitly demo/sample-tagged (`origin='sample'`) and the schema
  shape is being replaced anyway. Old SQLite files remain on disk,
  untouched, as a read-only historical artifact if ever needed.
- Redesigning the compliance catalog, connector framework, API framework, or
  frontend. Those are sub-projects 2 through 5.
- Deciding whether to keep custom auth vs. adopt a managed identity provider
  (Auth0/WorkOS/Clerk) long-term — the decision for this sub-project is to
  extend the current custom auth with org scoping; revisiting a managed IdP
  is possible later but is not part of this spec.

## Design

### Tenant isolation model

Single shared Postgres database, single schema, shared tables. Every
tenant-scoped table carries an `org_id uuid not null references org(id)`
column.

Isolation is enforced twice:

1. **App layer (primary)**: every query and handler filters explicitly by
   the `org_id` resolved from the caller's session, exactly as today's
   handlers already filter by other keys. This is the enforcement path in
   normal operation.
2. **Postgres Row-Level Security (defense-in-depth)**: every tenant-scoped
   table has `ROW LEVEL SECURITY` enabled with a policy of the form
   `USING (org_id = current_setting('app.current_org')::uuid)`. Every
   request sets `SET LOCAL app.current_org = '<org_id>'` at the start of its
   database transaction. If an app-layer filter is ever accidentally
   dropped, RLS still prevents cross-tenant rows from being returned or
   written.

Evidence and application records continue to live in logically distinct
tables within the **same** Postgres schema (not separate schemas, not
separate databases). The append-only guarantee for evidence tables
(`check_runs`, evidence snapshot metadata) is enforced by Postgres table
grants: the application's database role has `INSERT, SELECT` but not
`UPDATE, DELETE` on evidence tables, matching the existing convention but
making it a database-enforced guarantee instead of an app-code convention
enforced only by not calling certain functions.

### Schema changes

- New `org` table: `id (uuid, pk)`, `name`, `plan_tier`, `created_at`.
- `users` gains `org_id (uuid, not null, fk -> org.id)`. Email stays globally
  unique (one user belongs to exactly one org — matches the approved
  "extend current design" auth approach; a person needing access to two
  orgs would need two accounts, which is an acceptable limitation for this
  sub-project).
- Role assignment becomes org-scoped: the current global role enum on
  `users` is replaced by an org-scoped role (still stored per-user, since a
  user belongs to exactly one org, so no separate membership table is
  needed yet).
- New `sso_config` table, one row per org: `org_id`, `provider`,
  `client_id`, `client_secret_ref` (a reference into server-side secret
  storage, never the raw secret in this table), `allow_signup`. Replaces the
  global `sso:` block in `config.yaml`.
- Every existing appstore table (policies, controls, framework readiness,
  evidence documents, personnel, security tasks, access requests,
  vulnerabilities, vendors, assessments, risks, answer library,
  questionnaires, audit_events, Trust Center publication state, and any
  other org-owned record) gains `org_id (uuid, not null, fk -> org.id)` plus
  an RLS policy.
- Evidence tables (`check_runs`, evidence snapshot rows) gain `org_id` and
  an RLS policy, plus the append-only grant restriction described above.
- The `Environment` class and its permanent "Demo Login" / "real deployment"
  split in `src/dashboard/app.py` are deleted. A demo experience, if wanted
  later, is simply a seeded `org` row like any other tenant — out of scope
  to decide here.

### Session and request flow

- The session cookie's existing shape (`{environment_id}.{token}`) is
  replaced by an opaque session token whose server-side record carries
  `org_id` and `user_id`. There is no environment segment.
- Login resolves the user by email (globally unique), verifies password (or
  completes SSO using that user's org's `sso_config` row), and creates a
  session tied to that user's `org_id`.
- At the start of every authenticated request's database transaction, the
  server runs `SET LOCAL app.current_org = '<org_id from session>'` before
  any other query, so RLS applies for the remainder of that transaction
  automatically.
- No endpoint accepts a client-supplied org identifier for read/write scope
  — org context always comes from the resolved session, never from a
  request parameter, header, or body field.
- A session whose `org_id` no longer resolves to an existing `org` row
  (e.g. a deleted organization) fails closed: treated as an invalid session,
  401.

### Migrations

- The current hand-rolled Python migration runner style (`0001_*.sql`
  through `0009_*.sql`) is kept as the mechanism (dependency-light, already
  understood, no new tooling dependency needed) but re-targeted at
  Postgres: SQL migration files run in order by a small Python runner using
  `psycopg`.
- A single new initial migration for this sub-project creates the `org` and
  `sso_config` tables, adds `org_id` plus RLS policies to every existing
  appstore and evidence table, and drops the environment-related columns/
  logic that the `Environment` class relied on.
- No data migration step. Fresh Postgres database, no import from the old
  SQLite files.

### Testing

- Org-isolation test added per appstore table: seed two orgs with
  identically shaped data, assert that org A's queries never return org B's
  rows, run once with the app-layer filter intentionally removed to confirm
  RLS alone still blocks the leak (this is the specific regression RLS
  exists to catch).
- Auth tests extended: login resolves the correct org, session carries
  `org_id`, a session for a deleted org is rejected, SSO uses the correct
  org's `sso_config` row.
- Existing `unittest`-based test suite ported from SQLite-specific driver
  calls and WAL-mode assumptions to `psycopg` against a real (test) Postgres
  instance.
- Migration test: running all migrations against a fresh Postgres database
  succeeds and produces the expected schema with RLS enabled on every
  tenant-scoped table.

## Open questions carried forward (not blocking this spec)

- Whether a managed identity provider (Auth0/WorkOS/Clerk) ever replaces the
  custom auth system — explicitly deferred, not decided here.
- Whether/how a sales-demo org is seeded and reset — deferred to whenever a
  demo experience is actually needed; not required for this sub-project.
- Postgres hosting choice (managed service vs. self-hosted) — an
  operational decision that belongs to sub-project 6 (deployment/ops).
