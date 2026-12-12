# Existing-system audit

Labels: `KEEP`, `HARDEN`, `REPLACE LATER`, `REMOVE`, `NEEDS DECISION`.

## Authentication and sessions

- Real scrypt-hashed login, HttpOnly/SameSite=Lax cookie, 12h sliding
  expiry, 15 min lockout after 8 failures. — `KEEP`
- Generic OIDC SSO connector, config-driven, first-sign-in links by email or
  provisions if `allow_signup`. — `KEEP`
- Seeded users share a labeled dev-only password; `passwd` CLI sets real
  passwords. — `KEEP`
- Two environments (Demo Login, real deployment) routed by
  `{environment_id}.{token}` cookie prefix, one server, separate stores. —
  `KEEP`, but see `NEEDS DECISION` below on gating prototype surfaces per
  environment.

## Evidence and check pipeline

- Six registered checks (`entra_mfa_coverage`, `entra_conditional_access`,
  `entra_privileged_roles`, `entra_stale_accounts`, `github_branch_protection`,
  `cloudflare_tls_minimum`), append-only DB rows, SHA-256 evidence
  snapshots. — `KEEP`
- `entra_password_policy` declared in catalog, not implemented. —
  `NEEDS DECISION`: finish it or remove the catalog declaration; an
  unimplemented declared control is a truth-boundary risk on its own.
- No check has ever run non-demo. — `HARDEN`: the UI must make
  `check_runs.trigger` impossible to miss wherever a check state is shown.

## Application platform (`/api/v1`)

- 136 routes, 35 tables, 9 migrations, audit event per mutation. — `KEEP`
- Policies, Controls, Frameworks, Documents, Audits, Personnel, tasks,
  access requests, vulnerabilities, vendors, risks, answer library,
  questionnaires, Trust Center: fully persistent, server-enforced. — `KEEP`

## Frontend surfaces

- Dashboard, My work, Knowledge base, Tests, Integrations, Monitoring,
  Compliance, Customer trust, Risk & vendors, Administration: real,
  derived-data pages. — `KEEP`
- Roadmap, Reports, AI inventory, Assets, Privacy, policy builder: local
  demo/prototype state, not account-aware. — `NEEDS DECISION` (gate to Demo
  Login, or label explicitly in the real environment; see D-003).
- Assets' hardcoded coverage numbers. — `REPLACE LATER` once a real data
  source exists; do not delete the page, do not leave the hardcoded claim
  unlabeled.
- Sidebar 12-row, 5-group structure (KLR-069), collapsed-rail flyout
  missing. — `KEEP` core structure; flyout is `FUTURE OPTION`.

## Security surface

- Public production source maps. — `HARDEN`: disable source map publishing
  or restrict access.
- No React error boundary. — `HARDEN`.
- Authorization limited to four roles within an environment, no
  object-level authorization beyond that. — `HARDEN` before any
  external/customer-facing exposure; `NEEDS DECISION` on scope/timing.

## Infrastructure

- No `.git` in this directory. — `NEEDS DECISION` (D-001); recommend `KEEP`
  as local-only rather than `REMOVE`, but version control should exist.
- Port documentation (5001/5173) vs. script reality (8444/8443). —
  `NEEDS DECISION` (D-004): pick one, fix the other.

## Testing

- 129 frontend + 349 backend tests, run via `scripts/nullexpert.sh verify`. —
  `KEEP`. Explicitly does not cover: QSA accuracy of the catalog, real
  provider connectivity, the prototype-surface gating gap, or Assets'
  hardcoded values. Document this scope limit anywhere test results are
  reported.

## Documentation

- `docs/ai/*.md` mandatory-reading/closeout system. — `KEEP`, unaffected by
  this package; this package is additive, not a replacement.
