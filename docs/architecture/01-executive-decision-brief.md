# Executive decision brief

## Current state (verified, `[DOCS-AI]`)

1. NullExpert is a local-first PCI DSS compliance and trust operations platform:
   React 19 SPA + Python stdlib HTTP server + SQLite, no external cloud
   dependency required to run.
2. Real authentication (scrypt, HttpOnly session cookie, lockout, optional
   SSO/email reset) protects two isolated environments (Demo Login, a real
   deployment) on one running server.
3. 136 `/api/v1` routes back a fully persistent application datastore
   (policies, controls, personnel, vendors, risks, audits, Trust Center,
   etc.), each mutation audited.
4. A separate, append-only evidence pipeline registers six real check
   modules against Entra ID, GitHub, and Cloudflare; a seventh
   (`entra_password_policy`) is declared but not implemented.
5. No registered check has ever recorded a real (non-demo) run in this
   workspace. Everything currently "passing" is demo evidence.
6. `controls_catalog.json` (superseded by `catalogs/`, see
   `catalogs/index.json`) models PCI DSS v4.0.1 across 128 controls and is
   not yet QSA-reviewed.
7. Several surfaces (Roadmap, Reports, AI inventory, Assets, Privacy, policy
   builder) are local, non-account-aware prototypes mixed into an otherwise
   real product, with no visual gate separating them from Demo Login.
8. Repository has no `.git`; there is no version control, branching, or
   release history mechanism today.
9. Test coverage is substantial (129 frontend, 349 backend) and is run via
   `scripts/nullexpert.sh verify`, but passing tests do not close any of the gaps
   above — none of those paths are covered by the suite.
10. Documented ports (5001/5173) and the ones `scripts/nullexpert.sh` actually
    uses (8444/8443) disagree; this has been open since at least 2026-08-29.

## Recommended target state

NullExpert should continue as the two-environment, evidence-plus-application
model already built, hardened along four axes rather than expanded in
scope: (a) close the truth-boundary gaps that let a demo surface be
mistaken for a verified one, (b) get the catalog QSA-reviewed before any
audit reliance, (c) put this directory under version control, (d) resolve
the port and Assets-hardcoding loose ends already on record. No new product
surface, framework, or integration is proposed here.

## Why this is proportionate

The platform's differentiated, hard-to-fake value is the append-only
evidence pipeline and the truthful state labeling (`declared_only` /
`registered` / `configured` / `check_failed` / `verified`). That value is
undermined, not enhanced, by adding more prototype surfaces before the
existing ones are gated or QSA-reviewed. The gaps below are the correct next
investment, not new features.

## What should not be built now `[FUTURE OPTION]`

- Additional check modules beyond finishing `entra_password_policy`.
- Multi-tenant isolation beyond the current two-environment split.
- A public, unauthenticated Trust Center.
- Any new prototype surface (Roadmap/Reports/etc. already exist; do not add
  more before gating the existing ones).

## Top five decisions requiring owner approval

- `D-001` — Initialize a git repository for this directory (see ADR-004).
- `D-002` — Commission a QSA (or qualified internal compliance owner) review
  of `controls_catalog.json` before any assessment relies on it.
- `D-003` — Gate Roadmap/Reports/AI inventory/Assets/Privacy/policy builder
  behind the Demo Login environment only, or explicitly label them
  "prototype" in the real-deployment UI if gating is deferred.
- `D-004` — Reconcile documented ports (5001/5173) against
  `scripts/nullexpert.sh`'s 8444/8443 and update whichever is wrong.
- `D-005` — Decide whether Assets keeps hardcoded coverage numbers or is
  rebuilt on derived data before it is shown to a real customer.

## Top five risks

- `R-001` — A real customer or auditor could mistake demo evidence for a
  verified check result if `check_runs.trigger` is not surfaced clearly
  enough in the UI today. Severity: high, likelihood: medium.
- `R-002` — The 128-control catalog has not been QSA-reviewed; wording or
  mapping errors could misrepresent PCI DSS v4.0.1 scope. Severity: high.
- `R-003` — No git history means no rollback, blame, or review trail for any
  change, including security-relevant ones. Severity: medium, ongoing.
- `R-004` — Assets' hardcoded coverage numbers overstate real posture if
  shown outside Demo Login. Severity: medium.
- `R-005` — Public production source maps expose implementation detail.
  Severity: low-medium.

## One-page phased roadmap

See `05-implementation-roadmap.md`.

## Estimated monthly operating cost

Not applicable in the current form: NullExpert runs entirely locally (Python
stdlib HTTP server, local SQLite, no managed cloud services, no third-party
SaaS billing observed in config). `[VERIFIED]` against `docs/ai/PROJECT_CONTEXT.md`
architecture section, which names no paid external dependency. If/when this
moves to a hosted deployment, that decision needs its own cost model; it is
out of scope here as a `[FUTURE OPTION]`.
