# Implementation roadmap

Every item below already exists as an open item in `docs/ai/CURRENT_STATE.md`
("Recommended priorities" / "Additional product gaps"); this roadmap only
sequences them. No new scope is introduced.

## Phase 0 — decisions

- Owner resolves `D-001` through `D-005` in `01-executive-decision-brief.md`.
- Definition of done: each decision recorded as its own ADR status change
  under `docs/architecture/adr/`.

## Phase 1 — truth-boundary and governance hardening

- Audit every screen that renders a check state; ensure demo-vs-real is
  visually unambiguous, not just present in the API response.
- Commission QSA/compliance-owner review of `controls_catalog.json`
  (superseded by `catalogs/`, see `catalogs/index.json`).
- Decide the fate of `entra_password_policy`: implement and register it, or
  remove the catalog declaration.
- Definition of done: no screen implies a real vendor check ran when
  `check_runs.trigger != 'demo'` check fails; catalog review completed or
  scheduled with a named owner and date.

## Phase 2 — prototype gating

- Gate Roadmap, Reports, AI inventory, Assets, Privacy, and the policy
  builder to Demo Login, or add a persistent "prototype" badge visible in
  the real deployment.
- Definition of done: a real-deployment session cannot reach an
  unlabeled prototype surface.

## Phase 3 — infrastructure loose ends

- Initialize git for this directory (ADR-004); first commit is the current
  working tree as-is.
- Reconcile documented ports (5001/5173) against `scripts/nullexpert.sh`'s
  8444/8443.
- Definition of done: `git log` exists and is non-empty; port documentation
  matches script behavior with no discrepancy.

## Phase 4 — remaining hardening

- Replace Assets' hardcoded coverage numbers with derived data, or keep
  them but label explicitly as illustrative (matches the pattern already
  used elsewhere in NullExpert for demo data).
- Add a React error boundary; restrict or remove public production source
  maps.
- Definition of done: `scripts/nullexpert.sh verify` still passes; no new
  hardcoded claim is introduced anywhere in the codebase.

## Explicitly not phased `[FUTURE OPTION]`

New check modules beyond `entra_password_policy`, multi-tenant isolation,
a public Trust Center, and any new prototype surface. These require a
separate, evidence-driven decision, not inclusion by default in this
roadmap.
