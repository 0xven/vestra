# Target architecture

No structural rewrite is proposed. The target is the current architecture,
hardened at its known seams. Diagrams are Mermaid sources under `diagrams/`.

## System context

`diagrams/system-context.mmd` — one SPA, one Python server process, two
SQLite databases (application, evidence), append-only evidence snapshots on
disk, three real provider integrations (demo-only in practice today).

## Containers

`diagrams/containers.mmd` — the server process hosts a route layer
(`/api/v1`), a dashboard aggregation endpoint, the check runner, and the
appstore (migrations + audit trail). This matches `docs/ai/PROJECT_CONTEXT.md`
`[DOCS-AI]` and is not being changed.

## Environment routing

`diagrams/environment-routing.mmd` — Demo Login and the real deployment are
two fully separate database pairs behind one server process, selected once
at login by which environment's `users` table contains the email, carried
thereafter in the session cookie prefix. `[DOCS-AI]`, KLR-055/056.

## Default architectural preference

Prefer the smallest deployable system that meets requirements. NullExpert is
already a modular, single-process design (one Python server, one SPA build,
two SQLite databases). No service split, queue, or framework migration is
justified by anything in this audit; do not introduce one without a
measured constraint (e.g., a specific concurrency or availability problem
that the current process model cannot meet).

## Where hardening applies, not redesign

1. **Truth-boundary visibility.** Every screen that shows a check state
   must make demo-vs-real unambiguous, not just technically correct in the
   API payload. `[RECOMMENDATION]`
2. **Prototype-surface gating.** Roadmap/Reports/AI inventory/Assets/
   Privacy/policy builder should either be hidden outside Demo Login or
   carry a persistent "prototype" badge in the real deployment. `[DECISION D-003]`
3. **Catalog governance.** `controls_catalog.json` (superseded by `catalogs/`,
   see `catalogs/index.json`) stays the single source of truth per framework;
   the only change needed is a review pass by a QSA or the compliance owner,
   not a new mechanism. `[DECISION D-002]`
4. **Version control.** Wrap the existing tree in git without altering
   layout. `[DECISION D-001]`, see `adr/ADR-004-version-control.md`.
