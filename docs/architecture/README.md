# Vestra architecture package

This package applies a decision-ready architecture methodology to Vestra
itself (the compliance automation and trust operations platform in this
repository). It is a restructuring of Vestra's own documentation, organized
around source reconciliation, tagged traceability, horizon separation, and
ADRs.

`docs/ai/*.md` remains the canonical, actively-maintained project memory
(read first per `AGENTS.md`). This package is a structured architecture view
built from that same verified state, organized for architecture review and
onboarding rather than session-to-session continuity.

## Contents

- [00-source-reconciliation.md](00-source-reconciliation.md): what each source file is authoritative for
- [01-executive-decision-brief.md](01-executive-decision-brief.md): current state, target state, top risks, roadmap
- [02-current-system-audit.md](02-current-system-audit.md): inventory of what exists, KEEP/HARDEN/REPLACE/REMOVE
- [03-target-architecture.md](03-target-architecture.md): system context, containers, data flow, diagrams
- [04-security-and-truth-boundary.md](04-security-and-truth-boundary.md): threat model and the non-negotiable truth boundary
- [05-implementation-roadmap.md](05-implementation-roadmap.md): phased plan tied to the existing gap list
- [06-platform-design.md](06-platform-design.md): whole-platform design (2026-10-11): check engine, queue, data model, phases and triggers, trade-offs. Supersedes the storage and container view in `03-target-architecture.md`, which predates Postgres
- [adr/](adr/): architecture decision records for standing structural choices
- [diagrams/](diagrams/): Mermaid sources referenced by `03-target-architecture.md`
- [india-pack.md](india-pack.md): India privacy operations (regulator clocks and DPDP) specification

## Traceability tags

- `[VERIFIED]`: confirmed by reading current source, config, or `docs/ai/*.md` in that review pass
- `[DOCS-AI]`: carried from `docs/ai/CURRENT_STATE.md` or `PROJECT_CONTEXT.md`, not independently re-verified against code in that pass
- `[RECOMMENDATION]`: proposed, not yet an owner decision
- `[DECISION D-###]`: a decision this package asks the owner to make
- `[FUTURE OPTION]`: explicitly out of scope at the time of writing

## What this package does not do

- It does not touch `frontend/`, `src/`, or `data/`. Documentation only.
- It does not re-litigate `KLR-###` decisions already closed in `docs/ai/DECISIONS.md`.
- It does not restate PCI DSS or SOC 2 standard text; `catalogs/pci_dss.json`
  and `catalogs/soc2.json` (indexed in `catalogs/index.json`) remain the single
  source of truth for frameworks, requirements, and check-to-control mappings.
