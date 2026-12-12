# Source reconciliation

## Sources used

| Source | Role | Notes |
|---|---|---|
| `AGENTS.md` / `CLAUDE.md` | Governing working agreement | Non-negotiable rules; wins over everything below |
| `docs/ai/CURRENT_STATE.md` | Canonical current implementation state | Last updated 2026-08-29, through KLR-069 |
| `docs/ai/PROJECT_CONTEXT.md` | Canonical product identity, stack, API contract, truth boundary | Living document |
| `docs/ai/DECISIONS.md` / `docs/ai/SESSION_LOG.md` | Decision and change history (KLR-###) | Not re-read line-by-line this pass; CURRENT_STATE.md summarizes the relevant entries |
| `docs/ai/LAST_SESSION.md` | Most recent handoff | Confirms no implementation change since KLR-069 |
| `controls_catalog.json` (superseded by `catalogs/`, see `catalogs/index.json`) | Single source of truth for framework/controls/check mapping | Not to be duplicated elsewhere |

## Explicit exclusion

Fieldpost, its repository, its enquiry API, and its business context are a
different, unrelated project. Nothing in this package describes Fieldpost, and
nothing about Fieldpost is imported into Vestra.

## Known contradictions to carry forward, not silently resolve

- `docs/ai/CURRENT_STATE.md` documents ports 5001 (API) / 5173 (Vite dev)
  while `scripts/nullexpert.sh` uses 8444/8443 in places (open, unresolved,
  tracked as a recommended priority in that same file). This package does not
  resolve it; see `05-implementation-roadmap.md`.
- `entra_password_policy` (8.3.6) is declared in the catalog but not a
  registered check. Any diagram or table in this package that lists
  "registered checks" must show six, not seven, and must not imply the
  seventh is live.
