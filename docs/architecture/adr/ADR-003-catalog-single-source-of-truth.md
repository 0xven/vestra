# ADR-003: `controls_catalog.json` remains the single source of truth for the framework

## Status

Accepted (describes the existing, unchanged architecture)

> Superseded: `controls_catalog.json` was split into `catalogs/pci_dss.json`
> and `catalogs/soc2.json`, gated by `catalogs/index.json` and loaded via
> `load_catalogs()`. The single-file-as-source-of-truth principle below still
> holds per framework; see `docs/ai/CURRENT_STATE.md`.

## Context

`controls_catalog.json` declares PCI DSS v4.0.1 across 128 controls and the
check-to-control mapping. `_meta` flows to the frontend via
`GET /api/dashboard`. Changing a check module's `CONTROL_ID` requires
changing the catalog in the same task, because evidence is append-only and
old rows persist under the prior mapping.

## Decision

No second copy of framework/control/mapping data is created anywhere else
in the codebase or in this architecture package. `sync-catalog` remains the
only load path; it stays idempotent and never overwrites implementation
status or ownership.

## Consequences

One place to review, one place to get QSA sign-off on (`D-002`), but a
mapping error affects every consumer at once until corrected.

## Reversibility

Medium; correcting a mapping is supported (see KLR-064) but old evidence
snapshots must be handled explicitly (`aggregate_dashboard` already ignores
snapshots whose `check_module` no longer matches the control's declared
module).

## Trigger for reconsideration

None; this is a structural constraint, not a preference.
