# ADR-002: Keep mutable application records and append-only evidence separate

## Status

Accepted (describes the existing, unchanged architecture)

## Context

`fides_app.db` holds mutable application records (policies, controls,
personnel, etc.) with an audit trail per mutation. `pci_mvp.db` plus
`data/evidence` hold append-only evidence rows and SHA-256-fingerprinted
snapshots. `docs/ai/PROJECT_CONTEXT.md` states these must never be merged.

## Decision

Preserve the separation. Evidence rows are never updated or deleted as a
normal operation; application records mutate freely with audit logging.

## Consequences

Evidence integrity survives even if application logic has bugs; a query
across both requires an explicit join, which is intentional friction against
accidentally treating one as the other.

## Reversibility

Low once evidence has accumulated; merging schemas after the fact would
require a migration that risks losing the append-only guarantee.

## Trigger for reconsideration

None currently identified.
