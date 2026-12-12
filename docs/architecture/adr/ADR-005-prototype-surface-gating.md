# ADR-005: Gate or label prototype surfaces

## Status

Proposed — awaiting owner decision `D-003`

## Context

Roadmap, Reports, AI inventory, Assets, Privacy, and the policy builder are
local, non-account-aware prototypes reachable from the real deployment
environment with no visual distinction from the platform's real, persistent
surfaces.

## Decision

Not yet made. Two options:

1. Restrict these routes to the Demo Login environment only.
2. Keep them reachable everywhere but add a persistent, unmissable
   "prototype" badge/banner when viewed outside Demo Login.

## Consequences

Option 1 is the stronger truth-boundary guarantee but removes functionality
a real user might currently rely on informally. Option 2 preserves access
but depends on the badge actually being seen and trusted.

## Reversibility

High either way; this is a routing/UI-gate change, not a data-model change.

## Trigger for reconsideration

If/when any of these surfaces becomes genuinely account-aware and
persistent, it graduates out of this ADR's scope entirely.
