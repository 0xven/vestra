# ADR-001: Keep the single-process modular monolith

## Status

Accepted (describes the existing, unchanged architecture)

## Context

NullExpert runs as one Python stdlib HTTP server process serving both the
`/api/v1` application routes and the `/api/dashboard` evidence aggregation,
backed by two SQLite databases, with a React SPA built and served
statically. No service split, queue, or additional framework exists today.

## Decision

Continue with the single-process modular design. Do not introduce
microservices, a message queue, or a separate backend framework without a
measured constraint (specific concurrency, availability, or team-scaling
problem) that this model cannot meet.

## Consequences

Simple to run locally, simple to reason about, low operational cost. Trades
away independent scaling/deployment of subsystems, which is not currently
needed.

## Reversibility

High. The `appstore` and `runner`/checks subsystems are already logically
separated (separate databases, separate write paths) and could be split
later without a rewrite if a real constraint emerges.

## Trigger for reconsideration

A demonstrated throughput or availability limit the single process cannot
meet, not anticipated growth.
