# ADR-004: Initialize version control for this directory

## Status

Proposed — awaiting owner decision `D-001`

## Context

This directory is explicitly documented (`AGENTS.md`) as not currently a
git repository. There is no commit history, branching, blame, or rollback
mechanism for any change, including security-relevant ones.

## Decision

Not yet made. Recommendation: initialize git with the current tree as the
first commit, add a `.gitignore` covering `node_modules/`, build output,
and any local `data/` contents that should not be versioned, and continue
normal single-directory development without inventing a remote unless the
owner separately decides to host one.

## Consequences

Enables real diffs, blame, and rollback. Requires deciding what in `data/`
(local databases, evidence snapshots) should be excluded rather than
committed, given AGENTS.md's rule to preserve `data/` and never place
secrets in it.

## Reversibility

High; initializing git is non-destructive to existing files.

## Trigger for reconsideration

None; this is currently just pending the owner's go-ahead.
