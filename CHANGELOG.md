# Changelog

All notable changes to Vestra are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Open-source governance and community health files: Apache-2.0 `LICENSE`,
  `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `THIRD_PARTY_NOTICES.md`,
  GitHub issue templates (`bug_report`, `feature_request`, `connector_request`,
  `config.yml`), and updated PR template.
- One-command local evaluation `docker-compose.yml` on `http://127.0.0.1:8080`
  alongside the hardened production VM stack in `deploy/compose.yaml`.
- Root `./vestra` CLI wrapper and `vestra` / `vestra-run` / `vestra-mcp`
  console entry points in `pyproject.toml` (keeping `./nullexpert` and
  `NULLEXPERT_*` environment variables backwards-compatible).
- Production container resource limits (`mem_limit`, `cpus`, `pids_limit`),
  pinned `psycopg[binary]==3.3.5`, S3/R2 SigV4 environment pass-through in
  `deploy/compose.yaml`, and `X-Real-IP` forwarding in `deploy/Caddyfile`.

### Changed

- Hardened `.gitignore` and `.dockerignore` and removed internal, private, and
  superseded planning/marketing artifacts prior to open-source release.
- Improved `./vestra install`, `start`, and `verify` DX for fresh clones so
  public site dependencies are handled cleanly.

## [0.2.0] - 2026-12-07

### Added

- **Vestra** compliance and trust operations platform built on PostgreSQL with
  `FORCE ROW LEVEL SECURITY` and append-only audit and evidence tables.
- Automated read-only compliance checks across cloud, identity, code/CI, edge,
  observability, security, MDM, HRIS, operations, data, and MCP connectors,
  each shipping with a deterministic demo client separated from real evidence.
- Bidirectional Model Context Protocol (MCP `2025-03-26`) support: scoped
  per-org MCP JSON-RPC 2.0 server (HTTP + stdio) and read-only outbound MCP
  connector.
- Framework catalogs for PCI DSS v4.0.1 (128 controls) and AICPA SOC 2 Trust
  Services Criteria (61 criteria across 5 categories), plus cross-framework
  Common Controls ("test once, satisfy many").
- Unified Continuous Tests Engine, background jobs queue, per-connector sync
  schedules, HMAC-SHA256 webhooks, and outbound Slack alerts / Jira tickets.
- Deterministic Audit Evidence Package ZIP exporter (`MANIFEST.json` +
  `SHA256SUMS.txt`), PBC request seeder, and scoped external reviewer workflow.
- Public Trust Center with clickwrap NDA, buyer access request queue, and
  expiring SHA-256 share tokens.
- Zero-dependency S3 / Cloudflare R2 SigV4 `FileStore` backend alongside local
  content-addressed storage.
- OpenAPI 3.1.0 live schema endpoint (`/api/v1/openapi.json`).
- India privacy operations pack: regulator notification clocks and DPDP notice
  versioning, consent ledger, and rights-request inbox.
- Standalone Astro public website (`site/`) with automated truth tests against
  `catalogs/` and `CHECK_REGISTRY`.
