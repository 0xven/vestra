# Vestra documentation

Start with the [project README](../README.md) for the platform overview and
quickstart, and [RUNBOOK.md](../RUNBOOK.md) for operating the local stack.

## Open-source governance and community

| File | Purpose |
| --- | --- |
| [LICENSE](../LICENSE) | Apache License, Version 2.0 |
| [SECURITY.md](../SECURITY.md) | Private vulnerability reporting, SLA, and security architecture |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Local setup, connector/check plugin guide, and PR checklist |
| [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Contributor Covenant v2.1 |
| [CHANGELOG.md](../CHANGELOG.md) | Version history and release highlights |
| [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) | Python, JavaScript, font, and compliance standards attributions |

## Deployment guides

| File | Purpose |
| --- | --- |
| [DEPLOY.md](DEPLOY.md) | Production VM deployment with Docker Compose, Caddy HTTPS, S3/R2 storage, backups, restore, and upgrades |
| [LANDING_DEPLOY.md](LANDING_DEPLOY.md) | Public website (`site/`): truth checks, build, Cloudflare Worker deploy, secrets, and rollback |

## `architecture/`: architecture package and ADRs

Architectural overview, security and truth boundaries, ADRs in
[architecture/adr/](architecture/adr/), Mermaid diagrams in
[architecture/diagrams/](architecture/diagrams/), and the India privacy pack
specification in [architecture/india-pack.md](architecture/india-pack.md). See
[architecture/README.md](architecture/README.md).

## `design/`: feature specs and implementation plans

- [design/specs/](design/specs/): dated design specifications for major platform
  features (tenancy, authorization, connector credentials, SOC 2 platform,
  public site).
- [design/plans/](design/plans/): dated implementation plans corresponding to
  feature specifications.

## `ai/`: maintainer project memory

Shared operational memory used by maintainers and repository-aware AI coding
agents (validated by `scripts/check_ai_context.sh`):

| File | Purpose |
| --- | --- |
| [PROJECT_CONTEXT.md](ai/PROJECT_CONTEXT.md) | Product purpose, principles, and design constraints |
| [CURRENT_STATE.md](ai/CURRENT_STATE.md) | Implemented state, verification baseline, and priorities |
| [DECISIONS.md](ai/DECISIONS.md) | Durable architecture, product, and security decision log (`KLR-xxx`) |
| [REPOSITORY_MAP.md](ai/REPOSITORY_MAP.md) | File-by-file map of backend, frontend, site, and tests |
| [LAST_SESSION.md](ai/LAST_SESSION.md) | Latest maintainer session handoff |
| [SESSION_LOG.md](ai/SESSION_LOG.md) | Bounded history index |
| [PROTOCOL.md](ai/PROTOCOL.md) | Maintainer session protocol |
