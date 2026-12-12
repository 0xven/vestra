# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues,
discussions, or pull requests.

Instead, report vulnerabilities privately through GitHub's private vulnerability
reporting flow (**Security** tab -> **Advisories** -> **Report a vulnerability**)
in this repository.

Please include as much of the following as you can:

- A clear description of the issue and its security impact.
- Affected route, module, migration, connector, or container configuration.
- Steps to reproduce or a minimal proof of concept (never include real customer
  evidence, production credentials, or live tokens).
- Any suggested mitigation or patch.

## Response Timeline

- **Initial acknowledgment:** within 3 business days.
- **Triage and severity assessment:** within 7 business days.
- **Coordinated fix and disclosure:** targeted within 30 days for critical and
  high issues, or as agreed with the reporter.

## Supported Versions

Security fixes are applied to the latest release on the default branch.

| Version | Supported |
| --- | --- |
| Latest release (`0.2.x` / default branch) | Yes |
| Earlier snapshots | No |

## Security Architecture Summary

Vestra is built around defense in depth and strict truth boundaries:

- **Tenant isolation:** PostgreSQL `FORCE ROW LEVEL SECURITY` scoped per
  organization (`SET LOCAL app.current_org`). The request-serving database role
  (`nullexpert_app`) is not a superuser, has no `BYPASSRLS`, and holds no
  `TRUNCATE` privilege.
- **Append-only records:** `audit_events` and `evidence_snapshots` are
  append-only; the runtime database role cannot update or delete them.
- **Route-level authorization:** Every `/api/v1` route is declared in
  `src/api/route_permissions.py` and checked before handlers execute. Access
  matrices are pinned by `tests/golden/route_access.json`.
- **Credential handling:** Connector credentials are encrypted server-side with
  `pgcrypto` under an environment-supplied passphrase (`NULLEXPERT_CONNECTOR_SECRET_KEY`),
  never returned to browsers, and never logged.
- **Read-only provider checks:** Automated evidence connectors use read-only
  scopes, refuse HTTP redirects, enforce HTTPS, and block SSRF targets.
- **Production fail-closed startup:** When `NULLEXPERT_ENV=production`, startup
  refuses non-HTTPS public URLs, default or weak dev database passwords,
  superuser/BYPASSRLS runtime roles, short encryption keys, and demo check runs.

## Scope Exclusions

- Findings that depend on running in `development` mode, seeded demo accounts,
  or `?preview=1` frontend preview fakes.
- Missing rate limits or TLS when deployed without a reverse proxy in front of
  the container.
- Theoretical issues in third-party standards wording (catalog summaries are
  original paraphrases; see `THIRD_PARTY_NOTICES.md`).
