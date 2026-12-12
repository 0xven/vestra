# Security architecture and truth boundary

## The truth boundary (non-negotiable, from AGENTS.md/CLAUDE.md)

Registered, real backend checks: `entra_mfa_coverage` (8.4.2),
`entra_conditional_access` (8.4.3), `entra_privileged_roles` (7.2.4),
`entra_stale_accounts` (8.2.6), `github_branch_protection` (6.2.1),
`cloudflare_tls_minimum` (4.2.1). `entra_password_policy` (8.3.6) is
declared only. No registered check has ever recorded a real (non-demo) run
as of 2026-08-25. Nothing may be described as "connected" or "verified"
against a real vendor without checking `check_runs.trigger` first. This
package does not change that list; any future change to `src/runner.py`'s
`CHECK_REGISTRY` must update this document and `AGENTS.md`/`CLAUDE.md`
together, in the same change.

## Threats specifically relevant to NullExpert today

| Threat | Entry point | Current mitigation | Residual risk |
|---|---|---|---|
| Demo evidence mistaken for real | Any check-state UI | API payload carries `trigger`; UI labeling not audited in this pass | `R-001`, high — needs a UI audit |
| Catalog mis-mapping a control | `controls_catalog.json` (superseded by `catalogs/`, see `catalogs/index.json`) | Manual correction process (KLR-063/064) | `R-002`, high until QSA review |
| Session/credential handling | `/api/v1/auth/*` | scrypt hashing, HttpOnly cookie, lockout, revoke-on-reset | Low; already hardened per `docs/ai/CURRENT_STATE.md` |
| Source map exposure | Production build | Public source maps observed | `R-005`, low-medium |
| No error boundary | Frontend runtime | None | Unhandled render errors surface raw to users |
| No git history | Whole repo | None | `R-003`, medium; no audit trail of code changes |
| Prototype surface mistaken for real | Roadmap/Reports/Assets/Privacy/policy builder | None beyond page content | `R-004`, medium in a real-deployment session |

## Secrets and evidence handling (unchanged, restated for completeness)

Credentials, tokens, cookies, customer evidence, and secret values must
never appear in frontend code, browser storage, logs, screenshots, or AI
memory files. Provider credentials resolve server-side only. This package
introduces no new credential handling and adds no new integration.

## Out of scope for this pass `[FUTURE OPTION]`

Formal STRIDE modeling of the full 136-route `/api/v1` surface, penetration
testing, and a written incident-response plan are not attempted here; they
are reasonable follow-on work but are not blocking the hardening items in
`01-executive-decision-brief.md`.
