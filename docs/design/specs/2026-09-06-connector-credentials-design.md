# Sub-project 3b: per-org connector credentials

Status: approved, not yet implemented.

## Context

Sub-project 3a (org-scope-evidence-store, merged to `master` in PR #1)
moved evidence (`check_runs`/`evidence_snapshots`) into org-scoped Postgres
with RLS. Provider credentials, however, are still global: `config.yaml`'s
`entra:`/`github:`/`cloudflare:` blocks (non-secret fields) plus process
environment variables (secrets) describe exactly one account per provider
for the whole server. Every org's checks reach the same vendor account.
This sub-project makes credentials per-org, matching how evidence already
works.

Registered checks and their providers (unchanged by this work, see
`AGENTS.md`'s truth-boundary bullet and `src/integrations/registry.py`):
`entra_mfa_coverage`, `entra_conditional_access`, `entra_privileged_roles`,
`entra_stale_accounts` (provider `entra`); `github_branch_protection`
(provider `github`); `cloudflare_tls_minimum` (provider `cloudflare`).

## Decisions

- **Encryption**: Postgres `pgcrypto` (`pgp_sym_encrypt`/`pgp_sym_decrypt`),
  keyed by a passphrase from a new `storage.connector_secret_key` config
  value (env-var sourced, server-side only, never logged or sent to the
  frontend). No new Python dependency — the project has none beyond
  `psycopg` today, and pgcrypto is a native Postgres feature.
- **Scope of what moves per-org**: everything — non-secret config
  (`tenant_id`, `client_id`, GitHub org name, etc.) and the secret both move
  into per-org storage. `config.yaml`'s provider blocks stop being read by
  the real (non-demo) path; they remain only as defaults for the `--demo`
  CLI flag's deterministic fixtures.
- **Unconfigured provider**: unchanged behavior, now per-org instead of
  global — a check whose org has no credentials for that provider raises
  `ProviderNotConfiguredError`, which `runner.py` already turns into a
  `check_failed` evidence row ("provider not connected"). No silent demo
  substitution for a real org.
- **Admin UI**: full admin UI now, not deferred — a new `/admin/connectors`
  page with a provider list, status badges, and per-provider forms,
  alongside the backend API and CLI support.
- **Secret display**: write-only, masked. A `GET` never returns the real
  secret value; once set, the UI shows a masked hint (last 4 characters) and
  a "Replace" affordance. Leaving the secret field untouched on save keeps
  the existing value (no forced re-entry to edit non-secret fields).

## Data model

New migration `src/appstore/migrations/0016_connector_credentials.sql`:

```sql
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE connector_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES org(id),
    provider_id TEXT NOT NULL,
    config JSONB NOT NULL DEFAULT '{}',
    secret BYTEA,
    updated_at TEXT NOT NULL,
    updated_by_user_id TEXT REFERENCES users(id),
    UNIQUE (org_id, provider_id)
);

ALTER TABLE connector_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE connector_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY connector_credentials_tenant_isolation ON connector_credentials
    USING (org_id = current_setting('app.current_org', true)::uuid);
```

`config` holds whatever non-secret fields the provider declares via its
existing `ProviderSpec.required_config` (e.g. Entra: `tenant_id`,
`client_id`; GitHub: `organization`; Cloudflare: none beyond the secret).
`secret` is `NULL` when not set; when set, it holds
`pgp_sym_encrypt(plaintext, passphrase)`. Exactly one row per
`(org_id, provider_id)`, enforced by the `UNIQUE` constraint (same pattern
`org_settings`/`trust_center` already use for their own per-org uniqueness).

## Backend module

New `src/appstore/connectors.py`, following `admin.py`'s shape:

- `get_status(store, actor, org_id) -> List[Dict]`: one entry per provider
  in `registry.declared_providers()`, each with `provider_id`, its stored
  non-secret `config`, `secret_set: bool`, and `secret_hint: Optional[str]`
  (last 4 characters, only when set). Readable by any authenticated user —
  no admin check — because the Integrations page's existing "configured"
  state depends on it.
- `set_credentials(store, actor, org_id, provider_id, config, secret=None)`:
  admin-only (`_require_admin`, reusing `admin.py`'s helper or a local
  copy of the same check). Validates `provider_id` is declared. `secret`
  omitted/`None` leaves the stored secret untouched; an explicit empty
  string clears it. Upserts via
  `INSERT ... ON CONFLICT (org_id, provider_id) DO UPDATE`, encrypting
  inline in the SQL parameter so the plaintext never persists in a Python
  variable beyond the single execute call.
- `clear_credentials(store, actor, org_id, provider_id)`: admin-only,
  deletes the row.
- `get_credentials_for_check(store, org_id, provider_id) -> Optional[Dict]`:
  internal helper used only by `registry.build_client`. Decrypts the secret
  server-side and returns a dict shaped like today's
  `config.get(provider_id, {})` (e.g.
  `{"tenant_id": ..., "client_id": ..., "client_secret_env_var": None,
  "_secret_value": "..."}` — see runner integration below for how the secret
  reaches the client without going through an env var). Returns `None` if no
  row exists for this org/provider.

## API routes

Added to `src/api/routes.py` alongside the existing Administration block:

- `GET /api/v1/admin/connectors` → `connectors.get_status`
- `PUT /api/v1/admin/connectors/{provider_id}` → `connectors.set_credentials`
- `DELETE /api/v1/admin/connectors/{provider_id}` → `connectors.clear_credentials`

## CLI support

`src/appstore/cli.py` gains a `connectors` subcommand group scoped by the
existing `--org` flag, mirroring `create-admin`/`sync-catalog`:

- `connectors set --org <id> <provider_id> --config '{"tenant_id": "..."}' [--secret-stdin]`
  (secret read from stdin, never as a bare CLI argument, to keep it out of
  shell history)
- `connectors status --org <id>` (prints the same shape as `get_status`)
- `connectors clear --org <id> <provider_id>`

## Check runner integration

`src/integrations/registry.build_client` gains two optional parameters:
`org_id: Optional[str] = None`, `store: Optional[AppStore] = None`. When
both are given and `demo=False`, it calls
`connectors.get_credentials_for_check(store, org_id, provider_id)` instead
of reading `config.get(provider_id, {})`; `None` raises
`ProviderNotConfiguredError`, same message shape as today. The decrypted
secret is passed directly into the client constructor (e.g.
`GraphClient(tenant, client_id, client_secret_value=...)`) rather than
through an environment-variable indirection — `GraphClient` and the other
provider clients gain an optional direct-value constructor path alongside
their existing `*_env_var` one, so the demo/global-config path (still
env-var based, for the `--demo` CLI flag and local dev) keeps working
unchanged.

`resolve_clients`/`run_checks` in `src/runner.py` thread `org_id` (already
a parameter) and `store` (already a parameter) into `build_client`. The
`--demo` flag is untouched: `demo=True` short-circuits to
`DemoGraphClient`/etc. before any per-org lookup, exactly as today.

## Frontend

New `frontend/src/pages/admin/AdminConnectorsPage.tsx`, route
`/admin/connectors`, admin-only guard matching `AdminOrgPage`/
`AdminUsersPage`. One card per provider from `declared_providers()`
(name, capabilities, docs link already exposed there):

- Status badge (Configured / Not configured), derived from `secret_set`.
- Form fields for the provider's non-secret `config` keys, plus one secret
  field rendered as `secret_hint` (e.g. `••••••1234`) when set, with a
  "Replace" control that clears the masked display and accepts new input;
  saving without touching that control omits `secret` from the `PUT` body.
- Save (`PUT`) and Clear (`DELETE`, behind a confirm dialog — this breaks
  that provider's checks for the org until reconfigured).

`frontend/src/pages/IntegrationsPage.tsx`'s three registered-check rows
link to `/admin/connectors` instead of just stating "not connected."

## Testing

- `tests/test_connectors.py`: CRUD round-trip, RLS isolation (org A cannot
  read/clear org B's row), leave-secret-untouched semantics on partial
  updates, `secret_hint` shape, admin-only enforcement on write endpoints,
  read endpoint open to any authenticated role.
- Extend `tests/test_mvp.py`'s `RunChecksTests` (or a new
  `tests/test_runner_credentials.py`): two orgs with different stored
  credentials produce independently-scoped results; an org with no stored
  credentials for a provider still produces `check_failed` evidence;
  `--demo` behavior is unchanged.
- `frontend/src/pages/admin/AdminConnectors.test.tsx`: masked-value
  rendering, save/clear flows, admin-only route guard — following
  `Admin.test.tsx`'s existing pattern.

## Out of scope

- No credential validation against the live vendor API at save time (a
  saved credential is only proven correct the next time a check runs against
  it — consistent with `provider_configured`'s existing "present, not
  verified" semantics).
- No secret rotation reminders, expiry tracking, or audit trail beyond the
  existing `updated_at`/`updated_by_user_id` columns.
- No change to which checks are registered or how they map to providers.
- `config.yaml`'s provider blocks are not deleted, only stop being read by
  the non-demo path; no migration tool converts them into a real org's
  stored credentials (an admin sets them via the new UI/CLI instead).
