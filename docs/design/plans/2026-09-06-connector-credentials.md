# Per-Org Connector Credentials Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move provider credentials (Entra tenant_id/client_id/secret, GitHub org/token, Cloudflare token) from global `config.yaml` + process env vars into per-org, pgcrypto-encrypted Postgres storage, so each org's registered checks run against that org's own vendor account.

**Architecture:** A new `connector_credentials` table (org-scoped, RLS, pgcrypto-encrypted `secret` column) backs a new `src/appstore/connectors.py` module. `src/integrations/registry.py`'s `build_client`/`provider_configured` gain an org-scoped path that reads from this module instead of `config.yaml` when `org_id`/`store` are supplied; the demo path is untouched. New admin-only API routes, CLI commands, and an admin UI page let an org set/clear its own credentials.

**Tech Stack:** Python 3, psycopg3, Postgres `pgcrypto` extension, React 19 + TanStack Query + zod (frontend).

**Spec:** `docs/design/specs/2026-09-06-connector-credentials-design.md`

## Global Constraints

- Product name is Fides; no em dashes in product copy (AGENTS.md).
- Every mutation goes through `AppStore.write()` (audit trail); every read that needs tenant isolation goes through `AppStore.read(org_id=...)` (RLS).
- Secrets never reach frontend code, browser storage, logs, or AI memory files (AGENTS.md). A `GET` response may include only a masked hint (last 4 characters) of a secret, never the value itself.
- No new Python dependency: encryption uses Postgres's native `pgcrypto`, not an added package (`pyproject.toml` lists only `psycopg[binary]` today).
- The `--demo` CLI/run path (`DemoGraphClient`/`DemoGitHubClient`/`DemoCloudflareClient`) must keep working unchanged: it never touches per-org credentials.
- Follow existing module shape: `src/appstore/connectors.py` mirrors `src/appstore/admin.py` (module-level functions taking `store, actor, org_id, ...`, `_require_admin` guard, `ValidationError`/`NotFoundError`/`ConflictError`/`PermissionError_` from `src/appstore/errors.py`).

---

### Task 1: Migration `0016_connector_credentials.sql`

**Files:**
- Create: `src/appstore/migrations/0016_connector_credentials.sql`
- Test: `tests/test_connector_credentials_migration.py`

**Interfaces:**
- Consumes: `src.appstore.store.AppStore` (`migrate()`, `read()`), `tests.pg_helper` (`test_dsn()`, `fresh_database()`).
- Produces: table `connector_credentials(id UUID PK, org_id UUID, provider_id TEXT, config JSONB, secret BYTEA, updated_at TEXT, updated_by_user_id TEXT, UNIQUE(org_id, provider_id))`, RLS-enabled and forced, policy `connector_credentials_tenant_isolation`. `pgcrypto` extension enabled server-wide (idempotent `CREATE EXTENSION IF NOT EXISTS`).

- [ ] **Step 1: Write the migration**

```sql
-- Per-org connector credentials (sub-project 3b). Non-secret provider
-- config (tenant_id, client_id, organization, ...) and one encrypted
-- secret live together per (org, provider) - see AGENTS.md and
-- docs/design/specs/2026-09-06-connector-credentials-design.md.
-- pgp_sym_encrypt/decrypt is keyed by a passphrase resolved from the
-- env var storage.connector_secret_key_env_var names (never logged,
-- never sent to the frontend); the plaintext secret is only ever
-- handled inside a single SQL statement, never held in a Python
-- variable across calls.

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

- [ ] **Step 2: Write the failing test**

```python
import unittest

from src.appstore.store import AppStore
from tests import pg_helper


class TestConnectorCredentialsMigration(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
            connection.commit()

    def test_pgcrypto_round_trips_a_secret(self):
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, secret, updated_at) "
                    "VALUES (%s, 'entra', '{}', pgp_sym_encrypt(%s, %s), '2026-01-01T00:00:00Z')",
                    (self.org_a, "top-secret-value", "test-passphrase"),
                )
                cur.execute(
                    "SELECT pgp_sym_decrypt(secret, %s) AS plaintext FROM connector_credentials "
                    "WHERE org_id = %s AND provider_id = 'entra'",
                    ("test-passphrase", self.org_a),
                )
                self.assertEqual(cur.fetchone()["plaintext"], "top-secret-value")
            connection.commit()

    def test_rls_hides_the_other_orgs_row(self):
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at) "
                    "VALUES (%s, 'github', '{}', '2026-01-01T00:00:00Z')",
                    (self.org_a,),
                )
            connection.commit()
        with self.store.read(org_id=self.org_b) as connection:
            with connection.cursor() as cur:
                cur.execute("SELECT * FROM connector_credentials WHERE provider_id = 'github'")
                self.assertIsNone(cur.fetchone())

    def test_unique_constraint_on_org_and_provider(self):
        with self.store.read(org_id=self.org_a) as connection:
            with connection.cursor() as cur:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at) "
                    "VALUES (%s, 'cloudflare', '{}', '2026-01-01T00:00:00Z')",
                    (self.org_a,),
                )
                with self.assertRaises(Exception):
                    cur.execute(
                        "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at) "
                        "VALUES (%s, 'cloudflare', '{}', '2026-01-01T00:00:00Z')",
                        (self.org_a,),
                    )


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_connector_credentials_migration.py -v`
Expected: FAIL (`relation "connector_credentials" does not exist`) since the migration file doesn't exist yet — write Step 1's file, then re-run.

- [ ] **Step 4: Run the migration and the test**

Run: `.venv/bin/python -m pytest tests/test_connector_credentials_migration.py -v`
Expected: 3 passed (`AppStore.migrate()` in `setUp` applies the new file automatically — `store.py`'s migration runner already walks every numbered file in `src/appstore/migrations/`).

- [ ] **Step 5: Commit**

```bash
git add src/appstore/migrations/0016_connector_credentials.sql tests/test_connector_credentials_migration.py
git commit -m "feat: add connector_credentials table, org-scoped with RLS"
```

---

### Task 2: Direct-value credential support in the provider clients

**Files:**
- Modify: `src/checks/graph.py:32-48` (`GraphClient.__init__`, `_token`)
- Modify: `src/integrations/auth.py` (`BearerTokenAuth`)
- Modify: `src/integrations/providers/github.py:33-42` (`GitHubClient.__init__`)
- Modify: `src/integrations/providers/cloudflare.py:33-36` (`CloudflareClient.__init__`)
- Test: `tests/test_direct_value_credentials.py`

**Interfaces:**
- Consumes: existing `GraphClient`, `GitHubClient`, `CloudflareClient`, `BearerTokenAuth` classes.
- Produces: `GraphClient(tenant_id, client_id, client_secret_env_var=None, client_secret_value=None, timeout=30)` (exactly one of the two secret params must resolve a value at token time). `BearerTokenAuth(env_var=None, provider=..., direct_value=None)`. `GitHubClient(organization, token_env_var="FIDES_GITHUB_TOKEN", token_value=None, http=None)`. `CloudflareClient(token_env_var="FIDES_CLOUDFLARE_API_TOKEN", token_value=None, http=None)`.

This task lets a client be built from a decrypted plaintext value (the per-org path) without changing its existing env-var-based construction (the demo/global-config path used today).

- [ ] **Step 1: Write the failing tests**

```python
import unittest
from unittest.mock import patch

from src.checks.graph import GraphClient, GraphError
from src.integrations.auth import BearerTokenAuth
from src.integrations.providers.cloudflare import CloudflareClient
from src.integrations.providers.github import GitHubClient


class TestDirectValueCredentials(unittest.TestCase):
    def test_graph_client_uses_direct_secret_value_over_env_var(self):
        client = GraphClient("tenant-1", "client-1", client_secret_value="direct-secret")
        with patch.object(client, "_request_json", return_value={"access_token": "tok", "expires_in": 3600}) as mocked:
            token = client._token()
        self.assertEqual(token, "tok")
        sent_body = mocked.call_args[0][0].data.decode("utf-8")
        self.assertIn("client_secret=direct-secret", sent_body)

    def test_graph_client_without_any_secret_source_raises(self):
        client = GraphClient("tenant-1", "client-1")
        with self.assertRaises(GraphError):
            client._token()

    def test_bearer_token_auth_prefers_direct_value(self):
        auth = BearerTokenAuth(env_var=None, provider="Test", direct_value="tok-123")
        self.assertEqual(auth.headers(), {"Authorization": "Bearer tok-123"})

    def test_github_client_accepts_a_direct_token_value(self):
        client = GitHubClient("acme-org", token_value="gh-tok")
        # No env var read at all: constructing with a direct value must not
        # raise even with no FIDES_GITHUB_TOKEN set in the environment.
        self.assertEqual(client.organization, "acme-org")

    def test_cloudflare_client_accepts_a_direct_token_value(self):
        client = CloudflareClient(token_value="cf-tok")
        self.assertIsNotNone(client)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_direct_value_credentials.py -v`
Expected: FAIL — `TypeError: __init__() got an unexpected keyword argument 'client_secret_value'` (and similar for the other three).

- [ ] **Step 3: Update `src/integrations/auth.py`**

```python
import os
from typing import Dict, Optional

from src.integrations.base import ProviderNotConfiguredError


def read_secret(env_var: str, provider: str) -> str:
    value = os.environ.get(env_var, "").strip()
    if not value:
        raise ProviderNotConfiguredError(
            "%s is not configured. Set the %s environment variable." % (provider, env_var)
        )
    return value


class BearerTokenAuth:
    """Static bearer token, either read from an environment variable or
    supplied directly (the per-org credential path - see
    src.integrations.registry.build_client)."""

    kind = "bearer_token"

    def __init__(self, env_var: Optional[str], provider: str, direct_value: Optional[str] = None) -> None:
        self.env_var = env_var
        self.provider = provider
        self.direct_value = direct_value

    def headers(self) -> Dict[str, str]:
        if self.direct_value:
            return {"Authorization": "Bearer %s" % self.direct_value}
        if not self.env_var:
            raise ProviderNotConfiguredError("%s has no credential source configured." % self.provider)
        return {"Authorization": "Bearer %s" % read_secret(self.env_var, self.provider)}
```

- [ ] **Step 4: Update `src/checks/graph.py`'s `GraphClient`**

Replace the `__init__` and the start of `_token`:

```python
    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret_env_var: Optional[str] = None,
        client_secret_value: Optional[str] = None,
        timeout: int = 30,
    ) -> None:
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret_env_var = client_secret_env_var
        self.client_secret_value = client_secret_value
        self.timeout = timeout
        self._access_token: Optional[str] = None
        self._token_expires_at = 0.0

    def _token(self) -> str:
        if self._access_token and time.time() < self._token_expires_at - 60:
            return self._access_token
        if self.client_secret_value:
            secret = self.client_secret_value
        elif self.client_secret_env_var:
            secret = os.environ.get(self.client_secret_env_var)
        else:
            secret = None
        if not secret:
            raise GraphError(
                "Missing Entra client secret (no direct value and no %s environment variable)"
                % (self.client_secret_env_var or "configured")
            )
```

(Leave the rest of `_token` — the `tenant_id`/`client_id` check onward — unchanged.)

- [ ] **Step 5: Update `src/integrations/providers/github.py`'s `GitHubClient.__init__`**

```python
    def __init__(
        self,
        organization: str,
        token_env_var: str = "FIDES_GITHUB_TOKEN",
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        if not organization:
            raise IntegrationError("GitHub organization is not configured", kind="credential_error")
        self.organization = organization
        auth = BearerTokenAuth(None if token_value else token_env_var, SPEC.name, direct_value=token_value)
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "Fides-Compliance/0.3",
        }
        headers.update(auth.headers())
        self._http = http or JsonHttpClient(SPEC.api_root, headers)
```

- [ ] **Step 6: Update `src/integrations/providers/cloudflare.py`'s `CloudflareClient.__init__`**

```python
    def __init__(
        self,
        token_env_var: str = "FIDES_CLOUDFLARE_API_TOKEN",
        token_value: Optional[str] = None,
        http: Optional[JsonHttpClient] = None,
    ) -> None:
        headers = {"Accept": "application/json", "User-Agent": "Fides-Compliance/0.3"}
        headers.update(BearerTokenAuth(None if token_value else token_env_var, SPEC.name, direct_value=token_value).headers())
        self._http = http or JsonHttpClient(SPEC.api_root, headers)
```

- [ ] **Step 7: Run the tests and the existing provider test suites**

Run: `.venv/bin/python -m pytest tests/test_direct_value_credentials.py tests/ -k "graph or github or cloudflare or auth" -v`
Expected: all pass, including pre-existing tests for these modules (env-var-based construction is unchanged, only additive parameters).

- [ ] **Step 8: Commit**

```bash
git add src/checks/graph.py src/integrations/auth.py src/integrations/providers/github.py src/integrations/providers/cloudflare.py tests/test_direct_value_credentials.py
git commit -m "feat: let provider clients take a credential value directly, not just an env var"
```

---

### Task 3: `src/appstore/connectors.py` — the credentials module

**Files:**
- Create: `src/appstore/connectors.py`
- Test: `tests/test_connectors.py`

**Interfaces:**
- Consumes: `src.appstore.store.Actor`, `src.appstore.store.AppStore`, `src.appstore.store.utc_now`, `src.appstore.errors.{ValidationError, NotFoundError, PermissionError_}`, `src.integrations.registry.declared_providers()` (for `get_status`'s provider list).
- Produces:
  - `get_status(store: AppStore, actor: Actor, org_id: str, passphrase: Optional[str] = None) -> List[Dict[str, Any]]` (passphrase optional: omit it from a caller that only needs `secret_set`, e.g. the read-only Integrations page; supply it to also get a `secret_hint`)
  - `set_credentials(store: AppStore, actor: Actor, org_id: str, provider_id: str, config: Dict[str, Any], passphrase: str, secret: Optional[str] = None) -> Dict[str, Any]`
  - `clear_credentials(store: AppStore, actor: Actor, org_id: str, provider_id: str) -> None`
  - `get_credentials_for_check(store: AppStore, org_id: str, provider_id: str, passphrase: str) -> Optional[Dict[str, Any]]` (internal; used by `src.integrations.registry`, Task 4)
  - `connectors.py` never calls `load_config()` itself (matching `admin.py`, which never reads config either) — every caller (routes, CLI) already has `config` and passes the resolved passphrase in.

- [ ] **Step 1: Write the failing tests**

```python
import unittest

from src.appstore import connectors as connectors_api
from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore
from tests import pg_helper

PASSPHRASE = "test-passphrase"


class TestConnectors(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_a = str(cur.fetchone()["id"])
                cur.execute("INSERT INTO org (name) VALUES ('Org B') RETURNING id")
                self.org_b = str(cur.fetchone()["id"])
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at, origin, employment_status) "
                    "VALUES ('admin-a', %s, 'Admin A', 'admin@a.com', 'admin', 1, '2026-01-01T00:00:00Z', 'user', 'active')",
                    (self.org_a,),
                )
                cur.execute(
                    "INSERT INTO users (id, org_id, name, email, role, active, created_at, origin, employment_status) "
                    "VALUES ('employee-a', %s, 'Employee A', 'employee@a.com', 'employee', 1, '2026-01-01T00:00:00Z', 'user', 'active')",
                    (self.org_a,),
                )
            connection.commit()
        self.admin = Actor("admin-a", "Admin A", "admin", org_id=self.org_a)
        self.employee = Actor("employee-a", "Employee A", "employee", org_id=self.org_a)

    def test_get_status_lists_every_declared_provider_as_not_configured(self):
        rows = connectors_api.get_status(self.store, self.employee, self.org_a)
        provider_ids = {row["provider_id"] for row in rows}
        self.assertEqual(provider_ids, {"entra", "github", "cloudflare"})
        for row in rows:
            self.assertFalse(row["secret_set"])
            self.assertIsNone(row["secret_hint"])
            self.assertEqual(row["config"], {})

    def test_employee_can_read_status_but_not_write(self):
        with self.assertRaises(PermissionError_):
            connectors_api.set_credentials(
                self.store, self.employee, self.org_a, "github",
                {"organization": "acme"}, PASSPHRASE, secret="tok-123",
            )

    def test_set_then_get_status_reports_configured_with_a_masked_hint(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "github",
            {"organization": "acme-org"}, PASSPHRASE, secret="ghp_abcd1234",
        )
        rows = connectors_api.get_status(self.store, self.admin, self.org_a)
        github_row = next(row for row in rows if row["provider_id"] == "github")
        self.assertTrue(github_row["secret_set"])
        self.assertEqual(github_row["secret_hint"], "1234")
        self.assertEqual(github_row["config"], {"organization": "acme-org"})

    def test_set_credentials_rejects_an_undeclared_provider(self):
        with self.assertRaises(ValidationError):
            connectors_api.set_credentials(
                self.store, self.admin, self.org_a, "not-a-real-provider", {}, PASSPHRASE, secret="x",
            )

    def test_updating_config_without_a_secret_leaves_the_stored_secret_untouched(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "entra",
            {"tenant_id": "t1", "client_id": "c1"}, PASSPHRASE, secret="original-secret",
        )
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "entra",
            {"tenant_id": "t1", "client_id": "c2"}, PASSPHRASE,
        )
        creds = connectors_api.get_credentials_for_check(self.store, self.org_a, "entra", PASSPHRASE)
        self.assertEqual(creds["client_id"], "c2")
        self.assertEqual(creds["_secret_value"], "original-secret")

    def test_empty_string_secret_clears_it(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "cloudflare", {}, PASSPHRASE, secret="tok",
        )
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "cloudflare", {}, PASSPHRASE, secret="",
        )
        rows = connectors_api.get_status(self.store, self.admin, self.org_a)
        cloudflare_row = next(row for row in rows if row["provider_id"] == "cloudflare")
        self.assertFalse(cloudflare_row["secret_set"])

    def test_get_credentials_for_check_returns_none_when_unset(self):
        self.assertIsNone(
            connectors_api.get_credentials_for_check(self.store, self.org_a, "cloudflare", PASSPHRASE)
        )

    def test_clear_credentials_removes_the_row(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "github", {"organization": "acme"}, PASSPHRASE, secret="tok",
        )
        connectors_api.clear_credentials(self.store, self.admin, self.org_a, "github")
        self.assertIsNone(
            connectors_api.get_credentials_for_check(self.store, self.org_a, "github", PASSPHRASE)
        )

    def test_clear_credentials_is_a_no_op_when_nothing_is_stored(self):
        with self.assertRaises(NotFoundError):
            connectors_api.clear_credentials(self.store, self.admin, self.org_a, "github")

    def test_org_b_cannot_read_org_as_credentials(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_a, "github", {"organization": "acme"}, PASSPHRASE, secret="tok",
        )
        self.assertIsNone(
            connectors_api.get_credentials_for_check(self.store, self.org_b, "github", PASSPHRASE)
        )


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest tests/test_connectors.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'src.appstore.connectors'`).

- [ ] **Step 3: Write `src/appstore/connectors.py`**

```python
"""Per-org connector credentials: non-secret provider config plus one
encrypted secret per (org, provider). See
docs/design/specs/2026-09-06-connector-credentials-design.md.

Every write is admin-only. A secret is never returned once set - only a
last-4-character hint - and `set_credentials` leaves the stored secret
untouched when the caller omits it, so an admin can edit non-secret config
(e.g. a GitHub org name) without re-entering a token. Encryption is
Postgres's own pgcrypto (`pgp_sym_encrypt`/`pgp_sym_decrypt`), keyed by a
passphrase the caller supplies (resolved from `config.yaml`'s
`storage.connector_secret_key_env_var` by `src.config.resolve_connector_passphrase`,
Task 4) - this module never reads config.yaml itself, matching how
`admin.py` never does either.
"""

import json
from typing import Any, Dict, List, Optional

from src.appstore.errors import NotFoundError, PermissionError_, ValidationError
from src.appstore.store import Actor, AppStore, utc_now
from src.integrations.registry import declared_providers


def _require_admin(actor: Actor) -> None:
    if not actor.is_admin:
        raise PermissionError_("Role '%s' cannot manage connector credentials" % actor.role)


def _declared_provider_ids() -> List[str]:
    return [provider["id"] for provider in declared_providers()]


def get_status(store: AppStore, actor: Actor, org_id: str, passphrase: Optional[str] = None) -> List[Dict[str, Any]]:
    """Readable by any authenticated role - the Integrations page's
    'configured' state depends on it, not just Administration. `secret_hint`
    (last 4 characters) is only computed when `passphrase` is supplied;
    `secret_set` never needs it."""
    with store.read(org_id=org_id) as connection:
        with connection.cursor() as cur:
            if passphrase is not None:
                cur.execute(
                    "SELECT provider_id, config, (secret IS NOT NULL) AS secret_set, "
                    "RIGHT(pgp_sym_decrypt(secret, %s), 4) AS secret_hint "
                    "FROM connector_credentials WHERE org_id = %s",
                    (passphrase, org_id),
                )
            else:
                cur.execute(
                    "SELECT provider_id, config, (secret IS NOT NULL) AS secret_set, NULL AS secret_hint "
                    "FROM connector_credentials WHERE org_id = %s",
                    (org_id,),
                )
            stored = {row["provider_id"]: row for row in cur.fetchall()}
    results = []
    for provider_id in _declared_provider_ids():
        row = stored.get(provider_id)
        results.append({
            "provider_id": provider_id,
            "config": dict(row["config"]) if row else {},
            "secret_set": bool(row and row["secret_set"]),
            "secret_hint": row["secret_hint"] if row and row["secret_set"] else None,
        })
    return results


def set_credentials(
    store: AppStore,
    actor: Actor,
    org_id: str,
    provider_id: str,
    config: Dict[str, Any],
    passphrase: str,
    secret: Optional[str] = None,
) -> Dict[str, Any]:
    _require_admin(actor)
    if provider_id not in _declared_provider_ids():
        raise ValidationError("Unknown provider '%s'" % provider_id, detail={"field": "provider_id"})
    now = utc_now()
    with store.write(
        actor, "connectors.set_credentials", "connector_credentials", provider_id, org_id=org_id,
        summary="Updated %s connector credentials" % provider_id,
    ) as connection:
        with connection.cursor() as cur:
            if secret is None:
                # Leave the stored secret untouched.
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, updated_at, updated_by_user_id) "
                    "VALUES (%s, %s, %s, %s, %s) "
                    "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                    "config = EXCLUDED.config, updated_at = EXCLUDED.updated_at, updated_by_user_id = EXCLUDED.updated_by_user_id",
                    (org_id, provider_id, json.dumps(config), now, actor.user_id),
                )
            elif secret == "":
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, secret, updated_at, updated_by_user_id) "
                    "VALUES (%s, %s, %s, NULL, %s, %s) "
                    "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                    "config = EXCLUDED.config, secret = NULL, updated_at = EXCLUDED.updated_at, updated_by_user_id = EXCLUDED.updated_by_user_id",
                    (org_id, provider_id, json.dumps(config), now, actor.user_id),
                )
            else:
                cur.execute(
                    "INSERT INTO connector_credentials (org_id, provider_id, config, secret, updated_at, updated_by_user_id) "
                    "VALUES (%s, %s, %s, pgp_sym_encrypt(%s, %s), %s, %s) "
                    "ON CONFLICT (org_id, provider_id) DO UPDATE SET "
                    "config = EXCLUDED.config, secret = EXCLUDED.secret, updated_at = EXCLUDED.updated_at, "
                    "updated_by_user_id = EXCLUDED.updated_by_user_id",
                    (org_id, provider_id, json.dumps(config), secret, passphrase, now, actor.user_id),
                )
    return next(row for row in get_status(store, actor, org_id, passphrase) if row["provider_id"] == provider_id)


def clear_credentials(store: AppStore, actor: Actor, org_id: str, provider_id: str) -> None:
    _require_admin(actor)
    with store.write(
        actor, "connectors.clear_credentials", "connector_credentials", provider_id, org_id=org_id,
        summary="Cleared %s connector credentials" % provider_id,
    ) as connection:
        result = connection.execute(
            "DELETE FROM connector_credentials WHERE org_id = %s AND provider_id = %s",
            (org_id, provider_id),
        )
        if result.rowcount == 0:
            raise NotFoundError("No stored credentials for provider '%s'" % provider_id)


def get_credentials_for_check(
    store: AppStore, org_id: str, provider_id: str, passphrase: str
) -> Optional[Dict[str, Any]]:
    """Internal: used only by `src.integrations.registry.build_client`.

    Returns a dict shaped like the corresponding block of the legacy
    `config.yaml` (e.g. `{"tenant_id": ..., "client_id": ...}`), plus
    `_secret_value` holding the decrypted secret (`None` if not set).
    `None` overall means this org has no row at all for this provider.
    """
    with store.read(org_id=org_id) as connection:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT config, pgp_sym_decrypt(secret, %s) AS secret_value "
                "FROM connector_credentials WHERE org_id = %s AND provider_id = %s",
                (passphrase, org_id, provider_id),
            )
            row = cur.fetchone()
    if row is None:
        return None
    settings = dict(row["config"])
    settings["_secret_value"] = row["secret_value"]
    return settings
```

- [ ] **Step 4: Run the tests and confirm they pass**

Run: `.venv/bin/python -m pytest tests/test_connectors.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add src/appstore/connectors.py tests/test_connectors.py
git commit -m "feat: add src.appstore.connectors for per-org credential storage"
```

---

### Task 4: Per-org resolution in `src.integrations.registry` and `src.runner`

**Files:**
- Modify: `src/integrations/registry.py` (`_build_entra`, `_build_github`, `_build_cloudflare`, `build_client`, `provider_configured`)
- Modify: `src/runner.py` (`resolve_clients`, `run_checks`, `main`)
- Modify: `src/dashboard/app.py:94` (the one caller of `provider_configured`)
- Modify: `src/config.py` (add `connector_secret_key_env_var` default under `storage`, and a `resolve_connector_passphrase(config)` helper)
- Test: `tests/test_registry_per_org_credentials.py`

**Interfaces:**
- Consumes: `connectors.get_credentials_for_check(store, org_id, provider_id, passphrase)` from Task 3.
- Produces: `build_client(provider_id, config, demo=False, org_id=None, store=None)`; `provider_configured(provider_id, config, org_id=None, store=None)`; `run_checks(...)` unchanged signature (already has `org_id`/`store`) but now actually threads them into client resolution.

- [ ] **Step 1: Add the passphrase env-var default and a resolver helper to `src/config.py`**

Run: `grep -n "DEFAULT_CONFIG\|postgres_app_dsn" src/config.py` to find the `storage` sub-dict's exact current shape, then add
`"connector_secret_key_env_var": "FIDES_CONNECTOR_SECRET_KEY"` next to the existing `postgres_dsn`/`postgres_app_dsn` defaults, matching whatever pattern those two already use (a plain dict literal or a merge function - match it exactly, don't restructure). This is an env-var-name indirection, like every other secret in `config.yaml` (`client_secret_env_var`, `token_env_var`, `password_env_var`) - never a literal passphrase in config.

Add one small helper function near the top of `src/config.py`, after the imports:

```python
import os


def resolve_connector_passphrase(config: Dict[str, Any]) -> str:
    """The pgcrypto passphrase for per-org connector credentials (sub-project
    3b), read from the environment variable config.yaml's
    storage.connector_secret_key_env_var names - never a literal in
    config.yaml, matching every other secret in this file."""
    env_var = str(config.get("storage", {}).get("connector_secret_key_env_var", "FIDES_CONNECTOR_SECRET_KEY"))
    return os.environ.get(env_var, "")
```

(If `src/config.py` already imports `os`, don't duplicate the import - add it only if it's missing.) Every later task that needs the passphrase (Task 4's `run_checks`/dashboard call site, Task 5's routes, Task 6's CLI) imports and calls `resolve_connector_passphrase(config)` instead of reaching into `config["storage"]["connector_secret_key"]` directly - one resolution path, not four copies of the same `os.environ.get(...)` line.

- [ ] **Step 2: Write the failing test**

```python
import unittest
from unittest.mock import patch

from src.appstore import connectors as connectors_api
from src.appstore.store import Actor, AppStore
from src.integrations.base import ProviderNotConfiguredError
from src.integrations.registry import build_client, provider_configured
from tests import pg_helper

PASSPHRASE = "test-passphrase"


class TestRegistryPerOrgCredentials(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()
        self.admin = Actor(None, "System", "admin", org_id=self.org_id)

    def test_build_client_raises_when_org_has_no_credentials(self):
        with self.assertRaises(ProviderNotConfiguredError):
            build_client("github", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)

    def test_build_client_builds_a_real_client_from_stored_org_credentials(self):
        connectors_api.set_credentials(
            self.store, self.admin, self.org_id, "github",
            {"organization": "acme-org"}, PASSPHRASE, secret="gh-tok",
        )
        client = build_client("github", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)
        self.assertEqual(client.organization, "acme-org")

    def test_build_client_demo_flag_ignores_org_credentials_entirely(self):
        client = build_client("github", {}, demo=True, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE)
        self.assertEqual(client.organization, "example-org")  # DemoGitHubClient's fixed org

    def test_provider_configured_reports_true_once_an_org_sets_credentials(self):
        self.assertFalse(provider_configured("cloudflare", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE))
        connectors_api.set_credentials(self.store, self.admin, self.org_id, "cloudflare", {}, PASSPHRASE, secret="cf-tok")
        self.assertTrue(provider_configured("cloudflare", {}, org_id=self.org_id, store=self.store, passphrase=PASSPHRASE))


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_registry_per_org_credentials.py -v`
Expected: FAIL (`TypeError: build_client() got an unexpected keyword argument 'org_id'`).

- [ ] **Step 4: Rewrite the `_build_*` functions in `src/integrations/registry.py`**

```python
def _build_entra(settings: Dict[str, Any]) -> Any:
    tenant = str(settings.get("tenant_id", "") or "")
    client_id = str(settings.get("client_id", "") or "")
    if not tenant or not client_id:
        raise ProviderNotConfiguredError("Microsoft Entra ID needs tenant_id and client_id.")
    secret_value = settings.get("_secret_value")
    if secret_value:
        return GraphClient(tenant, client_id, client_secret_value=str(secret_value))
    return GraphClient(tenant, client_id, client_secret_env_var=str(settings.get("client_secret_env_var", "PCI_MVP_ENTRA_CLIENT_SECRET")))


def _build_github(settings: Dict[str, Any]) -> Any:
    organization = str(settings.get("organization", "") or "")
    if not organization:
        raise ProviderNotConfiguredError("GitHub needs an organization.")
    secret_value = settings.get("_secret_value")
    if secret_value:
        return github.GitHubClient(organization, token_value=str(secret_value))
    return github.GitHubClient(organization, str(settings.get("token_env_var", "FIDES_GITHUB_TOKEN")))


def _build_cloudflare(settings: Dict[str, Any]) -> Any:
    secret_value = settings.get("_secret_value")
    if secret_value:
        return cloudflare.CloudflareClient(token_value=str(secret_value))
    return cloudflare.CloudflareClient(str(settings.get("token_env_var", "FIDES_CLOUDFLARE_API_TOKEN")))
```

Note `_build_entra`/`_build_github`/`_build_cloudflare` now take the provider's own settings sub-dict directly (not the whole app config) — update their doc comment and the `_Provider.build` type hint stays `Callable[[Dict[str, Any]], Any]` (unchanged shape, different meaning).

- [ ] **Step 5: Rewrite `build_client` and `provider_configured`**

```python
def build_client(
    provider_id: str,
    config: Dict[str, Any],
    demo: bool = False,
    org_id: Optional[str] = None,
    store: Optional[Any] = None,
    passphrase: Optional[str] = None,
) -> Any:
    provider = PROVIDERS.get(provider_id)
    if provider is None:
        raise ProviderNotConfiguredError("No provider is registered for '%s'." % provider_id)
    if demo:
        return provider.demo()
    if org_id is not None and store is not None:
        from src.appstore import connectors as connectors_api
        settings = connectors_api.get_credentials_for_check(store, org_id, provider_id, passphrase or "")
        if settings is None:
            raise ProviderNotConfiguredError(
                "%s has no credentials configured for this organization." % provider.spec.name
            )
        return provider.build(settings)
    return provider.build(config.get(provider_id, {}))


def provider_configured(
    provider_id: str,
    config: Dict[str, Any],
    org_id: Optional[str] = None,
    store: Optional[Any] = None,
    passphrase: Optional[str] = None,
) -> bool:
    """True when a live client for this provider has a credential to use.

    Building a live client never makes a network call, so this stays honest
    about what it actually checks: required config and a credential value
    are present, not that the vendor API is reachable or the credential is
    valid.
    """
    try:
        client = build_client(provider_id, config, demo=False, org_id=org_id, store=store, passphrase=passphrase)
    except ProviderNotConfiguredError:
        return False
    if org_id is not None and store is not None:
        return True  # build_client already proved a stored credential exists.
    secret_env_var = getattr(client, "client_secret_env_var", None)
    if secret_env_var is not None:
        return bool(os.environ.get(secret_env_var, "").strip())
    return True
```

Add `from typing import Optional` to the existing `typing` import line if not already present.

- [ ] **Step 6: Thread `passphrase` through `src/runner.py`**

`resolve_clients` and `run_checks` gain a `passphrase: Optional[str] = None` parameter, passed straight into `build_client`:

```python
def resolve_clients(
    config: Dict[str, Any],
    overrides: Optional[Dict[str, Any]] = None,
    demo: bool = False,
    org_id: Optional[str] = None,
    store: Optional[AppStore] = None,
    passphrase: Optional[str] = None,
):
    ...
    def client_for(module: str) -> Any:
        provider_id = provider_for_check(module)
        if provider_id is None:
            raise IntegrationError(
                "Check module '%s' is not mapped to a provider" % module, kind="unmapped_check"
            )
        if provider_id in supplied:
            return supplied[provider_id]
        if provider_id in failures:
            raise failures[provider_id]
        if provider_id not in built:
            try:
                built[provider_id] = build_client(
                    provider_id, config, demo=demo, org_id=org_id, store=store, passphrase=passphrase,
                )
            except Exception as exc:
                failures[provider_id] = exc
                raise
        return built[provider_id]

    return client_for
```

Add `resolve_connector_passphrase` to `runner.py`'s existing `from src.config import load_config` line (`from src.config import load_config, resolve_connector_passphrase`). `run_checks` passes `org_id`, `store`, and a new `passphrase` parameter through to `resolve_clients`:

```python
def run_checks(
    config: Dict[str, Any],
    store: AppStore,
    org_id: str,
    catalog_paths: Optional[List[str]] = None,
    trigger: str = "manual",
    client_overrides: Optional[Dict[str, Any]] = None,
    demo: bool = False,
) -> Dict[str, Any]:
    ...
    passphrase = resolve_connector_passphrase(config)
    client_for = resolve_clients(config, client_overrides, demo=demo, org_id=org_id, store=store, passphrase=passphrase)
    ...
```

(Only the `client_for = resolve_clients(...)` line and the docstring's "Credentials are not yet per-org" sentence change — remove that sentence, since this task closes sub-project 3b. The rest of `run_checks`'s body is unchanged.)

- [ ] **Step 7: Update `src/dashboard/app.py`'s one call site**

Add `resolve_connector_passphrase` to `src/dashboard/app.py`'s imports (`from src.config import resolve_connector_passphrase` - check first whether it already imports anything from `src.config`, and add to that line instead of a new one if so):

```python
            configured = bool(live) and provider_configured(
                provider["id"], self.config, org_id=org_id, store=self.app_store,
                passphrase=resolve_connector_passphrase(self.config),
            )
```

- [ ] **Step 8: Run the new test and the full existing registry/runner/dashboard test suites**

Run: `.venv/bin/python -m pytest tests/test_registry_per_org_credentials.py tests/test_mvp.py -v`
Expected: all pass. `RunChecksTests` in `test_mvp.py` (Task 6 of org-scope-evidence-store) exercises `run_checks` end-to-end and must still pass unchanged, since its checks run with no stored per-org credentials and expect `check_failed` evidence — same behavior as before, now sourced from the per-org path instead of the global one.

- [ ] **Step 9: Commit**

```bash
git add src/integrations/registry.py src/runner.py src/dashboard/app.py src/config.py tests/test_registry_per_org_credentials.py
git commit -m "feat: run_checks and the dashboard resolve provider clients from per-org credentials"
```

---

### Task 5: Admin API routes

**Files:**
- Modify: `src/api/routes.py` (`register_admin_routes`)
- Test: `tests/test_routes_connectors.py`

**Interfaces:**
- Consumes: `src.appstore.connectors.{get_status, set_credentials, clear_credentials}` (Task 3), `request.store`, `request.actor`, `request.context.get("config", {})` (already used by `list_sso_providers`'s route for the same purpose - see `register_admin_routes`'s existing `sso-providers` route).
- Produces: `GET /api/v1/admin/connectors`, `PUT /api/v1/admin/connectors/{provider_id}`, `DELETE /api/v1/admin/connectors/{provider_id}`.

- [ ] **Step 1: Check how `Request`/`Router` expose the config and path params**

Run: `grep -n "class Request\|def param\|def require\|context" src/api/router.py`

Confirm `request.param("provider_id")` and `request.context.get("config", {})` are the right calls (the existing `sso-providers` route already reads `request.context.get("config", {})`, at `src/api/routes.py`'s `register_admin_routes`).

- [ ] **Step 2: Write the failing test**

```python
import os
import unittest

from src.api.router import Router
from src.api.routes import build_router
from src.appstore.store import Actor, AppStore
from tests import pg_helper


class FakeRequest:
    def __init__(self, store, actor, config, body=None, params=None):
        self.store = store
        self.actor = actor
        self.context = {"config": config}
        self.body = body or {}
        self._params = params or {}

    def param(self, name):
        return self._params[name]

    def require(self, name):
        if name not in self.body:
            from src.appstore.errors import ValidationError
            raise ValidationError("'%s' is required" % name)
        return self.body[name]

    def flag(self, name):
        return bool(self.body.get(name))


class TestConnectorRoutes(unittest.TestCase):
    def setUp(self):
        self.dsn = pg_helper.test_dsn()
        pg_helper.fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()
        self.admin = Actor(None, "System", "admin", org_id=self.org_id)
        os.environ["FIDES_TEST_CONNECTOR_SECRET_KEY"] = "test-passphrase"
        self.addCleanup(lambda: os.environ.pop("FIDES_TEST_CONNECTOR_SECRET_KEY", None))
        self.config = {"storage": {"connector_secret_key_env_var": "FIDES_TEST_CONNECTOR_SECRET_KEY"}}
        self.router: Router = build_router()

    def _dispatch(self, method, path, body=None):
        handler, params = self.router.match(method, path)
        request = FakeRequest(self.store, self.admin, self.config, body=body, params=params)
        return handler(request)

    def test_get_connectors_lists_declared_providers(self):
        status, payload = self._dispatch("GET", "/api/v1/admin/connectors")
        self.assertEqual(status, 200)
        provider_ids = {row["provider_id"] for row in payload["connectors"]}
        self.assertEqual(provider_ids, {"entra", "github", "cloudflare"})

    def test_put_connectors_sets_credentials(self):
        status, payload = self._dispatch(
            "PUT", "/api/v1/admin/connectors/github",
            body={"config": {"organization": "acme"}, "secret": "gh-tok"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["connector"]["secret_set"])

    def test_delete_connectors_clears_credentials(self):
        self._dispatch("PUT", "/api/v1/admin/connectors/github", body={"config": {}, "secret": "gh-tok"})
        status, _ = self._dispatch("DELETE", "/api/v1/admin/connectors/github")
        self.assertEqual(status, 204)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_routes_connectors.py -v`
Expected: FAIL (404/`KeyError` from the router - no `/admin/connectors` route registered yet). If `Router.match` isn't a real public method, adjust the test's `_dispatch` helper to whatever `src/api/router.py` actually exposes (check it in Step 1) — the fixture's job is only to reach the registered handler and its parsed `params`.

- [ ] **Step 4: Add the routes to `register_admin_routes`**

Add `from src.config import resolve_connector_passphrase` to the local imports inside `register_admin_routes` (alongside the existing `from src.appstore import admin as admin_api`), so both new handlers below can use it:

```python
    def get_connectors(request: Request) -> Tuple[int, Any]:
        from src.appstore import connectors as connectors_api
        from src.config import resolve_connector_passphrase
        passphrase = resolve_connector_passphrase(request.context.get("config", {}))
        return 200, {"connectors": connectors_api.get_status(request.store, request.actor, request.actor.org_id, passphrase)}

    def put_connector(request: Request) -> Tuple[int, Any]:
        from src.appstore import connectors as connectors_api
        from src.config import resolve_connector_passphrase
        passphrase = resolve_connector_passphrase(request.context.get("config", {}))
        secret = request.body.get("secret")
        return 200, {"connector": connectors_api.set_credentials(
            request.store, request.actor, request.actor.org_id, request.param("provider_id"),
            dict(request.body.get("config", {})), passphrase, secret=secret,
        )}

    def delete_connector(request: Request) -> Tuple[int, Any]:
        from src.appstore import connectors as connectors_api
        connectors_api.clear_credentials(request.store, request.actor, request.actor.org_id, request.param("provider_id"))
        return 204, None

    router.add("GET", "/api/v1/admin/connectors", get_connectors)
    router.add("PUT", "/api/v1/admin/connectors/{provider_id}", put_connector)
    router.add("DELETE", "/api/v1/admin/connectors/{provider_id}", delete_connector)
```

Add these three `router.add` calls (and their handler definitions above them) inside `register_admin_routes`, right after the existing `sso-providers` route.

- [ ] **Step 5: Run the test and confirm it passes**

Run: `.venv/bin/python -m pytest tests/test_routes_connectors.py -v`
Expected: all pass. If Step 1 revealed a different `Router`/`Request` shape than assumed here, fix the test fixture to match reality, not the routes handlers — the handlers above only rely on `request.store`, `request.actor`, `request.body`, `request.param`, `request.context`, all already used elsewhere in `routes.py`.

- [ ] **Step 6: Commit**

```bash
git add src/api/routes.py tests/test_routes_connectors.py
git commit -m "feat: admin API routes for per-org connector credentials"
```

---

### Task 6: CLI commands

**Files:**
- Modify: `src/appstore/cli.py`
- Test: `tests/test_cli_connectors.py`

**Interfaces:**
- Consumes: `src.appstore.connectors.{get_status, set_credentials, clear_credentials}`, `src.config.load_config`.
- Produces: three new `cli.main()` commands: `connector-status`, `connector-set`, `connector-clear`, each requiring `--org` (matching `seed`/`purge`/`sync-catalog`'s existing pattern) and a provider id as the `target` positional argument.

- [ ] **Step 1: Write the failing test**

```python
import json
import unittest
from io import StringIO
from unittest.mock import patch

from src.appstore import cli
from tests.pg_helper import fresh_database, test_dsn


class TestCliConnectorCommands(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        store = cli.build_store()
        store.dsn = self.dsn
        self.patcher = patch("src.appstore.cli.build_store", return_value=store)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        store.migrate()
        out = StringIO()
        with patch("sys.stdout", out):
            cli.main(["create-org", "Acme Inc"])
        self.org_id = out.getvalue().strip().split(" ")[2]

    def test_connector_status_requires_org(self):
        out, err = StringIO(), StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            code = cli.main(["connector-status", "github"])
        self.assertNotEqual(code, 0)
        self.assertIn("--org", (out.getvalue() + err.getvalue()))

    def test_connector_set_then_status_round_trips(self):
        with patch("sys.stdout", StringIO()), patch("getpass.getpass", return_value="gh-tok-123"):
            code = cli.main([
                "connector-set", "github", "--org", self.org_id, "--config", '{"organization": "acme"}',
            ])
        self.assertEqual(code, 0)

        out = StringIO()
        with patch("sys.stdout", out):
            code = cli.main(["connector-status", "github", "--org", self.org_id])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        row = next(r for r in payload if r["provider_id"] == "github")
        self.assertTrue(row["secret_set"])

    def test_connector_clear_removes_stored_credentials(self):
        with patch("sys.stdout", StringIO()), patch("getpass.getpass", return_value="gh-tok-123"):
            cli.main(["connector-set", "github", "--org", self.org_id, "--config", '{"organization": "acme"}'])
        out = StringIO()
        with patch("sys.stdout", out):
            code = cli.main(["connector-clear", "github", "--org", self.org_id])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `.venv/bin/python -m pytest tests/test_cli_connectors.py -v`
Expected: FAIL (`argparse` rejects `"connector-status"` — not in the `command` choices tuple yet).

- [ ] **Step 3: Update `src/appstore/cli.py`**

Add the three commands to the `choices` tuple:

```python
    parser.add_argument(
        "command",
        choices=(
            "migrate", "seed", "sync-catalog", "purge", "status", "passwd", "create-admin", "create-org",
            "connector-status", "connector-set", "connector-clear",
        ),
    )
```

Add a `--config` (JSON) argument alongside the existing `--config` (path) argument — reuse the existing `target`/`name` positionals instead: `target` is the provider id, and a new `--secret-config` argument carries the JSON. To avoid a name collision with the existing `--config` (config.yaml path), add:

```python
    parser.add_argument("--set-config", help="JSON object of non-secret provider config, for 'connector-set'")
```

Add the three command bodies, right after the existing `create-org` block:

```python
    if args.command in ("connector-status", "connector-set", "connector-clear"):
        if not args.target:
            print("Usage: python3 -m src.appstore.cli %s <provider_id> --org <id>" % args.command, file=sys.stderr)
            return 2
        if not args.org:
            print("%s requires --org <id>" % args.command, file=sys.stderr)
            return 2
        from src.appstore import connectors as connectors_api
        from src.config import resolve_connector_passphrase
        app_config = load_config(args.config)
        passphrase = resolve_connector_passphrase(app_config)
        actor = Actor(None, "System", "admin", org_id=args.org)

        if args.command == "connector-status":
            print(json.dumps(connectors_api.get_status(store, actor, args.org, passphrase), indent=2))
            return 0

        if args.command == "connector-set":
            provider_config = json.loads(args.set_config) if args.set_config else {}
            secret = getpass.getpass("Secret (leave blank to keep the existing one): ")
            connectors_api.set_credentials(
                store, actor, args.org, args.target, provider_config, passphrase,
                secret=secret if secret else None,
            )
            print("Credentials updated for %s" % args.target)
            return 0

        if args.command == "connector-clear":
            connectors_api.clear_credentials(store, actor, args.org, args.target)
            print("Credentials cleared for %s" % args.target)
            return 0
```

Place this block right before the existing `if args.command == "create-admin":` block. Import `load_config` is already imported at the top of `cli.py`; no new import needed there, only the local `from src.appstore import connectors as connectors_api`.

Also update the module docstring's usage list to add the three new commands, matching the existing style:

```
    python3 -m src.appstore.cli connector-status <provider_id> --org <id>
    python3 -m src.appstore.cli connector-set <provider_id> --org <id> [--set-config '{"...": "..."}']
    python3 -m src.appstore.cli connector-clear <provider_id> --org <id>
```

- [ ] **Step 4: Run the test and confirm it passes**

Run: `.venv/bin/python -m pytest tests/test_cli_connectors.py -v`
Expected: all pass.

- [ ] **Step 5: Run the pre-existing CLI test file to confirm no regression**

Run: `.venv/bin/python -m pytest tests/test_cli_org_commands.py -v`
Expected: unchanged, all pass.

- [ ] **Step 6: Commit**

```bash
git add src/appstore/cli.py tests/test_cli_connectors.py
git commit -m "feat: connector-status/connector-set/connector-clear CLI commands"
```

---

### Task 7: Frontend API client + `AdminConnectorsPage`

**Files:**
- Modify: `frontend/src/lib/appApi.ts` (add connector schema, query keys, fetch/mutate functions)
- Create: `frontend/src/pages/admin/AdminConnectorsPage.tsx`
- Modify: `frontend/src/App.tsx` (lazy import + route)
- Modify: `frontend/src/components/AppShell.tsx` (nav entry)
- Test: `frontend/src/pages/admin/AdminConnectors.test.tsx`

**Interfaces:**
- Consumes: `GET/PUT/DELETE /api/v1/admin/connectors[/{provider_id}]` (Task 5); `request()`, `Button`, `Card`, `Page`, `PageHeader`, `SkeletonText`, `useToast` from the existing `appApi.ts`/`components/ui` (same imports `AdminOrgPage.tsx` already uses).
- Produces: `ConnectorStatus` type, `connectorQueryKeys.status`, `fetchConnectorStatus()`, `setConnectorCredentials(providerId, patch)`, `clearConnectorCredentials(providerId)`, `<AdminConnectorsPage/>` at route `/admin/connectors`.

- [ ] **Step 1: Add API client code to `frontend/src/lib/appApi.ts`**

Add near the existing administration section (after `fetchSsoProviders`):

```typescript
const connectorStatusSchema = z.object({
  provider_id: z.string().max(80),
  config: z.record(z.string(), z.unknown()),
  secret_set: z.boolean(),
  secret_hint: z.string().max(4).nullable(),
});

export type ConnectorStatus = z.infer<typeof connectorStatusSchema>;

const connectorEnvelope = z.object({ connectors: z.array(connectorStatusSchema).max(50) });
const connectorRowEnvelope = z.object({ connector: connectorStatusSchema });

export const connectorQueryKeys = Object.freeze({
  status: ["app", "admin", "connectors"] as const,
});

export const fetchConnectorStatus = () => request("/admin/connectors", "GET", connectorEnvelope);

export const setConnectorCredentials = (
  providerId: string,
  patch: { config: Record<string, string>; secret?: string },
) => request(`/admin/connectors/${encodeURIComponent(providerId)}`, "PUT", connectorRowEnvelope, patch);

export const clearConnectorCredentials = (providerId: string) =>
  request(`/admin/connectors/${encodeURIComponent(providerId)}`, "DELETE", z.null());
```

Check the existing `request()` function's handling of a 204/no-body response (grep `z.null()` or similar usage elsewhere in `appApi.ts`, e.g. any existing `DELETE` call) and match whatever pattern is already there instead of introducing a new one.

- [ ] **Step 2: Write the failing frontend test**

```typescript
import { describe, expect, it } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderApp } from "./test/renderApp";

describe("AdminConnectorsPage", () => {
  it("shows a card per declared provider with a Not configured badge", async () => {
    renderApp("/admin/connectors");
    await waitFor(() => expect(screen.getByText(/entra/i)).toBeInTheDocument());
    expect(screen.getAllByText(/not configured/i).length).toBeGreaterThan(0);
  });

  it("saving a secret shows a masked hint, not the raw value", async () => {
    const { admin } = renderApp("/admin/connectors");
    await waitFor(() => expect(screen.getByText(/github/i)).toBeInTheDocument());
    await userEvent.type(screen.getByLabelText(/github token/i), "gh-tok-9999");
    await userEvent.click(screen.getByRole("button", { name: /save/i, hidden: true }));
    await waitFor(() => expect(admin.calls.some(call => call.includes("PUT") && call.includes("/admin/connectors/github"))).toBe(true));
    expect(screen.queryByDisplayValue("gh-tok-9999")).not.toBeInTheDocument();
  });
});
```

Check `frontend/src/Admin.test.tsx` and `frontend/src/test/fakeAdmin.ts` first (the exact `renderApp`/`admin.calls` fixture shape already exists for `AdminUsersPage`'s equivalent tests) and match that fixture's real API instead of guessing at `renderApp`'s signature — adjust this test's setup calls to whatever `fakeAdmin.ts` actually exposes, keeping the two assertions above (a per-provider "not configured" state renders; a saved secret never shows its raw value back).

- [ ] **Step 3: Run the test to verify it fails**

Run: `cd frontend && npx vitest run src/pages/admin/AdminConnectors.test.tsx`
Expected: FAIL (`Cannot find module './AdminConnectorsPage'`).

- [ ] **Step 4: Write `AdminConnectorsPage.tsx`**

```tsx
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlugZap, Save, Trash2 } from "lucide-react";
import {
  AppApiError, appQueryKeys, connectorQueryKeys, ConnectorStatus,
  clearConnectorCredentials, fetchConnectorStatus, fetchSession, setConnectorCredentials,
} from "../../lib/appApi";
import { Button, Card, Page, PageHeader, SkeletonText, useToast } from "../../components/ui";

const PROVIDER_LABELS: Record<string, string> = { entra: "Microsoft Entra ID", github: "GitHub", cloudflare: "Cloudflare" };
const PROVIDER_CONFIG_FIELDS: Record<string, Array<{ key: string; label: string }>> = {
  entra: [{ key: "tenant_id", label: "Tenant ID" }, { key: "client_id", label: "Client ID" }],
  github: [{ key: "organization", label: "Organization" }],
  cloudflare: [],
};
const SECRET_LABELS: Record<string, string> = {
  entra: "Client secret", github: "GitHub token", cloudflare: "Cloudflare API token",
};

function ProviderCard({ status }: { status: ConnectorStatus }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [config, setConfig] = useState<Record<string, string>>(
    Object.fromEntries(Object.entries(status.config).map(([key, value]) => [key, String(value)])),
  );
  const [secretDraft, setSecretDraft] = useState("");
  const [replacing, setReplacing] = useState(!status.secret_set);

  const save = useMutation({
    mutationFn: () => setConnectorCredentials(status.provider_id, {
      config, ...(replacing && secretDraft ? { secret: secretDraft } : {}),
    }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
      setSecretDraft("");
      setReplacing(false);
      toast.push({ title: `${PROVIDER_LABELS[status.provider_id]} credentials saved`, tone: "success" });
    },
    onError: error => toast.push({
      title: "Could not save", body: error instanceof AppApiError ? error.message : "The change was refused", tone: "error",
    }),
  });

  const clear = useMutation({
    mutationFn: () => clearConnectorCredentials(status.provider_id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
      toast.push({ title: `${PROVIDER_LABELS[status.provider_id]} credentials cleared`, tone: "success" });
    },
  });

  const secretFieldId = `${status.provider_id}-secret`;

  return <Card className="admin-connector-card">
    <header className="card-heading">
      <PlugZap size={18}/>
      <div>
        <h3>{PROVIDER_LABELS[status.provider_id] ?? status.provider_id}</h3>
        <p>{status.secret_set ? "Configured" : "Not configured"}</p>
      </div>
    </header>
    <div className="form-grid">
      {PROVIDER_CONFIG_FIELDS[status.provider_id]?.map(field => <label key={field.key}>{field.label}
        <input value={config[field.key] ?? ""} onChange={event => setConfig({ ...config, [field.key]: event.target.value })}/>
      </label>)}
      <label htmlFor={secretFieldId}>{SECRET_LABELS[status.provider_id]}
        {replacing
          ? <input id={secretFieldId} type="password" value={secretDraft} onChange={event => setSecretDraft(event.target.value)}/>
          : <div className="admin-connector-masked">
              <span>{status.secret_hint ? `••••••${status.secret_hint}` : "Not set"}</span>
              <Button variant="secondary" onClick={() => setReplacing(true)}>Replace</Button>
            </div>}
      </label>
    </div>
    <footer className="admin-connector-actions">
      <Button variant="primary" disabled={save.isPending} onClick={() => save.mutate()}>
        <Save size={16}/> {save.isPending ? "Saving" : "Save"}
      </Button>
      {status.secret_set && <Button variant="danger" disabled={clear.isPending} onClick={() => {
        if (window.confirm(`Clear ${PROVIDER_LABELS[status.provider_id]} credentials? Checks for this provider will fail until reconfigured.`)) clear.mutate();
      }}><Trash2 size={16}/> Clear</Button>}
    </footer>
  </Card>;
}

export function AdminConnectorsPage() {
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const isAdmin = session.data?.actor.role === "admin";
  const status = useQuery({ queryKey: connectorQueryKeys.status, queryFn: fetchConnectorStatus });

  if (!session.isPending && !isAdmin) {
    return <Page className="admin-page">
      <PageHeader eyebrow="Administration" title="Connectors" description=""/>
      <Card className="policy-error"><span><strong>Your role cannot view Administration.</strong></span></Card>
    </Page>;
  }

  return <Page className="admin-page">
    <PageHeader eyebrow="Administration" title="Connectors"
      description="Credentials each registered check uses to reach this organization's own Entra ID, GitHub, and Cloudflare accounts."/>
    {status.isPending
      ? <SkeletonText lines={8}/>
      : <div className="admin-connector-grid">
          {status.data?.connectors.map(row => <ProviderCard key={row.provider_id} status={row}/>)}
        </div>}
  </Page>;
}
```

- [ ] **Step 5: Register the route**

In `frontend/src/App.tsx`, alongside the existing admin lazy imports:

```typescript
const AdminConnectorsPage = lazy(() => import("./pages/admin/AdminConnectorsPage").then(module => ({ default: module.AdminConnectorsPage })));
```

And alongside the existing admin routes:

```tsx
            <Route path="/admin/connectors" element={requireAdmin(isAdmin, <AdminConnectorsPage />)} />
```

- [ ] **Step 6: Add the nav entry**

In `frontend/src/components/AppShell.tsx`, inside the `Administration` group's `children` array (alongside `Users & roles`/`Single sign-on`/`Organization`):

```typescript
    { label: "Connectors", to: "/admin/connectors", icon: PlugZap },
```

(Add `PlugZap` to the existing `lucide-react` import at the top of the file if it isn't already imported there.)

- [ ] **Step 7: Run the test and confirm it passes**

Run: `cd frontend && npx vitest run src/pages/admin/AdminConnectors.test.tsx`
Expected: passes, after adjusting Step 2's fixture calls to match the real `renderApp`/`fakeAdmin` API discovered in that step.

- [ ] **Step 8: Run the full frontend test suite, typecheck, and build**

Run: `cd frontend && npx vitest run && npx tsc --noEmit && npx vite build`
Expected: all green, no new failures.

- [ ] **Step 9: Commit**

```bash
git add frontend/src/lib/appApi.ts frontend/src/pages/admin/AdminConnectorsPage.tsx frontend/src/pages/admin/AdminConnectors.test.tsx frontend/src/App.tsx frontend/src/components/AppShell.tsx
git commit -m "feat: admin UI for per-org connector credentials"
```

---

### Task 8: Config/docs cleanup, IntegrationsPage link, full-suite verification, closeout

**Files:**
- Modify: `config/config.example.yaml`, `config/config.prod.yaml` (add `storage.connector_secret_key_env_var`, note the `entra:`/`github:`/`cloudflare:` blocks are demo-only now)
- Modify: `RUNBOOK.md` (document `connector-status`/`connector-set`/`connector-clear`, the new env-derived passphrase, and that per-org credentials replace the old global blocks for real runs)
- Modify: `frontend/src/pages/IntegrationsPage.tsx` (link the three registered-check rows to `/admin/connectors`)
- Modify: `docs/ai/CURRENT_STATE.md`, `docs/ai/DECISIONS.md`, `docs/ai/SESSION_LOG.md`, `docs/ai/LAST_SESSION.md` (AGENTS.md's mandatory closeout)

- [ ] **Step 1: Update `config/config.example.yaml`'s `storage` block**

```yaml
storage:
  # Migration-owner connection. Used ONLY to run AppStore.migrate() (DDL
  # needs owner privileges). Never used for normal request handling.
  postgres_dsn: "postgresql://fides:fides@127.0.0.1:5432/fides"
  # Runtime connection used by the running application for every request.
  # MUST be a non-superuser role (fides_app) - a superuser connection
  # silently bypasses Row-Level Security, defeating tenant isolation.
  postgres_app_dsn: "postgresql://fides_app:fides_app_dev_password@127.0.0.1:5432/fides"
  # Passphrase for pgcrypto encryption of per-org connector credentials
  # (sub-project 3b). Read from an env var in production, never committed.
  connector_secret_key_env_var: "FIDES_CONNECTOR_SECRET_KEY"
```

Task 4 already made this an env-var-name indirection (`connector_secret_key_env_var`, resolved by `src.config.resolve_connector_passphrase`), matching every other secret in this file (`client_secret_env_var`, `token_env_var`, `password_env_var`) - this step only needs the key added to the example file, no further reconciliation.

- [ ] **Step 2: Update `config/config.prod.yaml`'s `storage` block to match**

Add the same `connector_secret_key_env_var` line (or whatever key name Step 1 settled on).

- [ ] **Step 3: Update the `entra:`/`github:`/`cloudflare:` blocks' comments**

Add one line above them: `# These blocks are read only by --demo runs now; real (non-demo) credentials are per-org, set via 'connector-set' or the Connectors admin page (sub-project 3b).`

- [ ] **Step 4: Update `RUNBOOK.md`**

Find the section documenting `entra:`/`github:`/`cloudflare:` config and the `PCI_MVP_ENTRA_CLIENT_SECRET`/`FIDES_GITHUB_TOKEN`/`FIDES_CLOUDFLARE_API_TOKEN` env vars (grep for those names). Add a subsection immediately after it:

```markdown
### Per-org connector credentials (sub-project 3b)

Real (non-demo) checks resolve their provider credentials per org from
Postgres, not from this file. Set `FIDES_CONNECTOR_SECRET_KEY` (a long
random passphrase, generated once per deployment and never rotated
casually - rotating it makes every previously stored secret undecryptable)
before running any real checks. Set an org's credentials:

```bash
python3 -m src.appstore.cli connector-set github --org <org-id> \
  --set-config '{"organization": "your-github-org"}'
# Prompts for the token; leave blank to keep an existing one unchanged.
python3 -m src.appstore.cli connector-status github --org <org-id>
python3 -m src.appstore.cli connector-clear github --org <org-id>
```

Or via the Connectors admin page at `/admin/connectors` (admin-only). The
`entra:`/`github:`/`cloudflare:` blocks in `config.yaml` are only read by
`--demo` runs now.
```

- [ ] **Step 5: Link `IntegrationsPage.tsx`'s registered-check rows to the new admin page**

Find where the three registered providers' detail view renders (grep `registered server-side check` in `frontend/src/pages/IntegrationsPage.tsx`). Add a link/button there:

```tsx
<Button variant="secondary" onClick={() => navigate("/admin/connectors")}>Manage credentials</Button>
```

Check whether `IntegrationsPage.tsx` already imports `useNavigate` from `react-router`; add it if not, matching whatever pattern other pages in this file already use for navigation.

- [ ] **Step 6: Run the full backend and frontend verification**

Run: `.venv/bin/python -m pytest tests/ -q`
Expected: no new failures beyond the pre-existing, documented `test_compliance.py` sqlite-tempfile-DSN failures (see `docs/ai/SESSION_LOG.md`'s 2026-09-04 entry) — confirm the failure count and names match that known baseline before treating any new failure as pre-existing.

Run: `cd frontend && npx vitest run && npx tsc --noEmit && npx vite build`
Expected: all green.

Run: `scripts/check_ai_context.sh`
Expected: passes.

- [ ] **Step 7: Update AGENTS.md's check-module registry note if needed**

This sub-project does not change `CHECK_REGISTRY` or any `CONTROL_ID`, so AGENTS.md's truth-boundary bullet needs no edit — confirm with `git diff src/runner.py` that `CHECK_REGISTRY` is untouched before skipping this step.

- [ ] **Step 8: Update `docs/ai/CURRENT_STATE.md`, `docs/ai/DECISIONS.md`, `docs/ai/SESSION_LOG.md`, `docs/ai/LAST_SESSION.md`**

- `CURRENT_STATE.md`: replace the "Sub-project 3b (per-org connector credentials) is next, not yet specced" sentence with a completion note (mirroring how the 3a completion note reads), and update the "Evidence and provider platform" section's "provider credentials resolve server-side" sentence to say per-org, pgcrypto-encrypted, with `--demo` unaffected.
- `DECISIONS.md`: append an entry for this sub-project, same shape as the 3a entry - what moved, what workaround/tradeoff was accepted (if the config-key-name reconciliation from Step 1 changed anything Task 4 shipped), what regression was found and fixed (if any surfaced during Step 6).
- `SESSION_LOG.md`: one bounded entry summarizing the 8 tasks, final test counts from Step 6, and the commit list.
- `LAST_SESSION.md`: overwrite with a concise handoff per AGENTS.md's closeout protocol.

- [ ] **Step 9: Final commit**

```bash
git add config/config.example.yaml config/config.prod.yaml RUNBOOK.md frontend/src/pages/IntegrationsPage.tsx docs/ai/CURRENT_STATE.md docs/ai/DECISIONS.md docs/ai/SESSION_LOG.md docs/ai/LAST_SESSION.md
git commit -m "docs: closeout for per-org connector credentials (sub-project 3b)"
```
