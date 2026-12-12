# Authorization phase 4 plan (custom roles and the call-site swap)

Status: built 2026-09-30 with the recommended answer to every decision (user said go with defaults).
Spec: `docs/design/specs/2026-09-29-authorization-design.md` (KLR-080).
Baseline: phases 1 to 3 (`de45181`, `9d72e05`, `bd8a475`, `107d23f`).

## Goal

An admin can define a named role from the permission catalog, assign it to
people, and change it later, with the change taking effect on the next request.
Every check in the code reads permissions, not role names, so a custom role
behaves exactly as its permission list says.

## Where things stand (verified 2026-09-30)

- Route-level checks are permission-based already (`src/api/route_permissions.py`).
- Inside the modules, the old role checks remain: 118 `may_author()`, 32
  `may_approve()`, and 3 `is_admin` sites across 19 files in `src/appstore/`.
  Seventeen modules also compute the per-record `can` blocks the UI reads
  (`"can": {"edit": ...}`) from those checks.
- The frontend reads `actor.may_author` / `may_approve` in 19 places and
  `role === "admin"` on 6 admin pages and the integrations page.
- Actors are built in 7 places: `auth.py` (session resolution, password login,
  SSO first sign-in and link, 5 sites), `store.actor_from_user_id`, and `cli.py`.
- 38 test files and `cli create-org` insert `org` rows directly, and 33 places
  insert `users` rows directly.
- Session resolution reads `users` before the org is known, through the
  `users_login_lookup` policy (`0012_login_lookup_policy.sql`).
- Migration `0026` is the auditor role, so this phase is `0027`.

## Design

### Storage (recommended; departs from the spec, see decision 1)

System roles stay defined in code (`ROLE_PERMISSIONS`) and are never stored.
Only custom roles are stored:

```sql
CREATE TABLE roles (
    org_id      UUID NOT NULL REFERENCES org(id),
    key         TEXT NOT NULL CHECK (key ~ '^[a-z][a-z0-9_]{1,39}$'
                  AND key NOT IN ('admin','approver','owner','employee','auditor')),
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    permissions TEXT[] NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (org_id, key),
    UNIQUE (org_id, name)
);
```

- RLS as every org table (`tenant_isolation`), plus a `roles_login_lookup`
  SELECT policy copying the `0012` pattern, so session resolution stays one
  query (`LEFT JOIN roles`).
- `users.role` integrity: drop the CHECK and add a `BEFORE INSERT OR UPDATE OF
  role` trigger that accepts a system key, or a custom key that exists for the
  same org. A `BEFORE DELETE` trigger on `roles` refuses to delete a role that is
  still assigned. The app checks first and gives a readable message; the triggers
  are the backstop. A test pins the trigger's system-key list to `ROLE_PERMISSIONS`.
- Permissions are one `TEXT[]` per role instead of a join table: one row to
  audit, an atomic update, and nothing to cascade.
- No data migration. Every existing user holds a system key, which stays valid.

Why not seed system roles per org with a foreign key (the spec's version)?
Every path that creates an org would need to seed rows: 38 test files, the CLI,
and a trigger working around `FORCE ROW LEVEL SECURITY` while no org is set. Rows
stored per org could also drift from the code definitions. The trigger approach
keeps database-level integrity without either problem.

### Resolving an actor's permissions

- `permissions.resolve(role, stored)` returns the code set for a system key,
  or `frozenset(stored) & PERMISSIONS` for a custom key. A key that is no longer
  in the catalog is dropped and never raises. An unknown role gets nothing.
- The 7 construction sites go through one helper, `store.actor_from_row(row)`,
  fed by queries that `LEFT JOIN roles`. `Actor.system()` is unchanged.
- The actor is rebuilt on every request, so a role edit applies on the next
  request with no cache to invalidate.

### Managing roles

- New permission `roles:manage`, held only by `admin` by default.
- New module `src/appstore/roles.py`: list (system roles read-only, plus custom
  roles), create, update (name, description, permissions; the key cannot change),
  delete (refused while assigned, with the count), and duplicate (turns a system
  or custom role into a new custom role). Every mutation goes through
  `store.write` with the permission diff in `detail`.
- **No escalation.** An actor may create or edit a role only with permissions
  they hold themselves. They may assign a role to a user (`admin.update_user`,
  `people.update_person`, `create_*`) only if the role's permissions are a
  subset of their own. Admin holds everything, so this only limits custom
  roles that include `users:manage` or `people:write`.
- The last-active-admin guard stays tied to the system `admin` role, because it
  is the one role guaranteed to hold every permission.
- The catalog gains human-readable labels (`RESOURCE_LABELS`, `ACTION_LABELS`)
  so the UI and the API describe permissions from one source.

### API (added to `route_permissions.py`)

| Route | Permission |
| --- | --- |
| `GET /api/v1/permissions` (catalog with labels) | `roles:manage` or `users:manage` |
| `GET /api/v1/roles` | `roles:manage`, `users:manage`, or `people:write` (the role pickers need it) |
| `POST /api/v1/roles`, `PATCH /api/v1/roles/{key}`, `DELETE /api/v1/roles/{key}` | `roles:manage` |
| `POST /api/v1/roles/{key}/duplicate` | `roles:manage` |

### The call-site swap

- Each `may_author()` becomes `actor.can("<resource>:write")` and each
  `may_approve()` becomes `actor.can("<resource>:approve")`. `<resource>` is
  the key the route table already uses for the route that calls that function.
  That matters where a module serves several resources: `audits.py` handles audits
  and requests, `people.py` handles people and tasks, `controls.py` handles
  controls and frameworks, and `vendors.py` handles vendors and findings.
  `is_admin` maps to `users:manage`, `org_settings:manage`, `connectors:manage`,
  or `reports:read_admin`.
- The `can` blocks in each module's shape function use the same keys.
- For the five system roles, the swap cannot change behavior. The parity tests
  already prove that every `:write` key matches `may_author()`, every
  `:approve` key matches `may_approve()`, and the admin-only keys match
  `is_admin`, whichever resource is chosen. The resource choice only changes
  what a custom role can do.
- After the swap, `may_author`, `may_approve`, and `is_admin` are deleted from
  `Actor`, and a test fails if any reappears. The session payload drops
  `may_author`/`may_approve`, and the frontend uses `can(...)` everywhere
  (19 reads plus the 7 `role === "admin"` checks).

### Denied actions are audited

`_dispatch_api` records a `security.permission_denied` audit event (the actor,
method, path, and permission) whenever a `PermissionError_` escapes a handler.
The event is written in its own transaction, because the denied request never
opened one. The spec promised this and it is not built yet. The UI hides
controls a role cannot use, so these events mean stale UI or probing.

### Frontend

- New page `/admin/roles` (Administration group, `roles:manage`):
  - A table of roles with the member count for each.
  - A system role opens read-only, with a "Duplicate as custom role" action.
  - A custom role opens a drawer with name, description, and a permission
    matrix: resources as rows, actions as columns, labels from `/permissions`,
    and grouping that follows the sidebar groups.
  - Delete is disabled while members exist, with the reason shown.
- The role selects on Users and Personnel load from `/api/v1/roles`, so the
  hardcoded `ROLES` arrays are removed. Zod role enums become `z.string()`, and
  `ROLE_TONE` falls back to neutral for custom roles.
- The fakes get a `FakeRolesApi`. Custom-role users in the fakes carry their
  stored permissions.

## Tasks (four commits)

1. **4a, call-site swap (no behavior change for system roles).** Swap the
   backend and frontend reads, drop the `may_*` fields, and add the
   `security.permission_denied` audit.
   - Verification: `route_access.json` stays unchanged and the full suite passes.
   - New agreement test: for each resource, a synthetic actor holding only that
     resource's permissions is swept across every route. Any route whose
     route-level permission it holds, but whose handler still raises
     `PermissionError_`, means the in-module key disagrees with the route table.
   - Same limit as the golden: the sweep uses empty bodies, so a gate behind
     validation can hide. Every swapped file is also reviewed against its routes.
2. **4b, storage and API.** Migration `0027`, `permissions.resolve`, the actor
   helper, `roles.py`, the escalation rules, routes, catalog labels, and a
   key-stability snapshot (`tests/golden/permission_keys.json`: removing or
   renaming a key fails the test, and adding one means updating the snapshot).
3. **4c, frontend.** The Roles page, API-fed role pickers, and fakes.
4. **4d, docs and verification.** Full backend suite, frontend typecheck, tests,
   and build, then README, RUNBOOK, and memory files. Also check that the
   `config.prod.yaml` environment migrates cleanly on start.

## Tests to add

- Migration: an unknown role is rejected on insert and update; a system key is
  accepted; a custom key from the same org is accepted and one from another org
  is rejected; deleting an assigned role is refused; a key that collides with a
  system key is rejected; RLS hides one org's roles from another.
- Roles API: create, update, delete, and duplicate, each with its audit event;
  unknown permission keys and bad keys or names are rejected.
- Escalation: a custom `users:manage` role cannot create a role above itself or
  assign one; the last-admin guard is unchanged.
- Session: a custom-role user gets exactly the stored set; an edit applies on
  the next request; a stale key is dropped; `/api/v1/session` reports it.
- The agreement sweep, a test that `may_*` and `is_admin` are gone, and the key
  snapshot.
- Frontend: Roles page CRUD against the fakes; pickers list custom roles; the nav
  follows a custom role's permissions.

## Decisions needed

1. **Storage.** Keep system roles in code and store only custom roles, with
   trigger-enforced integrity (recommended), or seed all five roles per org
   with a foreign key as the spec said.
2. **Who manages roles.** Add a new admin-only `roles:manage` plus the
   no-escalation rule (recommended), or allow it for anyone with `users:manage`.
3. **Admin-only permissions in custom roles.** Allow `users:manage`,
   `connectors:manage`, `org_settings:manage`, `audit_log:read`, and
   `roles:manage` in a custom role, bounded by no-escalation (recommended), or
   keep them admin-only.
4. **Editing system roles.** Not editable, and "Duplicate as custom role"
   covers the need (recommended), or editable per org.
5. **Demo seed.** Leave out a sample custom role for now (recommended), or
   seed one, such as a "Vendor manager", and teach `samples purge` to remove it.

## Out of scope

- Record-level ownership, and per-framework or per-department scoping.
- Time-bound or just-in-time access grants.
- Mapping SSO or IdP groups to roles.
- A periodic access-review report. PCI DSS 7.2.4 asks for reviews of accounts
  and their privileges, which makes this a strong follow-up once roles are
  editable.
- Role switching in `?preview=1`.
