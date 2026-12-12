# Finer-grained authorization design

Status: decisions taken 2026-09-29 (KLR-080); nothing here is built yet.

## Where authorization stands today (verified in code)

- Four roles on `users.role`: `admin`, `owner`, `approver`, `employee`
  (`src/appstore/admin.py` `ROLES`). Org isolation is separate and solid
  (Postgres RLS, KLR tenancy work); this spec is only about what a user may do
  inside their own org.
- Only three checks exist, all on `Actor` in `src/appstore/store.py`:
  `may_author()` (admin, owner, approver; 118 call sites across 19 modules),
  `may_approve()` (admin, approver; 32 call sites), and `is_admin` (user
  administration, connectors, org settings, admin-only reports).
- Reads are not gated. Any signed-in user, including an `employee`, can read
  every register in the org: vendors and findings, vulnerabilities, risks,
  personnel records, audits, evidence, questionnaires. `src/api/routes.py`
  attaches no permission to routes; each module checks (or forgets to check)
  for itself.
- `owner` means "may write anywhere". There is no domain or record ownership
  scoping, so a policy owner can edit vendor risk.
- The frontend hides admin pages with `role === "admin"` (App.tsx, AppShell,
  admin pages). That is cosmetic; the server is the authority.
- Existing separation-of-duties rules (author cannot approve own policy, AI
  system owner cannot approve, risk acceptance needs approver/admin) live inside
  individual modules and must survive this change.

## Gaps this design closes

1. Least privilege on reads (employee sees everything).
2. No permission finer than author/approve/admin, so sensitive actions
   (accept risk, scope an asset out, publish to the Trust Center, manage
   connectors) cannot be granted separately.
3. No read-only external role for an auditor or QSA, which the product needs
   to be credible for PCI and SOC 2.
4. Nothing enforces that a new route declares any authorization at all.

## Proposed model

**Permissions** are `resource:action` strings, e.g. `policies:read`,
`policies:write`, `policies:approve`, `vendors:write`, `risks:accept`,
`assets:scope_out`, `trust_center:publish`, `users:manage`, `connectors:manage`,
`audit_log:read`. One flat catalog in `src/appstore/permissions.py`.

**Roles** are named sets of permissions defined in code (system roles), so they
are reviewable in git and testable:

| Role | Intent |
| --- | --- |
| admin | everything |
| approver | read all, write all registers, all `:approve`/`:accept` permissions, no user or connector management |
| owner | read all, write registers, no approve/accept permissions |
| employee | read own work, policies, published Trust Center content, own tasks and access requests |
| auditor (new) | read-only on frameworks, controls, evidence, audits, policies, audit log; no personnel or vendor detail; no writes |

**Enforcement, fail closed and central:**

- `Actor.can(permission)` and `Actor.require(permission)` (raises the existing
  `PermissionError_`).
- `router.add(method, path, handler, permission=...)`: the router rejects with
  403 before the handler runs. A test walks every registered `/api/v1` route
  and fails if one has neither a permission nor an explicit `public` marker.
  This is what stops a future route from shipping open.
- Module-level checks stay for record-level rules (separation of duties,
  "cannot approve own"), now expressed as `require("x:approve")` plus the
  existing same-person guard.
- `may_author`/`may_approve`/`is_admin` remain as thin shims during migration
  (`may_author` = has any `:write` in the module's resource), then are deleted.
- `GET /api/v1/session` returns the actor's permission list; the frontend
  gates controls with `can("x:y")` instead of `role === "admin"`. UI stays
  cosmetic, server stays authoritative.

**Audit:** a denied action logs a `security.permission_denied` audit event
(same pattern as the KLR-058 reset failures).

## Phasing

1. Permission catalog, role map, `Actor.can/require`, router `permission=`
   argument, session payload. Behavior unchanged: roles map to exactly today's
   effective access (read open to all four roles). Route-coverage test added.
2. Route enforcement (built 2026-09-29). Every `/api/v1` route is in
   `src/api/route_permissions.py` (`ROUTE_PERMISSIONS`, `PUBLIC`,
   `AUTHENTICATED`) and the real router is strict, so an undeclared route fails
   at startup. In-module `may_author`/`may_approve` checks stay as defense in
   depth; swapping the 118 + 32 call sites for `can(...)` moved to phase 4,
   because it only matters once a role's permissions can differ from its name.
   Not fully behavior-neutral: route-level checks apply uniformly, which
   tightened 88 routes (golden `tests/golden/route_access.json` regenerated,
   diff reviewed: no route loosened). Verified-ungated mutations now denied to
   employees: policy PATCH/DELETE/submit/publish/archive/restore/assign and
   `POST /sample-data/purge` (was open to any signed-in user). Self-service
   actions (acknowledge a policy, complete or attach evidence to a task, raise
   an access request, submit an information request, bookmark an integration)
   have their own permissions that every role holds.
3. Tighten reads per the role table (employee scope, new auditor role). This is
   the only phase that changes behavior; each restriction is a decision.
4. Per-org custom roles (decided: in scope, KLR-080) plus the deferred
   call-site swap from phase 2. Superseded in detail by
   `docs/design/plans/2026-09-30-authorization-phase4.md`, which proposes
   keeping system roles in code and storing only custom roles (migration
   `0027`; `0026` became the auditor role). Original text:
   `roles` (org_id, key, name, description, is_system) and `role_permissions`
   (org_id, role_key, permission), both with RLS; drop the
   `users.role` CHECK from `0001` and replace it with a composite foreign key
   to `roles (org_id, key)`. System roles (admin, approver, owner, employee,
   auditor) are seeded per org from the code definitions, cannot be deleted,
   and `admin` always keeps every permission so an org cannot lock itself out.
   Custom roles are created from a permission list in the admin UI, audited,
   and refuse a change that would leave zero active admins (existing rule).
   `Actor` loads its permission set from the DB at session resolution, so a
   role edit takes effect on the next request.

## Decisions (taken 2026-09-29)

1. Add the read-only `auditor` role: yes.
2. Employee reads are narrow: policies, own tasks, access requests, training,
   published Trust Center; not vendors, vulnerabilities, risks, personnel, or
   audits.
3. Per-org custom roles: in scope now (phase 4 above), with an admin UI.
4. `owner` stays org-wide; record-level ownership is a separate later feature.

## Risks

- Phase 3 can lock someone out of a page they use; mitigated by the golden
  test in phase 2 and doing phase 3 behind explicit decisions.
- Test fixtures assume broad reads; expect fake-API and unit test updates.
- Existing users keep their current role; no data migration for phases 1 to 3
  except seeding the `auditor` system role; phase 4 replaces the CHECK.
- Custom roles make the permission catalog a public contract: renaming a
  permission later silently changes what a stored role grants. Treat catalog
  keys as stable and add a test pinning them.
