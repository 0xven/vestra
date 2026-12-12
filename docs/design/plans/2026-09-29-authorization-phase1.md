# Authorization phase 1 plan (behavior-neutral foundation)

Spec: `docs/design/specs/2026-09-29-authorization-design.md` (KLR-080).
Goal: add the permission machinery without changing what any role can do.

## Tasks

1. `src/appstore/permissions.py`: `RESOURCES` (resource to actions), derived
   `PERMISSIONS` frozenset of `resource:action` keys, `ROLE_PERMISSIONS` for the
   four current roles built to equal today's effective access (everyone reads;
   author roles write; admin and approver approve; admin alone manages users,
   org settings, connectors), and `permissions_for_role(role)`.
2. `Actor` (`src/appstore/store.py`): optional `permissions` set defaulting to
   the role's set; `can(permission)`; `require(permission)` raising
   `PermissionError_`. Unknown permission keys raise `ValueError` so a typo
   cannot silently deny or allow.
3. Router (`src/api/router.py`): `add(..., permission=None, public=False)`
   wraps the handler so a declared permission is enforced before it runs;
   `undeclared()` lists routes with neither; `Router(strict=True)` refuses to
   add an undeclared route (phase 2 flips the real router to strict).
4. Session payload (`src/api/routes.py`): add `actor.permissions` (sorted list).
   Frontend type and fakes updated; existing `may_author`/`may_approve` stay.
5. Tests: catalog integrity, each role's set equals today's semantics
   (`may_author`/`may_approve`/`is_admin` agree with the sets), router
   enforcement and strict mode, a ratchet test pinning the count of undeclared
   real routes so it can only go down, session payload.
6. Docs closeout, run backend tests for touched areas and frontend
   typecheck and tests.

## Non-goals

No route gets a permission yet, no call site is swapped, no read is tightened,
no migration (phases 2 to 4).
