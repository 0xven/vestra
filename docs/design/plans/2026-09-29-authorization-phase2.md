# Authorization phase 2 plan (route enforcement)

Spec: `docs/design/specs/2026-09-29-authorization-design.md` (KLR-080).

1. Record a golden: `tests/route_access.py` sweeps every route as every role
   (dummy path ids, empty body; `PermissionError_` = deny) and
   `tests/test_route_access_golden.py` compares to
   `tests/golden/route_access.json` (`REGEN_ROUTE_ACCESS=1` rewrites it).
   Generated before any change (197 routes, 194 swept; purge skipped).
2. Catalog: add `history:read` and self-service actions
   (`policies:acknowledge`, `tasks:complete`, `access:request`,
   `requests:submit`, `integrations:bookmark`) held by every role.
3. Central table `src/api/route_permissions.py`; `Router` takes
   `permissions`, `public_routes`, `authenticated_routes`; `build_router` is
   strict. Rules: GET read, mutation write, approve verbs approve (from the
   existing `may_approve` sites), `/admin/*` and sample purge manage.
4. Review the golden diff (tightening only), regenerate, add coverage tests
   (no undeclared, no stale table entries).
5. Full backend run, docs closeout. Call-site swap deferred to phase 4.
