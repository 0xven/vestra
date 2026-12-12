# Authorization phase 3 plan (narrow reads, auditor role)

Status: backend built 2026-09-29 with the proposed defaults (user said go with defaults).
Frontend built too: `lib/permissions.ts`, nav and route gating, degraded queries.
As built: access requests are external Trust Center inquiries with no link to a
user, so employees get none (no `access:read_own`). The auditor's `audit_log:read`
reads the whole log, so vendor change events are visible to auditors although
vendor records are not.
Spec: `docs/design/specs/2026-09-29-authorization-design.md` (KLR-080).
Baseline: phases 1 and 2 (`de45181`, `9d72e05`) plus the legacy-route fix.

Today every role reads every register. This is the only phase that removes read
access, so each cell in the table is a product decision. Owner and approver keep
full reads.

## Read-scope table (mark up the cells you disagree with)

`full` = list and detail. `own` = only records tied to the signed-in user.
`published` = only what the Trust Center exposes. `none` = 403.
Proposed defaults are what I would ship.

| Resource | Employee | Auditor | Why |
| --- | --- | --- | --- |
| policies | full | full | Everyone must read policies they attest to |
| controls, frameworks | none | full | Assessment scope; employees do not need it |
| documents (evidence) | none | full | Evidence is the auditor's job |
| audits, information requests | none | full | Auditor works these |
| evidence, dashboard, integrations directory | full | full | Posture only; no record detail. See open question 1 |
| vulnerabilities | none | full | |
| risks | none | full | Risk assessment is core SOC 2 evidence |
| vendors, vendor findings | none | none | Spec said no vendor detail; see open question 2 |
| assets, privacy activities | none | full | PCI scoping and privacy evidence |
| ai systems, roadmap, custom tests | none | none | Internal planning |
| people (roster) | own | none | Employee sees own record and workload only |
| tasks | own | none | |
| access requests | own | none | Employee sees requests they raised |
| answers, questionnaires | none | none | Sales-facing content |
| trust center | published | published | |
| reports | non-admin reports | none | Existing admin-only flag stays |
| record history (audit-events) | records they can read | full | Must not leak records the role cannot read |
| audit log page | none | full | Spec: auditor reads the audit log |

## Tasks

1. **Catalog and roles.** Add `people:read_own`, `tasks:read_own`,
   `access:read_own`, `trust_center:read_published`. Rebuild
   `ROLE_PERMISSIONS` from the table; add the `auditor` system role (reads
   only, no self-service, no writes). Parity tests updated: employee and
   auditor no longer satisfy "everyone reads everything".
2. **Router support for alternatives.** `permission` may be a tuple (any of).
   List routes for people, tasks, and access requests take
   `(x:read, x:read_own)`; the handler filters to the actor's own records
   when the actor lacks full `x:read` (server-side, never the client).
3. **Record history.** `GET /audit-events` and `GET /policies/{id}/audit`
   check read permission on the entity's resource (map `entity_type` to
   resource). Unknown entity types deny.
4. **Routes outside `/api/v1`.** `/api/dashboard` and `/api/integrations`
   already check `evidence:read` and `integrations:read` (fixed this session,
   see below); keep them consistent with the table.
5. **Auditor as a stored role.** Migration `0026`: widen the `users.role`
   CHECK to include `auditor`; add it to `ROLES` in `admin.py` and to the two
   role sets in `people.py`; expose it in the Users and Personnel role
   selects. (Phase 4 replaces the CHECK with the per-org roles table.)
6. **Frontend.** `useCan(permission)` from `session.actor.permissions`.
   Hide navigation groups and gate routes by permission, replacing
   `role === "admin"` checks. Pages that fetch several resources at once
   (Knowledge search, Overview, Dashboard) must degrade per query: a 403 on
   one source omits that source instead of failing the page. Update the fakes
   and the design preview so `?preview=1` can act as employee and auditor.
7. **Tests.** Add `auditor` to the route-access golden (`ROLES`), regenerate
   after reviewing the diff (must be only removals for employee and the new
   auditor column). Add tests: employee cannot list vendors, sees only own
   tasks/people/access requests; auditor cannot write anything (every
   non-GET route denies); history does not leak unreadable entities;
   frontend hides and degrades.
8. **Docs and verification.** Full backend suite, frontend typecheck, tests,
   and build; then live check in the design preview as each role.

## Data leak vectors to check explicitly

- Detail responses that embed other resources (a control returns linked
  policies, documents, and history; a policy returns assignments). Each embed
  must be filtered by the caller's permissions or the parent read must imply
  them. Task 7 has a test per embed.
- The dashboard and `/overview` aggregate counts across registers the role
  cannot read. Counts alone are acceptable for employee (question 1); record
  names are not.
- `GET /users` and `/session` stay open to any signed-in user (pickers need
  names). Emails and roles are exposed to employees today; keep unless you
  say otherwise (question 3).

## Open questions

1. May an employee see the dashboard's posture numbers (framework readiness
   percentages, check pass counts), or should the dashboard be
   owner-and-above only? Default: employees see it.
2. Should the auditor see vendors and vendor findings? SOC 2 CC9.2 and
   PCI 12.8 evidence lives there. Default: no, as the spec said. Recommend
   reconsidering: auditors normally need it.
3. Should employees keep the full user list (names, emails, roles)? Default:
   yes, needed for assignee pickers.
4. Should an auditor be able to download reports and see the risk register
   as read-only exports? Default: risks yes, reports no.

## Out of scope

Custom roles, the `can()` call-site swap, and record-level ownership scoping
beyond "own" (phase 4 and later).
