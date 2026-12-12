# SOC 2 compliance automation platform

- Date: 2026-10-24
- Status: Accepted, in implementation
- Owner: lead (Opus), workstreams implemented by sub-agents in parallel worktrees

## Goal

Make NullExpert a full SOC 2 compliance automation platform: an accurate model
of the AICPA Trust Services Criteria, the program objects a SOC 2 examination
actually needs (scope, report type, observation period, system description,
complementary controls, subservice organizations), the operating records
auditors sample (incidents, continuity exercises, user access reviews), and
continuous monitoring that is honest about what it has and has not proven.

## Accuracy rules (apply to every workstream)

1. The standard is the AICPA **2017 Trust Services Criteria for Security,
   Availability, Processing Integrity, Confidentiality, and Privacy (With
   Revised Points of Focus, 2022)**. The system description is evaluated
   against **DC 200, 2018 Description Criteria for a Description of a Service
   Organization's System in a SOC 2 Report (With Revised Implementation
   Guidance, 2022)**, DC 1 to DC 9.
2. Criterion and point-of-focus text is AICPA copyright. Every summary and
   point of focus in NullExpert is an original short paraphrase, never the
   standard's wording. Say so in `_meta.note`.
3. There are exactly **61 criteria**: CC1.1 to CC9.2 (33, the Common
   Criteria, required in every SOC 2 report), A1.1 to A1.3 (3), C1.1 to C1.2
   (2), PI1.1 to PI1.5 (5), and P1.1 to P8.1 (18: P1.1, P2.1, P3.1, P3.2,
   P4.1, P4.2, P4.3, P5.1, P5.2, P6.1 to P6.7, P7.1, P8.1). No invented
   criteria. The former NullExpert-only `CC6.9` is removed.
4. CC1 to CC5 restate the 17 COSO 2013 internal control principles: CC1.1 to
   CC1.5 are principles 1 to 5, CC2.1 to CC2.3 are 13 to 15, CC3.1 to CC3.4
   are 6 to 9, CC4.1 to CC4.2 are 16 to 17, CC5.1 to CC5.3 are 10 to 12.
5. SOC 2 is an attestation, not a certification. Copy never says
   "SOC 2 certified" or "SOC 2 compliant" about the customer's organization;
   it says "ready for", "in observation", "report issued". A Type 1 report is
   as of a date; a Type 2 report covers a period (typically 3 to 12 months).
6. Truth boundary (AGENTS.md): demo runs prove nothing; sample records are
   labeled; nothing is described as connected or verified without a non-demo
   run. Derived values are computed on read, never stored.
7. Product copy has no em dashes. Figtree, tokens, existing primitives only.

## Architecture decisions

### D1. Catalog shape (`catalogs/soc2.json`)

- Families: `cc1`..`cc9`, `a1`, `c1`, `pi1`, `p1`..`p8`. Each family adds
  `category`: one of `security`, `availability`, `processing_integrity`,
  `confidentiality`, `privacy`.
- Each control: `control_id`, `summary`, `status` (`automatable` | `hybrid` |
  `manual`), `check_modules` (array of strings, may be empty), `notes`,
  `category`, `points_of_focus` (array of short original paraphrases), and
  `coso_principle` (integer, CC1.x to CC5.x only).
- `_meta.categories`: `[{id, title, required, description}]`, security
  `required: true`, the others `false`.
- **`check_modules` replaces `check_module` in both catalogs.** The loader
  still accepts the legacy single `check_module` key (normalizing it to a
  one-element list) so old fixtures load, and refuses a control carrying both.

### D2. Check module to criterion mapping (the source of truth is the catalog)

| Check module | Provider | SOC 2 | PCI DSS v4.0.1 | Registered |
| --- | --- | --- | --- | --- |
| `entra_mfa_coverage` | entra | CC6.1 | 8.4.2 | yes |
| `entra_conditional_access` | entra | CC6.6 | 8.4.3 | yes |
| `entra_privileged_roles` | entra | CC6.3 | 7.2.4 | yes |
| `entra_stale_accounts` | entra | CC6.2 | 8.2.6 | yes |
| `github_branch_protection` | github | CC8.1 | 6.2.1 | yes |
| `cloudflare_tls_minimum` | cloudflare | CC6.7 | 4.2.1 | yes |
| `entra_password_policy` | entra | none (CC6.9 removed) | 8.3.6 | no, declared only |
| `github_org_two_factor` | github | CC6.1 | none | new (B2) |
| `github_dependabot_alerts` | github | CC7.1 | none | new (B2) |
| `cloudflare_waf_managed_rules` | cloudflare | CC6.6 | 6.4.2 | new (B2) |
| `cloudflare_always_use_https` | cloudflare | CC6.7 | 4.2.1 | new (B2) |
| `intune_device_compliance` | entra (Graph) | CC6.8 | none | new (B2) |

### D3. One execution, every mapped control (fixes a real defect)

Check modules hard-code `CONTROL_ID` (for example `"8.4.2"`) and the runner
stored each result under that id, so SOC 2 criteria never received evidence.
From now on the runner executes each registered module **once per run** and
records **one evidence snapshot per mapped catalog control**, with
`control_id` set to that control. A control mapped to several modules gets
one snapshot per module. Latest-evidence lookups are keyed by
`(control_id, check_module)`.

Combined state for a control with several registered modules, worst first:
`fail` > `check_failed` > `stale` > `not_monitored` (no real result yet) >
`pass`. A control is passing only when every registered module mapped to it
has a fresh passing non-demo result. Declared-but-unregistered modules are
listed and never affect state. The proof rule (KLR-046) is unchanged:
`monitoring_state == "passing"` still means "a passing registered check".

API shape added to every control object (dashboard and `/api/v1/controls`):
`check_modules: string[]` and `checks: [{module, registered, state,
checked_at, summary, demo}]`. `check_module` stays as the first entry (or
null) for compatibility.

### D4. Control monitors: tests over NullExpert's own records

A monitor is a rule evaluated on read over the org's own records (policies,
personnel, tasks, vendors, risks, vulnerabilities, assets, incidents,
exercises, access reviews). Monitors are many-to-many with criteria and are
declared in code (`src/appstore/monitors.py`, `MONITORS`), each with
`criteria: {"soc2": [...], "pci-dss-4": [...]}` (PCI only where the mapping
is exact).

Result: `{id, title, status: "passing" | "failing" | "no_data", population,
failing: [{kind, id, label, reason}] (max 50), sample_based, evaluated_at}`.
`no_data` when the population is empty. `sample_based` is true when any
record in the population has `origin = 'sample'`.

**Proof rule extension (new KLR):** a monitor counts as proof for its mapped
controls only when it is `passing` and not `sample_based`. A sample-backed or
empty monitor proves nothing, the same way a demo run proves nothing.

Control objects gain `monitors: [{id, title, status, sample_based}]`.

### D5. SOC 2 program (one per org)

Report type (`type_1` with `as_of_date`, `type_2` with `period_start` and
`period_end`, 90 to 366 days), categories in scope (security always on),
system name, auditor firm, status (`planning`, `readiness`, `observation`,
`fieldwork`, `report_issued`). Readiness is derived per in-scope category
from the existing control readiness rule; out-of-scope categories are
excluded, never counted as gaps. Control matrix export (CSV via
`spreadsheet_safe`, and JSON).

### D6. System description (DC 200)

Nine sections, DC1 to DC9, each with content, status (`draft`, `in_review`,
`approved`) and segregation of duties (the last editor cannot approve).
Structured registers behind DC6 and DC7: complementary user entity controls
(CUECs) and subservice organizations (linked to vendors, carve-out or
inclusive method, with their complementary subservice organization controls,
CSOCs). DC8 is derived (out-of-scope categories and criteria marked not
applicable with their exception notes). DC9 is a significant changes log.
DC4 lists incidents flagged significant (wired after incidents land).
Markdown export assembles all nine.

### D7. Operating registers

- **Incidents** (CC7.3, CC7.4, CC7.5, DC4): reported, triaged, contained,
  resolved, closed; every person may report (`incidents:report`); closing a
  security incident needs a post-incident review; high and critical closures
  need `incidents:approve`.
- **Continuity exercises** (CC7.5, CC9.1, A1.2, A1.3): incident response
  tabletops, disaster recovery tests, backup restore tests, business
  continuity walkthroughs, with RTO and RPO targets and actuals, outcome, and
  follow-up; due dates derived (annual).
- **Access reviews** (CC6.1, CC6.2, CC6.3): campaigns per system with
  reviewer, items populated from NullExpert users, access grants, or a CSV
  import; keep, revoke, or modify decisions with reasons; reviewers never
  decide their own account; completion needs every item decided and every
  revocation confirmed.

## Permissions (scaffolded on master before the fan-out)

New registers (read, write, approve): `soc2`, `incidents`, `continuity`,
`access_reviews`. New read-only resource: `monitors`. New self-service key:
`incidents:report`. Auditors read all five. Employees get only
`incidents:report`.

## Parallel work layout

Every feature owns its own files so branches merge without conflicts:

| Shared registry | Per-feature file |
| --- | --- |
| `src/api/routes.py`, `src/api/route_permissions.py` | `src/api/features/<feature>.py` (`ROUTE_PERMISSIONS`, `HISTORY_RESOURCE`, `register(router)`) |
| `src/appstore/seed.py` (seed and purge) | `src/appstore/seed_<feature>.py` (`PURGE_TABLES`, `seed()`), composed by `seed_soc2.py` |
| `frontend/src/App.tsx`, `routes.ts`, `AppShell.tsx`, `lib/permissions.ts` | already wired to `pages/<Feature>Page.tsx` stubs |
| `frontend/src/dev/designPreview.ts` | `test/fake<Feature>.ts`, composed by `test/fakeSoc2Suite.ts` |

Feature modules under `src/api/features/` import nothing from `src.api.routes`
at module level (circular import); import helpers inside `register()`.

Migrations are reserved: 0034 catalog and first run (A), 0035 multi-check
(B1), 0036 SOC 2 program (C1), 0037 system description (C2), 0038 incidents
(D), 0039 continuity (E), 0040 access reviews (F), 0041 monitors if needed
(G).

| Id | Workstream | Owns |
| --- | --- | --- |
| A | Catalog accuracy and first run | `catalogs/*.json`, `seed_compliance.py` sync rules, catalog tests |
| B1 | Multi-check evidence foundation | `src/catalog.py`, `src/runner.py`, `evidence.py`, controls monitoring state, dashboard payload |
| B2 | Five new vendor checks | `src/checks/*`, provider clients and demo clients, registry |
| C1 | SOC 2 program, readiness, criteria, control matrix | `soc2_program.py`, `features/soc2_program.py`, `Soc2Page.tsx` |
| C2 | System description, CUECs, subservice orgs, changes | `system_description.py`, `features/system_description.py`, `SystemDescriptionPage.tsx` |
| D | Incidents | `incidents.py`, `features/incidents.py`, `IncidentsPage.tsx` |
| E | Continuity exercises | `continuity.py`, `features/continuity.py`, `ContinuityPage.tsx` |
| F | Access reviews | `access_reviews.py`, `features/access_reviews.py`, `AccessReviewsPage.tsx` |
| G | Control monitors | `monitors.py`, `features/monitors.py`, `MonitorsPage.tsx`, proof rule in `controls.py` |
| H | SOC 2 policy templates and knowledge | `policyTemplates.ts`, Policy builder, Knowledge base articles |
| I | Framework-agnostic frontend | framework switcher, no hard-coded `pci-dss-4`, first-run dashboard |

After the merge, a second phase wires monitors over incidents, continuity,
and access reviews; adds bell, calendar, and report entries; feeds DC4 from
incidents; and regenerates `tests/golden/route_access.json`.
