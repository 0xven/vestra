# Framework-agnostic catalog schema + SOC 2 content

Sub-project 2b of the Fides rebuild program. Fides currently models exactly
one compliance framework (PCI DSS v4.0.1, 128 controls in
`controls_catalog.json`) and every consumer of that file assumes a single
framework. This sub-project generalizes the catalog to support multiple
frameworks and adds real SOC 2 content as the second one.

## Goal

Full parity with PCI: SOC 2 gets real, checked-in control content (not a
stub), mapped to existing/planned check modules where a real automated check
evidences it, at the same authoring depth as the PCI catalog.

## Scope

**In scope:**
- Generalizing `controls_catalog.json` into a multi-framework catalog layout.
- SOC 2 content: AICPA 2017 Trust Services Criteria, **Common Criteria
  (CC1.1–CC9.2)** plus the **Availability** category (A1.1–A1.3). This is the
  mandatory security core plus the next most commonly selected optional
  category.
- Updating every backend consumer (`src/catalog.py`, `src/runner.py`,
  `src/dashboard/app.py`, `src/appstore/seed_compliance.py`) to load and
  serve multiple frameworks correctly.
- A framework switcher in the dependency-free static dashboard
  (`src/dashboard/static/index.html`).

**Out of scope (follow-up work):**
- Processing Integrity, Confidentiality, and Privacy TSC categories.
- ISO 27001 content (stays a stub, unchanged).
- The real frontend app under `frontend/dist` — its structure hasn't been
  read yet; adding a framework switcher there is a separate task.
- Any new check module. This sub-project only maps SOC 2 controls to check
  modules that are already registered in `CHECK_REGISTRY` or already declared
  as planned (`entra_password_policy`), exactly as AGENTS.md's truth-boundary
  rule already requires for PCI.

## File layout

Move today's `controls_catalog.json` content, unchanged, to
`catalogs/pci_dss.json`. Add `catalogs/soc2.json` in the same shape (a
`_meta` block + `requirement_families`, renamed conceptually but not
structurally — SOC 2's "families" are the CC/A categories). Add
`catalogs/index.json`:

```json
{
  "frameworks": [
    {"id": "pci-dss-4", "path": "catalogs/pci_dss.json"},
    {"id": "soc2", "path": "catalogs/soc2.json"}
  ]
}
```

Control-ID uniqueness (enforced today in `load_catalog`) stays enforced
**per file**, not globally. PCI's numeric IDs (`8.4.2`) and SOC 2's
alphanumeric IDs (`CC6.1`) don't collide by construction, but nothing in the
design depends on that — each catalog's IDs are only ever looked up within
that catalog's own load, never merged into one global ID space.

## `src/catalog.py`

- `load_catalog(path)` — signature and behavior unchanged. Existing callers
  that pass an explicit path keep working.
- New `load_catalogs(index_path="catalogs/index.json") -> Dict[str, Dict]` —
  reads the index, calls `load_catalog` for each entry, returns
  `{framework_id: catalog_payload}`.
- `aggregate_dashboard(catalog, latest, registered_modules, framework_id)` —
  one new required parameter, used only to stamp `meta["framework_id"]` on
  the returned payload. No other behavior change; metrics remain computed
  over the single catalog passed in, exactly as today.

## `src/runner.py`

- `CHECK_REGISTRY` is unchanged — check modules are already
  framework-agnostic (they evidence a technical fact like "MFA is enforced
  tenant-wide," not a specific standard's wording of that fact), so the same
  module is legitimately referenced by controls in more than one catalog.
- `run_checks` gains `catalog_paths: List[str]` (default: every path in
  `catalogs/index.json`). It loads each catalog and schedules controls from
  all of them into one run, exactly like it schedules controls from one
  catalog today. A module referenced by controls in two catalogs runs once
  per referencing control (already true today for a module mapped to two
  controls in the same catalog — confirmed by reading `record_result`,
  which keys evidence by `control_id`, not by module).
- CLI: `--catalog` becomes `--catalogs` (comma-separated paths), default
  empty meaning "use the index." A bare `python -m src.runner` still checks
  every control in every shipped framework by default.

## `src/dashboard/app.py`

- `DashboardState` loads `load_catalogs()` once at startup into
  `self.catalogs: Dict[str, Dict]`.
- The dashboard payload endpoint accepts `?framework=<id>` (default
  `pci-dss-4`, preserving today's behavior for any existing script or bookmark
  that doesn't pass the param). It returns `aggregate_dashboard(...)` for
  that one framework plus a top-level `available_frameworks: [{id, name,
  version}]` array.
- No merged cross-framework view. Coverage and monitor-health percentages
  stay meaningful per framework instead of being averaged across unrelated
  standards, and this matches how a real audit engagement scopes to one
  framework at a time.
- `src/dashboard/static/index.html` (47 lines today) gets a plain `<select>`
  bound to `?framework=`, re-fetching the payload on change.

## `src/appstore/seed_compliance.py`

- `sync_catalog` becomes `sync_catalogs`: same per-row upsert logic it uses
  for PCI today (`frameworks` / `framework_requirements` / `controls`
  tables, update-in-place for rows this seeder owns), run once per catalog
  in the index.
- The SOC 2 entry moves out of `OTHER_FRAMEWORKS` (today: "created with no
  controls loaded") and gets a real sync path identical in shape to PCI's.
  Orgs that already ran the old seeder get their existing SOC 2 stub rows
  updated in place by the same logic that already updates PCI rows when the
  catalog changes — not deleted and recreated.
- ISO 27001 stays in `OTHER_FRAMEWORKS`, unchanged.

## SOC 2 content authoring

`catalogs/soc2.json` follows the same authoring rules as the existing PCI
catalog (per AGENTS.md): every summary is an original short paraphrase
written for navigation inside Fides, not the standard's text; a `source_url`
and copyright note point to the AICPA TSC 2017 document; `check_module` is
populated only where a real module evidences the control.

Mapping (module → criteria):

| Check module | Criteria | Status |
|---|---|---|
| `entra_mfa_coverage` | CC6.1, CC6.6 | registered |
| `entra_conditional_access` | CC6.1 | registered |
| `entra_privileged_roles` | CC6.2, CC6.3 | registered |
| `entra_stale_accounts` | CC6.2 | registered |
| `github_branch_protection` | CC8.1 | registered |
| `cloudflare_tls_minimum` | CC6.7 | registered |
| `entra_password_policy` | CC6.1 | planned, not registered (matches PCI's existing treatment) |

Availability's A1.1–A1.3 (capacity planning, backup/recovery, environmental
protection) get `check_module: null` and `status: "manual"` — nothing in
today's registry evidences them, and that is the honest state to record, not
a gap to fill in this sub-project.

Every other CC1–CC9 criterion not listed above is `status: "manual"` or
`"hybrid"` with `check_module: null`, following the same judgment the PCI
catalog already applies to its own manual/hybrid controls.

## Testing

- `load_catalogs()` returns both frameworks; each individually passes the
  existing `load_catalog` uniqueness/shape validation.
- `aggregate_dashboard` produces independent, correct metrics for each
  framework from the same fixture-shaped inputs.
- `run_checks` with the default (both catalogs) schedules controls from both
  and records one evidence-snapshot row per scheduled control, including the
  case where the same module is scheduled from two different catalogs in one
  run.
- `sync_catalogs` seeds real SOC 2 controls/requirements into the appstore
  tables and update-in-place still works on a second run.
- Dashboard payload endpoint: default framework unchanged from today's
  response shape (regression guard for existing callers); `?framework=soc2`
  returns SOC 2's own metrics; `available_frameworks` lists both.

## Non-negotiables carried over from AGENTS.md

- The registered-check truth boundary (KLR-053/KLR-064) is unchanged by this
  work: no SOC 2 control may claim `check_module` set to anything not in
  `CHECK_REGISTRY` or explicitly declared planned, matching the existing rule
  for PCI's `entra_password_policy`.
- `controls_catalog.json`'s single-source-of-truth role is preserved, now
  scoped per-file (`catalogs/pci_dss.json` is PCI's source of truth,
  `catalogs/soc2.json` is SOC 2's) rather than by one filename.
- No demo content is ever described as a real, connected, or verified check
  run — unchanged by adding a second framework's worth of controls.
