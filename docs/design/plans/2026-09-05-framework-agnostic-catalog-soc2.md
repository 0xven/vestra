# Framework-agnostic catalog schema + SOC 2 content Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Generalize Fides's control catalog to support multiple compliance
frameworks, and add real SOC 2 content (Common Criteria + Availability) as
the second framework alongside PCI DSS.

**Architecture:** Move `controls_catalog.json` to `catalogs/pci_dss.json`
(content unchanged) and add `catalogs/soc2.json` (new content) plus
`catalogs/index.json` (lists both). `src/catalog.py` gains `load_catalogs()`
for reading all shipped catalogs while `load_catalog(path)` keeps working
unchanged. `src/runner.py`, `src/dashboard/app.py`, and
`src/appstore/seed_compliance.py` each get a small multi-catalog extension
that defaults to "every shipped catalog" so existing single-catalog callers
keep working without changes.

**Tech Stack:** Python 3, stdlib `json`/`pathlib`, `unittest`, SQLite
(`src/storage`), PostgreSQL via `src/appstore/store.py`.

**Spec:** `docs/design/specs/2026-09-05-framework-agnostic-catalog-soc2-design.md`

## Global Constraints

- Product name is Fides; no em dashes in product copy (this plan's prose is
  not product copy, but any string written into `catalogs/soc2.json` or
  UI-facing code must follow this).
- Truth boundary: only `entra_mfa_coverage` (8.4.2/CC6.1), `entra_conditional_access`
  (8.4.3/CC6.6), `entra_privileged_roles` (7.2.4/CC6.3), `entra_stale_accounts`
  (8.2.6/CC6.2), `github_branch_protection` (6.2.1/CC8.1), and
  `cloudflare_tls_minimum` (4.2.1/CC6.7) are registered in `CHECK_REGISTRY`.
  `entra_password_policy` (8.3.6/CC6.9) is declared-only in both catalogs. No
  new check module is added by this plan.
- `controls_catalog.json` (now split into `catalogs/pci_dss.json` and
  `catalogs/soc2.json`) remains the single source of truth for which
  requirements/criteria Fides models and which check module evidences each
  one. Changing a check module's control mapping means changing the catalog
  in the same task, because evidence is append-only.
- Never present demo content as official audit evidence; no registered check
  has recorded a real run in this workspace, so nothing here may claim
  "verified" against a real vendor.
- Run the full suite (`pytest tests/ -q`) before the final commit and confirm
  the pass/fail/skip counts move only as this plan intends (see Task 8).

---

### Task 1: Move the catalog to `catalogs/pci_dss.json` and add the multi-framework index

**Files:**
- Create: `catalogs/index.json`
- Modify (move): `controls_catalog.json` → `catalogs/pci_dss.json` (content byte-identical)
- Modify: `src/catalog.py`
- Test: `tests/test_mvp.py` (new tests in `CatalogTests`)

**Interfaces:**
- Produces: `load_catalogs(index_path: str = "catalogs/index.json") -> Dict[str, Dict[str, Any]]`
  — maps framework id (e.g. `"pci-dss-4"`) to that framework's catalog payload
  (the same shape `load_catalog` already returns).
- `load_catalog(path: str = "controls_catalog.json")` keeps its exact current
  signature and behavior — no caller of it needs to change in this task.

- [ ] **Step 1: Move the file with git, so history follows it**

```bash
mkdir -p catalogs
git mv controls_catalog.json catalogs/pci_dss.json
```

- [ ] **Step 2: Write `catalogs/index.json`**

```json
{
  "frameworks": [
    {"id": "pci-dss-4", "path": "catalogs/pci_dss.json"}
  ]
}
```

(SOC 2's entry is added in Task 6, once `catalogs/soc2.json` exists — an
index entry pointing at a file that doesn't exist yet would make
`load_catalogs()` fail for everyone before this task is even done.)

- [ ] **Step 3: Write the failing test for `load_catalogs()`**

Add to `tests/test_mvp.py`'s `CatalogTests` class:

```python
    def test_load_catalogs_returns_every_shipped_framework_keyed_by_id(self):
        from src.catalog import load_catalogs

        catalogs = load_catalogs()
        self.assertIn("pci-dss-4", catalogs)
        self.assertEqual(catalogs["pci-dss-4"]["_meta"]["framework"], "PCI DSS")
        self.assertTrue(catalogs["pci-dss-4"]["requirement_families"])
```

- [ ] **Step 4: Run it to verify it fails**

Run: `pytest tests/test_mvp.py -k load_catalogs -v`
Expected: FAIL — `ImportError: cannot import name 'load_catalogs'` (and/or
`FileNotFoundError` for the moved path, until Step 1 has already run — Step 1
runs first in this task so the only failure here should be the missing
function).

- [ ] **Step 5: Implement `load_catalogs()` and update every current caller's default path**

In `src/catalog.py`, add below `load_catalog`:

```python
def load_catalogs(index_path: str = "catalogs/index.json") -> Dict[str, Dict[str, Any]]:
    index = json.loads(Path(index_path).read_text(encoding="utf-8"))
    return {entry["id"]: load_catalog(entry["path"]) for entry in index["frameworks"]}
```

Update the default value of `load_catalog`'s `path` parameter from
`"controls_catalog.json"` to `"catalogs/pci_dss.json"` (same function,
just the default changes since the file moved):

```python
def load_catalog(path: str = "catalogs/pci_dss.json") -> Dict[str, Any]:
```

- [ ] **Step 6: Update the two other places that hardcode the old path**

`src/runner.py`'s `main()` and `run_checks()` default `catalog_path` argument,
and `src/dashboard/app.py`'s CLI `--catalog` default, all currently default to
`"controls_catalog.json"`. Change each default to `"catalogs/pci_dss.json"`.
(Task 3 and Task 4 replace these defaults with multi-catalog handling anyway
— this step is only so the suite doesn't break between Task 1 and Task 3/4.)

```bash
grep -rn '"controls_catalog.json"' src/
```

Change every match found by that grep to `"catalogs/pci_dss.json"`.

- [ ] **Step 7: Run the full existing catalog/runner/dashboard test slice to verify nothing else broke**

Run: `pytest tests/test_mvp.py -v`
Expected: same pass/skip counts as before this task (the pre-existing skips
from `StorageTests`, `DashboardServingTests`, `CheckRunEndpointTests`,
`FreshDeploymentTests` stay skipped for their own unrelated reasons — this
task must not change that), plus the new `test_load_catalogs_...` test
passing.

- [ ] **Step 8: Commit**

```bash
git add catalogs/ src/catalog.py src/runner.py src/dashboard/app.py tests/test_mvp.py
git commit -m "feat: move catalog to catalogs/pci_dss.json, add load_catalogs()"
```

---

### Task 2: `aggregate_dashboard` reports which framework it aggregated

**Files:**
- Modify: `src/catalog.py`
- Test: `tests/test_mvp.py` (`CatalogTests`)

**Interfaces:**
- Consumes: nothing new from Task 1.
- Produces: `aggregate_dashboard(catalog, latest, registered_modules, framework_id: Optional[str] = None)`.
  When `framework_id` is given, the returned payload's `meta["framework_id"]`
  equals it. When omitted (every existing caller), behavior is byte-identical
  to today — this is an additive, optional parameter, not a breaking one, so
  the three existing 3-argument calls in `tests/test_mvp.py`'s `CatalogTests`
  need no changes.

- [ ] **Step 1: Write the failing test**

Add to `CatalogTests`:

```python
    def test_aggregate_dashboard_stamps_the_framework_id_when_given(self):
        catalog = load_catalog()
        dashboard = aggregate_dashboard(catalog, {}, ["entra_mfa_coverage"], framework_id="pci-dss-4")
        self.assertEqual(dashboard["meta"]["framework_id"], "pci-dss-4")

    def test_aggregate_dashboard_omits_framework_id_when_not_given(self):
        catalog = load_catalog()
        dashboard = aggregate_dashboard(catalog, {}, ["entra_mfa_coverage"])
        self.assertNotIn("framework_id", dashboard["meta"])
```

- [ ] **Step 2: Run it to verify it fails**

Run: `pytest tests/test_mvp.py -k framework_id -v`
Expected: FAIL — `TypeError: aggregate_dashboard() got an unexpected keyword argument 'framework_id'`

- [ ] **Step 3: Implement**

In `src/catalog.py`, change `aggregate_dashboard`'s signature and the
`meta` line of its return:

```python
def aggregate_dashboard(
    catalog: Dict[str, Any],
    latest: Dict[str, Dict[str, Any]],
    registered_modules: Iterable[str],
    framework_id: Optional[str] = None,
) -> Dict[str, Any]:
```

(add `Optional` to the existing `from typing import` line at the top of the
file)

```python
    meta = dict(catalog.get("_meta", {}))
    if framework_id is not None:
        meta["framework_id"] = framework_id
    return {
        "meta": meta,
        ...
```

(replace the existing `"meta": catalog.get("_meta", {}),` line with the two
lines above, keeping every other key of the returned dict unchanged)

- [ ] **Step 4: Run it to verify it passes**

Run: `pytest tests/test_mvp.py -k "framework_id or CatalogTests" -v`
Expected: PASS, and the pre-existing `CatalogTests` tests (which call
`aggregate_dashboard` with 3 positional args and never look at `meta`) still
PASS unchanged.

- [ ] **Step 5: Commit**

```bash
git add src/catalog.py tests/test_mvp.py
git commit -m "feat: aggregate_dashboard optionally stamps meta.framework_id"
```

---

### Task 3: `run_checks` schedules controls from every shipped catalog by default

**Files:**
- Modify: `src/runner.py`
- Test: `tests/test_mvp.py` (`StorageTests` — currently `@unittest.skip`, see below)

**Interfaces:**
- Consumes: `load_catalogs()` from Task 1.
- Produces: `run_checks(config, store, catalog_paths: Optional[List[str]] = None, trigger="manual", client_overrides=None, demo=False)`
  — `catalog_paths` replaces the old single `catalog_path: str = "controls_catalog.json"`
  parameter. `None` (the default) means "every path in `catalogs/index.json`."
  A caller that still passes a single-element list gets exactly today's
  single-catalog behavior. `registered_modules()` is unchanged (it reads
  `CHECK_REGISTRY`, not the catalog).

- [ ] **Step 1: Note the pre-existing test blocker this task's tests inherit**

`StorageTests` in `tests/test_mvp.py` (which contains the only existing
tests that call `run_checks`) is currently `@unittest.skip`-ed for a reason
unrelated to this plan: `src/storage/schema.sql` was deleted in an earlier,
already-completed task, and `SQLiteStore.initialize()` still reads that path.
This plan does not fix that (it's out of scope — flagged for sub-project 3 in
`docs/ai/LAST_SESSION.md`'s history). Write this task's new test **inside**
`StorageTests` anyway, in the same style as its sibling tests, so it starts
passing the moment that unrelated blocker is fixed, and confirm with Step 4
below that today's `pytest` run is unaffected either way (still skipped, not
failed).

- [ ] **Step 2: Write the test (added to `StorageTests`, will run once unskipped)**

```python
    def test_run_checks_schedules_controls_from_every_shipped_catalog_by_default(self):
        config = {
            "storage": {"sqlite_path": str(Path(self.temp.name) / "fides.db"), "evidence_dir": str(Path(self.temp.name) / "evidence")},
            "checks": {},
        }
        outcome = run_checks(config, self.store, trigger="demo", demo=True)
        modules_seen = {result["check_module"] for result in outcome["results"]}
        self.assertEqual(modules_seen, set(registered_modules()))
        # Both catalogs reference entra_mfa_coverage (8.4.2 and CC6.1), so a
        # module referenced by two catalogs must produce two evidence rows,
        # one per control it was scheduled for.
        mfa_results = [r for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"]
        self.assertEqual({r["control_id"] for r in mfa_results}, {"8.4.2", "CC6.1"})

    def test_run_checks_accepts_an_explicit_single_catalog_for_backward_compatibility(self):
        config = {
            "storage": {"sqlite_path": str(Path(self.temp.name) / "fides.db"), "evidence_dir": str(Path(self.temp.name) / "evidence")},
            "checks": {},
        }
        outcome = run_checks(config, self.store, catalog_paths=["catalogs/pci_dss.json"], trigger="demo", demo=True)
        control_ids = {r["control_id"] for r in outcome["results"] if r["check_module"] == "entra_mfa_coverage"}
        self.assertEqual(control_ids, {"8.4.2"})
```

- [ ] **Step 3: Run it to verify it currently errors on the old signature (skip notwithstanding)**

Run: `python3 -c "from src.runner import run_checks; import inspect; print(inspect.signature(run_checks))"`
Expected output before this task's implementation: `(config, store, catalog_path='catalogs/pci_dss.json', trigger='manual', client_overrides=None, demo=False)`
— confirms the parameter rename is still needed.

- [ ] **Step 4: Implement**

In `src/runner.py`, add the import and change `run_checks`:

```python
from src.catalog import load_catalog, load_catalogs
```

```python
def run_checks(
    config: Dict[str, Any],
    store: SQLiteStore,
    catalog_paths: Optional[List[str]] = None,
    trigger: str = "manual",
    client_overrides: Optional[Dict[str, Any]] = None,
    demo: bool = False,
) -> Dict[str, Any]:
    """`demo` is one switch for the whole run.

    It used to be three parameters, one of which named a single provider, and a
    caller that set some but not all of them got a demo run that reached for real
    credentials. `client_overrides` remains for tests that inject a fake client.
    """
    if catalog_paths is None:
        catalogs = list(load_catalogs().values())
    else:
        catalogs = [load_catalog(path) for path in catalog_paths]
    scheduled: List[Dict[str, Any]] = []
    for catalog in catalogs:
        for family in catalog["requirement_families"]:
            for control in family.get("controls", []):
                module = control.get("check_module")
                if module in CHECK_REGISTRY:
                    scheduled.append(control)
```

(the rest of the function body — `client_for = resolve_clients(...)` through
the final `return`— is unchanged; only the catalog-loading block above and
the removal of the single `catalog = load_catalog(catalog_path)` line change)

Update `main()`'s CLI argument and call site:

```python
    parser.add_argument("--catalogs", help="Comma-separated catalog paths (default: every shipped catalog)")
```

```python
    catalog_paths = args.catalogs.split(",") if args.catalogs else None
    outcome = run_checks(
        config,
        store,
        catalog_paths,
        trigger="demo" if args.demo else "manual",
        demo=args.demo,
    )
```

Remove the now-unused `parser.add_argument("--catalog", default="catalogs/pci_dss.json")` line.

- [ ] **Step 5: Confirm the rest of the suite is unaffected**

Run: `pytest tests/ -q`
Expected: same pass/fail/skip totals as `docs/ai/LAST_SESSION.md` records
before this task (270 passed / 43 failed / 16 skipped), since `StorageTests`
stays skipped and no other test calls `run_checks` with a positional
`catalog_path` argument (confirm with `grep -rn "run_checks(" tests/`).

- [ ] **Step 6: Commit**

```bash
git add src/runner.py tests/test_mvp.py
git commit -m "feat: run_checks schedules controls from every shipped catalog by default"
```

---

### Task 4: Dashboard API serves a chosen framework, defaulting to PCI

**Files:**
- Modify: `src/dashboard/app.py`
- Test: `tests/test_mvp.py` (`DashboardPayloadTests`, `IntegrationsEndpointTests`)

**Interfaces:**
- Consumes: `load_catalogs()` (Task 1), `aggregate_dashboard(..., framework_id=...)` (Task 2).
- Produces: `DashboardState.payload(framework_id: str = "pci-dss-4") -> Dict[str, Any]`
  (adds `available_frameworks` to the returned dict), `DashboardState.integrations()`
  unchanged in return shape (still describes provider/module state, not
  framework-specific). `DashboardState.catalogs: Dict[str, Dict]` replaces the
  old `DashboardState.catalog: Dict` attribute.

- [ ] **Step 1: Update the two existing tests that construct `DashboardState` by hand**

These tests bypass `__init__` (`DashboardState.__new__(DashboardState)`) and
set attributes directly, so they must be updated to set `state.catalogs`
instead of `state.catalog`. In `tests/test_mvp.py`:

`DashboardPayloadTests.test_the_dashboard_never_reports_where_evidence_sits_on_disk`:

```python
        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": load_catalog()}
        state.store = self.FakeEvidenceStore()
        payload = state.payload()
```

`IntegrationsEndpointTests.state_for`:

```python
    def state_for(self, latest=None):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {"pci-dss-4": load_catalog()}
        state.store = self.FakeModuleStore(latest)
        state.config = {}
        return state
```

- [ ] **Step 2: Add the failing test for the new framework switch and the new `available_frameworks` key**

Add to `DashboardPayloadTests`:

```python
    def test_the_payload_reports_available_frameworks_and_honors_the_framework_argument(self):
        from src.dashboard.app import DashboardState

        state = DashboardState.__new__(DashboardState)
        state.catalogs = {
            "pci-dss-4": {"_meta": {"framework": "PCI DSS"}, "requirement_families": []},
            "soc2": {"_meta": {"framework": "SOC 2"}, "requirement_families": []},
        }
        state.store = self.FakeEvidenceStore()

        payload = state.payload()
        self.assertEqual(payload["meta"]["framework_id"], "pci-dss-4")
        self.assertEqual(
            payload["available_frameworks"],
            [{"id": "pci-dss-4", "name": "PCI DSS"}, {"id": "soc2", "name": "SOC 2"}],
        )

        soc2_payload = state.payload("soc2")
        self.assertEqual(soc2_payload["meta"]["framework_id"], "soc2")
```

- [ ] **Step 3: Run it to verify it fails**

Run: `pytest tests/test_mvp.py -k "available_frameworks or dashboard_never_reports or IntegrationsEndpointTests" -v`
Expected: FAIL — `AttributeError: 'DashboardState' object has no attribute 'catalogs'`
(Step 1's edits haven't been reconciled with the still-old `payload()`/`integrations()`
implementation yet.)

- [ ] **Step 4: Implement**

In `src/dashboard/app.py`:

```python
from src.catalog import aggregate_dashboard, load_catalogs
```

`DashboardState.__init__`: replace

```python
        self.catalog_path = catalog_path
        self.catalog = load_catalog(catalog_path)
```

with

```python
        self.catalogs = load_catalogs()
```

(the `catalog_path` constructor parameter is no longer used for anything —
remove it from `__init__`'s signature and from `main()`'s
`DashboardState(config, args.catalog)` call site at the bottom of the file;
also remove the now-dead `parser.add_argument("--catalog", ...)` line there.)

`DashboardState.payload`:

```python
    def payload(self, framework_id: str = "pci-dss-4") -> Dict[str, Any]:
        data = aggregate_dashboard(
            self.catalogs[framework_id], self.store.latest_by_control(), registered_modules(), framework_id,
        )
        data["available_frameworks"] = [
            {"id": fid, "name": catalog.get("_meta", {}).get("framework", fid)}
            for fid, catalog in self.catalogs.items()
        ]
        data["evidence_count"] = self.store.evidence_count()
        data["recent_runs"] = self.store.recent_runs()
        data["recent_snapshots"] = [
            {key: value for key, value in snapshot.items() if key != "evidence_path"}
            for snapshot in self.store.recent_snapshots()
        ]
        data["mode"] = "local"
        return data
```

`DashboardState.integrations`: the one line reading `self.catalog.get("_meta", {})`
becomes `self.catalogs["pci-dss-4"].get("_meta", {})` (integrations describes
provider/module state, not one framework's evidence, so it keeps reporting a
single `generated_at` — arbitrarily PCI's, since both catalogs are generated
at the same time by the same authoring process).

`DashboardHandler.do_GET`: the dashboard route needs the query param plumbed through:

```python
        if route in ("/api/dashboard", "/api/integrations"):
            actor, _org_id, _token = self._session()
            if actor is None:
                self._send_json(AuthenticationError("Sign in to continue").as_dict(), 401)
                return
            if route == "/api/dashboard":
                framework_id = parse_qs(split.query).get("framework", ["pci-dss-4"])[0]
                self._send_json(self.state.payload(framework_id))
            else:
                self._send_json(self.state.integrations())
            return
```

- [ ] **Step 5: Run it to verify it passes**

Run: `pytest tests/test_mvp.py -k "available_frameworks or dashboard_never_reports or IntegrationsEndpointTests" -v`
Expected: PASS (5 tests: the new one, the 1 pre-existing `DashboardPayloadTests`
test, and the 4 `IntegrationsEndpointTests` tests).

- [ ] **Step 6: Confirm the rest of the suite is unaffected**

Run: `pytest tests/ -q`
Expected: same pass/fail/skip totals as Task 3's Step 5 run.

- [ ] **Step 7: Commit**

```bash
git add src/dashboard/app.py tests/test_mvp.py
git commit -m "feat: dashboard payload serves a chosen framework via ?framework="
```

---

### Task 5: Static fallback page links to both frameworks

**Files:**
- Modify: `src/dashboard/static/index.html`

**Interfaces:** none (this file has no JavaScript and renders no dashboard
data — it only appears when `frontend/dist` has no build in it, and lists
plain links to the API. There is nothing here to "switch" at runtime; adding
a live framework switcher belongs to the real frontend app under
`frontend/dist`, which is out of scope per the spec).

- [ ] **Step 1: Update the API link list**

In `src/dashboard/static/index.html`, replace:

```html
      <ul>
        <li><a href="/api/health">/api/health</a></li>
        <li><a href="/api/dashboard">/api/dashboard</a></li>
        <li><a href="/api/integrations">/api/integrations</a></li>
      </ul>
```

with:

```html
      <ul>
        <li><a href="/api/health">/api/health</a></li>
        <li><a href="/api/dashboard">/api/dashboard</a> (PCI DSS, the default)</li>
        <li><a href="/api/dashboard?framework=soc2">/api/dashboard?framework=soc2</a> (SOC 2)</li>
        <li><a href="/api/integrations">/api/integrations</a></li>
      </ul>
```

- [ ] **Step 2: Manually verify the page still renders**

Run: `python3 -m http.server --directory src/dashboard/static 8899` then open
`http://localhost:8899/` in a browser (or `curl -s http://localhost:8899/ | grep framework=soc2`)
and confirm the new link line is present and well-formed. Stop the server
afterward (Ctrl-C).

- [ ] **Step 3: Commit**

```bash
git add src/dashboard/static/index.html
git commit -m "docs: link both shipped frameworks from the no-build fallback page"
```

---

### Task 6: Add `catalogs/soc2.json` and register it in the index

**Files:**
- Create: `catalogs/soc2.json`
- Modify: `catalogs/index.json`
- Test: `tests/test_mvp.py` (`CatalogTests`)

**Interfaces:**
- Produces: a second catalog file, same shape as `catalogs/pci_dss.json`
  (`_meta` + `requirement_families`, each family a `{id, title, phase,
  controls}` dict, each control a `{control_id, summary, status,
  check_module, notes?}` dict). 37 controls across 10 families (`cc1`
  through `cc9`, `a1`), covering every AICPA Common Criteria criterion
  (CC1.1–CC9.2) plus Availability (A1.1–A1.3), with one Fides-only
  subdivision (`CC6.9`, documented in its own `notes`) so
  `entra_password_policy` has a control to attach to. Seven controls declare
  a `check_module`: `CC6.1`→`entra_mfa_coverage`, `CC6.2`→`entra_stale_accounts`,
  `CC6.3`→`entra_privileged_roles`, `CC6.6`→`entra_conditional_access`,
  `CC6.7`→`cloudflare_tls_minimum`, `CC6.9`→`entra_password_policy` (declared
  only, matching PCI's treatment of the same module), `CC8.1`→`github_branch_protection`.

- [ ] **Step 1: Write `catalogs/soc2.json`**

```json
{
  "_meta": {
    "framework": "SOC 2",
    "framework_full_name": "SOC 2 (Trust Services Criteria for Security, Availability, Processing Integrity, Confidentiality, and Privacy)",
    "version": "2017 Trust Services Criteria, with the 2022 revised points of focus",
    "version_published": "2022-01-01",
    "publisher": "American Institute of Certified Public Accountants (AICPA)",
    "source_url": "https://www.aicpa-cima.com/resources/download/trust-services-criteria-for-security-availability-processing-integrity-confidentiality-and-privacy-2017",
    "note": "Every summary here is an original short paraphrase written for navigation inside Fides, not the standard's text. The Trust Services Criteria are copyright AICPA and must be read from the AICPA publication. Verify wording, applicability, and points of focus against the official document before relying on any entry for an assessment.",
    "scope_note": "This catalog models the mandatory Common Criteria (CC1-CC9, mapped to the security category required in every SOC 2 report) plus the Availability category (A1). Processing Integrity, Confidentiality, and Privacy are optional Trust Services Categories not yet modeled here. CC6.9 is a Fides-only subdivision of CC6.1 (see its notes) added so authentication-factor strength can carry its own check module; it is not a numbered AICPA criterion.",
    "status_legend": {
      "automatable": "Can be checked programmatically through a vendor API with no human judgment required",
      "hybrid": "Partially automatable: configuration can be read through an API but the pass or fail decision needs human interpretation, or evidence mixes an automated pull with a manual attestation",
      "manual": "Requires a human process, document review, interview, or physical verification, and is not automatable by this tool"
    },
    "field_legend": {
      "check_module": "null means no automated check exists yet. A populated value must correspond to a real module in src/checks/ and must be registered in src/runner.py before it proves anything."
    }
  },
  "requirement_families": [
    {
      "id": "cc1",
      "title": "Control Environment",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC1.1",
          "summary": "The entity demonstrates a commitment to integrity and ethical values",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the code of conduct record and its attestation fan out."
        },
        {
          "control_id": "CC1.2",
          "summary": "The board of directors demonstrates independence from management and exercises oversight of internal control",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is board charter and meeting minutes covering security oversight."
        },
        {
          "control_id": "CC1.3",
          "summary": "Management establishes structures, reporting lines, and appropriate authorities and responsibilities in pursuit of objectives",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the org chart and documented security ownership."
        },
        {
          "control_id": "CC1.4",
          "summary": "The entity demonstrates a commitment to attract, develop, and retain competent individuals in alignment with objectives",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is hiring, onboarding, and security training records."
        },
        {
          "control_id": "CC1.5",
          "summary": "The entity holds individuals accountable for their internal control responsibilities in pursuit of objectives",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the assigned owner on each mapped policy and control record, plus performance review records where security responsibilities are graded."
        }
      ]
    },
    {
      "id": "cc2",
      "title": "Communication and Information",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC2.1",
          "summary": "The entity obtains or generates and uses relevant, quality information to support the functioning of internal control",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the reporting used to run the security program: dashboards, risk registers, audit findings."
        },
        {
          "control_id": "CC2.2",
          "summary": "The entity internally communicates information, including objectives and responsibilities for internal control, necessary to support the functioning of internal control",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the policy library's internal distribution and acknowledgement records."
        },
        {
          "control_id": "CC2.3",
          "summary": "The entity communicates with external parties regarding matters affecting the functioning of internal control",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the Trust Center and customer-facing security communications, plus vendor/regulator correspondence records."
        }
      ]
    },
    {
      "id": "cc3",
      "title": "Risk Assessment",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC3.1",
          "summary": "The entity specifies objectives with sufficient clarity to enable the identification and assessment of risks relating to objectives",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the documented security and availability objectives used to scope the risk assessment."
        },
        {
          "control_id": "CC3.2",
          "summary": "The entity identifies risks to the achievement of its objectives and analyzes risks as a basis for determining how the risks should be managed",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is the risk register. Risk identification is a human process; the register's currency and open-item tracking can be monitored programmatically."
        },
        {
          "control_id": "CC3.3",
          "summary": "The entity considers the potential for fraud in assessing risks to the achievement of objectives",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the fraud risk consideration documented within the risk assessment."
        },
        {
          "control_id": "CC3.4",
          "summary": "The entity identifies and assesses changes that could significantly impact the system of internal control",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the change-driven risk reassessment record (new product, new region, new vendor, org restructuring)."
        }
      ]
    },
    {
      "id": "cc4",
      "title": "Monitoring Activities",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC4.1",
          "summary": "The entity selects, develops, and performs ongoing and/or separate evaluations to ascertain whether the components of internal control are present and functioning",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is the internal audit/control self-assessment calendar and results. Automated check runs in Fides are one input; the evaluation program itself is a human process."
        },
        {
          "control_id": "CC4.2",
          "summary": "The entity evaluates and communicates internal control deficiencies in a timely manner to those parties responsible for taking corrective action",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the deficiency/finding tracker and its remediation-owner assignment and closure records."
        }
      ]
    },
    {
      "id": "cc5",
      "title": "Control Activities",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC5.1",
          "summary": "The entity selects and develops control activities that contribute to the mitigation of risks to the achievement of objectives to an acceptable level",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the control library's mapping from each identified risk to the control(s) that mitigate it."
        },
        {
          "control_id": "CC5.2",
          "summary": "The entity also selects and develops general control activities over technology to support the achievement of objectives",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is the technology general-controls set (access provisioning, change management, backups). Individual technology controls are evidenced by their own criteria below; this criterion is the human review that the set is complete."
        },
        {
          "control_id": "CC5.3",
          "summary": "The entity deploys control activities through policies that establish what is expected and procedures that put policies into action",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the policy library plus the operating procedure each policy is implemented through."
        }
      ]
    },
    {
      "id": "cc6",
      "title": "Logical and Physical Access Controls",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC6.1",
          "summary": "The entity implements logical access security software, infrastructure, and architecture over protected information assets to protect them from security events, including enforcing multi-factor authentication for user access",
          "status": "automatable",
          "check_module": "entra_mfa_coverage",
          "notes": "MFA enforcement across the tenant is the automatable facet of this criterion. The broader access-architecture review remains a human process."
        },
        {
          "control_id": "CC6.2",
          "summary": "Prior to issuing system credentials and granting system access, the entity registers and authorizes new internal and external users, and removes access when it is no longer authorized",
          "status": "automatable",
          "check_module": "entra_stale_accounts",
          "notes": "Automated as timely removal of stale/inactive accounts. Initial registration and authorization at hire remains a human process evidenced by onboarding records."
        },
        {
          "control_id": "CC6.3",
          "summary": "The entity authorizes, modifies, or removes access to protected information assets based on roles, responsibilities, or the system design and changes, giving consideration to the concepts of least privilege and segregation of duties",
          "status": "automatable",
          "check_module": "entra_privileged_roles",
          "notes": "Automated as continuous visibility into privileged role assignments. The initial access-design decision (which roles get which entitlements) remains a human process."
        },
        {
          "control_id": "CC6.4",
          "summary": "The entity restricts physical access to facilities and protected information assets to authorized personnel",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the data center provider's physical access attestation (for cloud-hosted infrastructure) plus office badge-access records."
        },
        {
          "control_id": "CC6.5",
          "summary": "The entity discontinues logical and physical protections over physical assets only after the ability to read or recover data and software from those assets has been diminished and is no longer required",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the asset/media disposal and sanitization record."
        },
        {
          "control_id": "CC6.6",
          "summary": "The entity implements logical access security measures to protect against threats from sources outside its system boundaries",
          "status": "automatable",
          "check_module": "entra_conditional_access",
          "notes": "Automated as tenant-wide conditional access policy enforcement (location, device, and risk-based restrictions on inbound access)."
        },
        {
          "control_id": "CC6.7",
          "summary": "The entity restricts the transmission, movement, and removal of information to authorized internal and external users and processes, and protects it during transmission, movement, or removal",
          "status": "automatable",
          "check_module": "cloudflare_tls_minimum",
          "notes": "Automated as the minimum TLS version enforced on public endpoints. Restrictions on internal data movement (DLP, removable media) remain a human process."
        },
        {
          "control_id": "CC6.8",
          "summary": "The entity implements controls to prevent or detect and act upon the introduction of unauthorized or malicious software",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is endpoint anti-malware deployment and detection reporting. No check module evidences this yet; candidate for a future endpoint-protection connector."
        },
        {
          "control_id": "CC6.9",
          "summary": "Authentication factors in use (including passwords, where used as a factor) meet the entity's minimum strength requirements",
          "status": "automatable",
          "check_module": "entra_password_policy",
          "notes": "Fides catalog-only subdivision of CC6.1: the AICPA standard covers authentication-factor strength within CC6.1's points of focus rather than as its own numbered criterion; Fides gives it a separate row so it can carry its own check module. Declared only: no module named entra_password_policy exists in src/checks/ and nothing is registered in src/runner.py, so this control is an intention, not monitoring."
        }
      ]
    },
    {
      "id": "cc7",
      "title": "System Operations",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC7.1",
          "summary": "The entity uses detection and monitoring procedures to identify changes to configurations that result in the introduction of new vulnerabilities, and susceptibilities to newly discovered vulnerabilities",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is vulnerability scanning and configuration-drift monitoring output. No check module evidences this yet."
        },
        {
          "control_id": "CC7.2",
          "summary": "The entity monitors system components and the operation of controls to detect anomalies that are indicative of malicious acts, natural disasters, and errors affecting the entity's ability to meet its objectives",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is the security monitoring/alerting platform's detection log. No check module evidences this yet."
        },
        {
          "control_id": "CC7.3",
          "summary": "The entity evaluates security events to determine whether they could or have resulted in a failure of the entity to meet its objectives, and, if so, takes actions to prevent or address such failures",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the security event triage and escalation record."
        },
        {
          "control_id": "CC7.4",
          "summary": "The entity responds to identified security incidents by executing a defined incident response program to understand, contain, remediate, and communicate security incidents, as appropriate",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the incident response runbook and per-incident record, including the tabletop exercise history."
        },
        {
          "control_id": "CC7.5",
          "summary": "The entity identifies, develops, and implements activities to recover from identified security incidents",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the post-incident recovery and lessons-learned record."
        }
      ]
    },
    {
      "id": "cc8",
      "title": "Change Management",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC8.1",
          "summary": "The entity authorizes, designs, develops or acquires, configures, documents, tests, approves, and implements changes to infrastructure, data, software, and procedures to meet its objectives",
          "status": "automatable",
          "check_module": "github_branch_protection",
          "notes": "Automated as branch-protection enforcement (required review and status checks before merge) on the repositories that ship the product. Broader change-management process steps (design review, change approval board) remain a human process."
        }
      ]
    },
    {
      "id": "cc9",
      "title": "Risk Mitigation",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "CC9.1",
          "summary": "The entity identifies, selects, and develops risk mitigation activities for risks arising from potential business disruptions",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the business continuity plan and its mapping to identified disruption risks."
        },
        {
          "control_id": "CC9.2",
          "summary": "The entity assesses and manages risks associated with vendors and business partners",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is the vendor risk register (Fides' vendor management module) plus each vendor's own SOC 2/security attestation on file. Continuous re-assessment on contract renewal is a human process."
        }
      ]
    },
    {
      "id": "a1",
      "title": "Availability",
      "phase": "tracked",
      "controls": [
        {
          "control_id": "A1.1",
          "summary": "The entity maintains, monitors, and evaluates current processing capacity and use of system components to manage capacity demand and to enable the implementation of additional capacity to help meet its objectives",
          "status": "hybrid",
          "check_module": null,
          "notes": "Evidence is infrastructure capacity/utilization monitoring output. No check module evidences this yet; candidate for a future cloud-provider metrics connector."
        },
        {
          "control_id": "A1.2",
          "summary": "The entity authorizes, designs, develops or acquires, implements, operates, approves, maintains, and monitors environmental protections, software, data backup processes, and recovery infrastructure to meet its objectives",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the backup schedule, retention record, and hosting provider's environmental-protection attestation."
        },
        {
          "control_id": "A1.3",
          "summary": "The entity tests recovery plan procedures supporting system recovery to meet its objectives",
          "status": "manual",
          "check_module": null,
          "notes": "Evidence is the disaster-recovery test record and its measured recovery time."
        }
      ]
    }
  ]
}
```

- [ ] **Step 2: Add SOC 2 to the index**

Update `catalogs/index.json`:

```json
{
  "frameworks": [
    {"id": "pci-dss-4", "path": "catalogs/pci_dss.json"},
    {"id": "soc2", "path": "catalogs/soc2.json"}
  ]
}
```

- [ ] **Step 3: Write the failing test**

Add to `CatalogTests`:

```python
    def test_soc2_catalog_loads_and_covers_every_registered_module(self):
        from src.catalog import load_catalogs

        catalogs = load_catalogs()
        self.assertIn("soc2", catalogs)
        soc2 = catalogs["soc2"]
        control_ids = {
            c["control_id"] for family in soc2["requirement_families"] for c in family["controls"]
        }
        self.assertEqual(len(control_ids), 37)
        mapped_modules = {
            c["check_module"]
            for family in soc2["requirement_families"] for c in family["controls"]
            if c.get("check_module")
        }
        self.assertEqual(
            mapped_modules,
            {
                "entra_mfa_coverage", "entra_stale_accounts", "entra_privileged_roles",
                "entra_conditional_access", "cloudflare_tls_minimum", "entra_password_policy",
                "github_branch_protection",
            },
        )
```

- [ ] **Step 4: Run it to verify it fails**

Run: `pytest tests/test_mvp.py -k soc2_catalog -v`
Expected: FAIL before Step 1/2 are done (`KeyError: 'soc2'`); this step
mainly exists to confirm the test is wired correctly once the file and
index both exist — run it again right after Step 2 and it should already
PASS, since `load_catalog`'s own uniqueness/shape validation (Task 1) covers
structural correctness.

- [ ] **Step 5: Run it to verify it passes**

Run: `pytest tests/test_mvp.py -k soc2_catalog -v`
Expected: PASS

- [ ] **Step 6: Confirm the rest of the suite is unaffected**

Run: `pytest tests/ -q`
Expected: same totals as Task 4's Step 6 run, plus this task's one new test
passing. `run_checks`'s default (Task 3) now schedules from both catalogs,
so `StorageTests`' pre-existing skip is still the only reason its tests
(including Task 3's new ones) don't run — confirm they're still skipped, not
newly failing, by checking `pytest`'s summary line for this file.

- [ ] **Step 7: Commit**

```bash
git add catalogs/soc2.json catalogs/index.json tests/test_mvp.py
git commit -m "feat: add SOC 2 catalog (Common Criteria + Availability), register in index"
```

---

### Task 7: Appstore seeds real SOC 2 controls instead of an empty stub

**Files:**
- Modify: `src/appstore/seed_compliance.py`
- Test: new test file `tests/test_seed_compliance_soc2.py`

**Interfaces:**
- Consumes: `catalogs/soc2.json` (Task 6), `catalogs/pci_dss.json` (Task 1).
- Produces: `sync_catalogs(store: AppStore, now: str, org_id: str) -> Dict[str, int]`
  replaces `sync_catalog` (same return shape: `{"frameworks", "requirements",
  "controls", "controls_updated"}` counts, now summed across every catalog it
  syncs). Every caller of the old `sync_catalog` name must be updated to call
  `sync_catalogs`.

- [ ] **Step 1: Find every current caller of `sync_catalog`**

```bash
grep -rn "sync_catalog\b" src/ tests/
```

(there should be exactly one production caller — wherever `seed_compliance.py`
itself or the seeding CLI invokes it — update that call site's name from
`sync_catalog` to `sync_catalogs` alongside Step 3 below.)

- [ ] **Step 2: Write the failing test**

Create `tests/test_seed_compliance_soc2.py`:

```python
import unittest

from src.appstore.seed_compliance import sync_catalogs
from src.appstore.store import AppStore, utc_now
from tests.pg_helper import fresh_database, test_dsn


class SyncCatalogsSeedsSoc2ControlsTests(unittest.TestCase):
    def setUp(self):
        self.dsn = test_dsn()
        fresh_database(self.dsn)
        self.store = AppStore(self.dsn)
        self.store.migrate()
        with self.store.read(org_id=None) as connection:
            with connection.cursor() as cur:
                cur.execute("INSERT INTO org (name) VALUES ('Org A') RETURNING id")
                self.org_id = str(cur.fetchone()["id"])
            connection.commit()

    def test_sync_catalogs_seeds_real_soc2_controls_not_a_stub(self):
        now = utc_now()
        counts = sync_catalogs(self.store, now, self.org_id)
        self.assertGreater(counts["controls"], 0)

        with self.store.read(org_id=self.org_id) as connection:
            rows = connection.execute(
                "SELECT code FROM controls WHERE org_id = %s AND framework_id = %s",
                (self.org_id, "soc2::%s" % self.org_id),
            ).fetchall()
        codes = {row["code"] for row in rows}
        self.assertIn("CC6.1", codes)
        self.assertEqual(len(codes), 37)


if __name__ == "__main__":
    unittest.main()
```

(this fixture pattern — `tests/pg_helper.py`'s `test_dsn()`/`fresh_database()`
plus an `AppStore(dsn).migrate()` and a manually inserted `org` row — is
copied verbatim from `tests/test_seed_org_scoping.py`'s `setUp`, the
existing convention every other org-scoping test file in this repo already
follows.)

- [ ] **Step 3: Run it to verify it fails**

Run: `pytest tests/test_seed_compliance_soc2.py -v`
Expected: FAIL — `ImportError: cannot import name 'sync_catalogs'`

- [ ] **Step 4: Implement `sync_catalogs`**

In `src/appstore/seed_compliance.py`, replace the `CATALOG_PATH`/`PCI`
constants and rename `sync_catalog` to a catalog-agnostic helper called once
per framework:

```python
from src.catalog import load_catalogs

SOC2 = "soc2"
OTHER_FRAMEWORKS = [
    {"id": "iso-27001", "name": "ISO 27001", "version": "2022",
     "description": "Annex A controls. Controls are not mapped in this workspace yet."},
]
FRAMEWORK_DISPLAY_NAMES = {PCI: "PCI DSS", SOC2: "SOC 2"}
FRAMEWORK_DESCRIPTIONS = {
    PCI: "Payment card industry data security standard.",
    SOC2: "AICPA Trust Services Criteria: Common Criteria plus Availability.",
}


def sync_catalogs(store: AppStore, now: str, org_id: str) -> Dict[str, int]:
    """Bring every shipped framework in this org in line with `catalogs/*.json`.

    Each catalog is synced the same way the PCI catalog always has been:
    idempotent, additive for new families/controls, and a refresh of the
    fields the catalog owns for rows this seeder created (origin='sample').
    """
    totals = {"frameworks": 0, "requirements": 0, "controls": 0, "controls_updated": 0}
    for framework_id, catalog in load_catalogs().items():
        counts = _sync_one_catalog(store, now, org_id, framework_id, catalog)
        for key in totals:
            totals[key] += counts[key]

    with store.write(
        Actor.system(), "seed.catalog_sync", "framework", "iso-27001::%s" % org_id, org_id=org_id,
        summary="Synced controls from the catalog",
    ) as connection:
        for framework in OTHER_FRAMEWORKS:
            other_id = "%s::%s" % (framework["id"], org_id)
            cursor = connection.execute(
                "INSERT INTO frameworks (id, org_id, name, version, description, status, scope_note, "
                "origin, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, 'not_started', "
                "'No controls mapped in this workspace yet.', 'sample', %s, %s) ON CONFLICT DO NOTHING",
                (other_id, org_id, framework["name"], framework["version"], framework["description"], now, now),
            )
            totals["frameworks"] += cursor.rowcount if cursor.rowcount > 0 else 0
    return totals


def _sync_one_catalog(
    store: AppStore, now: str, org_id: str, framework_id: str, catalog: Dict[str, Any],
) -> Dict[str, int]:
    meta = catalog.get("_meta", {})
    version = str(meta.get("version", ""))
    scope_note = str(meta.get("scope_note", meta.get("note", "")))[:600]
    counts = {"frameworks": 0, "requirements": 0, "controls": 0, "controls_updated": 0}
    row_id = "%s::%s" % (framework_id, org_id)
    display_name = FRAMEWORK_DISPLAY_NAMES.get(framework_id, framework_id)
    description = FRAMEWORK_DESCRIPTIONS.get(framework_id, "")

    with store.write(
        Actor.system(), "seed.catalog_sync", "framework", row_id, org_id=org_id, summary="Synced controls from the catalog",
    ) as connection:
        if connection.execute(
            "SELECT 1 FROM frameworks WHERE id = %s AND org_id = %s", (row_id, org_id)
        ).fetchone() is None:
            connection.execute(
                "INSERT INTO frameworks (id, org_id, name, version, description, status, scope_note, owner_user_id, "
                "origin, created_at, updated_at) VALUES (%s, %s, %s, %s, %s, 'in_scope', %s, %s, 'sample', %s, %s)",
                (row_id, org_id, display_name, version, description, scope_note, "venkatesh", now, now),
            )
            counts["frameworks"] += 1
        else:
            connection.execute(
                "UPDATE frameworks SET version = %s, scope_note = %s, updated_at = %s "
                "WHERE id = %s AND org_id = %s AND origin = 'sample' AND (version != %s OR scope_note != %s)",
                (version, scope_note, now, row_id, org_id, version, scope_note),
            )

        for position, family in enumerate(catalog.get("requirement_families", [])):
            requirement_id = "%s-%s::%s" % (framework_id, family["id"], org_id)
            cursor = connection.execute(
                "INSERT INTO framework_requirements (id, org_id, framework_id, code, title, position) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (requirement_id, org_id, row_id, family["id"], family["title"], position),
            )
            counts["requirements"] += cursor.rowcount if cursor.rowcount > 0 else 0
            connection.execute(
                "UPDATE framework_requirements SET title = %s, position = %s "
                "WHERE id = %s AND org_id = %s AND (title != %s OR position != %s)",
                (family["title"], position, requirement_id, org_id, family["title"], position),
            )

            for control in family.get("controls", []):
                code = str(control["control_id"])
                control_id = "%s-%s::%s" % (framework_id, code, org_id)
                automation = str(control.get("status", "manual"))
                if automation not in {"manual", "hybrid", "automatable"}:
                    automation = "manual"
                title = str(control.get("summary", ""))
                notes = str(control.get("notes", ""))[:600]
                module = control.get("check_module")
                cursor = connection.execute(
                    "INSERT INTO controls (id, org_id, framework_id, requirement_id, code, title, description, "
                    "implementation_status, automation, check_module, notes, origin, created_at, updated_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, '', 'not_started', %s, %s, %s, 'sample', %s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (control_id, org_id, row_id, requirement_id, code, title, automation, module, notes, now, now),
                )
                if cursor.rowcount > 0:
                    counts["controls"] += 1
                    continue
                updated = connection.execute(
                    "UPDATE controls SET title = %s, automation = %s, check_module = %s, notes = %s, "
                    "requirement_id = %s, updated_at = %s "
                    "WHERE id = %s AND org_id = %s AND origin = 'sample' AND ("
                    "  title != %s OR automation != %s OR COALESCE(check_module, '') != COALESCE(%s, '') OR notes != %s)",
                    (title, automation, module, notes, requirement_id, now,
                     control_id, org_id, title, automation, module, notes),
                )
                counts["controls_updated"] += updated.rowcount if updated.rowcount > 0 else 0
    return counts
```

Remove the old `sync_catalog` function body (replaced by `_sync_one_catalog` +
`sync_catalogs` above) and the now-unused `CATALOG_PATH` constant and its
`json`/`Path` imports at the top of the file if nothing else in the file
still uses them (check with `grep -n "json\.\|CATALOG_PATH\|Path(" src/appstore/seed_compliance.py`
after this edit).

Update the one production call site found in Step 1 to call `sync_catalogs`
instead of `sync_catalog`.

- [ ] **Step 5: Run it to verify it passes**

Run: `pytest tests/test_seed_compliance_soc2.py -v`
Expected: PASS

- [ ] **Step 6: Confirm the rest of the appstore/seed suite is unaffected**

Run: `pytest tests/test_seed_org_scoping.py tests/test_controls_org_scoping.py tests/test_org_isolation.py -q`
Expected: no new failures versus the baseline recorded in Task 6's Step 6.

- [ ] **Step 7: Commit**

```bash
git add src/appstore/seed_compliance.py tests/test_seed_compliance_soc2.py
git commit -m "feat: seed real SOC 2 controls via sync_catalogs, replacing the empty stub"
```

---

### Task 8: Full-suite verification and documentation closeout

**Files:**
- Modify: `README.md`, `docs/ai/CURRENT_STATE.md`, `docs/ai/DECISIONS.md`,
  `docs/ai/REPOSITORY_MAP.md`, `docs/ai/SESSION_LOG.md`, `docs/ai/LAST_SESSION.md`
  (per this project's AGENTS.md closeout protocol — not a code task, but
  required before this plan is considered done)

- [ ] **Step 1: Run the full suite**

Run: `pytest tests/ -q`
Expected: pass/fail/skip counts equal to the pre-plan baseline (270/43/16)
plus this plan's new passing tests (Tasks 1, 2, 4, 6 each added tests that
run today; Task 3's and part of Task 7's new tests are gated behind
pre-existing, out-of-scope skips/fixture work and are expected to stay
skipped or need the fixture substitution flagged in Task 7 Step 2 — confirm
the actual `pytest` summary line matches this expectation exactly before
proceeding, and stop to investigate any count that doesn't).

- [ ] **Step 2: Run the project's own context check**

Run: `scripts/check_ai_context.sh`
Expected: exits 0. If it fails, fix whatever it flags before continuing.

- [ ] **Step 3: Update AGENTS.md's truth-boundary and catalog references**

`AGENTS.md`'s "Preserve the truth boundary" bullet and "`controls_catalog.json`
is the single source of truth" bullet both name the old single-file path.
Update the second bullet to name `catalogs/pci_dss.json` and
`catalogs/soc2.json` together as the two files that jointly hold this role,
and note the SOC 2 check-module mappings (CC6.1/CC6.2/CC6.3/CC6.6/CC6.7/CC6.9/CC8.1)
alongside the existing PCI ones.

- [ ] **Step 4: Update `docs/ai/REPOSITORY_MAP.md`, `docs/ai/CURRENT_STATE.md`, `docs/ai/DECISIONS.md`, `README.md`**

Record: the catalog moved to `catalogs/`, a second framework (SOC 2) now has
real content, `run_checks`/dashboard/`seed_compliance` all default to "every
shipped catalog," and the frontend framework switcher (`frontend/dist`) is
explicitly still open follow-up work, not done here.

- [ ] **Step 5: Add one `docs/ai/SESSION_LOG.md` entry summarizing this plan's work**

- [ ] **Step 6: Overwrite `docs/ai/LAST_SESSION.md` with a handoff for this plan's completion**

Include: what changed, the final `pytest` counts, and that the real
frontend's framework switcher is the next open item.

- [ ] **Step 7: Final commit**

```bash
git add AGENTS.md README.md docs/ai/
git commit -m "docs: closeout for framework-agnostic catalog + SOC 2 content"
```
