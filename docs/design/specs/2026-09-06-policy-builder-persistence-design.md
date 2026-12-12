# Policy Builder → real policies (KLR-054, sub-project A)

Status: approved, not yet implemented.

## Context

Per `docs/ai/CURRENT_STATE.md`, several frontend surfaces are "local
prototypes, not account-aware": Roadmap, Reports, AI Inventory, Assets,
Privacy, and Policy Builder. This is the first of that group to be made
real, chosen because it has the lowest backend risk: `src/appstore/policies.py`
and its API/frontend client (`createPolicy` in `frontend/src/lib/appApi.ts`)
already exist and are real (draft → in_review → approved → published →
needs_review → archived, audited, org-scoped). Policy Builder
(`frontend/src/pages/PolicyBuilderPage.tsx`) already renders real,
variable-substituted policy text from `frontend/src/policyTemplates.ts`'s
8 templates - the only missing piece is that "Generate" never persists
anything, and the UI says so explicitly ("Fides does not store them server
side yet").

## Decisions

- **Persist timing**: clicking "Generate policies" creates a real draft
  policy (via the existing `createPolicy` API) for every selected template
  immediately, in the same action that renders the preview - no separate
  confirm step. Matches the wizard's existing UX, where Generate already
  reads as a final action.
- **Control linking**: each of the 8 templates gets a `controls: string[]`
  field in `policyTemplates.ts`, mapping it to real control ids the catalogs
  already declare (see table below), passed straight into `createPolicy`'s
  existing `controls` payload field. This required no new catalog content -
  every PCI requirement family already has a control whose entire purpose is
  "the policy for this family is documented" (its `X.1.1` control), and SOC 2
  has clean equivalents for the remaining templates.
- **No new backend module, route, or migration.** This sub-project is
  entirely a frontend wiring change plus a content addition to
  `policyTemplates.ts`.

## Template → control mapping

| Template id | PCI control(s) | SOC 2 control(s) |
|---|---|---|
| `information-security` | `12.1.1` | `CC5.3` |
| `acceptable-use` | `12.2.1` | `CC6.8` |
| `access-control` | `7.1.1`, `8.1.1` | `CC6.1`, `CC6.2`, `CC6.3` |
| `incident-response` | `12.10.1` | `CC7.4`, `CC7.5` |
| `data-retention` | `3.1.1` | `CC6.5` |
| `vendor-management` | `12.8.1` | `CC9.2` |
| `change-management` | `6.1.1` | `CC8.1` |
| `business-continuity` | (none - PCI's curated 128-control catalog has no BCP-specific control) | `A1.2`, `A1.3` |

Control ids are the bare codes (`control_api.resolve_control_ref` already
accepts a bare code or an internal id); no per-org namespacing needed at
the template-content layer.

## Frontend changes

### `frontend/src/policyTemplates.ts`

Add `controls: string[]` to the `PolicyTemplate` interface and populate it
per the table above, next to each template's existing `frameworks` field.

### `frontend/src/pages/PolicyBuilderPage.tsx`

`generate()` becomes async and, for each selected template, calls the
existing `createPolicy` client function:

```ts
const REVIEW_CADENCE_MONTHS: Record<string, number> = { "Annually": 12, "Semi-annually": 6, "Quarterly": 3 };

createPolicy({
  title: template.name,
  body: renderPolicyText(template, values),
  summary: template.summary,
  review_cadence_months: REVIEW_CADENCE_MONTHS[values.reviewCadence ?? ""] ?? 12,
  controls: template.controls,
})
```

`origin` is deliberately omitted from the payload (falls back to
`create_policy`'s own default, `"user"`). `policies.origin` has a
database-level `CHECK (origin IN ('sample', 'user'))` - every `origin`
column in this schema shares that same two-value constraint - and the
frontend's `policySchema` zod validator matches it
(`origin: z.enum(["sample", "user"])`). A third value like
`"policy_builder"` would fail the INSERT's CHECK constraint outright; a
policy created here is indistinguishable from one created any other way,
which is correct - it becomes a real draft policy through the same path,
not a specially-tagged kind.

`REVIEW_CADENCE_MONTHS` is a small module-level constant next to `initialValues`,
mapping the wizard's existing `reviewCadence` variable options (`policyVariables`'
`options: ["Annually", "Semi-annually", "Quarterly"]`, already defined in
`policyTemplates.ts`) to the number `create_policy` expects; an unrecognized
or empty value falls back to 12, matching `create_policy`'s own default.

`owner_user_id` is omitted from the payload (the backend already defaults
it to the acting user when absent - see `create_policy`'s existing
`owner_id = str(payload.get("owner_user_id") or actor.user_id or "")`).
The wizard's "Accountable owner" free-text field stays purely cosmetic
(used only in the rendered policy body's approval block), not tied to a
real user id - adding a real owner picker is out of scope for this pass
and would need its own design (which user to default to, whether the
picker should be restricted to admin/owner-role users).

Each template's create call is independent (`Promise.allSettled`, not
`Promise.all`), so one template's failure (e.g. a slug collision, though
`create_policy` retries the slug locally so this should be rare) doesn't
block the others. `generated` state (`GeneratedPolicy`) gains a
`persistence: "pending" | "created" | "failed"` field and, once created,
the real `policyId`/`slug` `createPolicy` returns.

### UI treatment for the generated-policies list

Replace the current static row markup and the now-false "does not store
server side yet" note with, for each row, a `Status` component (from
`components/ui.tsx`, already used elsewhere in the app for exactly this
kind of lifecycle state - `passing`/`failing`/`draft`/`review`/etc.) driven
by `persistence`:

- `pending`: `Status state="review"` reading "Saving…" (a genuine
  in-flight state, not a spinner icon invented for this one page).
- `created`: `Status state="draft"` reading "Saved as draft" - honest,
  since `create_policy` always creates in `draft` status - with the row
  linking to `/policies/{slug}` via the existing `Link` import from
  `react-router` (already imported in this file), so a created policy is
  one click from its real record, same as any policy created from the
  Policies page.
- `failed`: `Status state="failing"` reading "Could not save", with a
  `Button size="sm"` "Retry" that re-calls `createPolicy` for just that
  template.

The existing gaps badge (`Needs input`/`Complete`, about unfilled variable
slots) is unrelated to persistence status and stays exactly as-is,
displayed alongside the new `Status` element, not replaced by it - a row
can be both "Complete" (no unfilled variables) and "Saving…" at once.

The closing `generated-note` card ("These are drafts, not approved
policies... Fides does not store them server side yet") is rewritten to
reflect reality: these ARE now stored, as real drafts, and still need
review/approval through the normal policy lifecycle before publishing -
same caution, accurate claim.

The toast on Generate reports real outcome counts ("3 policies saved as
drafts" / "2 saved, 1 failed - see below to retry"), not just "generated."

## Testing

- `frontend/src/PolicyBuilder.test.tsx` (already exists - extend it, don't
  create a new file): mock
  `createPolicy`, assert it's called once per selected template with the
  exact `controls` array from the mapping table, assert a partial failure
  (one mocked rejection) shows a `Retry` control for only that row and a
  toast naming it, and assert a `created` row links to `/policies/{slug}`.
- No backend test changes needed - `create_policy` and its route are
  unmodified, already covered by existing backend tests.

## Out of scope

- A real owner picker in the wizard (owner stays the acting user).
- Any change to `createPolicy`, `src/appstore/policies.py`, or the
  Policies page itself.
- The other 7 prototype surfaces (Roadmap, Reports, AI Inventory, Assets,
  Integrations directory, Tests' local-tests, Privacy) - each is its own
  future sub-project per the KLR-054 decomposition.
