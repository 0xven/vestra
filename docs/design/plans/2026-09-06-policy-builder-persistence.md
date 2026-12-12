# Policy Builder Persistence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Fides's Policy Builder wizard create real, org-scoped draft policies (via the already-existing `createPolicy` backend/API) instead of only rendering a local, unsaved preview.

**Architecture:** Add a `controls: string[]` content field to each of the 8 policy templates (real catalog control ids). Rewrite `PolicyBuilderPage.tsx`'s `generate()` to call the existing `createPolicy` client function per selected template, and give the generated-policies list per-row persistence status (pending/created/failed) using the app's existing `Status` component, replacing the current "not stored server side" copy with an accurate one.

**Tech Stack:** React 19, TypeScript, `@tanstack/react-query` (already used elsewhere in this file's neighbors, not newly introduced here), Vitest + Testing Library.

**Spec:** `docs/design/specs/2026-09-06-policy-builder-persistence-design.md`

## Global Constraints

- No new backend module, API route, or database migration — `src/appstore/policies.py`'s `create_policy` and its existing route are unmodified.
- `origin` must never be passed in the `createPolicy` payload — `policies.origin` has a database-level `CHECK (origin IN ('sample', 'user'))` and the frontend's `createPolicy` TypeScript type has no `origin` field at all; omitting it lets the backend default to `"user"`.
- Product name stays Fides; no em dashes in product copy (project-wide rule).
- Control ids passed to `createPolicy`'s `controls` field must be the bare catalog codes (e.g. `"12.1.1"`, `"CC5.3"`), matching what `control_api.resolve_control_ref` already accepts — not the pre-existing, differently-formatted `mappedControls` field (e.g. `"PCI-12.1.1"`), which is a separate, informal, display-only badge inside the policy preview and must not be touched or reused.
- Each template's `createPolicy` call must be independent (`Promise.allSettled`, not `Promise.all`) so one failure never blocks the others.

---

### Task 1: Real control-id mapping in `policyTemplates.ts`

**Files:**
- Modify: `frontend/src/policyTemplates.ts` (the `PolicyTemplate` interface, and each of the 8 entries in the `policyTemplates` array)

**Interfaces:**
- Consumes: nothing new.
- Produces: `PolicyTemplate.controls: string[]` — a new field on every template, read by Task 2's `generate()`.

- [ ] **Step 1: Add the `controls` field to the interface**

In `frontend/src/policyTemplates.ts`, find:

```ts
export interface PolicyTemplate {
  id: string;
  name: string;
  category: "Governance" | "Access" | "Operations" | "Data" | "Engineering" | "Resilience";
  summary: string;
  frameworks: string[];
  /** Controls this policy is commonly mapped to. Confirm with your auditor. */
  mappedControls: string[];
  sections: PolicySection[];
}
```

Add `controls: string[];` right after `mappedControls: string[];`, with a comment distinguishing it from that field:

```ts
export interface PolicyTemplate {
  id: string;
  name: string;
  category: "Governance" | "Access" | "Operations" | "Data" | "Engineering" | "Resilience";
  summary: string;
  frameworks: string[];
  /** Controls this policy is commonly mapped to. Confirm with your auditor. */
  mappedControls: string[];
  /** Real catalog control ids (bare codes) linked to a policy generated from
   * this template - distinct from `mappedControls` above, which is display
   * text only. */
  controls: string[];
  sections: PolicySection[];
}
```

- [ ] **Step 2: Add `controls` to each of the 8 template entries**

Find each template by its `id:` field in the `policyTemplates` array and add a `controls` line right after its `mappedControls` line (leave `mappedControls` exactly as it is):

```ts
// id: "information-security"
controls: ["12.1.1", "CC5.3"],

// id: "acceptable-use"
controls: ["12.2.1", "CC6.8"],

// id: "access-control"
controls: ["7.1.1", "8.1.1", "CC6.1", "CC6.2", "CC6.3"],

// id: "incident-response"
controls: ["12.10.1", "CC7.4", "CC7.5"],

// id: "data-retention"
controls: ["3.1.1", "CC6.5"],

// id: "vendor-management"
controls: ["12.8.1", "CC9.2"],

// id: "change-management"
controls: ["6.1.1", "CC8.1"],

// id: "business-continuity"
controls: ["A1.2", "A1.3"],
```

- [ ] **Step 3: Typecheck**

Run: `cd frontend && npx tsc --noEmit`
Expected: no errors (adding a required field to every array entry; if any entry is missed, this will fail with "Property 'controls' is missing").

- [ ] **Step 4: Run the existing Policy Builder test suite to confirm no behavior change yet**

Run: `cd frontend && npx vitest run src/PolicyBuilder.test.tsx`
Expected: all pass, unchanged (this task only adds a field nothing reads yet).

- [ ] **Step 5: Commit**

```bash
git add frontend/src/policyTemplates.ts
git commit -m "feat: add real catalog control ids to policy templates"
```

---

### Task 2: Wire Policy Builder's Generate button to create real policies

**Files:**
- Modify: `frontend/src/pages/PolicyBuilderPage.tsx`
- Test: `frontend/src/PolicyBuilder.test.tsx` (already exists — extend it, and rewrite the one test whose expectations this task makes false)

**Interfaces:**
- Consumes: `createPolicy(input: { title: string; body?: string; summary?: string; owner_user_id?: string; review_cadence_months?: number; controls?: string[] }): Promise<{ policy: { id: string; slug: string; ... } }>` from `frontend/src/lib/appApi.ts` (already exists, unmodified). `template.controls: string[]` from Task 1.
- Produces: nothing consumed by a later task — this is the last task in this plan.

- [ ] **Step 1: Write the failing tests**

Two edits to `frontend/src/PolicyBuilder.test.tsx`. First, add a `mockCreatePolicy` fetch handler and rewrite the existing "generates a document per selected template" test (its current expectations describe the pre-persistence behavior and will become false):

```ts
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { policyTemplates, renderPolicyText } from "./policyTemplates";
import { withSession } from "./test/fakeSession";

function fakePolicyResponse(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    policy: {
      id: "access-control", slug: "access-control", title: "Access Control Policy", summary: "",
      owner_user_id: "alex", owner_name: "Alex Rivera", status: "draft", version: "1",
      published_version: null, body: "policy text", change_note: "Initial draft",
      author_name: "Alex Rivera", approved_by_name: null, approved_at: null, published_at: null,
      review_cadence_months: 12, next_review_at: null, archived_at: null, origin: "user",
      created_at: "2026-09-06T00:00:00Z", updated_at: "2026-09-06T00:00:00Z",
      assignment_total: 0, assignment_acknowledged: 0, acceptance_percent: 0,
      controls: ["7.1.1", "8.1.1", "CC6.1", "CC6.2", "CC6.3"],
      can: {
        edit: { allowed: true, reason: "" }, submit: { allowed: true, reason: "" },
        approve: { allowed: false, reason: "" }, publish: { allowed: false, reason: "" },
        archive: { allowed: true, reason: "" }, delete: { allowed: true, reason: "" },
      },
      ...overrides,
    },
  };
}

function renderApp(route: string, fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  vi.stubGlobal("fetch", withSession(fetchImpl ?? (() => Promise.reject(new Error("offline")))));
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Policy builder", () => {
  it("substitutes the company profile into the policy body and marks unfilled slots", async () => {
    renderApp("/policy-builder");

    expect(await screen.findByRole("heading", { name: "Policy builder", level: 1 })).toBeInTheDocument();

    // Two of eight required fields carry a default, so the profile starts partly filled.
    expect(screen.getByText("2 of 8 fields")).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("Acme Corp"), { target: { value: "Acme Corp" } });
    fireEvent.change(screen.getByPlaceholderText("security@example.com"), { target: { value: "security@example.com" } });
    await waitFor(() => expect(screen.getByText("4 of 8 fields")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: /Choose policies/ }));
    fireEvent.click(await screen.findByRole("button", { name: "Select all" }));
    fireEvent.click(screen.getByRole("button", { name: /Review selection/ }));

    const preview = await screen.findByRole("heading", { name: "Information Security Policy", level: 3 });
    expect(preview).toBeInTheDocument();

    // Filled variables render as text; unfilled ones render as a visible labelled gap.
    const article = preview.closest("article");
    expect(within(article as HTMLElement).getAllByText("Acme Corp").length).toBeGreaterThan(0);
    expect(within(article as HTMLElement).getAllByText("Legal entity not set").length).toBeGreaterThan(0);
    expect(within(article as HTMLElement).queryByText(/\{\{/)).toBeNull();
  });

  it("creates a real draft policy per selected template and links to it", async () => {
    const calls: string[] = [];
    renderApp("/policy-builder", (input) => {
      calls.push(String(input));
      return Promise.resolve(new Response(JSON.stringify(fakePolicyResponse()), { status: 201 }));
    });

    fireEvent.change(await screen.findByPlaceholderText("Acme Corp"), { target: { value: "Acme Financial" } });
    fireEvent.click(screen.getByRole("button", { name: /Choose policies/ }));

    fireEvent.click(await screen.findByRole("button", { name: /Access Control Policy/ }));
    fireEvent.click(screen.getByRole("button", { name: /Review selection/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Generate policies/ }));

    expect(await screen.findByText("1 policy saved as a draft for Acme Financial")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Generated policies" })).toBeInTheDocument();
    expect(screen.getByText("Saved as draft")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Access Control Policy/ })).toHaveAttribute("href", "/policies/access-control");

    expect(calls.some(call => call.endsWith("/api/v1/policies"))).toBe(true);
  });

  it("reports one failed template without blocking the others, and offers a retry", async () => {
    let callCount = 0;
    renderApp("/policy-builder", () => {
      callCount += 1;
      if (callCount === 1) return Promise.resolve(new Response("Server error", { status: 500 }));
      return Promise.resolve(new Response(JSON.stringify(fakePolicyResponse()), { status: 201 }));
    });

    fireEvent.change(await screen.findByPlaceholderText("Acme Corp"), { target: { value: "Acme Financial" } });
    fireEvent.click(screen.getByRole("button", { name: /Choose policies/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Access Control Policy/ }));
    fireEvent.click(screen.getByRole("button", { name: /Review selection/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Generate policies/ }));

    expect(await screen.findByText("Could not save")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByText("Saved as draft")).toBeInTheDocument());
  });

  it("filters the template library and recovers from an empty result", async () => {
    renderApp("/policy-builder");

    fireEvent.click(await screen.findByRole("button", { name: /Choose policies/ }));
    const search = await screen.findByPlaceholderText("Search templates");

    fireEvent.change(search, { target: { value: "incident" } });
    await waitFor(() => expect(screen.getByRole("button", { name: /Incident Response Policy/ })).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: /Acceptable Use Policy/ })).toBeNull();

    fireEvent.change(search, { target: { value: "zzz nothing" } });
    expect(await screen.findByText("No templates match")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset filters" }));
    expect(await screen.findByRole("button", { name: /Acceptable Use Policy/ })).toBeInTheDocument();
  });
});

describe("Policy template rendering", () => {
  it("emits a named placeholder rather than raw syntax when a variable is missing", () => {
    const template = policyTemplates[0]!;
    const text = renderPolicyText(template, { companyName: "Acme Financial" });

    expect(text).toContain("Acme Financial");
    expect(text).toContain("[Legal entity not set]");
    expect(text).not.toContain("{{");
    expect(text).not.toContain("}}");
  });
});
```

Keep every other pre-existing test in the file (there may be more below "Policy template rendering" — check the file first and preserve anything not shown above).

- [ ] **Step 2: Run tests to verify the new ones fail**

Run: `cd frontend && npx vitest run src/PolicyBuilder.test.tsx`
Expected: FAIL — the "creates a real draft policy" and "reports one failed template" tests fail because `generate()` doesn't call `createPolicy` yet; the rewritten first test still passes unchanged (no behavior touched there).

- [ ] **Step 3: Rewrite `generate()`, the `GeneratedPolicy` interface, and add the review-cadence map**

In `frontend/src/pages/PolicyBuilderPage.tsx`, replace the `GeneratedPolicy` interface:

```ts
interface GeneratedPolicy {
  id: string;
  name: string;
  templateId: string;
  text: string;
  gaps: number;
  persistence: "pending" | "created" | "failed";
  policySlug: string | null;
}
```

Add this constant near `initialValues` (top-level, module scope):

```ts
const REVIEW_CADENCE_MONTHS: Record<string, number> = { "Annually": 12, "Semi-annually": 6, "Quarterly": 3 };
```

There is currently no `appApi` import in `PolicyBuilderPage.tsx` — add a new one, right after the `policyTemplates` import block (after the `import type { PolicyTemplate, PolicyVariableId } from "../policyTemplates";` line):

```ts
import { createPolicy } from "../lib/appApi";
```

Replace the `generate` function body:

```ts
const generate = async () => {
  if (selected.length === 0) return;
  const cadenceMonths = REVIEW_CADENCE_MONTHS[values.reviewCadence ?? ""] ?? 12;
  const documents: GeneratedPolicy[] = selected.map((template, index) => ({
    id: `${template.id}-${generated.length + index + 1}`,
    name: template.name,
    templateId: template.id,
    text: renderPolicyText(template, values),
    gaps: gapsFor(template),
    persistence: "pending",
    policySlug: null,
  }));
  setGenerated(documents);

  const createOne = async (document: GeneratedPolicy) => {
    const template = policyTemplates.find(candidate => candidate.id === document.templateId)!;
    try {
      const { policy } = await createPolicy({
        title: template.name,
        body: document.text,
        summary: template.summary,
        review_cadence_months: cadenceMonths,
        controls: template.controls,
      });
      setGenerated(current => current.map(row =>
        row.id === document.id ? { ...row, persistence: "created", policySlug: policy.slug } : row
      ));
      return { ok: true as const, document };
    } catch {
      setGenerated(current => current.map(row =>
        row.id === document.id ? { ...row, persistence: "failed" } : row
      ));
      return { ok: false as const, document };
    }
  };

  const results = await Promise.allSettled(documents.map(createOne));
  const succeeded = results.filter(result => result.status === "fulfilled" && result.value.ok).length;
  const failed = documents.length - succeeded;

  toast.push({
    title: failed === 0
      ? `${succeeded} polic${succeeded === 1 ? "y" : "ies"} saved as a draft for ${values.companyName || "your company"}`
      : `${succeeded} saved, ${failed} failed - see below to retry`,
    body: totalGaps > 0
      ? `${totalGaps} variable slot(s) are still unfilled and are marked in the output.`
      : "Every variable was filled. Route these to the approver before publishing.",
    tone: failed > 0 ? "error" : totalGaps > 0 ? "warning" : "success",
  });
};

const retry = async (document: GeneratedPolicy) => {
  setGenerated(current => current.map(row => row.id === document.id ? { ...row, persistence: "pending" } : row));
  const template = policyTemplates.find(candidate => candidate.id === document.templateId)!;
  try {
    const { policy } = await createPolicy({
      title: template.name,
      body: document.text,
      summary: template.summary,
      review_cadence_months: REVIEW_CADENCE_MONTHS[values.reviewCadence ?? ""] ?? 12,
      controls: template.controls,
    });
    setGenerated(current => current.map(row =>
      row.id === document.id ? { ...row, persistence: "created", policySlug: policy.slug } : row
    ));
    toast.push({ title: `${document.name} saved as a draft`, tone: "success" });
  } catch {
    setGenerated(current => current.map(row => row.id === document.id ? { ...row, persistence: "failed" } : row));
    toast.push({ title: `Could not save ${document.name}`, tone: "error" });
  }
};
```

- [ ] **Step 4: Rewrite the generated-policies list markup**

Replace the `generated-card` block:

```tsx
{generated.length > 0 && <Card className="generated-card">
  <header className="card-heading">
    <div><h2>Generated policies</h2><p>Route these to {values.securityOfficer || "the accountable owner"} for approval before publishing.</p></div>
    <Badge tone="green">{generated.length} document{generated.length === 1 ? "" : "s"}</Badge>
  </header>
  {generated.map(record => <div className="generated-row" key={record.id}>
    <span className="generated-row__icon"><FileText size={17}/></span>
    <span className="generated-row__copy">
      {record.policySlug
        ? <Link to={`/policies/${record.policySlug}`}><strong>{record.name}</strong></Link>
        : <strong>{record.name}</strong>}
      <small>{record.text.split("\n").length} lines · {record.gaps === 0 ? "no unfilled slots" : `${record.gaps} unfilled slot(s) marked in the text`}</small>
    </span>
    {record.gaps > 0 ? <Badge tone="amber">Needs input</Badge> : <Badge tone="green">Complete</Badge>}
    {record.persistence === "pending" && <Status state="review">Saving…</Status>}
    {record.persistence === "created" && <Status state="draft">Saved as draft</Status>}
    {record.persistence === "failed" && <>
      <Status state="failing">Could not save</Status>
      <Button size="sm" onClick={() => retry(record)}>Retry</Button>
    </>}
    <CopyButton value={record.text} label="Copy text"/>
    <Button size="sm" onClick={() => download(record)}><Download size={15}/> Download</Button>
  </div>)}
  <div className="generated-note">
    <ShieldCheck size={17}/>
    <span>
      <strong>These are real draft policies</strong>
      <small>Have counsel and {values.securityOfficer || "the accountable owner"} review the wording against {values.jurisdiction || "your governing jurisdiction"} before routing for approval and publishing.</small>
    </span>
  </div>
</Card>}
```

- [ ] **Step 5: Run the tests and confirm they pass**

Run: `cd frontend && npx vitest run src/PolicyBuilder.test.tsx`
Expected: all pass.

- [ ] **Step 6: Run the full frontend verification**

Run: `cd frontend && npx vitest run && npx tsc --noEmit && npx vite build`
Expected: all green, no new failures.

- [ ] **Step 7: Commit**

```bash
git add frontend/src/pages/PolicyBuilderPage.tsx frontend/src/PolicyBuilder.test.tsx
git commit -m "feat: Policy Builder creates real draft policies instead of a local-only preview"
```

---

### Task 3: Closeout

**Files:**
- Modify: `docs/ai/CURRENT_STATE.md`, `docs/ai/DECISIONS.md`, `docs/ai/SESSION_LOG.md`, `docs/ai/LAST_SESSION.md` (AGENTS.md's mandatory closeout)

- [ ] **Step 1: Update `docs/ai/CURRENT_STATE.md`**

Find the sentence listing Policy Builder among "local prototypes, not account-aware" (in the "Mixed and local surfaces" section) and remove Policy Builder from that list, replacing it with a short note: Policy Builder now creates real draft policies via the existing `createPolicy` path, with real catalog control ids per template; the remaining prototype surfaces (Roadmap, Reports, AI Inventory, Assets, Privacy, the Integrations directory, Tests' local-tests) are unchanged and are each their own future sub-project of KLR-054.

- [ ] **Step 2: Add a `docs/ai/DECISIONS.md` entry**

Append an entry (following the existing entries' style/length) recording: Policy Builder's Generate action now persists real draft policies through the existing, unmodified `create_policy`/`createPolicy` path; each of the 8 templates got a `controls` field mapping it to real PCI/SOC 2 catalog control ids (distinct from the pre-existing, informal `mappedControls` display field); `origin` is deliberately never passed (the column's `CHECK (origin IN ('sample', 'user'))` constraint would reject anything else) so a builder-created policy is indistinguishable from any other user-created one; per-template creation is independent or one failure could block the rest.

- [ ] **Step 3: Add one `docs/ai/SESSION_LOG.md` entry**

If the log is already at 30 `## ` entries (`grep -c '^## ' docs/ai/SESSION_LOG.md`), archive the oldest entry into `docs/ai/archive/YYYY-MM.md` (matching that month) before appending, exactly as done for prior closeouts in this repo's history — check `docs/ai/SESSION_LOG.md`'s own stated policy at the top of the file.

- [ ] **Step 4: Overwrite `docs/ai/LAST_SESSION.md`**

Concise factual handoff: what changed (the 3 files/behaviors above), verification commands and results, what's next (the remaining 7 prototype surfaces from the KLR-054 decomposition, in the recommended order: AI Inventory, Roadmap, Assets, Integrations directory, Tests' local-tests, Reports, Privacy).

- [ ] **Step 5: Run the context check**

Run: `bash scripts/check_ai_context.sh`
Expected: passes.

- [ ] **Step 6: Commit**

```bash
git add docs/ai/CURRENT_STATE.md docs/ai/DECISIONS.md docs/ai/SESSION_LOG.md docs/ai/LAST_SESSION.md
git commit -m "docs: closeout for Policy Builder persistence (KLR-054)"
```
