import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { createReviewSchema, decisionSchema } from "./lib/accessReviewsApi";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeAccessReviewsApi, spreadsheetSafe } from "./test/fakeAccessReviews";
import { writeActingAs } from "./test/fakeSession";

function renderApp(existing?: FakeAccessReviewsApi) {
  const reviews = existing ?? new FakeAccessReviewsApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch([new FakePolicyApi([]).handler, reviews.handler])));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/access-reviews"]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { reviews };
}

let saved: Blob[] = [];
const readBlob = (blob: Blob) => new Promise<string>(resolve => {
  const reader = new FileReader();
  reader.onload = () => resolve(String(reader.result));
  reader.readAsText(blob);
});
beforeEach(() => {
  writeActingAs(null);
  saved = [];
  Object.assign(URL, { createObjectURL: vi.fn((blob: Blob) => { saved.push(blob); return "blob:nullexpert"; }), revokeObjectURL: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
});
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

async function openSample() {
  const table = await screen.findByRole("table", { name: "Access review campaigns" });
  fireEvent.click(within(table).getByText("Support platform access review"));
  return screen.findByRole("table", { name: "Accounts under review" });
}

function rowOf(name: string) {
  return within(screen.getByRole("table", { name: "Accounts under review" })).getByText(name).closest("tr") as HTMLElement;
}

describe("access review schemas", () => {
  it("requires a reason for revoke and modify but not keep", () => {
    expect(decisionSchema.safeParse({ decision: "keep", reason: "" }).success).toBe(true);
    for (const decision of ["revoke", "modify"] as const) {
      const result = decisionSchema.safeParse({ decision, reason: "  " });
      expect(result.success).toBe(false);
    }
    expect(decisionSchema.safeParse({ decision: "revoke", reason: "Left the team" }).success).toBe(true);
  });

  it("needs a system name unless the source is NullExpert accounts", () => {
    const base = { title: "Q4", system_name: "", source: "csv_import", reviewer_user_id: "alex-kennedy", due_on: "2026-12-31", notes: "" };
    expect(createReviewSchema.safeParse(base).success).toBe(false);
    expect(createReviewSchema.safeParse({ ...base, source: "nullexpert_users" }).success).toBe(true);
    expect(createReviewSchema.safeParse({ ...base, system_name: "S", due_on: "soon" }).success).toBe(false);
  });
});

describe("Access reviews page", () => {
  it("lists campaigns with progress and opens the decision table", async () => {
    renderApp();
    expect(await screen.findByRole("heading", { name: "Access reviews", level: 1 })).toBeInTheDocument();
    await openSample();
    expect(screen.getByText(/press K to keep, R to revoke, M to modify/)).toBeInTheDocument();
    expect(screen.getByText("Sample record")).toBeInTheDocument();
    expect(within(rowOf("Jordan Pike")).getByText("Left the company")).toBeInTheDocument();
  });

  it("refuses a reviewer deciding their own account and says who can", async () => {
    writeActingAs("alex-kennedy");
    renderApp();
    await openSample();
    const own = rowOf("Alex Kennedy");
    const keep = within(own).getByRole("button", { name: "Keep" });
    expect(keep).toBeDisabled();
    expect(within(own).getByText(/Nobody decides on their own access/)).toBeInTheDocument();
    expect(within(rowOf("Priya Raman")).getByRole("button", { name: "Keep" })).toBeEnabled();
  });

  it("walks a revoke through its reason, its confirmation, and the completion gate", async () => {
    const { reviews } = renderApp();
    await openSample();
    const complete = screen.getByRole("button", { name: /Complete review/ });
    expect(complete).toBeDisabled();
    expect(screen.getByText(/4 accounts are still undecided/)).toBeInTheDocument();

    for (const name of ["Alex Kennedy", "Priya Raman", "Ben Aldridge"]) {
      fireEvent.click(within(rowOf(name)).getByRole("button", { name: "Keep" }));
      await waitFor(() => expect(within(rowOf(name)).getByRole("button", { name: "Keep" })).toHaveAttribute("aria-pressed", "true"));
    }

    fireEvent.click(within(rowOf("Jordan Pike")).getByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Record decision" }));
    expect(await within(dialog).findByText("Say why access is being revoked")).toBeInTheDocument();
    expect(reviews.calls.filter(call => call.includes("/decide")).length).toBe(3);

    fireEvent.change(within(dialog).getByLabelText(/^Reason/), { target: { value: "Contract ended in September" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Record decision" }));
    await waitFor(() => expect(screen.getByText(/1 revoke or modify decision still need remediation confirmed/)).toBeInTheDocument());
    expect(screen.getByRole("button", { name: /Complete review/ })).toBeDisabled();

    // The person who decided cannot also confirm the change: the button says why.
    const own = await screen.findByRole("button", { name: /Confirm change made/ });
    expect(own).toBeDisabled();
    expect(own).toHaveAttribute("title", expect.stringMatching(/You made this decision/));
    cleanup();
    writeActingAs("alex-kennedy");
    renderApp(reviews);
    await openSample();

    fireEvent.click(await screen.findByRole("button", { name: /Confirm change made/ }));
    const confirm = await screen.findByRole("dialog");
    fireEvent.click(within(confirm).getByRole("button", { name: "Confirm change" }));
    expect(await within(confirm).findByText(/Say what was done/)).toBeInTheDocument();
    fireEvent.change(within(confirm).getByLabelText(/^What\ was\ done\?/), { target: { value: "Disabled in console, ticket 4411" } });
    fireEvent.click(within(confirm).getByRole("button", { name: "Confirm change" }));

    await waitFor(() => expect(screen.getByRole("button", { name: /Complete review/ })).toBeEnabled());

    // Keyboard: a held key is ignored, and overwriting a confirmed change asks first.
    const jordan = rowOf("Jordan Pike");
    const decides = () => reviews.calls.filter(call => call.includes("/decide")).length;
    const before = decides();
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    fireEvent.keyDown(jordan, { key: "k", repeat: true });
    expect(ask).not.toHaveBeenCalled();
    fireEvent.keyDown(jordan, { key: "k" });
    expect(ask).toHaveBeenCalledTimes(1);
    expect(decides()).toBe(before);
    ask.mockReturnValue(true);
    fireEvent.keyDown(jordan, { key: "k" });
    await waitFor(() => expect(decides()).toBe(before + 1));
    await waitFor(() => expect(within(rowOf("Jordan Pike")).getByRole("button", { name: "Keep" })).toHaveAttribute("aria-pressed", "true"));
    ask.mockRestore();
    await waitFor(() => expect(screen.getByRole("button", { name: /Complete review/ })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: /Complete review/ }));
    expect(await screen.findAllByText("Completed")).not.toHaveLength(0);
    expect(within(rowOf("Ben Aldridge")).getByRole("button", { name: "Keep" })).toBeDisabled();
  });

  it("records a keep decision from the keyboard and moves between rows with the arrow keys", async () => {
    renderApp();
    await openSample();
    const first = rowOf("Alex Kennedy");
    first.focus();
    fireEvent.keyDown(first, { key: "ArrowDown" });
    const second = rowOf("Ben Aldridge");
    expect(second).toHaveFocus();
    fireEvent.keyDown(second, { key: "k" });
    await waitFor(() => expect(within(rowOf("Ben Aldridge")).getByRole("button", { name: "Keep" })).toHaveAttribute("aria-pressed", "true"));
    fireEvent.keyDown(second, { key: "r" });
    expect(await screen.findByRole("dialog", { name: /Revoke access for Ben Aldridge/ })).toBeInTheDocument();
  });

  it("creates a CSV review, rejects a bad file, then imports a good one", async () => {
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: /New review/ }));
    const form = await screen.findByRole("dialog", { name: "New access review" });
    fireEvent.click(within(form).getByRole("button", { name: "Create review" }));
    expect(await within(form).findByText("Give the review a title")).toBeInTheDocument();

    fireEvent.change(within(form).getByLabelText(/^Title/), { target: { value: "Billing review" } });
    fireEvent.change(within(form).getByLabelText(/^Where do the accounts come from/), { target: { value: "csv_import" } });
    fireEvent.change(within(form).getByLabelText(/^System\ under\ review/), { target: { value: "Billing" } });
    fireEvent.change(within(form).getByLabelText(/^Reviewer/), { target: { value: "alex-kennedy" } });
    fireEvent.change(within(form).getByLabelText(/^Due\ date/), { target: { value: "2027-01-31" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create review" }));

    fireEvent.click(await screen.findByRole("button", { name: /Import accounts/ }));
    const importer = await screen.findByRole("dialog", { name: /Import accounts from a CSV file/ });
    fireEvent.change(within(importer).getByLabelText(/^Or paste the file/), { target: { value: "name,email\nA,a@x.test\n" } });
    fireEvent.click(within(importer).getByRole("button", { name: "Check file" }));
    expect(within(importer).getByRole("button", { name: /Import\s*accounts/ })).toBeDisabled();

    fireEvent.change(within(importer).getByLabelText(/^Or paste the file/), {
      target: { value: "account,name,email,access_level\nsvc-a,Svc A,,Admin\nben@x.test,Ben,ben@x.test,Agent\nsvc-a,Dup,,Agent\n" },
    });
    fireEvent.click(within(importer).getByRole("button", { name: "Check file" }));
    expect(await within(importer).findByText(/Row 4: Row 2 already has this account/)).toBeInTheDocument();
    expect(within(importer).getByRole("button", { name: /Import 2 accounts/ })).toBeDisabled();

    fireEvent.change(within(importer).getByLabelText(/^Or paste the file/), {
      target: { value: "account,name,email,access_level\nsvc-a,Svc A,,Admin\nben@x.test,Ben,ben@x.test,Agent\n" },
    });
    fireEvent.click(within(importer).getByRole("button", { name: "Check file" }));
    const commit = await within(importer).findByRole("button", { name: /Import 2 accounts/ });
    await waitFor(() => expect(commit).toBeEnabled());
    fireEvent.click(commit);
    expect(await screen.findByRole("table", { name: "Accounts under review" })).toBeInTheDocument();
    expect(screen.getByText("svc-a")).toBeInTheDocument();
  });

  it("hides creation from a read-only auditor and disables every decision", async () => {
    writeActingAs("quinn-auditor");
    renderApp();
    await screen.findByRole("table", { name: "Access review campaigns" });
    expect(screen.queryByRole("button", { name: /New review/ })).not.toBeInTheDocument();
    await openSample();
    expect(within(rowOf("Priya Raman")).getByRole("button", { name: "Keep" })).toBeDisabled();
  });

  it("exports a CSV and neutralises formula cells", async () => {
    renderApp();
    await openSample();
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() => expect(saved.length).toBe(1));
    expect(await readBlob(saved[0]!)).toContain("account,name,email,access_level,decision,reason");
    expect(spreadsheetSafe("=SUM(A1)")).toBe("'=SUM(A1)");
    expect(spreadsheetSafe("+1")).toBe("'+1");
    expect(spreadsheetSafe("plain")).toBe("plain");
  });
});
