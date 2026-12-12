import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeRiskApi } from "./test/fakeRisk";
import { writeActingAs } from "./test/fakeSession";
import { FakeSystemDescriptionApi } from "./test/fakeSystemDescription";
import { sectionContentProblem } from "./lib/systemDescriptionApi";

function renderApp(actingAs: string | null = null) {
  writeActingAs(actingAs);
  const sd = new FakeSystemDescriptionApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeComplianceApi().handler, new FakeRiskApi().handler, sd.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/soc2/system-description"]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { sd };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

const card = async (id: string) => {
  const heading = await screen.findByText(id, { selector: ".sd-section__num" });
  return heading.closest(".sd-section") as HTMLElement;
};

describe("System description", () => {
  it("shows all nine sections with original short titles and review state", async () => {
    renderApp();
    expect(await screen.findByRole("heading", { name: "System description", level: 1 })).toBeInTheDocument();
    for (let n = 1; n <= 9; n += 1) expect(await card(`DC${n}`)).toBeInTheDocument();
    expect(within(await card("DC1")).getByText("Approved")).toBeInTheDocument();
    expect(within(await card("DC2")).getByText("In review")).toBeInTheDocument();
    expect(within(await card("DC3")).getByText("Draft")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Export Markdown/ })).toHaveAttribute("href", "/api/v1/soc2/system-description/export");
  });

  it("derives DC8 and shows the incident placeholder in DC4", async () => {
    renderApp();
    expect(within(await card("DC8")).getByText(/Availability is out of scope/)).toBeInTheDocument();
    expect(within(await card("DC4")).getByText(/No incidents are supplied by the incident register yet/)).toBeInTheDocument();
  });

  it("refuses approval by the last editor and says why", async () => {
    renderApp("priya-raman");
    const dc2 = await card("DC2");
    // Priya has write but not approve permission; the reason is shown.
    expect(await within(dc2).findByRole("button", { name: "Approve" })).toBeDisabled();
    expect(within(dc2).getByText(/An approver or admin must approve/)).toBeInTheDocument();
  });

  it("lets a different approver approve, and returns a section to draft when edited", async () => {
    const { sd } = renderApp("alex-kennedy");
    const dc2 = await card("DC2");
    const approve = await within(dc2).findByRole("button", { name: "Approve" });
    await waitFor(() => expect(approve).toBeEnabled());
    fireEvent.click(approve);
    await waitFor(() => expect(within(dc2).getByText("Approved")).toBeInTheDocument());
    expect(sd.requests.some(item => item.path.endsWith("/sections/DC2/approve"))).toBe(true);

    // Alex edits the approved section: it returns to draft and Alex cannot approve it.
    fireEvent.change(within(dc2).getByLabelText("DC2 text"), { target: { value: "New commitments text." } });
    fireEvent.click(within(dc2).getByRole("button", { name: "Save draft" }));
    await waitFor(() => expect(within(dc2).getByText("Draft")).toBeInTheDocument());
    fireEvent.click(within(dc2).getByRole("button", { name: "Submit for review" }));
    await waitFor(() => expect(within(dc2).getByText("In review")).toBeInTheDocument());
    expect(within(dc2).getByRole("button", { name: "Approve" })).toBeDisabled();
    expect(within(dc2).getByText(/last editor of a section cannot approve/)).toBeInTheDocument();
  });

  it("makes the page read only for an auditor", async () => {
    renderApp("quinn-auditor");
    const dc1 = await card("DC1");
    expect(within(dc1).getByLabelText("DC1 text")).toBeDisabled();
    expect(within(dc1).getByRole("button", { name: "Save draft" })).toBeDisabled();
  });

  it("adds a user control and validates the description before sending", async () => {
    const { sd } = renderApp("priya-raman");
    fireEvent.click(await screen.findByRole("tab", { name: /User controls/ }));
    expect(await screen.findByText(/Customers keep their own credentials/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Add control/ }));
    const dialog = await screen.findByRole("dialog", { name: "Add a user control" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save control" }));
    expect(await within(dialog).findByText("Describe the control")).toBeInTheDocument();
    expect(sd.requests).toHaveLength(0);
    fireEvent.change(within(dialog).getByLabelText("Control"), { target: { value: "Customers enable multi-factor sign-in." } });
    fireEvent.click(within(dialog).getByLabelText(/CC6.1/));
    fireEvent.click(within(dialog).getByRole("button", { name: "Save control" }));
    expect(await screen.findByText("Customers enable multi-factor sign-in.")).toBeInTheDocument();
    expect(sd.requests[0]?.body).toEqual({ description: "Customers enable multi-factor sign-in.", criteria: ["CC6.1"] });
  });

  it("lists subservice organizations with method, report state, and controls", async () => {
    renderApp("priya-raman");
    fireEvent.click(await screen.findByRole("tab", { name: /Subservice organizations/ }));
    expect(await screen.findByRole("heading", { name: "Amazon Web Services" })).toBeInTheDocument();
    expect(screen.getByText("Carve-out")).toBeInTheDocument();
    expect(screen.getByText(/Report current until/)).toBeInTheDocument();
    expect(screen.getByText(/restricts physical access/)).toBeInTheDocument();
  });

  it("validates a change date and logs it", async () => {
    const { sd } = renderApp("priya-raman");
    fireEvent.click(await screen.findByRole("tab", { name: /Significant changes/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Log a change/ }));
    const dialog = await screen.findByRole("dialog", { name: "Log a significant change" });
    fireEvent.change(within(dialog).getByLabelText("Title"), { target: { value: "Rotated signing keys" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save change" }));
    expect(await within(dialog).findByText("Use a date like 2026-03-01")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Date"), { target: { value: "2026-07-01" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save change" }));
    expect(await screen.findByText("Rotated signing keys")).toBeInTheDocument();
    expect(sd.requests[0]?.body).toMatchObject({ changed_on: "2026-07-01", title: "Rotated signing keys" });
  });
});

describe("System description safeguards", () => {
  it("asks for confirmation before deleting a significant change", async () => {
    const { sd } = renderApp("priya-raman");
    fireEvent.click(await screen.findByRole("tab", { name: /Significant changes/ }));
    await screen.findByRole("button", { name: /Log a change/ });
    const before = sd.requests.length;
    const deleteButton = (await screen.findAllByRole("button", { name: /^Delete / }))[0]!;
    fireEvent.click(deleteButton);
    const dialog = await screen.findByRole("dialog", { name: "Delete this change?" });
    expect(sd.requests).toHaveLength(before);
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Delete this change?" })).not.toBeInTheDocument());
    expect(sd.requests).toHaveLength(before);
    fireEvent.click((await screen.findAllByRole("button", { name: /^Delete / }))[0]!);
    fireEvent.click(within(await screen.findByRole("dialog", { name: "Delete this change?" })).getByRole("button", { name: "Delete change" }));
    await waitFor(() => expect(sd.requests.length).toBeGreaterThan(before));
  });

  it("says why a button is disabled", async () => {
    renderApp("quinn-auditor");
    const dc1 = await card("DC1");
    const save = within(dc1).getByRole("button", { name: "Save draft" });
    expect(save).toBeDisabled();
    expect(save).toHaveAttribute("title", expect.stringMatching(/./));
    const describedBy = save.getAttribute("aria-describedby");
    expect(describedBy).toBeTruthy();
    expect(document.getElementById(describedBy!)?.textContent).toMatch(/./);
    fireEvent.click(await screen.findByRole("tab", { name: /User controls/ }));
    const add = await screen.findByRole("button", { name: /Add control/ });
    expect(add).toBeDisabled();
    expect(add).toHaveAttribute("aria-describedby");
  });

  it("ties each tab to its panel", async () => {
    renderApp("priya-raman");
    const tab = await screen.findByRole("tab", { name: /Sections/ });
    const panel = screen.getByRole("tabpanel");
    expect(tab).toHaveAttribute("aria-controls", panel.id);
    expect(panel).toHaveAttribute("aria-labelledby", tab.id);
  });
});

describe("section length rule", () => {
  it("flags text over the limit", () => {
    expect(sectionContentProblem("x".repeat(20001))).toMatch(/under 20,000/);
    expect(sectionContentProblem("ok")).toBeNull();
  });
});
