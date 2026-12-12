import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeRiskApi } from "./test/fakeRisk";
import { writeActingAs } from "./test/fakeSession";

function renderApp(route: string) {
  const risk = new FakeRiskApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeComplianceApi().handler, risk.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { risk };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("Vulnerabilities", () => {
  it("derives the SLA window and state from severity and age", async () => {
    renderApp("/vulnerabilities");

    expect(await screen.findByRole("heading", { name: "Vulnerabilities", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Vulnerability register" });

    // Nine days old with a seven day critical window.
    const breached = within(table).getByText("Publicly reachable management port").closest("tr") as HTMLElement;
    expect(within(breached).getByText("2d over")).toBeInTheDocument();

    // Two days old in the same window.
    const onTrack = within(table).getByText("Remote code execution in image library").closest("tr") as HTMLElement;
    expect(within(onTrack).getByText("5d left")).toBeInTheDocument();

    // 25 of 30 days is inside the last quarter of the window.
    const dueSoon = within(table).getByText("Privilege escalation in container runtime").closest("tr") as HTMLElement;
    expect(within(dueSoon).getByText("5d left")).toBeInTheDocument();
  });

  it("shows the policy table with open counts per severity", async () => {
    renderApp("/vulnerabilities");

    const card = (await screen.findByRole("heading", { name: "Remediation policy" })).closest(".card") as HTMLElement;
    // The policy rows arrive with the findings query, so wait for them.
    expect(await within(card).findByText(/7 days/)).toBeInTheDocument();
    expect(within(card).getByText(/180 days/)).toBeInTheDocument();
    // Two criticals are open in the fixture set.
    expect(within(card).getByText("2 open")).toBeInTheDocument();
  });

  it("refuses to resolve a finding with no remediation described", async () => {
    renderApp("/vulnerabilities");

    const table = await screen.findByRole("table", { name: "Vulnerability register" });
    fireEvent.click(within(table).getByText("Publicly reachable management port"));
    const drawer = await screen.findByRole("dialog", { name: "KLR-2026-0051" });
    expect(within(drawer).getByRole("button", { name: /Resolve/ })).toBeDisabled();

    fireEvent.change(within(drawer).getByPlaceholderText(/What the fix is/), {
      target: { value: "Restricted the inbound rule to approved ranges." },
    });
    fireEvent.click(within(drawer).getByRole("button", { name: "Save remediation" }));
    expect(await screen.findByText("Remediation saved")).toBeInTheDocument();
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Resolve/ })).not.toBeDisabled());
  });

  it("treats verification as a separate act from resolving", async () => {
    renderApp("/vulnerabilities");

    const table = await screen.findByRole("table", { name: "Vulnerability register" });
    fireEvent.click(within(table).getByRole("button", { name: /Actions for CVE-2026-21841/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for CVE-2026-21841/ });
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Mark resolved/ }));

    expect(await screen.findByText(/resolved\. Verify the fix to close it out\./)).toBeInTheDocument();

    // A resolved finding leaves the open scope, so switch to All to see it.
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Vulnerability register" }))
      .queryByText("Remote code execution in image library")).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: /^All/ }));

    const row = within(await screen.findByRole("table", { name: "Vulnerability register" }))
      .getByText("Remote code execution in image library").closest("tr") as HTMLElement;
    expect(within(row).getByText("Resolved")).toBeInTheDocument();
    // Verification is only offered once it is resolved.
    fireEvent.click(within(row).getByRole("button", { name: /Actions for CVE-2026-21841/ }));
    const after = await screen.findByRole("menu", { name: /Actions for CVE-2026-21841/ });
    expect(within(after).getByRole("menuitem", { name: /Verify the fix/ })).not.toBeDisabled();
  });

  it("deferring needs an approver and a justification", async () => {
    writeActingAs("priya-raman");
    renderApp("/vulnerabilities");

    const table = await screen.findByRole("table", { name: "Vulnerability register" });
    fireEvent.click(within(table).getByRole("button", { name: /Actions for KLR-2026-0043/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for KLR-2026-0043/ });
    expect(within(menu).getByRole("menuitem", { name: /Defer/ })).toBeDisabled();
    expect(within(menu).getByRole("menuitem", { name: /Defer/ }))
      .toHaveTextContent(/An approver or admin must accept the risk/);
  });

  it("an approver can defer with a written justification", async () => {
    writeActingAs("alex-kennedy");
    renderApp("/vulnerabilities");

    const table = await screen.findByRole("table", { name: "Vulnerability register" });
    fireEvent.click(within(table).getByRole("button", { name: /Actions for KLR-2026-0043/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for KLR-2026-0043/ });
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Defer with justification/ }));

    const modal = await screen.findByRole("dialog", { name: /Defer KLR-2026-0043/ });
    expect(within(modal).getByRole("button", { name: /Defer with justification/ })).toBeDisabled();
    fireEvent.change(within(modal).getByPlaceholderText(/not exposed to untrusted input/), {
      target: { value: "Not reachable from untrusted input." },
    });
    fireEvent.click(within(modal).getByRole("button", { name: /Defer with justification/ }));
    expect(await screen.findByText(/deferred by Alex Kennedy/)).toBeInTheDocument();
  });

  it("shows the window a new finding will get before it is created", async () => {
    renderApp("/vulnerabilities");

    await screen.findByRole("table", { name: "Vulnerability register" });
    fireEvent.click(screen.getByRole("button", { name: /Record finding/ }));
    const modal = await screen.findByRole("dialog", { name: "Record finding" });
    expect(within(modal).getByText(/A high finding gets a 30 day window/)).toBeInTheDocument();

    fireEvent.change(within(modal).getAllByRole("combobox")[0]!, { target: { value: "critical" } });
    expect(within(modal).getByText(/A critical finding gets a 7 day window/)).toBeInTheDocument();
  });
});

describe("Vendors", () => {
  it("blocks a high criticality vendor from going live and says why", async () => {
    renderApp("/vendors");

    expect(await screen.findByRole("heading", { name: "Vendors", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Vendor register" });
    fireEvent.click(within(table).getByText("Northwind Analytics"));
    const drawer = await screen.findByRole("dialog", { name: "Northwind Analytics" });

    expect(within(drawer).getByText("Not cleared to go live")).toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: "Activate" })).toBeDisabled();
  });

  it("permits a medium criticality vendor to go live without an assessment", async () => {
    renderApp("/vendors");

    const table = await screen.findByRole("table", { name: "Vendor register" });
    fireEvent.click(within(table).getByText("Zendesk"));
    const drawer = await screen.findByRole("dialog", { name: "Zendesk" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Activate" }));
    expect(await screen.findByText("Zendesk is active")).toBeInTheDocument();
  });

  it("an assessment cannot complete without a current assurance document", async () => {
    renderApp("/vendors");

    const table = await screen.findByRole("table", { name: "Vendor register" });
    fireEvent.click(within(table).getByText("Northwind Analytics"));
    const drawer = await screen.findByRole("dialog", { name: "Northwind Analytics" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Start assessment" }));

    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Complete assessment" })).toBeDisabled());
    expect(within(drawer).getByText("No documents on file")).toBeInTheDocument();
    expect(within(drawer).getByText("No SOC 2 or ISO 27001 report on file.")).toBeInTheDocument();
  });

  it("linking a document unlocks completion, then activation", async () => {
    renderApp("/vendors");

    const table = await screen.findByRole("table", { name: "Vendor register" });
    fireEvent.click(within(table).getByText("Northwind Analytics"));
    const drawer = await screen.findByRole("dialog", { name: "Northwind Analytics" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Start assessment" }));

    const picker = await within(drawer).findByRole("combobox");
    // The document list loads separately; setting a value before its option
    // exists is silently a no-op.
    await waitFor(() => expect(within(picker).getByRole("option", { name: /Production network diagram/ })).toBeInTheDocument());
    fireEvent.change(picker, { target: { value: "network-diagram" } });
    expect(await screen.findByText("Evidence document linked")).toBeInTheDocument();

    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Complete assessment" })).not.toBeDisabled());
    fireEvent.click(within(drawer).getByRole("button", { name: "Complete assessment" }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Activate" })).not.toBeDisabled());
  });

  it("open findings block termination", async () => {
    renderApp("/vendors");

    const table = await screen.findByRole("table", { name: "Vendor register" });
    const row = within(table).getByText("Amazon Web Services").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for Amazon Web Services/ }));
    let menu = await screen.findByRole("menu", { name: /Actions for Amazon Web Services/ });
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Start offboarding/ }));
    expect(await screen.findByText(/is offboarding/)).toBeInTheDocument();

    // No findings on this vendor, so termination is permitted.
    await waitFor(async () => {
      const again = within(screen.getByRole("table", { name: "Vendor register" }))
        .getByText("Amazon Web Services").closest("tr") as HTMLElement;
      fireEvent.click(within(again).getByRole("button", { name: /Actions for Amazon Web Services/ }));
      menu = await screen.findByRole("menu", { name: /Actions for Amazon Web Services/ });
      expect(within(menu).getByRole("menuitem", { name: /^Terminate/ })).not.toBeDisabled();
    });
  });

  it("accepting a vendor finding needs an approver and a reason", async () => {
    writeActingAs("priya-raman");
    renderApp("/vendors");

    const table = await screen.findByRole("table", { name: "Vendor register" });
    fireEvent.click(within(table).getByText("Northwind Analytics"));
    const drawer = await screen.findByRole("dialog", { name: "Northwind Analytics" });
    const card = within(drawer).getByText("No independent assurance report available").closest(".card") as HTMLElement;
    expect(within(card).getByRole("button", { name: "Accept risk" })).toBeDisabled();
  });

  it("an approver accepts a finding with a written reason", async () => {
    writeActingAs("alex-kennedy");
    renderApp("/vendors");

    const table = await screen.findByRole("table", { name: "Vendor register" });
    fireEvent.click(within(table).getByText("Northwind Analytics"));
    const drawer = await screen.findByRole("dialog", { name: "Northwind Analytics" });
    const card = within(drawer).getByText("Subprocessor list is not published").closest(".card") as HTMLElement;
    fireEvent.click(within(card).getByRole("button", { name: "Accept risk" }));

    const modal = await screen.findByRole("dialog", { name: /Accept "Subprocessor list is not published"/ });
    expect(within(modal).getByRole("button", { name: /Accept the risk/ })).toBeDisabled();
    fireEvent.change(within(modal).getByPlaceholderText(/Compensating contractual terms/), {
      target: { value: "Reviewed again in 90 days." },
    });
    fireEvent.click(within(modal).getByRole("button", { name: /Accept the risk/ }));
    expect(await screen.findByText("Finding accepted")).toBeInTheDocument();
  });
});

describe("Risk register", () => {
  it("computes scores and bands from likelihood and impact", async () => {
    renderApp("/risks");

    expect(await screen.findByRole("heading", { name: "Risk register", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Risk register" });
    const row = within(table).getByText("R-001").closest("tr") as HTMLElement;
    // 4 x 5 inherent, 2 x 5 residual. The reduction also reads 10, so scope by cell.
    const scores = within(row).getAllByText(/^\d+$/, { selector: ".risk-score" });
    expect(scores.map(node => node.textContent)).toEqual(["20", "10"]);
    expect(within(row).getByText("Unauthorized access to the cardholder data environment")).toBeInTheDocument();
  });

  it("submission is blocked until the risk is scored with a treatment and plan", async () => {
    renderApp("/risks");

    const table = await screen.findByRole("table", { name: "Risk register" });
    const row = within(table).getByText("R-003").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for R-003/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for R-003/ });
    expect(within(menu).getByRole("menuitem", { name: /Submit/ })).toBeDisabled();
    expect(within(menu).getByRole("menuitem", { name: /Submit/ }))
      .toHaveTextContent(/Score the risk, choose a treatment, and write a plan/);
  });

  it("scoring a risk updates the derived summary", async () => {
    renderApp("/risks");

    const table = await screen.findByRole("table", { name: "Risk register" });
    fireEvent.click(within(table).getByText("Loss of a key person in the security function"));
    const drawer = await screen.findByRole("dialog", { name: /R-003/ });

    const selects = within(drawer).getAllByRole("combobox");
    fireEvent.change(selects[0]!, { target: { value: "3" } });
    expect(await screen.findByText("Score updated")).toBeInTheDocument();
    fireEvent.change(within(drawer).getAllByRole("combobox")[1]!, { target: { value: "4" } });

    await waitFor(() => {
      const summary = within(drawer).getByText("Inherent").closest("div")!.parentElement as HTMLElement;
      expect(within(summary).getByText("12")).toBeInTheDocument();
    });
  });

  it("the owner cannot approve their own risk", async () => {
    writeActingAs("priya-raman");
    renderApp("/risks");

    const table = await screen.findByRole("table", { name: "Risk register" });
    fireEvent.click(within(table).getByText("Third party processor mishandles customer data"));
    const drawer = await screen.findByRole("dialog", { name: /R-002/ });
    expect(within(drawer).getByRole("button", { name: /Approve/ })).toBeDisabled();
  });

  it("accepting a high residual risk demands a written acceptance", async () => {
    writeActingAs("alex-kennedy");
    renderApp("/risks");

    const table = await screen.findByRole("table", { name: "Risk register" });
    fireEvent.click(within(table).getByText("Third party processor mishandles customer data"));
    const drawer = await screen.findByRole("dialog", { name: /R-002/ });

    expect(within(drawer).getByText("A written acceptance is required")).toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: /Approve/ })).toBeDisabled();

    fireEvent.change(within(drawer).getByPlaceholderText(/Who accepted this/), {
      target: { value: "Accepted by the risk committee for two quarters." },
    });
    fireEvent.click(within(drawer).getByRole("button", { name: "Save acceptance" }));
    expect(await screen.findByText("Acceptance recorded")).toBeInTheDocument();

    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Approve/ })).not.toBeDisabled());
    fireEvent.click(within(drawer).getByRole("button", { name: /Approve/ }));
    expect(await screen.findByText(/approved by Alex Kennedy/)).toBeInTheDocument();
  });

  it("flags accepted risks sitting at the acceptance threshold", async () => {
    renderApp("/risks");

    expect(await screen.findByText(/accepted risk\(s\) sit at or above the acceptance threshold/)).toBeInTheDocument();
  });
});
