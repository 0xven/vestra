import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { incidentSchema } from "./lib/incidentsApi";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeIncidentsApi } from "./test/fakeIncidents";
import { FakeRegulatoryApi } from "./test/fakeRegulatory";
import { writeActingAs } from "./test/fakeSession";

function renderIncidents(actor: string) {
  writeActingAs(actor);
  const incidents = new FakeIncidentsApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeComplianceApi().handler, incidents.handler, new FakeRegulatoryApi().handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/incidents"]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { incidents };
}

const openRow = async (title: string, all = false) => {
  await screen.findByRole("table", { name: "Incident register" });
  if (all) fireEvent.click(screen.getByRole("button", { name: "All" }));
  fireEvent.click(await screen.findByText(title));
  return screen.findByRole("dialog", { name: /INC-\d+/ });
};

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("Incident register", () => {
  it("shows derived counts and marks sample incidents", async () => {
    renderIncidents("venkatesh");
    expect(await screen.findByRole("heading", { name: "Incidents", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Incident register" });
    // Three are open by default; the closed outage is hidden until the scope is widened.
    expect(within(table).queryByText("Outage of the customer portal")).not.toBeInTheDocument();
    expect(within(table).getByText("Phishing email reported by finance")).toBeInTheDocument();
    expect(within(table).getAllByText(/sample/).length).toBeGreaterThan(0);
    expect(within(table).getByText("Triage overdue")).toBeInTheDocument();
    expect(await screen.findByText("Sample incidents are labeled and are not evidence.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "All" }));
    expect(await within(table).findByText("Outage of the customer portal")).toBeInTheDocument();
  });

  it("refuses a triage with no classification reason, then triages", async () => {
    renderIncidents("priya-raman");
    const drawer = await openRow("Phishing email reported by finance");
    fireEvent.click(await within(drawer).findByRole("button", { name: "Triage" }));
    const dialog = await screen.findByRole("dialog", { name: "Triage incident" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save triage" }));
    expect(await within(dialog).findByText("Explain why it is classified this way")).toBeInTheDocument();
    expect(within(dialog).getByText("Assign an owner")).toBeInTheDocument();

    fireEvent.change(within(dialog).getByLabelText("Severity"), { target: { value: "medium" } });
    fireEvent.change(within(dialog).getByLabelText("Classification"), { target: { value: "security_event" } });
    fireEvent.change(within(dialog).getByLabelText("Why this classification"), { target: { value: "Nobody clicked." } });
    fireEvent.change(within(dialog).getByLabelText("Owner"), { target: { value: "priya-raman" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save triage" }));
    expect(await screen.findByText("INC-0001 triaged")).toBeInTheDocument();
    await waitFor(() => expect(within(screen.getByRole("dialog", { name: "INC-0001" })).getByRole("button", { name: "Mark contained" })).toBeEnabled());
  });

  it("needs an approver to close a high severity incident", async () => {
    renderIncidents("priya-raman");
    const drawer = await openRow("Admin credentials exposed in a build log", true);
    const close = await within(drawer).findByRole("button", { name: "Close incident" });
    expect(close).toBeDisabled();
    expect(within(drawer).getByText("An approver or admin must close a high severity incident")).toBeInTheDocument();
  });

  it("keeps a security incident open until its post-incident review is written", async () => {
    renderIncidents("alex-kennedy");
    const drawer = await openRow("Admin credentials exposed in a build log", true);
    const close = await within(drawer).findByRole("button", { name: "Close incident" });
    expect(close).toBeDisabled();
    expect(within(drawer).getByText("Write the post-incident review")).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole("button", { name: "Edit review and notifications" }));
    const dialog = await screen.findByRole("dialog", { name: "Review and notifications" });
    fireEvent.change(within(dialog).getByLabelText(/Post-incident review/), { target: { value: "Mask secrets in logs. Add a scanner." } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(within(screen.getByRole("dialog", { name: "INC-0003" })).getByRole("button", { name: "Close incident" })).toBeEnabled());

    fireEvent.click(within(screen.getByRole("dialog", { name: "INC-0003" })).getByRole("button", { name: "Close incident" }));
    const confirm = await screen.findByRole("dialog", { name: "Close INC-0003?" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Close incident" }));
    expect(await screen.findByText("INC-0003 closed")).toBeInTheDocument();
  });

  it("says why a role that cannot report has no report button", async () => {
    renderIncidents("quinn-auditor");
    await screen.findByRole("table", { name: "Incident register" });
    expect(screen.getByRole("button", { name: /Report an incident/ })).toBeDisabled();
    expect(await screen.findByText(/Your role cannot report incidents/)).toBeInTheDocument();
  });

  it("sends only the fields that changed when saving the review", async () => {
    const { incidents } = renderIncidents("alex-kennedy");
    const rows = (incidents as unknown as { rows: Array<Record<string, unknown>> }).rows;
    const target = rows.find(row => row.id === 3)!;
    Object.assign(target, { customer_notification_required: true, customers_notified_at: "2026-08-20T14:30:00Z" });
    const drawer = await openRow("Admin credentials exposed in a build log", true);
    fireEvent.click(await within(drawer).findByRole("button", { name: "Edit review and notifications" }));
    const dialog = await screen.findByRole("dialog", { name: "Review and notifications" });
    fireEvent.change(within(dialog).getByLabelText(/Post-incident review/), { target: { value: "Mask secrets in logs." } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(incidents.patches).toHaveLength(1));
    expect(incidents.patches[0]).toEqual({ post_incident_review: "Mask secrets in logs." });
  });

  it("lets a person who may only report see and file their own reports", async () => {
    renderIncidents("ben-aldridge");
    const table = await screen.findByRole("table", { name: "Your incident reports" });
    expect(within(table).getByText("Phishing email reported by finance")).toBeInTheDocument();
    expect(within(table).queryByText("Laptop reported lost")).not.toBeInTheDocument();
    expect(screen.queryByText("Open incidents")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Severity" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Report an incident/ }));
    const dialog = await screen.findByRole("dialog", { name: "Report an incident" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Send report" }));
    expect(await within(dialog).findByText("Give the incident a short title")).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Title"), { target: { value: "Badge left in a cafe" } });
    fireEvent.change(within(dialog).getByLabelText("What happened"), { target: { value: "Found it an hour later." } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Send report" }));
    expect(await screen.findByText("INC-0005 reported")).toBeInTheDocument();
    expect(await within(table).findByText("Badge left in a cafe")).toBeInTheDocument();
  });

  it("disables every step for a read-only auditor and says why", async () => {
    renderIncidents("quinn-auditor");
    const drawer = await openRow("Phishing email reported by finance");
    const triage = await within(drawer).findByRole("button", { name: "Triage" });
    expect(triage).toBeDisabled();
    expect(within(drawer).getAllByText("Your role cannot change incidents").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: /Report an incident/ })).toBeDisabled();
  });
});

describe("Incident schemas", () => {
  it("tells a reporter view from a full one", () => {
    const reporter = incidentSchema.safeParse({
      view: "reporter", id: 1, seq: 1, reference: "INC-0001", title: "t", description: "d", suggested_severity: null,
      status: "reported", detected_at: "x", reported_at: "x", origin: "user",
    });
    expect(reporter.success).toBe(true);
    expect(incidentSchema.safeParse({ view: "full", id: 1 }).success).toBe(false);
    expect(incidentSchema.safeParse({ view: "reporter", id: 1, status: "escalated" }).success).toBe(false);
  });
});
