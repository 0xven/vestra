import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { coverageSchema, exerciseSchema, formatMinutes } from "./lib/continuityApi";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeContinuityApi } from "./test/fakeContinuity";
import { json } from "./test/fakeHttp";
import { FakeRiskApi } from "./test/fakeRisk";
import { writeActingAs } from "./test/fakeSession";

function renderApp(actor: string | null = null) {
  writeActingAs(actor);
  const continuity = new FakeContinuityApi();
  const documents = async (url: string) => /\/api\/v1\/documents/.test(url) ? json({ documents: [] }) : json({}, 404);
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeComplianceApi().handler, new FakeRiskApi().handler, continuity.handler, documents],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={["/continuity"]}><App /></MemoryRouter></QueryClientProvider>);
  return { continuity };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

const card = (name: string) => screen.getByRole("heading", { name }).closest(".continuity-kind") as HTMLElement;

describe("Continuity schemas", () => {
  it("accept the fake server's shapes and format minutes", async () => {
    const api = new FakeContinuityApi();
    const list = await (await api.handler("/api/v1/continuity/exercises")).json();
    const summary = await (await api.handler("/api/v1/continuity/summary")).json();
    list.exercises.forEach((row: unknown) => expect(exerciseSchema.parse(row)).toBeTruthy());
    expect(coverageSchema.parse(summary.summary).kinds).toHaveLength(4);
    expect(formatMinutes(90)).toBe("1 h 30 min");
    expect(formatMinutes(45)).toBe("45 min");
  });
});

describe("Business continuity", () => {
  it("derives due and overdue state per type and labels sample data", async () => {
    renderApp();
    expect(await screen.findByRole("heading", { name: "Business continuity", level: 1 })).toBeInTheDocument();
    await screen.findByRole("heading", { name: "Disaster recovery test" });

    expect(within(card("Disaster recovery test")).getByText("Overdue")).toBeInTheDocument();
    expect(within(card("Backup restore test")).getByText("Due soon")).toBeInTheDocument();
    expect(within(card("Business continuity walkthrough")).getByText("Never performed")).toBeInTheDocument();
    const tabletop = card("Incident response tabletop");
    expect(within(tabletop).getByText("Current")).toBeInTheDocument();
    expect(within(tabletop).getByText("Sample data, proves nothing")).toBeInTheDocument();
  });

  it("filters the register by type", async () => {
    renderApp();
    await screen.findByRole("table", { name: "Continuity exercises" });
    fireEvent.click(screen.getByRole("button", { name: "Backup restore test" }));
    const table = screen.getByRole("table", { name: "Continuity exercises" });
    expect(within(table).getByText("2025 database restore")).toBeInTheDocument();
    expect(within(table).queryByText("2025 regional failover")).not.toBeInTheDocument();
  });

  it("plans an exercise and shows it in the list", async () => {
    renderApp();
    await screen.findByRole("table", { name: "Continuity exercises" });
    fireEvent.click(screen.getByRole("button", { name: /Plan exercise/ }));
    const dialog = await screen.findByRole("dialog", { name: "Plan exercise" });
    fireEvent.change(within(dialog).getByLabelText("Title"), { target: { value: "Spring failover drill" } });
    fireEvent.change(within(dialog).getByLabelText("Planned date"), { target: { value: "2026-12-01" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Plan exercise" }));
    expect(await screen.findByText("Exercise planned")).toBeInTheDocument();
    expect(await screen.findAllByText("Spring failover drill")).not.toHaveLength(0);
  });

  it("refuses to record a missed RTO as passed, then accepts passed with findings", async () => {
    renderApp();
    await screen.findByRole("table", { name: "Continuity exercises" });
    fireEvent.click(screen.getByRole("button", { name: /Plan exercise/ }));
    let dialog = await screen.findByRole("dialog", { name: "Plan exercise" });
    fireEvent.change(within(dialog).getByLabelText("Type"), { target: { value: "disaster_recovery_test" } });
    fireEvent.change(within(dialog).getByLabelText("Title"), { target: { value: "Failover with targets" } });
    fireEvent.change(within(dialog).getByLabelText("Planned date"), { target: { value: "2026-11-05" } });
    fireEvent.change(within(dialog).getByLabelText("RTO target (minutes)"), { target: { value: "60" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Plan exercise" }));

    fireEvent.click(await screen.findByRole("button", { name: "Record result" }));
    dialog = await screen.findByRole("dialog", { name: "Record result" });
    fireEvent.change(within(dialog).getByLabelText("Date performed"), { target: { value: "2026-10-28" } });
    fireEvent.change(within(dialog).getByLabelText("Summary"), { target: { value: "Ran the failover." } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Record result" }));
    expect(await within(dialog).findByText(/Record the actual recovery time/)).toBeInTheDocument();

    fireEvent.change(within(dialog).getByLabelText(/Actual RTO/), { target: { value: "95" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Record result" }));
    expect(await within(dialog).findByText(/cannot be recorded as passed/)).toBeInTheDocument();

    fireEvent.change(within(dialog).getByLabelText("Outcome"), { target: { value: "passed_with_findings" } });
    fireEvent.change(within(dialog).getByLabelText("Findings"), { target: { value: "Recovery exceeded the target." } });
    fireEvent.change(within(dialog).getByLabelText("Follow-up"), { target: { value: "Pre-provision capacity." } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Record result" }));
    expect(await screen.findByText("Result recorded")).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText("Missed").length).toBeGreaterThan(0));
  });

  it("disables recording with a reason for an owner, who can plan but not approve", async () => {
    renderApp("priya-raman");
    await screen.findByRole("table", { name: "Continuity exercises" });
    await waitFor(() => expect(screen.getByRole("button", { name: /Plan exercise/ })).toBeEnabled());
    fireEvent.click(screen.getByText("Q4 continuity walkthrough"));
    const record = await screen.findByRole("button", { name: "Record result" });
    expect(record).toBeDisabled();
    expect(record).toHaveAttribute("title", "Your role cannot record exercise results");
  });

  it("limits the performed date to today in UTC", async () => {
    renderApp();
    await screen.findByRole("table", { name: "Continuity exercises" });
    fireEvent.click(screen.getByText("Q4 continuity walkthrough"));
    fireEvent.click(await screen.findByRole("button", { name: "Record result" }));
    const dialog = await screen.findByRole("dialog", { name: "Record result" });
    expect(within(dialog).getByLabelText("Date performed")).toHaveAttribute("max", new Date().toISOString().slice(0, 10));
  });

  it("shows a failed exercise as needing a retest and explains why planning is disabled", async () => {
    renderApp();
    await screen.findByRole("table", { name: "Continuity exercises" });
    fireEvent.click(screen.getByText("Q4 continuity walkthrough"));
    fireEvent.click(await screen.findByRole("button", { name: "Record result" }));
    const dialog = await screen.findByRole("dialog", { name: "Record result" });
    fireEvent.change(within(dialog).getByLabelText("Date performed"), { target: { value: "2026-10-28" } });
    fireEvent.change(within(dialog).getByLabelText("Outcome"), { target: { value: "failed" } });
    fireEvent.change(within(dialog).getByLabelText("Summary"), { target: { value: "The plan could not be followed." } });
    fireEvent.change(within(dialog).getByLabelText("Findings"), { target: { value: "No contact list." } });
    fireEvent.change(within(dialog).getByLabelText("Follow-up"), { target: { value: "Build one." } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Record result" }));
    expect(await screen.findByText("Result recorded")).toBeInTheDocument();
    await waitFor(() => expect(within(card("Business continuity walkthrough")).getByText("Failed, retest needed")).toBeInTheDocument());
  });

  it("gives the reason a read-only role cannot plan", async () => {
    renderApp("quinn-auditor");
    await screen.findByRole("table", { name: "Continuity exercises" });
    await waitFor(() => expect(screen.getByRole("button", { name: /Plan exercise/ })).toBeDisabled());
    expect(screen.getByRole("button", { name: /Plan exercise/ })).toHaveAttribute("title", "Your role cannot plan exercises");
    expect(within(card("Backup restore test")).getByRole("button", { name: /Plan backup restore test/ })).toHaveAttribute("title", "Your role cannot plan exercises");
  });

  it("disables planning and recording for a read-only role", async () => {
    renderApp("quinn-auditor");
    await screen.findByRole("table", { name: "Continuity exercises" });
    await waitFor(() => expect(screen.getByRole("button", { name: /Plan exercise/ })).toBeDisabled());
    fireEvent.click(screen.getByText("Q4 continuity walkthrough"));
    const record = await screen.findByRole("button", { name: "Record result" });
    expect(record).toBeDisabled();
  });
});
