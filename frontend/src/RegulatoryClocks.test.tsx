import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { ClockCountdown, ClockStateChip, RuleBadges, useMinuteClock } from "./components/RegulatorClocks";
import { canVisit, toPermissions } from "./lib/permissions";
import { CLOCK_STATE_LABELS, CLOCK_STATES, formatCountdown, formatDeadline } from "./lib/regulatoryApi";
import type { Clock } from "./lib/regulatoryApi";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeIncidentsApi } from "./test/fakeIncidents";
import { FakeRegulatoryApi } from "./test/fakeRegulatory";
import rolePermissions from "./test/rolePermissions.json";
import { writeActingAs } from "./test/fakeSession";

function renderAt(path: string, actor: string) {
  writeActingAs(actor);
  const regulatory = new FakeRegulatoryApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeComplianceApi().handler, new FakeIncidentsApi().handler, regulatory.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[path]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { regulatory };
}

const openIncident = async (title: string) => {
  await screen.findByRole("table", { name: "Incident register" });
  fireEvent.click(await screen.findByText(title));
  const drawer = await screen.findByRole("dialog", { name: /INC-\d+/ });
  return drawer;
};

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); vi.useRealTimers(); });

describe("countdown formatting", () => {
  const now = Date.parse("2026-11-23T10:00:00Z");
  const at = (offsetMs: number) => new Date(now + offsetMs).toISOString();
  const MIN = 60_000;
  const HR = 60 * MIN;

  it("counts down in whole minutes, then hours, then days", () => {
    expect(formatCountdown(at(45 * MIN), now)).toBe("45m left");
    expect(formatCountdown(at(2 * HR + 15 * MIN), now)).toBe("2h 15m left");
    expect(formatCountdown(at(2 * HR + 5 * MIN), now)).toBe("2h 05m left");
    expect(formatCountdown(at(26 * HR + 10 * MIN), now)).toBe("1d 2h left");
    expect(formatCountdown(at(30_000), now)).toBe("Under 1m left");
  });

  it("says how late a clock is once it passes its due time", () => {
    expect(formatCountdown(at(-(27 * HR)), now)).toBe("Overdue by 1d 3h");
    expect(formatCountdown(at(-(95 * MIN)), now)).toBe("Overdue by 1h 35m");
    expect(formatCountdown(at(-10_000), now)).toBe("Due now");
  });

  it("has no countdown without a due time", () => {
    expect(formatCountdown(null, now)).toBe("No fixed deadline");
    expect(formatDeadline(null)).toBe("Without delay");
    expect(formatDeadline(6)).toBe("6 hours");
    expect(formatDeadline(72)).toBe("3 days");
  });

  it("refreshes the clock once a minute and no faster", () => {
    vi.useFakeTimers({ now, toFake: ["setInterval", "clearInterval", "Date"] });
    const { result } = renderHook(() => useMinuteClock());
    expect(result.current).toBe(now);
    act(() => { vi.advanceTimersByTime(59_000); });
    expect(result.current).toBe(now);
    act(() => { vi.advanceTimersByTime(1_000); });
    expect(result.current).toBe(now + 60_000);
  });
});

describe("state chips and badges", () => {
  it("renders a chip for every state in the contract", () => {
    render(<ul>{CLOCK_STATES.map(state => <li key={state}><ClockStateChip state={state}/></li>)}</ul>);
    for (const state of CLOCK_STATES) expect(screen.getByText(CLOCK_STATE_LABELS[state])).toBeInTheDocument();
    expect(CLOCK_STATES).toHaveLength(9);
  });

  it("always shows the unverified badge for an unverified rule, and the placeholder badge when flagged", () => {
    const { rerender } = render(<RuleBadges verified={false} placeholder={false}/>);
    expect(screen.getByText("Unverified rule")).toBeInTheDocument();
    expect(screen.queryByText("Placeholder")).not.toBeInTheDocument();
    rerender(<RuleBadges verified={false} placeholder/>);
    expect(screen.getByText("Unverified rule")).toBeInTheDocument();
    expect(screen.getByText("Placeholder")).toBeInTheDocument();
    rerender(<RuleBadges verified placeholder={false}/>);
    expect(screen.queryByText("Unverified rule")).not.toBeInTheDocument();
  });

  it("describes clocks that are not counting down in words", () => {
    const base: Clock = {
      rule_code: "x", regulator: "DPB", audience: "regulator", trigger_basis: "aware_at", starts_at: null, due_at: null,
      deadline_hours: null, state: "without_delay", elapsed_fraction: null, rule_verified: false, placeholder: false, filings: [],
    };
    const text = (state: Clock["state"]) => {
      const { unmount } = render(<ClockCountdown clock={{ ...base, state }} now={Date.now()}/>);
      const found = document.body.textContent ?? "";
      unmount();
      return found;
    };
    expect(text("without_delay")).toBe("No fixed deadline, act without delay");
    expect(text("waiting_for_trigger")).toBe("Starts once the aware time is recorded");
    expect(text("not_in_force")).toBe("This rule is not in force yet");
    expect(text("not_required")).toBe("Marked not required");
  });
});

describe("regulator clocks on an incident", () => {
  it("shows each clock with its chip and an unverified badge, and placeholder rows are labeled", async () => {
    renderAt("/incidents", "venkatesh");
    const drawer = await openIncident("Laptop reported lost");
    const panel = await within(drawer).findByRole("region", { name: "Regulator clocks" });
    const certIn = await within(panel).findByRole("listitem", { name: "cert_in_6h" });
    expect(within(certIn).getByText("File now")).toBeInTheDocument();
    expect(within(certIn).getByText("Unverified rule")).toBeInTheDocument();
    expect(within(certIn).getByText(/m left$/)).toBeInTheDocument();
    const sebi = within(panel).getByRole("listitem", { name: "sebi_incident" });
    expect(within(sebi).getByText("Placeholder")).toBeInTheDocument();
    const rbi = within(panel).getByRole("listitem", { name: "rbi_incident" });
    expect(within(rbi).queryByText("Placeholder")).not.toBeInTheDocument();
    // Both DPDP duties are not in force yet, and still carry the badge.
    const notYet = within(panel).getByRole("listitem", { name: "dpdp_report_72h" });
    expect(within(notYet).getByText("Not in force")).toBeInTheDocument();
    expect(within(notYet).getByText("Unverified rule")).toBeInTheDocument();
    const rows = within(panel).getAllByRole("listitem", { name: /^(cert_in|dpdp|rbi|sebi)/ });
    for (const row of rows) expect(within(row).getByText("Unverified rule")).toBeInTheDocument();
  });

  it("lets a manager save facts and shows the validation message from the server", async () => {
    const { regulatory } = renderAt("/incidents", "venkatesh");
    const drawer = await openIncident("Phishing email reported by finance");
    const panel = await within(drawer).findByRole("region", { name: "Regulator clocks" });
    expect(await within(panel).findByRole("listitem", { name: "cert_in_6h" })).toHaveTextContent("Waiting for trigger");
    fireEvent.change(within(panel).getByLabelText("Noticed at"), { target: { value: "2000-01-01T00:00" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Save facts" }));
    expect(await within(panel).findByText("The noticed time cannot be earlier than the detected time")).toBeInTheDocument();

    const recent = new Date(Date.now() - 30 * 60_000);
    const pad = (n: number) => String(n).padStart(2, "0");
    fireEvent.change(within(panel).getByLabelText("Noticed at"), {
      target: { value: `${recent.getFullYear()}-${pad(recent.getMonth() + 1)}-${pad(recent.getDate())}T${pad(recent.getHours())}:${pad(recent.getMinutes())}` },
    });
    fireEvent.click(within(panel).getByRole("button", { name: "Save facts" }));
    await waitFor(() => expect(within(panel.querySelector('[aria-label="cert_in_6h"]') as HTMLElement).getByText("Running")).toBeInTheDocument());
    expect(regulatory.calls).toContain("PUT /api/v1/incidents/1/regulatory-facts");
  });

  it("posts a filing to the clock's own endpoint and shows it in the history", async () => {
    const { regulatory } = renderAt("/incidents", "venkatesh");
    const drawer = await openIncident("Laptop reported lost");
    const panel = await within(drawer).findByRole("region", { name: "Regulator clocks" });
    fireEvent.click(await within(panel).findByRole("button", { name: "Record filing for cert_in_6h" }));
    const dialog = await screen.findByRole("dialog", { name: "Record against clock" });
    fireEvent.change(within(dialog).getByLabelText("Reference"), { target: { value: "ACK-1234" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save entry" }));
    await waitFor(() => expect(regulatory.bodies.at(-1)).toEqual({
      path: "/api/v1/incidents/2/clocks/cert_in_6h/filings", method: "POST", body: { kind: "filed", reference: "ACK-1234" },
    }));
    const row = await within(panel).findByRole("listitem", { name: "cert_in_6h" });
    await waitFor(() => expect(within(row).getByText("Filed on time")).toBeInTheDocument());
    const history = within(row).getByRole("list", { name: "Filings for cert_in_6h" });
    expect(within(history).getByText(/ref ACK-1234/)).toBeInTheDocument();
  });

  it("needs a new due time before recording an extension, and sends the kind", async () => {
    const { regulatory } = renderAt("/incidents", "venkatesh");
    const drawer = await openIncident("Laptop reported lost");
    const panel = await within(drawer).findByRole("region", { name: "Regulator clocks" });
    fireEvent.click(await within(panel).findByRole("button", { name: "Record extension for dpdp_report_72h" }));
    const dialog = await screen.findByRole("dialog", { name: "Record against clock" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save entry" }));
    expect(await within(dialog).findByText("Choose the new due time")).toBeInTheDocument();
    expect(regulatory.bodies.filter(entry => entry.method === "POST")).toHaveLength(0);
  });

  it("hides facts and every record action from a role that can only read", async () => {
    renderAt("/incidents", "quinn-auditor");
    const drawer = await openIncident("Laptop reported lost");
    const panel = await within(drawer).findByRole("region", { name: "Regulator clocks" });
    expect(await within(panel).findByRole("listitem", { name: "cert_in_6h" })).toBeInTheDocument();
    expect(within(panel).getAllByText("Unverified rule").length).toBeGreaterThan(0);
    expect(within(panel).queryByRole("button", { name: /Save facts/ })).not.toBeInTheDocument();
    expect(within(panel).queryByLabelText("Noticed at")).not.toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: /Record|Mark/ })).not.toBeInTheDocument();
    expect(within(panel).getByText("Personal data")).toBeInTheDocument();
  });
});

describe("clock board", () => {
  it("lists open clocks across incidents with links, badges, and the research-grade note", async () => {
    renderAt("/regulatory-clocks", "venkatesh");
    expect(await screen.findByRole("heading", { name: "Regulator clocks", level: 1 })).toBeInTheDocument();
    const board = await screen.findByRole("table", { name: "Regulator clock board" });
    const links = await within(board).findAllByRole("link", { name: "Open INC-0003" });
    expect(links[0]).toHaveAttribute("href", "/incidents?incident=3");
    const rows = within(board).getAllByRole("row").slice(1);
    // The sample profile is an NBFC and a qualified SEBI entity: CERT-In, RBI, and two SEBI clocks.
    expect(rows).toHaveLength(10);
    for (const row of rows) expect(within(row).getByText("Unverified rule")).toBeInTheDocument();
    expect(within(board).getAllByText("Placeholder")).toHaveLength(6);
    expect(within(board).getAllByText("Overdue")).toHaveLength(4);
    expect(within(board).getAllByText("File now")).toHaveLength(3);
    expect(within(board).queryByText("Filed on time")).not.toBeInTheDocument();
    expect(screen.getByText("Deadlines are research grade and not yet confirmed by counsel.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "All" }));
    await waitFor(() => expect(within(board).getByText("Filed on time")).toBeInTheDocument());
    expect(within(board).getAllByText("Not in force")).toHaveLength(3);
  });

  it("shows the rules with their sources and keeps every one marked unverified", async () => {
    renderAt("/regulatory-clocks", "venkatesh");
    const table = await screen.findByRole("table", { name: "Regulator rules" });
    await within(table).findByText("DPDP Rules 2025, Rule 7(1)");
    expect(within(table).getByText("CERT-In Directions 28 Apr 2022, para (ii)")).toBeInTheDocument();
    expect(within(table).getAllByRole("row").slice(1)).toHaveLength(7);
    expect(within(table).getAllByText("Unverified rule")).toHaveLength(7);
    expect(within(table).getAllByText("Placeholder")).toHaveLength(2);
  });

  it("saves the regulatory profile through the profile endpoint", async () => {
    const { regulatory } = renderAt("/regulatory-clocks", "venkatesh");
    const region = await screen.findByLabelText("Primary data region");
    await waitFor(() => expect(region).toHaveValue("ap-south-1"));
    fireEvent.change(region, { target: { value: "ap-south-2" } });
    fireEvent.change(screen.getByLabelText("SEBI entity type"), { target: { value: "mii" } });
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
    await waitFor(() => expect(regulatory.bodies.at(-1)).toMatchObject({
      path: "/api/v1/regulatory-profile", method: "PUT",
      body: { primary_data_region: "ap-south-2", sebi_entity_type: "mii", rbi_entity_type: "nbfc", cert_in_applicable: true },
    }));
    expect(await screen.findByText("Regulatory profile saved")).toBeInTheDocument();
  });

  it("lets a read-only role see the profile but not change it", async () => {
    renderAt("/regulatory-clocks", "quinn-auditor");
    const region = await screen.findByLabelText("Primary data region");
    await waitFor(() => expect(region).toHaveValue("ap-south-1"));
    expect(region).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save profile" })).not.toBeInTheDocument();
    expect(screen.getByText("Your role can view the profile but not change it.")).toBeInTheDocument();
  });

  it("puts the page in the navigation for roles that can read regulator clocks only", async () => {
    expect(canVisit(toPermissions(rolePermissions.admin), "/regulatory-clocks")).toBe(true);
    expect(canVisit(toPermissions(rolePermissions.auditor), "/regulatory-clocks")).toBe(true);
    expect(canVisit(toPermissions(rolePermissions.employee), "/regulatory-clocks")).toBe(false);
    renderAt("/incidents", "venkatesh");
    const nav = await screen.findByRole("navigation", { name: "Primary navigation" });
    fireEvent.click(await within(nav).findByRole("button", { name: /Risk & vendors/ }));
    expect(await within(nav).findByRole("link", { name: "Regulator clocks" })).toHaveAttribute("href", "/regulatory-clocks");
  });
});
