import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { CALENDAR_KINDS } from "./lib/appApi";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakePeopleApi } from "./test/fakePeople";
import { FakeProgramApi } from "./test/fakeProgram";
import { FakeRiskApi } from "./test/fakeRisk";
import { withSession, writeActingAs } from "./test/fakeSession";

// Only Date is faked, so "today" is fixed while every timer stays real.
const NOW = new Date("2026-09-30T12:00:00Z");
const OCTOBER = "/calendar?month=2026-10";

function jsonResponse(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
}

const event = (id: string, kind: string, title: string, date: string, status: string, href: string, owner: string | null = null) =>
  ({ id, kind, title, date, href, status, owner_name: owner });

const OCTOBER_EVENTS = [
  event("policy_review:acp", "policy_review", "Review Access Control Policy", "2026-10-05", "upcoming", "/policies", "Security Team"),
  event("document_expiry:pen", "document_expiry", "Penetration test report expires", "2026-10-05", "overdue", "/documents", "Priya Raman"),
  event("task:7", "task", "Enable disk encryption", "2026-10-05", "upcoming", "/my-tasks", "Dana Reed"),
  event("milestone:3", "milestone", "Enforce MFA on admin access", "2026-10-05", "due_soon", "/roadmap"),
  event("information_request:9", "information_request", "IR-004 Access review export", "2026-10-05", "upcoming", "/audits"),
  event("vulnerability:2", "vulnerability", "Remediate CVE-2026-1111, OpenSSL", "2026-10-14", "due_soon", "/vulnerabilities"),
  event("vendor_review:acme", "vendor_review", "Review vendor Acme Cloud", "2026-10-20", "upcoming", "/vendors", "Alex Kennedy"),
  event("audit:soc2:end", "audit", "SOC 2 Type II period ends", "2026-10-31", "upcoming", "/audits", "Alex Kennedy"),
];

/** Serves the calendar from `respond`, an empty bell, and nothing else. */
function serveCalendar(respond: (url: string) => Response | Promise<Response>) {
  const fetchMock = withSession((url: string) => {
    if (url.includes("/api/v1/calendar?")) return Promise.resolve(respond(url));
    if (url.endsWith("/api/v1/notifications")) return Promise.resolve(jsonResponse({ items: [], counts: { total: 0, overdue: 0 } }));
    return Promise.reject(new Error(`not mocked in this test: ${url}`));
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

const calendarCalls = (fetchMock: ReturnType<typeof serveCalendar>) =>
  fetchMock.mock.calls.map(([input]) => String(input)).filter(url => url.includes("/api/v1/calendar?"));

function renderApp(route = OCTOBER) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App/></MemoryRouter>
    </QueryClientProvider>,
  );
}

const cell = (day: string) => document.querySelector<HTMLElement>(`[data-day="${day}"]`);

async function openOctober() {
  const grid = await screen.findByRole("grid", { name: "October 2026" });
  await waitFor(() => expect(cell("2026-10-05")).toHaveAttribute("aria-label", expect.stringContaining("5 dates")));
  return grid;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
  writeActingAs(null);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  writeActingAs(null);
});

describe("Calendar", () => {
  it("renders the month as a labelled grid of days with each day's dates", async () => {
    const fetchMock = serveCalendar(() => jsonResponse({ events: OCTOBER_EVENTS, kinds: CALENDAR_KINDS }));
    renderApp();

    expect(await screen.findByRole("heading", { name: "Calendar", level: 1 })).toBeInTheDocument();
    const grid = await openOctober();
    expect(within(grid).getAllByRole("columnheader")).toHaveLength(7);
    // October 2026 starts on a Thursday, so the first row has three blank days.
    const firstRow = within(grid).getAllByRole("row")[1]!;
    expect(within(firstRow).getAllByRole("gridcell").filter(day => day.getAttribute("aria-disabled") === "true")).toHaveLength(3);

    const busy = cell("2026-10-05")!;
    expect(busy).toHaveAttribute("aria-label", expect.stringMatching(/5 dates, 1 overdue$/));
    expect(busy).toHaveClass("has-overdue");
    expect(busy.querySelectorAll(".cal-chip:not(.cal-chip--more)")).toHaveLength(3);
    expect(within(busy).getByText("+2 more")).toBeInTheDocument();
    expect(busy.querySelector(".cal-chip--overdue")).toHaveTextContent("Penetration test report expires");
    expect(cell("2026-10-06")).toHaveAttribute("aria-label", expect.stringMatching(/nothing due$/));

    expect(calendarCalls(fetchMock)).toEqual(["/api/v1/calendar?from=2026-10-01&to=2026-10-31"]);
    expect(screen.getByRole("link", { name: /Download \.ics/ }))
      .toHaveAttribute("href", "/api/v1/calendar.ics?from=2026-10-01&to=2026-10-31");
    expect(screen.getByText(/not a subscription/)).toBeInTheDocument();
  });

  it("moves between months with Previous, Next, and Today", async () => {
    const fetchMock = serveCalendar(() => jsonResponse({ events: [], kinds: CALENDAR_KINDS }));
    renderApp();
    await screen.findByRole("grid", { name: "October 2026" });

    fireEvent.click(screen.getByRole("button", { name: "Next month" }));
    expect(await screen.findByRole("grid", { name: "November 2026" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Previous month" }));
    fireEvent.click(screen.getByRole("button", { name: "Previous month" }));
    expect(await screen.findByRole("grid", { name: "September 2026" })).toBeInTheDocument();
    // September 2026 holds today, so Today has nowhere to go.
    expect(screen.getByRole("button", { name: "Today" })).toBeDisabled();
    expect(cell("2026-09-30")).toHaveAttribute("aria-current", "date");
    expect(cell("2026-09-30")).toHaveAttribute("tabindex", "0");

    fireEvent.click(screen.getByRole("button", { name: "Previous month" }));
    await screen.findByRole("grid", { name: "August 2026" });
    fireEvent.click(screen.getByRole("button", { name: "Today" }));
    expect(await screen.findByRole("grid", { name: "September 2026" })).toBeInTheDocument();

    await waitFor(() => expect(calendarCalls(fetchMock)).toEqual(expect.arrayContaining([
      "/api/v1/calendar?from=2026-11-01&to=2026-11-30",
      "/api/v1/calendar?from=2026-09-01&to=2026-09-30",
      "/api/v1/calendar?from=2026-08-01&to=2026-08-31",
    ])));
    expect(screen.getByRole("link", { name: /Download \.ics/ }))
      .toHaveAttribute("href", "/api/v1/calendar.ics?from=2026-09-01&to=2026-09-30");
  });

  it("moves between days with the keyboard and opens a day's list with Enter", async () => {
    serveCalendar(() => jsonResponse({ events: OCTOBER_EVENTS, kinds: CALENDAR_KINDS }));
    renderApp();
    await openOctober();

    // Today is in September, so the 1st is the one tabbable day.
    const start = cell("2026-10-01")!;
    expect(start).toHaveAttribute("tabindex", "0");
    expect(cell("2026-10-02")).toHaveAttribute("tabindex", "-1");
    start.focus();

    const press = (key: string) => fireEvent.keyDown(document.activeElement!, { key });
    press("ArrowRight");
    expect(document.activeElement).toBe(cell("2026-10-02"));
    press("ArrowDown");
    expect(document.activeElement).toBe(cell("2026-10-09"));
    press("ArrowLeft");
    press("ArrowUp");
    expect(document.activeElement).toBe(cell("2026-10-01"));
    expect(cell("2026-10-01")).toHaveAttribute("aria-selected", "true");

    // Home goes to Monday, which is in September: the month follows the focus.
    press("Home");
    expect(await screen.findByRole("grid", { name: "September 2026" })).toBeInTheDocument();
    await waitFor(() => expect(document.activeElement).toBe(cell("2026-09-28")));
    press("End");
    await screen.findByRole("grid", { name: "October 2026" });
    await waitFor(() => expect(document.activeElement).toBe(cell("2026-10-04")));
    press("PageDown");
    await screen.findByRole("grid", { name: "November 2026" });
    await waitFor(() => expect(document.activeElement).toBe(cell("2026-11-04")));
    press("PageUp");
    await openOctober();
    await waitFor(() => expect(document.activeElement).toBe(cell("2026-10-04")));

    press("ArrowRight");
    expect(document.activeElement).toBe(cell("2026-10-05"));
    press("Enter");
    const dialog = await screen.findByRole("dialog");
    const links = within(dialog).getAllByRole("link");
    expect(links).toHaveLength(5);
    expect(within(dialog).getByRole("link", { name: /Penetration test report expires/ })).toHaveAttribute("href", "/documents");
    expect(within(dialog).getByRole("link", { name: /Penetration test report expires/ }).closest("li")).toHaveClass("cal-event--overdue");
    expect(within(dialog).getByRole("link", { name: /Review Access Control Policy/ })).toHaveTextContent("Policy review, Security Team");

    fireEvent.click(within(dialog).getByRole("link", { name: /Review Access Control Policy/ }));
    expect(await screen.findByRole("heading", { name: "Policies", level: 1 })).toBeInTheDocument();
  });

  it("opens a day's list on click, and says when a day has nothing", async () => {
    serveCalendar(() => jsonResponse({ events: OCTOBER_EVENTS, kinds: CALENDAR_KINDS }));
    renderApp();
    await openOctober();

    fireEvent.click(cell("2026-10-06")!);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Nothing falls due on this day")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Close panel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("filters by kind, and counts every kind the person may read", async () => {
    serveCalendar(() => jsonResponse({ events: OCTOBER_EVENTS, kinds: CALENDAR_KINDS }));
    renderApp();
    await openOctober();

    const filters = screen.getByRole("group", { name: "Show dates of these kinds" });
    const chips = within(filters).getAllByRole("button");
    expect(chips.map(chip => chip.textContent)).toEqual([
      "Policy review1", "Evidence expiry1", "Vendor review1", "Security task1", "Audit period1",
      "Audit request1", "Access grant expiry0", "Remediation window1", "Roadmap milestone1",
      "Open incident0", "Continuity exercise0", "Access review0", "SOC 2 program date0",
    ]);
    const evidence = within(filters).getByRole("button", { name: /Evidence expiry/ });
    expect(evidence).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(evidence);
    expect(evidence).toHaveAttribute("aria-pressed", "false");
    expect(cell("2026-10-05")).toHaveAttribute("aria-label", expect.stringMatching(/4 dates$/));
    expect(cell("2026-10-05")).not.toHaveClass("has-overdue");
    expect(screen.getByText("1 kind hidden")).toBeInTheDocument();

    fireEvent.click(within(filters).getByRole("button", { name: /Security task/ }));
    fireEvent.click(within(filters).getByRole("button", { name: "Show every kind" }));
    expect(cell("2026-10-05")).toHaveAttribute("aria-label", expect.stringMatching(/5 dates, 1 overdue$/));
    expect(within(filters).queryByRole("button", { name: "Show every kind" })).not.toBeInTheDocument();
  });

  it("lists the month by day in the agenda view, with a link to each record", async () => {
    serveCalendar(() => jsonResponse({ events: OCTOBER_EVENTS, kinds: CALENDAR_KINDS }));
    renderApp();
    await openOctober();

    fireEvent.click(screen.getByRole("button", { name: "Agenda" }));
    const agenda = await screen.findByRole("list", { name: "Dates in order" });
    expect(screen.queryByRole("grid")).not.toBeInTheDocument();
    expect(within(agenda).getAllByRole("heading", { level: 3 })).toHaveLength(4);
    const links = within(agenda).getAllByRole("link");
    expect(links.map(link => link.getAttribute("href"))).toEqual(OCTOBER_EVENTS.map(item => item.href));
    expect(within(agenda).getByRole("link", { name: /Remediate CVE-2026-1111/ })).toHaveTextContent("Due soon");
  });

  it("shows an empty month plainly, and still lets the person move through it", async () => {
    serveCalendar(() => jsonResponse({ events: [], kinds: ["policy_review", "task"] }));
    renderApp();

    expect(await screen.findByText("Nothing falls due in October 2026")).toBeInTheDocument();
    expect(screen.getByText("No record you can read has a date in this month.")).toBeInTheDocument();
    expect(screen.getByRole("grid", { name: "October 2026" })).toBeInTheDocument();
    const filters = screen.getByRole("group", { name: "Show dates of these kinds" });
    expect(within(filters).getAllByRole("button").map(chip => chip.textContent)).toEqual(["Policy review0", "Security task0"]);
  });

  it("says so when the role can read no register with dates", async () => {
    serveCalendar(() => jsonResponse({ events: [], kinds: [] }));
    renderApp();
    expect(await screen.findByText("Your role cannot read any register with dates in it.")).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: "Show dates of these kinds" })).not.toBeInTheDocument();
  });

  it("says when the calendar could not be loaded, and retries on request", async () => {
    let calls = 0;
    serveCalendar(() => {
      calls += 1;
      return calls === 1
        ? jsonResponse({ error: "internal_error", message: "The request could not be completed" }, 500)
        : jsonResponse({ events: OCTOBER_EVENTS, kinds: CALENDAR_KINDS });
    });
    renderApp();

    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText("The calendar could not be loaded")).toBeInTheDocument();
    expect(within(alert).getByText("The request could not be completed")).toBeInTheDocument();
    fireEvent.click(within(alert).getByRole("button", { name: "Try again" }));
    await openOctober();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("refuses an event that would link off-site", async () => {
    serveCalendar(() => jsonResponse({
      events: [{ ...OCTOBER_EVENTS[0]!, href: "//evil.example/steal" }], kinds: CALENDAR_KINDS,
    }));
    renderApp();
    expect(await screen.findByText("The calendar could not be loaded")).toBeInTheDocument();
    expect(screen.queryByText("Review Access Control Policy")).not.toBeInTheDocument();
  });
});

describe("Calendar against the in-memory registers", () => {
  function renderWithFakes(route: string) {
    vi.stubGlobal("fetch", vi.fn(combinedFetch([
      new FakePolicyApi([]).handler, new FakeComplianceApi().handler, new FakePeopleApi().handler,
      new FakeRiskApi().handler, new FakeProgramApi().handler,
    ], () => new Response("{}", { status: 500 }))));
    renderApp(route);
  }

  it("places each register's dates, derived from the same records the pages read", async () => {
    renderWithFakes(OCTOBER);
    await screen.findByRole("grid", { name: "October 2026" });
    // The sample milestone falls due five days from "today".
    await waitFor(() => expect(cell("2026-10-05")).toHaveAttribute("aria-label", expect.stringMatching(/: 1 date$/)));
    fireEvent.click(cell("2026-10-05")!);
    const dialog = await screen.findByRole("dialog");
    const link = within(dialog).getByRole("link", { name: /Enforce MFA on administrative access/ });
    expect(link).toHaveAttribute("href", "/roadmap");
    expect(link).toHaveTextContent("Due soon");

    const filters = screen.getByRole("group", { name: "Show dates of these kinds" });
    expect(within(filters).getAllByRole("button")).toHaveLength(CALENDAR_KINDS.length);
  });

  it("offers an employee only the registers an employee may read", async () => {
    writeActingAs("ben-aldridge");
    renderWithFakes(OCTOBER);
    const filters = await screen.findByRole("group", { name: "Show dates of these kinds" });
    expect(within(filters).getAllByRole("button").map(chip => chip.textContent?.replace(/\d+$/, "")))
      .toEqual(["Policy review", "Security task"]);
    expect(cell("2026-10-05")).toHaveAttribute("aria-label", expect.stringMatching(/nothing due$/));
  });
});
