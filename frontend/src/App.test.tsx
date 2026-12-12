import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FAKE_SESSION_RESPONSE, withSession } from "./test/fakeSession";
import rolePermissions from "./test/rolePermissions.json";

const dashboardPayload = {
  generated_at: "2026-08-20T09:00:00Z",
  meta: {
    framework: "PCI DSS",
    version: "4.0.1",
    version_published: "2024-06-11",
    publisher: "PCI Security Standards Council, LLC",
    source_url: "https://www.pcisecuritystandards.org/standards/pci-dss/",
    retired_versions: [{ version: "4.0", retired_on: "2024-12-31" }],
    future_dated_requirements_effective_on: "2025-03-31",
    announcements: [{
      date: "2024-12-31",
      title: "PCI DSS v4.0 retired",
      detail: "v4.0.1 is the only active version.",
      url: "https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1",
    }],
  },
  metrics: {
    total_controls: 31,
    automated_capable: 18,
    monitored_controls: 1,
    automated_coverage_percent: 58,
    monitor_health_percent: 100,
    manual_controls: 13,
    attention_controls: 0,
  },
  state_counts: {
    pass: 1,
    fail: 0,
    check_failed: 0,
    stale: 0,
    not_monitored: 17,
    manual: 13,
  },
  families: [],
  controls: [{
    control_id: "8.4.2",
    summary: "Multi-factor authentication is implemented for all access into the cardholder data environment",
    status: "automatable",
    check_module: "entra_mfa_coverage",
    notes: "Treats all active member accounts as in scope until a scope definition exists.",
    state: "not_monitored",
    latest: null,
    future_dated: true,
    new_in_v4: true,
  }],
  alerts: [],
  evidence_count: 9,
  recent_runs: [],
  recent_snapshots: [],
  mode: "demo",
};

const demoCheckRunPayload = {
  outcome: {
    run: {
      id: 42,
      run_key: "demo-2026-08-20",
      started_at: "2026-08-20T09:01:00Z",
    },
    results: [
      {
        control_id: "PCI-8.4.2",
        check_module: "entra_mfa_coverage",
        status: "pass",
        checked_at: "2026-08-20T09:01:02Z",
        error: null,
        summary: "All privileged accounts have MFA coverage.",
      },
    ],
    has_errors: false,
  },
  dashboard: dashboardPayload,
};

const pciFramework = {
  id: "pci-dss-4::org-1", name: "PCI DSS", version: "4.0.1", description: "", status: "in_scope" as const,
  scope_note: "", owner_user_id: null, owner_name: null, control_total: 128, control_applicable: 128,
  control_ready: 12, control_excluded: 0, readiness_percent: 9, monitored_controls: 1, failing_controls: 0,
  unowned_controls: 0, requirements: [],
};

// Recorded days, with the gaps a real history has: nothing between Sep 02 and Sep 20.
const historyPayload = {
  framework_id: "pci-dss-4",
  days: 30,
  history: [
    { date: "2026-09-01", percent: 5, passing: 6, total: 128, trigger: "scheduled" },
    { date: "2026-09-02", percent: 6, passing: 8, total: 128, trigger: "demo_check_run" },
    { date: "2026-09-20", percent: 8, passing: 10, total: 128, trigger: "check_run" },
    { date: "2026-09-30", percent: 9, passing: 12, total: 128, trigger: "scheduled" },
  ],
};

function dashboardFetch(history: unknown = historyPayload) {
  return withSession((input: string) => {
    if (input === "/api/v1/frameworks") return Promise.resolve(jsonResponse({ frameworks: [pciFramework] }));
    if (input.startsWith("/api/v1/readiness-history")) return Promise.resolve(jsonResponse(history));
    return Promise.resolve(jsonResponse(dashboardPayload));
  });
}

function jsonResponse(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** A framework as the API shapes it, varying only the counts a page chooses by. */
function frameworkRow(id: string, name: string, total: number, applicable: number) {
  return {
    ...pciFramework, id, name, control_total: total, control_applicable: applicable, control_ready: 0,
    control_excluded: total - applicable, readiness_percent: 0, monitored_controls: 0,
  };
}

/** A workspace whose frameworks are exactly `frameworks`, answering the dashboard and Controls pages. */
function workspaceFetch(frameworks: unknown[]) {
  return withSession((input: string) => {
    if (input === "/api/v1/frameworks") return Promise.resolve(jsonResponse({ frameworks }));
    if (input.startsWith("/api/v1/controls")) return Promise.resolve(jsonResponse({ controls: [] }));
    if (input.startsWith("/api/v1/readiness-history")) {
      return Promise.resolve(jsonResponse({ framework_id: "none", days: 30, history: [] }));
    }
    if (input.startsWith("/api/dashboard")) return Promise.resolve(jsonResponse(dashboardPayload));
    return Promise.resolve(jsonResponse({ documents: [], policies: [] }));
  });
}

type FetchSpy = { mock: { calls: unknown[][] } };
const requestedUrls = (spy: FetchSpy) => spy.mock.calls.map(call => String(call[0]));
/** The `framework_id` of every request made to the controls API, decoded. */
const requestedControlFrameworks = (spy: FetchSpy) => requestedUrls(spy)
  .filter(url => url.startsWith("/api/v1/controls"))
  .map(url => new URL(url, "http://localhost").searchParams.get("framework_id"));


function renderApp(route: string) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("console entry points", () => {
  function signedOutFetch() {
    return vi.fn((input: string) => Promise.resolve(
      String(input).endsWith("/api/v1/session")
        ? jsonResponse({ error: "Not signed in" }, 401)
        : jsonResponse({ providers: [] }),
    ));
  }

  it("signed out visitor at / can explore the console and sign in", async () => {
    vi.stubGlobal("fetch", signedOutFetch());
    renderApp("/");
    expect(await screen.findByRole("heading", { name: "Verify once. Prove every control.", level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: /compliance evidence/i })).not.toBeInTheDocument();
  });

  it("signed in user at / lands on dashboard", async () => {
    vi.stubGlobal("fetch", dashboardFetch());
    renderApp("/");
    expect(await screen.findByRole("heading", { name: "Dashboard", level: 1 })).toBeInTheDocument();
  });

  it("/welcome opens the walkthrough for a signed out visitor", async () => {
    vi.stubGlobal("fetch", signedOutFetch());
    renderApp("/welcome");
    expect(await screen.findByRole("heading", { name: "Verify once. Prove every control.", level: 1 })).toBeInTheDocument();
  });

  it("/welcome opens the walkthrough for a signed in user", async () => {
    vi.stubGlobal("fetch", dashboardFetch());
    renderApp("/welcome");
    expect(await screen.findByRole("heading", { name: "Verify once. Prove every control.", level: 1 })).toBeInTheDocument();
  });

  it("/login, the public site's Sign in target, shows sign in when signed out", async () => {
    vi.stubGlobal("fetch", signedOutFetch());
    renderApp("/login");
    expect(await screen.findByRole("heading", { name: "Sign in to Vestra", level: 1 })).toBeInTheDocument();
  });

  it("/login goes straight to the dashboard when already signed in", async () => {
    vi.stubGlobal("fetch", dashboardFetch());
    renderApp("/login");
    expect(await screen.findByRole("heading", { name: "Dashboard", level: 1 })).toBeInTheDocument();
  });
});

describe("Vestra application", () => {
  it("redirects to the dashboard and renders live program data inside the shell", async () => {
    const fetchMock = withSession(() => Promise.resolve(jsonResponse(dashboardPayload)));
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/");

    expect(await screen.findByRole("heading", { name: "Dashboard", level: 1 })).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Primary navigation" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Vestra home" })).toBeInTheDocument();
    // The topbar says where you are, not an invented sync status.
    expect(screen.getByRole("navigation", { name: "Breadcrumb" })).toHaveTextContent("Dashboard");
    expect(screen.getByRole("link", { name: "Tests" })).toHaveAttribute("href", "/tests");

    // Every headline number is read out of the payload, never hardcoded.
    await waitFor(() => expect(screen.getByText(/1 monitored control · 9 evidence snapshots/)).toBeInTheDocument());
    expect(screen.getByText("1 of 31 controls")).toBeInTheDocument();
    expect(screen.getByText("100% of 1 passing")).toBeInTheDocument();
    // No mapped framework comes back from the (here, unshaped) frameworks
    // fetch, so no framework is named: the API's own default answers, and the
    // page never invents a "pci-dss-4".
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      "/api/dashboard",
      expect.objectContaining({ method: "GET", cache: "no-store" }),
    ));
    expect(fetchMock.mock.calls.map(call => String(call[0]))).not.toContain("/api/dashboard?framework=pci-dss-4");
  });

  it("says no framework has controls mapped, instead of naming a framework, in a fresh workspace", async () => {
    const emptyIso = { ...pciFramework, id: "iso-27001::org-1", name: "ISO 27001", control_total: 0,
      control_applicable: 0, control_ready: 0, readiness_percent: 0, monitored_controls: 0 };
    const fetchMock = withSession((input: string) => {
      if (input === "/api/v1/frameworks") return Promise.resolve(jsonResponse({ frameworks: [emptyIso] }));
      return Promise.resolve(jsonResponse(dashboardPayload));
    });
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/dashboard");

    expect(await screen.findByRole("heading", { name: "No framework has controls mapped yet" })).toBeInTheDocument();
    expect(screen.getByText(/none has an applicable control/)).toBeInTheDocument();
    expect(fetchMock.mock.calls.map(call => String(call[0])).some(url => url.includes("readiness-history"))).toBe(false);
    expect(fetchMock.mock.calls.map(call => String(call[0])).some(url => url.includes("pci-dss-4"))).toBe(false);
  });

  it("shows an empty state, not an error, when a framework has no readiness history yet", async () => {
    vi.stubGlobal("fetch", dashboardFetch({ framework_id: "pci-dss-4", days: 30, history: [] }));

    renderApp("/dashboard");

    expect(await screen.findByText("History starts with the first check run.")).toBeInTheDocument();
    expect(screen.queryByText("Readiness history could not be loaded.")).not.toBeInTheDocument();
  });

  // Controls starts on the first framework that has controls (see
  // `useFrameworkSelection`), never on a hardcoded "pci-dss-4": row ids are
  // namespaced per org, so a bare catalog id names nothing in a workspace.
  it("opens Controls on a framework the workspace has, never a hardcoded PCI id", async () => {
    // No PCI DSS here: a placeholder with no controls, then SOC 2.
    const fetchMock = workspaceFetch([
      frameworkRow("iso-27001::org-1", "ISO 27001", 0, 0),
      frameworkRow("soc2::org-1", "SOC 2", 200, 200),
    ]);
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/controls");

    await waitFor(() => expect(requestedControlFrameworks(fetchMock)).toContain("soc2::org-1"));
    // Every controls request names a row this workspace owns, so no bare "pci-dss-4" is ever sent.
    expect(new Set(requestedControlFrameworks(fetchMock))).toEqual(new Set(["soc2::org-1"]));
    expect(requestedUrls(fetchMock).some(url => url.includes("pci-dss-4"))).toBe(false);
  });

  it("asks the controls API for nothing while the workspace has no framework", async () => {
    const fetchMock = workspaceFetch([]);
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/controls");

    expect(await screen.findByText("No framework is loaded in this workspace yet.")).toBeInTheDocument();
    expect(requestedControlFrameworks(fetchMock)).toEqual([]);
  });

  // A framework whose controls are all excluded (control_total above 0,
  // control_applicable 0) has a control library but no readiness: Controls
  // still opens on it, so its controls can be reviewed and re-included, and the
  // dashboard never headlines it, so it cannot read 0% of 0.
  describe("a framework whose controls are all excluded", () => {
    const frameworks = () => [
      frameworkRow("pci-dss-4::org-1", "PCI DSS", 128, 0),
      frameworkRow("soc2::org-1", "SOC 2", 61, 20),
    ];

    it("is still where the Controls page starts", async () => {
      const fetchMock = workspaceFetch(frameworks());
      vi.stubGlobal("fetch", fetchMock);

      renderApp("/controls");

      await waitFor(() => expect(requestedControlFrameworks(fetchMock)).toContain("pci-dss-4::org-1"));
      expect(requestedControlFrameworks(fetchMock)).not.toContain("pci-dss-4");
    });

    it("is never the dashboard headline, and the mapped count agrees", async () => {
      const fetchMock = workspaceFetch(frameworks());
      vi.stubGlobal("fetch", fetchMock);

      renderApp("/dashboard");

      const summary = await screen.findByRole("region", { name: "Program summary" });
      expect(await within(summary).findByText("SOC 2 readiness")).toBeInTheDocument();
      expect(within(summary).queryByText("PCI DSS readiness")).not.toBeInTheDocument();
      await waitFor(() => expect(requestedUrls(fetchMock)).toContain("/api/dashboard?framework=soc2"));
      expect(requestedUrls(fetchMock).some(url => url.includes("framework=pci-dss-4"))).toBe(false);
      // "Frameworks mapped" counts the same rule as the headline: one of the two.
      expect(within(summary).getByText("Of 2 loaded in this workspace")).toBeInTheDocument();
      expect(screen.getByText("2 frameworks, 1 with controls mapped")).toBeInTheDocument();
    });

    it("leaves the dashboard empty, with no readiness asked for, when it is the only framework", async () => {
      const fetchMock = workspaceFetch([frameworkRow("pci-dss-4::org-1", "PCI DSS", 128, 0)]);
      vi.stubGlobal("fetch", fetchMock);

      renderApp("/dashboard");

      expect(await screen.findByRole("heading", { name: "No framework has controls mapped yet" })).toBeInTheDocument();
      expect(screen.getByText(/none has an applicable control/)).toBeInTheDocument();
      expect(requestedUrls(fetchMock).some(url => url.includes("readiness-history"))).toBe(false);
      expect(requestedUrls(fetchMock).some(url => url.includes("framework=pci-dss-4"))).toBe(false);
    });
  });

  it("fetches the automated-monitoring dashboard for whichever framework leads by applicable controls", async () => {
    const frameworksPayload = {
      frameworks: [
        {
          id: "pci-dss-4::org-1", name: "PCI DSS", version: "4.0.1", description: "", status: "in_scope" as const,
          scope_note: "", owner_user_id: null, owner_name: null, control_total: 128, control_applicable: 128,
          control_ready: 6, control_excluded: 0, readiness_percent: 5, monitored_controls: 1, failing_controls: 0,
          unowned_controls: 0, requirements: [],
        },
        {
          id: "soc2::org-1", name: "SOC 2", version: "2017", description: "", status: "in_scope" as const,
          scope_note: "", owner_user_id: null, owner_name: null, control_total: 37, control_applicable: 200,
          control_ready: 6, control_excluded: 0, readiness_percent: 16, monitored_controls: 0, failing_controls: 0,
          unowned_controls: 0, requirements: [],
        },
      ],
    };
    const fetchMock = withSession((input: string) => {
      if (input === "/api/v1/frameworks") return Promise.resolve(jsonResponse(frameworksPayload));
      return Promise.resolve(jsonResponse(dashboardPayload));
    });
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/");

    // SOC 2's control_applicable (200) beats PCI's (128), so it leads.
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      "/api/dashboard?framework=soc2",
      expect.objectContaining({ method: "GET", cache: "no-store" }),
    ));
  });

  it("groups the dashboard into panels that collapse without losing their figure", async () => {
    vi.stubGlobal("fetch", dashboardFetch());

    renderApp("/dashboard");
    await screen.findByRole("heading", { name: "Dashboard", level: 1 });

    // The heavy group is folded away by default; the light ones are open.
    const automation = screen.getByRole("heading", { name: "Automation and evidence" }).closest("details") as HTMLDetailsElement;
    const openWork = screen.getByRole("heading", { name: "Open work" }).closest("details") as HTMLDetailsElement;
    expect(automation.open).toBe(false);
    expect(openWork.open).toBe(true);

    // A collapsed panel still states what it holds, read from the payload.
    expect(await within(automation).findByText(/1 monitored control, 9 snapshots/)).toBeInTheDocument();

    // Native details: the summary toggles it, no handler of ours involved.
    fireEvent.click(within(automation).getByRole("heading", { name: "Automation and evidence" }));
    await waitFor(() => expect(automation.open).toBe(true));
    expect(within(automation).getByRole("heading", { name: "Integration health" })).toBeInTheDocument();

    // The trend sits outside the folded group, and it is recorded history, not a sample.
    const trend = screen.getByRole("heading", { name: "Continuous readiness" }).closest(".card") as HTMLElement;
    expect(automation.contains(trend)).toBe(false);
    await within(trend).findByRole("group", { name: /Use the arrow keys/ });
    expect(within(trend).queryByText("Sample data")).not.toBeInTheDocument();
    expect(within(trend).queryByText(/Sample series/)).not.toBeInTheDocument();
  });

  it("charts recorded readiness history without a hover and derives its own change badge", async () => {
    const fetchMock = dashboardFetch();
    vi.stubGlobal("fetch", fetchMock);

    const { container } = renderApp("/dashboard");
    await screen.findByRole("heading", { name: "Dashboard", level: 1 });

    // Read from the history route for the lead framework, never from a sample.
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/readiness-history?framework=pci-dss-4&days=30", expect.objectContaining({ method: "GET" }),
    ));

    // Every recorded day is reachable without pointing at the chart.
    const table = await screen.findByRole("table", { name: "PCI DSS readiness over the last 30 days" });
    expect(within(table).getAllByRole("row")).toHaveLength(5);
    expect(within(table).getByRole("cell", { name: "9%" })).toBeInTheDocument();

    // The figure is the last recorded day, and the badge is computed from the
    // series in percentage points: 5 to 9 is 4 points.
    const trend = screen.getByRole("heading", { name: "Continuous readiness" }).closest(".card") as HTMLElement;
    expect(within(trend).getByText("ready on Sep 30, 12 of 128 applicable controls")).toBeInTheDocument();
    expect(within(trend).getByText("+4 points since Sep 01")).toBeInTheDocument();
    // One day was recorded after a demo run, and the card says so.
    expect(within(trend).getByText("Includes demo runs")).toBeInTheDocument();

    // The axis is time: a gap between recordings stays a gap, and only the two
    // ends are labelled.
    expect(Array.from(container.querySelectorAll(".trend__axis span"), node => node.textContent)).toEqual(["Sep 01", "Sep 30"]);

    // Keyboard reaches the same readout the pointer does.
    const plot = screen.getByRole("group", { name: /Use the arrow keys/ });
    fireEvent.keyDown(plot, { key: "ArrowRight" });
    // Scoped to the plot: the toast stack is also a live status region.
    const readout = within(plot).getByRole("status");
    expect(readout).toHaveTextContent("6%");
    expect(readout).toHaveTextContent("Sep 02");
    // Sep 02 is one day into a 29 day span, so it sits near the left edge.
    const marker = container.querySelector(".trend__marker") as HTMLElement;
    expect(parseFloat(marker.style.left)).toBeCloseTo((1 / 29) * 100, 3);
  });

  it("shows an honest empty state instead of a chart until two days are recorded", async () => {
    vi.stubGlobal("fetch", dashboardFetch({
      framework_id: "pci-dss-4", days: 30,
      history: [{ date: "2026-09-30", percent: 9, passing: 12, total: 128, trigger: "check_run" }],
    }));

    renderApp("/dashboard");
    const trend = (await screen.findByRole("heading", { name: "Continuous readiness" })).closest(".card") as HTMLElement;

    expect(await within(trend).findByText("History starts with the first check run.")).toBeInTheDocument();
    expect(within(trend).getByText("snapshot-readiness")).toBeInTheDocument();
    expect(within(trend).getByText("One day recorded so far: 9% on Sep 30. A trend needs at least two.")).toBeInTheDocument();
    expect(within(trend).queryByRole("group", { name: /Use the arrow keys/ })).not.toBeInTheDocument();
    expect(within(trend).queryByRole("table")).not.toBeInTheDocument();
    expect(within(trend).queryByText("Includes demo runs")).not.toBeInTheDocument();
  });

  it("says no vendor check has run when there are no runs, or only demo runs", async () => {
    vi.stubGlobal("fetch", dashboardFetch());
    const first = renderApp("/dashboard");
    expect(await screen.findByRole("heading", { name: "No vendor check has run yet" })).toBeInTheDocument();
    expect(screen.getByText(/nothing here is evidence/)).toBeInTheDocument();
    first.unmount();

    const demoRun = {
      id: 1, run_key: "run-1", trigger: "demo", started_at: "2026-09-30T10:00:00Z", finished_at: "2026-09-30T10:00:05Z",
      status: "completed", checks_attempted: 1, checks_completed: 1, evidence_written: 1, errors: 0, has_errors: false, results: [],
    };
    vi.stubGlobal("fetch", withSession((input: string) => {
      if (input === "/api/v1/frameworks") return Promise.resolve(jsonResponse({ frameworks: [pciFramework] }));
      if (input.startsWith("/api/v1/readiness-history")) return Promise.resolve(jsonResponse(historyPayload));
      return Promise.resolve(jsonResponse({ ...dashboardPayload, recent_runs: [demoRun] }));
    }));
    renderApp("/dashboard");
    expect(await screen.findByText(/recent runs are demo runs/)).toBeInTheDocument();
  });

  it("says nothing is recorded yet when history is empty", async () => {
    vi.stubGlobal("fetch", dashboardFetch({ framework_id: "pci-dss-4", days: 30, history: [] }));

    renderApp("/dashboard");
    const trend = (await screen.findByRole("heading", { name: "Continuous readiness" })).closest(".card") as HTMLElement;

    expect(await within(trend).findByText("History starts with the first check run.")).toBeInTheDocument();
    expect(within(trend).queryByText(/One day recorded so far/)).not.toBeInTheDocument();
    expect(within(trend).queryByRole("group", { name: /Use the arrow keys/ })).not.toBeInTheDocument();
  });

  it("does not ask for readiness history when the role cannot read frameworks", async () => {
    const employee = {
      ...FAKE_SESSION_RESPONSE,
      actor: { ...FAKE_SESSION_RESPONSE.actor, role: "employee", permissions: rolePermissions.employee },
    };
    const fetchMock = vi.fn((input: string) => {
      if (String(input).endsWith("/api/v1/session")) return Promise.resolve(jsonResponse(employee));
      if (input === "/api/v1/frameworks") return Promise.resolve(jsonResponse({ error: "forbidden", message: "No" }, 403));
      return Promise.resolve(jsonResponse(dashboardPayload));
    });
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/dashboard");
    const trend = (await screen.findByRole("heading", { name: "Continuous readiness" })).closest(".card") as HTMLElement;

    expect(await within(trend).findByText(/Your role cannot read framework readiness/)).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes("readiness-history"))).toBe(false);
  });

  it("opens the command menu and navigates to a filtered route", async () => {
    vi.stubGlobal("fetch", withSession(() => Promise.reject(new Error("offline"))));
    renderApp("/overview");

    // The shell mounts only after the session gate resolves, so wait for it
    // before dispatching a key event the shell's own listener must catch.
    await screen.findByRole("navigation", { name: "Primary navigation" });
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = await screen.findByRole("dialog", { name: "Navigate Vestra" });
    const search = within(dialog).getByPlaceholderText("Search pages and actions…");
    fireEvent.change(search, { target: { value: "vendors" } });
    fireEvent.click(within(dialog).getByRole("button", { name: /Vendors/ }));

    expect(await screen.findByRole("heading", { name: "Vendors" })).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Navigate Vestra" })).not.toBeInTheDocument());
  });

  it("answers a knowledge base search from real records, not from generated text", async () => {
    vi.stubGlobal("fetch", withSession((input: string) =>
      input === "/api/dashboard"
        ? Promise.resolve(jsonResponse(dashboardPayload))
        : Promise.resolve(jsonResponse({ error: "Not found" }, 404))));
    renderApp("/knowledge");

    expect(await screen.findByRole("heading", { name: "Knowledge base" })).toBeInTheDocument();

    // The catalog's own declaration of the standard is what the page reports.
    expect(await screen.findByText(/PCI DSS 4\.0\.1 is the version Vestra models/)).toBeInTheDocument();
    expect(screen.getByText(/PCI DSS v4\.0 retired/)).toBeInTheDocument();

    const search = screen.getByPlaceholderText("Ask a question or search for anything");
    fireEvent.change(search, { target: { value: "multi-factor" } });

    expect(await screen.findByText(/8\.4\.2 Multi-factor authentication/)).toBeInTheDocument();
    expect(screen.queryByText(/PCI DSS v4\.0 retired/)).not.toBeInTheDocument();

    fireEvent.change(search, { target: { value: "zzzz no such thing" } });
    expect(await screen.findByText("Nothing here answers that yet")).toBeInTheDocument();
  });

  it("describes the demo surfaces truthfully while they are on", async () => {
    vi.stubGlobal("fetch", withSession(() => Promise.resolve(jsonResponse({ error: "Not found" }, 404))));
    renderApp("/knowledge");

    await screen.findByRole("heading", { name: "Knowledge base" });
    fireEvent.change(screen.getByPlaceholderText("Ask a question or search for anything"), { target: { value: "demonstration data" } });

    const article = (await screen.findByText("Which parts of this workspace are demonstration data")).closest("a") as HTMLElement;
    expect(article).toHaveTextContent(/stored records behind the API, not browser state/);
    expect(article).not.toHaveTextContent(/No registered check has ever recorded a live run/);
    expect(article).not.toHaveTextContent(/local prototypes/);
  });

  it("links the knowledge base coverage entry to the Tests page while demo surfaces are on", async () => {
    vi.stubGlobal("fetch", withSession((input: string) =>
      input === "/api/dashboard"
        ? Promise.resolve(jsonResponse(dashboardPayload))
        : Promise.resolve(jsonResponse({ error: "Not found" }, 404))));
    renderApp("/knowledge");

    expect((await screen.findByText("Automated monitoring coverage")).closest("a")).toHaveAttribute("href", "/tests");
  });

  it("shows live Tests API status and sends a schema-valid backend demo run", async () => {
    const fetchMock = withSession((input: string, init?: RequestInit) => {
      if (input === "/api/dashboard") return Promise.resolve(jsonResponse(dashboardPayload));
      if (input === "/api/checks/run" && init?.method === "POST") {
        return Promise.resolve(jsonResponse(demoCheckRunPayload));
      }
      return Promise.resolve(jsonResponse({ error: "Not found" }, 404));
    });
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/tests");

    expect(await screen.findByText("Vestra monitoring API connected")).toBeInTheDocument();
    expect(screen.getByText(/1 monitored control with 9 recorded evidence snapshots/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Run all" }));

    expect(await screen.findByText(/Backend demo run completed 1 registered check/)).toBeInTheDocument();
    const postCall = fetchMock.mock.calls.find(
      ([input, init]) => input === "/api/checks/run" && init?.method === "POST",
    );
    expect(postCall).toBeDefined();
    expect(postCall?.[1]).toMatchObject({
      method: "POST",
      body: JSON.stringify({ mode: "demo" }),
    });
  });

  // Integration directory state and saved integrations are covered in Program.test.tsx.

  // Frameworks, Controls, Documents, and Audits are covered against the API in
  // Compliance.test.tsx. The policy lifecycle is covered in Policies.test.tsx.
});
