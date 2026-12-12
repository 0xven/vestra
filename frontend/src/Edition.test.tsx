import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { withSession } from "./test/fakeSession";

// A production build: no demo surfaces. Every other test file runs with them on
// (the default outside `vite build`), so this file is the other half of the switch.
vi.mock("./lib/edition", () => ({ demoSurfaces: false, loadTestsPage: null }));

const recordedRun = {
  id: 7,
  run_key: "demo-2026-08-20",
  trigger: "demo",
  started_at: "2026-08-20T09:01:00Z",
  finished_at: "2026-08-20T09:01:03Z",
  status: "completed",
  checks_attempted: 1,
  checks_completed: 1,
};

const recordedSnapshot = {
  id: 11,
  run_id: 7,
  control_id: "PCI-8.4.2",
  check_module: "entra_mfa_coverage",
  status: "pass",
  checked_at: "2026-08-20T09:01:02Z",
  evidence_sha256: "9f2c4a1b7e5d03886655fbb1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4",
  error: null,
  summary: "All privileged accounts have MFA coverage.",
  expected_interval_hours: 24,
  stale_after_hours: 48,
  created_at: "2026-08-20T09:01:03Z",
};

function dashboard(recorded: boolean) {
  return {
    generated_at: "2026-08-20T09:00:00Z",
    metrics: {
      total_controls: 25, automated_capable: 14, monitored_controls: 1, automated_coverage_percent: 56,
      monitor_health_percent: 100, manual_controls: 11, attention_controls: 0,
    },
    state_counts: { pass: 1, fail: 0, check_failed: 0, stale: 0, not_monitored: 13, manual: 11 },
    families: [],
    controls: [],
    alerts: [],
    evidence_count: recorded ? 4 : 0,
    recent_runs: recorded ? [recordedRun] : [],
    recent_snapshots: recorded ? [recordedSnapshot] : [],
    mode: "demo",
  };
}

const integrationsPayload = {
  providers: [{
    id: "github", name: "GitHub", vendor: "GitHub, Inc.",
    docs_url: "https://docs.github.com/en/rest/branches/branch-protection",
    auth: "bearer_token", api_root: "https://api.github.com",
    required_scopes: ["administration:read"], capabilities: ["branch protection state"],
    required_config: ["organization"], check_modules: ["github_branch_protection"],
    registered_check_modules: ["github_branch_protection"], configured: true, state: "verified",
  }],
  registered_check_modules: ["github_branch_protection"],
  generated_at: "2026-08-20T09:00:00Z",
};

function jsonResponse(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
}

/** Serves the given API paths; everything else is unreachable, as in the other page tests. */
function stubApi(routes: Record<string, unknown> = {}) {
  const fetchMock = withSession((url: string) => url in routes
    ? Promise.resolve(jsonResponse(routes[url]))
    : Promise.reject(new Error("offline")));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function Where() {
  return <output data-testid="where">{useLocation().pathname}</output>;
}

function renderApp(route: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}>
        <App />
        <Where />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  stubApi();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("A build without demo surfaces", () => {
  it("lists no Tests destination in the navigation or the command menu", async () => {
    renderApp("/overview");

    const navigation = await screen.findByRole("navigation", { name: "Primary navigation" });
    expect(within(navigation).queryByRole("link", { name: "Tests" })).not.toBeInTheDocument();
    expect(within(navigation).getByRole("link", { name: "Monitoring" })).toHaveAttribute("href", "/monitoring");

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = await screen.findByRole("dialog", { name: "Navigate Vestra" });
    expect(within(dialog).getByRole("button", { name: /Monitoring/ })).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: /^Tests/ })).not.toBeInTheDocument();
  });

  it.each(["/tests", "/tests/mfa", "/tests/custom-3"])("sends %s to Monitoring without running anything", async (route) => {
    const fetchMock = stubApi({ "/api/dashboard": dashboard(true) });
    renderApp(route);

    expect(await screen.findByRole("heading", { name: "Monitoring", level: 1 })).toBeInTheDocument();
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/monitoring$/);
    expect(screen.queryByRole("heading", { name: "Tests", level: 1 })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run all" })).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([url]) => String(url) === "/api/checks/run")).toBe(false);
  });

  it("shows only what the evidence database recorded on Monitoring", async () => {
    stubApi({ "/api/dashboard": dashboard(true) });
    renderApp("/monitoring");

    expect(await screen.findByRole("heading", { name: "Monitoring", level: 1 })).toBeInTheDocument();
    // A run the server really recorded stays visible, labeled with its own trigger.
    expect(await screen.findByText("Run demo-2026-08-20")).toBeInTheDocument();
    expect(screen.getByText(/demo trigger · 1 of 1 checks completed/)).toBeInTheDocument();
    expect(screen.getByText("PCI-8.4.2 · entra_mfa_coverage")).toBeInTheDocument();
    expect(screen.getByText("Monitoring API connected")).toBeInTheDocument();

    // The local demo stream is gone: its section, its tile, its filters, its copy, its data.
    expect(screen.queryByText("Local demo stream")).not.toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Product event stream" })).not.toBeInTheDocument();
    expect(screen.queryByText("Demo stream events")).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText("Search the event stream")).not.toBeInTheDocument();
    expect(screen.queryByText("Resource scope changed")).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/event stream/i);
    expect(screen.getByRole("heading", { name: /Recorded backend activity/ })).toBeInTheDocument();
  });

  it("says nothing about a demo stream when the monitoring API is offline", async () => {
    renderApp("/monitoring");

    expect(await screen.findByText("Monitoring API offline")).toBeInTheDocument();
    expect(screen.getByText("The monitoring API did not respond.")).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Product event stream" })).not.toBeInTheDocument();
    expect(screen.queryByText("Integration error")).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/demo stream/i);
  });

  it("does not tell an empty Monitoring page to run a demo check", async () => {
    stubApi({ "/api/dashboard": dashboard(false) });
    renderApp("/monitoring");

    const empty = (await screen.findByText("No runs recorded yet")).closest(".empty-state") as HTMLElement;
    expect(within(empty).getByText(/each time a registered check executes/)).toBeInTheDocument();
    expect(empty).not.toHaveTextContent(/demo/i);
    expect(screen.queryByRole("link", { name: "Open tests" })).not.toBeInTheDocument();
  });

  it("points a registered check at its recorded runs, not at Tests", async () => {
    stubApi({ "/api/integrations": integrationsPayload });
    renderApp("/integrations/github");

    expect(await screen.findByText("github_branch_protection")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Open tests/ })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /View recorded runs/ })).toHaveAttribute("href", "/monitoring");
  });

  it("leaves the demonstration data article out of the knowledge base", async () => {
    stubApi({ "/api/dashboard": dashboard(true) });
    renderApp("/knowledge");

    expect(await screen.findByText("How evidence is stored and why it cannot be edited")).toBeInTheDocument();
    expect(screen.queryByText("Which parts of this workspace are demonstration data")).not.toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/No registered check has ever recorded a live run/);
    expect(document.body).not.toHaveTextContent(/local prototypes and do not persist/);
  });

  it("describes where connector credentials live as they are stored", async () => {
    stubApi({ "/api/dashboard": dashboard(true) });
    renderApp("/knowledge");

    expect(await screen.findByText("Where connector credentials live")).toBeInTheDocument();
    expect(screen.getByText(/they are stored per organization/)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/resolves its secret from an environment variable/);
    expect(document.body).not.toHaveTextContent(/Nothing runs on a schedule/);
  });

  it("sends the knowledge base coverage entry to Monitoring", async () => {
    stubApi({ "/api/dashboard": dashboard(true) });
    renderApp("/knowledge");

    const entry = (await screen.findByText("Automated monitoring coverage")).closest("a");
    expect(entry).toHaveAttribute("href", "/monitoring");
    expect(document.querySelector('a[href="/tests"]')).toBeNull();
  });
});
