import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import rolePermissions from "./test/rolePermissions.json";

/**
 * "Open work" on the dashboard sums registers the role may read. A register
 * that is refused, failing, or still loading must never read as zero, and the
 * panel may say "Clear" only when every register it counts has answered.
 */

type Role = keyof typeof rolePermissions;

const dashboardPayload = {
  generated_at: "2026-11-20T09:00:00Z",
  meta: {
    framework: "PCI DSS", version: "4.0.1", version_published: "2024-06-11",
    publisher: "PCI Security Standards Council, LLC", source_url: "https://www.pcisecuritystandards.org/standards/pci-dss/",
    retired_versions: [], future_dated_requirements_effective_on: "2025-03-31", announcements: [],
  },
  metrics: {
    total_controls: 31, automated_capable: 18, monitored_controls: 1, automated_coverage_percent: 58,
    monitor_health_percent: 100, manual_controls: 13, attention_controls: 0,
  },
  state_counts: { pass: 1, fail: 0, check_failed: 0, stale: 0, not_monitored: 17, manual: 13 },
  families: [],
  controls: [],
  alerts: [],
  evidence_count: 9,
  demo_evidence_count: 9,
  recent_runs: [],
  recent_snapshots: [],
  mode: "local",
};

const pciFramework = {
  id: "pci-dss-4::org-1", name: "PCI DSS", version: "4.0.1", description: "", status: "in_scope",
  scope_note: "", owner_user_id: null, owner_name: null, control_total: 128, control_applicable: 128,
  control_ready: 12, control_excluded: 0, readiness_percent: 9, monitored_controls: 1, failing_controls: 0,
  unowned_controls: 0, requirements: [],
};

function json(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
}

/** A workspace with no open work, signed in as `role`; `failing` paths answer 500. */
function workspace(role: Role, failing: string[] = []) {
  return vi.fn((input: string) => {
    const url = String(input);
    if (url.endsWith("/api/v1/session")) {
      return Promise.resolve(json({
        actor: { user_id: "u1", name: "Pat Doe", role, permissions: rolePermissions[role] },
        users: [], authentication: "session", notice: "",
      }));
    }
    if (failing.some((path) => url.startsWith(path))) return Promise.resolve(json({ error: "Unavailable" }, 500));
    if (url === "/api/v1/frameworks") return Promise.resolve(json({ frameworks: [pciFramework] }));
    if (url.startsWith("/api/v1/readiness-history")) return Promise.resolve(json({ framework_id: "pci-dss-4", days: 30, history: [] }));
    if (url.startsWith("/api/v1/vulnerabilities")) return Promise.resolve(json({ findings: [], sla_policy: [] }));
    if (url.startsWith("/api/v1/risks")) return Promise.resolve(json({ risks: [] }));
    if (url.startsWith("/api/v1/audits")) return Promise.resolve(json({ audits: [] }));
    if (url.startsWith("/api/v1/access-requests")) return Promise.resolve(json({ requests: [] }));
    if (url.startsWith("/api/integrations")) return Promise.resolve(json({ providers: [] }));
    if (url.startsWith("/api/dashboard")) return Promise.resolve(json(dashboardPayload));
    return Promise.resolve(json({}, 404));
  });
}

function renderDashboard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/dashboard"]}><App/></MemoryRouter>
    </QueryClientProvider>,
  );
}

const openWorkPanel = () => screen.getByRole("heading", { name: "Open work", level: 2 }).closest("details") as HTMLElement;
const requested = (spy: ReturnType<typeof workspace>) => spy.mock.calls.map((call) => String(call[0]));

afterEach(() => vi.unstubAllGlobals());

describe("dashboard open work", () => {
  it("says Clear only after every register the admin can read has answered", async () => {
    vi.stubGlobal("fetch", workspace("admin"));
    renderDashboard();
    await screen.findByRole("heading", { name: "Dashboard", level: 1 });
    const panel = openWorkPanel();
    expect(await within(panel).findByText("Clear")).toBeInTheDocument();
    expect(within(panel).getByText("Access requests pending")).toBeInTheDocument();
    expect(within(panel).queryByText(/cannot read/)).not.toBeInTheDocument();
  });

  it("shows a failing register as unavailable, never as zero or clear", async () => {
    vi.stubGlobal("fetch", workspace("admin", ["/api/v1/vulnerabilities"]));
    renderDashboard();
    await screen.findByRole("heading", { name: "Dashboard", level: 1 });
    const panel = openWorkPanel();
    expect(await within(panel).findByText("Incomplete")).toBeInTheDocument();
    expect(within(panel).queryByText("Clear")).not.toBeInTheDocument();
    const row = within(panel).getByText("Vulnerabilities past their window").closest("a") as HTMLElement;
    expect(within(row).getByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText(/Some registers could not be read/)).toBeInTheDocument();
  });

  it("does not ask for, show, or count registers an employee cannot read", async () => {
    const fetchMock = workspace("employee");
    vi.stubGlobal("fetch", fetchMock);
    renderDashboard();
    await screen.findByRole("heading", { name: "Dashboard", level: 1 });
    const panel = openWorkPanel();
    expect(await within(panel).findByText("Registers your role cannot read are not shown or counted.")).toBeInTheDocument();
    expect(within(panel).queryByText("Risks awaiting approval")).not.toBeInTheDocument();
    expect(within(panel).queryByText("Vulnerabilities past their window")).not.toBeInTheDocument();
    const urls = requested(fetchMock);
    for (const path of ["/api/v1/vulnerabilities", "/api/v1/risks", "/api/v1/audits", "/api/v1/access-requests"]) {
      expect(urls.some((url) => url.startsWith(path))).toBe(false);
    }
  });

  it("says how many evidence snapshots came from demo runs", async () => {
    vi.stubGlobal("fetch", workspace("admin"));
    renderDashboard();
    expect(await screen.findByText("9 from demo runs, which prove nothing")).toBeInTheDocument();
  });
});
