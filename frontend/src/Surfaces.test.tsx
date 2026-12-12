import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { withSession } from "./test/fakeSession";

const dashboardPayload = {
  generated_at: "2026-08-20T09:00:00Z",
  metrics: {
    total_controls: 25,
    automated_capable: 14,
    monitored_controls: 1,
    automated_coverage_percent: 56,
    monitor_health_percent: 100,
    manual_controls: 11,
    attention_controls: 0,
  },
  state_counts: { pass: 1, fail: 0, check_failed: 0, stale: 0, not_monitored: 13, manual: 11 },
  families: [],
  controls: [],
  alerts: [],
  evidence_count: 4,
  recent_runs: [{
    id: 7,
    run_key: "demo-2026-08-20",
    trigger: "demo",
    started_at: "2026-08-20T09:01:00Z",
    finished_at: "2026-08-20T09:01:03Z",
    status: "completed",
    checks_attempted: 1,
    checks_completed: 1,
  }],
  recent_snapshots: [{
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
  }],
  mode: "demo",
};

function jsonResponse(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
}

function renderApp(route: string) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

// App.tsx gates every route behind a valid session. Give every test a working
// one by default; tests that care about a specific fetch behavior stub over
// this in their own body.
beforeEach(() => {
  vi.stubGlobal("fetch", withSession(() => Promise.reject(new Error("not mocked in this test"))));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

// The roadmap is API-backed and covered in Program.test.tsx.

// Reports are API-backed and covered in Program.test.tsx.

describe("Monitoring", () => {
  it("separates verified backend activity from the local demo stream", async () => {
    const fetchMock = withSession(() => Promise.resolve(jsonResponse(dashboardPayload)));
    vi.stubGlobal("fetch", fetchMock);

    renderApp("/monitoring");

    expect(await screen.findByRole("heading", { name: "Monitoring", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("Run demo-2026-08-20")).toBeInTheDocument();
    expect(screen.getByText("PCI-8.4.2 · entra_mfa_coverage")).toBeInTheDocument();
    expect(screen.getByText(/sha256 9f2c4a1b7e5d0388/)).toBeInTheDocument();
    expect(screen.getByText("Local demo stream")).toBeInTheDocument();
    expect(screen.getByText("Monitoring API connected")).toBeInTheDocument();

    expect(fetchMock).toHaveBeenCalledWith("/api/dashboard", expect.objectContaining({ method: "GET" }));
  });

  it("keeps the demo stream usable when the monitoring API is offline", async () => {
    vi.stubGlobal("fetch", withSession(() => Promise.reject(new Error("offline"))));

    renderApp("/monitoring");

    expect(await screen.findByText("Monitoring API offline")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Product event stream" })).toBeInTheDocument();
    expect(screen.getByText("Integration error")).toBeInTheDocument();
  });

  // The default outside `vite build`; Edition.test.tsx covers a build without demo surfaces.
  it("sends an empty page to the demo check run on the Tests page", async () => {
    vi.stubGlobal("fetch", withSession(() => Promise.resolve(jsonResponse({ ...dashboardPayload, recent_runs: [], recent_snapshots: [] }))));

    renderApp("/monitoring");

    expect(await screen.findByText("No runs recorded yet")).toBeInTheDocument();
    expect(screen.getByText(/Run a demo check to record a labeled sample/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open tests" })).toHaveAttribute("href", "/tests");
    expect(screen.getByText("Demo stream events")).toBeInTheDocument();
  });
});

// The AI inventory is API-backed and covered in Program.test.tsx.

// Vulnerabilities, Vendors, and the risk register are API-backed pages, covered
// in Risk.test.tsx. Their prototype tests were removed with the prototypes.

describe("Application shell", () => {
  it("routes the sidebar utility links to real surfaces", async () => {
    vi.stubGlobal("fetch", withSession(() => Promise.reject(new Error("offline"))));
    renderApp("/overview");

    const navigation = await screen.findByRole("navigation", { name: "Primary navigation" });
    expect(within(navigation).getByRole("link", { name: "Roadmap" })).toHaveAttribute("href", "/roadmap");
    expect(within(navigation).getByRole("link", { name: "Reports" })).toHaveAttribute("href", "/reports");
    expect(within(navigation).getByRole("link", { name: "Monitoring" })).toHaveAttribute("href", "/monitoring");
    expect(screen.getByRole("link", { name: "My security tasks" })).toHaveAttribute("href", "/my-tasks");
    expect(screen.getByRole("link", { name: "Access requests" })).toHaveAttribute("href", "/access-requests");
  });

  it("opens the notification menu and navigates to the access request queue", async () => {
    const notifications = {
      items: [{
        id: "access_request:1", kind: "access_request", title: "Decide access for Dana Whitfield",
        detail: "Trust Center private resources, Northbridge Bank", href: "/access-requests", due_at: null, severity: "open",
      }],
      counts: { total: 1, overdue: 0 },
    };
    vi.stubGlobal("fetch", withSession((url: string) => url.endsWith("/api/v1/notifications")
      ? Promise.resolve(jsonResponse(notifications))
      : Promise.reject(new Error("offline"))));
    renderApp("/overview");

    fireEvent.click(await screen.findByRole("button", { name: "Notifications" }));
    const menu = await screen.findByRole("menu", { name: "Notifications" });
    fireEvent.click(await within(menu).findByRole("menuitem", { name: /Decide access for Dana Whitfield/ }));

    expect(await screen.findByRole("heading", { name: "Access requests", level: 1 })).toBeInTheDocument();
  });
});

const integrationsPayload = {
  providers: [
    {
      id: "github", name: "GitHub", vendor: "GitHub, Inc.",
      docs_url: "https://docs.github.com/en/rest/branches/branch-protection",
      auth: "bearer_token", api_root: "https://api.github.com",
      required_scopes: ["administration:read"], capabilities: ["branch protection state"],
      required_config: ["organization"], check_modules: ["github_branch_protection"],
      registered_check_modules: ["github_branch_protection"], configured: true, state: "verified",
    },
    {
      id: "okta", name: "Okta", vendor: "Okta, Inc.",
      docs_url: "https://developer.okta.com/docs/reference/",
      auth: "api_key_header", api_root: "https://example.okta.com/api/v1",
      required_scopes: ["okta.policies.read"], capabilities: ["sign on policy"],
      required_config: [], check_modules: [], registered_check_modules: [], configured: false, state: "declared_only",
    },
  ],
  registered_check_modules: ["github_branch_protection"],
  generated_at: "2026-08-20T09:00:00Z",
};

describe("Integration directory", () => {
  it("browses the whole directory by category with nothing to request", async () => {
    vi.stubGlobal("fetch", withSession(() => Promise.reject(new Error("offline"))));
    renderApp("/integrations");

    expect(await screen.findByRole("heading", { name: "Integrations", level: 1 })).toBeInTheDocument();

    // Every entry is already in the directory, so there is nothing to ask for.
    expect(screen.queryByRole("button", { name: /Request integration/ })).not.toBeInTheDocument();

    // The unfiltered index reads as category sections, not one flat grid.
    const rail = screen.getByRole("complementary", { name: "Integration categories" });
    const identity = within(rail).getByRole("button", { name: /Identity and access/ });
    expect(screen.getByRole("heading", { name: "Cloud infrastructure" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Identity and access" })).toBeInTheDocument();

    // Picking a category narrows to it and drops the section headings.
    fireEvent.click(identity);
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Cloud infrastructure" })).not.toBeInTheDocument());
    expect(screen.getByText("Okta")).toBeInTheDocument();
    expect(screen.queryByText("Amazon Web Services")).not.toBeInTheDocument();

    // Search runs across the whole directory, not just the picked category.
    fireEvent.change(screen.getByPlaceholderText("Search the directory"), { target: { value: "snowflake" } });
    expect(await screen.findByText("No integrations match")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText("Snowflake")).toBeInTheDocument();
  });
});

describe("Registered checks on the connector page", () => {
  it("links each registered check directly to Monitoring", async () => {
    vi.stubGlobal("fetch", withSession((url: string) =>
      url === "/api/integrations"
        ? Promise.resolve(jsonResponse(integrationsPayload))
        : Promise.reject(new Error("offline"))));

    renderApp("/integrations/github");

    expect(await screen.findByText("github_branch_protection")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /View recorded runs/ })).toHaveAttribute("href", "/monitoring");
    expect(screen.queryByRole("link", { name: /Open tests/ })).not.toBeInTheDocument();
  });
});

describe("Connector framework reference", () => {
  it("separates live server side connectors from declared ones", async () => {
    vi.stubGlobal("fetch", withSession((url: string) =>
      url === "/api/integrations"
        ? Promise.resolve(jsonResponse(integrationsPayload))
        : Promise.reject(new Error("offline"))));

    renderApp("/knowledge");

    expect(await screen.findByRole("heading", { name: "Connector framework" })).toBeInTheDocument();
    expect(await screen.findByText("1 of 2 verified live")).toBeInTheDocument();

    const panel = screen.getByRole("heading", { name: "Connector framework" }).closest(".card") as HTMLElement;
    const github = within(panel).getByText("GitHub").closest("article");
    expect(within(github as HTMLElement).getByText("Verified live")).toBeInTheDocument();
    expect(within(github as HTMLElement).getByText("github_branch_protection")).toBeInTheDocument();
    expect(within(github as HTMLElement).getByRole("link", { name: /Vendor API docs/ }))
      .toHaveAttribute("href", "https://docs.github.com/en/rest/branches/branch-protection");

    const okta = within(panel).getByText("Okta").closest("article");
    expect(within(okta as HTMLElement).getByText("No check yet")).toBeInTheDocument();
    expect(within(okta as HTMLElement).getByText("none registered")).toBeInTheDocument();
  });

  it("says so plainly when the connector API is unreachable", async () => {
    vi.stubGlobal("fetch", withSession(() => Promise.reject(new Error("offline"))));

    renderApp("/knowledge");

    expect(await screen.findByText("API offline")).toBeInTheDocument();
    expect(screen.getByText(/Nothing else on this page depends on it/)).toBeInTheDocument();
  });

  it("never exposes a credential value in the provider contract", async () => {
    vi.stubGlobal("fetch", withSession((url: string) =>
      url === "/api/integrations"
        ? Promise.resolve(jsonResponse({
            ...integrationsPayload,
            providers: [{ ...integrationsPayload.providers[0], client_secret: "should-be-stripped" }],
          }))
        : Promise.reject(new Error("offline"))));

    renderApp("/knowledge");

    expect(await screen.findByRole("heading", { name: "Connector framework" })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("should-be-stripped");
  });
});

