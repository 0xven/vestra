import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { json } from "./test/fakeHttp";
import { mvpHandler } from "./test/fakeMvp";
import { FakePeopleApi } from "./test/fakePeople";
import { FakeProgramApi } from "./test/fakeProgram";
import { FakeRiskApi } from "./test/fakeRisk";
import { writeActingAs } from "./test/fakeSession";
import { FakeTrustApi } from "./test/fakeTrust";

const DASHBOARD_PAYLOAD = {
  generated_at: "2026-10-29T10:00:00Z",
  meta: {
    framework: "PCI DSS",
    version: "4.0.1",
    version_published: "2024-06-11",
    publisher: "PCI Security Standards Council, LLC",
    source_url: "https://www.pcisecuritystandards.org/standards/pci-dss/",
    retired_versions: [],
    future_dated_requirements_effective_on: "2025-03-31",
    announcements: [],
  },
  metrics: {
    total_controls: 31,
    automated_capable: 18,
    monitored_controls: 6,
    automated_coverage_percent: 58,
    monitor_health_percent: 67,
    manual_controls: 13,
    attention_controls: 2,
  },
  state_counts: {
    pass: 4,
    fail: 2,
    check_failed: 0,
    stale: 0,
    not_monitored: 12,
    manual: 13,
  },
  families: [],
  controls: [],
  alerts: [],
  evidence_count: 6,
  demo_evidence_count: 1,
  recent_runs: [
    {
      id: 12,
      run_key: "manual-2026-10-29",
      trigger: "manual",
      started_at: "2026-10-29T09:58:00Z",
      finished_at: "2026-10-29T09:59:00Z",
      status: "completed",
      checks_attempted: 8,
      checks_completed: 8,
    },
  ],
  recent_snapshots: [
    {
      id: 101,
      run_id: 12,
      is_demo: false,
      control_id: "8.4.2",
      check_module: "entra_mfa_coverage",
      status: "fail",
      checked_at: "2026-10-29T09:59:00Z",
      evidence_sha256: "9f2c4a1b7e5d03886655fbb1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4",
      error: null,
      summary: "23 of 24 active member accounts have MFA registered; 1 account is missing MFA.",
      expected_interval_hours: 24,
      stale_after_hours: 48,
      created_at: "2026-10-29T09:59:00Z",
    },
  ],
  mode: "local",
};

const INTEGRATIONS_FRAMEWORK_PAYLOAD = {
  generated_at: "2026-10-29T10:00:00Z",
  registered_check_modules: [
    "entra_conditional_access",
    "entra_mfa_coverage",
    "entra_privileged_roles",
    "entra_stale_accounts",
    "intune_device_compliance",
    "github_branch_protection",
    "github_dependabot_alerts",
    "github_org_two_factor",
    "cloudflare_always_use_https",
    "cloudflare_tls_minimum",
    "cloudflare_waf_managed_rules",
  ],
  providers: [
    {
      id: "entra",
      name: "Microsoft Entra ID",
      vendor: "Microsoft",
      docs_url: "https://learn.microsoft.com/en-us/graph/api/overview",
      auth: "oauth2_client_credentials",
      api_root: "https://graph.microsoft.com/v1.0",
      required_scopes: ["Directory.Read.All", "Policy.Read.All"],
      capabilities: ["mfa", "conditional_access", "intune"],
      required_config: ["tenant_id", "client_id"],
      check_modules: [
        "entra_conditional_access",
        "entra_mfa_coverage",
        "entra_privileged_roles",
        "entra_stale_accounts",
        "intune_device_compliance",
      ],
      registered_check_modules: [
        "entra_conditional_access",
        "entra_mfa_coverage",
        "entra_privileged_roles",
        "entra_stale_accounts",
        "intune_device_compliance",
      ],
      configured: true,
      state: "verified",
    },
    {
      id: "github",
      name: "GitHub",
      vendor: "GitHub",
      docs_url: "https://docs.github.com/en/rest/branches/branch-protection",
      auth: "bearer_token",
      api_root: "https://api.github.com",
      required_scopes: ["repo:read", "administration:read"],
      capabilities: ["branch_protection", "dependabot", "two_factor"],
      required_config: ["organization"],
      check_modules: ["github_branch_protection", "github_dependabot_alerts", "github_org_two_factor"],
      registered_check_modules: ["github_branch_protection", "github_dependabot_alerts", "github_org_two_factor"],
      configured: true,
      state: "verified",
    },
    {
      id: "cloudflare",
      name: "Cloudflare",
      vendor: "Cloudflare",
      docs_url: "https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/",
      auth: "bearer_token",
      api_root: "https://api.cloudflare.com/client/v4",
      required_scopes: ["Zone:Read", "Zone Settings:Read", "Zone WAF:Read"],
      capabilities: ["tls", "https", "waf"],
      required_config: [],
      check_modules: ["cloudflare_always_use_https", "cloudflare_tls_minimum", "cloudflare_waf_managed_rules"],
      registered_check_modules: [
        "cloudflare_always_use_https",
        "cloudflare_tls_minimum",
        "cloudflare_waf_managed_rules",
      ],
      configured: false,
      state: "registered",
    },
  ],
};

function createHarness(options?: { trustSlug?: string }) {
  const policy = new FakePolicyApi([{ title: "Access Control Policy", status: "published" }]);
  const compliance = new FakeComplianceApi();
  const people = new FakePeopleApi();
  const risk = new FakeRiskApi();
  const program = new FakeProgramApi();
  const trust = new FakeTrustApi();
  if (options?.trustSlug !== undefined) {
    trust.slug = options.trustSlug;
  }

  const readinessHistoryHandler = async (url: string, init?: RequestInit): Promise<Response> => {
    const method = (init?.method ?? "GET").toUpperCase();
    if (method === "GET" && url.includes("/api/v1/readiness-history")) {
      return json({ framework_id: "pci-dss-4", days: 30, history: [] });
    }
    return json({ error: "not_found" }, 404);
  };

  const fetchImpl = combinedFetch(
    [
      mvpHandler,
      policy.handler,
      compliance.handler,
      people.handler,
      risk.handler,
      program.handler,
      trust.handler,
      readinessHistoryHandler,
    ],
    url => {
      if (url.startsWith("/api/dashboard")) return json(DASHBOARD_PAYLOAD);
      if (url.startsWith("/api/integrations")) return json(INTEGRATIONS_FRAMEWORK_PAYLOAD);
      if (url.startsWith("/api/health")) return json({ status: "ok", service: "nullexpert" });
      return json({ error: "not_found", message: `Unmocked ${url}` }, 404);
    },
  );

  const fetchSpy = vi.fn(fetchImpl);
  vi.stubGlobal("fetch", fetchSpy);

  const renderAt = (route: string) => {
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    return render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={[route]}>
          <App />
        </MemoryRouter>
      </QueryClientProvider>,
    );
  };

  return { fetchSpy, policy, compliance, trust, renderAt };
}

beforeEach(() => {
  writeActingAs(null);
});

afterEach(() => {
  writeActingAs(null);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("MVP Workflow 1: Guided Onboarding Checklist on /dashboard", () => {
  it("renders all 6 steps, derived progress, honest demo-only note, and supports admin dismiss and restore", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/dashboard");

    expect(await screen.findByRole("heading", { name: "Dashboard", level: 1 })).toBeInTheDocument();

    const checklist = await screen.findByRole("region", { name: "Workspace setup checklist" });
    expect(within(checklist).getByRole("heading", { name: "Zero-to-audit-ready checklist" })).toBeInTheDocument();
    expect(within(checklist).getByText("3/6 complete · 50%")).toBeInTheDocument();
    expect(
      within(checklist).getByRole("progressbar", {
        name: "Workspace setup progress: 3 of 6 milestones complete (50%)",
      }),
    ).toBeInTheDocument();

    // Honest demo-only provenance note must be visible while live checks have not run.
    expect(
      within(checklist).getByText("Demo runs do not advance setup. Run a live connector scan when ready."),
    ).toBeInTheDocument();
    expect(
      within(checklist).getByText(
        "Progress is derived from real workspace records. Sample data and demo check runs never mark a step complete.",
      ),
    ).toBeInTheDocument();

    // All 6 guided milestones render inside the ordered list.
    const stepItems = within(checklist).getAllByRole("listitem");
    expect(stepItems).toHaveLength(6);
    for (const title of [
      "Scope your compliance frameworks",
      "Connect a cloud or identity provider",
      "Publish your first security policy",
      "Add your compliance team",
      "Run live automated checks",
      "Publish your Trust Center",
    ]) {
      expect(within(checklist).getByText(title)).toBeInTheDocument();
    }

    // Admin dismiss collapses the checklist and persists via POST /api/v1/onboarding/dismiss.
    fireEvent.click(within(checklist).getByRole("button", { name: "Dismiss" }));
    expect(await screen.findByText("Setup checklist (3/6 complete)")).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Zero-to-audit-ready checklist" })).not.toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/onboarding/dismiss") && init?.method === "POST",
      ),
    ).toBe(true);

    // Admin restore expands the full 6-step checklist via POST /api/v1/onboarding/restore.
    const collapsedChecklist = screen.getByRole("region", { name: "Workspace setup checklist" });
    fireEvent.click(within(collapsedChecklist).getByRole("button", { name: "Show" }));

    const restoredChecklist = await screen.findByRole("region", { name: "Workspace setup checklist" });
    expect(
      await within(restoredChecklist).findByRole("heading", { name: "Zero-to-audit-ready checklist" }),
    ).toBeInTheDocument();
    expect(within(restoredChecklist).getAllByRole("listitem")).toHaveLength(6);
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/onboarding/restore") && init?.method === "POST",
      ),
    ).toBe(true);
  });

  it("hides the admin Dismiss action for non-admin roles while keeping setup visibility", async () => {
    writeActingAs("priya-raman");
    const { renderAt } = createHarness();
    renderAt("/dashboard");

    const checklist = await screen.findByRole("region", { name: "Workspace setup checklist" });
    expect(within(checklist).getAllByRole("listitem")).toHaveLength(6);
    expect(within(checklist).queryByRole("button", { name: "Dismiss" })).not.toBeInTheDocument();
  });
});

describe("MVP Workflow 2: Unified Continuous Tests & Snooze on /monitoring", () => {
  it("renders unified tests, filters by failing, shows server remediation, snoozes an entity, and runs live checks", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/monitoring");

    expect(await screen.findByRole("heading", { name: "Monitoring", level: 1 })).toBeInTheDocument();

    const table = await screen.findByRole("table", { name: "Unified automated tests" });

    // Both vendor checks and internal monitors render in the unified table, with truth boundary badges.
    expect(within(table).getByText("Entra ID MFA registration coverage")).toBeInTheDocument();
    expect(within(table).getByText("Policy acknowledgements are current")).toBeInTheDocument();
    const demoRow = within(table).getByText("Cloudflare zones enforce TLS 1.2 or higher").closest("tr") as HTMLElement;
    expect(within(demoRow).getByText("Demo only")).toBeInTheDocument();
    const sampleRow = within(table).getByText("Assets have owners").closest("tr") as HTMLElement;
    expect(within(sampleRow).getByText("Sample data")).toBeInTheDocument();

    // Filter to failing tests using the triage tab.
    fireEvent.click(screen.getByRole("tab", { name: /Failing/ }));
    await waitFor(() => {
      const currentTable = screen.getByRole("table", { name: "Unified automated tests" });
      expect(within(currentTable).getByText("Entra ID MFA registration coverage")).toBeInTheDocument();
      expect(within(currentTable).getByText("GitHub default branches require pull request review")).toBeInTheDocument();
      expect(within(currentTable).getByText("Policy acknowledgements are current")).toBeInTheDocument();
      expect(within(currentTable).queryByText("Cloudflare zones enforce TLS 1.2 or higher")).not.toBeInTheDocument();
    });

    // Open the Test Detail Drawer for Entra ID MFA registration coverage.
    const mfaRow = within(screen.getByRole("table", { name: "Unified automated tests" }))
      .getByText("Entra ID MFA registration coverage")
      .closest("tr") as HTMLElement;
    fireEvent.click(within(mfaRow).getByRole("button", { name: "Inspect" }));

    const drawer = await screen.findByRole("dialog", { name: "Entra ID MFA registration coverage" });

    // Verify server-provided remediation steps render inside the drawer.
    const remediationSection = within(drawer).getByRole("region", { name: "Remediation steps" });
    expect(
      within(remediationSection).getByText(
        /Open the Microsoft Entra admin center and navigate to Protection > Authentication methods/,
      ),
    ).toBeInTheDocument();
    expect(within(remediationSection).getAllByRole("listitem")).toHaveLength(4);

    // Submit a per-entity snooze exception for the failing Entra user.
    const entitiesSection = within(drawer).getByRole("region", { name: "Monitored entities" });
    expect(await within(entitiesSection).findByText("Jordan Patel (jordan@example.test)")).toBeInTheDocument();
    fireEvent.click(within(entitiesSection).getByRole("button", { name: "Snooze" }));

    fireEvent.change(within(entitiesSection).getByLabelText(/Reason \(minimum 5 characters\)/), {
      target: { value: "Hardware FIDO2 key shipped; enrollment scheduled under CR-4412." },
    });
    const futureDate = new Date(Date.now() + 21 * 86_400_000).toISOString().slice(0, 10);
    fireEvent.change(within(entitiesSection).getByLabelText(/Expires on/), {
      target: { value: futureDate },
    });
    fireEvent.click(within(entitiesSection).getByRole("button", { name: "Save snooze" }));

    expect(await screen.findByText("Exception recorded")).toBeInTheDocument();

    // Active exception is listed and the test transitions to Snoozed.
    const exceptionsSection = within(drawer).getByRole("region", { name: "Snoozed exceptions" });
    await waitFor(() => {
      expect(within(exceptionsSection).getByText("1 active")).toBeInTheDocument();
      expect(
        within(exceptionsSection).getByText("Hardware FIDO2 key shipped; enrollment scheduled under CR-4412."),
      ).toBeInTheDocument();
    });
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) =>
          String(url).includes("/api/v1/tests/entra_mfa_coverage/exceptions") && init?.method === "POST",
      ),
    ).toBe(true);

    // Close the drawer and confirm the snoozed test moved out of Failing into Snoozed.
    fireEvent.click(within(drawer).getByRole("button", { name: /^Close$/ }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Entra ID MFA registration coverage" })).not.toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: /Snoozed/ }));
    expect(
      await within(screen.getByRole("table", { name: "Unified automated tests" })).findByText(
        "Entra ID MFA registration coverage",
      ),
    ).toBeInTheDocument();

    // Trigger "Run live checks" and verify background job execution refreshes awaiting tests to Passing.
    fireEvent.click(screen.getByRole("tab", { name: /^All/ }));
    fireEvent.click(screen.getByRole("button", { name: /Run live checks/ }));

    expect(await screen.findByText("Live checks completed")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/tests/run") && init?.method === "POST",
      ),
    ).toBe(true);
    expect(
      fetchSpy.mock.calls.some(([url]) => /\/api\/v1\/jobs\/job_\d+/.test(String(url))),
    ).toBe(true);

    await waitFor(() => {
      const updatedTable = screen.getByRole("table", { name: "Unified automated tests" });
      const intuneRow = within(updatedTable)
        .getByText("Intune managed devices are compliant")
        .closest("tr") as HTMLElement;
      expect(within(intuneRow).getByText("Passing")).toBeInTheDocument();
    });
  });

  it("revokes an active snooze exception and returns the test to failing", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/monitoring");

    const table = await screen.findByRole("table", { name: "Unified automated tests" });
    const ghRow = within(table)
      .getByText("GitHub default branches require pull request review")
      .closest("tr") as HTMLElement;
    fireEvent.click(within(ghRow).getByRole("button", { name: "Inspect" }));

    const drawer = await screen.findByRole("dialog", { name: "GitHub default branches require pull request review" });
    const entitiesSection = within(drawer).getByRole("region", { name: "Monitored entities" });
    fireEvent.click(await within(entitiesSection).findByRole("button", { name: "Snooze" }));

    fireEvent.change(within(entitiesSection).getByLabelText(/Reason \(minimum 5 characters\)/), {
      target: { value: "Legacy repository queued for archival this sprint." },
    });
    fireEvent.click(within(entitiesSection).getByRole("button", { name: "Save snooze" }));
    expect(await screen.findByText("Exception recorded")).toBeInTheDocument();

    const exceptionsSection = within(drawer).getByRole("region", { name: "Snoozed exceptions" });
    const revokeButton = await within(exceptionsSection).findByRole("button", { name: "Revoke" });
    fireEvent.click(revokeButton);

    expect(await screen.findByText("Exception revoked")).toBeInTheDocument();
    await waitFor(() => {
      expect(within(exceptionsSection).getByText("0 active")).toBeInTheDocument();
    });
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => /\/api\/v1\/tests\/exceptions\/exc_\d+\/revoke/.test(String(url)) && init?.method === "POST",
      ),
    ).toBe(true);
  });
});

describe("MVP Workflow 3: Self-Service Integrations Hub on /integrations", () => {
  it("renders live connectors, opens guided setup drawer, runs live Test Connection diagnostics, and triggers Sync Now", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/integrations");

    expect(await screen.findByRole("heading", { name: "Integrations", level: 1 })).toBeInTheDocument();

    const liveSection = await screen.findByRole("region", { name: "Live Connectors" });
    expect(within(liveSection).getByRole("heading", { name: "Live Connectors", level: 2 })).toBeInTheDocument();
    expect(
      within(liveSection).getByText(/36 server-backed providers powering 73 registered automated checks/),
    ).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "Microsoft Entra ID", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "GitHub", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "Cloudflare", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "AWS", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "Okta", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "Google Workspace", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "Jira", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "Slack", level: 3 })).toBeInTheDocument();

    // Open the Guided Setup Drawer for GitHub.
    const githubCard = within(liveSection)
      .getByRole("heading", { name: "GitHub", level: 3 })
      .closest(".card") as HTMLElement;
    fireEvent.click(within(githubCard).getByRole("button", { name: /Configure & Test/ }));

    const drawer = await screen.findByRole("dialog", { name: "Configure GitHub" });
    expect(within(drawer).getByText("Setup guide")).toBeInTheDocument();
    expect(within(drawer).getByText("organization_administration:read")).toBeInTheDocument();
    expect(within(drawer).getByText("github_branch_protection")).toBeInTheDocument();

    // Run live Test Connection and verify diagnostics output.
    fireEvent.click(within(drawer).getByRole("button", { name: /Test Connection/ }));

    expect(await within(drawer).findByText("Probe passed")).toBeInTheDocument();
    expect(within(drawer).getByText("82 ms")).toBeInTheDocument();
    expect(within(drawer).getByText("Saved credentials")).toBeInTheDocument();
    expect(
      within(drawer).getByText("Connected to GitHub organization 'vestra-demo' (6 repositories readable)."),
    ).toBeInTheDocument();
    expect(within(drawer).getByText("Repositories found")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/connectors/github/test") && init?.method === "POST",
      ),
    ).toBe(true);

    // Trigger Sync Now from the drawer and verify live sync results render.
    fireEvent.click(within(drawer).getByRole("button", { name: /Sync Now/ }));

    expect(await within(drawer).findByText("Latest sync results")).toBeInTheDocument();
    expect(within(drawer).getByText(/Live evidence run · 4 snapshots/)).toBeInTheDocument();
    expect(within(drawer).getByText("3 pass")).toBeInTheDocument();
    expect(within(drawer).getByText("1 fail")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/connectors/github/sync") && init?.method === "POST",
      ),
    ).toBe(true);
  });

  it("reports honest failure diagnostics and keeps Sync Now disabled for an unconfigured connector", async () => {
    const { renderAt } = createHarness();
    renderAt("/integrations");

    const liveSection = await screen.findByRole("region", { name: "Live Connectors" });
    const cfCard = within(liveSection)
      .getByRole("heading", { name: "Cloudflare", level: 3 })
      .closest(".card") as HTMLElement;
    fireEvent.click(within(cfCard).getByRole("button", { name: /Configure & Test/ }));

    const drawer = await screen.findByRole("dialog", { name: "Configure Cloudflare" });
    expect(within(drawer).getByRole("button", { name: /Sync Now/ })).toBeDisabled();

    fireEvent.click(within(drawer).getByRole("button", { name: /Test Connection/ }));
    expect(await within(drawer).findByText("Probe failed")).toBeInTheDocument();
    expect(
      within(drawer).getByText("Cloudflare secret credential is required to test the connection."),
    ).toBeInTheDocument();
  });
});

describe("MVP Workflow 4: Audit Evidence Package & PBC Seeding on /audits", () => {
  it("seeds PBC requests idempotently and exports the deterministic ZIP evidence package", async () => {
    const { fetchSpy, renderAt } = createHarness();

    const capturedBlobs: Blob[] = [];
    const originalCreateObjectURL = URL.createObjectURL;
    const originalRevokeObjectURL = URL.revokeObjectURL;
    const createObjectUrlSpy = vi.fn((blob: Blob | MediaSource) => {
      if (blob instanceof Blob) capturedBlobs.push(blob);
      return "blob:vestra-audit-package";
    });
    const revokeObjectUrlSpy = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectUrlSpy });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeObjectUrlSpy });

    const downloadedFilenames: string[] = [];
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      if (this.download) downloadedFilenames.push(this.download);
    });

    try {
      renderAt("/audits");

      expect(await screen.findByRole("heading", { name: "Audits", level: 1 })).toBeInTheDocument();
      fireEvent.click(await screen.findByRole("button", { name: "PCI DSS 4.0 annual assessment" }));

      const drawer = await screen.findByRole("dialog", { name: "PCI DSS 4.0 annual assessment" });
      const seedButton = within(drawer).getByRole("button", { name: /Seed PBC requests/ });
      const exportButton = within(drawer).getByRole("button", { name: /Export Evidence Package \(ZIP\)/ });
      expect(seedButton).toBeEnabled();
      expect(exportButton).toBeEnabled();

      // Seed PBC requests once -> adds 4 new requests and skips 1 existing.
      fireEvent.click(seedButton);
      expect(await screen.findByText("4 PBC requests added")).toBeInTheDocument();
      expect(screen.getByText("1 applicable control already had requests.")).toBeInTheDocument();
      expect(
        fetchSpy.mock.calls.some(
          ([url, init]) => String(url).includes("/api/v1/audits/pci-audit/seed-requests") && init?.method === "POST",
        ),
      ).toBe(true);

      // Re-clicking is idempotent and reports requests are already up to date.
      fireEvent.click(seedButton);
      expect(await screen.findByText("PBC requests are already up to date")).toBeInTheDocument();

      // Export Evidence Package (ZIP) downloads the application/zip archive.
      fireEvent.click(exportButton);
      expect(await screen.findByText("Evidence package downloaded")).toBeInTheDocument();
      expect(
        screen.getByText(
          /vestra-audit-pci-audit-package\.zip includes verified non-demo observations, attached files, MANIFEST\.json, and SHA-256 checksums/,
        ),
      ).toBeInTheDocument();

      expect(
        fetchSpy.mock.calls.some(
          ([url, init]) => String(url).includes("/api/v1/audits/pci-audit/export") && (init?.method ?? "GET") === "GET",
        ),
      ).toBe(true);
      expect(createObjectUrlSpy).toHaveBeenCalledTimes(1);
      expect(capturedBlobs).toHaveLength(1);
      expect(capturedBlobs[0]?.type).toBe("application/zip");
      expect(capturedBlobs[0]?.size).toBeGreaterThan(0);
      expect(anchorClickSpy).toHaveBeenCalled();
      expect(downloadedFilenames).toContain("vestra-audit-pci-audit-package.zip");
    } finally {
      Object.defineProperty(URL, "createObjectURL", { configurable: true, value: originalCreateObjectURL });
      Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: originalRevokeObjectURL });
    }
  });
});

describe("MVP Workflow 5: Interactive Trust Center NDA & Access Requests", () => {
  it("submits a buyer request with clickwrap NDA on /trust/:slug, approves it on /trust-center, and issues a working one-time share link", async () => {
    const { fetchSpy, renderAt } = createHarness({ trustSlug: "sample-company" });

    // Step 1: Buyer visits public Trust Center at /trust/sample-company and requests document access.
    const buyerView = renderAt("/trust/sample-company");

    expect(await screen.findByRole("heading", { name: "Security you can check", level: 1 })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Request access to documents/ }));

    const modal = await screen.findByRole("dialog", { name: "Request access to documents" });
    expect(
      await within(modal).findByText("Confidentiality and Security Documentation Access Agreement"),
    ).toBeInTheDocument();
    expect(within(modal).getByLabelText("Non-disclosure agreement text")).toHaveTextContent(
      /Confidential Information/,
    );

    const submitButton = within(modal).getByRole("button", { name: "Submit access request" });
    expect(submitButton).toBeDisabled();

    fireEvent.change(within(modal).getByLabelText("Name"), { target: { value: "Elena Vance" } });
    fireEvent.change(within(modal).getByLabelText("Work email"), {
      target: { value: "elena.vance@meridianbank.example" },
    });
    fireEvent.change(within(modal).getByLabelText("Company"), { target: { value: "Meridian Bank" } });
    fireEvent.change(within(modal).getByLabelText("Reason (optional)"), {
      target: { value: "Enterprise vendor security due diligence" },
    });

    // Still disabled until the clickwrap NDA checkbox is accepted.
    expect(submitButton).toBeDisabled();
    fireEvent.click(within(modal).getByLabelText("I accept the non-disclosure terms"));
    expect(submitButton).toBeEnabled();

    fireEvent.click(submitButton);

    expect(await within(modal).findByText("Access request submitted")).toBeInTheDocument();
    expect(within(modal).getByText("Pending review")).toBeInTheDocument();
    expect(within(modal).getByText(/tar_\d+/)).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) =>
          String(url).includes("/api/v1/public/trust/sample-company/requests") && init?.method === "POST",
      ),
    ).toBe(true);

    buyerView.unmount();

    // Step 2: Admin opens /trust-center, reviews the pending request, approves it, and views the one-time share link.
    const adminView = renderAt("/trust-center");

    expect(await screen.findByRole("heading", { name: "Trust Center", level: 1 })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("tab", { name: /Access requests & NDA/ }));

    expect(await screen.findByText("Meridian Bank")).toBeInTheDocument();
    let requestRow: HTMLElement | null = screen.getByText("Meridian Bank").parentElement;
    while (requestRow && !within(requestRow).queryByRole("button", { name: "Approve" })) {
      requestRow = requestRow.parentElement;
    }
    expect(requestRow).not.toBeNull();
    const meridianCard = requestRow as HTMLElement;
    expect(within(meridianCard).getByText("Pending")).toBeInTheDocument();
    expect(within(meridianCard).getByText(/NDA accepted \(v0\)/)).toBeInTheDocument();
    expect(within(meridianCard).getByText(/Elena Vance \(elena\.vance@meridianbank\.example\)/)).toBeInTheDocument();

    fireEvent.click(within(meridianCard).getByRole("button", { name: "Approve" }));

    const approveModal = await screen.findByRole("dialog", { name: "Approve document access request" });
    fireEvent.change(within(approveModal).getByLabelText("Decision note (optional)"), {
      target: { value: "Approved for enterprise vendor due diligence." },
    });
    fireEvent.click(within(approveModal).getByRole("button", { name: "Approve and generate link" }));

    expect(
      await screen.findByText("One-time buyer share link for Elena Vance (Meridian Bank)"),
    ).toBeInTheDocument();
    const shareCode = screen.getByText(/\/trust\/sample-company\?share=share_tok_/);
    const shareUrlText = shareCode.textContent ?? "";
    const sharePath = new URL(shareUrlText).pathname + new URL(shareUrlText).search;
    expect(screen.getByRole("button", { name: "Copy share link" })).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) =>
          /\/api\/v1\/trust-center\/access-requests\/tar_\d+\/approve/.test(String(url)) && init?.method === "POST",
      ),
    ).toBe(true);

    adminView.unmount();

    // Step 3: Buyer opens the issued one-time share link and sees Approved Document Access.
    renderAt(sharePath);
    expect(await screen.findByRole("heading", { name: "Approved Document Access", level: 2 })).toBeInTheDocument();
    expect(screen.getByText(/25 of 25 downloads remaining/)).toBeInTheDocument();
  });

  it("revokes an approved access request on /trust-center and blocks its share token on /trust/:slug", async () => {
    const { fetchSpy, renderAt } = createHarness({ trustSlug: "sample-company" });

    const adminView = renderAt("/trust-center");
    expect(await screen.findByRole("heading", { name: "Trust Center", level: 1 })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("tab", { name: /Access requests & NDA/ }));

    expect(await screen.findByText("Harbor Health")).toBeInTheDocument();
    let harborCard: HTMLElement | null = screen.getByText("Harbor Health").parentElement;
    while (harborCard && !within(harborCard).queryByRole("button", { name: "Revoke access" })) {
      harborCard = harborCard.parentElement;
    }
    expect(harborCard).not.toBeNull();
    fireEvent.click(within(harborCard as HTMLElement).getByRole("button", { name: "Revoke access" }));

    const revokeModal = await screen.findByRole("dialog", { name: "Revoke document access?" });
    fireEvent.change(within(revokeModal).getByLabelText("Revocation note (optional)"), {
      target: { value: "Procurement evaluation concluded." },
    });
    fireEvent.click(within(revokeModal).getByRole("button", { name: "Revoke access" }));

    expect(await screen.findByText("Document access revoked")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) =>
          String(url).includes("/api/v1/trust-center/access-requests/tar_approved002/revoke") &&
          init?.method === "POST",
      ),
    ).toBe(true);

    adminView.unmount();

    renderAt("/trust/sample-company?share=sample-share-token-harbor");
    expect(await screen.findByText("Document share link unavailable")).toBeInTheDocument();
    expect(screen.getByText("This share link has been revoked")).toBeInTheDocument();
  });

  it("displays the pending access request count badge on the Access requests & NDA tab before opening the tab", async () => {
    const { renderAt } = createHarness({ trustSlug: "sample-company" });

    renderAt("/trust-center");
    expect(await screen.findByRole("heading", { name: "Trust Center", level: 1 })).toBeInTheDocument();

    const accessTab = await screen.findByRole("tab", { name: /Access requests & NDA/ });
    await waitFor(() => {
      expect(within(accessTab).getByText("1")).toBeInTheDocument();
    });
  });
});

describe("Wave 2A production parity regressions", () => {
  it("supports dynamic provider filtering beyond 8 providers and custom test definitions on /monitoring", async () => {
    const { fetchSpy, renderAt } = createHarness();
    const baseImpl = fetchSpy.getMockImplementation()!;
    fetchSpy.mockImplementation(async (input: unknown, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/v1/tests") && (!init?.method || init.method === "GET")) {
        const res = await baseImpl(input, init);
        const data = await res.json() as { tests: Array<Record<string, unknown>>; summary: Record<string, number> };
        data.tests.push({
          id: "datadog_security_monitoring",
          kind: "vendor_check",
          title: "Datadog security monitoring rules enabled",
          description: "Verifies active Datadog security detection rules.",
          category: "Logging & Monitoring",
          provider: "datadog",
          controls: [{ framework: "pci-dss-4", control_id: "10.7.2" }],
          status: "passing",
          last_run_at: "2026-10-29T09:59:00Z",
          latest_snapshot_id: 999,
          stale_after_hours: 48,
          sla_hours: 72,
          is_demo_only: false,
          sample_based: false,
          summary: "12 security monitoring rules active.",
          passing_count: 12,
          failing_count: 0,
          snoozed_count: 0,
          active_exception_count: 0,
          total_count: 12,
          remediation_steps: ["Enable Datadog Cloud SIEM detection rules."],
          entities: [],
          counts_as_proof: true,
        });
        data.summary.total = (data.summary.total ?? 0) + 1;
        data.summary.passing = (data.summary.passing ?? 0) + 1;
        data.summary.proof_count = (data.summary.proof_count ?? 0) + 1;
        return json(data);
      }
      return baseImpl(input, init);
    });

    renderAt("/monitoring");
    await screen.findByRole("table", { name: "Unified automated tests" });

    // Dynamic provider dropdown includes Datadog from returned tests even though not in the legacy 8 list.
    const providerSelect = screen.getByLabelText("Filter by provider") as HTMLSelectElement;
    await waitFor(() => {
      expect(within(providerSelect).getByRole("option", { name: "Datadog" })).toBeInTheDocument();
    });
    fireEvent.change(providerSelect, { target: { value: "datadog" } });
    expect(
      await within(screen.getByRole("table", { name: "Unified automated tests" })).findByText(
        "Datadog security monitoring rules enabled",
      ),
    ).toBeInTheDocument();

    // Production-safe Custom test definitions panel allows creating a Not run definition.
    fireEvent.click(screen.getByText("Custom test definitions"));
    fireEvent.click(await screen.findByRole("button", { name: /New custom test/ }));
    const modal = await screen.findByRole("dialog", { name: "New custom test definition" });
    fireEvent.change(within(modal).getByLabelText("Test name"), {
      target: { value: "Quarterly disaster recovery tabletop" },
    });
    fireEvent.change(within(modal).getByLabelText("Target system or source"), {
      target: { value: "Production PostgreSQL" },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Create definition" }));

    expect(await screen.findByText("Custom test saved")).toBeInTheDocument();
    expect(await screen.findByText("Quarterly disaster recovery tabletop")).toBeInTheDocument();
  });

  it("renders scoped audit request file download links from server-provided doc.files without documents:read", async () => {
    const scopedAudit = {
      id: "scoped-audit",
      framework_id: "pci-dss-4",
      framework_name: "PCI DSS 4.0.1",
      name: "Scoped Reviewer Assessment",
      auditor_org: "Ridgeline Audit",
      auditor_contact: "auditor@ridgeline.example",
      assigned_reviewer_id: "external-reviewer",
      status: "fieldwork",
      next_status: "remediation",
      period_start: "2026-04-01T00:00:00Z",
      period_end: "2026-09-30T00:00:00Z",
      lead_user_id: "alex-kennedy",
      lead_name: "Alex Kennedy",
      closed_at: null,
      origin: "user",
      request_total: 1,
      request_open: 0,
      request_submitted: 1,
      request_accepted: 0,
      request_rejected: 0,
      completion_percent: 0,
      can: {
        advance: { allowed: false, reason: "Reviewer only" },
        add_request: { allowed: false, reason: "Reviewer only" },
        edit: { allowed: false, reason: "Reviewer only" },
      },
      requests: [
        {
          id: 77,
          audit_id: "scoped-audit",
          code: "IR-077",
          title: "MFA enforcement evidence",
          description: "Submitted MFA policy and export.",
          control_id: "pci-dss-4-8.4.2",
          owner_user_id: "alex-kennedy",
          owner_name: "Alex Kennedy",
          status: "submitted",
          due_at: null,
          submitted_at: "2026-08-20T10:00:00Z",
          decided_at: null,
          decided_by_name: null,
          decision_note: "",
          document_count: 1,
          documents: [
            {
              id: "doc-mfa",
              title: "MFA Policy Export",
              status: "current",
              expires_at: null,
              files: [{ id: 501, filename: "mfa-policy-2026.pdf" }],
            },
          ],
          prepared_manifest: {
            audit_id: "scoped-audit",
            request_code: "IR-077",
            control_id: "pci-dss-4-8.4.2",
            period_start: "2026-04-01T00:00:00Z",
            period_end: "2026-09-30T00:00:00Z",
            submitted_at: "2026-08-20T10:00:00Z",
            submitted_by: "Alex Kennedy",
            documents: [
              {
                id: "doc-mfa",
                title: "MFA Policy Export",
                status: "current",
                origin: "user",
                expires_at: null,
                files: [{ id: 501, filename: "mfa-policy-2026.pdf" }],
              },
            ],
            observation: null,
          },
          can: {
            attach: { allowed: false, reason: "Submitted" },
            submit: { allowed: false, reason: "Submitted" },
            decide: { allowed: true, reason: "" },
          },
        },
      ],
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/v1/session")) {
        return json({
          actor: {
            user_id: "external-reviewer",
            name: "Sam Auditor",
            role: "external_reviewer",
            permissions: ["audits:review_assigned", "requests:decide"],
          },
          users: [
            {
              id: "external-reviewer",
              name: "Sam Auditor",
              email: "sam@ridgeline.example",
              role: "external_reviewer",
              title: "External Reviewer",
              active: 1,
              origin: "user",
            },
          ],
          authentication: "session",
          notice: "",
        });
      }
      if (url.endsWith("/api/v1/audits")) return json({ audits: [scopedAudit] });
      if (url.includes("/api/v1/documents")) return json({ error: "forbidden" }, 403);
      return json({ error: "not_found" }, 404);
    });
    vi.stubGlobal("fetch", fetchMock);

    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={["/audits"]}>
          <App />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    fireEvent.click(await screen.findByRole("button", { name: "Scoped Reviewer Assessment" }));
    const drawer = await screen.findByRole("dialog", { name: "Scoped Reviewer Assessment" });
    const links = await within(drawer).findAllByRole("link", { name: "Download mfa-policy-2026.pdf" });
    expect(links.length).toBeGreaterThanOrEqual(2);
    for (const link of links) {
      expect(link).toHaveAttribute("href", "/api/v1/audits/scoped-audit/requests/77/files/501");
      expect(link).toHaveAttribute("download", "mfa-policy-2026.pdf");
    }
    // Reviewer never needed /api/v1/documents
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/api/v1/documents"))).toBe(false);
  });
});
