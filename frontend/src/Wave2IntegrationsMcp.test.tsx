import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { DIRECTORY_TO_SERVER_ID, integrations, toDirectoryId, toServerProviderId } from "./data";
import { FakeAdminApi } from "./test/fakeAdmin";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { fail, json } from "./test/fakeHttp";
import { mvpHandler, resetMvpFake, syncFakeMvpConnector } from "./test/fakeMvp";
import { FakePeopleApi } from "./test/fakePeople";
import { FakeProgramApi } from "./test/fakeProgram";
import { FakeRiskApi } from "./test/fakeRisk";
import { writeActingAs } from "./test/fakeSession";
import { FakeTrustApi } from "./test/fakeTrust";
import { resetWave2Fake, wave2Handler } from "./test/fakeWave2";

const DASHBOARD_PAYLOAD = {
  generated_at: "2026-10-30T10:00:00Z",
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
      run_key: "manual-2026-10-30",
      trigger: "manual",
      started_at: "2026-10-30T09:58:00Z",
      finished_at: "2026-10-30T09:59:00Z",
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
      checked_at: "2026-10-30T09:59:00Z",
      evidence_sha256: "9f2c4a1b7e5d03886655fbb1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4",
      error: null,
      summary: "23 of 24 active member accounts have MFA registered; 1 account is missing MFA.",
      expected_interval_hours: 24,
      stale_after_hours: 48,
      created_at: "2026-10-30T09:59:00Z",
    },
  ],
  mode: "local",
};

const INTEGRATIONS_FRAMEWORK_PAYLOAD = {
  generated_at: "2026-10-30T10:00:00Z",
  registered_check_modules: [
    "entra_conditional_access",
    "entra_mfa_coverage",
    "entra_password_policy",
    "entra_privileged_roles",
    "entra_stale_accounts",
    "intune_device_compliance",
    "github_branch_protection",
    "github_dependabot_alerts",
    "github_org_two_factor",
    "github_secret_scanning",
    "cloudflare_always_use_https",
    "cloudflare_tls_minimum",
    "cloudflare_waf_managed_rules",
    "aws_cloudtrail_enabled",
    "aws_iam_mfa_root",
    "aws_rds_encryption",
    "aws_s3_public_access",
    "okta_admin_roles",
    "okta_inactive_users",
    "okta_mfa_enforcement",
    "gws_super_admins",
    "gws_two_step_verification",
    "jira_change_tracking",
    "slack_workspace_security",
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
        "entra_password_policy",
        "entra_privileged_roles",
        "entra_stale_accounts",
        "intune_device_compliance",
      ],
      registered_check_modules: [
        "entra_conditional_access",
        "entra_mfa_coverage",
        "entra_password_policy",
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
      capabilities: ["branch_protection", "dependabot", "two_factor", "secret_scanning"],
      required_config: ["organization"],
      check_modules: [
        "github_branch_protection",
        "github_dependabot_alerts",
        "github_org_two_factor",
        "github_secret_scanning",
      ],
      registered_check_modules: [
        "github_branch_protection",
        "github_dependabot_alerts",
        "github_org_two_factor",
        "github_secret_scanning",
      ],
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
    {
      id: "aws",
      name: "AWS",
      vendor: "Amazon Web Services",
      docs_url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
      auth: "aws_sigv4",
      api_root: "https://sts.amazonaws.com",
      required_scopes: ["iam:GetAccountSummary", "s3:GetAccountPublicAccessBlock"],
      capabilities: ["iam", "s3", "cloudtrail", "rds"],
      required_config: ["region", "access_key_id"],
      check_modules: ["aws_iam_mfa_root", "aws_s3_public_access", "aws_cloudtrail_enabled", "aws_rds_encryption"],
      registered_check_modules: [
        "aws_iam_mfa_root",
        "aws_s3_public_access",
        "aws_cloudtrail_enabled",
        "aws_rds_encryption",
      ],
      configured: false,
      state: "registered",
    },
    {
      id: "okta",
      name: "Okta",
      vendor: "Okta",
      docs_url: "https://developer.okta.com/docs/api/",
      auth: "api_token",
      api_root: "https://okta.com/api/v1",
      required_scopes: ["okta.users.read", "okta.policies.read"],
      capabilities: ["mfa", "admin_roles", "inactive_users"],
      required_config: ["domain"],
      check_modules: ["okta_mfa_enforcement", "okta_admin_roles", "okta_inactive_users"],
      registered_check_modules: ["okta_mfa_enforcement", "okta_admin_roles", "okta_inactive_users"],
      configured: false,
      state: "registered",
    },
    {
      id: "gws",
      name: "Google Workspace",
      vendor: "Google",
      docs_url: "https://developers.google.com/admin-sdk/directory/reference/rest",
      auth: "oauth2_bearer",
      api_root: "https://admin.googleapis.com/admin/directory/v1",
      required_scopes: ["admin.directory.user.readonly"],
      capabilities: ["two_step_verification", "super_admins"],
      required_config: ["customer_id"],
      check_modules: ["gws_two_step_verification", "gws_super_admins"],
      registered_check_modules: ["gws_two_step_verification", "gws_super_admins"],
      configured: false,
      state: "registered",
    },
    {
      id: "jira",
      name: "Jira",
      vendor: "Atlassian",
      docs_url: "https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/",
      auth: "basic_api_token",
      api_root: "https://atlassian.net/rest/api/3",
      required_scopes: ["read:jira-work", "write:jira-work"],
      capabilities: ["change_tracking", "remediation_tickets"],
      required_config: ["site_url", "email", "project_key"],
      check_modules: ["jira_change_tracking"],
      registered_check_modules: ["jira_change_tracking"],
      configured: false,
      state: "registered",
    },
    {
      id: "slack",
      name: "Slack",
      vendor: "Slack",
      docs_url: "https://api.slack.com/methods",
      auth: "bot_token",
      api_root: "https://slack.com/api",
      required_scopes: ["team:read", "chat:write"],
      capabilities: ["workspace_security", "alerts"],
      required_config: ["alert_channel_id"],
      check_modules: ["slack_workspace_security"],
      registered_check_modules: ["slack_workspace_security"],
      configured: false,
      state: "registered",
    },
  ],
};

function createHarness(options?: { unauthenticated?: boolean }) {
  const policy = new FakePolicyApi([{ title: "Access Control Policy", status: "published" }]);
  const compliance = new FakeComplianceApi();
  const people = new FakePeopleApi();
  const risk = new FakeRiskApi();
  const program = new FakeProgramApi();
  const trust = new FakeTrustApi();
  const admin = new FakeAdminApi();
  admin.seedConnectorCredentials(
    "entra",
    { tenant_id: "11111111-2222-3333-4444-555555555555", client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
    "7c2e",
  );
  admin.seedConnectorCredentials("github", { organization: "vestra-demo" }, "9f41");
  admin.setConnectorChangeListener((providerId, row) => {
    syncFakeMvpConnector(providerId, row);
  });

  const authOverrideHandler = async (url: string, init?: RequestInit): Promise<Response> => {
    const method = (init?.method ?? "GET").toUpperCase();
    if (options?.unauthenticated && method === "GET" && url.includes("/api/v1/session")) {
      return fail("unauthenticated", "Authentication required", 401);
    }
    if (method === "GET" && url.includes("/api/v1/auth/sso/providers")) {
      return json({ providers: [] });
    }
    if (method === "GET" && url.includes("/api/v1/readiness-history")) {
      return json({ framework_id: "pci-dss-4", days: 30, history: [] });
    }
    return json({ error: "not_found" }, 404);
  };

  const fetchImpl = combinedFetch(
    [
      authOverrideHandler,
      wave2Handler,
      mvpHandler,
      admin.handler,
      policy.handler,
      compliance.handler,
      people.handler,
      risk.handler,
      program.handler,
      trust.handler,
    ],
    url => {
      if (url.startsWith("/api/dashboard")) return json(DASHBOARD_PAYLOAD);
      if (url.startsWith("/api/integrations")) return json(INTEGRATIONS_FRAMEWORK_PAYLOAD);
      if (url.startsWith("/api/health")) return json({ status: "ok", service: "vestra" });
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

  return { fetchSpy, renderAt };
}

beforeEach(() => {
  writeActingAs(null);
  resetMvpFake();
  resetWave2Fake();
  if (!Element.prototype.scrollIntoView) {
    Object.defineProperty(Element.prototype, "scrollIntoView", {
      configurable: true,
      writable: true,
      value: vi.fn(),
    });
  }
});

afterEach(() => {
  writeActingAs(null);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("Wave 2 Test 1: Vestra Product Branding", () => {
  it("renders Vestra branding on /dashboard with zero NullExpert references or em dashes", async () => {
    const { renderAt } = createHarness();
    renderAt("/dashboard");

    expect(await screen.findByRole("heading", { name: "Dashboard", level: 1 })).toBeInTheDocument();
    expect(await screen.findByRole("region", { name: "Workspace setup checklist" })).toBeInTheDocument();

    const domText = document.body.textContent ?? "";
    expect(domText).toContain("Vestra");
    expect(domText).not.toMatch(/nullexpert|fides|kelra|northstar|varve/i);
    expect(domText).not.toContain("—");
  });

  it("renders Vestra branding on /login with zero NullExpert references or em dashes", async () => {
    const { renderAt } = createHarness({ unauthenticated: true });
    renderAt("/login");

    expect(await screen.findByRole("heading", { name: "Sign in to Vestra", level: 1 })).toBeInTheDocument();
    expect(screen.getByRole("complementary", { name: "About Vestra" })).toBeInTheDocument();

    const domText = document.body.textContent ?? "";
    expect(domText).toContain("Vestra");
    expect(domText).not.toMatch(/nullexpert|fides|kelra|northstar|varve/i);
    expect(domText).not.toContain("—");
  });
});

describe("Wave 2 Test 2: 8-Connector Integrations Hub, Sync Schedules & Webhooks (/integrations)", () => {
  it("renders all 8 live connectors, saves a sync schedule, creates an inbound HMAC webhook showing its one-time secret, and sends a test Slack alert", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/integrations");

    expect(await screen.findByRole("heading", { name: "Integrations", level: 1 })).toBeInTheDocument();

    // 1. All 8 live connectors render in the Live Connectors section.
    const liveSection = await screen.findByRole("region", { name: "Live Connectors" });
    for (const name of [
      "AWS",
      "Microsoft Entra ID",
      "Okta",
      "Google Workspace",
      "GitHub",
      "Cloudflare",
      "Jira",
      "Slack",
    ]) {
      expect(within(liveSection).getByRole("heading", { name, level: 3 })).toBeInTheDocument();
    }

    // 2. Open Configure & Test drawer for GitHub and save a new sync schedule.
    const githubCard = within(liveSection)
      .getByRole("heading", { name: "GitHub", level: 3 })
      .closest(".card") as HTMLElement;
    fireEvent.click(within(githubCard).getByRole("button", { name: /Configure & Test/ }));

    const drawer = await screen.findByRole("dialog", { name: "Configure GitHub" });
    const cadenceSelect = within(drawer).getByLabelText("Sync cadence") as HTMLSelectElement;
    expect(cadenceSelect.value).toBe("daily");

    fireEvent.change(cadenceSelect, { target: { value: "hourly" } });
    fireEvent.click(within(drawer).getByRole("button", { name: /Update schedule/ }));

    expect(await screen.findByText("GitHub sync schedule updated")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/integrations/schedules/github") && init?.method === "PUT",
      ),
    ).toBe(true);

    // Close the drawer and verify the updated cadence badge on the GitHub card.
    fireEvent.click(within(drawer).getByRole("button", { name: "Close panel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Configure GitHub" })).not.toBeInTheDocument();
    });
    await waitFor(() => {
      const updatedCard = within(screen.getByRole("region", { name: "Live Connectors" }))
        .getByRole("heading", { name: "GitHub", level: 3 })
        .closest(".card") as HTMLElement;
      expect(within(updatedCard).getByText("Schedule: Hourly")).toBeInTheDocument();
    });

    // 3. Switch to Webhooks & Alerts tab.
    fireEvent.click(screen.getByRole("tab", { name: /Webhooks & Alerts/ }));
    const webhooksPanel = await screen.findByRole("region", { name: "Webhooks and Alerts" });

    // Create an inbound HMAC webhook and verify the one-time secret is shown.
    fireEvent.change(within(webhooksPanel).getByLabelText("Provider"), { target: { value: "okta" } });
    fireEvent.change(within(webhooksPanel).getByLabelText("Endpoint label"), {
      target: { value: "Okta admin role change events" },
    });
    fireEvent.click(within(webhooksPanel).getByRole("button", { name: /Create webhook/ }));

    expect(await screen.findByText("Inbound webhook created")).toBeInTheDocument();
    expect(
      await within(webhooksPanel).findByText("One-time webhook secret for Okta admin role change events"),
    ).toBeInTheDocument();
    expect(within(webhooksPanel).getByText(/vst_whsec_preview_okta_/)).toBeInTheDocument();
    expect(within(webhooksPanel).getByText("X-Vestra-Signature")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/integrations/webhooks") && init?.method === "POST",
      ),
    ).toBe(true);

    // Newly created webhook is also listed with masked secret hint.
    expect(await within(webhooksPanel).findByText("Okta admin role change events")).toBeInTheDocument();

    // 4. Send a test Slack alert and verify honest delivery status feedback.
    fireEvent.click(within(webhooksPanel).getByRole("button", { name: /Send test Slack alert/ }));

    expect(await within(webhooksPanel).findByText("Not delivered")).toBeInTheDocument();
    expect(within(webhooksPanel).getByText(/Slack connector is not configured/)).toBeInTheDocument();
    expect(within(webhooksPanel).getByRole("button", { name: "Configure Slack" })).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/integrations/alerts/slack") && init?.method === "POST",
      ),
    ).toBe(true);
  });

  it("scales to 36 live connectors with search, category, status filters, clean Planned Directory separation, mongodb-atlas mapping, and Clear credentials", async () => {
    const { fetchSpy, renderAt } = createHarness();
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);

    // Verify all 36 live provider IDs have directory entries via DIRECTORY_TO_SERVER_ID / SERVER_TO_DIRECTORY_ID.
    const live36 = [
      "entra", "github", "cloudflare", "aws", "okta", "gws", "jira", "slack",
      "gcp", "azure", "digitalocean", "vercel", "kubernetes",
      "auth0", "jumpcloud", "onelogin", "gitlab", "bitbucket", "circleci",
      "fastly", "datadog", "sentry", "snyk", "crowdstrike", "sentinelone",
      "wiz", "kandji", "jamf", "bamboohr", "rippling",
      "linear", "pagerduty", "snowflake", "mongodb_atlas", "stripe", "mcp",
    ];
    expect(DIRECTORY_TO_SERVER_ID["mongodb-atlas"]).toBe("mongodb_atlas");
    expect(DIRECTORY_TO_SERVER_ID["google-workspace"]).toBe("gws");
    expect(DIRECTORY_TO_SERVER_ID["entra-id"]).toBe("entra");
    const dirIds = new Set(integrations.map(item => item.id));
    for (const providerId of live36) {
      const dirId = toDirectoryId(providerId);
      expect(dirIds.has(dirId)).toBe(true);
      expect(toServerProviderId(dirId)).toBe(providerId);
    }

    renderAt("/integrations");
    const liveSection = await screen.findByRole("region", { name: "Live Connectors" });
    expect(within(liveSection).getByText(/36 server-backed providers powering 73 registered automated checks/)).toBeInTheDocument();

    // Planned Directory is NOT duplicated underneath Live Connectors.
    expect(screen.queryByRole("region", { name: "Planned Integration Directory" })).not.toBeInTheDocument();

    // Search directly inside Live Connectors without hiding the section.
    fireEvent.change(within(liveSection).getByPlaceholderText("Search live connectors, categories, or checks"), {
      target: { value: "MongoDB Atlas" },
    });
    expect(within(liveSection).getByRole("heading", { name: "MongoDB Atlas", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).queryByRole("heading", { name: "GitHub", level: 3 })).not.toBeInTheDocument();
    const atlasLink = within(liveSection).getByRole("link", { name: /Details/ });
    expect(atlasLink).toHaveAttribute("href", "/integrations/mongodb-atlas");

    // Clear search and filter by dynamic category + status.
    fireEvent.click(within(liveSection).getByRole("button", { name: "Clear filters" }));
    fireEvent.click(within(liveSection).getByRole("button", { name: /Data Platforms \(2\)/ }));
    expect(within(liveSection).getByRole("heading", { name: "Snowflake", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).getByRole("heading", { name: "MongoDB Atlas", level: 3 })).toBeInTheDocument();

    fireEvent.click(within(liveSection).getByRole("button", { name: "Clear filters" }));
    fireEvent.click(within(liveSection).getByRole("button", { name: /^Configured/ }));
    expect(within(liveSection).getByRole("heading", { name: "GitHub", level: 3 })).toBeInTheDocument();
    expect(within(liveSection).queryByRole("heading", { name: "Datadog", level: 3 })).not.toBeInTheDocument();

    // Open GitHub setup drawer and clear credentials via the confirmed Clear credentials button.
    const githubCard = within(liveSection)
      .getByRole("heading", { name: "GitHub", level: 3 })
      .closest(".card") as HTMLElement;
    fireEvent.click(within(githubCard).getByRole("button", { name: /Configure & Test/ }));
    const drawer = await screen.findByRole("dialog", { name: "Configure GitHub" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Clear credentials/ }));

    expect(confirmSpy).toHaveBeenCalled();
    expect(await screen.findByText("GitHub credentials cleared")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/admin/connectors/github") && init?.method === "DELETE",
      ),
    ).toBe(true);
    fireEvent.click(within(drawer).getByRole("button", { name: "Close panel" }));

    // Webhooks tab dynamically lists all 36 live providers (including Datadog & MongoDB Atlas).
    fireEvent.click(screen.getByRole("tab", { name: /Webhooks & Alerts/ }));
    const webhooksPanel = await screen.findByRole("region", { name: "Webhooks and Alerts" });
    const providerSelect = within(webhooksPanel).getByLabelText("Provider");
    expect(within(providerSelect).getByRole("option", { name: "Datadog" })).toBeInTheDocument();
    expect(within(providerSelect).getByRole("option", { name: "MongoDB Atlas" })).toBeInTheDocument();

    // Planned Directory tab excludes live connectors and shows only non-live directory entries.
    fireEvent.click(screen.getByRole("tab", { name: /Planned Directory/ }));
    const plannedSection = await screen.findByRole("region", { name: "Planned Integration Directory" });
    expect(within(plannedSection).queryByText("MongoDB Atlas")).not.toBeInTheDocument();
    expect(within(plannedSection).queryByText("GitHub")).not.toBeInTheDocument();
    expect(within(plannedSection).getByText("Heroku")).toBeInTheDocument();
  });

  it("resolves /integrations/mongodb-atlas to the live mongodb_atlas connector detail", async () => {
    const { renderAt } = createHarness();
    renderAt("/integrations/mongodb-atlas");
    expect(await screen.findByRole("heading", { name: "MongoDB Atlas", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("mongodb_atlas_network_access")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Configure & Test/ })).toBeInTheDocument();
  });

  it("filters 36 connectors on /admin/connectors and resets config state on Clear", async () => {
    const { renderAt } = createHarness();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderAt("/admin/connectors");

    expect(await screen.findByText(/all 36 server-backed Vestra connectors/)).toBeInTheDocument();
    const search = screen.getByPlaceholderText("Search connectors, categories, or checks");
    fireEvent.change(search, { target: { value: "GitHub" } });
    expect(await screen.findByRole("heading", { name: "GitHub", level: 3 })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Snowflake", level: 3 })).not.toBeInTheDocument();

    // Clear GitHub credentials and confirm its organization config input resets to empty.
    const orgInput = screen.getByDisplayValue("vestra-demo") as HTMLInputElement;
    expect(orgInput.value).toBe("vestra-demo");
    fireEvent.click(screen.getByRole("button", { name: /^Clear$/ }));

    expect(await screen.findByText("GitHub credentials cleared")).toBeInTheDocument();
    await waitFor(() => {
      expect(orgInput.value).toBe("");
    });

    // Category filter narrows cleanly to Observability & Logging.
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    fireEvent.change(screen.getByLabelText("Filter connectors by category"), {
      target: { value: "Observability & Logging" },
    });
    expect(await screen.findByRole("heading", { name: "Datadog", level: 3 })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Sentry", level: 3 })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "GitHub", level: 3 })).not.toBeInTheDocument();
  });
});

describe("Wave 2 Test 3: MCP Integrations Studio (/integrations/mcp)", () => {
  it("displays protocol 2025-03-26, client config tabs, mints and revokes a scoped vst_mcp_ token, and runs a live MCP playground tool call", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/integrations/mcp");

    expect(await screen.findByRole("heading", { name: "MCP Integrations", level: 1 })).toBeInTheDocument();

    // 1. Protocol badge and server info.
    expect(await screen.findByText("MCP 2025-03-26")).toBeInTheDocument();
    expect(screen.getByText("Vestra v2.0.0")).toBeInTheDocument();
    expect(screen.getByText("http://127.0.0.1:8000/api/v1/mcp")).toBeInTheDocument();

    // 2. Client config tabs: Claude Desktop, Cursor, Antigravity, HTTP (curl).
    const claudeTab = screen.getByRole("tab", { name: "Claude Desktop" });
    const cursorTab = screen.getByRole("tab", { name: "Cursor" });
    const antigravityTab = screen.getByRole("tab", { name: "Antigravity" });
    const httpTab = screen.getByRole("tab", { name: /HTTP/ });

    expect(claudeTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel", { name: "Claude Desktop" })).toHaveTextContent(/VESTRA_MCP_TOKEN/);

    fireEvent.click(cursorTab);
    expect(cursorTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel", { name: "Cursor" })).toHaveTextContent(/\/api\/v1\/mcp/);

    fireEvent.click(antigravityTab);
    expect(antigravityTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel", { name: "Antigravity" })).toHaveTextContent(/Bearer <YOUR_VST_MCP_TOKEN>/);

    fireEvent.click(httpTab);
    expect(httpTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tabpanel", { name: /HTTP/ })).toHaveTextContent(/curl -sS -X POST/);

    // 3. Mint a scoped MCP token and verify the one-time vst_mcp_... secret.
    fireEvent.change(screen.getByLabelText("Token name"), {
      target: { value: "Antigravity QA Agent" },
    });
    fireEvent.change(screen.getByLabelText("Scope"), {
      target: { value: "compliance_ops" },
    });
    fireEvent.change(screen.getByLabelText("Expiry"), {
      target: { value: "30" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create token/ }));

    expect(await screen.findByText("MCP token created")).toBeInTheDocument();
    const rawTokenEl = await screen.findByTestId("mcp-raw-token");
    expect(rawTokenEl.textContent).toMatch(/^vst_mcp_/);
    expect(screen.getByText("One-time MCP token: Antigravity QA Agent")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/mcp/tokens") && init?.method === "POST",
      ),
    ).toBe(true);

    // 4. Revoke the newly minted token via table action + confirmation modal.
    const tokensTable = screen.getByRole("table", { name: "Scoped Vestra MCP access tokens" });
    const mintedRow = (await within(tokensTable).findByText("Antigravity QA Agent")).closest("tr") as HTMLElement;
    expect(within(mintedRow).getByText("Active")).toBeInTheDocument();

    fireEvent.click(within(mintedRow).getByRole("button", { name: "Revoke" }));
    const revokeModal = await screen.findByRole("dialog", { name: "Revoke MCP access token" });
    fireEvent.click(within(revokeModal).getByRole("button", { name: "Revoke token" }));

    expect(await screen.findByText("MCP token revoked")).toBeInTheDocument();
    await waitFor(() => {
      const updatedRow = within(screen.getByRole("table", { name: "Scoped Vestra MCP access tokens" }))
        .getByText("Antigravity QA Agent")
        .closest("tr") as HTMLElement;
      expect(within(updatedRow).getByText("Revoked")).toBeInTheDocument();
      expect(within(updatedRow).getByRole("button", { name: "Revoke" })).toBeDisabled();
    });
    expect(screen.queryByTestId("mcp-raw-token")).not.toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => /\/api\/v1\/mcp\/tokens\/mcptok_fake_\d+\/revoke/.test(String(url)) && init?.method === "POST",
      ),
    ).toBe(true);

    // 5. Run a live tool call in the MCP Playground.
    expect(screen.getByRole("heading", { name: "Live MCP playground", level: 3 })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Method"), { target: { value: "tools/call" } });
    fireEvent.change(screen.getByLabelText("Tool"), { target: { value: "list_frameworks_readiness" } });
    fireEvent.click(screen.getByRole("button", { name: /Run MCP call/ }));

    expect(await screen.findByText("200 OK")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/mcp/playground") && init?.method === "POST",
      ),
    ).toBe(true);
    expect(screen.getByText(/"jsonrpc": "2\.0"/)).toBeInTheDocument();
    expect(screen.getByText(/"structuredContent"/)).toBeInTheDocument();
    expect(screen.getByText(/"name": "PCI DSS"/)).toBeInTheDocument();
    expect(screen.getByText(/"name": "SOC 2"/)).toBeInTheDocument();
  });

  it("gates MCP token management and playground for non-admin roles without connectors:manage", async () => {
    writeActingAs("priya-raman");
    const { renderAt } = createHarness();
    renderAt("/integrations/mcp");

    expect(await screen.findByRole("heading", { name: "MCP Integrations", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("MCP 2025-03-26")).toBeInTheDocument();
    expect(screen.getByText("Token management requires connectors:manage")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Create token/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Run MCP call/ })).not.toBeInTheDocument();
  });

  it("renders Unified MCP Studio v2: 6 client templates, 15 annotated tools with search/scope filters, 4 resource templates, and outbound mcp connector", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/integrations/mcp");

    expect(await screen.findByRole("heading", { name: "MCP Integrations", level: 1 })).toBeInTheDocument();

    // 1. Dynamic client config count covers all 6 templates including Claude Code and VS Code.
    expect(await screen.findByText("6 ready-to-paste client configs")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Claude Code" }));
    expect(screen.getByRole("tabpanel", { name: "Claude Code" })).toHaveTextContent(/"type": "http"/);
    fireEvent.click(screen.getByRole("tab", { name: "VS Code" }));
    expect(screen.getByRole("tabpanel", { name: "VS Code" })).toHaveTextContent(/"servers"/);

    // 2. Outbound federated MCP connector panel tests, saves, and syncs live.
    expect(await screen.findByText("Outbound federated MCP connector")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/MCP Server URL/), {
      target: { value: "https://mcp.acme.example/mcp" },
    });
    fireEvent.change(screen.getByLabelText("Bearer API token"), {
      target: { value: "ext_mcp_tok_9876" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Test MCP connection/ }));
    expect(await screen.findByText(/MCP probe passed/)).toBeInTheDocument();
    expect(screen.getAllByText(/acme-security-mcp/).length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: /Save MCP connector/ }));
    expect(await screen.findByText("External MCP connector saved")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Sync MCP checks/ })).toBeEnabled();
    });
    fireEvent.click(screen.getByRole("button", { name: /Sync MCP checks/ }));
    expect(await screen.findByText("External MCP sync finished")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/connectors/mcp/sync") && init?.method === "POST",
      ),
    ).toBe(true);

    // 3. Tool catalog exposes 15 tools with annotations + search/scope filtering.
    expect(screen.getByText(/15 tools, 6 resources, 4 templates, 4 prompts/)).toBeInTheDocument();
    expect(screen.getAllByText("readOnlyHint").length).toBeGreaterThanOrEqual(11);
    fireEvent.change(screen.getByPlaceholderText("Search MCP tools"), {
      target: { value: "list_common_controls" },
    });
    expect(screen.getByText("list_common_controls")).toBeInTheDocument();
    expect(screen.queryByText("trigger_connector_sync")).not.toBeInTheDocument();

    // 4. Resources tab renders both 6 static resources and 4 parameterized URI templates.
    fireEvent.click(screen.getByRole("tab", { name: /Resources/ }));
    expect(await screen.findByText("Parameterized resource templates")).toBeInTheDocument();
    expect(screen.getByText("vestra://connectors/{provider_id}")).toBeInTheDocument();
    expect(screen.getByText("vestra://common-controls/{code}")).toBeInTheDocument();
  });
});

describe("Wave 2 Test 4: Cross-Framework Common Controls (/common-controls)", () => {
  it("seeds default mappings, displays cross-framework PCI DSS and SOC 2 badges, and opens the detail drawer", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/common-controls");

    expect(await screen.findByRole("heading", { name: "Common controls", level: 1 })).toBeInTheDocument();

    // Initially 4 canonical controls are present; clicking Seed default mappings adds the remaining 6.
    expect(await screen.findByText("4 of 4 common controls")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Seed default mappings/ }));

    expect(await screen.findByText("Default mappings seeded")).toBeInTheDocument();
    expect(await screen.findByText("10 of 10 common controls")).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/common-controls/seed") && init?.method === "POST",
      ),
    ).toBe(true);

    // Verify cross-framework PCI DSS v4.0.1 and SOC 2 badges render on a common control row.
    const table = screen.getByRole("table", { name: "Cross-framework common controls" });
    const mfaRow = within(table).getByText("CC-IAM-01").closest("tr") as HTMLElement;
    expect(within(mfaRow).getByText("Multi-Factor Authentication Enforcement")).toBeInTheDocument();
    expect(within(mfaRow).getByText("PCI DSS v4.0.1")).toBeInTheDocument();
    expect(within(mfaRow).getByText("SOC 2")).toBeInTheDocument();

    // Open the detail drawer by clicking the row.
    fireEvent.click(mfaRow);

    const drawer = await screen.findByRole("dialog", {
      name: /CC-IAM-01: Multi-Factor Authentication Enforcement/,
    });
    expect(within(drawer).getAllByText("PCI DSS v4.0.1").length).toBeGreaterThanOrEqual(1);
    expect(within(drawer).getAllByText("SOC 2").length).toBeGreaterThanOrEqual(1);
    expect(within(drawer).getByText("Linked framework requirements")).toBeInTheDocument();
    expect(within(drawer).getByText("8.4.2")).toBeInTheDocument();
    expect(within(drawer).getByText("CC6.1")).toBeInTheDocument();
    expect(within(drawer).getByText("entra_mfa_coverage")).toBeInTheDocument();
    expect(within(drawer).getByText("Shared proving artifacts")).toBeInTheDocument();
  });
});

describe("Wave 2 Test 5: Monitoring Ticketing & Slack Alerts (/monitoring)", () => {
  it("opens a test detail drawer, creates a remediation ticket with honest sync feedback, and sends a Slack alert with honest delivery feedback", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/monitoring");

    expect(await screen.findByRole("heading", { name: "Monitoring", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Unified automated tests" });

    // Open test detail drawer for a failing live check.
    const mfaRow = within(table).getByText("Entra ID MFA registration coverage").closest("tr") as HTMLElement;
    fireEvent.click(within(mfaRow).getByRole("button", { name: "Inspect" }));

    const drawer = await screen.findByRole("dialog", { name: "Entra ID MFA registration coverage" });

    // 1. Click "Create remediation ticket" and submit the form.
    fireEvent.click(within(drawer).getByRole("button", { name: /Create remediation ticket/ }));
    expect(await within(drawer).findByText("New remediation ticket")).toBeInTheDocument();

    fireEvent.change(within(drawer).getByLabelText("Ticket title"), {
      target: { value: "Remediate missing MFA for Jordan Patel" },
    });
    fireEvent.click(within(drawer).getByRole("button", { name: "Submit ticket" }));

    // Honest feedback: tracked internally in Vestra because Jira connector is not configured.
    expect(
      await within(drawer).findByText(/Tracked internally in Vestra \(Jira connector is not configured\)\./),
    ).toBeInTheDocument();
    const ticketsRegion = within(drawer).getByRole("region", { name: "Remediation tickets" });
    expect(within(ticketsRegion).getAllByText(/VST-000003/).length).toBeGreaterThanOrEqual(1);
    expect(ticketsRegion).toHaveTextContent("Remediate missing MFA for Jordan Patel");
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/remediation-tickets") && init?.method === "POST",
      ),
    ).toBe(true);

    // 2. Click "Send Slack alert" and verify honest delivery feedback.
    fireEvent.click(within(drawer).getByRole("button", { name: /Send Slack alert/ }));

    expect(await within(drawer).findByText("Slack connector is not configured")).toBeInTheDocument();
    expect(within(drawer).getByRole("link", { name: "Configure Slack" })).toHaveAttribute("href", "/integrations");
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/integrations/alerts/slack") && init?.method === "POST",
      ),
    ).toBe(true);
  });

  it("keeps demo-only test remediation tickets strictly internal and badged as demo", async () => {
    const { fetchSpy, renderAt } = createHarness();
    renderAt("/monitoring");

    const table = await screen.findByRole("table", { name: "Unified automated tests" });
    const cfRow = within(table).getByText("Cloudflare zones enforce TLS 1.2 or higher").closest("tr") as HTMLElement;
    expect(within(cfRow).getByText("Demo only")).toBeInTheDocument();

    fireEvent.click(within(cfRow).getByRole("button", { name: "Inspect" }));
    const drawer = await screen.findByRole("dialog", { name: "Cloudflare zones enforce TLS 1.2 or higher" });

    fireEvent.click(within(drawer).getByRole("button", { name: /Create remediation ticket/ }));
    expect(await within(drawer).findByText("Demo (internal only)")).toBeInTheDocument();
    expect(
      within(drawer).getByText(/Demo or sample test: this ticket is tracked internally in Vestra and will not push to Jira\./),
    ).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole("button", { name: "Submit ticket" }));
    expect(await within(drawer).findByText(/Demo ticket tracked internally in Vestra\./)).toBeInTheDocument();
    expect(
      fetchSpy.mock.calls.some(
        ([url, init]) => String(url).includes("/api/v1/remediation-tickets") && init?.method === "POST",
      ),
    ).toBe(true);
  });
});
