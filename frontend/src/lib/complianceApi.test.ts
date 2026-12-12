import { describe, expect, it, vi } from "vitest";
import {
  ComplianceApiError,
  complianceMutationKeys,
  complianceQueryKeys,
  fetchComplianceDashboard,
  fetchComplianceHealth,
  fetchIntegrationFramework,
  runDemoComplianceChecks,
} from "./complianceApi";

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function mockFetch(payload: unknown, status = 200) {
  const spy = vi.fn((_input: RequestInfo | URL, _init?: RequestInit) =>
    Promise.resolve(jsonResponse(payload, status)),
  );
  return { spy, fetchImpl: spy as unknown as typeof fetch };
}

function controlFixture() {
  return {
    control_id: "8.4.2",
    summary: "MFA is registered for active accounts",
    status: "automatable",
    check_module: "entra_mfa_coverage",
    notes: "Collected from the local demo provider",
    state: "fail",
    latest: {
      state: "fail",
      status: "fail",
      checked_at: "2026-08-20T04:00:00Z",
      summary: "One privileged account requires MFA",
      error: null,
      evidence_sha256: "a".repeat(64),
      access_token: "must-not-survive-validation",
    },
  };
}

function dashboardFixture() {
  const control = controlFixture();
  return {
    generated_at: "2026-08-20T04:01:00Z",
    metrics: {
      total_controls: 25,
      automated_capable: 5,
      monitored_controls: 1,
      automated_coverage_percent: 4,
      monitor_health_percent: 0,
      manual_controls: 12,
      attention_controls: 1,
    },
    state_counts: {
      pass: 0,
      fail: 1,
      check_failed: 0,
      stale: 0,
      not_monitored: 4,
      manual: 20,
    },
    families: [{
      id: "req_8",
      number: "8",
      title: "Identify users and authenticate access",
      phase: "mvp_active",
      controls: [control],
      attention: 1,
    }],
    controls: [control],
    alerts: [control],
    evidence_count: 1,
    recent_runs: [{
      id: 1,
      run_key: "demo-2026-08-20",
      trigger: "demo",
      started_at: "2026-08-20T04:00:00Z",
      finished_at: "2026-08-20T04:00:02Z",
      status: "completed",
      checks_attempted: 1,
      checks_completed: 1,
    }],
    recent_snapshots: [{
      id: 1,
      run_id: 1,
      control_id: "8.4.2",
      check_module: "entra_mfa_coverage",
      status: "fail",
      checked_at: "2026-08-20T04:00:01Z",
      evidence_path: "/private/path/that-must-not-survive-validation.json",
      evidence_sha256: "a".repeat(64),
      error: null,
      summary: "One privileged account requires MFA",
      expected_interval_hours: 24,
      stale_after_hours: 48,
      created_at: "2026-08-20T04:00:01Z",
    }],
    mode: "local",
    client_secret: "must-not-survive-validation",
  };
}

describe("compliance API", () => {
  it("exports stable keys for queries and mutations", () => {
    expect(complianceQueryKeys.health).toEqual(["compliance", "health"]);
    expect(complianceQueryKeys.dashboard).toEqual(["compliance", "dashboard"]);
    expect(complianceMutationKeys.runDemoChecks).toEqual([
      "compliance",
      "checks",
      "run",
      "demo",
    ]);
    expect(Object.isFrozen(complianceQueryKeys)).toBe(true);
  });

  it("validates health and strips unknown fields", async () => {
    const { spy, fetchImpl } = mockFetch({
      status: "ok",
      service: "nullexpert",
      api_key: "must-not-survive-validation",
    });

    const result = await fetchComplianceHealth({ fetchImpl });

    expect(result).toEqual({ status: "ok", service: "nullexpert" });
    expect(result).not.toHaveProperty("api_key");
    expect(spy).toHaveBeenCalledWith(
      "/api/health",
      expect.objectContaining({ method: "GET", cache: "no-store" }),
    );
  });

  it("validates the current dashboard shape without retaining paths or secrets", async () => {
    const { fetchImpl } = mockFetch(dashboardFixture());

    const result = await fetchComplianceDashboard({ fetchImpl });

    expect(result.metrics.total_controls).toBe(25);
    expect(result.recent_snapshots[0]).not.toHaveProperty("evidence_path");
    expect(result.controls[0]?.latest).not.toHaveProperty("access_token");
    expect(result).not.toHaveProperty("client_secret");
  });

  it("accepts webhook-triggered check runs in dashboard recent_runs", async () => {
    const fixture = dashboardFixture();
    fixture.recent_runs = [
      {
        id: 2,
        run_key: "webhook-github-2026-08-20",
        trigger: "webhook",
        started_at: "2026-08-20T04:05:00Z",
        finished_at: "2026-08-20T04:05:03Z",
        status: "completed",
        checks_attempted: 4,
        checks_completed: 4,
      },
      ...fixture.recent_runs,
    ];
    const { fetchImpl } = mockFetch(fixture);

    const result = await fetchComplianceDashboard({ fetchImpl });

    expect(result.recent_runs[0]?.trigger).toBe("webhook");
    expect(result.recent_runs[0]?.run_key).toBe("webhook-github-2026-08-20");
    expect(result.recent_runs[1]?.trigger).toBe("demo");
  });

  it("posts only demo mode and strips raw check evidence", async () => {
    const response = {
      outcome: {
        run: {
          id: 2,
          run_key: "demo-2026-08-20-second",
          started_at: "2026-08-20T04:02:00Z",
        },
        results: [{
          control_id: "8.4.2",
          check_module: "entra_mfa_coverage",
          status: "pass",
          checked_at: "2026-08-20T04:02:01Z",
          evidence: { access_token: "must-not-survive-validation" },
          error: null,
          summary: "All active accounts have MFA registered",
        }],
        has_errors: false,
      },
      dashboard: dashboardFixture(),
    };
    const { spy, fetchImpl } = mockFetch(response);

    const result = await runDemoComplianceChecks({ fetchImpl });

    expect(spy).toHaveBeenCalledWith(
      "/api/checks/run",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ mode: "demo" }),
      }),
    );
    expect(result.outcome.results[0]).not.toHaveProperty("evidence");
  });

  it("returns readable validation and redacted HTTP errors", async () => {
    const invalid = mockFetch({ status: "down", service: "nullexpert" });
    await expect(fetchComplianceHealth({ fetchImpl: invalid.fetchImpl })).rejects.toMatchObject({
      name: "ComplianceApiError",
      kind: "invalid-response",
      endpoint: "/api/health",
    } satisfies Partial<ComplianceApiError>);

    const failed = mockFetch(
      { error: "authorization=Bearer-example client_secret=not-for-the-ui" },
      500,
    );
    await expect(fetchComplianceHealth({ fetchImpl: failed.fetchImpl })).rejects.toMatchObject({
      kind: "http",
      status: 500,
      message: expect.not.stringContaining("not-for-the-ui"),
    });
  });

  it("accepts all live backend provider auth kinds and templated https api_root URLs", async () => {
    const payload = {
      generated_at: "2026-08-20T04:01:00Z",
      registered_check_modules: [
        "entra_mfa_coverage",
        "aws_iam_mfa_root",
        "okta_mfa_enforcement",
        "gws_two_step_verification",
        "jira_change_tracking",
        "slack_workspace_security",
      ],
      providers: [
        {
          id: "aws",
          name: "AWS",
          vendor: "Amazon Web Services",
          docs_url: "https://docs.aws.amazon.com/IAM/latest/APIReference/",
          auth: "aws_sigv4",
          api_root: "https://iam.amazonaws.com",
          required_scopes: ["iam:GetAccountSummary"],
          capabilities: ["read_iam"],
          required_config: ["region"],
          check_modules: ["aws_iam_mfa_root"],
          registered_check_modules: ["aws_iam_mfa_root"],
          configured: false,
          state: "registered",
          secret_access_key: "must-not-survive-validation",
        },
        {
          id: "okta",
          name: "Okta",
          vendor: "Okta",
          docs_url: "https://developer.okta.com/docs/api/",
          auth: "ssws_or_bearer",
          api_root: "https://{domain}/api/v1",
          required_scopes: ["okta.users.read"],
          capabilities: ["read_users"],
          required_config: ["domain"],
          check_modules: ["okta_mfa_enforcement"],
          registered_check_modules: ["okta_mfa_enforcement"],
          configured: false,
          state: "registered",
        },
        {
          id: "gws",
          name: "Google Workspace",
          vendor: "Google",
          docs_url: "https://developers.google.com/admin-sdk/directory",
          auth: "oauth2_bearer",
          api_root: "https://admin.googleapis.com/admin/directory/v1",
          required_scopes: ["https://www.googleapis.com/auth/admin.directory.user.readonly"],
          capabilities: ["read_users"],
          required_config: ["customer_id"],
          check_modules: ["gws_two_step_verification"],
          registered_check_modules: ["gws_two_step_verification"],
          configured: false,
          state: "registered",
        },
        {
          id: "jira",
          name: "Jira",
          vendor: "Atlassian",
          docs_url: "https://developer.atlassian.com/cloud/jira/platform/rest/v3/",
          auth: "basic_token",
          api_root: "https://{domain}/rest/api/3",
          required_scopes: ["read:jira-work"],
          capabilities: ["read_issues"],
          required_config: ["domain", "email"],
          check_modules: ["jira_change_tracking"],
          registered_check_modules: ["jira_change_tracking"],
          configured: false,
          state: "registered",
        },
      ],
    };

    const { fetchImpl } = mockFetch(payload);
    const result = await fetchIntegrationFramework({ fetchImpl });

    expect(result.providers).toHaveLength(4);
    expect(result.providers.map(p => p.auth)).toEqual([
      "aws_sigv4",
      "ssws_or_bearer",
      "oauth2_bearer",
      "basic_token",
    ]);
    expect(result.providers[1]?.api_root).toBe("https://{domain}/api/v1");
    expect(result.providers[0]).not.toHaveProperty("secret_access_key");
  });
});
