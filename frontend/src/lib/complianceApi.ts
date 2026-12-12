import { z } from "zod";
import { controlCheckModulesSchema, controlChecksSchema, controlMonitorsSchema } from "./controlSchemas";

const API_ENDPOINTS = Object.freeze({
  health: "/api/health",
  dashboard: "/api/dashboard",
  integrations: "/api/integrations",
  runChecks: "/api/checks/run",
} as const);

const rootQueryKey = ["compliance"] as const;

export const complianceQueryKeys = Object.freeze({
  all: rootQueryKey,
  health: [...rootQueryKey, "health"] as const,
  dashboard: [...rootQueryKey, "dashboard"] as const,
  integrations: [...rootQueryKey, "integrations"] as const,
  checkRuns: [...rootQueryKey, "check-runs"] as const,
});

export const complianceMutationKeys = Object.freeze({
  runDemoChecks: [...rootQueryKey, "checks", "run", "demo"] as const,
});

const demoCheckRunRequest = Object.freeze({ mode: "demo" as const });

const nonNegativeIntegerSchema = z.number().int().nonnegative();
const percentageSchema = z.number().min(0).max(100);
const timestampSchema = z.string().min(1).max(80);
const checkStatusSchema = z.enum(["pass", "fail", "check_failed"]);
const controlStateSchema = z.enum([
  "pass",
  "fail",
  "check_failed",
  "stale",
  "not_monitored",
  "manual",
]);

function redactSensitiveText(value: string): string {
  return value
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]")
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, "[redacted token]")
    .replace(
      /\b(client[ _-]?secret|api[ _-]?key|access[ _-]?token|refresh[ _-]?token|password|authorization|cookie)\b\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi,
      (_match, label: string) => `${label}=[redacted]`,
    )
    .slice(0, 500);
}

const safeErrorTextSchema = z.string().min(1).max(2_000).transform(redactSensitiveText);

const complianceHealthSchema = z.object({
  status: z.literal("ok"),
  service: z.string().min(1).max(80),
});

const dashboardMetricsSchema = z.object({
  total_controls: nonNegativeIntegerSchema,
  automated_capable: nonNegativeIntegerSchema,
  monitored_controls: nonNegativeIntegerSchema,
  automated_coverage_percent: percentageSchema,
  monitor_health_percent: percentageSchema,
  manual_controls: nonNegativeIntegerSchema,
  attention_controls: nonNegativeIntegerSchema,
});

const dashboardStateCountsSchema = z.object({
  pass: nonNegativeIntegerSchema,
  fail: nonNegativeIntegerSchema,
  check_failed: nonNegativeIntegerSchema,
  stale: nonNegativeIntegerSchema,
  not_monitored: nonNegativeIntegerSchema,
  manual: nonNegativeIntegerSchema,
});

const latestControlResultSchema = z.object({
  state: controlStateSchema,
  status: checkStatusSchema,
  checked_at: timestampSchema,
  summary: z.string().max(2_000),
  error: safeErrorTextSchema.nullable(),
  evidence_sha256: z.string().min(1).max(128),
});

const dashboardControlSchema = z.object({
  control_id: z.string().min(1).max(120),
  summary: z.string().min(1).max(2_000),
  status: z.enum(["automatable", "hybrid", "manual"]),
  check_module: z.string().min(1).max(160).nullable(),
  // Every module mapped to this control with its own result, and the monitors
  // that cover it. Empty until the server reports them.
  check_modules: controlCheckModulesSchema,
  checks: controlChecksSchema,
  monitors: controlMonitorsSchema,
  notes: z.string().max(4_000),
  state: controlStateSchema,
  latest: latestControlResultSchema.nullable(),
  // Present only on requirements the standard flags. Absent means neither.
  future_dated: z.boolean().optional(),
  new_in_v4: z.boolean().optional(),
});

/**
 * What the catalog says about the published standard itself.
 *
 * This is the one place the product learns which version of PCI DSS it is
 * modelling, so updating the catalog files under `catalogs/` (e.g.
 * `catalogs/pci_dss.json`) updates every surface.
 * Optional throughout, because a catalog that has not declared it yet must not
 * break the dashboard.
 */
const standardMetaSchema = z.object({
  framework: z.string().max(120),
  framework_full_name: z.string().max(200).optional(),
  version: z.string().max(200),
  version_published: z.string().max(40).optional(),
  publisher: z.string().max(200).optional(),
  source_url: z.string().max(600).optional(),
  retired_versions: z.array(z.object({
    version: z.string().max(200),
    retired_on: z.string().max(40),
  })).max(20).optional(),
  future_dated_requirements_effective_on: z.string().max(40).optional(),
  note: z.string().max(2_000).optional(),
  scope_note: z.string().max(2_000).optional(),
  announcements: z.array(z.object({
    date: z.string().max(40),
    title: z.string().max(300),
    detail: z.string().max(2_000),
    url: z.string().max(600),
  })).max(50).optional(),
});

const dashboardFamilySchema = z.object({
  id: z.string().min(1).max(120),
  number: z.string().min(1).max(120),
  title: z.string().min(1).max(500),
  phase: z.string().min(1).max(120),
  controls: z.array(dashboardControlSchema),
  attention: nonNegativeIntegerSchema,
});

const recentCheckRunSchema = z.object({
  id: nonNegativeIntegerSchema,
  run_key: z.string().min(1).max(200),
  trigger: z.enum(["manual", "scheduled", "webhook", "demo"]),
  started_at: timestampSchema,
  finished_at: timestampSchema.nullable(),
  status: z.enum(["running", "completed", "completed_with_errors"]),
  checks_attempted: nonNegativeIntegerSchema,
  checks_completed: nonNegativeIntegerSchema,
});

const recentEvidenceSnapshotSchema = z.object({
  id: nonNegativeIntegerSchema,
  run_id: nonNegativeIntegerSchema,
  is_demo: z.boolean().optional(),
  review_due_at: timestampSchema.optional(),
  resource_findings: z.array(z.object({
    resource: z.string().max(200).transform(redactSensitiveText),
    reason: z.string().max(400).transform(redactSensitiveText),
  })).max(50).optional(),
  control_id: z.string().min(1).max(120),
  check_module: z.string().min(1).max(160),
  status: checkStatusSchema,
  checked_at: timestampSchema,
  evidence_sha256: z.string().min(1).max(128),
  error: safeErrorTextSchema.nullable(),
  summary: z.string().max(2_000),
  expected_interval_hours: nonNegativeIntegerSchema,
  stale_after_hours: nonNegativeIntegerSchema,
  created_at: timestampSchema,
});

/** A declared provider integration. Never carries a credential value. */
const integrationProviderSchema = z.object({
  id: z.string().min(1).max(60),
  name: z.string().min(1).max(120),
  vendor: z.string().min(1).max(160),
  docs_url: z.string().url().startsWith("https://"),
  auth: z.string().min(1).max(80),
  api_root: z.string().min(8).max(300).startsWith("https://"),
  required_scopes: z.array(z.string().max(120)).max(60),
  capabilities: z.array(z.string().max(120)).max(60),
  required_config: z.array(z.string().max(80)).max(30),
  check_modules: z.array(z.string().max(120)).max(100),
  registered_check_modules: z.array(z.string().max(120)).max(100),
  configured: z.boolean(),
  state: z.enum(["declared_only", "registered", "configured", "check_failed", "verified"]),
});

const integrationFrameworkSchema = z.object({
  providers: z.array(integrationProviderSchema).max(200),
  registered_check_modules: z.array(z.string().max(120)).max(500),
  generated_at: z.string().max(80),
});

const complianceDashboardSchema = z.object({
  generated_at: timestampSchema,
  meta: standardMetaSchema.optional(),
  metrics: dashboardMetricsSchema,
  state_counts: dashboardStateCountsSchema,
  families: z.array(dashboardFamilySchema),
  controls: z.array(dashboardControlSchema),
  alerts: z.array(dashboardControlSchema),
  evidence_count: nonNegativeIntegerSchema,
  // Of evidence_count, the snapshots demo runs recorded (prove nothing). Optional for older servers.
  demo_evidence_count: nonNegativeIntegerSchema.optional(),
  recent_runs: z.array(recentCheckRunSchema),
  recent_snapshots: z.array(recentEvidenceSnapshotSchema),
  mode: z.string().min(1).max(80),
});

const checkRunResultSchema = z.object({
  control_id: z.string().min(1).max(120),
  check_module: z.string().min(1).max(160),
  status: checkStatusSchema,
  checked_at: timestampSchema,
  error: safeErrorTextSchema.nullable(),
  summary: z.string().max(2_000),
});

const demoCheckRunResponseSchema = z.object({
  outcome: z.object({
    run: z.object({
      id: nonNegativeIntegerSchema,
      run_key: z.string().min(1).max(200),
      started_at: timestampSchema,
    }),
    results: z.array(checkRunResultSchema),
    has_errors: z.boolean(),
  }),
  dashboard: complianceDashboardSchema,
});

export type ComplianceHealth = z.infer<typeof complianceHealthSchema>;
export type DashboardMetrics = z.infer<typeof dashboardMetricsSchema>;
export type DashboardStateCounts = z.infer<typeof dashboardStateCountsSchema>;
export type DashboardControl = z.infer<typeof dashboardControlSchema>;
export type StandardMeta = z.infer<typeof standardMetaSchema>;
export type DashboardFamily = z.infer<typeof dashboardFamilySchema>;
export type RecentCheckRun = z.infer<typeof recentCheckRunSchema>;
export type RecentEvidenceSnapshot = z.infer<typeof recentEvidenceSnapshotSchema>;
export type ComplianceDashboard = z.infer<typeof complianceDashboardSchema>;
export type IntegrationProvider = z.infer<typeof integrationProviderSchema>;
export type IntegrationFramework = z.infer<typeof integrationFrameworkSchema>;
export type CheckRunResult = z.infer<typeof checkRunResultSchema>;
export type DemoCheckRunResponse = z.infer<typeof demoCheckRunResponseSchema>;

export type ComplianceApiErrorKind =
  | "cancelled"
  | "network"
  | "http"
  | "invalid-json"
  | "invalid-response";

export class ComplianceApiError extends Error {
  readonly kind: ComplianceApiErrorKind;
  readonly endpoint: string;
  readonly status: number | undefined;

  constructor(
    kind: ComplianceApiErrorKind,
    message: string,
    endpoint: string,
    status?: number,
  ) {
    super(message);
    this.name = "ComplianceApiError";
    this.kind = kind;
    this.endpoint = endpoint;
    this.status = status;
  }
}

export interface ComplianceRequestOptions {
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

export interface FetchComplianceDashboardOptions extends ComplianceRequestOptions {
  /** Framework id from `available_frameworks` (e.g. "pci-dss-4", "soc2"). Omit for the API's default. */
  framework?: string;
}

const serverErrorSchema = z.object({ error: safeErrorTextSchema });

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException
    ? error.name === "AbortError"
    : typeof error === "object" && error !== null && "name" in error && error.name === "AbortError";
}

function validationSummary(error: z.ZodError): string {
  return error.issues
    .slice(0, 3)
    .map((issue) => {
      const path = issue.path.length ? issue.path.map(String).join(".") : "response";
      return `${path}: ${issue.message}`;
    })
    .join("; ");
}

async function requestJson<TSchema extends z.ZodType>(
  endpoint: string,
  method: "GET" | "POST",
  schema: TSchema,
  options: ComplianceRequestOptions,
  body?: typeof demoCheckRunRequest,
): Promise<z.infer<TSchema>> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  let response: Response;

  try {
    response = await fetchImpl(endpoint, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers: body
        ? { Accept: "application/json", "Content-Type": "application/json" }
        : { Accept: "application/json" },
      ...(options.signal ? { signal: options.signal } : {}),
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
  } catch (error) {
    if (isAbortError(error)) {
      throw new ComplianceApiError(
        "cancelled",
        `The Vestra API request to ${endpoint} was cancelled.`,
        endpoint,
      );
    }
    throw new ComplianceApiError(
      "network",
      `Unable to reach the Vestra API for ${method} ${endpoint}. Confirm that the API is running on port 5001.`,
      endpoint,
    );
  }

  const responseText = await response.text();
  let payload: unknown;

  try {
    payload = responseText ? JSON.parse(responseText) : undefined;
  } catch {
    if (!response.ok) {
      throw new ComplianceApiError(
        "http",
        `Vestra API request ${method} ${endpoint} failed with HTTP ${response.status}.`,
        endpoint,
        response.status,
      );
    }
    throw new ComplianceApiError(
      "invalid-json",
      `Vestra API returned unreadable JSON for ${method} ${endpoint}.`,
      endpoint,
      response.status,
    );
  }

  if (!response.ok) {
    const serverError = serverErrorSchema.safeParse(payload);
    const detail = serverError.success ? ` ${serverError.data.error}` : "";
    throw new ComplianceApiError(
      "http",
      `Vestra API request ${method} ${endpoint} failed with HTTP ${response.status}.${detail}`,
      endpoint,
      response.status,
    );
  }

  const parsed = schema.safeParse(payload);
  if (!parsed.success) {
    throw new ComplianceApiError(
      "invalid-response",
      `Vestra API returned an unexpected response for ${method} ${endpoint}. ${validationSummary(parsed.error)}`,
      endpoint,
      response.status,
    );
  }

  return parsed.data;
}

export function fetchComplianceHealth(
  options: ComplianceRequestOptions = {},
): Promise<ComplianceHealth> {
  return requestJson(API_ENDPOINTS.health, "GET", complianceHealthSchema, options);
}

export function fetchComplianceDashboard(
  options: FetchComplianceDashboardOptions = {},
): Promise<ComplianceDashboard> {
  const endpoint = options.framework
    ? `${API_ENDPOINTS.dashboard}?framework=${encodeURIComponent(options.framework)}`
    : API_ENDPOINTS.dashboard;
  return requestJson(endpoint, "GET", complianceDashboardSchema, options);
}

export function fetchIntegrationFramework(
  options: ComplianceRequestOptions = {},
): Promise<IntegrationFramework> {
  return requestJson(API_ENDPOINTS.integrations, "GET", integrationFrameworkSchema, options);
}

export function runDemoComplianceChecks(
  options: ComplianceRequestOptions = {},
): Promise<DemoCheckRunResponse> {
  return requestJson(
    API_ENDPOINTS.runChecks,
    "POST",
    demoCheckRunResponseSchema,
    options,
    demoCheckRunRequest,
  );
}
