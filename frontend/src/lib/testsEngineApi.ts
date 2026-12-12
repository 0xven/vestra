/**
 * Typed client for the Unified Continuous Tests Engine and background jobs API.
 *
 * Every response is validated with Zod before reaching components so backend
 * contract changes surface cleanly.
 */

import { z } from "zod";
import { request } from "./appApi";

export const TEST_KINDS = ["vendor_check", "internal_monitor"] as const;
export const TEST_STATUSES = [
  "passing",
  "failing",
  "check_failed",
  "stale",
  "snoozed",
  "awaiting_first_run",
  "no_data",
] as const;
export const ENTITY_STATUSES = ["passing", "failing", "snoozed"] as const;
export const JOB_STATUSES = ["queued", "running", "succeeded", "failed", "cancelled"] as const;

const testKindSchema = z.enum(TEST_KINDS);
const testStatusSchema = z.enum(TEST_STATUSES);
const entityStatusSchema = z.enum(ENTITY_STATUSES);
const jobStatusSchema = z.enum(JOB_STATUSES);

const mappedControlSchema = z.object({
  framework: z.string().min(1).max(120),
  control_id: z.string().min(1).max(120),
});

const entityExceptionSummarySchema = z.object({
  id: z.string().min(1).max(80),
  reason: z.string().max(1200),
  expires_at: z.string().max(80),
  created_by_name: z.string().max(200),
  created_at: z.string().max(80),
});

const testEntitySchema = z.object({
  resource_key: z.string().min(1).max(260),
  resource_type: z.string().max(100),
  external_id: z.string().max(220),
  resource_label: z.string().max(260),
  status: entityStatusSchema,
  reason: z.string().max(500),
  metadata: z.record(z.string(), z.unknown()).optional().default({}),
  exception: entityExceptionSummarySchema.optional(),
});

const testExceptionSchema = z.object({
  id: z.string().min(1).max(80),
  org_id: z.string().max(80),
  test_id: z.string().min(1).max(160),
  resource_key: z.string().min(1).max(260),
  resource_label: z.string().max(260),
  reason: z.string().max(1200),
  created_by_user_id: z.string().max(80).nullable(),
  created_by_name: z.string().max(200),
  created_at: z.string().max(80),
  expires_at: z.string().max(80),
  revoked_at: z.string().max(80).nullable(),
  revoked_by_user_id: z.string().max(80).nullable(),
  revoked_by_name: z.string().max(200).nullable(),
  is_revoked: z.boolean(),
  is_expired: z.boolean(),
  is_active: z.boolean(),
});

const recentModuleSnapshotSchema = z.object({
  id: z.number().int(),
  run_id: z.number().int(),
  control_id: z.string().max(120),
  check_module: z.string().max(160),
  status: z.enum(["pass", "fail", "check_failed"]),
  checked_at: z.string().max(80),
  summary: z.string().max(2000).nullable().optional(),
  error: z.string().max(2000).nullable().optional(),
  evidence_sha256: z.string().max(128).nullable().optional(),
  stale_after_hours: z.number().int().nullable().optional(),
  run_trigger: z.string().max(40).optional(),
  is_demo: z.boolean(),
});

const unifiedTestSchema = z.object({
  id: z.string().min(1).max(160),
  kind: testKindSchema,
  title: z.string().min(1).max(300),
  description: z.string().max(2000),
  category: z.string().max(120),
  provider: z.string().max(80),
  status: testStatusSchema,
  is_demo_only: z.boolean(),
  sample_based: z.boolean(),
  counts_as_proof: z.boolean(),
  controls: z.array(mappedControlSchema).max(100),
  last_run_at: z.string().max(80).nullable(),
  stale_after_hours: z.number().int().nullable(),
  sla_hours: z.number().int().positive(),
  passing_count: z.number().int().nonnegative(),
  failing_count: z.number().int().nonnegative(),
  snoozed_count: z.number().int().nonnegative(),
  active_exception_count: z.number().int().nonnegative(),
  total_count: z.number().int().nonnegative(),
  remediation_steps: z.array(z.string().max(1000)).max(20),
  entities: z.array(testEntitySchema).max(250),
  summary: z.string().max(2000),
  latest_snapshot_id: z.number().int().nullable(),
});

const unifiedTestDetailSchema = unifiedTestSchema.extend({
  exceptions: z.array(testExceptionSchema).max(500),
  recent_snapshots: z.array(recentModuleSnapshotSchema).max(100),
});

const unifiedTestsSummarySchema = z.object({
  total: z.number().int().nonnegative(),
  proof_count: z.number().int().nonnegative(),
  passing: z.number().int().nonnegative(),
  failing: z.number().int().nonnegative(),
  check_failed: z.number().int().nonnegative(),
  stale: z.number().int().nonnegative(),
  snoozed: z.number().int().nonnegative(),
  awaiting_first_run: z.number().int().nonnegative(),
  no_data: z.number().int().nonnegative(),
});

const backgroundJobSchema = z.object({
  id: z.string().min(1).max(80),
  org_id: z.string().max(80),
  kind: z.string().min(1).max(120),
  payload: z.record(z.string(), z.unknown()),
  status: jobStatusSchema,
  result: z.record(z.string(), z.unknown()).nullable(),
  error: z.string().max(2500).nullable(),
  created_by_user_id: z.string().max(80).nullable(),
  created_at: z.string().max(80),
  started_at: z.string().max(80).nullable(),
  finished_at: z.string().max(80).nullable(),
  run_at: z.string().max(80),
  attempts: z.number().int().nonnegative(),
  max_attempts: z.number().int().positive(),
  locked_by: z.string().max(160).nullable(),
  locked_until: z.string().max(80).nullable(),
});

const unifiedTestsListEnvelope = z.object({
  tests: z.array(unifiedTestSchema).max(500),
  summary: unifiedTestsSummarySchema,
});
const unifiedTestDetailEnvelope = z.object({ test: unifiedTestDetailSchema });
const jobEnvelope = z.object({ job: backgroundJobSchema });
const exceptionEnvelope = z.object({ exception: testExceptionSchema });

export type TestKind = z.infer<typeof testKindSchema>;
export type TestStatus = z.infer<typeof testStatusSchema>;
export type EntityStatus = z.infer<typeof entityStatusSchema>;
export type JobStatus = z.infer<typeof jobStatusSchema>;
export type MappedControl = z.infer<typeof mappedControlSchema>;
export type TestEntity = z.infer<typeof testEntitySchema>;
export type TestException = z.infer<typeof testExceptionSchema>;
export type RecentModuleSnapshot = z.infer<typeof recentModuleSnapshotSchema>;
export type UnifiedTest = z.infer<typeof unifiedTestSchema>;
export type UnifiedTestDetail = z.infer<typeof unifiedTestDetailSchema>;
export type UnifiedTestsSummary = z.infer<typeof unifiedTestsSummarySchema>;
export type UnifiedTestsResponse = z.infer<typeof unifiedTestsListEnvelope>;
export type BackgroundJob = z.infer<typeof backgroundJobSchema>;

export interface UnifiedTestsFilters {
  kind?: TestKind;
  status?: TestStatus;
  provider?: string;
  framework?: string;
}

export interface RunUnifiedTestsInput {
  mode?: "live" | "demo";
  providers?: string[];
  test_ids?: string[];
  sync?: boolean;
}

export interface CreateTestExceptionInput {
  resource_key: string;
  resource_label?: string;
  reason: string;
  expires_at: string;
}

export const testsEngineQueryKeys = Object.freeze({
  all: ["tests-engine"] as const,
  list: (filters?: UnifiedTestsFilters) =>
    [
      "tests-engine",
      "list",
      filters?.kind ?? "",
      filters?.status ?? "",
      filters?.provider ?? "",
      filters?.framework ?? "",
    ] as const,
  detail: (testId: string) => ["tests-engine", "detail", testId] as const,
  job: (jobId: string) => ["tests-engine", "job", jobId] as const,
  observationNotes: (snapshotId: number) => ["tests-engine", "observation-notes", snapshotId] as const,
});

export function fetchUnifiedTests(filters?: UnifiedTestsFilters): Promise<UnifiedTestsResponse> {
  const params = new URLSearchParams();
  if (filters?.kind) params.set("kind", filters.kind);
  if (filters?.status) params.set("status", filters.status);
  if (filters?.provider) params.set("provider", filters.provider);
  if (filters?.framework) params.set("framework", filters.framework);
  const query = params.toString();
  return request(`/tests${query ? `?${query}` : ""}`, "GET", unifiedTestsListEnvelope);
}

export function fetchUnifiedTest(testId: string): Promise<UnifiedTestDetail> {
  return request(`/tests/${encodeURIComponent(testId)}`, "GET", unifiedTestDetailEnvelope).then(
    response => response.test,
  );
}

export function runUnifiedTests(input: RunUnifiedTestsInput = {}): Promise<BackgroundJob> {
  const body: Record<string, unknown> = { mode: input.mode ?? "live" };
  if (input.providers !== undefined) body.providers = input.providers;
  if (input.test_ids !== undefined) body.test_ids = input.test_ids;
  if (input.sync !== undefined) body.sync = input.sync;
  return request("/tests/run", "POST", jobEnvelope, body).then(response => response.job);
}

export function createTestException(
  testId: string,
  payload: CreateTestExceptionInput,
): Promise<TestException> {
  return request(
    `/tests/${encodeURIComponent(testId)}/exceptions`,
    "POST",
    exceptionEnvelope,
    payload,
  ).then(response => response.exception);
}

export function revokeTestException(exceptionId: string): Promise<TestException> {
  return request(
    `/tests/exceptions/${encodeURIComponent(exceptionId)}/revoke`,
    "POST",
    exceptionEnvelope,
    {},
  ).then(response => response.exception);
}

export function fetchJob(jobId: string): Promise<BackgroundJob> {
  return request(`/jobs/${encodeURIComponent(jobId)}`, "GET", jobEnvelope).then(
    response => response.job,
  );
}
