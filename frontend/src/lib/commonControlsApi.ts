/**
 * Typed client for Vestra's Cross-Framework Common Controls API:
 * - GET /api/v1/common-controls
 * - POST /api/v1/common-controls
 * - POST /api/v1/common-controls/seed
 * - GET /api/v1/common-controls/{id}
 * - PATCH /api/v1/common-controls/{id}
 * - DELETE /api/v1/common-controls/{id}
 * - POST /api/v1/common-controls/{id}/links
 * - DELETE /api/v1/common-controls/{id}/links/{control_id}
 */

import { z } from "zod";
import { request } from "./appApi";

export const commonControlReadinessSchema = z.enum([
  "ready",
  "partial",
  "gap",
  "unmapped",
  "excluded",
]);

export const commonControlOriginSchema = z.enum(["user", "catalog", "sample"]);

const implementationStatusSchema = z.enum([
  "not_started",
  "in_progress",
  "implemented",
  "not_applicable",
]);

const controlReadinessSchema = z.enum([
  "ready",
  "unproven",
  "partial",
  "gap",
  "excluded",
]);

const monitoringStateSchema = z.enum([
  "manual",
  "declared_only",
  "awaiting_first_run",
  "passing",
  "failing",
  "check_failed",
  "stale",
  "unknown",
]);

export const mappedFrameworkControlSchema = z.object({
  id: z.string().min(1).max(160),
  code: z.string().min(1).max(60),
  title: z.string().max(400),
  framework_id: z.string().min(1).max(120),
  framework_name: z.string().min(1).max(160),
  implementation_status: implementationStatusSchema,
  readiness: controlReadinessSchema,
  monitoring_state: monitoringStateSchema,
  check_modules: z.array(z.string().max(160)).max(60),
  proving_evidence_count: z.number().int().nonnegative(),
  proving_policy_count: z.number().int().nonnegative(),
  in_scope: z.boolean(),
});

export const commonControlProvingDocumentSchema = z.object({
  id: z.string().min(1).max(160),
  title: z.string().max(300),
  status: z.string().max(40),
  expires_at: z.string().max(80).nullable(),
});

export const commonControlProvingPolicySchema = z.object({
  id: z.string().min(1).max(160),
  title: z.string().max(300),
  status: z.string().max(40),
});

export const commonControlSchema = z.object({
  id: z.string().min(1).max(160),
  org_id: z.string().min(1).max(120),
  code: z.string().min(1).max(64),
  title: z.string().min(1).max(240),
  domain: z.string().min(1).max(120),
  description: z.string().max(4000),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  origin: commonControlOriginSchema,
  created_at: z.string().max(80),
  updated_at: z.string().max(80),
  frameworks_covered: z.array(z.string().max(160)).max(40),
  mapped_controls: z.array(mappedFrameworkControlSchema).max(200),
  readiness: commonControlReadinessSchema,
  mapped_count: z.number().int().nonnegative(),
  applicable_count: z.number().int().nonnegative(),
  ready_count: z.number().int().nonnegative(),
  proving_evidence_count: z.number().int().nonnegative(),
  proving_policy_count: z.number().int().nonnegative(),
  check_modules: z.array(z.string().max(160)).max(60),
  proving_documents: z.array(commonControlProvingDocumentSchema).max(200),
  proving_policies: z.array(commonControlProvingPolicySchema).max(200),
});

export const commonControlsSummarySchema = z.object({
  total: z.number().int().nonnegative(),
  ready: z.number().int().nonnegative(),
  partial: z.number().int().nonnegative(),
  gap: z.number().int().nonnegative(),
  unmapped: z.number().int().nonnegative(),
  excluded: z.number().int().nonnegative(),
  readiness_percent: z.number().int().min(0).max(100),
  mapped_controls_count: z.number().int().nonnegative(),
  unique_controls_mapped: z.number().int().nonnegative(),
  cross_framework_count: z.number().int().nonnegative(),
  automated_count: z.number().int().nonnegative(),
});

const listCommonControlsResponseSchema = z.object({
  common_controls: z.array(commonControlSchema).max(1000),
  summary: commonControlsSummarySchema,
});

const commonControlEnvelopeSchema = z.object({
  common_control: commonControlSchema,
});

const seedCommonControlsResponseSchema = z.object({
  created: z.number().int().nonnegative(),
  existing: z.number().int().nonnegative(),
  links_created: z.number().int().nonnegative(),
  total_templates: z.number().int().nonnegative(),
  common_controls: z.array(commonControlSchema).max(1000),
  summary: commonControlsSummarySchema,
});

const deleteCommonControlResponseSchema = z.object({
  deleted: z.boolean(),
  id: z.string().min(1).max(160),
  code: z.string().min(1).max(64),
});

export type CommonControlReadiness = z.infer<typeof commonControlReadinessSchema>;
export type CommonControlOrigin = z.infer<typeof commonControlOriginSchema>;
export type MappedFrameworkControl = z.infer<typeof mappedFrameworkControlSchema>;
export type CommonControlProvingDocument = z.infer<typeof commonControlProvingDocumentSchema>;
export type CommonControlProvingPolicy = z.infer<typeof commonControlProvingPolicySchema>;
export type CommonControl = z.infer<typeof commonControlSchema>;
export type CommonControlsSummary = z.infer<typeof commonControlsSummarySchema>;
export type ListCommonControlsResponse = z.infer<typeof listCommonControlsResponseSchema>;
export type CommonControlEnvelope = z.infer<typeof commonControlEnvelopeSchema>;
export type SeedCommonControlsResponse = z.infer<typeof seedCommonControlsResponseSchema>;
export type DeleteCommonControlResponse = z.infer<typeof deleteCommonControlResponseSchema>;

export interface CommonControlFilters {
  domain?: string;
  readiness?: CommonControlReadiness;
}

export interface CreateCommonControlInput {
  code: string;
  title: string;
  domain: string;
  description?: string;
  owner_user_id?: string | null;
  control_ids?: string[];
}

export interface UpdateCommonControlInput {
  code?: string;
  title?: string;
  domain?: string;
  description?: string;
  owner_user_id?: string | null;
}

export const commonControlsQueryKeys = Object.freeze({
  all: ["app", "common-controls"] as const,
  list: (filters?: CommonControlFilters) =>
    ["app", "common-controls", "list", filters?.domain ?? "", filters?.readiness ?? ""] as const,
  detail: (id: string) => ["app", "common-controls", "detail", id] as const,
});

export const COMMON_CONTROL_READINESS_LABELS: Record<CommonControlReadiness, string> = {
  ready: "Ready",
  partial: "Partial",
  gap: "Gap",
  unmapped: "Unmapped",
  excluded: "Excluded",
};

export const COMMON_CONTROL_READINESS_TONES: Record<
  CommonControlReadiness,
  "green" | "amber" | "red" | "neutral"
> = {
  ready: "green",
  partial: "amber",
  gap: "red",
  unmapped: "neutral",
  excluded: "neutral",
};

export const COMMON_CONTROL_DOMAINS = [
  "Identity & Access",
  "Code & SDLC",
  "Change Management",
  "Network & Edge",
  "Logging & Operations",
  "Monitoring & Logging",
  "Data & Vulnerability",
  "Data Protection",
] as const;

export function fetchCommonControls(filters?: CommonControlFilters): Promise<ListCommonControlsResponse> {
  const params = new URLSearchParams();
  if (filters?.domain) params.set("domain", filters.domain);
  if (filters?.readiness) params.set("readiness", filters.readiness);
  const query = params.toString();
  return request(
    `/common-controls${query ? `?${query}` : ""}`,
    "GET",
    listCommonControlsResponseSchema,
  );
}

export const fetchCommonControl = (id: string): Promise<CommonControlEnvelope> =>
  request(`/common-controls/${encodeURIComponent(id)}`, "GET", commonControlEnvelopeSchema);

export const createCommonControl = (input: CreateCommonControlInput): Promise<CommonControlEnvelope> =>
  request("/common-controls", "POST", commonControlEnvelopeSchema, input);

export const seedCommonControls = (): Promise<SeedCommonControlsResponse> =>
  request("/common-controls/seed", "POST", seedCommonControlsResponseSchema, {});

export const updateCommonControl = (
  id: string,
  patch: UpdateCommonControlInput,
): Promise<CommonControlEnvelope> =>
  request(`/common-controls/${encodeURIComponent(id)}`, "PATCH", commonControlEnvelopeSchema, patch);

export const deleteCommonControl = (id: string): Promise<DeleteCommonControlResponse> =>
  request(`/common-controls/${encodeURIComponent(id)}`, "DELETE", deleteCommonControlResponseSchema);

export const linkCommonControl = (
  id: string,
  controlId: string,
): Promise<CommonControlEnvelope> =>
  request(
    `/common-controls/${encodeURIComponent(id)}/links`,
    "POST",
    commonControlEnvelopeSchema,
    { control_id: controlId },
  );

export const linkCommonControlControls = (
  id: string,
  controlIds: string[],
): Promise<CommonControlEnvelope> =>
  request(
    `/common-controls/${encodeURIComponent(id)}/links`,
    "POST",
    commonControlEnvelopeSchema,
    { control_ids: controlIds },
  );

export const unlinkCommonControl = (
  id: string,
  controlId: string,
): Promise<CommonControlEnvelope> =>
  request(
    `/common-controls/${encodeURIComponent(id)}/links/${encodeURIComponent(controlId)}`,
    "DELETE",
    commonControlEnvelopeSchema,
  );
