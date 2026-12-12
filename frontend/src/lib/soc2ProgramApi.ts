/**
 * Typed client for the SOC 2 program (workstream C1, docs/design/specs/2026-10-24-soc2-platform.md).
 * Every response is validated with Zod before a component sees it.
 */

import { z } from "zod";
import { AppApiError, request } from "./appApi";

const permission = z.object({ allowed: z.boolean(), reason: z.string().max(300) });
const categoryId = z.enum(["security", "availability", "processing_integrity", "confidentiality", "privacy"]);
const reportType = z.enum(["type_1", "type_2"]);
const programStatus = z.enum(["planning", "readiness", "observation", "fieldwork", "report_issued"]);
const readinessState = z.enum(["ready", "partial", "unproven", "gap", "excluded"]);
const date = z.string().max(10).nullable();

export type Soc2CategoryId = z.infer<typeof categoryId>;
export type Soc2ReportType = z.infer<typeof reportType>;
export type Soc2Status = z.infer<typeof programStatus>;
export type Soc2ReadinessState = z.infer<typeof readinessState>;

export const SOC2_READINESS_LABELS: Record<Soc2ReadinessState, string> = {
  ready: "Ready", partial: "Partial", unproven: "Unproven", gap: "Gap", excluded: "Excluded",
};

const observationSchema = z.object({
  start: z.string().max(10),
  end: z.string().max(10),
  state: z.enum(["not_started", "in_progress", "ended"]),
  total_days: z.number().int(),
  elapsed_days: z.number().int(),
  remaining_days: z.number().int(),
  starts_in_days: z.number().int(),
  percent_elapsed: z.number().int(),
});
export type Soc2Observation = z.infer<typeof observationSchema>;

const programSchema = z.object({
  id: z.number().int(),
  report_type: reportType,
  as_of_date: date,
  period_start: date,
  period_end: date,
  categories: z.array(categoryId).max(5),
  system_name: z.string().max(200),
  auditor_firm: z.string().max(200),
  status: programStatus,
  report_issued_at: date,
  notes: z.string().max(4000),
  origin: z.enum(["sample", "user"]),
  updated_at: z.string().max(40),
  updated_by_name: z.string().max(160).nullable(),
  period_days: z.number().int().nullable(),
  observation: observationSchema.nullable(),
});
export type Soc2Program = z.infer<typeof programSchema>;

const categoryMeta = z.object({
  id: categoryId, title: z.string().max(120), required: z.boolean(), description: z.string().max(600),
});

const programResponse = z.object({
  program: programSchema.nullable(),
  defaults: z.object({
    report_type: reportType, categories: z.array(categoryId), status: programStatus,
  }).passthrough(),
  limits: z.object({ min_period_days: z.number().int(), max_period_days: z.number().int() }),
  report_types: z.array(z.object({ id: reportType, label: z.string().max(80), description: z.string().max(300) })),
  categories: z.array(categoryMeta).max(5),
  statuses: z.array(z.object({ id: programStatus, label: z.string().max(80) })).max(5),
  can: z.object({ edit: permission, set_report_issued: permission }),
  today: z.string().max(10),
});
export type Soc2ProgramResponse = z.infer<typeof programResponse>;

const tally = z.object({
  total: z.number().int(), applicable: z.number().int(), ready: z.number().int(), partial: z.number().int(),
  unproven: z.number().int(), gap: z.number().int(), excluded: z.number().int(), percent: z.number().int(),
});

const readinessResponse = z.object({
  program_configured: z.boolean(),
  framework_found: z.boolean(),
  report_type: reportType,
  status: programStatus,
  categories: z.array(tally.extend({
    category: categoryId, title: z.string().max(120), required: z.boolean(), in_scope: z.boolean(),
  })).max(5),
  overall: tally,
  observation: observationSchema.nullable(),
  generated_at: z.string().max(40),
  note: z.string().max(400),
});
export type Soc2Readiness = z.infer<typeof readinessResponse>;

const criterionSchema = z.object({
  code: z.string().max(40),
  summary: z.string().max(1200),
  points_of_focus: z.array(z.string().max(600)).max(30),
  coso_principle: z.number().int().nullable(),
  category: categoryId.nullable(),
  automation: z.string().max(40),
  check_modules: z.array(z.string().max(160)).max(150),
  in_catalog: z.boolean(),
  in_scope: z.boolean(),
  control: z.object({
    id: z.string().max(160),
    readiness: readinessState,
    implementation_status: z.string().max(40),
    owner_user_id: z.string().max(80).nullable(),
    owner_name: z.string().max(160).nullable(),
    evidence_count: z.number().int(),
    policy_count: z.number().int(),
    monitoring_state: z.string().max(40).nullable().optional(),
    exception_note: z.string().max(2000),
  }).nullable(),
});
export type Soc2Criterion = z.infer<typeof criterionSchema>;

const criteriaResponse = z.object({
  framework: z.object({ id: z.string().max(80), name: z.string().max(120), version: z.string().max(200) }).nullable(),
  categories: z.array(categoryMeta.extend({ in_scope: z.boolean() })).max(5),
  families: z.array(z.object({
    id: z.string().max(40), title: z.string().max(200), category: categoryId.nullable(), in_scope: z.boolean(),
    criteria: z.array(criterionSchema).max(200),
  })).max(60),
  criteria_total: z.number().int(),
  note: z.string().max(400),
});
export type Soc2Criteria = z.infer<typeof criteriaResponse>;
export type Soc2Family = Soc2Criteria["families"][number];

export const soc2QueryKeys = Object.freeze({
  program: ["app", "soc2", "program"] as const,
  readiness: ["app", "soc2", "readiness"] as const,
  criteria: ["app", "soc2", "criteria"] as const,
});

export type Soc2ProgramInput = Partial<{
  report_type: Soc2ReportType; as_of_date: string | null; period_start: string | null; period_end: string | null;
  categories: Soc2CategoryId[]; system_name: string; auditor_firm: string; status: Soc2Status;
  report_issued_at: string | null; notes: string;
}>;

export const fetchSoc2Program = () => request("/soc2/program", "GET", programResponse);
export const saveSoc2Program = (input: Soc2ProgramInput) =>
  request("/soc2/program", "PUT", z.object({ program: programSchema }).passthrough(), input);
export const fetchSoc2Readiness = () => request("/soc2/readiness", "GET", readinessResponse);
export const fetchSoc2Criteria = () => request("/soc2/criteria", "GET", criteriaResponse);

/** The control matrix as a file. The body is text (CSV or JSON), so it is read as text, not parsed. */
export async function fetchSoc2Matrix(format: "csv" | "json"): Promise<{ content: string; filename: string; type: string }> {
  let response: Response;
  try {
    response = await fetch(`/api/v1/soc2/control-matrix?format=${format}`, { credentials: "include", cache: "no-store" });
  } catch {
    throw new AppApiError("network_error", "Could not reach the Vestra API. Is the server running?", 0);
  }
  const content = await response.text();
  if (!response.ok) {
    let message = `Request failed with status ${response.status}`;
    try { message = String((JSON.parse(content) as { message?: string }).message ?? message); } catch { /* keep default */ }
    throw new AppApiError("request_failed", message, response.status);
  }
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const named = /filename="?([^";]+)"?/.exec(disposition);
  return {
    content,
    filename: named?.[1] ?? `soc2-control-matrix.${format}`,
    type: format === "csv" ? "text/csv;charset=utf-8" : "application/json",
  };
}
