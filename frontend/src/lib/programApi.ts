/**
 * Typed client for program records: the surfaces that held local React state
 * until KLR-077. Same contract as `appApi.ts`: every response is validated with
 * Zod before a component sees it.
 */

import { z } from "zod";
import { request } from "./appApi";

const permission = z.object({ allowed: z.boolean(), reason: z.string().max(300) });
const origin = z.enum(["sample", "user"]);
const riskLevel = z.enum(["critical", "high", "medium", "low"]);
const linkedControl = z.object({
  id: z.string().max(160),
  code: z.string().max(60),
  title: z.string().max(400),
  implementation_status: z.string().max(40),
});

export type RiskLevel = z.infer<typeof riskLevel>;
export type LinkedControl = z.infer<typeof linkedControl>;

export const RISK_LEVEL_LABELS: Record<RiskLevel, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low",
};

/* -------------------------------------------------------------------------
   AI inventory
------------------------------------------------------------------------- */

const aiStatus = z.enum(["not_reviewed", "in_review", "approved", "restricted"]);

const aiSystemSchema = z.object({
  id: z.number().int(),
  name: z.string().max(200),
  vendor: z.string().max(2000),
  purpose: z.string().max(2000),
  hosting: z.enum(["vendor_hosted", "self_hosted"]),
  data_classes: z.array(z.string().max(120)).max(40),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  risk: riskLevel,
  status: aiStatus,
  human_review: z.boolean(),
  trains_on_customer_data: z.boolean(),
  training_justification: z.string().max(2000),
  decision_reason: z.string().max(1000),
  decided_by_name: z.string().max(160).nullable(),
  reviewed_at: z.string().max(40).nullable(),
  review_age_days: z.number().int().nullable(),
  review_overdue: z.boolean(),
  approval_gaps: z.array(z.string().max(200)).max(20),
  controls: z.array(linkedControl).max(200),
  origin,
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  can: z.object({
    edit: permission, start_review: permission, approve: permission, restrict: permission, delete: permission,
  }),
});

export type AiSystem = z.infer<typeof aiSystemSchema>;
export type AiStatus = z.infer<typeof aiStatus>;

export const AI_STATUS_LABELS: Record<AiStatus, string> = {
  not_reviewed: "Not reviewed", in_review: "In review", approved: "Approved", restricted: "Restricted",
};
export const HOSTING_LABELS: Record<AiSystem["hosting"], string> = {
  vendor_hosted: "Vendor hosted", self_hosted: "Self hosted",
};

const aiEnvelope = z.object({ system: aiSystemSchema });

export const programQueryKeys = Object.freeze({
  aiSystems: ["app", "ai-systems"] as const,
  roadmap: ["app", "roadmap"] as const,
  assets: ["app", "assets"] as const,
  bookmarks: ["app", "integration-bookmarks"] as const,
  customTests: ["app", "custom-tests"] as const,
  reports: ["app", "reports"] as const,
  processing: ["app", "processing-activities"] as const,
});

export const fetchAiSystems = () =>
  request("/ai-systems", "GET", z.object({ systems: z.array(aiSystemSchema).max(2000) }));
export const createAiSystem = (input: Record<string, unknown>) =>
  request("/ai-systems", "POST", aiEnvelope, input);
export const updateAiSystem = (id: number, patch: Record<string, unknown>) =>
  request(`/ai-systems/${id}`, "PATCH", aiEnvelope, patch);
export const deleteAiSystem = (id: number) =>
  request(`/ai-systems/${id}`, "DELETE", z.object({ deleted: z.string().max(40) }));
export const aiSystemAction = (
  id: number,
  action: "start-review" | "approve" | "restrict",
  body: Record<string, unknown> = {},
) => request(`/ai-systems/${id}/${action}`, "POST", aiEnvelope, body);
export const linkAiControl = (id: number, control: string) =>
  request(`/ai-systems/${id}/controls`, "POST", aiEnvelope, { control });
export const unlinkAiControl = (id: number, controlId: string) =>
  request(`/ai-systems/${id}/controls/${encodeURIComponent(controlId)}`, "DELETE", aiEnvelope);

/* -------------------------------------------------------------------------
   Roadmap
------------------------------------------------------------------------- */

const phase = z.enum(["scope", "implement", "collect_evidence", "readiness_review", "audit"]);
const milestoneStatus = z.enum(["planned", "in_progress", "blocked", "complete"]);
const scheduleState = z.enum(["complete", "blocked", "unscheduled", "overdue", "waiting", "due_soon", "on_track"]);

const milestoneSchema = z.object({
  id: z.number().int(),
  title: z.string().max(200),
  detail: z.string().max(4000),
  framework_id: z.string().max(160).nullable(),
  framework_name: z.string().max(200).nullable(),
  phase,
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  due_date: z.string().max(10).nullable(),
  status: milestoneStatus,
  blocker_note: z.string().max(1000),
  completed_at: z.string().max(40).nullable(),
  progress: z.number().int().min(0).max(100).nullable(),
  controls_done: z.number().int().nonnegative(),
  controls: z.array(linkedControl).max(200),
  dependencies: z.array(z.object({ id: z.number().int(), title: z.string().max(200), status: milestoneStatus })).max(100),
  dependent_count: z.number().int().nonnegative(),
  open_dependencies: z.number().int().nonnegative(),
  schedule_state: scheduleState,
  days_until_due: z.number().int().nullable(),
  origin,
  can: z.object({
    edit: permission, start: permission, block: permission, unblock: permission,
    complete: permission, reopen: permission, delete: permission,
  }),
});

export type Milestone = z.infer<typeof milestoneSchema>;
export type Phase = z.infer<typeof phase>;
export type ScheduleState = z.infer<typeof scheduleState>;
export type MilestoneStatus = z.infer<typeof milestoneStatus>;

export const PHASES: Phase[] = ["scope", "implement", "collect_evidence", "readiness_review", "audit"];
export const PHASE_LABELS: Record<Phase, string> = {
  scope: "Scope", implement: "Implement", collect_evidence: "Collect evidence",
  readiness_review: "Readiness review", audit: "Audit",
};
export const MILESTONE_STATUS_LABELS: Record<MilestoneStatus, string> = {
  planned: "Planned", in_progress: "In progress", blocked: "Blocked", complete: "Complete",
};
export const SCHEDULE_LABELS: Record<ScheduleState, string> = {
  complete: "Complete", blocked: "Blocked", unscheduled: "No due date", overdue: "Overdue",
  waiting: "Waiting on dependencies", due_soon: "Due soon", on_track: "On track",
};

const milestoneEnvelope = z.object({ milestone: milestoneSchema });

export const fetchMilestones = () =>
  request("/roadmap", "GET", z.object({ milestones: z.array(milestoneSchema).max(2000) }));
export const createMilestone = (input: Record<string, unknown>) =>
  request("/roadmap", "POST", milestoneEnvelope, input);
export const updateMilestone = (id: number, patch: Record<string, unknown>) =>
  request(`/roadmap/${id}`, "PATCH", milestoneEnvelope, patch);
export const deleteMilestone = (id: number) =>
  request(`/roadmap/${id}`, "DELETE", z.object({ deleted: z.string().max(40) }));
export const milestoneAction = (
  id: number,
  action: "start" | "block" | "unblock" | "complete" | "reopen",
  body: Record<string, unknown> = {},
) => request(`/roadmap/${id}/${action}`, "POST", milestoneEnvelope, body);
export const addMilestoneDependency = (id: number, dependsOnId: number) =>
  request(`/roadmap/${id}/dependencies`, "POST", milestoneEnvelope, { depends_on_id: dependsOnId });
export const removeMilestoneDependency = (id: number, dependsOnId: number) =>
  request(`/roadmap/${id}/dependencies/${dependsOnId}`, "DELETE", milestoneEnvelope);
export const linkMilestoneControl = (id: number, control: string) =>
  request(`/roadmap/${id}/controls`, "POST", milestoneEnvelope, { control });
export const unlinkMilestoneControl = (id: number, controlId: string) =>
  request(`/roadmap/${id}/controls/${encodeURIComponent(controlId)}`, "DELETE", milestoneEnvelope);

/* -------------------------------------------------------------------------
   Assets
------------------------------------------------------------------------- */

const assetKind = z.enum(["cloud_account", "database", "repository", "endpoint", "domain", "network", "application", "saas"]);
const environment = z.enum(["production", "staging", "corporate"]);
const assetState = z.enum(["healthy", "needs_attention", "out_of_scope"]);

const assetSchema = z.object({
  id: z.number().int(),
  name: z.string().max(200),
  kind: assetKind,
  environment,
  source: z.string().max(2000),
  description: z.string().max(2000),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  criticality: riskLevel,
  internet_facing: z.boolean(),
  encryption_confirmed: z.boolean(),
  in_scope: z.boolean(),
  scope_note: z.string().max(1000),
  scope_decided_by_name: z.string().max(160).nullable(),
  last_reviewed_at: z.string().max(40).nullable(),
  reviewed_by_name: z.string().max(160).nullable(),
  review_age_days: z.number().int().nullable(),
  attention_reasons: z.array(z.string().max(200)).max(20),
  state: assetState,
  controls: z.array(linkedControl).max(200),
  open_findings: z.array(z.object({
    id: z.number().int(), identifier: z.string().max(80), title: z.string().max(400),
    severity: riskLevel, status: z.string().max(40),
  })).max(500),
  history: z.array(z.object({
    at: z.string().max(40), actor_name: z.string().max(160), action: z.string().max(80), summary: z.string().max(400),
  })).max(20),
  origin,
  can: z.object({
    edit: permission, review: permission, remove_from_scope: permission, add_to_scope: permission, delete: permission,
  }),
});

export type Asset = z.infer<typeof assetSchema>;
export type AssetKind = z.infer<typeof assetKind>;
export type AssetEnvironment = z.infer<typeof environment>;
export type AssetState = z.infer<typeof assetState>;

export const ASSET_KIND_LABELS: Record<AssetKind, string> = {
  cloud_account: "Cloud account", database: "Database", repository: "Repository", endpoint: "Endpoint",
  domain: "Domain", network: "Network", application: "Application", saas: "SaaS application",
};
export const ENVIRONMENT_LABELS: Record<AssetEnvironment, string> = {
  production: "Production", staging: "Staging", corporate: "Corporate",
};
export const ASSET_STATE_LABELS: Record<AssetState, string> = {
  healthy: "Healthy", needs_attention: "Needs attention", out_of_scope: "Out of scope",
};

const assetEnvelope = z.object({ asset: assetSchema });

export const fetchAssets = () => request("/assets", "GET", z.object({ assets: z.array(assetSchema).max(5000) }));
export const createAsset = (input: Record<string, unknown>) => request("/assets", "POST", assetEnvelope, input);
export const updateAsset = (id: number, patch: Record<string, unknown>) =>
  request(`/assets/${id}`, "PATCH", assetEnvelope, patch);
export const deleteAsset = (id: number) => request(`/assets/${id}`, "DELETE", z.object({ deleted: z.string().max(40) }));
export const reviewAsset = (id: number, note = "") => request(`/assets/${id}/review`, "POST", assetEnvelope, { note });
export const setAssetScope = (id: number, inScope: boolean, note = "") =>
  request(`/assets/${id}/scope`, "POST", assetEnvelope, { in_scope: inScope, note });
export const linkAssetControl = (id: number, control: string) =>
  request(`/assets/${id}/controls`, "POST", assetEnvelope, { control });
export const unlinkAssetControl = (id: number, controlId: string) =>
  request(`/assets/${id}/controls/${encodeURIComponent(controlId)}`, "DELETE", assetEnvelope);

/* -------------------------------------------------------------------------
   Saved integrations
------------------------------------------------------------------------- */

const bookmarksEnvelope = z.object({ bookmarks: z.array(z.string().max(60)).max(200) });

export const fetchBookmarks = () => request("/integration-bookmarks", "GET", bookmarksEnvelope);
export const setBookmark = (integrationId: string, saved: boolean) =>
  request(`/integration-bookmarks/${encodeURIComponent(integrationId)}`, saved ? "PUT" : "DELETE", bookmarksEnvelope);

/* -------------------------------------------------------------------------
   Custom test definitions
------------------------------------------------------------------------- */

export const CUSTOM_TEST_CATEGORIES = ["Access", "Infrastructure", "Logging", "Network", "Devices", "Code"] as const;

const customTestSchema = z.object({
  id: z.number().int(),
  name: z.string().max(200),
  description: z.string().max(2000),
  category: z.enum(CUSTOM_TEST_CATEGORIES),
  source: z.string().max(2000),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  framework_id: z.string().max(160).nullable(),
  framework_name: z.string().max(200).nullable(),
  control_id: z.string().max(160).nullable(),
  control_code: z.string().max(60).nullable(),
  control_title: z.string().max(400).nullable(),
  created_by_name: z.string().max(160).nullable(),
  result: z.literal("not_run"),
  result_reason: z.string().max(400),
  origin,
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  can: z.object({ edit: permission, run: permission, delete: permission }),
});

export type CustomTest = z.infer<typeof customTestSchema>;

const customTestEnvelope = z.object({ test: customTestSchema });

export const fetchCustomTests = () =>
  request("/custom-tests", "GET", z.object({ tests: z.array(customTestSchema).max(2000) }));
export const createCustomTest = (input: Record<string, unknown>) =>
  request("/custom-tests", "POST", customTestEnvelope, input);
export const updateCustomTest = (id: number, patch: Record<string, unknown>) =>
  request(`/custom-tests/${id}`, "PATCH", customTestEnvelope, patch);
export const deleteCustomTest = (id: number) =>
  request(`/custom-tests/${id}`, "DELETE", z.object({ deleted: z.string().max(40) }));

/* -------------------------------------------------------------------------
   Reports
------------------------------------------------------------------------- */

const reportFormat = z.enum(["csv", "json"]);
const reportPeriod = z.enum(["snapshot", "last_30", "quarter", "year"]);

const reportRunSchema = z.object({
  id: z.number().int(),
  report_key: z.string().max(80),
  title: z.string().max(200),
  period: reportPeriod,
  format: reportFormat,
  row_count: z.number().int().nonnegative(),
  generated_at: z.string().max(40),
  generated_by_name: z.string().max(160).nullable(),
});

const reportSchema = z.object({
  key: z.string().max(80),
  name: z.string().max(200),
  category: z.string().max(80),
  description: z.string().max(600),
  audience: z.string().max(200),
  periodic: z.boolean(),
  formats: z.array(reportFormat).max(4),
  columns: z.array(z.string().max(80)).max(40),
  last_run: z.object({
    id: z.number().int(), report_key: z.string().max(80), generated_at: z.string().max(40),
    format: reportFormat, row_count: z.number().int().nonnegative(), generated_by_name: z.string().max(160).nullable(),
  }).nullable(),
  can_run: permission,
});

export type ReportDefinition = z.infer<typeof reportSchema>;
export type ReportRun = z.infer<typeof reportRunSchema>;
export type ReportFormat = z.infer<typeof reportFormat>;
export type ReportPeriod = z.infer<typeof reportPeriod>;

export const REPORT_PERIOD_LABELS: Record<ReportPeriod, string> = {
  snapshot: "Current state", last_30: "Last 30 days", quarter: "Last 90 days", year: "Last 12 months",
};

export const fetchReports = () =>
  request("/reports", "GET", z.object({ reports: z.array(reportSchema).max(100), runs: z.array(reportRunSchema).max(100) }));
export const generateReport = (key: string, format: ReportFormat, period?: ReportPeriod) =>
  request(`/reports/${encodeURIComponent(key)}/generate`, "POST", z.object({
    run: reportRunSchema, content: z.string(), meta: z.record(z.string(), z.unknown()),
  }), period ? { format, period } : { format });
export const fetchReportRun = (id: number) =>
  request(`/report-runs/${id}`, "GET", z.object({ run: reportRunSchema.extend({ content: z.string() }) }));

/* -------------------------------------------------------------------------
   Privacy processing activities
------------------------------------------------------------------------- */

export const LAWFUL_BASES = ["consent", "contract", "legal_obligation", "vital_interests", "public_task", "legitimate_interests"] as const;
const lawfulBasis = z.enum(LAWFUL_BASES);
const processingStatus = z.enum(["draft", "active", "archived"]);

const processingSchema = z.object({
  id: z.number().int(),
  name: z.string().max(200),
  description: z.string().max(2000),
  purpose: z.string().max(2000),
  lawful_basis: lawfulBasis.nullable(),
  data_subjects: z.array(z.string().max(120)).max(40),
  data_categories: z.array(z.string().max(120)).max(40),
  special_categories: z.boolean(),
  locations: z.array(z.string().max(120)).max(40),
  retention: z.string().max(2000),
  responsible_group: z.string().max(2000),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  assessment_document_id: z.string().max(160).nullable(),
  assessment: z.object({
    id: z.string().max(160), title: z.string().max(300), status: z.string().max(40),
    expires_at: z.string().max(40).nullable(), is_current: z.boolean(),
  }).nullable(),
  assessment_required: z.boolean(),
  status: processingStatus,
  archive_reason: z.string().max(1000),
  activated_by_name: z.string().max(160).nullable(),
  last_reviewed_at: z.string().max(40).nullable(),
  reviewed_by_name: z.string().max(160).nullable(),
  review_age_days: z.number().int().nullable(),
  review_due: z.boolean(),
  activation_gaps: z.array(z.string().max(200)).max(20),
  assets: z.array(z.object({ id: z.number().int(), name: z.string().max(200), kind: z.string().max(40), in_scope: z.boolean() })).max(200),
  vendors: z.array(z.object({ id: z.string().max(160), name: z.string().max(200), status: z.string().max(40), is_subprocessor: z.boolean() })).max(200),
  origin,
  can: z.object({ edit: permission, activate: permission, review: permission, archive: permission, restore: permission }),
});

export type ProcessingActivity = z.infer<typeof processingSchema>;
export type LawfulBasis = z.infer<typeof lawfulBasis>;
export type ProcessingStatus = z.infer<typeof processingStatus>;

export const LAWFUL_BASIS_LABELS: Record<LawfulBasis, string> = {
  consent: "Consent", contract: "Contract", legal_obligation: "Legal obligation", vital_interests: "Vital interests",
  public_task: "Public task", legitimate_interests: "Legitimate interests",
};
export const PROCESSING_STATUS_LABELS: Record<ProcessingStatus, string> = {
  draft: "Draft", active: "Active", archived: "Archived",
};

const processingEnvelope = z.object({ activity: processingSchema });

export const fetchProcessingActivities = () =>
  request("/processing-activities", "GET", z.object({ activities: z.array(processingSchema).max(2000) }));
export const createProcessingActivity = (input: Record<string, unknown>) =>
  request("/processing-activities", "POST", processingEnvelope, input);
export const updateProcessingActivity = (id: number, patch: Record<string, unknown>) =>
  request(`/processing-activities/${id}`, "PATCH", processingEnvelope, patch);
export const processingAction = (id: number, action: "activate" | "review" | "archive" | "restore", body: Record<string, unknown> = {}) =>
  request(`/processing-activities/${id}/${action}`, "POST", processingEnvelope, body);
export const linkProcessing = (id: number, kind: "assets" | "vendors", ref: string | number, remove = false) => remove
  ? request(`/processing-activities/${id}/${kind}/${encodeURIComponent(String(ref))}`, "DELETE", processingEnvelope)
  : request(`/processing-activities/${id}/${kind}`, "POST", processingEnvelope,
    kind === "assets" ? { asset_id: Number(ref) } : { vendor_id: String(ref) });
