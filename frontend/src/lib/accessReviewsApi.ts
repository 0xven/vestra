/**
 * Typed client for user access reviews (workstream F). Every response is
 * validated with Zod before a component sees it, as in `appApi.ts`.
 */

import { z } from "zod";
import { request } from "./appApi";
import { PRODUCT_NAME } from "./brand";

const permission = z.object({ allowed: z.boolean(), reason: z.string().max(400) });
const nullableDate = z.string().max(40).nullable();
const nullableName = z.string().max(200).nullable();

export const REVIEW_SOURCES = ["nullexpert_users", "access_grants", "csv_import"] as const;
export const REVIEW_STATUSES = ["draft", "in_progress", "completed", "cancelled"] as const;
export const REVIEW_DECISIONS = ["keep", "revoke", "modify"] as const;

export type ReviewSource = (typeof REVIEW_SOURCES)[number];
export type ReviewStatus = (typeof REVIEW_STATUSES)[number];
export type ReviewDecision = (typeof REVIEW_DECISIONS)[number];

export const SOURCE_LABELS: Record<ReviewSource, string> = {
  nullexpert_users: `${PRODUCT_NAME} accounts`, access_grants: "Access grants", csv_import: "CSV import",
};
export const STATUS_LABELS: Record<ReviewStatus, string> = {
  draft: "Draft", in_progress: "In progress", completed: "Completed", cancelled: "Cancelled",
};
export const DECISION_LABELS: Record<ReviewDecision | "pending", string> = {
  pending: "Undecided", keep: "Keep", revoke: "Revoke", modify: "Modify",
};

const itemSchema = z.object({
  id: z.number().int(),
  subject_user_id: z.string().max(80).nullable(),
  subject_name: z.string().max(200),
  subject_email: z.string().max(200),
  account_identifier: z.string().max(200),
  access_level: z.string().max(300),
  subject_status_hint: z.enum(["active", "offboarding", "terminated", "unknown"]),
  person_status: z.enum(["active", "offboarding", "terminated", "unknown"]).nullable(),
  leaver_status: z.enum(["offboarding", "terminated"]).nullable(),
  decision: z.enum(["pending", "keep", "revoke", "modify"]),
  decision_reason: z.string().max(1000),
  decided_by_user_id: z.string().max(80).nullable(),
  decided_by_name: nullableName,
  decided_at: nullableDate,
  remediation_required: z.boolean(),
  awaiting_remediation: z.boolean(),
  remediation_confirmed_at: nullableDate,
  remediation_confirmed_by_name: nullableName,
  remediation_note: z.string().max(1000),
  flagged: z.boolean(),
  is_self: z.boolean(),
  can: z.object({ decide: permission, confirm_remediation: permission }),
});

const reviewSchema = z.object({
  id: z.number().int(),
  title: z.string().max(200),
  system_name: z.string().max(160),
  source: z.enum(REVIEW_SOURCES),
  reviewer_user_id: z.string().max(80),
  reviewer_name: z.string().max(200),
  due_on: z.string().max(12),
  status: z.enum(REVIEW_STATUSES),
  started_at: nullableDate,
  started_by_name: nullableName,
  completed_at: nullableDate,
  completed_by_name: nullableName,
  cancelled_at: nullableDate,
  cancelled_by_name: nullableName,
  cancelled_reason: z.string().max(1000),
  notes: z.string().max(4000),
  origin: z.enum(["sample", "user"]),
  created_by_name: nullableName,
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  progress: z.object({
    total: z.number().int(), decided: z.number().int(), percent: z.number().int(),
    pending: z.number().int(), keep: z.number().int(), revoke: z.number().int(), modify: z.number().int(),
  }),
  awaiting_remediation: z.number().int(),
  flagged_count: z.number().int(),
  leaver_count: z.number().int(),
  overdue: z.boolean(),
  days_until_due: z.number().int().nullable(),
  blockers: z.array(z.string().max(300)).max(10),
  can: z.object({
    edit: permission, populate: permission, import: permission, start: permission,
    decide: permission, complete: permission, cancel: permission,
  }),
  items: z.array(itemSchema).max(5000).optional(),
});

export type AccessReview = z.infer<typeof reviewSchema>;
export type AccessReviewItem = z.infer<typeof itemSchema>;

const reviewerSchema = z.object({
  user_id: z.string().max(80), name: z.string().max(200), email: z.string().max(200), role_name: z.string().max(120),
});
export type ReviewerChoice = z.infer<typeof reviewerSchema>;

const listSchema = z.object({
  reviews: z.array(reviewSchema).max(2000),
  reviewers: z.array(reviewerSchema).max(1000),
  grant_systems: z.array(z.object({ name: z.string().max(200), grants: z.number().int() })).max(500),
});
const reviewEnvelope = z.object({ review: reviewSchema });
const itemEnvelope = z.object({ review: reviewSchema, item: itemSchema });

const importRowSchema = z.object({
  row: z.number().int(),
  account: z.string().max(200), name: z.string().max(200), email: z.string().max(200),
  access_level: z.string().max(300),
  action: z.enum(["add", "error"]),
  status_hint: z.enum(["active", "offboarding", "terminated", "unknown"]),
  matched: z.boolean(),
  messages: z.array(z.string().max(300)).max(20),
});
const importResultSchema = z.object({
  dry_run: z.boolean(),
  applied: z.boolean(),
  columns: z.array(z.string().max(40)).max(10),
  ignored_columns: z.array(z.string().max(80)).max(50),
  results: z.array(importRowSchema).max(5000),
  totals: z.object({
    rows: z.number().int(), add: z.number().int(), error: z.number().int(), blank: z.number().int(),
    matched: z.number().int(), unmatched: z.number().int(), leavers: z.number().int(),
  }),
});
export type ImportResult = z.infer<typeof importResultSchema>;
const commitEnvelope = z.object({ import: importResultSchema, review: reviewSchema });

const exportSchema = z.object({
  content: z.string().max(20_000_000),
  format: z.literal("csv"),
  filename: z.string().max(200),
  meta: z.object({ note: z.string().max(400) }).passthrough(),
});
export type ReviewExport = z.infer<typeof exportSchema>;

export const accessReviewKeys = Object.freeze({
  list: ["app", "access-reviews"] as const,
  detail: (id: number) => ["app", "access-reviews", id] as const,
});

/** The client-side mirror of the server's limits, so a bad file is caught before upload. */
export const IMPORT_MAX_BYTES = 1024 * 1024;

/** What the create form sends; checked here so the message appears beside the field. */
export const createReviewSchema = z.object({
  title: z.string().trim().min(1, "Give the review a title").max(200, "Keep the title under 200 characters"),
  system_name: z.string().trim().max(160, "Keep the system name under 160 characters"),
  source: z.enum(REVIEW_SOURCES),
  reviewer_user_id: z.string().min(1, "Choose a reviewer"),
  due_on: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Choose a due date"),
  notes: z.string().max(4000, "Keep the notes under 4000 characters"),
}).superRefine((value, context) => {
  if (value.source !== "nullexpert_users" && !value.system_name) {
    context.addIssue({ code: "custom", path: ["system_name"], message: "Name the system under review" });
  }
});
export type CreateReviewInput = z.infer<typeof createReviewSchema>;

/** A decision form: revoke and modify need a reason, as on the server. */
export const decisionSchema = z.object({
  decision: z.enum(REVIEW_DECISIONS),
  reason: z.string().max(1000, "Keep the reason under 1000 characters"),
}).superRefine((value, context) => {
  if (value.decision !== "keep" && !value.reason.trim()) {
    context.addIssue({
      code: "custom", path: ["reason"],
      message: value.decision === "revoke" ? "Say why access is being revoked" : "Say what is changing and why",
    });
  }
});

const base = "/access-reviews";
const rid = (id: number) => `${base}/${id}`;

export const fetchAccessReviews = () => request(base, "GET", listSchema);
export const fetchAccessReview = (id: number) => request(rid(id), "GET", reviewEnvelope);
export const createAccessReview = (input: CreateReviewInput) =>
  request(base, "POST", reviewEnvelope, { ...input, system_name: input.system_name.trim(), title: input.title.trim() });
export const populateAccessReview = (id: number) => request(`${rid(id)}/populate`, "POST", reviewEnvelope, {});
export const previewAccessImport = (id: number, csv: string) =>
  request(`${rid(id)}/import/preview`, "POST", importResultSchema, { csv });
export const commitAccessImport = (id: number, csv: string) =>
  request(`${rid(id)}/import`, "POST", commitEnvelope, { csv });
export const startAccessReview = (id: number) => request(`${rid(id)}/start`, "POST", reviewEnvelope, {});
export const decideAccessItem = (id: number, itemId: number, decision: ReviewDecision, reason: string) =>
  request(`${rid(id)}/items/${itemId}/decide`, "POST", itemEnvelope, { decision, reason });
export const confirmAccessRemediation = (id: number, itemId: number, note: string) =>
  request(`${rid(id)}/items/${itemId}/remediation`, "POST", itemEnvelope, { note });
export const completeAccessReview = (id: number) => request(`${rid(id)}/complete`, "POST", reviewEnvelope, {});
export const cancelAccessReview = (id: number, reason: string) =>
  request(`${rid(id)}/cancel`, "POST", reviewEnvelope, { reason });
export const exportAccessReview = (id: number) => request(`${rid(id)}/export?format=csv`, "GET", exportSchema);
