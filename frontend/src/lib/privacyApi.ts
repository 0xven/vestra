import { z } from "zod";
import { request } from "./appApi";

export const kinds = ["access", "correction", "erasure", "grievance", "nomination"] as const;
export const statuses = ["received", "verifying", "in_progress", "fulfilled", "rejected"] as const;
const rights = z.object({
  id: z.number(),
  reference: z.string(),
  kind: z.enum(kinds),
  status: z.enum(statuses),
  owner_name: z.string().nullable(),
  summary: z.string(),
  due_at: z.string(),
  due_basis: z.string(),
  days_until_due: z.number().nullable(),
  is_overdue: z.boolean(),
  principal_ref: z.string(),
  proof_note: z.string().nullish(),
  rejection_reason: z.string().nullish(),
  allowed_next: z.array(z.enum(statuses)),
});
const settings = z.object({ rights_response_days: z.number(), basis: z.string() });
const item = z.object({ request: rights });
export type RightsRequest = z.infer<typeof rights>;
export const privacyApi = {
  inbox: (filter: string) =>
    request(
      "/privacy/rights-requests" + (filter ? "?" + filter : ""),
      "GET",
      z.object({ requests: z.array(rights), summary: z.object({ open: z.number(), overdue: z.number() }) }),
    ),
  create: (data: { subject_id: string; kind: string; summary: string; received_at?: string }) =>
    request("/privacy/rights-requests", "POST", item, data),
  change: (id: number, data: { status: string; proof_note?: string; rejection_reason?: string }) =>
    request(`/privacy/rights-requests/${id}`, "PATCH", item, data),
  settings: () => request("/privacy/settings", "GET", z.object({ settings })),
  saveWindow: (days: number) =>
    request("/privacy/settings", "PUT", z.object({ settings }), { rights_response_days: days }),
};

const version = z.object({
  version: z.number(),
  language_code: z.string(),
  body_sha256: z.string(),
  created_by: z.string(),
  created_by_name: z.string().nullable(),
  created_at: z.string(),
  body: z.string().optional(),
});
const notice = z.object({ id: z.number(), title: z.string(), description: z.string(), version_count: z.number() });
const consent = z.object({
  principal_ref: z.string(),
  notices: z.array(
    z.object({
      notice_id: z.number(),
      notice_title: z.string(),
      state: z.string(),
      notice_version: z.number(),
      purpose: z.string(),
    }),
  ),
  history: z.array(
    z.object({
      id: z.number(),
      notice_id: z.number(),
      notice_version: z.number(),
      kind: z.string(),
      purpose: z.string(),
      recorded_at: z.string(),
    }),
  ),
});
export const noticeApi = {
  list: () => request("/privacy/notices", "GET", z.object({ notices: z.array(notice) })),
  detail: (id: number) =>
    request(`/privacy/notices/${id}`, "GET", z.object({ notice: notice.extend({ versions: z.array(version) }) })),
  create: (title: string, description: string) =>
    request("/privacy/notices", "POST", z.object({ notice }), { title, description }),
  publish: (id: number, language_code: string, body: string) =>
    request(`/privacy/notices/${id}/versions`, "POST", z.object({ version }), { language_code, body }),
  lookup: (ref: string) => request(`/privacy/consent/${encodeURIComponent(ref)}`, "GET", z.object({ consent })),
  record: (data: {
    notice_id: number;
    notice_version: number;
    subject_id: string;
    kind: string;
    purpose: string;
    consent_manager_id: string;
  }) => request("/privacy/consent-events", "POST", z.object({ consent }), data),
};
