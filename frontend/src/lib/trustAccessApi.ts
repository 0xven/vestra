/**
 * Typed client for Trust Center buyer access requests, clickwrap NDA,
 * and expiring share links.
 *
 * Kept in its own small domain module (matching `privacyApi.ts` and
 * `accessReviewsApi.ts`) so `appApi.ts` stays within bundle budgets while
 * every API response is still strictly validated with Zod.
 */

import { z } from "zod";
import { request } from "./appApi";

export const TRUST_ACCESS_STATUSES = ["pending", "approved", "denied", "revoked"] as const;

const trustAccessStatusSchema = z.enum(TRUST_ACCESS_STATUSES);

const publicNdaDocumentSchema = z.object({
  id: z.string().min(1).max(160),
  title: z.string().max(300),
  category: z.string().max(120).optional(),
});

const publicNdaSchema = z.object({
  require_nda: z.boolean(),
  title: z.string().max(200),
  version: z.number().int().nonnegative(),
  body: z.string(),
  body_sha256: z.string().max(128),
  documents: z.array(publicNdaDocumentSchema).max(200).optional(),
});

const trustNdaSchema = z.object({
  id: z.string().max(120).nullable(),
  version: z.number().int().nonnegative(),
  title: z.string().max(200),
  body: z.string(),
  body_sha256: z.string().max(128),
  require_nda: z.boolean(),
  updated_by_user_id: z.string().max(80).nullable(),
  updated_at: z.string().max(40).nullable(),
  is_default: z.boolean(),
});

const publicAccessRequestResultSchema = z.object({
  request_id: z.string().min(1).max(120),
  status: z.literal("pending"),
  submitted_at: z.string().max(40),
});

const sharedFileSchema = z.object({
  file_id: z.number().int(),
  filename: z.string().max(300),
  content_type: z.string().max(160),
  size_bytes: z.number().int().nonnegative(),
  sha256: z.string().max(128),
});

const sharedDocumentSchema = z.object({
  id: z.string().min(1).max(160),
  title: z.string().max(300),
  category: z.string().max(120),
  description: z.string().max(4000),
  expires_at: z.string().max(40).nullable(),
  files: z.array(sharedFileSchema).max(100),
});

const shareRedemptionSchema = z.object({
  company_name: z.string().max(200),
  expires_at: z.string().max(40),
  max_downloads: z.number().int().nonnegative(),
  download_count: z.number().int().nonnegative(),
  remaining_downloads: z.number().int().nonnegative(),
  documents: z.array(sharedDocumentSchema).max(200),
});

const shareTokenSummarySchema = z.object({
  id: z.string().min(1).max(120),
  request_id: z.string().min(1).max(120),
  allowed_document_ids: z.array(z.string().max(160)).max(200),
  expires_at: z.string().max(40),
  max_downloads: z.number().int().nonnegative(),
  download_count: z.number().int().nonnegative(),
  revoked_at: z.string().max(40).nullable(),
  created_at: z.string().max(40),
});

const trustAccessRequestSchema = z.object({
  id: z.string().min(1).max(120),
  requester_name: z.string().max(200),
  requester_email: z.string().max(254),
  company: z.string().max(200),
  reason: z.string().max(2000),
  requested_document_ids: z.array(z.string().max(160)).max(200),
  nda_version: z.number().int().nonnegative().nullable(),
  nda_sha256: z.string().max(128).nullable(),
  nda_accepted_at: z.string().max(40).nullable(),
  status: trustAccessStatusSchema,
  decided_by_user_id: z.string().max(80).nullable(),
  decided_by_name: z.string().max(160).nullable(),
  decided_at: z.string().max(40).nullable(),
  decision_note: z.string().max(2000),
  created_at: z.string().max(40),
  active_token_count: z.number().int().nonnegative(),
  tokens: z.array(shareTokenSummarySchema).max(100),
});

const publicNdaEnvelope = z.object({ nda: publicNdaSchema });
const trustNdaEnvelope = z.object({ nda: trustNdaSchema });
const accessRequestsEnvelope = z.object({ requests: z.array(trustAccessRequestSchema).max(1000) });
const accessRequestEnvelope = z.object({ request: trustAccessRequestSchema });
const approveAccessRequestEnvelope = z.object({
  request: trustAccessRequestSchema,
  share_token: z.string().min(1).max(256),
  share_path: z.string().max(400).nullable(),
  expires_at: z.string().max(40),
});

export type TrustAccessRequestStatus = z.infer<typeof trustAccessStatusSchema>;
export type PublicTrustNda = z.infer<typeof publicNdaSchema>;
export type TrustNda = z.infer<typeof trustNdaSchema>;
export type PublicAccessRequestResult = z.infer<typeof publicAccessRequestResultSchema>;
export type SharedTrustFile = z.infer<typeof sharedFileSchema>;
export type SharedTrustDocument = z.infer<typeof sharedDocumentSchema>;
export type ShareRedemption = z.infer<typeof shareRedemptionSchema>;
export type TrustShareTokenSummary = z.infer<typeof shareTokenSummarySchema>;
export type TrustAccessRequest = z.infer<typeof trustAccessRequestSchema>;
export type ApproveAccessRequestResult = z.infer<typeof approveAccessRequestEnvelope>;

export interface SubmitPublicAccessRequestInput {
  requester_name: string;
  requester_email: string;
  company: string;
  reason?: string;
  requested_document_ids: string[];
  nda_accepted: boolean;
}

export interface UpdateTrustNdaInput {
  title: string;
  body: string;
  require_nda: boolean;
}

export interface ApproveAccessRequestInput {
  expires_days?: number;
  note?: string;
  max_downloads?: number;
}

export const TRUST_ACCESS_STATUS_LABELS: Record<TrustAccessRequestStatus, string> = {
  pending: "Pending",
  approved: "Approved",
  denied: "Denied",
  revoked: "Revoked",
};

export const trustAccessQueryKeys = Object.freeze({
  publicNda: (slug: string) => ["public", "trust", slug, "nda"] as const,
  shareRedemption: (slug: string, token: string) => ["public", "trust", slug, "share", token] as const,
  nda: ["app", "trust-center", "nda"] as const,
  requests: (status?: TrustAccessRequestStatus) =>
    ["app", "trust-center", "access-requests", status ?? "all"] as const,
});

// ---------------------------------------------------------------- public buyer routes

export const fetchPublicNda = (slug: string) =>
  request(`/public/trust/${encodeURIComponent(slug)}/nda`, "GET", publicNdaEnvelope);

export const submitPublicAccessRequest = (slug: string, body: SubmitPublicAccessRequestInput) =>
  request(`/public/trust/${encodeURIComponent(slug)}/requests`, "POST", publicAccessRequestResultSchema, body);

export const redeemTrustShareToken = (slug: string, token: string) =>
  request(`/public/trust/${encodeURIComponent(slug)}/share/${encodeURIComponent(token)}`, "GET", shareRedemptionSchema);

export function trustShareFileDownloadUrl(slug: string, token: string, fileId: number | string): string {
  return `/api/v1/public/trust/${encodeURIComponent(slug)}/share/${encodeURIComponent(token)}/files/${encodeURIComponent(String(fileId))}`;
}

// ---------------------------------------------------------------- admin / operator routes

export const fetchTrustNda = () =>
  request("/trust-center/nda", "GET", trustNdaEnvelope);

export const updateTrustNda = (body: UpdateTrustNdaInput) =>
  request("/trust-center/nda", "PUT", trustNdaEnvelope, body);

export const fetchTrustAccessRequests = (status?: TrustAccessRequestStatus) =>
  request(
    `/trust-center/access-requests${status ? `?status=${encodeURIComponent(status)}` : ""}`,
    "GET",
    accessRequestsEnvelope,
  );

export const approveTrustAccessRequest = (id: string, body: ApproveAccessRequestInput = {}) =>
  request(
    `/trust-center/access-requests/${encodeURIComponent(id)}/approve`,
    "POST",
    approveAccessRequestEnvelope,
    body,
  );

export const denyTrustAccessRequest = (id: string, note = "") =>
  request(
    `/trust-center/access-requests/${encodeURIComponent(id)}/deny`,
    "POST",
    accessRequestEnvelope,
    { note },
  );

export const revokeTrustAccessRequest = (id: string, note = "") =>
  request(
    `/trust-center/access-requests/${encodeURIComponent(id)}/revoke`,
    "POST",
    accessRequestEnvelope,
    { note },
  );
