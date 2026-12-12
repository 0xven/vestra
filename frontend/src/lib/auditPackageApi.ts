/**
 * Typed client for audit PBC request seeding, scoped auditor file downloads,
 * and deterministic audit evidence package ZIP exports.
 *
 * Mirrors `src/api/features/audit_package.py` and `src/appstore/audit_package.py`.
 */

import { z } from "zod";
import { AppApiError, request } from "./appApi";

const permissionSchema = z.object({ allowed: z.boolean(), reason: z.string().max(300) });

const auditSampleSchema = z.object({
  id: z.number().int().positive(),
  checked_at: z.string().max(40),
  status: z.enum(["pass", "fail", "check_failed"]),
  check_module: z.string().max(160),
  evidence_sha256: z.string().max(128),
});

const seededRequestSchema = z.object({
  id: z.number().int(),
  audit_id: z.string().max(160),
  code: z.string().max(40),
  title: z.string().max(400),
  description: z.string().max(2000),
  control_id: z.string().max(160).nullable(),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  status: z.enum(["open", "submitted", "accepted", "rejected", "not_required"]),
  due_at: z.string().max(40).nullable(),
  submitted_at: z.string().max(40).nullable(),
  decided_at: z.string().max(40).nullable(),
  decided_by_name: z.string().max(160).nullable(),
  decision_note: z.string().max(1000),
  prepared_manifest: z.object({
    audit_id: z.string(),
    request_code: z.string(),
    control_id: z.string().nullable(),
    period_start: z.string().nullable(),
    period_end: z.string().nullable(),
    submitted_at: z.string(),
    submitted_by: z.string(),
    documents: z.array(z.object({
      id: z.string(),
      title: z.string(),
      status: z.string(),
      origin: z.string(),
      expires_at: z.string().nullable(),
      files: z.array(z.object({ id: z.number().int(), filename: z.string().max(300) })).max(100).optional(),
    })),
    observation: auditSampleSchema.nullable(),
  }).nullable().optional(),
  sample_options: z.array(auditSampleSchema).max(50).optional(),
  submitted_sample: auditSampleSchema.nullable().optional(),
  document_count: z.number().int().nonnegative(),
  documents: z.array(z.object({
    id: z.string().max(160),
    title: z.string().max(300),
    status: z.string().max(40),
    expires_at: z.string().max(40).nullable(),
    files: z.array(z.object({ id: z.number().int(), filename: z.string().max(300) })).max(100).optional(),
  })).max(200),
  can: z.object({ attach: permissionSchema, submit: permissionSchema, decide: permissionSchema }),
});

const seededAuditSchema = z.object({
  id: z.string().max(160),
  framework_id: z.string().max(80),
  framework_name: z.string().max(200).nullable(),
  name: z.string().max(300),
  auditor_org: z.string().max(200),
  auditor_contact: z.string().max(200),
  assigned_reviewer_id: z.string().nullable().optional(),
  status: z.enum(["planned", "fieldwork", "remediation", "complete"]),
  next_status: z.enum(["fieldwork", "remediation", "complete"]).nullable(),
  period_start: z.string().max(40).nullable(),
  period_end: z.string().max(40).nullable(),
  lead_user_id: z.string().max(80).nullable(),
  lead_name: z.string().max(160).nullable(),
  closed_at: z.string().max(40).nullable(),
  origin: z.enum(["sample", "user"]),
  requests: z.array(seededRequestSchema).max(500),
  request_total: z.number().int().nonnegative(),
  request_open: z.number().int().nonnegative(),
  request_submitted: z.number().int().nonnegative(),
  request_accepted: z.number().int().nonnegative(),
  request_not_required: z.number().int().nonnegative().optional(),
  request_rejected: z.number().int().nonnegative(),
  completion_percent: z.number().int().min(0).max(100),
  can: z.object({ advance: permissionSchema, add_request: permissionSchema, edit: permissionSchema }),
});

const seedPbcRequestsSchema = z.object({
  created_count: z.number().int().nonnegative(),
  skipped_count: z.number().int().nonnegative(),
  audit: seededAuditSchema,
});

export type SeedPbcRequestsResult = z.infer<typeof seedPbcRequestsSchema>;

export interface AuditPackageDownloadResult {
  filename: string;
  sizeBytes: number;
}

/** Same-origin download URL for the deterministic audit evidence package ZIP. */
export const auditPackageDownloadUrl = (auditId: string): string =>
  `/api/v1/audits/${encodeURIComponent(auditId)}/export`;

/**
 * Same-origin scoped file download URL for a document file linked to an audit
 * request. Accessible to both `audits:read` and assigned `audits:review_assigned`
 * reviewers without requiring workspace-wide `documents:read`.
 */
export const auditRequestFileDownloadUrl = (
  auditId: string,
  requestId: number,
  fileId: number,
): string =>
  `/api/v1/audits/${encodeURIComponent(auditId)}/requests/${requestId}/files/${fileId}`;

/** Idempotently creates one open PBC request per applicable control missing one. */
export const seedAuditPbcRequests = (auditId: string) =>
  request(
    `/audits/${encodeURIComponent(auditId)}/seed-requests`,
    "POST",
    seedPbcRequestsSchema,
    {},
  );

function fallbackArchiveFilename(auditId: string): string {
  const slug = auditId.trim().toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "") || "audit";
  return `vestra-audit-${slug}-package.zip`;
}

function parseContentDispositionFilename(header: string | null): string | null {
  if (!header) return null;
  const utf8Match = /filename\*=UTF-8''([^;\n]+)/i.exec(header);
  if (utf8Match?.[1]) {
    try {
      const decoded = decodeURIComponent(utf8Match[1].trim());
      if (decoded) return decoded;
    } catch {
      // Fall through to standard filename parameter.
    }
  }
  const plainMatch = /filename="?([^";\n]+)"?/i.exec(header);
  return plainMatch?.[1]?.trim() || null;
}

/**
 * Fetches the deterministic audit evidence package ZIP and triggers a browser
 * file download. Throws `AppApiError` on network or server errors so callers
 * can surface the exact reason in a toast.
 */
export async function downloadAuditPackage(auditId: string): Promise<AuditPackageDownloadResult> {
  let response: Response;
  try {
    response = await fetch(auditPackageDownloadUrl(auditId), {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new AppApiError("network_error", "Could not reach the Vestra API. Is the server running?", 0);
  }

  if (!response.ok) {
    let code = "request_failed";
    let message = `Request failed with status ${response.status}`;
    let detail: unknown = null;
    try {
      const text = await response.text();
      if (text) {
        const parsed = z
          .object({ error: z.string().optional(), message: z.string().optional(), detail: z.unknown().optional() })
          .safeParse(JSON.parse(text));
        if (parsed.success) {
          code = parsed.data.error ?? code;
          message = parsed.data.message ?? message;
          detail = parsed.data.detail ?? null;
        }
      }
    } catch {
      // Non-JSON error body; keep status-based message.
    }
    throw new AppApiError(code, message, response.status, detail);
  }

  const blob = await response.blob();
  const filename = parseContentDispositionFilename(response.headers.get("Content-Disposition"))
    ?? fallbackArchiveFilename(auditId);

  if (typeof URL.createObjectURL !== "function") {
    throw new AppApiError("download_unavailable", "File download is not available in this browser.", 0);
  }

  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  return { filename, sizeBytes: blob.size };
}
