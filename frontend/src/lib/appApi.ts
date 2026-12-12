/**
 * Typed client for application records.
 *
 * Follows the same contract style as `complianceApi.ts`: every response is
 * validated with Zod before it reaches a component, so a server change surfaces
 * as one clear error rather than as undefined deep in the render tree.
 */

import { z } from "zod";
import { controlCheckModulesSchema, controlChecksSchema, controlMonitorsSchema } from "./controlSchemas";

// A system role key or a per-org custom role key (KLR-080); never an enum any more.
const roleSchema = z.string().min(1).max(40);

const policyStatusSchema = z.enum([
  "draft",
  "in_review",
  "approved",
  "published",
  "needs_review",
  "archived",
]);

const userSchema = z.object({
  id: z.string().min(1).max(80),
  name: z.string().min(1).max(160),
  email: z.string().max(200),
  role: roleSchema,
  title: z.string().max(160),
  active: z.number().int(),
  origin: z.enum(["sample", "user"]),
});

const permissionSchema = z.object({ allowed: z.boolean(), reason: z.string().max(300) });

const policySchema = z.object({
  id: z.string().min(1).max(120),
  slug: z.string().min(1).max(120),
  title: z.string().min(1).max(200),
  summary: z.string().max(600),
  owner_user_id: z.string().max(80),
  owner_name: z.string().max(160),
  status: policyStatusSchema,
  version: z.string().max(20),
  published_version: z.string().max(20).nullable(),
  body: z.string(),
  change_note: z.string().max(600),
  author_name: z.string().max(160).nullable(),
  approved_by_name: z.string().max(160).nullable(),
  approved_at: z.string().max(40).nullable(),
  published_at: z.string().max(40).nullable(),
  review_cadence_months: z.number().int(),
  next_review_at: z.string().max(40).nullable(),
  archived_at: z.string().max(40).nullable(),
  origin: z.enum(["sample", "user"]),
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  assignment_total: z.number().int().nonnegative(),
  assignment_acknowledged: z.number().int().nonnegative(),
  acceptance_percent: z.number().int().min(0).max(100),
  controls: z.array(z.string().max(40)).max(80),
  can: z.object({
    edit: permissionSchema,
    submit: permissionSchema,
    approve: permissionSchema,
    publish: permissionSchema,
    archive: permissionSchema,
    delete: permissionSchema,
  }),
});

const policyVersionSchema = z.object({
  id: z.number().int(),
  policy_id: z.string().max(120),
  version: z.string().max(20),
  body: z.string(),
  change_note: z.string().max(600),
  created_at: z.string().max(40),
  approved_at: z.string().max(40).nullable(),
  published_at: z.string().max(40).nullable(),
  author_name: z.string().max(160).nullable(),
  approver_name: z.string().max(160).nullable(),
});

const assignmentSchema = z.object({
  id: z.number().int(),
  policy_id: z.string().max(120),
  policy_version_id: z.number().int(),
  user_id: z.string().max(80),
  user_name: z.string().max(160),
  user_email: z.string().max(200),
  user_role: roleSchema,
  version: z.string().max(20),
  assigned_at: z.string().max(40),
  due_at: z.string().max(40).nullable(),
  acknowledged_at: z.string().max(40).nullable(),
});

const auditEventSchema = z.object({
  id: z.number().int(),
  at: z.string().max(40),
  actor_user_id: z.string().max(80).nullable(),
  actor_name: z.string().max(160),
  action: z.string().max(80),
  entity_type: z.string().max(60),
  entity_id: z.string().max(120),
  summary: z.string().max(400),
  detail: z.unknown(),
});

const sessionSchema = z.object({
  actor: z.object({
    user_id: z.string().max(80).nullable(),
    name: z.string().max(160),
    role: roleSchema,
    role_name: z.string().max(60).optional(),
    permissions: z.array(z.string()).optional(),
  }),
  users: z.array(userSchema).max(500),
  authentication: z.string().max(40),
  notice: z.string().max(300),
});

const policyListSchema = z.object({
  policies: z.array(policySchema).max(1000),
  sample_counts: z.object({ users: z.number().int(), policies: z.number().int() }),
});
const policyEnvelope = z.object({ policy: policySchema });
const versionsEnvelope = z.object({ versions: z.array(policyVersionSchema).max(500) });
const assignmentsEnvelope = z.object({ assignments: z.array(assignmentSchema).max(2000) });
const auditEventsEnvelope = z.object({ events: z.array(auditEventSchema).max(500) });
const deleteEnvelope = z.object({ deleted: z.string().max(120) });

export type AppUser = z.infer<typeof userSchema>;
export type Policy = z.infer<typeof policySchema>;
export type PolicyStatus = z.infer<typeof policyStatusSchema>;
export type PolicyVersion = z.infer<typeof policyVersionSchema>;
export type PolicyAssignment = z.infer<typeof assignmentSchema>;
export type AuditEvent = z.infer<typeof auditEventSchema>;
export type Session = z.infer<typeof sessionSchema>;

/** A failed request carrying the server's specific reason, for display in the UI. */
export class AppApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
    readonly detail: unknown = null,
  ) {
    super(message);
    this.name = "AppApiError";
  }
}

export const appQueryKeys = Object.freeze({
  session: ["app", "session"] as const,
  policies: ["app", "policies"] as const,
  policy: (id: string) => ["app", "policy", id] as const,
  versions: (id: string) => ["app", "policy", id, "versions"] as const,
  assignments: (id: string) => ["app", "policy", id, "assignments"] as const,
  audit: (id: string) => ["app", "policy", id, "audit"] as const,
});

export async function request<Schema extends z.ZodTypeAny>(
  path: string,
  method: "GET" | "POST" | "PATCH" | "PUT" | "DELETE",
  schema: Schema,
  body?: unknown,
): Promise<z.infer<Schema>> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      cache: "no-store",
      credentials: "include",
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
  } catch {
    throw new AppApiError("network_error", "Could not reach the Vestra API. Is the server running?", 0);
  }

  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      throw new AppApiError("invalid_response", "The API returned a response that was not JSON", response.status);
    }
  }

  if (!response.ok) {
    const shape = z
      .object({ error: z.string().optional(), message: z.string().optional(), detail: z.unknown().optional() })
      .safeParse(payload);
    const error = shape.success ? shape.data : {};
    throw new AppApiError(
      error.error ?? "request_failed",
      error.message ?? `Request failed with status ${response.status}`,
      response.status,
      error.detail ?? null,
    );
  }

  const parsed = schema.safeParse(payload);
  if (!parsed.success) {
    throw new AppApiError(
      "invalid_response",
      `The API returned an unexpected shape for ${method} ${path}`,
      response.status,
      parsed.error.issues.slice(0, 3),
    );
  }
  return parsed.data;
}

export const fetchSession = () => request("/session", "GET", sessionSchema);
export const fetchPolicies = (includeArchived = false) =>
  request(`/policies${includeArchived ? "?archived=1" : ""}`, "GET", policyListSchema);
export const fetchVersions = (id: string) =>
  request(`/policies/${encodeURIComponent(id)}/versions`, "GET", versionsEnvelope);
export const fetchAssignments = (id: string) =>
  request(`/policies/${encodeURIComponent(id)}/assignments`, "GET", assignmentsEnvelope);
export const fetchPolicyAudit = (id: string) =>
  request(`/policies/${encodeURIComponent(id)}/audit`, "GET", auditEventsEnvelope);

export const createPolicy = (input: {
  title: string;
  body?: string;
  summary?: string;
  owner_user_id?: string;
  review_cadence_months?: number;
  controls?: string[];
}) => request("/policies", "POST", policyEnvelope, input);

export const updatePolicy = (id: string, patch: Record<string, unknown>) =>
  request(`/policies/${encodeURIComponent(id)}`, "PATCH", policyEnvelope, patch);

export const saveVersion = (id: string, body: string, changeNote: string) =>
  request(`/policies/${encodeURIComponent(id)}/versions`, "POST", policyEnvelope, { body, change_note: changeNote });

export const transitionPolicy = (id: string, action: "submit" | "approve" | "publish" | "archive" | "restore") =>
  request(`/policies/${encodeURIComponent(id)}/${action}`, "POST", policyEnvelope, {});

export const deletePolicy = (id: string) =>
  request(`/policies/${encodeURIComponent(id)}`, "DELETE", deleteEnvelope);

export const assignPolicy = (id: string, userIds: string[]) =>
  request(`/policies/${encodeURIComponent(id)}/assignments`, "POST",
    z.object({ assignments: z.array(assignmentSchema), policy: policySchema }), { user_ids: userIds });

export const acknowledgeAssignment = (assignmentId: number) =>
  request(`/policy-assignments/${assignmentId}/acknowledge`, "POST", policyEnvelope, {});

export const POLICY_STATUS_LABELS: Record<PolicyStatus, string> = {
  draft: "Draft",
  in_review: "In review",
  approved: "Approved",
  published: "Published",
  needs_review: "Review due",
  archived: "Archived",
};

/* -------------------------------------------------------------------------
   Compliance core: frameworks, controls, documents, audits.
------------------------------------------------------------------------- */

const permission = z.object({ allowed: z.boolean(), reason: z.string().max(300) });

const implementationStatusSchema = z.enum(["not_started", "in_progress", "implemented", "not_applicable"]);
const monitoringStateSchema = z.enum([
  "manual", "declared_only", "awaiting_first_run", "passing", "failing", "check_failed", "stale", "unknown",
]);
const readinessSchema = z.enum(["ready", "unproven", "partial", "gap", "excluded"]);

const controlSchema = z.object({
  id: z.string().max(160),
  framework_id: z.string().max(80),
  requirement_id: z.string().max(160).nullable(),
  requirement_code: z.string().max(60).nullable(),
  requirement_title: z.string().max(300).nullable(),
  code: z.string().max(60),
  title: z.string().max(400),
  description: z.string().max(2000),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  implementation_status: implementationStatusSchema,
  automation: z.enum(["manual", "hybrid", "automatable"]),
  check_module: z.string().max(160).nullable(),
  // Every module mapped to this control, and the per-module result. `check_module`
  // stays as the first entry. Both default to empty for a server that predates them.
  check_modules: controlCheckModulesSchema,
  checks: controlChecksSchema,
  // Rules over NullExpert's own records that cover this control.
  monitors: controlMonitorsSchema,
  exception_note: z.string().max(2000),
  notes: z.string().max(2000),
  // 'catalog' is real content synced from catalogs/*.json; only 'sample' is demonstration data.
  origin: z.enum(["sample", "user", "catalog"]),
  monitoring_state: monitoringStateSchema,
  readiness: readinessSchema,
  evidence_count: z.number().int().nonnegative(),
  policy_count: z.number().int().nonnegative(),
  documents: z.array(z.object({
    id: z.string().max(160), title: z.string().max(300),
    status: z.string().max(40), expires_at: z.string().max(40).nullable(),
  })).max(200),
  policies: z.array(z.object({
    id: z.string().max(160), title: z.string().max(300), status: z.string().max(40),
  })).max(200),
  can: z.object({
    edit: permission, assign_owner: permission, link_evidence: permission,
    mark_implemented: permission, mark_not_applicable: permission,
  }),
});

const frameworkSchema = z.object({
  id: z.string().max(80),
  name: z.string().max(160),
  version: z.string().max(200),
  description: z.string().max(1000),
  status: z.enum(["not_started", "in_scope", "ready", "audit", "certified", "retired"]),
  scope_note: z.string().max(2000),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  control_total: z.number().int().nonnegative(),
  control_applicable: z.number().int().nonnegative(),
  control_ready: z.number().int().nonnegative(),
  control_excluded: z.number().int().nonnegative(),
  readiness_percent: z.number().int().min(0).max(100),
  monitored_controls: z.number().int().nonnegative(),
  failing_controls: z.number().int().nonnegative(),
  unowned_controls: z.number().int().nonnegative(),
  requirements: z.array(z.object({
    id: z.string().max(160), code: z.string().max(60),
    title: z.string().max(300), position: z.number().int(),
  })).max(200),
});

/**
 * One recorded day of a framework's readiness (`GET /api/v1/readiness-history`).
 * `trigger` says what recorded it, so a day recorded after a demo check run is
 * never mistaken for one recorded after a real run.
 */
const readinessPointSchema = z.object({
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  percent: z.number().int().min(0).max(100),
  passing: z.number().int().nonnegative(),
  total: z.number().int().nonnegative(),
  trigger: z.enum(["check_run", "demo_check_run", "scheduled"]),
});

const readinessHistorySchema = z.object({
  framework_id: z.string().max(200),
  days: z.number().int().min(1).max(366),
  history: z.array(readinessPointSchema).max(366),
});

/**
 * A file attached to an evidence document. `filename` is a display name only;
 * the server never sends where the bytes are stored.
 */
const documentFileSchema = z.object({
  id: z.number().int().positive(),
  document_id: z.string().max(160),
  filename: z.string().min(1).max(200),
  content_type: z.string().min(1).max(120),
  size_bytes: z.number().int().positive(),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  uploaded_by_user_id: z.string().max(80).nullable(),
  uploaded_by_name: z.string().max(160).nullable(),
  uploaded_at: z.string().max(40),
});

const documentSchema = z.object({
  id: z.string().max(160),
  title: z.string().max(300),
  category: z.string().max(80),
  description: z.string().max(2000),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  status: z.enum(["draft", "current", "expired", "archived"]),
  effective_status: z.enum(["draft", "current", "expired", "archived"]),
  content: z.string(),
  source_name: z.string().max(300),
  external_url: z.string().max(600),
  effective_at: z.string().max(40).nullable(),
  expires_at: z.string().max(40).nullable(),
  review_cadence_months: z.number().int(),
  days_until_expiry: z.number().int().nullable(),
  is_expiring: z.boolean(),
  has_file: z.boolean(),
  file_count: z.number().int().nonnegative(),
  files: z.array(documentFileSchema).max(500),
  control_count: z.number().int().nonnegative(),
  request_count: z.number().int().nonnegative(),
  controls: z.array(z.object({
    id: z.string().max(160), code: z.string().max(60), title: z.string().max(400),
  })).max(300),
  origin: z.enum(["sample", "user"]),
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  can: z.object({
    edit: permission, activate: permission, renew: permission, archive: permission,
    restore: permission, delete: permission, attach_file: permission, delete_file: permission,
  }),
});

const auditSampleSchema = z.object({
  id: z.number().int().positive(), checked_at: z.string().max(40),
  status: z.enum(["pass", "fail", "check_failed"]), check_module: z.string().max(160),
  evidence_sha256: z.string().max(128),
});

const informationRequestSchema = z.object({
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
    audit_id: z.string(), request_code: z.string(), control_id: z.string().nullable(),
    period_start: z.string().nullable(), period_end: z.string().nullable(), submitted_at: z.string(), submitted_by: z.string(),
    documents: z.array(z.object({
      id: z.string(), title: z.string(), status: z.string(), origin: z.string(), expires_at: z.string().nullable(),
      files: z.array(z.object({ id: z.number().int(), filename: z.string().max(300) })).max(100).optional(),
    })),
    observation: auditSampleSchema.nullable(),
  }).nullable().optional(),
  sample_options: z.array(auditSampleSchema).max(50).optional(),
  submitted_sample: auditSampleSchema.nullable().optional(),
  document_count: z.number().int().nonnegative(),
  documents: z.array(z.object({
    id: z.string().max(160), title: z.string().max(300),
    status: z.string().max(40), expires_at: z.string().max(40).nullable(),
    files: z.array(z.object({ id: z.number().int(), filename: z.string().max(300) })).max(100).optional(),
  })).max(200),
  can: z.object({ attach: permission, submit: permission, decide: permission }),
});

const auditSchema = z.object({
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
  requests: z.array(informationRequestSchema).max(500),
  request_total: z.number().int().nonnegative(),
  request_open: z.number().int().nonnegative(),
  request_submitted: z.number().int().nonnegative(),
  request_accepted: z.number().int().nonnegative(),
  request_not_required: z.number().int().nonnegative().optional(),
  request_rejected: z.number().int().nonnegative(),
  completion_percent: z.number().int().min(0).max(100),
  can: z.object({ advance: permission, add_request: permission, edit: permission }),
});

export type Control = z.infer<typeof controlSchema>;
export type Framework = z.infer<typeof frameworkSchema>;
export type ReadinessPoint = z.infer<typeof readinessPointSchema>;
export type ReadinessHistory = z.infer<typeof readinessHistorySchema>;
export type EvidenceDocument = z.infer<typeof documentSchema>;
export type DocumentFile = z.infer<typeof documentFileSchema>;
export type Audit = z.infer<typeof auditSchema>;
export type InformationRequest = z.infer<typeof informationRequestSchema>;
export type ImplementationStatus = z.infer<typeof implementationStatusSchema>;
export type MonitoringState = z.infer<typeof monitoringStateSchema>;

const controlEnvelope = z.object({ control: controlSchema });
const documentEnvelope = z.object({ document: documentSchema });
const auditEnvelope = z.object({ audit: auditSchema });

export const complianceQueryKeysV2 = Object.freeze({
  frameworks: ["app", "frameworks"] as const,
  readinessHistory: (frameworkId: string) => ["app", "readiness-history", frameworkId] as const,
  controls: ["app", "controls"] as const,
  control: (id: string) => ["app", "control", id] as const,
  documents: ["app", "documents"] as const,
  audits: ["app", "audits"] as const,
});

export const fetchFrameworks = () =>
  request("/frameworks", "GET", z.object({ frameworks: z.array(frameworkSchema).max(200) }));
export const updateFramework = (id: string, patch: Record<string, unknown>) =>
  request(`/frameworks/${encodeURIComponent(id)}`, "PATCH", z.object({ framework: frameworkSchema }), patch);
/** Catalog framework id ("pci-dss-4") or its org-namespaced row id; oldest day first. */
export const fetchReadinessHistory = (frameworkId: string, days = 30) =>
  request(`/readiness-history?framework=${encodeURIComponent(frameworkId)}&days=${days}`, "GET", readinessHistorySchema);

export const fetchControls = (frameworkId?: string) =>
  request(
    `/controls${frameworkId ? `?framework_id=${encodeURIComponent(frameworkId)}` : ""}`,
    "GET",
    z.object({ controls: z.array(controlSchema).max(2000) }),
  );
export const updateControl = (id: string, patch: Record<string, unknown>) =>
  request(`/controls/${encodeURIComponent(id)}`, "PATCH", controlEnvelope, patch);
export const linkControlDocument = (controlId: string, documentId: string) =>
  request(`/controls/${encodeURIComponent(controlId)}/documents`, "POST", controlEnvelope, { document_id: documentId });
export const unlinkControlDocument = (controlId: string, documentId: string) =>
  request(`/controls/${encodeURIComponent(controlId)}/documents/${encodeURIComponent(documentId)}`, "DELETE", controlEnvelope);
export const linkControlPolicy = (controlId: string, policyId: string) =>
  request(`/controls/${encodeURIComponent(controlId)}/policies`, "POST", controlEnvelope, { policy_id: policyId });
export const unlinkControlPolicy = (controlId: string, policyId: string) =>
  request(`/controls/${encodeURIComponent(controlId)}/policies/${encodeURIComponent(policyId)}`, "DELETE", controlEnvelope);

export const fetchDocuments = (includeArchived = false) =>
  request(`/documents${includeArchived ? "?archived=1" : ""}`, "GET",
    z.object({ documents: z.array(documentSchema).max(2000) }));
export const createDocument = (input: Record<string, unknown>) =>
  request("/documents", "POST", documentEnvelope, input);
export const updateDocument = (id: string, patch: Record<string, unknown>) =>
  request(`/documents/${encodeURIComponent(id)}`, "PATCH", documentEnvelope, patch);
export const activateDocument = (id: string) =>
  request(`/documents/${encodeURIComponent(id)}/activate`, "POST", documentEnvelope, {});
export const renewDocument = (id: string, content?: string) =>
  request(`/documents/${encodeURIComponent(id)}/renew`, "POST", documentEnvelope,
    content === undefined ? {} : { content });
export const restoreDocument = (id: string) =>
  request(`/documents/${encodeURIComponent(id)}/restore`, "POST", documentEnvelope, {});
export const archiveDocument = (id: string) =>
  request(`/documents/${encodeURIComponent(id)}/archive`, "POST", documentEnvelope, {});
export const deleteDocument = (id: string) =>
  request(`/documents/${encodeURIComponent(id)}`, "DELETE", z.object({ deleted: z.string().max(160) }));

/** The largest file the server accepts on one upload (10 MiB). */
export const MAX_DOCUMENT_FILE_BYTES = 10 * 1024 * 1024;

/** Declared types the server accepts, keyed by the file extensions a browser may not type. */
export const DOCUMENT_FILE_TYPES: Readonly<Record<string, string>> = Object.freeze({
  pdf: "application/pdf",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  gif: "image/gif",
  webp: "image/webp",
  csv: "text/csv",
  txt: "text/plain",
  json: "application/json",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
});

/** Same-origin link the browser follows to download a file; the session cookie authorizes it. */
export const documentFileUrl = (documentId: string, fileId: number) =>
  `/api/v1/documents/${encodeURIComponent(documentId)}/files/${fileId}`;

export const uploadDocumentFile = (
  documentId: string,
  input: { filename: string; content_type: string; data_base64: string },
) => request(`/documents/${encodeURIComponent(documentId)}/files`, "POST",
  z.object({ file: documentFileSchema, document: documentSchema }), input);

export const deleteDocumentFile = (documentId: string, fileId: number) =>
  request(`/documents/${encodeURIComponent(documentId)}/files/${fileId}`, "DELETE",
    z.object({ deleted: z.number().int(), document: documentSchema }));

const observationNote = z.object({ id: z.number().int(), author_name: z.string(), body: z.string().max(1000), created_at: z.string() });
export const fetchObservationNotes = (id: number) => request(`/observations/${id}/notes`, "GET", z.object({ notes: z.array(observationNote) }));
export const addObservationNote = (id: number, body: string) => request(`/observations/${id}/notes`, "POST", z.object({ note: observationNote }), { body });

export const fetchAudits = () => request("/audits", "GET", z.object({ audits: z.array(auditSchema).max(200) }));
export const createAudit = (input: Record<string, unknown>) => request("/audits", "POST", auditEnvelope, input);
export const fetchAuditSamples = (id: string, day: string) =>
  request(`/audits/${encodeURIComponent(id)}?sample_date=${encodeURIComponent(day)}`, "GET", auditEnvelope);
export const assignAuditReviewer = (id: string, email: string) =>
  request(`/audits/${encodeURIComponent(id)}`, "PATCH", auditEnvelope, { reviewer_email: email });
export const advanceAudit = (id: string) =>
  request(`/audits/${encodeURIComponent(id)}/advance`, "POST", auditEnvelope, {});
export const addAuditRequest = (auditId: string, input: Record<string, unknown>) =>
  request(`/audits/${encodeURIComponent(auditId)}/requests`, "POST", auditEnvelope, input);
export const attachRequestDocument = (requestId: number, documentId: string, exclude = false) =>
  request(`/information-requests/${requestId}/attach`, "POST", auditEnvelope, { document_id: documentId, exclude });
export const submitRequest = (requestId: number, snapshotId?: number) =>
  request(`/information-requests/${requestId}/submit`, "POST", auditEnvelope, { snapshot_id: snapshotId });
export const decideRequest = (requestId: number, accept: boolean, note = "", notRequired = false) =>
  request(`/information-requests/${requestId}/decide`, "POST", auditEnvelope, { accept, note, not_required: notRequired });

export const IMPLEMENTATION_LABELS: Record<ImplementationStatus, string> = {
  not_started: "Not started",
  in_progress: "In progress",
  implemented: "Implemented",
  not_applicable: "Not applicable",
};

export const MONITORING_LABELS: Record<MonitoringState, string> = {
  manual: "Manual",
  declared_only: "Declared, not registered",
  awaiting_first_run: "Awaiting first run",
  passing: "Passing",
  failing: "Failing",
  check_failed: "Collection failed",
  stale: "Stale",
  unknown: "Unknown",
};

export const READINESS_LABELS: Record<z.infer<typeof readinessSchema>, string> = {
  ready: "Ready",
  unproven: "Unproven",
  partial: "Partial",
  gap: "Gap",
  excluded: "Excluded",
};

/* -------------------------------------------------------------------------
   Phase 3: personnel, security tasks, access requests.
------------------------------------------------------------------------- */

const employmentStatusSchema = z.enum(["candidate", "onboarding", "active", "offboarding", "offboarded"]);
const taskStatusSchema = z.enum(["open", "completed", "waived"]);
const accessStatusSchema = z.enum(["pending", "approved", "denied", "revoked"]);

const securityTaskSchema = z.object({
  id: z.number().int(),
  user_id: z.string().max(80),
  user_name: z.string().max(160),
  title: z.string().max(300),
  description: z.string().max(2000),
  category: z.enum(["training", "policy", "device", "access", "background_check", "evidence", "offboarding"]),
  source: z.enum(["manual", "onboarding", "offboarding"]),
  status: taskStatusSchema,
  requires_evidence: z.number().int(),
  evidence_document_id: z.string().max(160).nullable(),
  evidence_document: z.object({
    id: z.string().max(160), title: z.string().max(300), status: z.string().max(40),
  }).nullable(),
  due_at: z.string().max(40).nullable(),
  completed_at: z.string().max(40).nullable(),
  waived_reason: z.string().max(1000),
  waived_by_name: z.string().max(160).nullable(),
  is_overdue: z.boolean(),
  origin: z.enum(["sample", "user"]),
  can: z.object({ complete: permission, attach: permission, waive: permission }),
});

const personSchema = z.object({
  id: z.string().max(80),
  name: z.string().max(160),
  email: z.string().max(200),
  role: roleSchema,
  title: z.string().max(160),
  active: z.number().int(),
  origin: z.enum(["sample", "user"]),
  employment_type: z.enum(["employee", "contractor", "intern", "service"]),
  employment_status: employmentStatusSchema,
  department: z.string().max(120),
  manager_user_id: z.string().max(80).nullable(),
  manager_name: z.string().max(160).nullable(),
  started_at: z.string().max(40).nullable(),
  ended_at: z.string().max(40).nullable(),
  background_check_status: z.enum(["not_required", "pending", "cleared", "failed"]),
  background_check_at: z.string().max(40).nullable(),
  task_total: z.number().int().nonnegative(),
  task_open: z.number().int().nonnegative(),
  task_overdue: z.number().int().nonnegative(),
  policy_pending: z.number().int().nonnegative(),
  policy_total: z.number().int().nonnegative(),
  attestation_percent: z.number().int().min(0).max(100),
  ownership: z.object({
    controls: z.number().int(), policies: z.number().int(),
    frameworks: z.number().int(), documents: z.number().int(),
  }),
  owns_total: z.number().int().nonnegative(),
  onboarding_open: z.number().int().nonnegative(),
  offboarding_open: z.number().int().nonnegative(),
  can: z.object({
    edit: permission, start_onboarding: permission, activate: permission,
    start_offboarding: permission, cancel_offboarding: permission, complete_offboarding: permission,
  }),
});

const accessRequestSchema = z.object({
  id: z.number().int(),
  requester_name: z.string().max(200),
  organization: z.string().max(200),
  email: z.string().max(200),
  resource: z.string().max(300),
  kind: z.enum(["trust_center", "internal_system", "evidence_package"]),
  scope_list: z.array(z.string().max(200)).max(50),
  note: z.string().max(2000),
  status: accessStatusSchema,
  effective_status: z.enum(["pending", "approved", "denied", "revoked", "expired"]),
  requested_at: z.string().max(40),
  decided_at: z.string().max(40).nullable(),
  decided_by_name: z.string().max(160).nullable(),
  decision_note: z.string().max(1000),
  expires_at: z.string().max(40).nullable(),
  days_until_expiry: z.number().int().nullable(),
  is_expiring: z.boolean(),
  unverified_domain: z.boolean(),
  origin: z.enum(["sample", "user"]),
  can: z.object({ approve: permission, deny: permission, revoke: permission }),
});

export type Person = z.infer<typeof personSchema>;
export type SecurityTask = z.infer<typeof securityTaskSchema>;
export type AccessRequest = z.infer<typeof accessRequestSchema>;
export type EmploymentStatus = z.infer<typeof employmentStatusSchema>;

const personEnvelope = z.object({ person: personSchema });
const accessEnvelope = z.object({ request: accessRequestSchema });

export const peopleQueryKeys = Object.freeze({
  people: ["app", "people"] as const,
  person: (id: string) => ["app", "person", id] as const,
  workload: (id: string) => ["app", "workload", id] as const,
  tasks: ["app", "tasks"] as const,
  accessRequests: ["app", "access-requests"] as const,
});

export const fetchPeople = (includeOffboarded = false) =>
  request(`/people${includeOffboarded ? "?offboarded=1" : ""}`, "GET",
    z.object({ people: z.array(personSchema).max(2000) }));
export const fetchWorkload = (userId: string) =>
  request(`/people/${encodeURIComponent(userId)}/workload`, "GET", z.object({
    person: personSchema,
    tasks: z.array(securityTaskSchema).max(500),
    policy_assignments: z.array(z.object({
      id: z.number().int(), policy_id: z.string().max(160), title: z.string().max(300),
      version: z.string().max(20), due_at: z.string().max(40).nullable(),
      acknowledged_at: z.string().max(40).nullable(),
    })).max(500),
  }));
export const createPerson = (input: Record<string, unknown>) =>
  request("/people", "POST", personEnvelope, input);
export const updatePerson = (id: string, patch: Record<string, unknown>) =>
  request(`/people/${encodeURIComponent(id)}`, "PATCH", personEnvelope, patch);
export const personLifecycle = (
  id: string,
  action: "onboard" | "activate" | "offboard" | "offboard-cancel" | "offboard-complete",
) =>
  request(`/people/${encodeURIComponent(id)}/${action}`, "POST", personEnvelope, {});

/** Personnel CSV import columns, in template order. Mirrors `COLUMNS` in src/appstore/people_import.py. */
export const PERSON_IMPORT_COLUMNS = [
  "name", "email", "title", "department", "manager_email", "employment_type", "started_at", "role",
] as const;
/** The server refuses a larger file (`MAX_BYTES` in people_import.py). */
export const PERSON_IMPORT_MAX_BYTES = 1024 * 1024;
/** The route's JSON body limit (`MAX_REQUEST_BYTES`), which escaping can reach before the file limit. */
export const PERSON_IMPORT_MAX_REQUEST_BYTES = 2 * PERSON_IMPORT_MAX_BYTES + 64 * 1024;
export const PERSON_IMPORT_MAX_ROWS = 1000;

const personImportRowSchema = z.object({
  row: z.number().int().positive(),
  email: z.string().max(200),
  name: z.string().max(200),
  action: z.enum(["create", "update", "skip", "error"]),
  messages: z.array(z.string().max(600)).max(20),
});

export const personImportSchema = z.object({
  dry_run: z.boolean(),
  update_existing: z.boolean(),
  applied: z.boolean(),
  columns: z.array(z.enum(PERSON_IMPORT_COLUMNS)).max(PERSON_IMPORT_COLUMNS.length),
  ignored_columns: z.array(z.string().max(60)).max(50),
  results: z.array(personImportRowSchema).max(PERSON_IMPORT_MAX_ROWS),
  totals: z.object({
    rows: z.number().int().nonnegative(),
    create: z.number().int().nonnegative(),
    update: z.number().int().nonnegative(),
    skip: z.number().int().nonnegative(),
    error: z.number().int().nonnegative(),
    blank: z.number().int().nonnegative(),
  }),
});

export type PersonImport = z.infer<typeof personImportSchema>;
export type PersonImportRow = z.infer<typeof personImportRowSchema>;

/**
 * Previews (`dry_run`) or applies a Personnel CSV. The API takes JSON only, so
 * the file travels as its text. A refused commit carries the per-row results
 * in its error detail; read them with `personImportFromError`.
 */
export const importPeopleCsv = (input: { csv: string; dry_run: boolean; update_existing: boolean }) =>
  request("/people/import", "POST", personImportSchema, input);

export function personImportFromError(error: unknown): PersonImport | null {
  if (!(error instanceof AppApiError)) return null;
  const parsed = z.object({ import: personImportSchema }).safeParse(error.detail);
  return parsed.success ? parsed.data.import : null;
}

export const fetchTasks = (userId?: string) =>
  request(`/tasks${userId ? `?user_id=${encodeURIComponent(userId)}` : ""}`, "GET",
    z.object({ tasks: z.array(securityTaskSchema).max(2000) }));
export const createTask = (input: Record<string, unknown>) =>
  request("/tasks", "POST", personEnvelope, input);
export const attachTaskEvidence = (taskId: number, documentId: string) =>
  request(`/tasks/${taskId}/attach`, "POST", personEnvelope, { document_id: documentId });
export const completeTask = (taskId: number) =>
  request(`/tasks/${taskId}/complete`, "POST", personEnvelope, {});
export const waiveTask = (taskId: number, reason: string) =>
  request(`/tasks/${taskId}/waive`, "POST", personEnvelope, { reason });

export const fetchAccessRequests = () =>
  request("/access-requests", "GET", z.object({ requests: z.array(accessRequestSchema).max(1000) }));
export const decideAccessRequest = (
  requestId: number,
  action: "approve" | "deny" | "revoke",
  body: Record<string, unknown> = {},
) => request(`/access-requests/${requestId}/${action}`, "POST", accessEnvelope, body);

export const EMPLOYMENT_LABELS: Record<EmploymentStatus, string> = {
  candidate: "Candidate",
  onboarding: "Onboarding",
  active: "Active",
  offboarding: "Offboarding",
  offboarded: "Offboarded",
};

export const TASK_CATEGORY_LABELS: Record<SecurityTask["category"], string> = {
  training: "Training",
  policy: "Policy",
  device: "Device",
  access: "Access",
  background_check: "Background check",
  evidence: "Evidence",
  offboarding: "Offboarding",
};

export const ACCESS_KIND_LABELS: Record<AccessRequest["kind"], string> = {
  trust_center: "Trust Center",
  internal_system: "Internal system",
  evidence_package: "Evidence package",
};

/* -------------------------------------------------------------------------
   Notification center: what needs the signed-in person, derived on read
   from records they may read (src/appstore/notifications.py). Nothing is
   stored, so an item leaves the list the moment its record is resolved.
------------------------------------------------------------------------- */

const notificationKindSchema = z.enum([
  "task", "attestation", "policy_review", "document", "vendor_review", "vendor_document",
  "risk_approval", "access_request", "information_request", "vulnerability",
  "incident", "continuity_exercise", "access_review", "soc2_program",
]);
const notificationSeveritySchema = z.enum(["overdue", "due_soon", "open"]);

const notificationSchema = z.object({
  id: z.string().min(1).max(200),
  kind: notificationKindSchema,
  title: z.string().max(300),
  detail: z.string().max(300),
  // An in-app path only. A scheme or a protocol-relative "//host" is refused,
  // so a notification can never send someone off-site.
  href: z.string().max(200).regex(/^\/(?!\/)[A-Za-z0-9/_-]*$/),
  due_at: z.string().max(40).nullable(),
  severity: notificationSeveritySchema,
});

const notificationsSchema = z.object({
  items: z.array(notificationSchema).max(2000),
  counts: z.object({ total: z.number().int().nonnegative(), overdue: z.number().int().nonnegative() }),
});

export type Notification = z.infer<typeof notificationSchema>;
export type NotificationKind = z.infer<typeof notificationKindSchema>;
export type NotificationSeverity = z.infer<typeof notificationSeveritySchema>;
export type Notifications = z.infer<typeof notificationsSchema>;

export const notificationQueryKeys = Object.freeze({
  list: ["app", "notifications"] as const,
});

export const fetchNotifications = () => request("/notifications", "GET", notificationsSchema);

/** The short due label, the same rule the email digest prints (`notifications.when`). */
export function notificationDue(item: Pick<Notification, "severity" | "due_at">): string {
  if (item.severity === "overdue") return "Overdue";
  if (item.due_at) return `Due ${item.due_at.slice(0, 10)}`;
  return "Waiting on you";
}

/* -------------------------------------------------------------------------
   Compliance calendar: every dated obligation the signed-in person may read,
   across the whole org, derived on read (src/appstore/calendar.py). Nothing
   is stored, and a record without a date is never placed on one.
------------------------------------------------------------------------- */

/** Server order, which is also the order the filter chips follow. */
export const CALENDAR_KINDS = [
  "policy_review", "document_expiry", "vendor_review", "task", "audit",
  "information_request", "access_expiry", "vulnerability", "milestone",
  "incident", "continuity_exercise", "access_review", "soc2_program",
] as const;
const calendarKindSchema = z.enum(CALENDAR_KINDS);
const calendarStatusSchema = z.enum(["overdue", "due_soon", "upcoming", "past"]);
const calendarDaySchema = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

const calendarEventSchema = z.object({
  id: z.string().min(1).max(200),
  kind: calendarKindSchema,
  title: z.string().max(300),
  date: calendarDaySchema,
  // In-app paths only, as for notifications: no scheme and no "//host".
  href: z.string().max(200).regex(/^\/(?!\/)[A-Za-z0-9/_-]*$/),
  status: calendarStatusSchema,
  owner_name: z.string().max(300).nullable(),
});

const calendarSchema = z.object({
  events: z.array(calendarEventSchema).max(20000),
  // Every kind the actor may read, including kinds with nothing in the range.
  kinds: z.array(calendarKindSchema).max(CALENDAR_KINDS.length),
});

export type CalendarEvent = z.infer<typeof calendarEventSchema>;
export type CalendarKind = z.infer<typeof calendarKindSchema>;
export type CalendarStatus = z.infer<typeof calendarStatusSchema>;
export type CalendarPayload = z.infer<typeof calendarSchema>;

/** The same wording `calendar.KIND_LABELS` writes into the .ics file. */
export const CALENDAR_KIND_LABELS: Record<CalendarKind, string> = {
  policy_review: "Policy review",
  document_expiry: "Evidence expiry",
  vendor_review: "Vendor review",
  task: "Security task",
  audit: "Audit period",
  information_request: "Audit request",
  access_expiry: "Access grant expiry",
  vulnerability: "Remediation window",
  milestone: "Roadmap milestone",
  incident: "Open incident",
  continuity_exercise: "Continuity exercise",
  access_review: "Access review",
  soc2_program: "SOC 2 program date",
};

export const CALENDAR_STATUS_LABELS: Record<CalendarStatus, string> = {
  overdue: "Overdue", due_soon: "Due soon", upcoming: "Upcoming", past: "Past",
};

export const calendarQueryKeys = Object.freeze({
  all: ["app", "calendar"] as const,
  range: (from: string, to: string) => ["app", "calendar", from, to] as const,
});

const calendarRange = (from: string, to: string) =>
  `from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`;

/** `from` and `to` are inclusive YYYY-MM-DD days, at most 400 days apart. */
export const fetchCalendar = (from: string, to: string) =>
  request(`/calendar?${calendarRange(from, to)}`, "GET", calendarSchema);

/** Same-origin link the browser follows to save the range as an .ics file.
 *  The session cookie authorizes it, so it is a download, not a feed. */
export const calendarIcsUrl = (from: string, to: string) => `/api/v1/calendar.ics?${calendarRange(from, to)}`;

/* -------------------------------------------------------------------------
   Phase 4: risk operations. Vulnerabilities, vendors, risks.
------------------------------------------------------------------------- */

const severitySchema = z.enum(["critical", "high", "medium", "low"]);
const slaStateSchema = z.enum(["on_track", "due_soon", "breached", "closed", "unknown"]);

const findingSchema = z.object({
  id: z.number().int(),
  identifier: z.string().max(80),
  title: z.string().max(400),
  component: z.string().max(200),
  asset: z.string().max(200),
  source: z.string().max(120),
  severity: severitySchema,
  status: z.enum(["open", "in_progress", "resolved", "verified", "deferred", "false_positive"]),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  control_id: z.string().max(160).nullable(),
  control_code: z.string().max(60).nullable(),
  control_title: z.string().max(400).nullable(),
  remediation: z.string().max(4000),
  decision_reason: z.string().max(1000),
  decided_by_name: z.string().max(160).nullable(),
  discovered_at: z.string().max(40),
  resolved_at: z.string().max(40).nullable(),
  verified_at: z.string().max(40).nullable(),
  sla_days: z.number().int(),
  sla_due_at: z.string().max(40).nullable(),
  age_days: z.number().int().nullable(),
  days_remaining: z.number().int().nullable(),
  sla_state: slaStateSchema,
  is_breached: z.boolean(),
  origin: z.enum(["sample", "user"]),
  can: z.object({
    edit: permission, start: permission, resolve: permission,
    verify: permission, defer: permission, dismiss: permission, reopen: permission,
  }),
});

const vendorFindingSchema = z.object({
  id: z.number().int(),
  vendor_id: z.string().max(160),
  title: z.string().max(400),
  detail: z.string().max(2000),
  severity: severitySchema,
  status: z.enum(["open", "remediated", "accepted"]),
  decision_reason: z.string().max(1000),
  decided_by_name: z.string().max(160).nullable(),
});

/** What a vendor document is. The order is the order the drawer lists them in. */
export const VENDOR_FILE_KINDS = [
  "soc2_type2", "soc2_type1", "iso27001", "pen_test", "contract", "dpa", "insurance", "other",
] as const;
const vendorFileKindSchema = z.enum(VENDOR_FILE_KINDS);
const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

/**
 * A vendor's own document: a report, certificate, letter, or agreement with an
 * optional valid-until date. Validity and `superseded` are derived on read
 * (src/appstore/vendor_files.py). `filename` is a display name only; the
 * server never sends where the bytes are stored.
 */
const vendorFileSchema = z.object({
  id: z.number().int().positive(),
  vendor_id: z.string().max(160),
  kind: vendorFileKindSchema,
  title: z.string().min(1).max(200),
  filename: z.string().min(1).max(200),
  content_type: z.string().min(1).max(120),
  size_bytes: z.number().int().positive(),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  valid_until: isoDate.nullable(),
  validity: z.enum(["no_expiry", "current", "expiring", "expired"]),
  days_until_expiry: z.number().int().nullable(),
  superseded: z.boolean(),
  uploaded_by_user_id: z.string().max(80).nullable(),
  uploaded_by_name: z.string().max(160).nullable(),
  uploaded_at: z.string().max(40),
});

/** The SOC 2 or ISO 27001 report valid the longest, and its state; `missing` when there is none. */
const vendorAssuranceSchema = z.object({
  status: z.enum(["current", "expiring", "expired", "missing"]),
  file_id: z.number().int().positive().nullable(),
  kind: vendorFileKindSchema.nullable(),
  title: z.string().max(200).nullable(),
  valid_until: isoDate.nullable(),
  days_until_expiry: z.number().int().nullable(),
});

const vendorSchema = z.object({
  id: z.string().max(160),
  name: z.string().max(200),
  category: z.string().max(120),
  criticality: severitySchema,
  status: z.enum(["prospective", "active", "offboarding", "terminated"]),
  assessment_status: z.enum(["not_started", "in_progress", "complete"]),
  security_owner_user_id: z.string().max(80).nullable(),
  security_owner_name: z.string().max(160).nullable(),
  business_owner_user_id: z.string().max(80).nullable(),
  business_owner_name: z.string().max(160).nullable(),
  data_access_list: z.array(z.string().max(160)).max(50),
  is_subprocessor: z.number().int(),
  assessment_note: z.string().max(2000),
  assessed_at: z.string().max(40).nullable(),
  next_review_at: z.string().max(40).nullable(),
  contract_end_at: z.string().max(40).nullable(),
  termination_note: z.string().max(1000),
  days_until_review: z.number().int().nullable(),
  review_overdue: z.boolean(),
  assessment_required: z.boolean(),
  documents: z.array(z.object({
    id: z.string().max(160), title: z.string().max(300), status: z.string().max(40),
    category: z.string().max(80), expires_at: z.string().max(40).nullable(),
    days_until_expiry: z.number().int().nullable(), is_expired: z.boolean(),
  })).max(200),
  document_count: z.number().int().nonnegative(),
  expired_document_count: z.number().int().nonnegative(),
  files: z.array(vendorFileSchema).max(500),
  assurance: vendorAssuranceSchema,
  findings: z.array(vendorFindingSchema).max(300),
  finding_open: z.number().int().nonnegative(),
  finding_total: z.number().int().nonnegative(),
  origin: z.enum(["sample", "user"]),
  can: z.object({
    edit: permission, start_assessment: permission, complete_assessment: permission,
    activate: permission, start_offboarding: permission, terminate: permission, accept_findings: permission,
    attach_file: permission, edit_file: permission, remove_file: permission,
  }),
});

const riskSchema = z.object({
  id: z.string().max(160),
  code: z.string().max(40),
  scenario: z.string().max(400),
  description: z.string().max(2000),
  category: z.string().max(120),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  inherent_likelihood: z.number().int().nullable(),
  inherent_impact: z.number().int().nullable(),
  residual_likelihood: z.number().int().nullable(),
  residual_impact: z.number().int().nullable(),
  inherent_score: z.number().int().nullable(),
  residual_score: z.number().int().nullable(),
  inherent_band: z.enum(["critical", "high", "medium", "low", "unscored"]),
  residual_band: z.enum(["critical", "high", "medium", "low", "unscored"]),
  reduction: z.number().int().nullable(),
  treatment: z.enum(["mitigate", "avoid", "accept", "transfer"]).nullable(),
  treatment_plan: z.string().max(4000),
  status: z.enum(["draft", "in_review", "approved", "closed"]),
  approved_by_name: z.string().max(160).nullable(),
  approved_at: z.string().max(40).nullable(),
  acceptance_note: z.string().max(2000),
  needs_written_acceptance: z.boolean(),
  identified_at: z.string().max(40),
  next_review_at: z.string().max(40).nullable(),
  closed_at: z.string().max(40).nullable(),
  controls: z.array(z.object({
    id: z.string().max(160), code: z.string().max(60),
    title: z.string().max(400), implementation_status: z.string().max(40),
  })).max(200),
  vendors: z.array(z.object({
    id: z.string().max(160), name: z.string().max(200), criticality: severitySchema,
  })).max(200),
  control_count: z.number().int().nonnegative(),
  origin: z.enum(["sample", "user"]),
  can: z.object({
    edit: permission, submit: permission, approve: permission, close: permission, reopen: permission,
  }),
});

export type Finding = z.infer<typeof findingSchema>;
export type Vendor = z.infer<typeof vendorSchema>;
export type VendorFile = z.infer<typeof vendorFileSchema>;
export type VendorFileKind = z.infer<typeof vendorFileKindSchema>;
export type VendorAssurance = z.infer<typeof vendorAssuranceSchema>;
export type VendorFinding = z.infer<typeof vendorFindingSchema>;
export type Risk = z.infer<typeof riskSchema>;
export type Severity = z.infer<typeof severitySchema>;
export type SlaState = z.infer<typeof slaStateSchema>;

const findingEnvelope = z.object({ finding: findingSchema });
const vendorEnvelope = z.object({ vendor: vendorSchema });
const riskEnvelope = z.object({ risk: riskSchema });

export const riskQueryKeys = Object.freeze({
  findings: ["app", "vulnerabilities"] as const,
  vendors: ["app", "vendors"] as const,
  risks: ["app", "risks"] as const,
});

export const fetchFindings = () =>
  request("/vulnerabilities", "GET", z.object({
    findings: z.array(findingSchema).max(5000),
    sla_policy: z.array(z.object({
      severity: severitySchema, days: z.number().int(), open_count: z.number().int(),
    })).max(10),
  }));
export const createFinding = (input: Record<string, unknown>) =>
  request("/vulnerabilities", "POST", findingEnvelope, input);
export const updateFinding = (id: number, patch: Record<string, unknown>) =>
  request(`/vulnerabilities/${id}`, "PATCH", findingEnvelope, patch);
export const findingAction = (
  id: number,
  action: "start" | "resolve" | "verify" | "reopen" | "defer" | "dismiss",
  body: Record<string, unknown> = {},
) => request(`/vulnerabilities/${id}/${action}`, "POST", findingEnvelope, body);

export const fetchVendors = (includeTerminated = false) =>
  request(`/vendors${includeTerminated ? "?terminated=1" : ""}`, "GET",
    z.object({ vendors: z.array(vendorSchema).max(2000) }));
export const createVendor = (input: Record<string, unknown>) =>
  request("/vendors", "POST", vendorEnvelope, input);
export const linkVendorDocument = (id: string, documentId: string) =>
  request(`/vendors/${encodeURIComponent(id)}/documents`, "POST", vendorEnvelope, { document_id: documentId });
export const vendorAction = (
  id: string,
  action: "assessment/start" | "assessment/complete" | "activate" | "offboard" | "terminate",
  body: Record<string, unknown> = {},
) => request(`/vendors/${encodeURIComponent(id)}/${action}`, "POST", vendorEnvelope, body);
export const addVendorFinding = (id: string, input: Record<string, unknown>) =>
  request(`/vendors/${encodeURIComponent(id)}/findings`, "POST", vendorEnvelope, input);
export const decideVendorFinding = (findingId: number, outcome: "remediated" | "accepted", reason = "") =>
  request(`/vendor-findings/${findingId}/decide`, "POST", vendorEnvelope, { outcome, reason });

/** Same-origin link the browser follows to download a vendor document; the session cookie authorizes it. */
export const vendorFileUrl = (vendorId: string, fileId: number) =>
  `/api/v1/vendors/${encodeURIComponent(vendorId)}/files/${fileId}`;

const vendorFileEnvelope = z.object({ file: vendorFileSchema, vendor: vendorSchema });

export const uploadVendorFile = (
  vendorId: string,
  input: {
    kind: VendorFileKind; title: string; valid_until: string | null;
    filename: string; content_type: string; data_base64: string;
  },
) => request(`/vendors/${encodeURIComponent(vendorId)}/files`, "POST", vendorFileEnvelope, input);

/** Corrects the valid-until date, the one field of a vendor document that can change. */
export const updateVendorFileValidity = (vendorId: string, fileId: number, validUntil: string | null) =>
  request(`/vendors/${encodeURIComponent(vendorId)}/files/${fileId}`, "PATCH", vendorFileEnvelope,
    { valid_until: validUntil });

export const deleteVendorFile = (vendorId: string, fileId: number) =>
  request(`/vendors/${encodeURIComponent(vendorId)}/files/${fileId}`, "DELETE",
    z.object({ deleted: z.number().int(), vendor: vendorSchema }));

export const VENDOR_FILE_KIND_LABELS: Record<VendorFileKind, string> = {
  soc2_type2: "SOC 2 Type II report",
  soc2_type1: "SOC 2 Type I report",
  iso27001: "ISO 27001 certificate",
  pen_test: "Penetration test letter",
  contract: "Contract",
  dpa: "Data processing agreement",
  insurance: "Insurance certificate",
  other: "Other document",
};

/** The kinds the assurance status is derived from; each must carry its valid-until date. */
export const VENDOR_ASSURANCE_KINDS: ReadonlySet<VendorFileKind> = new Set(["soc2_type2", "soc2_type1", "iso27001"]);

/** Days before a vendor document lapses that it counts as expiring (`vendor_files.EXPIRY_WARNING_DAYS`). */
export const VENDOR_FILE_WARNING_DAYS = 60;

export const fetchRisks = (includeClosed = false) =>
  request(`/risks${includeClosed ? "?closed=1" : ""}`, "GET", z.object({ risks: z.array(riskSchema).max(2000) }));
export const createRisk = (input: Record<string, unknown>) => request("/risks", "POST", riskEnvelope, input);
export const updateRisk = (id: string, patch: Record<string, unknown>) =>
  request(`/risks/${encodeURIComponent(id)}`, "PATCH", riskEnvelope, patch);
export const riskAction = (id: string, action: "submit" | "approve" | "close" | "reopen") =>
  request(`/risks/${encodeURIComponent(id)}/${action}`, "POST", riskEnvelope, {});
export const linkRiskControl = (id: string, controlId: string) =>
  request(`/risks/${encodeURIComponent(id)}/controls`, "POST", riskEnvelope, { control_id: controlId });

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low",
};

export const SLA_LABELS: Record<SlaState, string> = {
  on_track: "On track", due_soon: "Due soon", breached: "Past SLA", closed: "Closed", unknown: "Unknown",
};

export const FINDING_STATUS_LABELS: Record<Finding["status"], string> = {
  open: "Open", in_progress: "In progress", resolved: "Resolved",
  verified: "Verified", deferred: "Deferred", false_positive: "False positive",
};

export const VENDOR_STATUS_LABELS: Record<Vendor["status"], string> = {
  prospective: "Prospective", active: "Active", offboarding: "Offboarding", terminated: "Terminated",
};

export const RISK_STATUS_LABELS: Record<Risk["status"], string> = {
  draft: "Draft", in_review: "In review", approved: "Approved", closed: "Closed",
};

/* -------------------------------------------------------------------------
   Phase 5: customer trust. Answer library, questionnaires, Trust Center.
------------------------------------------------------------------------- */

const answerStatusSchema = z.enum(["draft", "approved", "archived"]);

const answerSourceSchema = z.object({
  kind: z.enum(["policy", "document", "control"]),
  ref_id: z.string().max(160),
  title: z.string().max(400).nullable(),
  detail: z.string().max(160).nullable(),
  linked_at: z.string().max(40),
  missing: z.boolean(),
});

const answerSchema = z.object({
  id: z.string().max(160),
  question: z.string().max(600),
  answer: z.string().max(8000),
  category: z.string().max(120),
  status: answerStatusSchema,
  library_state: z.enum(["draft", "approved", "archived", "review_due", "unbacked"]),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  approved_by_user_id: z.string().max(80).nullable(),
  approved_by_name: z.string().max(160).nullable(),
  approved_at: z.string().max(40).nullable(),
  review_cadence_months: z.number().int(),
  next_review_at: z.string().max(40).nullable(),
  days_until_review: z.number().int().nullable(),
  needs_review: z.boolean(),
  sources: z.array(answerSourceSchema).max(50),
  source_count: z.number().int().nonnegative(),
  live_source_count: z.number().int().nonnegative(),
  broken_source_count: z.number().int().nonnegative(),
  needs_backing: z.boolean(),
  used_count: z.number().int().nonnegative(),
  origin: z.enum(["sample", "user"]),
  can: z.object({
    edit: permission, link_source: permission, approve: permission,
    archive: permission, restore: permission, delete: permission,
  }),
  // Present only on match results.
  match_score: z.number().int().optional(),
  matched_terms: z.array(z.string().max(60)).max(40).optional(),
});

const questionnaireItemSchema = z.object({
  id: z.number().int(),
  questionnaire_id: z.string().max(160),
  position: z.number().int(),
  prompt: z.string().max(2000),
  response: z.string().max(8000),
  answer_id: z.string().max(160).nullable(),
  status: z.enum(["unanswered", "drafted", "approved"]),
  drafted_by_name: z.string().max(160).nullable(),
  approved_by_name: z.string().max(160).nullable(),
  approved_at: z.string().max(40).nullable(),
  from_library: z.boolean(),
  library: z.object({
    id: z.string().max(160),
    question: z.string().max(600),
    status: answerStatusSchema,
    diverged: z.boolean(),
  }).nullable(),
  can: z.object({ answer: permission, approve: permission, promote: permission }),
});

const questionnaireSchema = z.object({
  id: z.string().max(160),
  title: z.string().max(300),
  requester: z.string().max(200),
  kind: z.enum(["spreadsheet", "document", "portal"]),
  owner_user_id: z.string().max(80).nullable(),
  owner_name: z.string().max(160).nullable(),
  status: z.enum(["draft", "in_progress", "submitted"]),
  note: z.string().max(2000),
  due_at: z.string().max(40).nullable(),
  submitted_at: z.string().max(40).nullable(),
  submitted_by_name: z.string().max(160).nullable(),
  // The server caps a questionnaire at 2000 questions after an import.
  items: z.array(questionnaireItemSchema).max(2000),
  item_total: z.number().int().nonnegative(),
  item_approved: z.number().int().nonnegative(),
  item_drafted: z.number().int().nonnegative(),
  item_unanswered: z.number().int().nonnegative(),
  from_library_count: z.number().int().nonnegative(),
  progress_percent: z.number().int(),
  days_until_due: z.number().int().nullable(),
  is_overdue: z.boolean(),
  origin: z.enum(["sample", "user"]),
  can: z.object({
    edit: permission, add_item: permission, submit: permission,
    reopen: permission, delete: permission,
  }),
});

const trustItemSchema = z.object({
  id: z.number().int(),
  kind: z.enum(["framework", "document", "answer", "subprocessor"]),
  ref_id: z.string().max(160),
  position: z.number().int(),
  title: z.string().max(600),
  subtitle: z.string().max(300),
  detail: z.string().max(8000),
  withheld: z.boolean(),
  withheld_reason: z.string().max(300),
  readiness_percent: z.number().int().optional(),
  control_ready: z.number().int().optional(),
  control_applicable: z.number().int().optional(),
  program_status: z.string().max(40).optional(),
  expires_at: z.string().max(40).nullable().optional(),
});

const trustCenterSchema = z.object({
  id: z.string().max(40),
  headline: z.string().max(300),
  intro: z.string().max(2000),
  contact_email: z.string().max(200),
  accent: z.string().max(40),
  request_access_note: z.string().max(600),
  // The public address, /trust/{slug}. Null until an admin chooses one.
  slug: z.string().max(60).nullable(),
  revision: z.number().int(),
  published_at: z.string().max(40).nullable(),
  published_by_name: z.string().max(160).nullable(),
  is_published: z.boolean(),
  items: z.array(trustItemSchema).max(500),
  item_count: z.number().int().nonnegative(),
  withheld_count: z.number().int().nonnegative(),
  can: z.object({ edit: permission, select: permission, publish: permission, unpublish: permission }),
});

const publicItemSchema = trustItemSchema.omit({ id: true, withheld: true, withheld_reason: true });

const trustPublicSchema = z.object({
  published: z.boolean(),
  headline: z.string().max(300),
  intro: z.string().max(2000),
  contact_email: z.string().max(200),
  accent: z.string().max(40),
  request_access_note: z.string().max(600),
  frameworks: z.array(publicItemSchema).max(100),
  documents: z.array(publicItemSchema).max(200),
  answers: z.array(publicItemSchema).max(200),
  subprocessors: z.array(publicItemSchema).max(200),
  revision: z.number().int(),
  published_at: z.string().max(40).nullable(),
});

/*
 * The unauthenticated page at /trust/{slug}. The server already sends only an
 * allowlist; these schemas repeat it, and Zod drops any key not named here, so
 * a field added on the server by mistake still never reaches the page.
 */
const publicTrustItemSchema = z.object({
  kind: z.enum(["framework", "document", "answer", "subprocessor"]),
  title: z.string().max(600),
  subtitle: z.string().max(300),
  detail: z.string().max(8000),
  readiness_percent: z.number().int().optional(),
  control_ready: z.number().int().optional(),
  control_applicable: z.number().int().optional(),
});

const publicTrustPageSchema = z.object({
  company_name: z.string().max(200),
  headline: z.string().max(300),
  intro: z.string().max(2000),
  contact_email: z.string().max(200),
  request_access_note: z.string().max(600),
  published_at: z.string().max(40).nullable(),
  frameworks: z.array(publicTrustItemSchema).max(100),
  documents: z.array(publicTrustItemSchema).max(200),
  answers: z.array(publicTrustItemSchema).max(200),
  subprocessors: z.array(publicTrustItemSchema).max(200),
});

const trustCandidatesSchema = z.object({
  frameworks: z.array(z.object({
    id: z.string().max(160), name: z.string().max(200), version: z.string().max(200),
  })).max(200),
  documents: z.array(z.object({
    id: z.string().max(160), title: z.string().max(300), category: z.string().max(80),
  })).max(500),
  answers: z.array(z.object({
    id: z.string().max(160), question: z.string().max(600), category: z.string().max(120),
  })).max(500),
  subprocessors: z.array(z.object({
    id: z.string().max(160), name: z.string().max(200), category: z.string().max(120),
  })).max(500),
});

const questionnaireImportSchema = z.object({
  questionnaire: questionnaireSchema,
  added: z.number().int().nonnegative(),
  skipped_duplicates: z.number().int().nonnegative(),
  skipped_blank: z.number().int().nonnegative(),
  skipped_over_limit: z.number().int().nonnegative(),
});

const questionnaireExportFormat = z.enum(["csv", "json"]);

/** Same envelope as a generated report: the file in `content`, what it is in `meta`. */
const questionnaireExportSchema = z.object({
  content: z.string(),
  format: questionnaireExportFormat,
  filename: z.string().max(260),
  meta: z.object({
    questionnaire_id: z.string().max(160),
    title: z.string().max(300),
    generated_at: z.string().max(40),
    row_count: z.number().int().nonnegative(),
    approved_count: z.number().int().nonnegative(),
    origin: z.enum(["sample", "user"]),
    note: z.string().max(400),
  }),
});

export type LibraryAnswer = z.infer<typeof answerSchema>;
export type AnswerSource = z.infer<typeof answerSourceSchema>;
export type Questionnaire = z.infer<typeof questionnaireSchema>;
export type QuestionnaireItem = z.infer<typeof questionnaireItemSchema>;
export type QuestionnaireImport = z.infer<typeof questionnaireImportSchema>;
export type QuestionnaireExport = z.infer<typeof questionnaireExportSchema>;
export type QuestionnaireExportFormat = z.infer<typeof questionnaireExportFormat>;
export type TrustCenter = z.infer<typeof trustCenterSchema>;
export type TrustItem = z.infer<typeof trustItemSchema>;
export type TrustPublicPage = z.infer<typeof trustPublicSchema>;
export type TrustCandidates = z.infer<typeof trustCandidatesSchema>;
export type PublicTrustPage = z.infer<typeof publicTrustPageSchema>;
export type PublicTrustItem = z.infer<typeof publicTrustItemSchema>;

const answerEnvelope = z.object({ answer: answerSchema });
const questionnaireEnvelope = z.object({ questionnaire: questionnaireSchema });
const trustEnvelope = z.object({ trust_center: trustCenterSchema });

export const trustQueryKeys = Object.freeze({
  answers: ["app", "answers"] as const,
  questionnaires: ["app", "questionnaires"] as const,
  trustCenter: ["app", "trust-center"] as const,
  trustPublic: ["app", "trust-center", "public"] as const,
  trustCandidates: ["app", "trust-center", "candidates"] as const,
  suggestions: (itemId: number) => ["app", "questionnaire-item", itemId, "suggestions"] as const,
  // Outside the "app" prefix: it needs no session and belongs to no signed-in user.
  publicTrust: (slug: string) => ["public", "trust", slug] as const,
});

export const fetchAnswers = (includeArchived = false) =>
  request(`/answers${includeArchived ? "?archived=1" : ""}`, "GET",
    z.object({ answers: z.array(answerSchema).max(2000) }));
export const createAnswer = (input: Record<string, unknown>) =>
  request("/answers", "POST", answerEnvelope, input);
export const updateAnswer = (id: string, patch: Record<string, unknown>) =>
  request(`/answers/${encodeURIComponent(id)}`, "PATCH", answerEnvelope, patch);
export const deleteAnswer = (id: string) =>
  request(`/answers/${encodeURIComponent(id)}`, "DELETE", z.object({ deleted: z.string().max(160) }));
export const linkAnswerSource = (id: string, kind: AnswerSource["kind"], refId: string) =>
  request(`/answers/${encodeURIComponent(id)}/sources`, "POST", answerEnvelope, { kind, ref_id: refId });
export const unlinkAnswerSource = (id: string, kind: AnswerSource["kind"], refId: string) =>
  request(`/answers/${encodeURIComponent(id)}/sources/remove`, "POST", answerEnvelope, { kind, ref_id: refId });
export const answerAction = (id: string, action: "approve" | "archive" | "restore") =>
  request(`/answers/${encodeURIComponent(id)}/${action}`, "POST", answerEnvelope, {});

export const fetchQuestionnaires = () =>
  request("/questionnaires", "GET", z.object({ questionnaires: z.array(questionnaireSchema).max(1000) }));
export const createQuestionnaire = (input: Record<string, unknown>) =>
  request("/questionnaires", "POST", questionnaireEnvelope, input);
export const deleteQuestionnaire = (id: string) =>
  request(`/questionnaires/${encodeURIComponent(id)}`, "DELETE", z.object({ deleted: z.string().max(160) }));
export const addQuestionnaireItem = (id: string, prompt: string) =>
  request(`/questionnaires/${encodeURIComponent(id)}/items`, "POST", questionnaireEnvelope, { prompt });
/** The API takes JSON only, so the file travels as its text. */
export const importQuestionnaireCsv = (id: string, csv: string) =>
  request(`/questionnaires/${encodeURIComponent(id)}/import`, "POST", questionnaireImportSchema, { csv });
export const exportQuestionnaire = (id: string, format: QuestionnaireExportFormat) =>
  request(`/questionnaires/${encodeURIComponent(id)}/export?format=${format}`, "GET", questionnaireExportSchema);
export const questionnaireAction = (id: string, action: "submit" | "reopen") =>
  request(`/questionnaires/${encodeURIComponent(id)}/${action}`, "POST", questionnaireEnvelope, {});
export const answerQuestionnaireItem = (itemId: number, response: string, answerId?: string | null) =>
  request(`/questionnaire-items/${itemId}/answer`, "POST", questionnaireEnvelope,
    { response, ...(answerId ? { answer_id: answerId } : {}) });
export const approveQuestionnaireItem = (itemId: number) =>
  request(`/questionnaire-items/${itemId}/approve`, "POST", questionnaireEnvelope, {});
export const promoteQuestionnaireItem = (itemId: number, category = "General") =>
  request(`/questionnaire-items/${itemId}/promote`, "POST", questionnaireEnvelope, { category });
export const fetchSuggestions = (itemId: number) =>
  request(`/questionnaire-items/${itemId}/suggestions`, "GET", z.object({
    item_id: z.number().int(),
    prompt: z.string().max(2000),
    matches: z.array(answerSchema).max(20),
  }));

export const fetchTrustCenter = () => request("/trust-center", "GET", trustEnvelope);
export const fetchTrustPublic = () =>
  request("/trust-center/public", "GET", z.object({ page: trustPublicSchema }));
export const fetchTrustCandidates = () => request("/trust-center/candidates", "GET", trustCandidatesSchema);
export const updateTrustCenter = (patch: Record<string, unknown>) =>
  request("/trust-center", "PATCH", trustEnvelope, patch);
export const selectTrustItem = (kind: TrustItem["kind"], refId: string) =>
  request("/trust-center/items", "POST", trustEnvelope, { kind, ref_id: refId });
export const deselectTrustItem = (itemId: number) =>
  request(`/trust-center/items/${itemId}`, "DELETE", trustEnvelope);
export const trustAction = (action: "publish" | "unpublish") =>
  request(`/trust-center/${action}`, "POST", trustEnvelope, {});
/** No session needed. Every miss (unknown, unpublished, malformed) is the same 404. */
export const fetchPublicTrustPage = (slug: string) =>
  request(`/public/trust/${encodeURIComponent(slug)}`, "GET", z.object({ page: publicTrustPageSchema }));

/** Mirrors `trust_center.validate_slug`, so the form can explain before it submits. */
export const TRUST_SLUG_MIN = 3;
export const TRUST_SLUG_MAX = 60;
export function trustSlugProblem(slug: string): string {
  if (slug.length < TRUST_SLUG_MIN || slug.length > TRUST_SLUG_MAX) {
    return `Use ${TRUST_SLUG_MIN} to ${TRUST_SLUG_MAX} characters.`;
  }
  if (!/^[a-z0-9-]+$/.test(slug)) return "Use only lowercase letters, digits, and hyphens.";
  if (slug.startsWith("-") || slug.endsWith("-")) return "Start and end with a letter or digit.";
  return "";
}

export const ANSWER_STATE_LABELS: Record<LibraryAnswer["library_state"], string> = {
  draft: "Draft", approved: "Approved", archived: "Archived",
  review_due: "Review due", unbacked: "Backing gone",
};

export const QUESTIONNAIRE_STATUS_LABELS: Record<Questionnaire["status"], string> = {
  draft: "Not started", in_progress: "In progress", submitted: "Sent",
};

export const QUESTIONNAIRE_KIND_LABELS: Record<Questionnaire["kind"], string> = {
  spreadsheet: "Spreadsheet", document: "Document", portal: "Customer portal",
};

export const ITEM_STATUS_LABELS: Record<QuestionnaireItem["status"], string> = {
  unanswered: "Unanswered", drafted: "Needs approval", approved: "Approved",
};

export const TRUST_KIND_LABELS: Record<TrustItem["kind"], string> = {
  framework: "Framework", document: "Document", answer: "Answer", subprocessor: "Subprocessor",
};

// --------------------------------------------------------------- administration

const orgSettingsSchema = z.object({
  observation_review_window: z.enum(["none", "24h", "72h"]).default("none"),
  collection_cadence: z.enum(["manual", "daily"]).default("manual"),
  company_name: z.string().max(200),
  legal_entity: z.string().max(200),
  primary_domain: z.string().max(200),
  support_email: z.string().max(200),
  timezone: z.string().max(80),
  policy_profile: z.record(z.string(), z.string()).optional(),
  onboarding_dismissed_at: z.string().nullable().optional(),
});

// A role named by an SSO role mapping, checked by the server against this
// org's roles. An invalid one is skipped at sign-in and grants nothing.
const ssoMappedRoleSchema = z.object({
  role: z.string().max(60),
  role_name: z.string().max(60),
  valid: z.boolean(),
  problem: z.string().max(200),
});

const ssoRoleMappingSchema = z.object({
  groups_claim: z.string().max(80),
  rules: z.array(ssoMappedRoleSchema.extend({ group: z.string().max(256) })).max(100),
  default_role: ssoMappedRoleSchema.nullable(),
  // Block-level: any one means the mapping is not applied at all.
  problems: z.array(z.string().max(200)).max(10),
});

const ssoProviderSchema = z.object({
  id: z.string().max(80),
  label: z.string().max(160),
  authorize_endpoint: z.string().max(400),
  token_endpoint: z.string().max(400),
  userinfo_endpoint: z.string().max(400),
  redirect_uri: z.string().max(400),
  allow_signup: z.boolean(),
  role_mapping: ssoRoleMappingSchema.nullable(),
});

export type OrgSettings = z.infer<typeof orgSettingsSchema>;
export type SsoProvider = z.infer<typeof ssoProviderSchema>;
export type SsoRoleMapping = z.infer<typeof ssoRoleMappingSchema>;

const userEnvelope = z.object({ user: userSchema });
const orgSettingsEnvelope = z.object({ org_settings: orgSettingsSchema });

export const adminQueryKeys = Object.freeze({
  users: ["app", "users"] as const,
  orgSettings: ["app", "admin", "org-settings"] as const,
  ssoProviders: ["app", "admin", "sso-providers"] as const,
  auditLog: (entityType?: string) => ["app", "admin", "audit-log", entityType ?? "all"] as const,
});

// ------------------------------------------------------------------ roles

const roleRecordSchema = z.object({
  key: z.string().max(40),
  name: z.string().max(60),
  description: z.string().max(400),
  permissions: z.array(z.string().max(60)).max(200),
  is_system: z.boolean(),
  member_count: z.number().int().nonnegative(),
  created_at: z.string().nullable(),
  updated_at: z.string().nullable(),
  can: z.object({
    assign: permissionSchema, edit: permissionSchema, delete: permissionSchema, duplicate: permissionSchema,
  }),
});
export type RoleRecord = z.infer<typeof roleRecordSchema>;
const roleEnvelope = z.object({ role: roleRecordSchema });

const permissionCatalogSchema = z.object({
  resources: z.array(z.object({
    resource: z.string().max(40),
    group: z.string().max(40),
    label: z.string().max(80),
    actions: z.array(z.object({ key: z.string().max(60), action: z.string().max(40), label: z.string().max(80) })).max(20),
  })).max(100),
});
export type PermissionResource = z.infer<typeof permissionCatalogSchema>["resources"][number];

export const roleQueryKeys = Object.freeze({
  roles: ["app", "roles"] as const,
  catalog: ["app", "permissions"] as const,
});

export const fetchRoles = () => request("/roles", "GET", z.object({ roles: z.array(roleRecordSchema).max(200) }));
export const fetchPermissionCatalog = () => request("/permissions", "GET", permissionCatalogSchema);
export const createRole = (input: { name: string; description?: string; permissions: string[] }) =>
  request("/roles", "POST", roleEnvelope, input);
export const updateRole = (key: string, patch: { name?: string; description?: string; permissions?: string[] }) =>
  request(`/roles/${encodeURIComponent(key)}`, "PATCH", roleEnvelope, patch);
export const deleteRole = (key: string) =>
  request(`/roles/${encodeURIComponent(key)}`, "DELETE", z.object({ deleted: z.string().max(40) }));
export const duplicateRole = (key: string, input: { name?: string } = {}) =>
  request(`/roles/${encodeURIComponent(key)}/duplicate`, "POST", roleEnvelope, input);

export const fetchUsers = () => request("/users", "GET", z.object({ users: z.array(userSchema).max(2000) }));

export const createAdminUser = (input: { name: string; email: string; role: string; title?: string }) =>
  request("/admin/users", "POST", userEnvelope, input);

export const updateAdminUser = (id: string, patch: Record<string, unknown>) =>
  request(`/admin/users/${encodeURIComponent(id)}`, "PATCH", userEnvelope, patch);

export const setAdminUserPassword = (id: string, password: string) =>
  request(`/admin/users/${encodeURIComponent(id)}/password`, "POST", userEnvelope, { password });

export const fetchOrgSettings = () => request("/admin/org-settings", "GET", orgSettingsEnvelope);

export interface OrgSettingsPatch {
  observation_review_window?: "none" | "24h" | "72h";
  collection_cadence?: "manual" | "daily";
  company_name?: string;
  legal_entity?: string;
  primary_domain?: string;
  support_email?: string;
  timezone?: string;
  policy_profile?: Record<string, string>;
  onboarding_dismissed_at?: string | null;
  [key: string]: unknown;
}

export const updateOrgSettings = (patch: OrgSettingsPatch) =>
  request("/admin/org-settings", "PATCH", orgSettingsEnvelope, patch);

export const fetchSsoProviders = () =>
  request("/admin/sso-providers", "GET", z.object({ providers: z.array(ssoProviderSchema).max(50) }));

export const fetchAuditLog = (entityType?: string, limit = 100) =>
  request(
    `/audit-events?limit=${limit}${entityType ? `&entity_type=${encodeURIComponent(entityType)}` : ""}`,
    "GET",
    auditEventsEnvelope,
  );

const connectorStatusSchema = z.object({
  provider_id: z.string().max(80),
  config: z.record(z.string(), z.unknown()),
  secret_set: z.boolean(),
  secret_hint: z.string().max(4).nullable(),
});

export type ConnectorStatus = z.infer<typeof connectorStatusSchema>;

const connectorEnvelope = z.object({ connectors: z.array(connectorStatusSchema).max(200) });
const connectorRowEnvelope = z.object({ connector: connectorStatusSchema });

export const connectorQueryKeys = Object.freeze({
  status: ["app", "admin", "connectors"] as const,
});

export const fetchConnectorStatus = () => request("/admin/connectors", "GET", connectorEnvelope);

export const setConnectorCredentials = (
  providerId: string,
  patch: { config: Record<string, string>; secret?: string },
) => request(`/admin/connectors/${encodeURIComponent(providerId)}`, "PUT", connectorRowEnvelope, patch);

export const clearConnectorCredentials = (providerId: string) =>
  request(`/admin/connectors/${encodeURIComponent(providerId)}`, "DELETE", z.null());
