/**
 * Incident register client (workstream D, docs/design/specs/2026-10-24-soc2-platform.md).
 *
 * Every lifecycle rule lives on the server; the schemas here only describe what
 * it returns. `can` on each incident is the server's answer to "may this person
 * take this step now, and if not, why", so the page never re-derives a gate.
 */

import { z } from "zod";
import { request } from "./appApi";

export const INCIDENT_SEVERITIES = ["critical", "high", "medium", "low"] as const;
export const INCIDENT_CATEGORIES = ["security", "availability", "processing_integrity", "confidentiality", "privacy"] as const;
export const INCIDENT_CLASSIFICATIONS = ["security_incident", "security_event"] as const;
export const INCIDENT_STATUSES = ["reported", "triaged", "contained", "resolved", "closed"] as const;

export type IncidentSeverity = typeof INCIDENT_SEVERITIES[number];
export type IncidentStatus = typeof INCIDENT_STATUSES[number];

export const INCIDENT_SEVERITY_LABELS: Record<IncidentSeverity, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low",
};
export const INCIDENT_STATUS_LABELS: Record<IncidentStatus, string> = {
  reported: "Reported", triaged: "Triaged", contained: "Contained", resolved: "Resolved", closed: "Closed",
};
export const INCIDENT_CATEGORY_LABELS: Record<typeof INCIDENT_CATEGORIES[number], string> = {
  security: "Security", availability: "Availability", processing_integrity: "Processing integrity",
  confidentiality: "Confidentiality", privacy: "Privacy",
};
export const INCIDENT_CLASSIFICATION_LABELS: Record<typeof INCIDENT_CLASSIFICATIONS[number], string> = {
  security_incident: "Security incident", security_event: "Security event",
};

const gateSchema = z.object({ allowed: z.boolean(), reason: z.string() });
const severity = z.enum(INCIDENT_SEVERITIES);
const stamp = z.string().nullable();

const updateSchema = z.object({
  id: z.number().int(),
  incident_id: z.number().int(),
  author_user_id: z.string().nullable(),
  author_name: z.string().nullable(),
  kind: z.enum(["note", "reopened"]),
  note: z.string(),
  created_at: z.string(),
});

const checklistItemSchema = z.object({
  id: z.string(), label: z.string(), required: z.boolean(), done: z.boolean(), at: stamp,
});

/** What the server returns to anyone who may read the register. */
export const fullIncidentSchema = z.object({
  view: z.literal("full"),
  id: z.number().int(),
  seq: z.number().int(),
  reference: z.string(),
  title: z.string(),
  description: z.string(),
  suggested_severity: severity.nullable(),
  severity: severity.nullable(),
  category: z.enum(INCIDENT_CATEGORIES),
  classification: z.enum(INCIDENT_CLASSIFICATIONS).nullable(),
  classification_rationale: z.string(),
  status: z.enum(INCIDENT_STATUSES),
  detected_at: z.string(),
  reported_at: z.string(),
  reported_by: z.string(),
  reported_by_name: z.string().nullable(),
  owner_user_id: z.string().nullable(),
  owner_name: z.string().nullable(),
  triaged_at: stamp,
  contained_at: stamp,
  containment_summary: z.string(),
  resolved_at: stamp,
  root_cause: z.string(),
  resolution_summary: z.string(),
  closed_at: stamp,
  closed_by: z.string().nullable(),
  closed_by_name: z.string().nullable(),
  customer_impact: z.string(),
  customer_notification_required: z.boolean(),
  customers_notified_at: stamp,
  regulators_notification_required: z.boolean(),
  regulators_notified_at: stamp,
  post_incident_review: z.string(),
  post_incident_review_at: stamp,
  significant: z.boolean(),
  affected_systems: z.string(),
  related_vendor_id: z.string().nullable(),
  related_vendor_name: z.string().nullable(),
  origin: z.enum(["sample", "user"]),
  hours_to_triage: z.number().nullable(),
  hours_to_contain: z.number().nullable(),
  hours_to_resolve: z.number().nullable(),
  open_age_hours: z.number().nullable(),
  is_open: z.boolean(),
  triage_overdue: z.boolean(),
  triaged_late: z.boolean(),
  closure_checklist: z.array(checklistItemSchema),
  close_gaps: z.array(z.string()),
  approval_required_to_close: z.boolean(),
  update_count: z.number().int(),
  updates: z.array(updateSchema).optional(),
  can: z.object({
    edit: gateSchema, triage: gateSchema, contain: gateSchema, resolve: gateSchema,
    close: gateSchema, reopen: gateSchema, add_update: gateSchema,
  }),
});

/** What a person who may only report sees of their own report. */
export const reporterIncidentSchema = z.object({
  view: z.literal("reporter"),
  id: z.number().int(),
  seq: z.number().int(),
  reference: z.string(),
  title: z.string(),
  description: z.string(),
  suggested_severity: severity.nullable(),
  status: z.enum(INCIDENT_STATUSES),
  detected_at: z.string(),
  reported_at: z.string(),
  origin: z.enum(["sample", "user"]),
});

export const incidentSchema = z.discriminatedUnion("view", [fullIncidentSchema, reporterIncidentSchema]);
export type FullIncident = z.infer<typeof fullIncidentSchema>;
export type ReporterIncident = z.infer<typeof reporterIncidentSchema>;
export type Incident = z.infer<typeof incidentSchema>;
export type IncidentUpdate = z.infer<typeof updateSchema>;

export const incidentSummarySchema = z.object({
  total: z.number().int(),
  open: z.number().int(),
  open_by_severity: z.record(z.string(), z.number().int()),
  open_unrated: z.number().int(),
  critical_high_open: z.number().int(),
  awaiting_triage: z.number().int(),
  triage_overdue: z.number().int(),
  awaiting_closure: z.number().int(),
  significant: z.number().int(),
  mean_hours_to_contain: z.number().nullable(),
  contained_in_window: z.number().int(),
  window_days: z.number().int(),
  triage_target_hours: z.number().int(),
  includes_sample: z.boolean(),
});
export type IncidentSummary = z.infer<typeof incidentSummarySchema>;

const listSchema = z.object({ view: z.enum(["full", "reporter"]), incidents: z.array(incidentSchema).max(5000) });
const oneSchema = z.object({ incident: incidentSchema });
const summaryEnvelope = z.object({ summary: incidentSummarySchema });

export const incidentQueryKeys = Object.freeze({
  all: ["app", "incidents"] as const,
  list: ["app", "incidents", "list"] as const,
  summary: ["app", "incidents", "summary"] as const,
  one: (id: number) => ["app", "incidents", "one", id] as const,
});

export type IncidentAction = "triage" | "contain" | "resolve" | "close" | "reopen";

export const fetchIncidents = () => request("/incidents", "GET", listSchema);
export const fetchIncident = (id: number) => request(`/incidents/${id}`, "GET", oneSchema);
export const fetchIncidentSummary = () => request("/incidents/summary", "GET", summaryEnvelope);
export const reportIncident = (input: Record<string, unknown>) => request("/incidents", "POST", oneSchema, input);
export const updateIncident = (id: number, patch: Record<string, unknown>) =>
  request(`/incidents/${id}`, "PATCH", oneSchema, patch);
export const incidentAction = (id: number, action: IncidentAction, body: Record<string, unknown> = {}) =>
  request(`/incidents/${id}/${action}`, "POST", oneSchema, body);
export const addIncidentNote = (id: number, note: string) =>
  request(`/incidents/${id}/updates`, "POST", oneSchema, { note });

/** Form rules the page checks before it sends anything; the server still decides. */
export const reportFormSchema = z.object({
  title: z.string().trim().min(1, "Give the incident a short title").max(200, "Keep the title under 200 characters"),
  description: z.string().trim().min(1, "Describe what happened").max(4000, "Keep the description under 4000 characters"),
  detected_at: z.string(),
  suggested_severity: z.union([z.enum(INCIDENT_SEVERITIES), z.literal("")]),
});

export const triageFormSchema = z.object({
  severity: z.enum(INCIDENT_SEVERITIES, { message: "Choose a severity" }),
  classification: z.enum(INCIDENT_CLASSIFICATIONS, { message: "Decide whether this is a security incident or a security event" }),
  classification_rationale: z.string().trim().min(1, "Explain why it is classified this way").max(2000),
  owner_user_id: z.string().min(1, "Assign an owner"),
  category: z.enum(INCIDENT_CATEGORIES),
});

export const containFormSchema = z.object({
  containment_summary: z.string().trim().min(1, "Describe how the incident was contained").max(4000),
});

export const resolveFormSchema = z.object({
  root_cause: z.string().trim().min(1, "State the root cause").max(4000),
  resolution_summary: z.string().trim().min(1, "Describe how it was resolved").max(4000),
});

export const reopenFormSchema = z.object({
  reason: z.string().trim().min(1, "Say why this incident is being reopened").max(4000),
});

export const noteFormSchema = z.object({ note: z.string().trim().min(1, "Write the note first").max(4000) });
