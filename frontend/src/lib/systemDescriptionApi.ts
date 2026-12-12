/**
 * Typed client for the SOC 2 system description (DC 200): the nine sections,
 * the CUEC register, subservice organizations with their CSOCs, and the
 * significant changes log. Every response is validated with Zod.
 */

import { z } from "zod";
import { request } from "./appApi";

const permission = z.object({ allowed: z.boolean(), reason: z.string().max(300) });
const origin = z.enum(["sample", "user"]);
const criteriaList = z.array(z.string().max(20)).max(80);

export const SECTION_STATUSES = ["draft", "in_review", "approved"] as const;
export type SectionStatus = (typeof SECTION_STATUSES)[number];
export const SECTION_STATUS_LABELS: Record<SectionStatus, string> = {
  draft: "Draft", in_review: "In review", approved: "Approved",
};

export const SUBSERVICE_METHODS = ["carve_out", "inclusive"] as const;
export type SubserviceMethod = (typeof SUBSERVICE_METHODS)[number];
export const METHOD_LABELS: Record<SubserviceMethod, string> = { carve_out: "Carve-out", inclusive: "Inclusive" };

export const MAX_SECTION_CONTENT = 20000;

const sectionSchema = z.object({
  id: z.string().regex(/^DC[1-9]$/),
  number: z.number().int().min(1).max(9),
  title: z.string().max(200),
  content: z.string().max(MAX_SECTION_CONTENT),
  status: z.enum(SECTION_STATUSES),
  last_edited_by_user_id: z.string().max(80).nullable(),
  last_edited_by_name: z.string().max(160).nullable(),
  last_edited_at: z.string().max(40).nullable(),
  submitted_by_name: z.string().max(160).nullable(),
  submitted_at: z.string().max(40).nullable(),
  approved_by_name: z.string().max(160).nullable(),
  approved_at: z.string().max(40).nullable(),
  origin,
  updated_at: z.string().max(40).nullable(),
  can: z.object({ edit: permission, submit: permission, approve: permission }),
});
export type DescriptionSection = z.infer<typeof sectionSchema>;

const dc8Schema = z.object({
  criteria: z.array(z.object({ id: z.string().max(20), title: z.string().max(400), reason: z.string().max(1000) })).max(200),
  out_of_scope_categories: z.array(z.string().max(60)).max(10).default([]),
});

const descriptionSchema = z.object({
  sections: z.array(sectionSchema).length(9),
  dc4: z.object({
    incidents: z.array(z.object({
      title: z.string().max(300), occurred_on: z.string().max(40), summary: z.string().max(2000),
    })).max(200),
    total: z.number().int().optional(),
    source: z.enum(["none", "incident_register"]),
  }),
  dc5: z.object({
    criteria_total: z.number().int(), not_applicable: z.number().int(), applicable: z.number().int(),
    out_of_scope: z.number().int().default(0),
  }),
  dc8: dc8Schema,
  criteria_options: z.array(z.object({ id: z.string().max(20), title: z.string().max(400) })).max(400),
});
export type SystemDescription = z.infer<typeof descriptionSchema>;
export type CriterionOption = SystemDescription["criteria_options"][number];

const cuecSchema = z.object({
  id: z.string().max(60),
  code: z.string().max(40),
  description: z.string().max(2000),
  criteria: criteriaList,
  status: z.enum(["active", "archived"]),
  origin,
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  can: z.object({ edit: permission, archive: permission, restore: permission }),
});
export type Cuec = z.infer<typeof cuecSchema>;

const csocSchema = z.object({
  id: z.string().max(60), description: z.string().max(2000), criteria: criteriaList,
  created_at: z.string().max(40), updated_at: z.string().max(40),
});
export type Csoc = z.infer<typeof csocSchema>;

const reportSchema = z.object({
  state: z.enum(["current", "expiring", "expired", "none"]),
  kind: z.string().max(40).nullable(),
  kind_label: z.string().max(80).nullable(),
  title: z.string().max(300).nullable(),
  valid_until: z.string().max(10).nullable(),
  days_until_expiry: z.number().int().nullable(),
});
export type AssuranceReport = z.infer<typeof reportSchema>;

const subserviceSchema = z.object({
  id: z.string().max(60),
  vendor_id: z.string().max(80),
  vendor_name: z.string().max(200),
  vendor_status: z.string().max(40),
  services_provided: z.string().max(2000),
  method: z.enum(SUBSERVICE_METHODS),
  criteria: criteriaList,
  monitoring_approach: z.string().max(2000),
  status: z.enum(["active", "archived"]),
  origin,
  csocs: z.array(csocSchema).max(100),
  report: reportSchema,
  concerns: z.array(z.string().max(300)).max(20),
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  can: z.object({ edit: permission, archive: permission, restore: permission, add_csoc: permission }),
});
export type SubserviceOrg = z.infer<typeof subserviceSchema>;

const changeSchema = z.object({
  id: z.string().max(60),
  changed_on: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  title: z.string().max(200),
  description: z.string().max(4000),
  criteria: criteriaList,
  origin,
  created_at: z.string().max(40),
  updated_at: z.string().max(40),
  can: z.object({ edit: permission, delete: permission }),
});
export type SystemChange = z.infer<typeof changeSchema>;

export const systemDescriptionQueryKeys = Object.freeze({
  description: ["app", "soc2", "system-description"] as const,
  cuecs: ["app", "soc2", "cuecs"] as const,
  subservices: ["app", "soc2", "subservice-orgs"] as const,
  changes: ["app", "soc2", "system-changes"] as const,
});

const BASE = "/soc2";
const sectionEnvelope = z.object({ section: sectionSchema });
const cuecEnvelope = z.object({ cuec: cuecSchema });
const subserviceEnvelope = z.object({ subservice_org: subserviceSchema });
const changeEnvelope = z.object({ change: changeSchema });

export const systemDescriptionExportUrl = "/api/v1/soc2/system-description/export";

export const fetchSystemDescription = () => request(`${BASE}/system-description`, "GET", descriptionSchema);
export const saveSection = (id: string, content: string) =>
  request(`${BASE}/system-description/sections/${id}`, "PUT", sectionEnvelope, { content });
export const submitSection = (id: string) =>
  request(`${BASE}/system-description/sections/${id}/submit`, "POST", sectionEnvelope, {});
export const approveSection = (id: string) =>
  request(`${BASE}/system-description/sections/${id}/approve`, "POST", sectionEnvelope, {});

export const fetchCuecs = () => request(`${BASE}/cuecs`, "GET", z.object({ cuecs: z.array(cuecSchema).max(500) }));
export const createCuec = (input: Record<string, unknown>) => request(`${BASE}/cuecs`, "POST", cuecEnvelope, input);
export const updateCuec = (id: string, patch: Record<string, unknown>) =>
  request(`${BASE}/cuecs/${id}`, "PATCH", cuecEnvelope, patch);
export const cuecAction = (id: string, action: "archive" | "restore") =>
  request(`${BASE}/cuecs/${id}/${action}`, "POST", cuecEnvelope, {});

export const fetchSubserviceOrgs = () =>
  request(`${BASE}/subservice-orgs`, "GET", z.object({ subservice_orgs: z.array(subserviceSchema).max(500) }));
export const createSubserviceOrg = (input: Record<string, unknown>) =>
  request(`${BASE}/subservice-orgs`, "POST", subserviceEnvelope, input);
export const updateSubserviceOrg = (id: string, patch: Record<string, unknown>) =>
  request(`${BASE}/subservice-orgs/${id}`, "PATCH", subserviceEnvelope, patch);
export const subserviceAction = (id: string, action: "archive" | "restore") =>
  request(`${BASE}/subservice-orgs/${id}/${action}`, "POST", subserviceEnvelope, {});
export const addCsoc = (id: string, input: Record<string, unknown>) =>
  request(`${BASE}/subservice-orgs/${id}/csocs`, "POST", subserviceEnvelope, input);
export const removeCsoc = (id: string, csocId: string) =>
  request(`${BASE}/subservice-orgs/${id}/csocs/${csocId}`, "DELETE", subserviceEnvelope);

export const fetchSystemChanges = () =>
  request(`${BASE}/system-changes`, "GET", z.object({ changes: z.array(changeSchema).max(1000) }));
export const createSystemChange = (input: Record<string, unknown>) =>
  request(`${BASE}/system-changes`, "POST", changeEnvelope, input);
export const updateSystemChange = (id: string, patch: Record<string, unknown>) =>
  request(`${BASE}/system-changes/${id}`, "PATCH", changeEnvelope, patch);
export const deleteSystemChange = (id: string) =>
  request(`${BASE}/system-changes/${id}`, "DELETE", z.object({ deleted: z.string().max(60) }));

/** The client-side mirror of the server's section length rule, so the form says so before a round trip. */
export const sectionContentProblem = (content: string): string | null =>
  content.length > MAX_SECTION_CONTENT ? `Keep the section under ${MAX_SECTION_CONTENT.toLocaleString()} characters` : null;
