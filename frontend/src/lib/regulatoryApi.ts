/**
 * Regulator clocks client (India pack, first slice).
 *
 * Every deadline is data on the server, with a source reference and a
 * verification date. Nothing here computes a deadline: the page shows what the
 * server derived, plus a countdown to the `due_at` it returned. A rule whose
 * `rule_verified` is false is research grade and must say so wherever it shows.
 */

import { z } from "zod";
import { request } from "./appApi";

export const CLOCK_STATES = [
  "running", "file_now", "overdue", "filed_on_time", "filed_late", "not_required",
  "without_delay", "waiting_for_trigger", "not_in_force",
] as const;
export type ClockState = typeof CLOCK_STATES[number];

export const CLOCK_STATE_LABELS: Record<ClockState, string> = {
  running: "Running", file_now: "File now", overdue: "Overdue", filed_on_time: "Filed on time",
  filed_late: "Filed late", not_required: "Not required", without_delay: "Without delay",
  waiting_for_trigger: "Waiting for trigger", not_in_force: "Not in force",
};
export const CLOCK_STATE_TONES: Record<ClockState, "neutral" | "purple" | "green" | "red" | "amber" | "blue"> = {
  running: "blue", file_now: "amber", overdue: "red", filed_on_time: "green", filed_late: "amber",
  not_required: "neutral", without_delay: "purple", waiting_for_trigger: "neutral", not_in_force: "neutral",
};
/** The states a clock board shows by default: duties still open. */
export const OPEN_CLOCK_STATES: readonly ClockState[] = ["running", "file_now", "overdue"];

export const FILING_KINDS = ["filed", "extension", "not_required"] as const;
export type FilingKind = typeof FILING_KINDS[number];
export const FILING_KIND_LABELS: Record<FilingKind, string> = {
  filed: "Filed", extension: "Extension granted", not_required: "Not required",
};

/**
 * Short codes the server stores for CERT-In incident types (Annexure I of the
 * 2022 Directions). The server owns the closed list; keep this in step with it.
 */
export const CERT_IN_CATEGORIES = [
  ["targeted_scanning", "Targeted scanning or probing"],
  ["critical_system_compromise", "Compromise of critical systems"],
  ["unauthorised_access", "Unauthorised access to systems or data"],
  ["website_defacement", "Website defacement"],
  ["malicious_code", "Malicious code attack"],
  ["server_attack", "Attack on servers (database, mail, DNS)"],
  ["phishing_spoofing", "Identity theft, spoofing or phishing"],
  ["dos_ddos", "Denial of service"],
  ["critical_infrastructure_attack", "Attack on critical infrastructure"],
  ["application_attack", "Attack on an application"],
  ["data_breach", "Data breach"],
  ["data_leak", "Data leak"],
  ["iot_attack", "Attack on IoT devices"],
  ["payment_system_attack", "Attack on digital payment systems"],
  ["malicious_mobile_app", "Malicious mobile app"],
  ["fake_mobile_app", "Fake mobile app"],
  ["social_media_account_access", "Unauthorised access to social media accounts"],
  ["cloud_attack", "Attack on cloud systems"],
  ["emerging_tech_attack", "Attack on AI, ML or other emerging technology"],
  ["other_listed", "Other listed type"],
] as const;
export const CERT_IN_CATEGORY_LABELS: Record<string, string> = Object.fromEntries(CERT_IN_CATEGORIES);

export const RBI_ENTITY_TYPES = [
  ["bank", "Bank"], ["nbfc", "NBFC"], ["pso_large", "Payment system operator, large"],
  ["pso_medium", "Payment system operator, medium"], ["pso_small", "Payment system operator, small"], ["other_re", "Other regulated entity"],
] as const;
export const SEBI_ENTITY_TYPES = [
  ["mii", "Market infrastructure institution"], ["qualified_re", "Qualified regulated entity"],
  ["mid_size_re", "Mid-size regulated entity"], ["small_size_re", "Small-size regulated entity"],
  ["self_certification_re", "Self-certification regulated entity"],
] as const;

const stamp = z.string().nullable();

export const filingSchema = z.object({
  id: z.number().int(),
  kind: z.enum(FILING_KINDS),
  filed_at: stamp,
  reference: z.string(),
  note: z.string(),
  extended_due_at: stamp,
  recorded_by: z.string(),
  created_at: z.string(),
});
export type Filing = z.infer<typeof filingSchema>;

const clockFields = {
  rule_code: z.string(),
  regulator: z.string(),
  audience: z.string(),
  trigger_basis: z.string(),
  starts_at: stamp,
  due_at: stamp,
  deadline_hours: z.number().nullable(),
  state: z.enum(CLOCK_STATES),
  elapsed_fraction: z.number().nullable(),
  rule_verified: z.boolean(),
  placeholder: z.boolean(),
};

export const clockSchema = z.object({ ...clockFields, filings: z.array(filingSchema) });
export type Clock = z.infer<typeof clockSchema>;

export const clockFactsSchema = z.object({
  noticed_at: stamp,
  aware_at: stamp,
  detected_at: z.string(),
  cert_in_category: z.string().nullable(),
  personal_data_involved: z.boolean(),
});
export type ClockFacts = z.infer<typeof clockFactsSchema>;

const incidentClocksSchema = z.object({
  incident_id: z.number().int(),
  facts: clockFactsSchema,
  clocks: z.array(clockSchema),
});
export type IncidentClocks = z.infer<typeof incidentClocksSchema>;

/** A board row is a clock plus where it belongs. Filings are optional there. */
export const boardClockSchema = z.object({
  incident_id: z.number().int(),
  incident_ref: z.string(),
  incident_title: z.string(),
  ...clockFields,
  filings: z.array(filingSchema).optional(),
});
export type BoardClock = z.infer<typeof boardClockSchema>;

export const regulatoryProfileSchema = z.object({
  cert_in_applicable: z.boolean(),
  is_data_fiduciary: z.boolean(),
  is_significant_fiduciary: z.boolean(),
  rbi_entity_type: z.string().nullable(),
  sebi_entity_type: z.string().nullable(),
  primary_data_region: z.string(),
  updated_at: stamp,
});
export type RegulatoryProfile = z.infer<typeof regulatoryProfileSchema>;

export const regulatoryRuleSchema = z.object({
  code: z.string(),
  framework_code: z.string(),
  regulator: z.string(),
  audience: z.string(),
  trigger_basis: z.string(),
  deadline_hours: z.number().nullable(),
  applies_when: z.string(),
  effective_from: stamp,
  source_ref: z.string(),
  verified_on: stamp,
  rule_verified: z.boolean(),
  placeholder: z.boolean(),
  notes: z.string(),
});
export type RegulatoryRule = z.infer<typeof regulatoryRuleSchema>;

export const regulatoryQueryKeys = Object.freeze({
  all: ["app", "regulatory"] as const,
  profile: ["app", "regulatory", "profile"] as const,
  rules: ["app", "regulatory", "rules"] as const,
  board: ["app", "regulatory", "board"] as const,
  incident: (id: number) => ["app", "regulatory", "incident", id] as const,
});

export type FactsInput = {
  noticed_at?: string | null;
  aware_at?: string | null;
  cert_in_category?: string | null;
  personal_data_involved?: boolean;
};
export type FilingInput = {
  kind: FilingKind;
  filed_at?: string;
  reference?: string;
  note?: string;
  extended_due_at?: string;
};

export const fetchIncidentClocks = (id: number) =>
  request(`/incidents/${id}/clocks`, "GET", incidentClocksSchema);
export const saveRegulatoryFacts = (id: number, input: FactsInput) =>
  request(`/incidents/${id}/regulatory-facts`, "PUT", incidentClocksSchema, input);
export const recordFiling = (id: number, ruleCode: string, input: FilingInput) =>
  request(`/incidents/${id}/clocks/${encodeURIComponent(ruleCode)}/filings`, "POST", incidentClocksSchema, input);
export const fetchClockBoard = (states: readonly ClockState[] = OPEN_CLOCK_STATES) =>
  request(`/regulatory-clocks?state=${states.join(",")}`, "GET", z.object({ clocks: z.array(boardClockSchema).max(5000) }));
export const fetchRegulatoryProfile = () =>
  request("/regulatory-profile", "GET", z.object({ profile: regulatoryProfileSchema }));
export const saveRegulatoryProfile = (profile: Omit<RegulatoryProfile, "updated_at">) =>
  request("/regulatory-profile", "PUT", z.object({ profile: regulatoryProfileSchema }), profile);
export const fetchRegulatoryRules = () =>
  request("/regulatory-rules", "GET", z.object({ rules: z.array(regulatoryRuleSchema) }));

/**
 * "2h 15m left", "Overdue by 1d 3h". Whole minutes, so the text changes once a
 * minute and never needs a faster timer. A clock with no due time has no countdown.
 */
export function formatCountdown(dueAt: string | null, now: number): string {
  if (!dueAt) return "No fixed deadline";
  const due = Date.parse(dueAt);
  if (Number.isNaN(due)) return "Due time unknown";
  const diff = due - now;
  const minutes = Math.floor(Math.abs(diff) / 60_000);
  if (diff > 0 && minutes === 0) return "Under 1m left";
  if (diff <= 0 && minutes === 0) return "Due now";
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  const mins = minutes % 60;
  const text = days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${String(mins).padStart(2, "0")}m` : `${mins}m`;
  return diff > 0 ? `${text} left` : `Overdue by ${text}`;
}

/** "6 hours", "3 days", "Without delay". */
export function formatDeadline(hours: number | null): string {
  if (hours === null) return "Without delay";
  if (hours >= 48 && hours % 24 === 0) return `${hours / 24} days`;
  return hours === 1 ? "1 hour" : `${hours} hours`;
}
