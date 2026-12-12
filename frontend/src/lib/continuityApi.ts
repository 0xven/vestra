/** Continuity exercises API client (workstream E, docs/design/specs/2026-10-24-soc2-platform.md). */

import { z } from "zod";
import { request } from "./appApi";

export const EXERCISE_KINDS = [
  "incident_response_tabletop", "disaster_recovery_test", "backup_restore_test", "business_continuity_walkthrough",
] as const;
export const EXERCISE_OUTCOMES = ["passed", "passed_with_findings", "failed"] as const;

export const kindSchema = z.enum(EXERCISE_KINDS);
export const outcomeSchema = z.enum(EXERCISE_OUTCOMES);

export const OUTCOME_LABELS: Record<(typeof EXERCISE_OUTCOMES)[number], string> = {
  passed: "Passed", passed_with_findings: "Passed with findings", failed: "Failed",
};

const allowSchema = z.object({ allowed: z.boolean(), reason: z.string() });

export const exerciseSchema = z.object({
  id: z.string().min(1),
  title: z.string(),
  kind: kindSchema,
  kind_title: z.string(),
  criteria: z.array(z.string()),
  scope: z.string(),
  scenario: z.string(),
  scheduled_for: z.string().nullable(),
  performed_at: z.string().nullable(),
  facilitator_user_id: z.string().nullable(),
  facilitator_name: z.string().nullable(),
  participants: z.string(),
  status: z.enum(["planned", "completed", "cancelled"]),
  outcome: outcomeSchema.nullable(),
  rto_target_minutes: z.number().int().nullable(),
  rto_actual_minutes: z.number().int().nullable(),
  rpo_target_minutes: z.number().int().nullable(),
  rpo_actual_minutes: z.number().int().nullable(),
  met_rto: z.boolean().nullable(),
  met_rpo: z.boolean().nullable(),
  requires_actuals: z.object({ rto: z.boolean(), rpo: z.boolean() }),
  summary: z.string(),
  findings: z.string(),
  follow_up: z.string(),
  follow_up_risk_id: z.string().nullable(),
  follow_up_risk: z.object({ id: z.string(), code: z.string(), scenario: z.string(), status: z.string() }).nullable(),
  report_document_id: z.string().nullable(),
  report_document: z.object({ id: z.string(), title: z.string(), category: z.string(), status: z.string() }).nullable(),
  cancelled_reason: z.string().nullable().optional(),
  cancelled_at: z.string().nullable().optional(),
  completed_by_name: z.string().nullable().optional(),
  completed_at: z.string().nullable().optional(),
  schedule_state: z.enum(["unscheduled", "overdue", "due_soon", "scheduled"]).nullable(),
  days_until_scheduled: z.number().int().nullable(),
  origin: z.enum(["user", "sample"]),
  created_at: z.string().nullable().optional(),
  updated_at: z.string().nullable().optional(),
  can: z.object({
    edit: allowSchema, complete: allowSchema, cancel: allowSchema, link_document: allowSchema, link_risk: allowSchema,
  }),
});

export const coverageStateSchema = z.enum(["never_performed", "overdue", "due_soon", "current", "retest_needed"]);

export const coverageSchema = z.object({
  today: z.string(),
  cadence_months: z.number().int(),
  due_soon_days: z.number().int(),
  kinds: z.array(z.object({
    kind: kindSchema,
    title: z.string(),
    criteria: z.array(z.string()),
    state: coverageStateSchema,
    next_due: z.string().nullable(),
    days_until_due: z.number().int().nullable(),
    last_completed: z.object({
      id: z.string(), title: z.string(), performed_at: z.string().nullable(), outcome: outcomeSchema.nullable(),
      origin: z.enum(["user", "sample"]), met_rto: z.boolean().nullable(), met_rpo: z.boolean().nullable(),
    }).nullable(),
    sample_based: z.boolean(),
    next_planned: z.object({ id: z.string(), title: z.string(), scheduled_for: z.string().nullable() }).nullable(),
    counts: z.object({ planned: z.number().int(), completed: z.number().int(), cancelled: z.number().int() }),
  })),
  totals: z.object({
    current: z.number().int(), due_soon: z.number().int(), overdue: z.number().int(), retest_needed: z.number().int(), never_performed: z.number().int(),
  }),
  can: z.object({ plan: allowSchema }),
});

export type Exercise = z.infer<typeof exerciseSchema>;
export type ExerciseKind = z.infer<typeof kindSchema>;
export type Coverage = z.infer<typeof coverageSchema>;

const exerciseEnvelope = z.object({ exercise: exerciseSchema });
const BASE = "/continuity/exercises";
const one = (id: string) => `${BASE}/${encodeURIComponent(id)}`;

export const continuityQueryKeys = Object.freeze({
  exercises: ["continuity", "exercises"] as const,
  summary: ["continuity", "summary"] as const,
});

export const fetchExercises = () =>
  request(BASE, "GET", z.object({ exercises: z.array(exerciseSchema).max(2000) }));
export const fetchCoverage = () => request("/continuity/summary", "GET", z.object({ summary: coverageSchema }));
export const planExercise = (input: Record<string, unknown>) => request(BASE, "POST", exerciseEnvelope, input);
export const completeExercise = (id: string, input: Record<string, unknown>) =>
  request(`${one(id)}/complete`, "POST", exerciseEnvelope, input);
export const cancelExercise = (id: string, reason: string) =>
  request(`${one(id)}/cancel`, "POST", exerciseEnvelope, { reason });
export const linkExerciseDocument = (id: string, documentId: string | null) => documentId
  ? request(`${one(id)}/document`, "POST", exerciseEnvelope, { document_id: documentId })
  : request(`${one(id)}/document`, "DELETE", exerciseEnvelope);
export const linkExerciseRisk = (id: string, riskId: string | null) => riskId
  ? request(`${one(id)}/risk`, "POST", exerciseEnvelope, { risk_id: riskId })
  : request(`${one(id)}/risk`, "DELETE", exerciseEnvelope);

/** Whole minutes as a short phrase: 90 -> "1 h 30 min". */
export function formatMinutes(minutes: number | null): string {
  if (minutes === null) return "Not set";
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return rest ? `${hours} h ${rest} min` : `${hours} h`;
}
