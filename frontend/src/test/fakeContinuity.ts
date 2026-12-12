/**
 * In-memory continuity exercises API (workstream E, docs/design/specs/2026-10-24-soc2-platform.md).
 *
 * Kept free of `vitest` imports so the design preview can load it; composed
 * for the preview by `fakeSoc2Suite.ts`. Mirrors the server rules the page
 * relies on:
 *
 *   - planned -> completed or cancelled; a completed exercise only accepts
 *     report document and follow-up risk links
 *   - a result needs a date that is not in the future, an outcome, and a summary
 *   - a disaster recovery or backup restore exercise with an RTO or RPO target
 *     needs the matching actual, and a missed target is never recorded as passed
 *   - any outcome other than passed needs findings and a follow-up
 *   - the next due date (12 months after the last completed exercise of a
 *     kind), its state, and met RTO and RPO are derived on read
 */

import { readActingAs } from "./actingAs";
import { fail, json } from "./fakeHttp";

const TODAY = "2026-10-29";
const NOW = "2026-10-29T10:00:00Z";
const KINDS = {
  incident_response_tabletop: { title: "Incident response tabletop", criteria: ["CC7.4", "CC7.5"] },
  disaster_recovery_test: { title: "Disaster recovery test", criteria: ["A1.3", "CC7.5"] },
  backup_restore_test: { title: "Backup restore test", criteria: ["A1.2", "A1.3"] },
  business_continuity_walkthrough: { title: "Business continuity walkthrough", criteria: ["CC9.1"] },
} as const;
type Kind = keyof typeof KINDS;
const MEASURED: Kind[] = ["disaster_recovery_test", "backup_restore_test"];
const OUTCOMES = ["passed", "passed_with_findings", "failed"];

interface FakeExercise {
  id: string; title: string; kind: Kind; scope: string; scenario: string; scheduled_for: string | null;
  performed_at: string | null; participants: string; status: "planned" | "completed" | "cancelled";
  outcome: string | null; rto_target_minutes: number | null; rto_actual_minutes: number | null;
  rpo_target_minutes: number | null; rpo_actual_minutes: number | null; summary: string; findings: string;
  follow_up: string; follow_up_risk_id: string | null; report_document_id: string | null;
  cancelled_reason: string | null; origin: "user" | "sample";
}

function addMonths(iso: string, months: number): string {
  const [year, month, day] = iso.split("-").map(Number);
  const index = month! - 1 + months;
  const y = year! + Math.floor(index / 12);
  const m = index % 12;
  const last = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
  return `${y}-${String(m + 1).padStart(2, "0")}-${String(Math.min(day!, last)).padStart(2, "0")}`;
}

const daysBetween = (from: string, to: string) => Math.round((Date.parse(to) - Date.parse(from)) / 86_400_000);
const met = (target: number | null, actual: number | null) => target === null || actual === null ? null : actual <= target;
const allow = (allowed: boolean, reason = "") => ({ allowed, reason: allowed ? "" : reason });

function blank(partial: Partial<FakeExercise> & Pick<FakeExercise, "id" | "title" | "kind">): FakeExercise {
  return {
    scope: "", scenario: "", scheduled_for: null, performed_at: null, participants: "", status: "planned",
    outcome: null, rto_target_minutes: null, rto_actual_minutes: null, rpo_target_minutes: null,
    rpo_actual_minutes: null, summary: "", findings: "", follow_up: "", follow_up_risk_id: null,
    report_document_id: null, cancelled_reason: null, origin: "user", ...partial,
  };
}

export class FakeContinuityApi {
  readonly calls: string[] = [];
  private nextId = 100;
  private exercises: FakeExercise[] = [
    blank({
      id: "ex-ir", title: "2026 ransomware tabletop", kind: "incident_response_tabletop", status: "completed",
      performed_at: "2026-06-10", outcome: "passed", summary: "Walked the playbook end to end.", origin: "sample",
    }),
    blank({
      id: "ex-dr", title: "2025 regional failover", kind: "disaster_recovery_test", status: "completed",
      performed_at: "2025-09-15", outcome: "passed", summary: "Failed over to the standby region.",
      rto_target_minutes: 240, rto_actual_minutes: 180, rpo_target_minutes: 15, rpo_actual_minutes: 5,
    }),
    blank({
      id: "ex-br", title: "2025 database restore", kind: "backup_restore_test", status: "completed",
      performed_at: "2025-11-01", outcome: "passed_with_findings", summary: "Restored the production database.",
      findings: "Restore took longer than documented.", follow_up: "Update the runbook.",
      rto_target_minutes: 120, rto_actual_minutes: 100,
    }),
    blank({
      id: "ex-bc-plan", title: "Q4 continuity walkthrough", kind: "business_continuity_walkthrough",
      scheduled_for: "2026-11-20", scope: "Leadership and operations",
    }),
  ];

  private state(kind: Kind) {
    const last = this.exercises.filter(row => row.kind === kind && row.status === "completed")
      .sort((a, b) => (b.performed_at ?? "").localeCompare(a.performed_at ?? ""))[0] ?? null;
    if (!last) return { state: "never_performed", due: null as string | null, days: null as number | null, last };
    // A failed exercise does not satisfy the cadence: the kind needs a retest.
    if (last.outcome === "failed") return { state: "retest_needed", due: null as string | null, days: null as number | null, last };
    const due = addMonths(last.performed_at!, 12);
    const days = daysBetween(TODAY, due);
    return { state: days < 0 ? "overdue" : days <= 30 ? "due_soon" : "current", due, days, last };
  }

  private shape(row: FakeExercise, mayWrite: boolean, mayApprove = mayWrite) {
    const planned = row.status === "planned";
    const days = planned && row.scheduled_for ? daysBetween(TODAY, row.scheduled_for) : null;
    const scheduleState = !planned ? null : row.scheduled_for === null ? "unscheduled"
      : days! < 0 ? "overdue" : days! <= 30 ? "due_soon" : "scheduled";
    const denied = "Your role cannot change exercises";
    const locked = row.status === "completed" ? "A completed exercise is a record and cannot be changed"
      : "A cancelled exercise cannot be changed";
    const measured = MEASURED.includes(row.kind);
    return {
      ...row,
      kind_title: KINDS[row.kind].title,
      criteria: [...KINDS[row.kind].criteria],
      facilitator_user_id: null,
      facilitator_name: null,
      met_rto: met(row.rto_target_minutes, row.rto_actual_minutes),
      met_rpo: met(row.rpo_target_minutes, row.rpo_actual_minutes),
      requires_actuals: {
        rto: measured && row.rto_target_minutes !== null, rpo: measured && row.rpo_target_minutes !== null,
      },
      follow_up_risk: row.follow_up_risk_id
        ? { id: row.follow_up_risk_id, code: "RSK-1", scenario: "Restore runbook is stale", status: "draft" } : null,
      report_document: row.report_document_id
        ? { id: row.report_document_id, title: "Restore test report", category: "Evidence", status: "current" } : null,
      cancelled_at: null, completed_by_name: row.status === "completed" ? "Venkatesh C" : null,
      completed_at: row.status === "completed" ? NOW : null,
      schedule_state: scheduleState,
      days_until_scheduled: days,
      created_at: NOW, updated_at: NOW,
      can: {
        edit: allow(mayWrite && planned, mayWrite ? locked : denied),
        complete: allow(mayApprove && planned, mayApprove ? "Only a planned exercise can be completed" : "Your role cannot record exercise results"),
        cancel: allow(mayWrite && planned, mayWrite ? "Only a planned exercise can be cancelled" : denied),
        link_document: allow(mayWrite && row.status !== "cancelled", mayWrite ? "A cancelled exercise cannot be linked" : denied),
        link_risk: allow(mayWrite && row.status !== "cancelled", mayWrite ? "A cancelled exercise cannot be linked" : denied),
      },
    };
  }

  private summary(mayWrite: boolean) {
    const kinds = (Object.keys(KINDS) as Kind[]).map(kind => {
      const { state, due, days, last } = this.state(kind);
      const planned = this.exercises.filter(row => row.kind === kind && row.status === "planned")
        .sort((a, b) => (a.scheduled_for ?? "9").localeCompare(b.scheduled_for ?? "9"))[0];
      const mine = this.exercises.filter(row => row.kind === kind);
      return {
        kind, title: KINDS[kind].title, criteria: [...KINDS[kind].criteria], state, next_due: due, days_until_due: days,
        last_completed: last && {
          id: last.id, title: last.title, performed_at: last.performed_at, outcome: last.outcome, origin: last.origin,
          met_rto: met(last.rto_target_minutes, last.rto_actual_minutes),
          met_rpo: met(last.rpo_target_minutes, last.rpo_actual_minutes),
        },
        sample_based: last?.origin === "sample",
        next_planned: planned ? { id: planned.id, title: planned.title, scheduled_for: planned.scheduled_for } : null,
        counts: {
          planned: mine.filter(row => row.status === "planned").length,
          completed: mine.filter(row => row.status === "completed").length,
          cancelled: mine.filter(row => row.status === "cancelled").length,
        },
      };
    });
    const count = (state: string) => kinds.filter(entry => entry.state === state).length;
    return {
      today: TODAY, cadence_months: 12, due_soon_days: 30, kinds,
      totals: { current: count("current"), due_soon: count("due_soon"), overdue: count("overdue"), retest_needed: count("retest_needed"), never_performed: count("never_performed") },
      can: { plan: allow(mayWrite, "Your role cannot plan exercises") },
    };
  }

  handler = async (url: string, init?: RequestInit): Promise<Response> => {
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.split("?")[0]!;
    const match = /\/api\/v1\/continuity\/(summary|exercises)(?:\/([^/]+))?(?:\/(complete|cancel|document|risk))?$/.exec(path);
    if (!match) return fail("not_found", `No route for ${method} ${url}`, 404);
    this.calls.push(`${method} ${url}`);
    const [, resource, id, action] = match;
    const actorId = readActingAs();
    // Admin, the default, and approver, owner may write; the auditor and employee may not.
    const mayWrite = !["quinn-auditor", "ben-aldridge"].includes(actorId ?? "");
    const mayApprove = mayWrite && actorId !== "priya-raman"; // the owner role writes but cannot approve
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    if (resource === "summary") return json({ summary: this.summary(mayWrite) });
    if (!id) {
      if (method === "GET") return json({ exercises: this.exercises.map(row => this.shape(row, mayWrite, mayApprove)) });
      if (!mayWrite) return fail("forbidden", "Role cannot plan continuity exercises", 403);
      if (!String(body.title ?? "").trim()) return fail("validation_failed", "A title is required", 422);
      if (!(body.kind in KINDS)) return fail("validation_failed", "Kind must be one of the exercise kinds", 422);
      if (!body.scheduled_for) return fail("validation_failed", "The planned date is required", 422);
      const row = blank({
        id: `ex-${this.nextId++}`, title: String(body.title).trim(), kind: body.kind, scope: body.scope ?? "",
        scenario: body.scenario ?? "", scheduled_for: body.scheduled_for, participants: body.participants ?? "",
        rto_target_minutes: body.rto_target_minutes ?? null, rpo_target_minutes: body.rpo_target_minutes ?? null,
      });
      this.exercises.push(row);
      return json({ exercise: this.shape(row, mayWrite, mayApprove) }, 201);
    }
    const row = this.exercises.find(item => item.id === id);
    if (!row) return fail("not_found", `No continuity exercise with id ${id}`, 404);
    if (method === "GET" && !action) return json({ exercise: this.shape(row, mayWrite, mayApprove) });
    if (!mayWrite) return fail("forbidden", "Role cannot change continuity exercises", 403);

    if (action === "complete") {
      if (!mayApprove) return fail("forbidden", "Role cannot record exercise results (needs continuity:approve)", 403);
      if (row.status !== "planned") return fail("conflict", "Only a planned exercise can be completed", 409);
      if (!body.performed_at) return fail("validation_failed", "Record the date the exercise was performed", 422);
      if (body.performed_at > TODAY) {
        return fail("validation_failed", "The date performed cannot be in the future (dates are in UTC)", 422);
      }
      if (!OUTCOMES.includes(body.outcome)) return fail("validation_failed", "Choose an outcome", 422);
      if (!String(body.summary ?? "").trim()) return fail("validation_failed", "A summary of the result is required", 422);
      const measured = MEASURED.includes(row.kind);
      const rto = body.rto_actual_minutes ?? null;
      const rpo = body.rpo_actual_minutes ?? null;
      if (measured && row.rto_target_minutes !== null && rto === null) {
        return fail("validation_failed", `Record the actual recovery time to compare with the ${row.rto_target_minutes} minute RTO target`, 422);
      }
      if (measured && row.rpo_target_minutes !== null && rpo === null) {
        return fail("validation_failed", `Record the actual data loss window to compare with the ${row.rpo_target_minutes} minute RPO target`, 422);
      }
      const missed = [["RTO", met(row.rto_target_minutes, rto)], ["RPO", met(row.rpo_target_minutes, rpo)]]
        .filter(([, ok]) => ok === false).map(([name]) => name);
      if (body.outcome === "passed" && missed.length) {
        return fail("validation_failed", `The ${missed.join(" and ")} target was missed, so the exercise cannot be recorded as passed. Choose passed with findings or failed.`, 422);
      }
      if (body.outcome !== "passed") {
        if (!String(body.findings ?? "").trim()) return fail("validation_failed", "Record what was found", 422);
        if (!String(body.follow_up ?? "").trim()) return fail("validation_failed", "Record the follow-up action that will remediate the findings", 422);
      }
      Object.assign(row, {
        status: "completed", performed_at: body.performed_at, outcome: body.outcome, summary: String(body.summary).trim(),
        findings: String(body.findings ?? "").trim(), follow_up: String(body.follow_up ?? "").trim(),
        rto_actual_minutes: rto, rpo_actual_minutes: rpo,
        report_document_id: body.report_document_id ?? null, follow_up_risk_id: body.follow_up_risk_id ?? null,
      });
      return json({ exercise: this.shape(row, mayWrite, mayApprove) });
    }
    if (action === "cancel") {
      if (row.status !== "planned") return fail("conflict", "Only a planned exercise can be cancelled", 409);
      if (!String(body.reason ?? "").trim()) return fail("validation_failed", "A reason for cancelling is required", 422);
      Object.assign(row, { status: "cancelled", cancelled_reason: String(body.reason).trim() });
      return json({ exercise: this.shape(row, mayWrite, mayApprove) });
    }
    if (action === "document" || action === "risk") {
      if (row.status === "cancelled") return fail("conflict", "A cancelled exercise cannot be linked", 409);
      const column = action === "document" ? "report_document_id" : "follow_up_risk_id";
      row[column] = method === "DELETE" ? null : String(body[action === "document" ? "document_id" : "risk_id"]);
      return json({ exercise: this.shape(row, mayWrite, mayApprove) });
    }
    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
