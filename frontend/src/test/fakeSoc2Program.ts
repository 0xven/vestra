/**
 * In-memory SOC 2 program API (workstream C1, docs/design/specs/2026-10-24-soc2-platform.md).
 *
 * Kept free of `vitest` imports so the design preview can load it; composed
 * for the preview by `fakeSoc2Suite.ts`. Mirrors `src/appstore/soc2_program.py`:
 * Type 1 needs an as-of date, Type 2 a period of 90 to 366 days, Security is always
 * in scope, only an approver or admin marks a report issued, and readiness leaves
 * out-of-scope categories out of the overall figure.
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { readActingAs } from "./actingAs";
import { fail, json } from "./fakeHttp";

const CATEGORIES = [
  { id: "security", title: "Security", required: true, description: "The Common Criteria. Part of every SOC 2 report." },
  { id: "availability", title: "Availability", required: false, description: "The system is available for operation and use as committed." },
  { id: "processing_integrity", title: "Processing integrity", required: false, description: "System processing is complete, valid, accurate, timely, and authorized." },
  { id: "confidentiality", title: "Confidentiality", required: false, description: "Information designated as confidential is protected as committed." },
  { id: "privacy", title: "Privacy", required: false, description: "Personal information is handled the way the entity's notice and commitments say." },
];
const ORDER = CATEGORIES.map(category => category.id);

const FAKE_CRITERIA = [
  { code: "CC6.1", category: "security", family: "cc6", summary: "Logical access security software and architecture restrict access.",
    points_of_focus: ["Identifies and manages the inventory of information assets", "Restricts logical access"], coso_principle: 12,
    readiness: "ready", implementation_status: "implemented" },
  { code: "CC6.2", category: "security", family: "cc6", summary: "Users are registered and authorized before access is issued.",
    points_of_focus: [], coso_principle: 12, readiness: "gap", implementation_status: "not_started" },
  { code: "CC7.1", category: "security", family: "cc7", summary: "Detection and monitoring procedures identify changes and new vulnerabilities.",
    points_of_focus: ["Uses defined configuration standards"], coso_principle: 12, readiness: "unproven", implementation_status: "in_progress" },
  { code: "A1.1", category: "availability", family: "a1", summary: "The entity maintains, monitors, and evaluates current processing capacity.",
    points_of_focus: ["Measures current usage"], coso_principle: null, readiness: "gap", implementation_status: "not_started" },
];
const FAMILIES = [
  { id: "cc6", title: "Logical and physical access", category: "security" },
  { id: "cc7", title: "System operations", category: "security" },
  { id: "a1", title: "Availability", category: "availability" },
];

interface FakeProgram {
  report_type: "type_1" | "type_2"; as_of_date: string | null; period_start: string | null; period_end: string | null;
  categories: string[]; system_name: string; auditor_firm: string; status: string; report_issued_at: string | null;
  notes: string; origin: "sample" | "user";
}

const permission = (allowed: boolean, reason = "") => ({ allowed, reason: allowed ? "" : reason });
const dayNumber = (value: string) => Math.round(new Date(`${value}T00:00:00Z`).getTime() / 86_400_000);
const today = () => new Date().toISOString().slice(0, 10);

export class FakeSoc2ProgramApi {
  program: FakeProgram | null = null;
  readonly saves: Array<Record<string, unknown>> = [];

  private actor() {
    const id = readActingAs();
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private can() {
    const role = this.actor().role;
    const approver = role === "admin" || role === "approver";
    const writer = approver || role === "owner";
    const issued = this.program?.status === "report_issued";
    let edit = permission(true);
    if (!writer) edit = permission(false, "Your role cannot edit the SOC 2 program");
    else if (issued && !approver) edit = permission(false, "Only an approver or admin can change a program once its report is issued");
    return { edit, set_report_issued: permission(approver, "Only an approver or admin can mark the report issued") };
  }

  private observation(program: FakeProgram) {
    if (program.report_type !== "type_2" || !program.period_start || !program.period_end) return null;
    const total = dayNumber(program.period_end) - dayNumber(program.period_start);
    const now = dayNumber(today());
    const elapsed = Math.min(Math.max(now - dayNumber(program.period_start), 0), total);
    const state = now < dayNumber(program.period_start) ? "not_started" : now >= dayNumber(program.period_end) ? "ended" : "in_progress";
    return {
      start: program.period_start, end: program.period_end, state, total_days: total, elapsed_days: elapsed,
      remaining_days: state === "not_started" ? total : Math.max(dayNumber(program.period_end) - now, 0),
      starts_in_days: Math.max(dayNumber(program.period_start) - now, 0),
      percent_elapsed: total ? Math.round((elapsed / total) * 100) : 0,
    };
  }

  private shape(program: FakeProgram) {
    return {
      id: 1, ...program, categories: ORDER.filter(id => program.categories.includes(id)),
      updated_at: "2026-10-24T10:00:00Z", updated_by_name: this.actor().name,
      period_days: program.period_start && program.period_end ? dayNumber(program.period_end) - dayNumber(program.period_start) : null,
      observation: this.observation(program),
    };
  }

  private scope() {
    return this.program ? ORDER.filter(id => this.program!.categories.includes(id)) : ["security"];
  }

  private tally(rows: typeof FAKE_CRITERIA) {
    const count = (state: string) => rows.filter(row => row.readiness === state).length;
    const applicable = rows.length - count("excluded");
    return {
      total: rows.length, applicable, ready: count("ready"), partial: count("partial"), unproven: count("unproven"),
      gap: count("gap"), excluded: count("excluded"), percent: applicable ? Math.round((count("ready") / applicable) * 100) : 0,
    };
  }

  private validate(input: Record<string, unknown>): { program: FakeProgram } | { error: Response } {
    const merged = { ...(this.program ?? {
      report_type: "type_2", as_of_date: null, period_start: null, period_end: null, categories: ["security"],
      system_name: "", auditor_firm: "", status: "planning", report_issued_at: null, notes: "", origin: "user",
    }), ...input } as FakeProgram;
    const bad = (message: string, field: string) => ({ error: fail("validation_error", message, 400) as Response, field });
    if (merged.report_type === "type_1") {
      if (!merged.as_of_date) return bad("A Type 1 report needs an as-of date", "as_of_date");
      merged.period_start = merged.period_end = null;
    } else {
      if (!merged.period_start || !merged.period_end) return bad("A Type 2 report needs a period start and end", "period_start");
      const days = dayNumber(merged.period_end) - dayNumber(merged.period_start);
      if (days < 90 || days > 366) return bad(`A Type 2 period covers 90 to 366 days. This one covers ${days}.`, "period_end");
      merged.as_of_date = null;
    }
    if (merged.status === "observation" && merged.report_type !== "type_2") {
      return bad("Observation applies to Type 2 reports. A Type 1 report is as of one date.", "status");
    }
    merged.categories = ORDER.filter(id => id === "security" || merged.categories.includes(id));
    merged.report_issued_at = merged.status === "report_issued" ? (merged.report_issued_at ?? today()) : null;
    return { program: merged };
  }

  handler = async (url: string, init?: RequestInit): Promise<Response> => {
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.split("?")[0] ?? url;
    if (path.endsWith("/api/v1/soc2/program") && method === "GET") {
      return json({
        program: this.program ? this.shape(this.program) : null,
        defaults: { report_type: "type_2", categories: ["security"], status: "planning" },
        limits: { min_period_days: 90, max_period_days: 366 },
        report_types: [
          { id: "type_1", label: "Type 1 (as of a date)", description: "Describes the design of controls at one point in time." },
          { id: "type_2", label: "Type 2 (over a period)", description: "Tests how controls operated across a period, typically 3 to 12 months." },
        ],
        categories: CATEGORIES,
        statuses: [
          { id: "planning", label: "Planning" }, { id: "readiness", label: "Readiness" }, { id: "observation", label: "In observation" },
          { id: "fieldwork", label: "Auditor fieldwork" }, { id: "report_issued", label: "Report issued" },
        ],
        can: this.can(), today: today(),
      });
    }
    if (path.endsWith("/api/v1/soc2/program") && method === "PUT") {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      this.saves.push(body);
      const can = this.can();
      if (!can.edit.allowed) return fail("forbidden", can.edit.reason, 403);
      if (body.status === "report_issued" && !can.set_report_issued.allowed) return fail("forbidden", can.set_report_issued.reason, 403);
      const result = this.validate(body);
      if ("error" in result) return result.error;
      this.program = result.program;
      return json({ program: this.shape(this.program) });
    }
    if (path.endsWith("/api/v1/soc2/readiness") && method === "GET") {
      const scope = this.scope();
      const categories = CATEGORIES.map(category => ({
        category: category.id, title: category.title, required: category.required, in_scope: scope.includes(category.id),
        ...this.tally(FAKE_CRITERIA.filter(row => row.category === category.id)),
      }));
      return json({
        program_configured: this.program !== null, framework_found: true,
        report_type: this.program?.report_type ?? "type_2", status: this.program?.status ?? "planning",
        categories, overall: this.tally(FAKE_CRITERIA.filter(row => scope.includes(row.category))),
        observation: this.program ? this.observation(this.program) : null, generated_at: "2026-10-24T10:00:00Z",
        note: "Readiness is what the records in this workspace prove today. It is not an auditor's opinion and not a SOC 2 report.",
      });
    }
    if (path.endsWith("/api/v1/soc2/criteria") && method === "GET") {
      const scope = this.scope();
      return json({
        framework: { id: "soc2", name: "SOC 2", version: "2017" },
        categories: CATEGORIES.map(category => ({ ...category, in_scope: scope.includes(category.id) })),
        families: FAMILIES.map(family => ({
          ...family, in_scope: scope.includes(family.category),
          criteria: FAKE_CRITERIA.filter(row => row.family === family.id).map(row => ({
            code: row.code, summary: row.summary, points_of_focus: row.points_of_focus, coso_principle: row.coso_principle,
            category: row.category, automation: "manual", check_modules: row.code === "CC6.1" ? ["entra_mfa_coverage"] : [],
            in_catalog: true, in_scope: scope.includes(row.category),
            control: { id: `soc2-${row.code}`, readiness: row.readiness, implementation_status: row.implementation_status,
              owner_user_id: null, owner_name: null, evidence_count: 0, policy_count: 0, monitoring_state: null, exception_note: "" },
          })),
        })),
        criteria_total: FAKE_CRITERIA.length,
        note: "Readiness is what the records in this workspace prove today. It is not an auditor's opinion and not a SOC 2 report.",
      });
    }
    if (path.endsWith("/api/v1/soc2/control-matrix") && method === "GET") {
      const format = new URL(url, "http://local").searchParams.get("format") ?? "csv";
      const scope = this.scope();
      const rows = FAKE_CRITERIA.filter(row => scope.includes(row.category));
      const body = format === "json"
        ? JSON.stringify({ meta: { row_count: rows.length }, rows }, null, 2)
        : ["Category,Criterion,Summary", ...rows.map(row => `${row.category},${row.code},"${row.summary}"`)].join("\n");
      return new Response(body, { status: 200, headers: {
        "Content-Type": format === "json" ? "application/json" : "text/csv",
        "Content-Disposition": `attachment; filename="soc2-control-matrix.${format}"`,
      } });
    }
    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
