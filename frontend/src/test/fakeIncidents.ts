/**
 * In-memory incidents API (workstream D, docs/design/specs/2026-10-24-soc2-platform.md).
 *
 * Kept free of `vitest` imports so the design preview can load it; composed
 * for the preview by `fakeSoc2Suite.ts`.
 *
 * Enforces what the server does:
 *
 *   - lifecycle reported, triaged, contained, resolved, closed, each step only
 *     from the state before it; a resolved or closed incident can be reopened
 *   - triage needs a severity, a classification with its reason, and an owner
 *   - closing a security incident needs its post-incident review, closing a
 *     critical or high one needs `incidents:approve`, and a notification
 *     marked required needs the date it was sent
 *   - a role that may only report sees only its own reports, reduced
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";
import { permissionsForRole, currentRole } from "./fakeRoles";

const NOW = "2026-08-21T10:00:00Z";
const HOUR = 3_600_000;
const TRIAGE_TARGET_HOURS = 24;
const APPROVAL_SEVERITIES = ["critical", "high"];

interface Row {
  id: number; seq: number; title: string; description: string; suggested_severity: string | null;
  severity: string | null; category: string; classification: string | null; classification_rationale: string;
  status: string; detected_at: string; reported_at: string; reported_by: string; owner_user_id: string | null;
  triaged_at: string | null; contained_at: string | null; containment_summary: string; resolved_at: string | null;
  root_cause: string; resolution_summary: string; closed_at: string | null; closed_by: string | null;
  customer_impact: string; customer_notification_required: boolean; customers_notified_at: string | null;
  regulators_notification_required: boolean; regulators_notified_at: string | null;
  post_incident_review: string; post_incident_review_at: string | null; significant: boolean;
  affected_systems: string; related_vendor_id: string | null; origin: "sample" | "user";
}
interface Note { id: number; incident_id: number; author_user_id: string | null; kind: "note" | "reopened"; note: string; created_at: string }

const ago = (hours: number) => new Date(Date.parse(NOW) - hours * HOUR).toISOString().replace(".000Z", "Z");
const hoursBetween = (from: string | null, to: string | null) =>
  from && to ? Math.round(((Date.parse(to) - Date.parse(from)) / HOUR) * 10) / 10 : null;

function blank(partial: Partial<Row> & Pick<Row, "id" | "title" | "reported_by">): Row {
  return {
    seq: partial.id, description: "Details.", suggested_severity: null, severity: null, category: "security",
    classification: null, classification_rationale: "", status: "reported", detected_at: ago(3), reported_at: ago(2),
    owner_user_id: null, triaged_at: null, contained_at: null, containment_summary: "", resolved_at: null,
    root_cause: "", resolution_summary: "", closed_at: null, closed_by: null, customer_impact: "",
    customer_notification_required: false, customers_notified_at: null, regulators_notification_required: false,
    regulators_notified_at: null, post_incident_review: "", post_incident_review_at: null, significant: false,
    affected_systems: "", related_vendor_id: null, origin: "sample", ...partial,
  };
}

function seedRows(): Row[] {
  return [
    // Reported long ago and still waiting: triage is overdue.
    blank({ id: 1, title: "Phishing email reported by finance", reported_by: "ben-aldridge", detected_at: ago(60), reported_at: ago(50), suggested_severity: "medium" }),
    blank({
      id: 2, title: "Laptop reported lost", reported_by: "venkatesh", status: "triaged", severity: "medium", classification: "security_event",
      classification_rationale: "Disk is encrypted.", owner_user_id: "priya-raman", triaged_at: ago(40), detected_at: ago(70), reported_at: ago(69),
    }),
    blank({
      id: 3, title: "Admin credentials exposed in a build log", reported_by: "priya-raman", status: "resolved", severity: "high",
      classification: "security_incident", classification_rationale: "A credential with admin scope was readable.",
      owner_user_id: "priya-raman", triaged_at: ago(90), contained_at: ago(80), containment_summary: "Rotated the credential.",
      resolved_at: ago(70), root_cause: "Verbose logging in the build step.", resolution_summary: "Logging masked.", detected_at: ago(100), reported_at: ago(99),
    }),
    blank({
      id: 4, title: "Outage of the customer portal", reported_by: "alex-kennedy", status: "closed", severity: "low", category: "availability",
      classification: "security_event", classification_rationale: "No data was accessed.", owner_user_id: "priya-raman",
      triaged_at: ago(200), contained_at: ago(198), containment_summary: "Restarted.", resolved_at: ago(196), root_cause: "Memory leak.",
      resolution_summary: "Patched.", closed_at: ago(190), closed_by: "alex-kennedy", significant: true, detected_at: ago(210), reported_at: ago(209),
    }),
  ];
}

export class FakeIncidentsApi {
  private rows: Row[] = seedRows();
  private notes: Note[] = [
    { id: 1, incident_id: 3, author_user_id: "priya-raman", kind: "note", note: "Credential revoked at the provider.", created_at: ago(85) },
  ];
  private nextId = 5;
  private nextNoteId = 2;
  readonly calls: string[] = [];
  readonly patches: Record<string, unknown>[] = [];

  private actor() {
    const person = [...FAKE_USERS, FAKE_AUDITOR].find(user => user.id === readActingAs()) ?? FAKE_USERS[0]!;
    const held = new Set(permissionsForRole(currentRole(person.id, person.role)));
    return { id: person.id, role: person.role, can: (key: string) => held.has(key) };
  }

  private name(id: string | null) {
    return id ? FAKE_USERS.find(user => user.id === id)?.name ?? null : null;
  }

  private checklist(row: Row) {
    return [
      { id: "review", label: "Post-incident review", required: row.classification === "security_incident", done: Boolean(row.post_incident_review.trim()), at: row.post_incident_review_at, gap: "Write the post-incident review" },
      { id: "customers", label: "Customers notified", required: row.customer_notification_required, done: Boolean(row.customers_notified_at), at: row.customers_notified_at, gap: "Record when customers were notified" },
      { id: "regulators", label: "Regulators notified", required: row.regulators_notification_required, done: Boolean(row.regulators_notified_at), at: row.regulators_notified_at, gap: "Record when regulators were notified" },
    ];
  }

  private can(row: Row, actor: ReturnType<FakeIncidentsApi["actor"]>) {
    const write = actor.can("incidents:write");
    const gaps = this.checklist(row).filter(item => item.required && !item.done).map(item => item.gap);
    const allow = (ok: boolean, reason: string) => ({ allowed: ok, reason: ok ? "" : reason });
    const noRole = "Your role cannot change incidents";
    const step = (wanted: string, wrong: string) => write ? allow(row.status === wanted, wrong) : allow(false, noRole);
    let close = step("resolved", "Only a resolved incident can be closed");
    if (close.allowed) {
      if (row.severity && APPROVAL_SEVERITIES.includes(row.severity) && !actor.can("incidents:approve")) {
        close = allow(false, `An approver or admin must close a ${row.severity} severity incident`);
      } else if (gaps.length) close = allow(false, gaps[0]!);
    }
    return {
      edit: write ? allow(row.status !== "closed", "Reopen a closed incident to edit it") : allow(false, noRole),
      triage: step("reported", "Only a reported incident can be triaged"),
      contain: step("triaged", "Triage the incident before containing it"),
      resolve: step("contained", "Contain the incident before resolving it"),
      close,
      reopen: write ? allow(["resolved", "closed"].includes(row.status), "Only a resolved or closed incident can be reopened") : allow(false, noRole),
      add_update: allow(write, noRole),
    };
  }

  private shape(row: Row, actor: ReturnType<FakeIncidentsApi["actor"]>, withNotes: boolean) {
    if (!actor.can("incidents:read")) {
      const { id, seq, title, description, suggested_severity, status, detected_at, reported_at, origin } = row;
      return { view: "reporter", id, seq, reference: `INC-${String(seq).padStart(4, "0")}`, title, description, suggested_severity, status, detected_at, reported_at, origin };
    }
    const open = ["reported", "triaged", "contained"].includes(row.status);
    const checklist = this.checklist(row);
    const triageHours = hoursBetween(row.reported_at, row.triaged_at);
    const notes = this.notes.filter(note => note.incident_id === row.id);
    return {
      ...row, view: "full", reference: `INC-${String(row.seq).padStart(4, "0")}`,
      reported_by_name: this.name(row.reported_by), owner_name: this.name(row.owner_user_id),
      closed_by_name: this.name(row.closed_by), related_vendor_name: null,
      hours_to_triage: triageHours, hours_to_contain: hoursBetween(row.detected_at, row.contained_at),
      hours_to_resolve: hoursBetween(row.detected_at, row.resolved_at),
      open_age_hours: open ? hoursBetween(row.detected_at, NOW) : null, is_open: open,
      triage_overdue: row.status === "reported" && (Date.parse(NOW) - Date.parse(row.reported_at)) / HOUR > TRIAGE_TARGET_HOURS,
      triaged_late: triageHours !== null && triageHours > TRIAGE_TARGET_HOURS,
      closure_checklist: checklist.map(({ gap: _gap, ...item }) => item),
      close_gaps: checklist.filter(item => item.required && !item.done).map(item => item.gap),
      approval_required_to_close: row.severity !== null && APPROVAL_SEVERITIES.includes(row.severity),
      update_count: notes.length,
      ...(withNotes ? { updates: notes.map(note => ({ ...note, author_name: this.name(note.author_user_id) })) } : {}),
      can: this.can(row, actor),
    };
  }

  private summary() {
    const open = this.rows.filter(row => ["reported", "triaged", "contained"].includes(row.status));
    const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    let unrated = 0;
    for (const row of open) { if (row.severity) bySeverity[row.severity]! += 1; else unrated += 1; }
    const awaiting = this.rows.filter(row => row.status === "reported");
    const contain = this.rows.map(row => hoursBetween(row.detected_at, row.contained_at)).filter((hours): hours is number => hours !== null);
    return {
      total: this.rows.length, open: open.length, open_by_severity: bySeverity, open_unrated: unrated,
      critical_high_open: bySeverity.critical! + bySeverity.high!, awaiting_triage: awaiting.length,
      triage_overdue: awaiting.filter(row => (Date.parse(NOW) - Date.parse(row.reported_at)) / HOUR > TRIAGE_TARGET_HOURS).length,
      awaiting_closure: this.rows.filter(row => row.status === "resolved").length,
      significant: this.rows.filter(row => row.significant).length,
      mean_hours_to_contain: contain.length ? Math.round((contain.reduce((a, b) => a + b, 0) / contain.length) * 10) / 10 : null,
      contained_in_window: contain.length, window_days: 90, triage_target_hours: TRIAGE_TARGET_HOURS, includes_sample: true,
    };
  }

  handler = async (url: string, init?: RequestInit): Promise<Response> => {
    const method = (init?.method ?? "GET").toUpperCase();
    const path = url.split("?")[0]!;
    const match = path.match(/\/api\/v1\/incidents(?:\/(summary|\d+)(?:\/(triage|contain|resolve|close|reopen|updates))?)?$/);
    if (!match) return fail("not_found", `No route for ${method} ${url}`, 404);
    this.calls.push(`${method} ${path}`);
    const actor = this.actor();
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {};
    const [, target, action] = match;
    const refuse = (permission: string) => fail("forbidden", `Role '${actor.role}' lacks permission '${permission}'`, 403);
    const text = (value: unknown) => (typeof value === "string" ? value.trim() : "");
    const invalid = (message: string) => fail("validation_error", message, 422);

    if (!target) {
      if (method === "GET") {
        if (!actor.can("incidents:read") && !actor.can("incidents:report")) return refuse("incidents:read");
        const visible = actor.can("incidents:read") ? this.rows : this.rows.filter(row => row.reported_by === actor.id);
        return json({
          view: actor.can("incidents:read") ? "full" : "reporter",
          incidents: [...visible].sort((a, b) => b.seq - a.seq).map(row => this.shape(row, actor, false)),
        });
      }
      if (method === "POST") {
        if (!actor.can("incidents:report")) return refuse("incidents:report");
        if (!text(body.title)) return invalid("Give the incident a short title");
        if (!text(body.description)) return invalid("Describe what happened");
        const row = blank({
          id: this.nextId, seq: this.nextId, title: text(body.title), description: text(body.description), reported_by: actor.id,
          suggested_severity: (text(body.suggested_severity) || null) as string | null, detected_at: text(body.detected_at) || NOW,
          reported_at: NOW, origin: "user",
        });
        this.nextId += 1;
        this.rows.push(row);
        return json({ incident: this.shape(row, actor, false) }, 201);
      }
      return fail("method_not_allowed", "Method not allowed", 405);
    }

    if (target === "summary") {
      return actor.can("incidents:read") ? json({ summary: this.summary() }) : refuse("incidents:read");
    }

    const row = this.rows.find(item => item.id === Number(target));
    if (!row) return fail("not_found", `No incident with id ${target}`, 404);
    if (!actor.can("incidents:read") && (!actor.can("incidents:report") || row.reported_by !== actor.id)) {
      return fail("not_found", `No incident with id ${target}`, 404);
    }
    if (method === "GET" && !action) return json({ incident: this.shape(row, actor, true) });
    if (!actor.can("incidents:write")) return refuse("incidents:write");

    const respond = () => json({ incident: this.shape(row, actor, true) });
    if (method === "PATCH" && !action) {
      if (row.status === "closed") return fail("conflict", "Reopen a closed incident to edit it", 409);
      this.patches.push(body);
      if (row.status !== "reported" && !actor.can("incidents:approve")) {
        const rank = (value: unknown) => ["critical", "high", "medium", "low"].indexOf(String(value));
        const weakens = ("severity" in body && body.severity !== row.severity && rank(body.severity) > rank(row.severity))
          || ("classification" in body && row.classification === "security_incident" && body.classification !== row.classification)
          || (row.customer_notification_required && body.customer_notification_required === false)
          || (row.regulators_notification_required && body.regulators_notification_required === false);
        if (weakens) return refuse("incidents:approve");
      }
      Object.assign(row, body);
      if ("post_incident_review" in body) row.post_incident_review_at = text(body.post_incident_review) ? NOW : null;
      return respond();
    }
    if (method !== "POST") return fail("method_not_allowed", "Method not allowed", 405);

    if (action === "updates") {
      if (!text(body.note)) return invalid("Write the note first");
      this.notes.push({ id: this.nextNoteId++, incident_id: row.id, author_user_id: actor.id, kind: "note", note: text(body.note), created_at: NOW });
      return json({ incident: this.shape(row, actor, true) }, 201);
    }
    const stateError = (verb: string) => fail("conflict", `INC-${String(row.seq).padStart(4, "0")} is ${row.status} and cannot be ${verb}`, 409);
    if (action === "triage") {
      if (row.status !== "reported") return stateError("triaged");
      const severity = text(body.severity) || row.severity, classification = text(body.classification) || row.classification;
      const rationale = text(body.classification_rationale) || row.classification_rationale, owner = text(body.owner_user_id) || row.owner_user_id;
      if (!severity) return invalid("Choose a severity before triaging");
      if (!classification) return invalid("Decide whether this is a security incident or a security event");
      if (!rationale) return invalid("Explain why it is classified this way");
      if (!owner) return invalid("Assign an owner before triaging");
      Object.assign(row, { status: "triaged", triaged_at: NOW, severity, classification, classification_rationale: rationale, owner_user_id: owner, category: text(body.category) || row.category });
      return respond();
    }
    if (action === "contain") {
      if (row.status !== "triaged") return stateError("contained");
      const summary = text(body.containment_summary) || row.containment_summary;
      if (!summary) return invalid("Describe how the incident was contained");
      Object.assign(row, { status: "contained", contained_at: NOW, containment_summary: summary });
      return respond();
    }
    if (action === "resolve") {
      if (row.status !== "contained") return stateError("resolved");
      const cause = text(body.root_cause) || row.root_cause, resolution = text(body.resolution_summary) || row.resolution_summary;
      if (!cause) return invalid("State the root cause");
      if (!resolution) return invalid("Describe how it was resolved");
      Object.assign(row, { status: "resolved", resolved_at: NOW, root_cause: cause, resolution_summary: resolution });
      return respond();
    }
    if (action === "close") {
      if (row.status !== "resolved") return stateError("closed");
      if (row.severity && APPROVAL_SEVERITIES.includes(row.severity) && !actor.can("incidents:approve")) {
        return fail("forbidden", `Role '${actor.role}' cannot close a ${row.severity} severity incident. An approver or admin must.`, 403);
      }
      const gaps = this.checklist(row).filter(item => item.required && !item.done).map(item => item.gap);
      if (gaps.length) return fail("conflict", `INC-${String(row.seq).padStart(4, "0")} cannot be closed yet: ${gaps.join("; ")}`, 409);
      Object.assign(row, { status: "closed", closed_at: NOW, closed_by: actor.id });
      return respond();
    }
    if (action === "reopen") {
      if (!["resolved", "closed"].includes(row.status)) return stateError("reopened");
      if (row.status === "closed" && row.severity && APPROVAL_SEVERITIES.includes(row.severity) && !actor.can("incidents:approve")) {
        return refuse("incidents:approve");
      }
      if (!text(body.reason)) return invalid("Say why this incident is being reopened");
      this.notes.push({ id: this.nextNoteId++, incident_id: row.id, author_user_id: actor.id, kind: "reopened", note: text(body.reason), created_at: NOW });
      Object.assign(row, { status: "triaged", contained_at: null, resolved_at: null, closed_at: null, closed_by: null });
      return respond();
    }
    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
