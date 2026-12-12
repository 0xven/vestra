/**
 * In-memory stand-in for the program records API (KLR-077).
 *
 * Enforces the rules the tests care about, mirroring `src/appstore`:
 *
 *   - an AI system is approved only from review, by an approver who does not own
 *     it, once every approval gap is closed; changing its data handling after
 *     approval withdraws the approval
 *   - restricting needs an approver and a reason
 *   - milestone progress comes from linked controls; completing needs every
 *     dependency complete and every linked control implemented; blocking needs
 *     a note
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";

const NOW = "2026-08-21T10:00:00Z";

interface FakeAiSystem {
  id: number; name: string; vendor: string; purpose: string; hosting: string; data_classes: string[];
  owner_user_id: string | null; risk: string; status: string; human_review: boolean;
  trains_on_customer_data: boolean; training_justification: string; decision_reason: string;
  decided_by: string | null; reviewed_at: string | null; origin: string;
  controls: Array<{ id: string; code: string; title: string; implementation_status: string }>;
}

const GOVERNED = [
  "purpose", "hosting", "data_classes", "risk", "human_review", "trains_on_customer_data",
  "training_justification", "owner_user_id",
] as const;

const permission = (allowed: boolean, reason = "") => ({ allowed, reason: allowed ? "" : reason });

interface FakeMilestone {
  id: number; title: string; detail: string; framework_id: string | null; phase: string;
  owner_user_id: string | null; due_date: string | null; status: string; blocker_note: string; origin: string;
  controls: Array<{ id: string; code: string; title: string; implementation_status: string }>;
  depends_on: number[];
}

function inDays(days: number) {
  const date = new Date();
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function daysUntil(value: string | null) {
  if (!value) return null;
  const today = new Date(new Date().toISOString().slice(0, 10) + "T00:00:00Z").getTime();
  return Math.round((new Date(value + "T00:00:00Z").getTime() - today) / 86_400_000);
}

interface FakeAsset {
  id: number; name: string; kind: string; environment: string; source: string; description: string;
  owner_user_id: string | null; criticality: string; internet_facing: boolean; encryption_confirmed: boolean;
  in_scope: boolean; scope_note: string; scope_by: string | null; last_reviewed_at: string | null;
  reviewed_by: string | null; origin: string; controls: Array<{ id: string; code: string; title: string; implementation_status: string }>;
  findings: number;
}

const FRAMEWORK_NAMES: Record<string, string> = { "pci-dss-4": "PCI DSS", soc2: "SOC 2" };

export class FakeProgramApi {
  private ai: FakeAiSystem[] = [];
  private nextAi = 1;
  private milestones: FakeMilestone[] = [];
  private nextMilestone = 1;
  private assets: FakeAsset[] = [];
  private nextAsset = 1;
  readonly bookmarks = new Map<string, Set<string>>();
  private customTests: Array<Record<string, unknown> & { id: number; name: string }> = [];
  readonly reportRuns: Array<{ id: number; report_key: string; title: string; period: string; format: string; row_count: number; generated_at: string; generated_by_name: string; content: string }> = [];
  private activities: Array<Record<string, unknown> & { id: number; name: string; status: string }> = [
    { id: 1, name: "Employee management", purpose: "Run payroll.", lawful_basis: "legal_obligation",
      data_subjects: ["Employees"], data_categories: ["Payroll", "Health"], special_categories: true,
      locations: ["United States"], retention: "Seven years", owner_user_id: "venkatesh", assessment: true, status: "active" },
    { id: 2, name: "Lead generation", purpose: "Contact prospects.", lawful_basis: "legitimate_interests",
      data_subjects: ["Prospects"], data_categories: ["Contact"], special_categories: false,
      locations: ["United States"], retention: "Two years", owner_user_id: "priya-raman", assessment: false, status: "draft" },
    { id: 3, name: "Invoicing", purpose: "Bill customers.", lawful_basis: "contract", data_subjects: ["Customers"],
      data_categories: ["Billing"], special_categories: false, locations: ["European Union"], retention: "Seven years",
      owner_user_id: "priya-raman", assessment: false, status: "draft" },
    { id: 4, name: "Old survey", purpose: "Survey.", lawful_basis: "consent", data_subjects: ["Customers"],
      data_categories: ["Opinions"], special_categories: false, locations: ["United States"], retention: "One year",
      owner_user_id: "priya-raman", assessment: false, status: "archived", archive_reason: "Survey ended" },
  ];
  private reportDefs = [
    { key: "control-readiness", name: "Control readiness", category: "Compliance", periodic: false, admin_only: false },
    { key: "risk-register", name: "Risk register", category: "Risk", periodic: false, admin_only: false },
    { key: "access-decisions", name: "Access decisions", category: "Access", periodic: true, admin_only: false },
    { key: "audit-trail", name: "Audit trail", category: "Audit", periodic: true, admin_only: true },
    { key: "access-review", name: "Access review", category: "Access", periodic: false, admin_only: true },
  ];
  private nextCustomTest = 1;
  readonly calls: string[] = [];

  constructor() {
    const base = {
      vendor: "", hosting: "vendor_hosted", training_justification: "", decision_reason: "",
      decided_by: null, reviewed_at: null, origin: "sample", controls: [],
    };
    this.ai = [
      { ...base, id: this.nextAi++, name: "Support reply assistant", vendor: "Zendesk",
        purpose: "Suggests replies to inbound support conversations.", data_classes: ["Support content"],
        owner_user_id: "priya-raman", risk: "high", status: "in_review", human_review: true, trains_on_customer_data: false },
      { ...base, id: this.nextAi++, name: "Fraud scoring model", vendor: "NullExpert internal", hosting: "self_hosted",
        purpose: "Scores transactions for review.", data_classes: ["Transaction metadata"],
        owner_user_id: "priya-raman", risk: "critical", status: "in_review", human_review: true, trains_on_customer_data: true },
      { ...base, id: this.nextAi++, name: "Code completion", vendor: "GitHub Copilot",
        purpose: "Suggests code inline.", data_classes: ["Source code"], owner_user_id: "priya-raman",
        risk: "medium", status: "approved", human_review: true, trains_on_customer_data: false,
        decided_by: "alex-kennedy", reviewed_at: NOW, decision_reason: "Enterprise terms reviewed" },
      { ...base, id: this.nextAi++, name: "Meeting transcription", vendor: "Consumer tool",
        purpose: "Summarizes meetings.", data_classes: ["Meeting content"], owner_user_id: null,
        risk: "critical", status: "restricted", human_review: false, trains_on_customer_data: true,
        decided_by: "alex-kennedy", reviewed_at: NOW, decision_reason: "Consumer terms allow training" },
    ];

    const control = (code: string, implementation_status: string) => ({ id: `pci-dss-4-${code}::org`, code, title: `Control ${code}`, implementation_status });
    const milestone = (overrides: Partial<FakeMilestone> & { title: string }): FakeMilestone => ({
      id: this.nextMilestone++, detail: "", framework_id: "pci-dss-4", phase: "scope", owner_user_id: "venkatesh",
      due_date: null, status: "planned", blocker_note: "", origin: "sample", controls: [], depends_on: [], ...overrides,
    });
    this.milestones = [
      milestone({ title: "Confirm cardholder data boundary", status: "complete", due_date: inDays(-120),
        controls: [control("1.2.1", "implemented")] }),
      milestone({ title: "Enforce MFA on administrative access", phase: "implement", status: "in_progress", due_date: inDays(5),
        owner_user_id: "priya-raman", controls: [control("8.4.1", "implemented"), control("8.4.2", "in_progress")], depends_on: [1] }),
      milestone({ title: "Collect access review evidence", phase: "collect_evidence", status: "in_progress", due_date: inDays(-4),
        controls: [control("7.2.4", "implemented")] }),
      milestone({ title: "Close vendor assessment gaps", phase: "collect_evidence", framework_id: "soc2", status: "blocked",
        due_date: inDays(20), blocker_note: "Waiting on signed NDAs", owner_user_id: "alex-kennedy" }),
      milestone({ title: "Run readiness review", phase: "readiness_review", framework_id: "soc2", due_date: inDays(90), depends_on: [3, 4] }),
    ];
    this.seedAssets();
  }

  private seedAssets() {
    const asset = (overrides: Partial<FakeAsset> & { name: string }): FakeAsset => ({
      id: this.nextAsset++, kind: "application", environment: "production", source: "AWS", description: "",
      owner_user_id: "priya-raman", criticality: "high", internet_facing: false, encryption_confirmed: true,
      in_scope: true, scope_note: "", scope_by: null, last_reviewed_at: NOW, reviewed_by: "priya-raman",
      origin: "sample", controls: [], findings: 0, ...overrides,
    });
    this.assets = [
      asset({ name: "nullexpert-production", kind: "cloud_account", criticality: "critical",
        controls: [{ id: "pci-dss-4-1.2.1::org", code: "1.2.1", title: "Network controls", implementation_status: "implemented" }] }),
      asset({ name: "customer-data-primary", kind: "database", criticality: "critical", encryption_confirmed: false }),
      asset({ name: "payments-api", internet_facing: true, last_reviewed_at: null, reviewed_by: null, findings: 2 }),
      asset({ name: "analytics-staging", kind: "database", environment: "staging", owner_user_id: null, last_reviewed_at: null, reviewed_by: null, criticality: "medium" }),
      asset({ name: "nullexpert-marketing", kind: "domain", internet_facing: true, criticality: "low", in_scope: false,
        scope_note: "Holds no customer data", scope_by: "alex-kennedy" }),
    ];
  }

  private assetReasons(item: FakeAsset) {
    if (!item.in_scope) return [];
    const reasons: string[] = [];
    if (!item.owner_user_id) reasons.push("No owner assigned");
    if (!item.encryption_confirmed) reasons.push("Encryption not confirmed");
    if (!item.last_reviewed_at) reasons.push("Never reviewed");
    return reasons;
  }

  private shapeAsset(item: FakeAsset) {
    const actor = this.actor();
    const mayEdit = !["employee", "auditor"].includes(actor.role);
    const mayDecide = actor.role === "admin" || actor.role === "approver";
    const reasons = this.assetReasons(item);
    return {
      id: item.id, name: item.name, kind: item.kind, environment: item.environment, source: item.source,
      description: item.description, owner_user_id: item.owner_user_id, owner_name: this.name(item.owner_user_id),
      criticality: item.criticality, internet_facing: item.internet_facing, encryption_confirmed: item.encryption_confirmed,
      in_scope: item.in_scope, scope_note: item.scope_note, scope_decided_by_name: this.name(item.scope_by),
      last_reviewed_at: item.last_reviewed_at, reviewed_by_name: this.name(item.reviewed_by),
      review_age_days: item.last_reviewed_at ? 0 : null, attention_reasons: reasons,
      state: !item.in_scope ? "out_of_scope" : reasons.length ? "needs_attention" : "healthy",
      controls: item.controls,
      open_findings: Array.from({ length: item.findings }, (_, index) => ({
        id: index + 1, identifier: `CVE-2026-000${index + 1}`, title: "Sample finding", severity: "high", status: "open",
      })),
      history: item.last_reviewed_at ? [{ at: NOW, actor_name: this.name(item.reviewed_by) ?? "System", action: "asset.review", summary: "Reviewed" }] : [],
      origin: item.origin,
      can: {
        edit: permission(mayEdit, "Your role cannot edit assets"),
        review: permission(mayEdit && Boolean(item.owner_user_id), mayEdit ? "Assign an owner before recording a review" : "Your role cannot review assets"),
        remove_from_scope: permission(mayDecide && item.in_scope, mayDecide ? "Already out of scope" : "An approver or admin must take an asset out of scope"),
        add_to_scope: permission(mayEdit && !item.in_scope, "Already in scope"),
        delete: permission(mayEdit && !item.last_reviewed_at && item.controls.length === 0, "Only an asset that was never reviewed and links no controls can be deleted. Take it out of scope instead."),
      },
    };
  }

  private assetRoutes(url: string, method: string, body: Record<string, unknown>): Response | null {
    const actor = this.actor();
    const mayEdit = !["employee", "auditor"].includes(actor.role);
    if (/\/api\/v1\/assets$/.test(url)) {
      this.calls.push(`${method} assets`);
      if (method === "GET") return json({ assets: this.assets.map(item => this.shapeAsset(item)) });
      if (method === "POST") {
        if (!mayEdit) return fail("forbidden", "Your role cannot add assets", 403);
        const name = String(body.name ?? "").trim();
        if (!name) return fail("validation_failed", "An asset needs a name", 422);
        const item: FakeAsset = {
          id: this.nextAsset++, name, kind: String(body.kind ?? "application"), environment: String(body.environment ?? "production"),
          source: String(body.source ?? ""), description: String(body.description ?? ""), owner_user_id: (body.owner_user_id as string) || null,
          criticality: String(body.criticality ?? "medium"), internet_facing: Boolean(body.internet_facing),
          encryption_confirmed: Boolean(body.encryption_confirmed), in_scope: true, scope_note: "", scope_by: null,
          last_reviewed_at: null, reviewed_by: null, origin: "user", controls: [], findings: 0,
        };
        this.assets.push(item);
        return json({ asset: this.shapeAsset(item) }, 201);
      }
    }
    const match = url.match(/\/api\/v1\/assets\/(\d+)(?:\/(review|scope|controls))?(?:\/([^/?]+))?$/);
    if (!match) return null;
    const item = this.assets.find(other => other.id === Number(match[1]));
    if (!item) return fail("not_found", "No asset with that id", 404);
    const action = match[2];
    this.calls.push(`${method} assets/${action ?? "record"}`);
    const shaped = this.shapeAsset(item);
    if (!action && method === "PATCH") {
      for (const key of ["name", "kind", "environment", "source", "description", "criticality"] as const) {
        if (typeof body[key] === "string") item[key] = body[key] as string;
      }
      if ("owner_user_id" in body) item.owner_user_id = (body.owner_user_id as string) || null;
      if (typeof body.internet_facing === "boolean") item.internet_facing = body.internet_facing;
      if (typeof body.encryption_confirmed === "boolean") item.encryption_confirmed = body.encryption_confirmed;
    }
    if (!action && method === "DELETE") {
      if (!shaped.can.delete.allowed) return fail("conflict", shaped.can.delete.reason, 409);
      this.assets = this.assets.filter(other => other !== item);
      return json({ deleted: String(item.id) });
    }
    if (action === "review") {
      if (!shaped.can.review.allowed) return fail("conflict", shaped.can.review.reason, 409);
      item.last_reviewed_at = NOW;
      item.reviewed_by = actor.id;
    }
    if (action === "scope") {
      if (body.in_scope === false) {
        if (!shaped.can.remove_from_scope.allowed) return fail("forbidden", shaped.can.remove_from_scope.reason, 403);
        if (!String(body.note ?? "").trim()) return fail("validation_failed", "Say why this asset is leaving scope", 422);
        item.in_scope = false; item.scope_note = String(body.note); item.scope_by = actor.id;
      } else {
        item.in_scope = true; item.scope_note = ""; item.scope_by = actor.id;
      }
    }
    if (action === "controls" && method === "POST") {
      const id = String(body.control ?? "");
      item.controls.push({ id, code: id.split("::")[0]?.replace("pci-dss-4-", "") ?? id, title: "Linked control", implementation_status: "in_progress" });
    }
    if (action === "controls" && method === "DELETE") {
      const id = decodeURIComponent(match[3] ?? "");
      item.controls = item.controls.filter(control => control.id !== id);
    }
    return json({ asset: this.shapeAsset(item) });
  }

  private actor() {
    const id = readActingAs();
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private name(id: string | null) {
    return id ? [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id)?.name ?? null : null;
  }

  private gaps(system: FakeAiSystem) {
    const gaps: string[] = [];
    if (!system.owner_user_id) gaps.push("Assign an owner");
    if (!system.purpose.trim()) gaps.push("Document the purpose");
    if (system.data_classes.length === 0) gaps.push("Record the data classes it touches");
    if ((system.risk === "critical" || system.risk === "high") && !system.human_review) {
      gaps.push(`A ${system.risk} risk system needs a human review step`);
    }
    if (system.trains_on_customer_data && !system.training_justification.trim()) gaps.push("Justify training on customer data");
    return gaps;
  }

  private shapeAi(system: FakeAiSystem) {
    const actor = this.actor();
    const mayEdit = !["employee", "auditor"].includes(actor.role);
    const mayDecide = actor.role === "admin" || actor.role === "approver";
    const gaps = this.gaps(system);
    let approve = permission(true);
    if (!mayDecide) approve = permission(false, "An approver or admin must approve AI use");
    else if (system.status !== "in_review") approve = permission(false, "Start a review before approving");
    else if (actor.id === system.owner_user_id) approve = permission(false, "The owner of a system cannot approve it");
    else if (gaps.length > 0) approve = permission(false, gaps[0]!);
    return {
      id: system.id, name: system.name, vendor: system.vendor, purpose: system.purpose, hosting: system.hosting,
      data_classes: system.data_classes, owner_user_id: system.owner_user_id, owner_name: this.name(system.owner_user_id),
      risk: system.risk, status: system.status, human_review: system.human_review,
      trains_on_customer_data: system.trains_on_customer_data, training_justification: system.training_justification,
      decision_reason: system.decision_reason, decided_by_name: this.name(system.decided_by),
      reviewed_at: system.reviewed_at, review_age_days: system.status === "approved" ? 0 : null, review_overdue: false,
      approval_gaps: gaps, controls: system.controls, origin: system.origin, created_at: NOW, updated_at: NOW,
      can: {
        edit: permission(mayEdit, "Your role cannot edit the AI inventory"),
        start_review: permission(mayEdit && system.status !== "in_review", "A review is already open"),
        approve,
        restrict: permission(mayDecide && system.status !== "restricted", mayDecide ? "Use is already restricted" : "An approver or admin must restrict use"),
        delete: permission(mayEdit && system.status === "not_reviewed", "Only a system that was never reviewed can be deleted. Restrict it instead."),
      },
    };
  }

  private applyAi(system: FakeAiSystem, body: Record<string, unknown>) {
    const before = JSON.stringify(GOVERNED.map(key => system[key]));
    for (const key of ["name", "vendor", "purpose", "hosting", "risk", "training_justification"] as const) {
      if (typeof body[key] === "string") system[key] = body[key] as string;
    }
    if ("owner_user_id" in body) system.owner_user_id = (body.owner_user_id as string | null) || null;
    if (Array.isArray(body.data_classes)) system.data_classes = body.data_classes as string[];
    if (typeof body.human_review === "boolean") system.human_review = body.human_review;
    if (typeof body.trains_on_customer_data === "boolean") system.trains_on_customer_data = body.trains_on_customer_data;
    const changed = before !== JSON.stringify(GOVERNED.map(key => system[key]));
    if (system.status === "approved" && changed) {
      system.status = "in_review";
      system.decided_by = null;
      system.decision_reason = "";
    }
  }

  private shapeMilestone(item: FakeMilestone) {
    const actor = this.actor();
    const mayEdit = !["employee", "auditor"].includes(actor.role);
    const deps = item.depends_on.map(id => this.milestones.find(other => other.id === id)).filter((dep): dep is FakeMilestone => Boolean(dep));
    const waiting = deps.filter(dep => dep.status !== "complete");
    const done = item.controls.filter(control => ["implemented", "not_applicable"].includes(control.implementation_status)).length;
    const progress = item.controls.length ? Math.round(done * 100 / item.controls.length) : item.status === "complete" ? 100 : null;
    const days = daysUntil(item.due_date);
    let schedule = "on_track";
    if (item.status === "complete") schedule = "complete";
    else if (item.status === "blocked") schedule = "blocked";
    else if (days === null) schedule = "unscheduled";
    else if (days < 0) schedule = "overdue";
    else if (waiting.length && item.status === "planned") schedule = "waiting";
    else if (days <= 14) schedule = "due_soon";
    const unfinished = item.controls.find(control => !["implemented", "not_applicable"].includes(control.implementation_status));
    let complete = permission(true);
    if (item.status !== "in_progress") complete = permission(false, "Only a milestone in progress can be completed");
    else if (waiting.length) complete = permission(false, `Waiting on ${waiting[0]!.title}`);
    else if (unfinished) complete = permission(false, `Control ${unfinished.code} is not implemented yet`);
    const dependents = this.milestones.filter(other => other.depends_on.includes(item.id)).length;
    return {
      id: item.id, title: item.title, detail: item.detail, framework_id: item.framework_id,
      framework_name: item.framework_id ? FRAMEWORK_NAMES[item.framework_id] ?? item.framework_id : null,
      phase: item.phase, owner_user_id: item.owner_user_id, owner_name: this.name(item.owner_user_id),
      due_date: item.due_date, status: item.status, blocker_note: item.blocker_note,
      completed_at: item.status === "complete" ? NOW : null, progress, controls_done: done, controls: item.controls,
      dependencies: deps.map(dep => ({ id: dep.id, title: dep.title, status: dep.status })),
      dependent_count: dependents, open_dependencies: waiting.length, schedule_state: schedule,
      days_until_due: item.status === "complete" ? null : days, origin: item.origin,
      can: {
        edit: permission(mayEdit, "Your role cannot edit milestones"),
        start: permission(mayEdit && item.status === "planned", "Only a planned milestone can be started"),
        block: permission(mayEdit && ["planned", "in_progress"].includes(item.status), "Only an open milestone can be blocked"),
        unblock: permission(mayEdit && item.status === "blocked", "This milestone is not blocked"),
        complete: mayEdit ? complete : permission(false, "Your role cannot change milestones"),
        reopen: permission(mayEdit && item.status === "complete", "Only a completed milestone can be reopened"),
        delete: permission(mayEdit && item.status === "planned" && dependents === 0, "Only a planned milestone nothing depends on can be deleted"),
      },
    };
  }

  private roadmap(url: string, method: string, body: Record<string, unknown>): Response | null {
    const actor = this.actor();
    if (/\/api\/v1\/roadmap$/.test(url)) {
      this.calls.push(`${method} roadmap`);
      if (method === "GET") return json({ milestones: this.milestones.map(item => this.shapeMilestone(item)) });
      if (method === "POST") {
        if (actor.role === "employee") return fail("forbidden", "Your role cannot add milestones", 403);
        const title = String(body.title ?? "").trim();
        if (!title) return fail("validation_failed", "A milestone needs a title", 422);
        const item: FakeMilestone = {
          id: this.nextMilestone++, title, detail: String(body.detail ?? ""), framework_id: (body.framework_id as string) || null,
          phase: String(body.phase ?? "scope"), owner_user_id: (body.owner_user_id as string) || null,
          due_date: (body.due_date as string) || null, status: "planned", blocker_note: "", origin: "user", controls: [], depends_on: [],
        };
        this.milestones.push(item);
        return json({ milestone: this.shapeMilestone(item) }, 201);
      }
    }
    const match = url.match(/\/api\/v1\/roadmap\/(\d+)(?:\/(start|block|unblock|complete|reopen|dependencies|controls))?(?:\/([^/?]+))?$/);
    if (!match) return null;
    const item = this.milestones.find(other => other.id === Number(match[1]));
    if (!item) return fail("not_found", "No milestone with that id", 404);
    const action = match[2];
    this.calls.push(`${method} roadmap/${action ?? "record"}`);
    const shaped = this.shapeMilestone(item);
    if (!action && method === "PATCH") {
      for (const key of ["title", "detail", "phase"] as const) if (typeof body[key] === "string") item[key] = body[key] as string;
      for (const key of ["framework_id", "owner_user_id", "due_date"] as const) if (key in body) item[key] = (body[key] as string) || null;
      return json({ milestone: this.shapeMilestone(item) });
    }
    if (!action && method === "DELETE") {
      if (!shaped.can.delete.allowed) return fail("conflict", shaped.can.delete.reason, 409);
      this.milestones = this.milestones.filter(other => other !== item);
      return json({ deleted: String(item.id) });
    }
    const guard = (key: keyof typeof shaped.can) => shaped.can[key].allowed ? null : fail("conflict", shaped.can[key].reason, 409);
    if (action === "start") { const refused = guard("start"); if (refused) return refused; item.status = "in_progress"; }
    if (action === "block") {
      const refused = guard("block"); if (refused) return refused;
      if (!String(body.note ?? "").trim()) return fail("validation_failed", "Say what is blocking this milestone", 422);
      item.status = "blocked"; item.blocker_note = String(body.note);
    }
    if (action === "unblock") { const refused = guard("unblock"); if (refused) return refused; item.status = "in_progress"; item.blocker_note = ""; }
    if (action === "complete") { const refused = guard("complete"); if (refused) return refused; item.status = "complete"; }
    if (action === "reopen") { const refused = guard("reopen"); if (refused) return refused; item.status = "in_progress"; }
    if (action === "dependencies" && method === "POST") item.depends_on.push(Number(body.depends_on_id));
    if (action === "dependencies" && method === "DELETE") item.depends_on = item.depends_on.filter(id => id !== Number(match[3]));
    if (action === "controls" && method === "POST") {
      const id = String(body.control ?? "");
      item.controls.push({ id, code: id.split("::")[0]?.replace("pci-dss-4-", "") ?? id, title: "Linked control", implementation_status: "in_progress" });
    }
    if (action === "controls" && method === "DELETE") {
      const id = decodeURIComponent(match[3] ?? "");
      item.controls = item.controls.filter(control => control.id !== id);
    }
    return json({ milestone: this.shapeMilestone(item) });
  }

  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {};
    const actor = this.actor();
    const mayEdit = !["employee", "auditor"].includes(actor.role);
    const mayDecide = actor.role === "admin" || actor.role === "approver";

    const bookmarkMatch = url.match(/\/api\/v1\/integration-bookmarks(?:\/([^/?]+))?$/);
    if (bookmarkMatch) {
      this.calls.push(`${method} bookmarks`);
      const mine = this.bookmarks.get(actor.id) ?? new Set<string>();
      this.bookmarks.set(actor.id, mine);
      if (method === "PUT" && bookmarkMatch[1]) mine.add(decodeURIComponent(bookmarkMatch[1]));
      if (method === "DELETE" && bookmarkMatch[1]) mine.delete(decodeURIComponent(bookmarkMatch[1]));
      return json({ bookmarks: [...mine] });
    }

    const processingMatch = url.match(/\/api\/v1\/processing-activities(?:\/(\d+)(?:\/(activate|review|archive|restore))?)?$/);
    if (processingMatch) {
      this.calls.push(`${method} processing/${processingMatch[2] ?? "record"}`);
      const gaps = (item: Record<string, unknown>) => {
        const list: string[] = [];
        if (!String(item.purpose ?? "").trim()) list.push("Document the purpose");
        if (!item.lawful_basis) list.push("Choose a lawful basis");
        if (!(item.data_categories as string[] | undefined)?.length) list.push("Record the data categories");
        if (!String(item.retention ?? "").trim()) list.push("State the retention period");
        if (!item.owner_user_id) list.push("Assign an owner");
        const needs = item.special_categories === true || item.lawful_basis === "legitimate_interests";
        if (needs && !item.assessment) list.push(`Link an assessment document for ${item.special_categories ? "special category data" : "legitimate interests"}`);
        return list;
      };
      const shape = (item: Record<string, unknown> & { id: number; name: string; status: string }) => {
        const list = gaps(item);
        return {
          description: "", data_subjects: [], data_categories: [], locations: [], retention: "", responsible_group: "",
          purpose: "", lawful_basis: null, special_categories: false, owner_user_id: null, archive_reason: "", ...item,
          owner_name: this.name((item.owner_user_id as string) ?? null),
          assessment_document_id: item.assessment ? "doc-dpia" : null,
          assessment: item.assessment ? { id: "doc-dpia", title: "Workforce DPIA", status: "current", expires_at: null, is_current: true } : null,
          assessment_required: item.special_categories === true || item.lawful_basis === "legitimate_interests",
          activated_by_name: item.status === "active" ? "Alex Kennedy" : null, last_reviewed_at: item.status === "active" ? NOW : null,
          reviewed_by_name: item.status === "active" ? "Alex Kennedy" : null, review_age_days: item.status === "active" ? 0 : null,
          review_due: false, activation_gaps: list, assets: [], vendors: [], origin: "sample",
          can: {
            edit: permission(mayEdit && item.status !== "archived", "Restore it to edit"),
            activate: !mayDecide ? permission(false, "An approver or admin must activate a processing record")
              : item.status !== "draft" ? permission(false, "Only a draft can be activated")
              : list.length ? permission(false, list[0]!) : permission(true),
            review: permission(mayEdit && item.status === "active", "Only an active record can be reviewed"),
            archive: permission(mayDecide && item.status !== "archived", "An approver or admin must archive a record"),
            restore: permission(mayEdit && item.status === "archived", "Only an archived record can be restored"),
          },
        };
      };
      if (!processingMatch[1]) {
        if (method === "GET") return json({ activities: this.activities.map(shape) });
        if (method === "POST") {
          if (!mayEdit) return fail("forbidden", "Your role cannot record processing activities", 403);
          const item = { ...body, id: this.activities.length + 1, name: String(body.name ?? "").trim(), status: "draft" };
          this.activities.push(item);
          return json({ activity: shape(item) }, 201);
        }
      }
      const item = this.activities.find(activity => activity.id === Number(processingMatch[1]));
      if (!item) return fail("not_found", "No processing activity", 404);
      const action = processingMatch[2];
      const shaped = shape(item);
      if (!action && method === "PATCH") {
        Object.assign(item, body);
        if (item.status === "active" && gaps(item).length) item.status = "draft";
        return json({ activity: shape(item) });
      }
      if (action === "activate") { if (!shaped.can.activate.allowed) return fail("conflict", shaped.can.activate.reason, 409); item.status = "active"; }
      if (action === "archive") {
        if (!String(body.reason ?? "").trim()) return fail("validation_failed", "Say why this processing stopped", 422);
        item.status = "archived"; item.archive_reason = String(body.reason);
      }
      if (action === "restore") { item.status = "draft"; item.archive_reason = ""; }
      return json({ activity: shape(item) });
    }

    const reportMatch = url.match(/\/api\/v1\/(?:reports(?:\/([^/]+)\/generate)?|report-runs\/(\d+))$/);
    if (reportMatch) {
      this.calls.push(`${method} reports`);
      const canRun = (def: { name: string; admin_only: boolean }) => def.admin_only && actor.role !== "admin"
        ? permission(false, `Only an admin can export the ${def.name.toLowerCase()}`)
        : permission(mayEdit, "Your role cannot generate reports");
      const summary = ({ content: _content, ...run }: (typeof this.reportRuns)[number]) => run;
      if (reportMatch[2]) {
        const run = this.reportRuns.find(item => item.id === Number(reportMatch[2]));
        return run ? json({ run }) : fail("not_found", "No run", 404);
      }
      if (reportMatch[1] && method === "POST") {
        const def = this.reportDefs.find(item => item.key === reportMatch[1]);
        if (!def) return fail("not_found", "No report", 404);
        if (!canRun(def).allowed) return fail("forbidden", canRun(def).reason, 403);
        if (def.periodic && !body.period) return fail("validation_failed", "Choose a period", 422);
        const content = body.format === "json" ? JSON.stringify({ rows: [{ Control: "8.4.2" }] }) : "Control,Owner\n8.4.2,Venkatesh C\n";
        const run = { id: this.reportRuns.length + 1, report_key: def.key, title: def.name, period: String(body.period ?? "snapshot"),
          format: String(body.format), row_count: 1, generated_at: NOW, generated_by_name: actor.name, content };
        this.reportRuns.unshift(run);
        return json({ run: summary(run), content, meta: {} }, 201);
      }
      return json({
        reports: this.reportDefs.map(def => {
          const last = this.reportRuns.find(run => run.report_key === def.key);
          return {
            key: def.key, name: def.name, category: def.category, description: `${def.name} from live records.`,
            audience: "Auditor", periodic: def.periodic, formats: ["csv", "json"], columns: ["Control", "Owner"],
            last_run: last ? { id: last.id, report_key: last.report_key, generated_at: last.generated_at, format: last.format,
              row_count: last.row_count, generated_by_name: last.generated_by_name } : null,
            can_run: canRun(def),
          };
        }),
        runs: this.reportRuns.map(summary),
      });
    }

    const customMatch = url.match(/\/api\/v1\/custom-tests(?:\/(\d+))?$/);
    if (customMatch) {
      this.calls.push(`${method} custom-tests`);
      const shape = (test: Record<string, unknown> & { id: number; name: string }) => ({
        description: "", category: "Access", source: "", owner_user_id: null, framework_id: null, control_id: null,
        ...test, owner_name: this.name((test.owner_user_id as string) ?? null), framework_name: test.framework_id ? "PCI DSS" : null,
        control_code: test.control_id ? String(test.control_id).split("::")[0]?.replace("pci-dss-4-", "") ?? null : null,
        control_title: test.control_id ? "Mapped control" : null, created_by_name: "Venkatesh C", result: "not_run",
        result_reason: "No check module implements this definition, so nothing evaluates it.", origin: "user",
        created_at: NOW, updated_at: NOW,
        can: { edit: permission(mayEdit, "Your role cannot edit tests"),
          run: permission(false, "No check module implements this definition, so nothing evaluates it."),
          delete: permission(mayEdit, "Your role cannot delete tests") },
      });
      if (!customMatch[1] && method === "GET") return json({ tests: this.customTests.map(shape) });
      if (!customMatch[1] && method === "POST") {
        if (!mayEdit) return fail("forbidden", "Your role cannot define tests", 403);
        const name = String(body.name ?? "").trim();
        if (this.customTests.some(test => test.name.toLowerCase() === name.toLowerCase())) {
          return fail("validation_failed", `A test named ${name} already exists`, 422);
        }
        const test = { ...body, id: this.nextCustomTest++, name };
        this.customTests.push(test);
        return json({ test: shape(test) }, 201);
      }
      const test = this.customTests.find(item => item.id === Number(customMatch[1]));
      if (!test) return fail("not_found", "No custom test", 404);
      if (method === "PATCH") { Object.assign(test, body); return json({ test: shape(test) }); }
      if (method === "DELETE") { this.customTests = this.customTests.filter(item => item !== test); return json({ deleted: String(test.id) }); }
    }

    const roadmap = this.roadmap(url, method, body) ?? this.assetRoutes(url, method, body);
    if (roadmap) return roadmap;

    if (/\/api\/v1\/ai-systems$/.test(url)) {
      this.calls.push(`${method} ai-systems`);
      if (method === "GET") return json({ systems: this.ai.map(system => this.shapeAi(system)) });
      if (method === "POST") {
        if (!mayEdit) return fail("forbidden", "Your role cannot add AI systems", 403);
        const name = String(body.name ?? "").trim();
        if (!name) return fail("validation_failed", "An AI system needs a name", 422);
        if (this.ai.some(system => system.name.toLowerCase() === name.toLowerCase())) {
          return fail("validation_failed", `${name} is already in the inventory`, 422);
        }
        const system: FakeAiSystem = {
          id: this.nextAi++, name, vendor: "", purpose: "", hosting: "vendor_hosted", data_classes: [],
          owner_user_id: null, risk: "medium", status: "not_reviewed", human_review: false,
          trains_on_customer_data: false, training_justification: "", decision_reason: "", decided_by: null,
          reviewed_at: null, origin: "user", controls: [],
        };
        this.applyAi(system, body);
        this.ai.unshift(system);
        return json({ system: this.shapeAi(system) }, 201);
      }
    }

    const aiMatch = url.match(/\/api\/v1\/ai-systems\/(\d+)(?:\/(start-review|approve|restrict|controls))?(?:\/([^/?]+))?$/);
    if (aiMatch) {
      const system = this.ai.find(item => item.id === Number(aiMatch[1]));
      if (!system) return fail("not_found", "No AI system with that id", 404);
      const action = aiMatch[2];
      this.calls.push(`${method} ai-systems/${action ?? "record"}`);
      if (!action && method === "PATCH") {
        if (!mayEdit) return fail("forbidden", "Your role cannot edit the AI inventory", 403);
        this.applyAi(system, body);
        return json({ system: this.shapeAi(system) });
      }
      if (!action && method === "DELETE") {
        if (system.status !== "not_reviewed") return fail("conflict", `${system.name} has review history. Restrict it instead of deleting it.`, 409);
        this.ai = this.ai.filter(item => item !== system);
        return json({ deleted: String(system.id) });
      }
      if (action === "start-review") {
        if (system.status === "in_review") return fail("conflict", "A review is already open", 409);
        system.status = "in_review";
        return json({ system: this.shapeAi(system) });
      }
      if (action === "approve") {
        const allowed = this.shapeAi(system).can.approve;
        if (!allowed.allowed) return fail(mayDecide ? "conflict" : "forbidden", allowed.reason, mayDecide ? 409 : 403);
        system.status = "approved";
        system.decided_by = actor.id;
        system.reviewed_at = NOW;
        system.decision_reason = String(body.note ?? "");
        return json({ system: this.shapeAi(system) });
      }
      if (action === "restrict") {
        if (!mayDecide) return fail("forbidden", "An approver or admin must restrict use", 403);
        if (!String(body.reason ?? "").trim()) return fail("validation_failed", "Record why use is being restricted", 422);
        system.status = "restricted";
        system.decided_by = actor.id;
        system.decision_reason = String(body.reason);
        return json({ system: this.shapeAi(system) });
      }
      if (action === "controls" && method === "POST") {
        const id = String(body.control ?? "");
        system.controls.push({ id, code: id.split("::")[0] ?? id, title: "Linked control", implementation_status: "in_progress" });
        return json({ system: this.shapeAi(system) });
      }
      if (action === "controls" && method === "DELETE") {
        const id = decodeURIComponent(aiMatch[3] ?? "");
        system.controls = system.controls.filter(control => control.id !== id);
        return json({ system: this.shapeAi(system) });
      }
    }

    return fail("not_found", `No fake route for ${url}`, 404);
  };
}
