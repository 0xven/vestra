/**
 * In-memory stand-in for the personnel, task, and access request API.
 *
 * Enforces the same refusals the server does, so the tests exercise real rules:
 *
 *   - activation is blocked while onboarding tasks are open
 *   - offboarding completion is blocked by open tasks and by remaining ownership
 *   - a task requiring evidence cannot be completed without a document
 *   - waiving needs an approver and a reason
 *   - only an approver decides an access request, and a denial needs a reason
 *   - a CSV import previews, then applies every row or none (fakePeopleImport.ts)
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";
import { handlePeopleImport } from "./fakePeopleImport";

const NOW = "2026-08-20T10:00:00Z";
const PAST = "2026-07-01T10:00:00Z";
const FUTURE = "2099-12-01T10:00:00Z";

export interface FakePerson {
  id: string; name: string; email: string; role: string; title: string; active: number;
  employment_type: string; employment_status: string; department: string;
  manager_user_id: string | null; started_at: string | null; ended_at: string | null;
  background_check_status: string; owns: number;
}

interface FakeTask {
  id: number; user_id: string; title: string; description: string; category: string;
  source: string; status: string; requires_evidence: number; evidence_document_id: string | null;
  due_at: string | null; completed_at: string | null; waived_reason: string; waived_by: string | null;
}

interface FakeAccess {
  id: number; requester_name: string; organization: string; email: string; resource: string;
  kind: string; scope: string[]; note: string; status: string; requested_at: string;
  decided_at: string | null; decided_by: string | null; decision_note: string;
  expires_at: string | null; days: number | null;
}

const permission = (allowed: boolean, reason = "") => ({ allowed, reason });

const ONBOARDING = [
  { title: "Accept the Acceptable Use Policy", category: "policy", requires_evidence: 0 },
  { title: "Complete security awareness training", category: "training", requires_evidence: 1 },
  { title: "Enable multi-factor authentication", category: "access", requires_evidence: 0 },
];
const OFFBOARDING = [
  { title: "Revoke all system access", category: "access", requires_evidence: 1 },
  { title: "Return or wipe company devices", category: "device", requires_evidence: 1 },
];

export class FakePeopleApi {
  private people: FakePerson[] = [];
  private tasks: FakeTask[] = [];
  private access: FakeAccess[] = [];
  private nextTaskId = 1;
  private nextAccessId = 1;
  readonly calls: string[] = [];

  constructor() {
    const seed: Array<[string, string, string, number]> = [
      ["venkatesh", "active", "Security", 2],
      ["alex-kennedy", "active", "Compliance", 0],
      ["priya-raman", "active", "Security", 0],
      ["ben-aldridge", "active", "Revenue", 0],
    ];
    for (const [id, status, department, owns] of seed) {
      const base = [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id)!;
      this.people.push({
        id: base.id, name: base.name, email: base.email, role: base.role, title: base.title,
        active: 1, employment_type: "employee", employment_status: status, department,
        manager_user_id: null, started_at: PAST, ended_at: null,
        background_check_status: "cleared", owns,
      });
    }
    this.people.push({
      id: "noor-haddad", name: "Noor Haddad", email: "noor@example.test", role: "employee",
      title: "Platform Engineer", active: 0, employment_type: "employee", employment_status: "onboarding",
      department: "Engineering", manager_user_id: "venkatesh", started_at: NOW, ended_at: null,
      background_check_status: "pending", owns: 0,
    });
    this.people.push({
      id: "theo-marsh", name: "Theo Marsh", email: "theo@example.test", role: "employee",
      title: "Data Analyst", active: 0, employment_type: "contractor", employment_status: "candidate",
      department: "Revenue", manager_user_id: null, started_at: null, ended_at: null,
      background_check_status: "pending", owns: 0,
    });

    this.createSet("noor-haddad", ONBOARDING, "onboarding");
    this.tasks.push({
      id: this.nextTaskId++, user_id: "ben-aldridge", title: "Enable full disk encryption",
      description: "The endpoint agent reports encryption is not enabled.", category: "device",
      source: "manual", status: "open", requires_evidence: 1, evidence_document_id: null,
      due_at: PAST, completed_at: null, waived_reason: "", waived_by: null,
    });
    this.tasks.push({
      id: this.nextTaskId++, user_id: "ben-aldridge", title: "Register a second MFA method",
      description: "", category: "access", source: "manual", status: "open", requires_evidence: 0,
      evidence_document_id: null, due_at: FUTURE, completed_at: null, waived_reason: "", waived_by: null,
    });

    this.access.push({
      id: this.nextAccessId++, requester_name: "Dana Whitfield", organization: "Northbridge Bank",
      email: "dana@northbridge.example", resource: "Trust Center private resources", kind: "trust_center",
      scope: ["SOC 2 Type II report"], note: "Vendor due diligence.", status: "pending",
      requested_at: NOW, decided_at: null, decided_by: null, decision_note: "", expires_at: null, days: null,
    });
    this.access.push({
      id: this.nextAccessId++, requester_name: "Compliance Review", organization: "Unverified sender",
      email: "compliance.review@freemail.example", resource: "Trust Center private resources", kind: "trust_center",
      scope: ["All documents"], note: "No stated relationship.", status: "pending",
      requested_at: NOW, decided_at: null, decided_by: null, decision_note: "", expires_at: null, days: null,
    });
    this.access.push({
      id: this.nextAccessId++, requester_name: "Lena Fischer", organization: "Orbit Retail",
      email: "lena@orbitretail.example", resource: "Trust Center private resources", kind: "trust_center",
      scope: ["ISO 27001 certificate"], note: "Window closed.", status: "approved",
      requested_at: PAST, decided_at: PAST, decided_by: "Alex Kennedy", decision_note: "Verified.",
      expires_at: PAST, days: -31,
    });
    this.access.push({
      id: this.nextAccessId++, requester_name: "Sam Okafor", organization: "Ridgeline Audit",
      email: "sam@ridgeline.example", resource: "Audit evidence package", kind: "evidence_package",
      scope: ["PCI DSS evidence"], note: "Auditor access.", status: "approved",
      requested_at: PAST, decided_at: PAST, decided_by: "Alex Kennedy", decision_note: "Verified.",
      expires_at: FUTURE, days: 103,
    });
  }

  private user(id: string | null) {
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private person(id: string) {
    return this.people.find(entry => entry.id === id);
  }

  private createSet(userId: string, template: typeof ONBOARDING, source: string) {
    for (const item of template) {
      this.tasks.push({
        id: this.nextTaskId++, user_id: userId, title: item.title, description: "",
        category: item.category, source, status: "open", requires_evidence: item.requires_evidence,
        evidence_document_id: null, due_at: FUTURE, completed_at: null, waived_reason: "", waived_by: null,
      });
    }
  }

  private shapeTask(task: FakeTask) {
    const open = task.status === "open";
    const needs = Boolean(task.requires_evidence) && !task.evidence_document_id;
    return {
      ...task,
      user_name: this.person(task.user_id)?.name ?? "Unknown",
      evidence_document: task.evidence_document_id
        ? { id: task.evidence_document_id, title: task.evidence_document_id, status: "current" }
        : null,
      waived_by_name: task.waived_by,
      is_overdue: open && task.due_at === PAST,
      origin: "sample",
      can: {
        complete: open && !needs
          ? permission(true)
          : permission(false, needs ? "Attach evidence before completing this task" : `Task is already ${task.status}`),
        attach: permission(open && Boolean(task.requires_evidence), open ? "" : `Task is already ${task.status}`),
        waive: permission(open, open ? "" : `Task is already ${task.status}`),
      },
    };
  }

  private shapePerson(person: FakePerson, actorRole: string) {
    const own = this.tasks.filter(task => task.user_id === person.id);
    const openTasks = own.filter(task => task.status === "open");
    const onboardingOpen = openTasks.filter(task => task.source === "onboarding").length;
    const offboardingOpen = openTasks.filter(task => task.source === "offboarding").length;
    const may = actorRole !== "employee";
    const status = person.employment_status;
    return {
      ...person,
      manager_name: person.manager_user_id
        ? this.person(person.manager_user_id)?.name ?? this.user(person.manager_user_id).name
        : null,
      background_check_at: person.background_check_status === "cleared" ? PAST : null,
      origin: "sample",
      task_total: own.length,
      task_open: openTasks.length,
      task_overdue: openTasks.filter(task => task.due_at === PAST).length,
      policy_pending: person.id === "ben-aldridge" ? 1 : 0,
      policy_total: 1,
      attestation_percent: person.id === "ben-aldridge" ? 0 : 100,
      ownership: { controls: person.owns, policies: 0, frameworks: 0, documents: 0 },
      owns_total: person.owns,
      onboarding_open: onboardingOpen,
      offboarding_open: offboardingOpen,
      can: {
        edit: permission(may, may ? "" : "Your role cannot edit personnel"),
        start_onboarding: may && status === "candidate"
          ? permission(true)
          : permission(false, may ? "Only a candidate can start onboarding" : "Your role cannot edit personnel"),
        activate: may && status === "onboarding" && onboardingOpen === 0
          ? permission(true)
          : permission(false, status === "onboarding"
            ? `${onboardingOpen} onboarding task(s) still open`
            : "Only a person in onboarding can be activated"),
        start_offboarding: may && (status === "active" || status === "onboarding")
          ? permission(true) : permission(false, `Already ${status}`),
        cancel_offboarding: may && status === "offboarding" ? permission(true) : permission(false, "Nothing to cancel"),
        complete_offboarding: may && status === "offboarding" && offboardingOpen === 0 && person.owns === 0
          ? permission(true)
          : permission(false, offboardingOpen
            ? `${offboardingOpen} offboarding task(s) still open`
            : person.owns
              ? `Still owns ${person.owns} record(s). Reassign before offboarding.`
              : "Only a person in offboarding can be completed"),
      },
    };
  }

  private shapeAccess(request: FakeAccess, actorRole: string) {
    let effective = request.status;
    if (effective === "approved" && request.days !== null && request.days < 0) effective = "expired";
    const domain = request.email.split("@").pop() ?? "";
    const mayDecide = ["admin", "approver"].includes(actorRole);
    const pending = request.status === "pending";
    return {
      ...request,
      scope_list: request.scope,
      decided_by_name: request.decided_by,
      effective_status: effective,
      days_until_expiry: request.days,
      is_expiring: request.days !== null && request.days >= 0 && request.days <= 7,
      unverified_domain: ["gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "freemail.example"].includes(domain),
      origin: "sample",
      can: {
        approve: mayDecide
          ? permission(pending, pending ? "" : `Request is already ${request.status}`)
          : permission(false, `Role '${actorRole}' cannot decide access requests`),
        deny: mayDecide
          ? permission(pending, pending ? "" : `Request is already ${request.status}`)
          : permission(false, `Role '${actorRole}' cannot decide access requests`),
        revoke: mayDecide
          ? permission(effective === "approved", effective === "approved" ? "" : "Only an active grant can be revoked")
          : permission(false, `Role '${actorRole}' cannot revoke access`),
      },
    };
  }

  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    this.calls.push(`${method} ${url}`);
    const actor = this.user(readActingAs());
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    const personOut = (person: FakePerson) => json({ person: this.shapePerson(person, actor.role) });

    if (/\/people(\?.*)?$/.test(url) && method === "GET") {
      const includeOffboarded = url.includes("offboarded=1");
      return json({
        people: this.people
          .filter(person => includeOffboarded || person.employment_status !== "offboarded")
          .map(person => this.shapePerson(person, actor.role)),
      });
    }
    if (/\/people$/.test(url) && method === "POST") {
      if (actor.role === "employee") return fail("forbidden", `Role '${actor.role}' cannot add personnel`, 403);
      if (!String(body.name ?? "").trim()) return fail("validation_failed", "A person needs a name", 422);
      if (!String(body.email ?? "").includes("@")) {
        return fail("validation_failed", "A person needs a valid email address", 422);
      }
      const id = String(body.name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      const person: FakePerson = {
        id, name: String(body.name), email: String(body.email), role: String(body.role ?? "employee"),
        title: String(body.title ?? ""), active: 0, employment_type: String(body.employment_type ?? "employee"),
        employment_status: "candidate", department: String(body.department ?? ""),
        manager_user_id: body.manager_user_id ?? null, started_at: null, ended_at: null,
        background_check_status: "pending", owns: 0,
      };
      this.people.push(person);
      return json({ person: this.shapePerson(person, actor.role) }, 201);
    }

    if (/\/people\/import$/.test(url) && method === "POST") return handlePeopleImport(this.people, body, actor);

    const workload = url.match(/\/people\/([^/?]+)\/workload/);
    if (workload && method === "GET") {
      const person = this.person(decodeURIComponent(workload[1]!));
      if (!person) return fail("not_found", "No such person", 404);
      return json({
        person: this.shapePerson(person, actor.role),
        tasks: this.tasks.filter(task => task.user_id === person.id).map(task => this.shapeTask(task)),
        // The acknowledge call is served by FakePolicyApi, which assigns ids in
        // FAKE_USERS order when a policy is published. Deriving the id the same
        // way keeps the two fakes consistent for one workspace.
        policy_assignments: [{
          id: FAKE_USERS.findIndex(entry => entry.id === person.id) + 1,
          policy_id: "access-control-policy", title: "Access Control Policy", version: "1",
          due_at: FUTURE, acknowledged_at: person.id === "ben-aldridge" ? null : NOW,
        }],
      });
    }

    // Longest alternatives first and anchored, or "offboard" would match inside
    // "offboard-cancel". The real router compiles anchored patterns, so this
    // hazard belongs to the fake only.
    const lifecycle = url.match(/\/people\/([^/?]+)\/(offboard-cancel|offboard-complete|onboard|activate|offboard)$/);
    if (lifecycle && method === "POST") {
      const person = this.person(decodeURIComponent(lifecycle[1]!));
      if (!person) return fail("not_found", "No such person", 404);
      if (actor.role === "employee") return fail("forbidden", `Role '${actor.role}' cannot edit personnel`, 403);
      const action = lifecycle[2];
      const open = (source: string) =>
        this.tasks.filter(task => task.user_id === person.id && task.source === source && task.status === "open").length;

      if (action === "onboard") {
        if (person.employment_status !== "candidate") {
          return fail("conflict", `Only a candidate can start onboarding. '${person.id}' is ${person.employment_status}.`, 409);
        }
        this.createSet(person.id, ONBOARDING, "onboarding");
        person.employment_status = "onboarding";
        person.started_at = NOW;
        return personOut(person);
      }
      if (action === "activate") {
        if (person.employment_status !== "onboarding") {
          return fail("conflict", "Only a person in onboarding can be activated", 409);
        }
        const remaining = open("onboarding");
        if (remaining) {
          return fail("conflict", `${remaining} onboarding task(s) are still open for '${person.id}'.`, 409);
        }
        person.employment_status = "active";
        person.active = 1;
        return personOut(person);
      }
      if (action === "offboard") {
        if (!["active", "onboarding"].includes(person.employment_status)) {
          return fail("conflict", `'${person.id}' is ${person.employment_status} and cannot start offboarding.`, 409);
        }
        this.createSet(person.id, OFFBOARDING, "offboarding");
        person.employment_status = "offboarding";
        return personOut(person);
      }
      if (action === "offboard-cancel") {
        if (person.employment_status !== "offboarding") {
          return fail("conflict", `'${person.id}' is ${person.employment_status}, so there is no offboarding to cancel.`, 409);
        }
        this.tasks = this.tasks.filter(
          task => !(task.user_id === person.id && task.source === "offboarding" && task.status === "open"),
        );
        person.employment_status = "active";
        person.active = 1;
        return personOut(person);
      }
      if (action === "offboard-complete") {
        if (person.employment_status !== "offboarding") {
          return fail("conflict", "Only a person in offboarding can be completed", 409);
        }
        const remaining = open("offboarding");
        if (remaining) {
          return fail("conflict", `${remaining} offboarding task(s) are still open for '${person.id}'.`, 409);
        }
        if (person.owns) {
          return fail("conflict", `'${person.id}' still owns ${person.owns} record(s). Reassign them before offboarding.`, 409);
        }
        person.employment_status = "offboarded";
        person.active = 0;
        person.ended_at = NOW;
        return personOut(person);
      }
    }

    const patchPerson = url.match(/\/people\/([^/?]+)$/);
    if (patchPerson && method === "PATCH") {
      const person = this.person(decodeURIComponent(patchPerson[1]!));
      if (!person) return fail("not_found", "No such person", 404);
      if (actor.role === "employee") return fail("forbidden", `Role '${actor.role}' cannot edit personnel`, 403);
      if (typeof body.background_check_status === "string") person.background_check_status = body.background_check_status;
      if (typeof body.department === "string") person.department = body.department;
      return personOut(person);
    }
    if (patchPerson && method === "GET") {
      const person = this.person(decodeURIComponent(patchPerson[1]!));
      if (!person) return fail("not_found", "No such person", 404);
      return personOut(person);
    }

    if (/\/tasks(\?.*)?$/.test(url) && method === "GET") {
      const match = url.match(/user_id=([^&]+)/);
      const scoped = match ? this.tasks.filter(task => task.user_id === decodeURIComponent(match[1]!)) : this.tasks;
      return json({ tasks: scoped.map(task => this.shapeTask(task)) });
    }
    if (/\/tasks$/.test(url) && method === "POST") {
      if (actor.role === "employee") return fail("forbidden", `Role '${actor.role}' cannot assign tasks`, 403);
      const person = this.person(String(body.user_id));
      if (!person) return fail("validation_failed", `Unknown assignee '${body.user_id}'`, 422);
      this.tasks.push({
        id: this.nextTaskId++, user_id: person.id, title: String(body.title),
        description: String(body.description ?? ""), category: String(body.category ?? "evidence"),
        source: "manual", status: "open", requires_evidence: body.requires_evidence ? 1 : 0,
        evidence_document_id: null, due_at: FUTURE, completed_at: null, waived_reason: "", waived_by: null,
      });
      return json({ person: this.shapePerson(person, actor.role) }, 201);
    }

    const taskAction = url.match(/\/tasks\/(\d+)\/(attach|complete|waive)/);
    if (taskAction && method === "POST") {
      const task = this.tasks.find(entry => entry.id === Number(taskAction[1]));
      if (!task) return fail("not_found", "No such task", 404);
      const person = this.person(task.user_id)!;
      const action = taskAction[2];
      if (task.status !== "open") return fail("conflict", `Task ${task.id} is already ${task.status}`, 409);

      if (action === "attach") {
        task.evidence_document_id = String(body.document_id);
        return personOut(person);
      }
      if (action === "complete") {
        if (task.requires_evidence && !task.evidence_document_id) {
          return fail("conflict", `'${task.title}' requires evidence. Attach a document before completing it.`, 409);
        }
        task.status = "completed";
        task.completed_at = NOW;
        return personOut(person);
      }
      if (action === "waive") {
        if (!["admin", "approver"].includes(actor.role)) {
          return fail("forbidden", `Role '${actor.role}' cannot waive a security task. An approver or admin must accept the risk.`, 403);
        }
        if (!String(body.reason ?? "").trim()) {
          return fail("validation_failed", "Explain why this task is being waived", 422);
        }
        task.status = "waived";
        task.waived_reason = String(body.reason);
        task.waived_by = actor.name;
        return personOut(person);
      }
    }

    if (/\/access-requests$/.test(url) && method === "GET") {
      return json({ requests: this.access.map(request => this.shapeAccess(request, actor.role)) });
    }
    const accessAction = url.match(/\/access-requests\/(\d+)\/(approve|deny|revoke)/);
    if (accessAction && method === "POST") {
      const request = this.access.find(entry => entry.id === Number(accessAction[1]));
      if (!request) return fail("not_found", "No such request", 404);
      if (!["admin", "approver"].includes(actor.role)) {
        return fail("forbidden", `Role '${actor.role}' cannot decide access requests. An approver or admin must review this.`, 403);
      }
      const action = accessAction[2];
      if (action === "revoke") {
        if (request.status !== "approved" || (request.days ?? 0) < 0) {
          return fail("conflict", `Only an approved grant can be revoked. This one is ${request.status}.`, 409);
        }
        request.status = "revoked";
        request.days = 0;
        return json({ request: this.shapeAccess(request, actor.role) });
      }
      if (request.status !== "pending") {
        return fail("conflict", `Only a pending request can be ${action === "approve" ? "approved" : "denied"}. This one is ${request.status}.`, 409);
      }
      if (action === "deny") {
        if (!String(body.note ?? "").trim()) {
          return fail("validation_failed", "Record why this request was denied", 422);
        }
        request.status = "denied";
        request.decision_note = String(body.note);
      } else {
        request.status = "approved";
        request.days = Math.min(Number(body.days ?? 30), 365);
        request.expires_at = FUTURE;
        request.decision_note = String(body.note ?? "");
      }
      request.decided_at = NOW;
      request.decided_by = actor.name;
      return json({ request: this.shapeAccess(request, actor.role) });
    }

    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
