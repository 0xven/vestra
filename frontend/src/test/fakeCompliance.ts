/**
 * In-memory stand-in for the compliance core API.
 *
 * Mirrors the real response shapes so the Zod schemas validate, and enforces the
 * same refusals the server does, so tests exercise real rules rather than
 * hand-written error fixtures:
 *
 *   - a control cannot be implemented without evidence, a policy, or a passing
 *     registered check, and a declared module alone is never proof
 *   - excluding a control requires an exception note
 *   - removing the last proof demotes an implemented control
 *   - a document cannot become current with nothing to point at
 *   - only allowlisted file types up to 10 MiB attach, never to an archived
 *     document, and a file comes off only while its document is a draft
 *   - a request cannot be submitted with no evidence attached
 *   - an audit cannot complete while requests are open
 *
 * Three frameworks, as a real workspace seeds them: PCI DSS and SOC 2 with
 * controls, and an ISO 27001 placeholder with none. Ids are org-namespaced
 * ("soc2::org-1") exactly as the server's rows are, and `GET /controls`
 * filters on that row id like the server does, so a page that asks for a bare
 * catalog id ("pci-dss-4") gets nothing, as it would in production.
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { decodeUpload, fileResponse } from "./fakeFiles";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";

const NOW = "2026-08-20T10:00:00Z";
const ORG = "org-1";
const PCI = "pci-dss-4";
const SOC2 = "soc2";
/** The server's row id for a catalog framework. */
export const frameworkRowId = (key: string) => `${key}::${ORG}`;

interface FakeCheck {
  module: string; registered: boolean; state: string;
  checked_at: string | null; summary: string | null; demo: boolean;
}

interface FakeMonitor { id: string; title: string; status: "passing" | "failing" | "no_data"; sample_based: boolean }

interface FakeControl {
  id: string; framework: string; code: string; title: string; requirement_id: string | null;
  owner_user_id: string | null; implementation_status: string; automation: string;
  check_module: string | null; exception_note: string; notes: string;
  documents: string[]; policies: string[];
  /** Per-module results, the way the server reports `checks`. */
  checks: FakeCheck[];
  monitors: FakeMonitor[];
}

/** A registered module with no result yet, and a module the catalog only declares. */
const awaiting = (module: string): FakeCheck =>
  ({ module, registered: true, state: "not_monitored", checked_at: null, summary: null, demo: false });
const declared = (module: string): FakeCheck =>
  ({ module, registered: false, state: "not_monitored", checked_at: null, summary: null, demo: false });

interface FakeDocument {
  id: string; title: string; category: string; description: string; owner_user_id: string | null;
  status: string; content: string; source_name: string; effective_at: string | null;
  expires_at: string | null; days: number | null; files: FakeFile[];
}

interface FakeFile {
  id: number; filename: string; content_type: string; size_bytes: number; sha256: string;
  uploaded_by_user_id: string; uploaded_at: string; bytes: Uint8Array<ArrayBuffer>;
}


interface FakeRequest {
  id: number; code: string; title: string; description: string; control_id: string | null;
  status: string; documents: string[]; decision_note: string; decided_by: string | null;
}

const permission = (allowed: boolean, reason = "") => ({ allowed, reason });

export class FakeComplianceApi {
  private controls: FakeControl[] = [];
  private documents: FakeDocument[] = [];
  private requests: FakeRequest[] = [];
  private frameworkStatus: Record<string, string> = { [PCI]: "in_scope", [SOC2]: "in_scope", "iso-27001": "not_started" };
  private frameworkScope: Record<string, string> = { [PCI]: "", [SOC2]: "", "iso-27001": "" };
  private auditStatus = "fieldwork";
  private notes = new Map<number, { id: number; author_name: string; body: string; created_at: string }[]>();
  private nextRequestId = 1;
  private nextFileId = 1;
  readonly calls: string[] = [];

  constructor() {
    const seed: Array<[string, string, string | null, string, string[]]> = [
      ["1.2.1", "Network security control configuration standards", null, "implemented", ["network-diagram"]],
      ["3.2.1", "Account data storage is minimized", null, "not_started", []],
      ["8.4.2", "Multi-factor authentication for all access", "entra_mfa_coverage", "not_started", []],
      ["8.3.6", "Minimum password complexity when a password is the only factor", "entra_password_policy", "not_started", []],
      ["9.1.1", "Security policies and procedures for Requirement 9", null, "not_started", []],
    ];
    for (const [code, title, module, status, documents] of seed) {
      this.controls.push({
        id: `${PCI}-${code}`, framework: PCI, code, title, requirement_id: `${PCI}-req_${code.split(".")[0]}`,
        owner_user_id: status === "implemented" ? "security" : null, implementation_status: status,
        automation: module ? "automatable" : "manual", check_module: module,
        exception_note: "", notes: "", documents: [...documents], policies: [],
        // Only entra_mfa_coverage is registered in this fixture set, and it has never run.
        checks: module ? [module === "entra_mfa_coverage" ? awaiting(module) : declared(module)] : [],
        monitors: [],
      });
    }

    // SOC 2, one or more criteria per Trust Services Category. CC6.1 carries two
    // checks (a registered one with a real passing result, and a declared module
    // nothing runs yet) and a monitor over sample records; CC6.6 carries a
    // result from a demo run, which proves nothing.
    const soc2Seed: Array<{
      code: string; title: string; status: string; owner?: string; checks?: FakeCheck[]; monitors?: FakeMonitor[];
    }> = [
      { code: "CC1.1", title: "The organization demonstrates a commitment to integrity and ethical values", status: "not_started",
        monitors: [{ id: "policies-in-review-window", title: "Published policies are inside their review window", status: "passing", sample_based: false }] },
      { code: "CC6.1", title: "Logical access security software, infrastructure, and architectures protect information assets", status: "implemented", owner: "security",
        checks: [
          { module: "entra_mfa_coverage", registered: true, state: "pass", checked_at: "2026-08-19T08:00:00Z",
            summary: "All 48 active member accounts have a registered MFA method.", demo: false },
          declared("github_org_two_factor"),
        ],
        monitors: [{ id: "active-people-have-a-role", title: "Every active person has a recorded role", status: "passing", sample_based: true }] },
      { code: "CC6.6", title: "Logical access security measures protect against threats from sources outside the system boundary", status: "not_started",
        checks: [
          { module: "entra_conditional_access", registered: true, state: "pass", checked_at: "2026-08-19T08:00:00Z",
            summary: "Conditional Access requires MFA for every external sign-in.", demo: true },
        ] },
      { code: "CC7.2", title: "The entity monitors system components for anomalies that indicate malicious acts", status: "not_started" },
      { code: "A1.2", title: "Environmental protections, software, and recovery infrastructure are authorized and maintained", status: "not_started" },
      { code: "C1.1", title: "Confidential information is identified and maintained to meet the entity's objectives", status: "not_started" },
      { code: "PI1.1", title: "Quality information about processing objectives is obtained and used", status: "not_started" },
      { code: "P1.1", title: "Privacy notice is provided to data subjects", status: "not_started" },
    ];
    for (const item of soc2Seed) {
      const family = item.code.replace(/\..*$/, "");
      this.controls.push({
        id: `${SOC2}-${item.code}`, framework: SOC2, code: item.code, title: item.title,
        requirement_id: `${SOC2}-${family}`, owner_user_id: item.owner ?? null,
        implementation_status: item.status, automation: item.checks ? "automatable" : "manual",
        check_module: item.checks?.[0]?.module ?? null, exception_note: "", notes: "",
        documents: [], policies: [], checks: item.checks ?? [], monitors: item.monitors ?? [],
      });
    }
    this.documents.push(
      { id: "network-diagram", title: "Production network diagram", category: "Architecture", description: "",
        owner_user_id: "engineering", status: "current", content: "Segmentation detail", source_name: "net.png",
        effective_at: NOW, expires_at: "2027-08-20T10:00:00Z", days: 365, files: [] },
      { id: "training-export", title: "Security awareness training completion", category: "Training", description: "",
        owner_user_id: "people", status: "current", content: "2025 completions", source_name: "training.csv",
        effective_at: "2025-01-15T09:00:00Z", expires_at: "2026-01-15T09:00:00Z", days: -217, files: [] },
      { id: "scratch-note", title: "Scratch note", category: "Evidence", description: "",
        owner_user_id: "venkatesh", status: "draft", content: "", source_name: "", effective_at: null,
        expires_at: null, days: null, files: [] },
    );
    this.requests.push(
      { id: this.nextRequestId++, code: "IR-001", title: "Evidence of segmentation", description: "",
        control_id: `${PCI}-1.2.1`, status: "accepted", documents: ["network-diagram"], decision_note: "", decided_by: "Alex Kennedy" },
      { id: this.nextRequestId++, code: "IR-002", title: "Training completion for the period", description: "",
        control_id: null, status: "submitted", documents: ["training-export"], decision_note: "", decided_by: null },
      { id: this.nextRequestId++, code: "IR-003", title: "Key management procedure", description: "",
        control_id: null, status: "open", documents: [], decision_note: "", decided_by: null },
    );
  }

  private user(id: string | null) {
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private document(id: string) {
    return this.documents.find(item => item.id === id);
  }

  private controlLinks(id: string) {
    return this.controls.filter(control => control.documents.includes(id)).length;
  }

  private requestLinks(id: string) {
    return this.requests.filter(request => request.documents.includes(id)).length;
  }

  /**
   * The control's single monitoring state from its checks, as the server folds
   * them: only registered modules count, a demo result is not a result, and the
   * worst state wins (fail, check_failed, stale, awaiting a result, then pass).
   */
  private monitoringState(control: FakeControl): string {
    if (control.checks.length === 0) return "manual";
    const live = control.checks.filter(check => check.registered);
    if (live.length === 0) return "declared_only";
    const states = live.map(check => (check.demo ? "not_monitored" : check.state));
    if (states.includes("fail")) return "failing";
    if (states.includes("check_failed")) return "check_failed";
    if (states.includes("stale")) return "stale";
    if (states.includes("not_monitored")) return "awaiting_first_run";
    return "passing";
  }

  /** The server's single definition of proof. A declared module is not proof. */
  private proven(control: FakeControl): boolean {
    return control.documents.length > 0
      || control.policies.length > 0
      || this.monitoringState(control) === "passing";
  }

  private readiness(control: FakeControl): string {
    if (control.implementation_status === "not_applicable") return "excluded";
    if (control.implementation_status === "not_started") return "gap";
    if (control.implementation_status === "implemented") return this.proven(control) ? "ready" : "unproven";
    return "partial";
  }

  private shapeControl(control: FakeControl, actorRole: string) {
    const proven = this.proven(control);
    const mayEdit = !["employee", "auditor"].includes(actorRole);
    const { framework, ...record } = control;
    return {
      ...record,
      framework_id: frameworkRowId(framework),
      check_modules: control.checks.map(check => check.module),
      description: "",
      requirement_code: control.requirement_id ? control.requirement_id.split("-").pop()! : null,
      requirement_title: control.requirement_id ? this.requirementTitle(control) : null,
      owner_name: control.owner_user_id ? this.user(control.owner_user_id).name : null,
      origin: "sample",
      monitoring_state: this.monitoringState(control),
      readiness: this.readiness(control),
      evidence_count: control.documents.length,
      policy_count: control.policies.length,
      documents: control.documents.map(id => {
        const document = this.document(id)!;
        return { id: document.id, title: document.title, status: document.status, expires_at: document.expires_at };
      }),
      policies: control.policies.map(id => ({ id, title: id, status: "published" })),
      can: {
        edit: permission(mayEdit, mayEdit ? "" : "Your role cannot edit controls"),
        assign_owner: permission(mayEdit, mayEdit ? "" : "Your role cannot assign owners"),
        link_evidence: permission(mayEdit, mayEdit ? "" : "Your role cannot link evidence"),
        mark_implemented: mayEdit
          ? permission(proven, proven ? "" : "Link evidence, a policy, or a passing registered check before marking this implemented")
          : permission(false, "Your role cannot change control status"),
        mark_not_applicable: mayEdit
          ? permission(Boolean(control.exception_note.trim()), control.exception_note.trim() ? "" : "Record an exception note before excluding this control")
          : permission(false, "Your role cannot change control status"),
      },
    };
  }

  /** Unlinking the last proof demotes an implemented control, as the server does. */
  private demoteIfUnproven(control: FakeControl) {
    if (control.implementation_status === "implemented" && !this.proven(control)) {
      control.implementation_status = "in_progress";
    }
  }

  private shapeFile(document: FakeDocument, file: FakeFile) {
    const { bytes: _bytes, ...record } = file;
    return { ...record, document_id: document.id, uploaded_by_name: this.user(file.uploaded_by_user_id).name };
  }

  private shapeDocument(document: FakeDocument, actorRole = "admin") {
    const controls = this.controls.filter(control => control.documents.includes(document.id));
    const requests = this.requestLinks(document.id);
    const mayWrite = !["employee", "auditor"].includes(actorRole);
    let effective = document.status;
    if (effective === "current" && document.days !== null && document.days < 0) effective = "expired";
    return {
      ...document,
      files: document.files.map(file => this.shapeFile(document, file)),
      file_count: document.files.length,
      owner_name: document.owner_user_id ? this.user(document.owner_user_id).name : null,
      review_cadence_months: 12,
      external_url: "",
      effective_status: effective,
      days_until_expiry: document.days,
      is_expiring: document.days !== null && document.days >= 0 && document.days <= 30,
      has_file: Boolean(document.source_name),
      control_count: controls.length,
      request_count: requests,
      controls: controls.map(control => ({ id: control.id, code: control.code, title: control.title })),
      origin: "sample",
      created_at: NOW,
      updated_at: NOW,
      can: {
        edit: permission(document.status !== "archived"),
        activate: permission(document.status === "draft", document.status === "draft" ? "" : "Only a draft can be made current"),
        renew: permission(effective === "current" || effective === "expired",
          effective === "current" || effective === "expired" ? "" : "Only a current or expired document can be renewed"),
        archive: permission(document.status !== "archived", document.status !== "archived" ? "" : "Already archived"),
        restore: permission(document.status === "archived", document.status === "archived" ? "" : "Document is not archived"),
        delete: document.status === "draft" && controls.length === 0 && requests === 0
          ? permission(true)
          : permission(false, "Only an unlinked draft can be deleted. Archive instead to keep the audit trail."),
        attach_file: !mayWrite ? permission(false, "Your role cannot attach files")
          : document.status === "archived" ? permission(false, "Restore the document before attaching files")
          : permission(true),
        delete_file: !mayWrite ? permission(false, "Your role cannot remove files")
          : document.status === "draft" ? permission(true)
          : permission(false, "A file is evidence once its document has been made current"),
      },
    };
  }

  private shapeRequest(request: FakeRequest) {
    const canChange = request.status === "open" || request.status === "rejected";
    return {
      ...request,
      audit_id: "pci-audit",
      owner_user_id: "venkatesh",
      owner_name: "Venkatesh C",
      due_at: null,
      submitted_at: request.status === "open" ? null : NOW,
      decided_at: request.decided_by ? NOW : null,
      decided_by_name: request.decided_by,
      document_count: request.documents.length,
      documents: request.documents.map(id => {
        const document = this.document(id)!;
        return { id: document.id, title: document.title, status: document.status, expires_at: document.expires_at };
      }),
      can: {
        attach: permission(canChange, canChange ? "" : `Request is ${request.status}`),
        submit: canChange && request.documents.length > 0
          ? permission(true)
          : permission(false, canChange ? "Attach at least one document before submitting" : `Request is already ${request.status}`),
        decide: permission(request.status === "submitted", request.status === "submitted" ? "" : "Only a submitted request can be decided"),
      },
    };
  }

  private shapeAudit(actorRole: string) {
    const requests = this.requests.map(request => this.shapeRequest(request));
    const open = requests.filter(request => request.status === "open" || request.status === "rejected");
    const accepted = requests.filter(request => request.status === "accepted");
    const flow: Record<string, string | null> = { planned: "fieldwork", fieldwork: "remediation", remediation: "complete", complete: null };
    const next = flow[this.auditStatus] ?? null;
    const mayEdit = !["employee", "auditor"].includes(actorRole);
    return {
      id: "pci-audit", framework_id: frameworkRowId(PCI), framework_name: "PCI DSS 4.0",
      name: "PCI DSS 4.0 annual assessment", auditor_org: "Ridgeline Audit",
      auditor_contact: "sam@ridgeline.example", status: this.auditStatus, next_status: next,
      period_start: "2026-04-01T00:00:00Z", period_end: "2026-09-30T00:00:00Z",
      lead_user_id: "venkatesh", lead_name: "Venkatesh C", closed_at: null, origin: "sample",
      requests,
      request_total: requests.length,
      request_open: open.length,
      request_submitted: requests.filter(request => request.status === "submitted").length,
      request_accepted: accepted.length,
      request_rejected: requests.filter(request => request.status === "rejected").length,
      completion_percent: requests.length ? Math.round((accepted.length / requests.length) * 100) : 0,
      can: {
        advance: !mayEdit ? permission(false, "Your role cannot change audit state")
          : next === null ? permission(false, "Audit is complete")
          : next === "complete" && open.length ? permission(false, `${open.length} request(s) are still open or rejected`)
          : permission(true),
        add_request: permission(mayEdit && this.auditStatus !== "complete", this.auditStatus !== "complete" ? "" : "Audit is complete"),
        edit: permission(mayEdit && this.auditStatus !== "complete"),
      },
    };
  }

  private requirementTitle(control: FakeControl) {
    return control.framework === SOC2
      ? `Criteria family ${control.code.replace(/\..*$/, "")}`
      : `Requirement family ${control.code.split(".")[0]}`;
  }

  private buildFramework(
    key: string, name: string, version: string, description: string, actorRole: string,
  ) {
    const own = this.controls.filter(control => control.framework === key);
    const shaped = own.map(control => this.shapeControl(control, actorRole));
    const applicable = shaped.filter(control => control.readiness !== "excluded");
    const ready = applicable.filter(control => control.readiness === "ready");
    return {
      id: frameworkRowId(key), name, version, description,
      status: this.frameworkStatus[key] ?? "not_started", scope_note: this.frameworkScope[key] ?? "",
      owner_user_id: own.length ? "venkatesh" : null, owner_name: own.length ? "Venkatesh C" : null,
      control_total: shaped.length, control_applicable: applicable.length,
      control_ready: ready.length, control_excluded: shaped.length - applicable.length,
      readiness_percent: applicable.length ? Math.round((ready.length / applicable.length) * 100) : 0,
      monitored_controls: 0,
      failing_controls: 0,
      unowned_controls: shaped.filter(control => !control.owner_user_id).length,
      requirements: Array.from(new Set(own.map(control => control.requirement_id)))
        .filter((id): id is string => Boolean(id))
        .map((id, index) => ({
          id, code: id.split("-").pop()!,
          title: key === SOC2 ? `Criteria family ${id.split("-").pop()}` : `Requirement family ${index + 1}`,
          position: index,
        })),
    };
  }

  private shapeFramework(actorRole: string) {
    return [
      this.buildFramework(PCI, "PCI DSS", "4.0", "Payment card industry data security standard.", actorRole),
      this.buildFramework(SOC2, "SOC 2", "Type II", "AICPA Trust Services Criteria for the categories in scope.", actorRole),
      // A placeholder the workspace lists but has no controls for, as a real one seeds ISO 27001.
      this.buildFramework("iso-27001", "ISO 27001", "2022", "Annex A controls. Controls are not mapped in this workspace yet.", actorRole),
    ];
  }

  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    this.calls.push(`${method} ${url}`);
    const actor = this.user(readActingAs());
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    const observation = url.match(/\/observations\/(\d+)\/notes$/);
    if (observation) {
      const id = Number(observation[1]);
      const notes = this.notes.get(id) ?? [];
      if (method === "GET") return json({ notes });
      if (method === "POST") {
        if (!["owner", "approver", "admin"].includes(actor.role)) return fail("forbidden", "Read-only access", 403);
        const text = String(body.body ?? "").trim();
        if (!text || text.length > 1000) return fail("validation_failed", "Enter a note of 1 to 1000 characters", 422);
        const note = { id: notes.length + 1, author_name: actor.name, body: text, created_at: new Date().toISOString() };
        this.notes.set(id, [note, ...notes]);
        return json({ note }, 201);
      }
    }
    const audit = () => json({ audit: this.shapeAudit(actor.role) });
    const control = (item: FakeControl) => json({ control: this.shapeControl(item, actor.role) });

    if (/\/api\/v1\/frameworks$/.test(url) && method === "GET") return json({ frameworks: this.shapeFramework(actor.role) });
    if (/\/frameworks\/[^/]+$/.test(url) && method === "PATCH") {
      const rowId = decodeURIComponent(url.split("/").pop()!);
      const patched = this.shapeFramework(actor.role).find(item => item.id === rowId);
      if (!patched) return fail("not_found", `No such framework ${rowId}`, 404);
      const key = rowId.split("::")[0]!;
      if (typeof body.status === "string") this.frameworkStatus[key] = body.status;
      if (typeof body.scope_note === "string") this.frameworkScope[key] = body.scope_note;
      return json({ framework: this.shapeFramework(actor.role).find(item => item.id === rowId) });
    }

    if (/\/api\/v1\/controls(\?.*)?$/.test(url) && method === "GET") {
      // Like the server, filter on the exact `framework_id` it was given.
      const wanted = new URLSearchParams(url.split("?")[1] ?? "").get("framework_id");
      return json({
        controls: this.controls
          .filter(item => !wanted || frameworkRowId(item.framework) === wanted)
          .map(item => this.shapeControl(item, actor.role)),
      });
    }

    const controlMatch = url.match(/\/api\/v1\/controls\/([^/?]+)(?:\/(documents|policies)(?:\/([^/?]+))?)?$/);
    if (controlMatch) {
      const item = this.controls.find(entry => entry.id === decodeURIComponent(controlMatch[1]!));
      if (!item) return fail("not_found", "No such control", 404);
      if (actor.role === "employee") return fail("forbidden", `Role '${actor.role}' cannot edit controls`, 403);

      if (!controlMatch[2] && method === "PATCH") {
        if (typeof body.exception_note === "string") item.exception_note = body.exception_note;
        if (typeof body.notes === "string") item.notes = body.notes;
        if ("owner_user_id" in body) item.owner_user_id = body.owner_user_id ?? null;
        if (typeof body.implementation_status === "string") {
          const target = body.implementation_status;
          if (target === "implemented" && !this.proven(item)) {
            return fail(
              "conflict",
              `Link evidence, a policy, or a passing registered check before marking this implemented. Control '${item.id}' has nothing behind it yet.`,
              409,
            );
          }
          if (target === "not_applicable" && !item.exception_note.trim()) {
            return fail("conflict", `Record an exception note before excluding '${item.id}' from scope.`, 409);
          }
          item.implementation_status = target;
        }
        return control(item);
      }
      if (controlMatch[2] === "documents" && method === "POST") {
        if (!item.documents.includes(body.document_id)) item.documents.push(body.document_id);
        return json({ control: this.shapeControl(item, actor.role) }, 201);
      }
      if (controlMatch[2] === "documents" && method === "DELETE") {
        const documentId = decodeURIComponent(controlMatch[3] ?? "");
        item.documents = item.documents.filter(id => id !== documentId);
        this.demoteIfUnproven(item);
        return control(item);
      }
      if (controlMatch[2] === "policies" && method === "POST") {
        if (!item.policies.includes(body.policy_id)) item.policies.push(body.policy_id);
        return json({ control: this.shapeControl(item, actor.role) }, 201);
      }
      if (controlMatch[2] === "policies" && method === "DELETE") {
        const policyId = decodeURIComponent(controlMatch[3] ?? "");
        if (!item.policies.includes(policyId)) {
          return fail("not_found", `Policy '${policyId}' is not mapped to '${item.id}'`, 404);
        }
        item.policies = item.policies.filter(id => id !== policyId);
        this.demoteIfUnproven(item);
        return control(item);
      }
      if (method === "GET") return control(item);
    }

    if (/\/api\/v1\/documents(\?.*)?$/.test(url) && method === "GET") {
      const includeArchived = url.includes("archived=1");
      return json({
        documents: this.documents
          .filter(document => includeArchived || document.status !== "archived")
          .map(document => this.shapeDocument(document, actor.role)),
      });
    }
    if (/\/api\/v1\/documents$/.test(url) && method === "POST") {
      if (!String(body.title ?? "").trim()) return fail("validation_failed", "A document needs a title", 422);
      const id = String(body.title).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      const document: FakeDocument = {
        id, title: String(body.title), category: String(body.category ?? "Evidence"),
        description: String(body.description ?? ""), owner_user_id: actor.id, status: "draft",
        content: String(body.content ?? ""), source_name: String(body.source_name ?? ""),
        effective_at: null, expires_at: null, days: null, files: [],
      };
      this.documents.push(document);
      return json({ document: this.shapeDocument(document, actor.role) }, 201);
    }

    const fileMatch = url.match(/\/api\/v1\/documents\/([^/?]+)\/files(?:\/(\d+))?$/);
    if (fileMatch) {
      const document = this.document(decodeURIComponent(fileMatch[1]!));
      if (!document) return fail("not_found", "No such document", 404);
      const mayRead = actor.role !== "employee";
      const mayWrite = !["employee", "auditor"].includes(actor.role);
      if (!fileMatch[2] && method === "POST") {
        if (!mayWrite) return fail("forbidden", `Role '${actor.role}' lacks permission 'documents:write'`, 403);
        if (document.status === "archived") {
          return fail("conflict", `Document '${document.id}' is archived. Restore it before attaching files.`, 409);
        }
        const upload = await decodeUpload(body);
        if (upload instanceof Response) return upload;
        if (document.files.some(file => file.sha256 === upload.sha256)) {
          return fail("conflict", "This file is already attached to the document", 409);
        }
        const file: FakeFile = { id: this.nextFileId++, ...upload, uploaded_by_user_id: actor.id, uploaded_at: NOW };
        document.files.push(file);
        return json({ file: this.shapeFile(document, file), document: this.shapeDocument(document, actor.role) }, 201);
      }
      const file = document.files.find(item => item.id === Number(fileMatch[2]));
      if (!file) return fail("not_found", "No such file", 404);
      if (method === "GET") {
        if (!mayRead) return fail("forbidden", `Role '${actor.role}' lacks permission 'documents:read'`, 403);
        return fileResponse(file.bytes, file.content_type, file.filename);
      }
      if (method === "DELETE") {
        if (!mayWrite) return fail("forbidden", `Role '${actor.role}' lacks permission 'documents:write'`, 403);
        if (document.status !== "draft") {
          return fail("conflict", "A file is evidence once its document has been made current. Only a draft's files can be removed.", 409);
        }
        document.files = document.files.filter(item => item.id !== file.id);
        return json({ deleted: file.id, document: this.shapeDocument(document, actor.role) });
      }
    }

    const documentMatch = url.match(/\/api\/v1\/documents\/([^/?]+)(?:\/(activate|renew|archive|restore))?$/);
    if (documentMatch) {
      const document = this.document(decodeURIComponent(documentMatch[1]!));
      if (!document) return fail("not_found", "No such document", 404);
      const action = documentMatch[2];
      if (action === "activate" && method === "POST") {
        if (document.status !== "draft") return fail("conflict", "Only a draft can be made current", 409);
        if (!document.content.trim() && !document.source_name.trim() && document.files.length === 0) {
          return fail("validation_failed", "Add content, a source file name, or a link, or attach a file, before making this document current.", 422);
        }
        document.status = "current";
        document.effective_at = NOW;
        document.expires_at = "2027-08-20T10:00:00Z";
        document.days = 365;
        return json({ document: this.shapeDocument(document, actor.role) });
      }
      if (action === "renew" && method === "POST") {
        document.status = "current";
        document.days = 365;
        document.expires_at = "2027-08-20T10:00:00Z";
        if (typeof body.content === "string") document.content = body.content;
        return json({ document: this.shapeDocument(document, actor.role) });
      }
      if (action === "archive" && method === "POST") {
        document.status = "archived";
        return json({ document: this.shapeDocument(document, actor.role) });
      }
      if (action === "restore" && method === "POST") {
        if (document.status !== "archived") return fail("conflict", "Document is not archived", 409);
        document.status = "draft";
        return json({ document: this.shapeDocument(document, actor.role) });
      }
      if (!action && method === "DELETE") {
        if (document.status !== "draft" || this.controlLinks(document.id) || this.requestLinks(document.id)) {
          return fail("conflict", `Only an unlinked draft can be deleted. Archive '${document.id}' instead.`, 409);
        }
        this.documents = this.documents.filter(item => item.id !== document.id);
        return json({ deleted: document.id });
      }
      if (!action && method === "PATCH") {
        if (typeof body.content === "string") document.content = body.content;
        return json({ document: this.shapeDocument(document, actor.role) });
      }
      if (!action && method === "GET") return json({ document: this.shapeDocument(document, actor.role) });
    }

    if (/\/api\/v1\/audits$/.test(url) && method === "GET") return json({ audits: [this.shapeAudit(actor.role)] });
    if (/\/audits\/[^/]+\/advance$/.test(url) && method === "POST") {
      const flow: Record<string, string> = { planned: "fieldwork", fieldwork: "remediation", remediation: "complete" };
      const next = flow[this.auditStatus];
      if (!next) return fail("conflict", "Audit is already complete", 409);
      const open = this.requests.filter(request => request.status === "open" || request.status === "rejected").length;
      if (next === "complete" && open) {
        return fail("conflict", `${open} request(s) are still open or rejected. Resolve them before completing the audit.`, 409);
      }
      this.auditStatus = next;
      return audit();
    }
    if (/\/audits\/[^/]+\/requests$/.test(url) && method === "POST") {
      if (!String(body.title ?? "").trim()) return fail("validation_failed", "A request needs a title", 422);
      this.requests.push({
        id: this.nextRequestId++, code: `IR-00${this.requests.length + 1}`, title: String(body.title),
        description: String(body.description ?? ""), control_id: body.control_id ?? null,
        status: "open", documents: [], decision_note: "", decided_by: null,
      });
      return json({ audit: this.shapeAudit(actor.role) }, 201);
    }

    if (/\/audits\/pci-audit(?:\?|$)/.test(url) && method === "GET") return audit();
    if (/\/audits\/pci-audit$/.test(url) && method === "PATCH" && body.reviewer_email) {
      return fail("validation_failed", "The design preview has no external reviewer account.", 422);
    }
    const requestMatch = url.match(/\/information-requests\/(\d+)\/(attach|submit|decide)/);
    if (requestMatch && method === "POST") {
      const request = this.requests.find(item => item.id === Number(requestMatch[1]));
      if (!request) return fail("not_found", "No such request", 404);
      const action = requestMatch[2];
      if (action === "attach") {
        if (request.status !== "open" && request.status !== "rejected") {
          return fail("conflict", `Request ${request.code} is ${request.status}, so evidence cannot be changed.`, 409);
        }
        if (body.exclude === true) request.documents = request.documents.filter(id => id !== body.document_id);
        else if (!request.documents.includes(body.document_id)) request.documents.push(body.document_id);
        return json({ audit: this.shapeAudit(actor.role) }, 201);
      }
      if (action === "submit") {
        if (request.documents.length === 0) {
          return fail("conflict", `Attach at least one document before submitting ${request.code}.`, 409);
        }
        request.status = "submitted";
        return audit();
      }
      if (action === "decide") {
        if (!["admin", "approver"].includes(actor.role)) {
          return fail("forbidden", `Role '${actor.role}' cannot decide audit requests. An approver or admin acts for the auditor.`, 403);
        }
        if (request.status !== "submitted") {
          return fail("conflict", `Only a submitted request can be decided. ${request.code} is ${request.status}.`, 409);
        }
        if (!body.accept && !String(body.note ?? "").trim()) {
          return fail("validation_failed", "Explain why the evidence was rejected so the owner can fix it.", 422);
        }
        request.status = body.not_required ? "not_required" : body.accept ? "accepted" : "rejected";
        request.decision_note = String(body.note ?? "");
        request.decided_by = actor.name;
        return audit();
      }
    }

    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
