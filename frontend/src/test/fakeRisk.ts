/**
 * In-memory stand-in for the risk operations API.
 *
 * Enforces the rules the tests care about:
 *
 *   - the SLA window comes from severity, never from a stored field
 *   - resolving needs the remediation described; verifying is a separate act
 *   - deferring or dismissing needs an approver and a reason
 *   - a high criticality vendor cannot go live without a completed assessment
 *   - an assessment cannot complete without a current assurance document: a
 *     linked one, or the vendor's own current SOC 2 or ISO 27001 report
 *   - termination is blocked while findings are open
 *   - a vendor document's validity, superseded flag, and the vendor's
 *     assurance status are derived on read, 60 days warning, as the server does
 *   - a SOC 2 or ISO 27001 report needs its valid-until date, only that date
 *     can change afterwards, and a terminated vendor refuses every change
 *   - a risk owner cannot approve their own risk, and accepting a high residual
 *     score needs a written acceptance
 */

import { VENDOR_ASSURANCE_KINDS, VENDOR_FILE_KINDS, VENDOR_FILE_WARNING_DAYS } from "../lib/appApi";
import type { VendorFileKind } from "../lib/appApi";
import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { decodeUpload, fileResponse } from "./fakeFiles";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";

const NOW = "2026-08-21T10:00:00Z";
const TODAY = Date.UTC(2026, 7, 21);
const SLA_DAYS: Record<string, number> = { critical: 7, high: 30, medium: 90, low: 180 };
const ACCEPTANCE_THRESHOLD = 12;

interface FakeVendorFile {
  id: number; kind: VendorFileKind; title: string; filename: string; content_type: string; size_bytes: number;
  sha256: string; valid_until: string | null; uploaded_by_user_id: string; uploaded_at: string;
  bytes: Uint8Array<ArrayBuffer>;
}

/** Whole days from the fake's fixed today to a `YYYY-MM-DD` date. */
function daysUntil(isoDate: string): number {
  const [year, month, day] = isoDate.split("-").map(Number);
  return Math.round((Date.UTC(year!, month! - 1, day!) - TODAY) / 86_400_000);
}

function validDate(value: unknown): string | null | "invalid" {
  if (value === null || value === undefined || (typeof value === "string" && !value.trim())) return null;
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value.trim())) return "invalid";
  const text = value.trim();
  const [year, month, day] = text.split("-").map(Number);
  const parsed = new Date(Date.UTC(year!, month! - 1, day!));
  if (parsed.getUTCMonth() !== month! - 1 || year! < 2000 || year! > 2099) return "invalid";
  return text;
}

const NEEDS_ASSURANCE = "Attach a current SOC 2 or ISO 27001 report, or link a current assurance document, "
  + "before completing the assessment";

const sampleBytes = (text: string) => new TextEncoder().encode(`%PDF-1.7\n% ${text}\n`) as Uint8Array<ArrayBuffer>;

interface FakeFinding {
  id: number; identifier: string; title: string; component: string; asset: string; source: string;
  severity: string; status: string; owner_user_id: string | null; remediation: string;
  decision_reason: string; decided_by: string | null; age_days: number;
  resolved_at: string | null; verified_at: string | null;
}

interface FakeVendor {
  id: string; name: string; category: string; criticality: string; status: string;
  assessment_status: string; documents: Array<{ id: string; title: string; expired: boolean }>;
  findings: Array<{ id: number; title: string; severity: string; status: string; reason: string; decided_by: string | null }>;
  is_subprocessor: number;
  files: FakeVendorFile[];
}

interface FakeRisk {
  id: string; code: string; scenario: string; description: string; category: string;
  owner_user_id: string | null; il: number | null; ii: number | null; rl: number | null; ri: number | null;
  treatment: string | null; plan: string; status: string; approved_by: string | null;
  acceptance_note: string; controls: Array<{ id: string; code: string; title: string }>;
}

const permission = (allowed: boolean, reason = "") => ({ allowed, reason });

export class FakeRiskApi {
  private findings: FakeFinding[] = [];
  private vendors: FakeVendor[] = [];
  private risks: FakeRisk[] = [];
  private nextFinding = 1;
  private nextVendorFinding = 1;
  private nextVendorFile = 1;
  readonly calls: string[] = [];

  private sampleFile(kind: VendorFileKind, title: string, validUntil: string | null): FakeVendorFile {
    const bytes = sampleBytes(title);
    return {
      id: this.nextVendorFile++, kind, title, filename: `${title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}.pdf`,
      content_type: "application/pdf", size_bytes: bytes.length, sha256: String(this.nextVendorFile).padStart(64, "0"),
      valid_until: validUntil, uploaded_by_user_id: "venkatesh", uploaded_at: NOW, bytes,
    };
  }

  constructor() {
    const seed: Array<[string, string, string, string, number, string]> = [
      ["KLR-2026-0051", "Publicly reachable management port", "critical", "open", 9, ""],
      ["CVE-2026-21841", "Remote code execution in image library", "critical", "in_progress", 2,
        "Upgrade to libwebp 1.4.1 and redeploy."],
      ["KLR-2026-0047", "Endpoint agent out of date", "high", "resolved", 34, "Push the current agent build."],
      ["CVE-2026-15522", "Privilege escalation in container runtime", "high", "in_progress", 25,
        "Roll the node pool onto the patched runtime."],
      ["KLR-2026-0043", "Cross site scripting in admin console", "medium", "open", 49, ""],
    ];
    for (const [identifier, title, severity, status, age, remediation] of seed) {
      this.findings.push({
        id: this.nextFinding++, identifier, title, component: "component", asset: "asset",
        source: "Static analysis", severity, status, owner_user_id: "engineering", remediation,
        decision_reason: "", decided_by: null, age_days: age,
        resolved_at: status === "resolved" ? NOW : null, verified_at: null,
      });
    }

    this.vendors.push({
      id: "amazon-web-services", name: "Amazon Web Services", category: "Cloud provider",
      criticality: "critical", status: "active", assessment_status: "complete",
      documents: [{ id: "pentest", title: "External penetration test report 2026", expired: false }],
      findings: [], is_subprocessor: 1,
      files: [
        this.sampleFile("soc2_type2", "AWS SOC 2 Type II 2026", "2027-03-31"),
        this.sampleFile("soc2_type2", "AWS SOC 2 Type II 2025", "2026-03-31"),
        this.sampleFile("dpa", "AWS data processing addendum", null),
      ],
    });
    this.vendors.push({
      id: "northwind-analytics", name: "Northwind Analytics", category: "Analytics",
      criticality: "high", status: "prospective", assessment_status: "not_started",
      documents: [],
      findings: [
        { id: this.nextVendorFinding++, title: "No independent assurance report available", severity: "high", status: "open", reason: "", decided_by: null },
        { id: this.nextVendorFinding++, title: "Subprocessor list is not published", severity: "medium", status: "open", reason: "", decided_by: null },
      ],
      is_subprocessor: 1,
      files: [],
    });
    this.vendors.push({
      id: "zendesk", name: "Zendesk", category: "Support", criticality: "medium",
      status: "prospective", assessment_status: "not_started", documents: [], findings: [], is_subprocessor: 1,
      files: [this.sampleFile("iso27001", "Zendesk ISO 27001 certificate", "2026-09-30")],
    });

    this.risks.push({
      id: "unauthorized-access", code: "R-001", scenario: "Unauthorized access to the cardholder data environment",
      description: "An attacker reaches account data through a compromised credential.", category: "Security",
      owner_user_id: "priya-raman", il: 4, ii: 5, rl: 2, ri: 5, treatment: "mitigate",
      plan: "Enforce MFA and review access quarterly.", status: "approved", approved_by: "Alex Kennedy",
      acceptance_note: "", controls: [{ id: "pci-dss-4-8.4.2", code: "8.4.2", title: "Multi-factor authentication" }],
    });
    this.risks.push({
      id: "third-party-data", code: "R-002", scenario: "Third party processor mishandles customer data",
      description: "A subprocessor without assurance exposes contact details.", category: "Third party",
      owner_user_id: "priya-raman", il: 3, ii: 4, rl: 3, ri: 4, treatment: "accept",
      plan: "Continue with contractual protections.", status: "in_review", approved_by: null,
      acceptance_note: "", controls: [],
    });
    this.risks.push({
      id: "key-person", code: "R-003", scenario: "Loss of a key person in the security function",
      description: "Concentrated knowledge leaves with no handover.", category: "Operational",
      owner_user_id: "venkatesh", il: null, ii: null, rl: null, ri: null, treatment: null,
      plan: "", status: "draft", approved_by: null, acceptance_note: "", controls: [],
    });
  }

  private user(id: string | null) {
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private shapeFinding(finding: FakeFinding, role: string) {
    const window = SLA_DAYS[finding.severity]!;
    const remaining = window - finding.age_days;
    const open = finding.status === "open" || finding.status === "in_progress";
    const slaState = !open ? "closed"
      : remaining < 0 ? "breached"
      : remaining <= Math.max(1, Math.floor(window / 4)) ? "due_soon" : "on_track";
    const mayEdit = !["employee", "auditor"].includes(role);
    const mayAccept = ["admin", "approver"].includes(role);
    const hasRemediation = Boolean(finding.remediation.trim());
    return {
      ...finding,
      owner_name: finding.owner_user_id ? this.user(finding.owner_user_id).name : null,
      decided_by_name: finding.decided_by,
      control_id: null, control_code: null, control_title: null,
      discovered_at: NOW, sla_days: window,
      sla_due_at: NOW, age_days: finding.age_days, days_remaining: remaining,
      sla_state: slaState, is_breached: slaState === "breached", origin: "sample",
      can: {
        edit: permission(mayEdit && !["verified", "false_positive"].includes(finding.status),
          mayEdit ? "" : "Your role cannot edit findings"),
        start: permission(mayEdit && finding.status === "open",
          finding.status === "open" ? "" : "Only an open finding can be started"),
        resolve: mayEdit && open && hasRemediation
          ? permission(true)
          : permission(false, open ? "Describe the remediation before resolving"
            : "Only an open or in progress finding can be resolved"),
        verify: permission(mayEdit && finding.status === "resolved",
          finding.status === "resolved" ? "" : "Only a resolved finding can be verified"),
        defer: mayAccept && open ? permission(true)
          : permission(false, !mayAccept ? "An approver or admin must accept the risk of deferring"
            : "Only an open or in progress finding can be deferred"),
        dismiss: mayAccept && open ? permission(true)
          : permission(false, !mayAccept ? "An approver or admin must dismiss a finding"
            : "Only an open or in progress finding can be dismissed"),
        reopen: permission(mayEdit && !open, open ? "Finding is already open" : ""),
      },
    };
  }

  private shapeFiles(vendor: FakeVendor) {
    const latest = new Map<string, string>();
    for (const file of vendor.files) {
      if (!file.valid_until || file.kind === "other") continue;
      const best = latest.get(file.kind);
      if (!best || file.valid_until > best) latest.set(file.kind, file.valid_until);
    }
    const order = (kind: string) => VENDOR_FILE_KINDS.indexOf(kind as VendorFileKind);
    return vendor.files.map(file => {
      const { bytes: _bytes, ...record } = file;
      const days = file.valid_until ? daysUntil(file.valid_until) : null;
      const validity = days === null ? "no_expiry" as const
        : days < 0 ? "expired" as const
        : days <= VENDOR_FILE_WARNING_DAYS ? "expiring" as const : "current" as const;
      const best = latest.get(file.kind);
      return {
        ...record, vendor_id: vendor.id, validity, days_until_expiry: days,
        superseded: Boolean(file.valid_until && best && file.kind !== "other" && file.valid_until < best),
        uploaded_by_name: this.user(file.uploaded_by_user_id).name,
      };
    }).sort((a, b) => order(a.kind) - order(b.kind)
      || Number(a.valid_until === null) - Number(b.valid_until === null)
      || (b.valid_until ?? "").localeCompare(a.valid_until ?? "")
      || b.id - a.id);
  }

  private assurance(files: ReturnType<FakeRiskApi["shapeFiles"]>) {
    const reports = files.filter(file => VENDOR_ASSURANCE_KINDS.has(file.kind) && file.valid_until);
    if (reports.length === 0) {
      return { status: "missing" as const, file_id: null, kind: null, title: null, valid_until: null, days_until_expiry: null };
    }
    const best = reports.reduce((top, file) => (file.valid_until! > top.valid_until! ? file : top));
    return {
      status: best.validity as "current" | "expiring" | "expired",
      file_id: best.id, kind: best.kind, title: best.title, valid_until: best.valid_until,
      days_until_expiry: best.days_until_expiry,
    };
  }

  private shapeVendor(vendor: FakeVendor, role: string) {
    const mayEdit = !["employee", "auditor"].includes(role);
    const mayAccept = ["admin", "approver"].includes(role);
    const open = vendor.findings.filter(finding => finding.status === "open");
    const files = this.shapeFiles(vendor);
    const assurance = this.assurance(files);
    const current = vendor.documents.some(document => !document.expired)
      || assurance.status === "current" || assurance.status === "expiring";
    const needs = ["critical", "high"].includes(vendor.criticality);
    const filesGate = mayEdit && vendor.status !== "terminated"
      ? permission(true)
      : permission(false, !mayEdit ? "Your role cannot change vendor documents"
        : "A terminated vendor's documents are kept as they were");
    return {
      ...vendor,
      security_owner_user_id: "venkatesh", security_owner_name: "Venkatesh C",
      business_owner_user_id: null, business_owner_name: null,
      data_access_list: ["Customer records"], assessment_note: "",
      assessed_at: vendor.assessment_status === "complete" ? NOW : null,
      next_review_at: vendor.assessment_status === "complete" ? "2027-08-21T10:00:00Z" : null,
      contract_end_at: null, termination_note: "",
      days_until_review: vendor.assessment_status === "complete" ? 365 : null,
      review_overdue: false, assessment_required: needs,
      documents: vendor.documents.map(document => ({
        id: document.id, title: document.title, status: document.expired ? "expired" : "current",
        category: "Assessment", expires_at: NOW,
        days_until_expiry: document.expired ? -30 : 300, is_expired: document.expired,
      })),
      document_count: vendor.documents.length,
      expired_document_count: vendor.documents.filter(document => document.expired).length,
      files, assurance,
      findings: vendor.findings.map(finding => ({
        id: finding.id, vendor_id: vendor.id, title: finding.title, detail: "",
        severity: finding.severity, status: finding.status,
        decision_reason: finding.reason, decided_by_name: finding.decided_by,
      })),
      finding_open: open.length, finding_total: vendor.findings.length, origin: "sample",
      can: {
        edit: permission(mayEdit && vendor.status !== "terminated", mayEdit ? "" : "Your role cannot edit vendors"),
        start_assessment: permission(mayEdit && vendor.assessment_status === "not_started",
          vendor.assessment_status === "not_started" ? "" : `Assessment is already ${vendor.assessment_status}`),
        complete_assessment: mayEdit && vendor.assessment_status === "in_progress" && current
          ? permission(true)
          : permission(false, vendor.assessment_status === "in_progress"
            ? NEEDS_ASSURANCE
            : `Assessment is ${vendor.assessment_status}`),
        activate: mayEdit && vendor.status === "prospective"
          && (vendor.assessment_status === "complete" || !needs)
          ? permission(true)
          : permission(false, vendor.status === "prospective"
            ? `A ${vendor.criticality} criticality vendor needs a completed assessment before going live`
            : `Vendor is already ${vendor.status}`),
        start_offboarding: permission(mayEdit && vendor.status === "active",
          vendor.status === "active" ? "" : "Only an active vendor can be offboarded"),
        terminate: mayEdit && vendor.status === "offboarding" && open.length === 0
          ? permission(true)
          : permission(false, open.length ? `${open.length} finding(s) are still open`
            : "Only a vendor in offboarding can be terminated"),
        accept_findings: permission(mayAccept, mayAccept ? "" : "An approver or admin must accept a vendor finding"),
        attach_file: filesGate, edit_file: filesGate, remove_file: filesGate,
      },
    };
  }

  private band(score: number | null) {
    if (score === null) return "unscored";
    if (score >= 20) return "critical";
    if (score >= 12) return "high";
    if (score >= 6) return "medium";
    return "low";
  }

  private shapeRisk(risk: FakeRisk, role: string, actorId: string | null) {
    const inherent = risk.il !== null && risk.ii !== null ? risk.il * risk.ii : null;
    const residual = risk.rl !== null && risk.ri !== null ? risk.rl * risk.ri : null;
    const mayEdit = !["employee", "auditor"].includes(role);
    const mayApprove = ["admin", "approver"].includes(role);
    const isOwner = actorId !== null && actorId === risk.owner_user_id;
    const needsAcceptance = risk.treatment === "accept" && residual !== null && residual >= ACCEPTANCE_THRESHOLD;
    const hasAcceptance = Boolean(risk.acceptance_note.trim());

    let approve;
    if (!mayApprove) approve = permission(false, "An approver or admin must approve a risk treatment");
    else if (risk.status !== "in_review") approve = permission(false, "Only a risk in review can be approved");
    else if (isOwner) approve = permission(false, "You own this risk. Segregation of duties requires a different approver.");
    else if (needsAcceptance && !hasAcceptance) {
      approve = permission(false, `Accepting a residual score of ${residual} needs a written acceptance`);
    } else approve = permission(true);

    return {
      ...risk,
      inherent_likelihood: risk.il, inherent_impact: risk.ii,
      residual_likelihood: risk.rl, residual_impact: risk.ri,
      owner_name: risk.owner_user_id ? this.user(risk.owner_user_id).name : null,
      inherent_score: inherent, residual_score: residual,
      inherent_band: this.band(inherent), residual_band: this.band(residual),
      reduction: inherent !== null && residual !== null ? inherent - residual : null,
      treatment_plan: risk.plan, approved_by_name: risk.approved_by,
      approved_at: risk.approved_by ? NOW : null,
      needs_written_acceptance: needsAcceptance, identified_at: NOW,
      next_review_at: risk.status === "approved" ? "2027-08-21T10:00:00Z" : null,
      closed_at: risk.status === "closed" ? NOW : null,
      controls: risk.controls.map(control => ({ ...control, implementation_status: "implemented" })),
      vendors: [], control_count: risk.controls.length, origin: "sample",
      can: {
        edit: permission(mayEdit && risk.status !== "closed", mayEdit ? "" : "Your role cannot edit risks"),
        submit: mayEdit && risk.status === "draft" && inherent !== null && risk.treatment && risk.plan.trim()
          ? permission(true)
          : permission(false, risk.status === "draft"
            ? "Score the risk, choose a treatment, and write a plan before submitting"
            : "Only a draft can be submitted"),
        approve,
        close: permission(mayEdit && risk.status === "approved",
          risk.status === "approved" ? "" : "Only an approved risk can be closed"),
        reopen: permission(mayEdit && ["approved", "closed"].includes(risk.status),
          ["approved", "closed"].includes(risk.status) ? "" : "Risk is already open"),
      },
    };
  }

  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    this.calls.push(`${method} ${url}`);
    const actor = this.user(readActingAs());
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    if (/\/vulnerabilities(\?.*)?$/.test(url) && method === "GET") {
      const openCounts: Record<string, number> = {};
      for (const finding of this.findings) {
        if (finding.status === "open" || finding.status === "in_progress") {
          openCounts[finding.severity] = (openCounts[finding.severity] ?? 0) + 1;
        }
      }
      return json({
        findings: this.findings.map(finding => this.shapeFinding(finding, actor.role)),
        sla_policy: (["critical", "high", "medium", "low"] as const).map(severity => ({
          severity, days: SLA_DAYS[severity]!, open_count: openCounts[severity] ?? 0,
        })),
      });
    }
    if (/\/vulnerabilities$/.test(url) && method === "POST") {
      if (!SLA_DAYS[String(body.severity)]) {
        return fail("validation_failed", "Severity must be one of critical, high, medium, low", 422);
      }
      const finding: FakeFinding = {
        id: this.nextFinding++, identifier: String(body.identifier), title: String(body.title),
        component: String(body.component ?? ""), asset: String(body.asset ?? ""),
        source: String(body.source ?? ""), severity: String(body.severity), status: "open",
        owner_user_id: actor.id, remediation: String(body.remediation ?? ""),
        decision_reason: "", decided_by: null, age_days: 0, resolved_at: null, verified_at: null,
      };
      this.findings.push(finding);
      return json({ finding: this.shapeFinding(finding, actor.role) }, 201);
    }

    const findingAction = url.match(/\/vulnerabilities\/(\d+)(?:\/(start|resolve|verify|reopen|defer|dismiss))?$/);
    if (findingAction) {
      const finding = this.findings.find(item => item.id === Number(findingAction[1]));
      if (!finding) return fail("not_found", "No such finding", 404);
      const action = findingAction[2];
      const open = finding.status === "open" || finding.status === "in_progress";
      const mayAccept = ["admin", "approver"].includes(actor.role);

      if (!action && method === "PATCH") {
        if (actor.role === "employee") return fail("forbidden", `Role '${actor.role}' cannot edit findings`, 403);
        if (typeof body.remediation === "string") finding.remediation = body.remediation;
        if (typeof body.severity === "string") finding.severity = body.severity;
        return json({ finding: this.shapeFinding(finding, actor.role) });
      }
      if (!action && method === "GET") return json({ finding: this.shapeFinding(finding, actor.role) });

      if (action === "start") {
        if (finding.status !== "open") return fail("conflict", "Only an open finding can be started", 409);
        finding.status = "in_progress";
      } else if (action === "resolve") {
        if (!open) return fail("conflict", "Only an open or in progress finding can be resolved", 409);
        if (!finding.remediation.trim()) {
          return fail("conflict", `Describe the remediation on ${finding.identifier} before resolving it.`, 409);
        }
        finding.status = "resolved";
        finding.resolved_at = NOW;
      } else if (action === "verify") {
        if (finding.status !== "resolved") return fail("conflict", "Only a resolved finding can be verified", 409);
        finding.status = "verified";
        finding.verified_at = NOW;
      } else if (action === "reopen") {
        if (open) return fail("conflict", "Finding is already open", 409);
        finding.status = "open";
        finding.resolved_at = null;
        finding.verified_at = null;
        finding.decision_reason = "";
        finding.decided_by = null;
      } else if (action === "defer" || action === "dismiss") {
        if (!mayAccept) {
          return fail("forbidden", `Role '${actor.role}' cannot ${action} a finding. An approver or admin must accept the risk.`, 403);
        }
        if (!open) return fail("conflict", `Only an open or in progress finding can be ${action}red`, 409);
        if (!String(body.reason ?? "").trim()) {
          return fail("validation_failed", `Record why this finding is being ${action}red`, 422);
        }
        finding.status = action === "defer" ? "deferred" : "false_positive";
        finding.decision_reason = String(body.reason);
        finding.decided_by = actor.name;
      }
      return json({ finding: this.shapeFinding(finding, actor.role) });
    }

    if (/\/vendors(\?.*)?$/.test(url) && method === "GET") {
      const includeTerminated = url.includes("terminated=1");
      return json({
        vendors: this.vendors
          .filter(vendor => includeTerminated || vendor.status !== "terminated")
          .map(vendor => this.shapeVendor(vendor, actor.role)),
      });
    }

    const vendorFile = url.match(/\/vendors\/([^/?]+)\/files(?:\/(\d+))?$/);
    if (vendorFile) {
      const vendor = this.vendors.find(item => item.id === decodeURIComponent(vendorFile[1]!));
      if (!vendor) return fail("not_found", "No such vendor", 404);
      const mayRead = !["employee", "auditor"].includes(actor.role);
      const mayWrite = mayRead;
      if (method === "GET") {
        if (!mayRead) return fail("forbidden", `Role '${actor.role}' lacks permission 'vendors:read'`, 403);
      } else if (!mayWrite) {
        return fail("forbidden", `Role '${actor.role}' lacks permission 'vendors:write'`, 403);
      } else if (vendor.status === "terminated") {
        return fail("conflict", `Vendor '${vendor.id}' is terminated. Its documents are kept as they were.`, 409);
      }
      const envelope = (file: FakeVendorFile) => {
        const shaped = this.shapeVendor(vendor, actor.role);
        return { file: shaped.files.find(item => item.id === file.id)!, vendor: shaped };
      };

      if (!vendorFile[2] && method === "POST") {
        const kind = String(body.kind ?? "") as VendorFileKind;
        if (!VENDOR_FILE_KINDS.includes(kind)) return fail("validation_failed", "Choose what kind of document this is", 422);
        const validUntil = validDate(body.valid_until);
        if (validUntil === "invalid") return fail("validation_failed", "Valid until must be a date such as 2027-03-31", 422);
        if (validUntil === null && VENDOR_ASSURANCE_KINDS.has(kind)) {
          return fail("validation_failed", "A SOC 2 or ISO 27001 report needs the date it is valid until", 422);
        }
        const upload = await decodeUpload(body);
        if (upload instanceof Response) return upload;
        if (vendor.files.some(file => file.sha256 === upload.sha256)) {
          return fail("conflict", "This file is already on file for the vendor", 409);
        }
        const file: FakeVendorFile = {
          id: this.nextVendorFile++, kind, title: String(body.title ?? "").trim() || upload.filename, ...upload,
          valid_until: validUntil, uploaded_by_user_id: actor.id, uploaded_at: NOW,
        };
        vendor.files.push(file);
        return json(envelope(file), 201);
      }
      const file = vendor.files.find(item => item.id === Number(vendorFile[2]));
      if (!file) return fail("not_found", "No such document", 404);
      if (method === "GET") return fileResponse(file.bytes, file.content_type, file.filename);
      if (method === "PATCH") {
        if (!("valid_until" in body)) return fail("validation_failed", "Send the new valid until date", 422);
        const validUntil = validDate(body.valid_until);
        if (validUntil === "invalid") return fail("validation_failed", "Valid until must be a date such as 2027-03-31", 422);
        if (validUntil === null && VENDOR_ASSURANCE_KINDS.has(file.kind)) {
          return fail("validation_failed", "A SOC 2 or ISO 27001 report needs the date it is valid until", 422);
        }
        file.valid_until = validUntil;
        return json(envelope(file));
      }
      if (method === "DELETE") {
        vendor.files = vendor.files.filter(item => item.id !== file.id);
        return json({ deleted: file.id, vendor: this.shapeVendor(vendor, actor.role) });
      }
    }

    const vendorAction = url.match(/\/vendors\/([^/?]+)(?:\/(assessment\/start|assessment\/complete|activate|offboard|terminate|documents|findings))?$/);
    if (vendorAction) {
      const vendor = this.vendors.find(item => item.id === decodeURIComponent(vendorAction[1]!));
      if (!vendor) return fail("not_found", "No such vendor", 404);
      if (actor.role === "employee" && method !== "GET") {
        return fail("forbidden", `Role '${actor.role}' cannot edit vendors`, 403);
      }
      const action = vendorAction[2];
      const open = vendor.findings.filter(finding => finding.status === "open");

      if (!action && method === "GET") return json({ vendor: this.shapeVendor(vendor, actor.role) });
      if (action === "documents" && method === "POST") {
        vendor.documents.push({ id: String(body.document_id), title: String(body.document_id), expired: false });
        return json({ vendor: this.shapeVendor(vendor, actor.role) }, 201);
      }
      if (action === "findings" && method === "POST") {
        vendor.findings.push({
          id: this.nextVendorFinding++, title: String(body.title),
          severity: String(body.severity ?? "medium"), status: "open", reason: "", decided_by: null,
        });
        return json({ vendor: this.shapeVendor(vendor, actor.role) }, 201);
      }
      if (action === "assessment/start") {
        if (vendor.assessment_status !== "not_started") {
          return fail("conflict", `Assessment is already ${vendor.assessment_status}`, 409);
        }
        vendor.assessment_status = "in_progress";
      } else if (action === "assessment/complete") {
        if (vendor.assessment_status !== "in_progress") {
          return fail("conflict", `Assessment is ${vendor.assessment_status}, not in progress`, 409);
        }
        const status = this.assurance(this.shapeFiles(vendor)).status;
        if (!vendor.documents.some(document => !document.expired) && status !== "current" && status !== "expiring") {
          return fail("conflict", `${NEEDS_ASSURANCE} for '${vendor.id}'.`, 409);
        }
        vendor.assessment_status = "complete";
      } else if (action === "activate") {
        if (vendor.status !== "prospective") return fail("conflict", `Vendor is already ${vendor.status}`, 409);
        if (["critical", "high"].includes(vendor.criticality) && vendor.assessment_status !== "complete") {
          return fail("conflict", `A ${vendor.criticality} criticality vendor needs a completed assessment before going live.`, 409);
        }
        vendor.status = "active";
      } else if (action === "offboard") {
        if (vendor.status !== "active") return fail("conflict", "Only an active vendor can be offboarded", 409);
        vendor.status = "offboarding";
      } else if (action === "terminate") {
        if (vendor.status !== "offboarding") {
          return fail("conflict", "Only a vendor in offboarding can be terminated", 409);
        }
        if (open.length) {
          return fail("conflict", `${open.length} finding(s) are still open for '${vendor.id}'. Remediate or accept them first.`, 409);
        }
        vendor.status = "terminated";
      }
      return json({ vendor: this.shapeVendor(vendor, actor.role) });
    }

    const decideFinding = url.match(/\/vendor-findings\/(\d+)\/decide/);
    if (decideFinding && method === "POST") {
      const vendor = this.vendors.find(item => item.findings.some(finding => finding.id === Number(decideFinding[1])));
      if (!vendor) return fail("not_found", "No such finding", 404);
      const finding = vendor.findings.find(item => item.id === Number(decideFinding[1]))!;
      if (finding.status !== "open") return fail("conflict", `Finding is already ${finding.status}`, 409);
      if (body.outcome === "accepted") {
        if (!["admin", "approver"].includes(actor.role)) {
          return fail("forbidden", `Role '${actor.role}' cannot accept a vendor finding. An approver or admin must accept the risk.`, 403);
        }
        if (!String(body.reason ?? "").trim()) {
          return fail("validation_failed", "Record why this finding is being accepted", 422);
        }
      }
      finding.status = String(body.outcome);
      finding.reason = String(body.reason ?? "");
      finding.decided_by = actor.name;
      return json({ vendor: this.shapeVendor(vendor, actor.role) });
    }

    if (/\/risks(\?.*)?$/.test(url) && method === "GET") {
      const includeClosed = url.includes("closed=1");
      return json({
        risks: this.risks
          .filter(risk => includeClosed || risk.status !== "closed")
          .map(risk => this.shapeRisk(risk, actor.role, actor.id)),
      });
    }
    if (/\/risks$/.test(url) && method === "POST") {
      const risk: FakeRisk = {
        id: String(body.scenario).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""),
        code: `R-00${this.risks.length + 1}`, scenario: String(body.scenario),
        description: String(body.description ?? ""), category: String(body.category ?? "Security"),
        owner_user_id: actor.id, il: null, ii: null, rl: null, ri: null, treatment: null,
        plan: "", status: "draft", approved_by: null, acceptance_note: "", controls: [],
      };
      this.risks.push(risk);
      return json({ risk: this.shapeRisk(risk, actor.role, actor.id) }, 201);
    }

    const riskAction = url.match(/\/risks\/([^/?]+)(?:\/(submit|approve|close|reopen|controls))?$/);
    if (riskAction) {
      const risk = this.risks.find(item => item.id === decodeURIComponent(riskAction[1]!));
      if (!risk) return fail("not_found", "No such risk", 404);
      if (actor.role === "employee" && method !== "GET") {
        return fail("forbidden", `Role '${actor.role}' cannot edit risks`, 403);
      }
      const action = riskAction[2];
      const residual = risk.rl !== null && risk.ri !== null ? risk.rl * risk.ri : null;

      if (!action && method === "PATCH") {
        const map: Array<[string, "il" | "ii" | "rl" | "ri"]> = [
          ["inherent_likelihood", "il"], ["inherent_impact", "ii"],
          ["residual_likelihood", "rl"], ["residual_impact", "ri"],
        ];
        for (const [key, field] of map) {
          if (!(key in body)) continue;
          const value = body[key];
          if (value !== null && (typeof value !== "number" || value < 1 || value > 5)) {
            return fail("validation_failed", `${key} must be from 1 to 5`, 422);
          }
          risk[field] = value;
        }
        if ("treatment" in body) risk.treatment = body.treatment ?? null;
        if (typeof body.treatment_plan === "string") risk.plan = body.treatment_plan;
        if (typeof body.acceptance_note === "string") risk.acceptance_note = body.acceptance_note;
        return json({ risk: this.shapeRisk(risk, actor.role, actor.id) });
      }
      if (!action && method === "GET") return json({ risk: this.shapeRisk(risk, actor.role, actor.id) });
      if (action === "controls" && method === "POST") {
        risk.controls.push({ id: String(body.control_id), code: String(body.control_id), title: "Linked control" });
        return json({ risk: this.shapeRisk(risk, actor.role, actor.id) }, 201);
      }
      if (action === "submit") {
        if (risk.status !== "draft") return fail("conflict", "Only a draft can be submitted", 409);
        if (risk.il === null || risk.ii === null) {
          return fail("conflict", `Score the inherent likelihood and impact before submitting '${risk.id}'.`, 409);
        }
        if (!risk.treatment) return fail("conflict", `Choose a treatment before submitting '${risk.id}'.`, 409);
        if (!risk.plan.trim()) return fail("conflict", `Write the treatment plan before submitting '${risk.id}'.`, 409);
        risk.status = "in_review";
      } else if (action === "approve") {
        if (!["admin", "approver"].includes(actor.role)) {
          return fail("forbidden", `Role '${actor.role}' cannot approve a risk treatment. An approver or admin must review it.`, 403);
        }
        if (risk.status !== "in_review") return fail("conflict", "Only a risk in review can be approved", 409);
        if (risk.owner_user_id === actor.id) {
          return fail("forbidden", "You own this risk. Segregation of duties requires a different approver.", 403);
        }
        if (risk.treatment === "accept" && residual !== null && residual >= ACCEPTANCE_THRESHOLD
            && !risk.acceptance_note.trim()) {
          return fail("conflict", `Accepting a residual score of ${residual} needs a written acceptance on '${risk.id}'.`, 409);
        }
        risk.status = "approved";
        risk.approved_by = actor.name;
      } else if (action === "close") {
        if (risk.status !== "approved") return fail("conflict", "Only an approved risk can be closed", 409);
        risk.status = "closed";
      } else if (action === "reopen") {
        if (!["approved", "closed"].includes(risk.status)) return fail("conflict", "Risk is already open", 409);
        risk.status = "draft";
        risk.approved_by = null;
      }
      return json({ risk: this.shapeRisk(risk, actor.role, actor.id) });
    }

    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
