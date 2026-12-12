/**
 * In-memory system description API (workstream C2, docs/design/specs/2026-10-24-soc2-platform.md).
 *
 * Mirrors the server's rules: editing returns a section to draft, only a
 * draft with text can be submitted, approving needs `soc2:approve` and refuses
 * the section's last editor (segregation of duties), a register change returns
 * its section to draft, and one subservice organization per vendor.
 *
 * Kept free of `vitest` imports so the design preview can load it; composed
 * for the preview by `fakeSoc2Suite.ts`.
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { readActingAs } from "./actingAs";
import { fail, json } from "./fakeHttp";
import { currentRole, permissionsForRole } from "./fakeRoles";

const NOW = "2026-08-21T10:00:00Z";

const SECTIONS: Array<[string, string]> = [
  ["DC1", "Types of services provided"],
  ["DC2", "Principal service commitments and system requirements"],
  ["DC3", "System components and boundaries"],
  ["DC4", "Incidents that caused a significant failure to meet commitments"],
  ["DC5", "Applicable trust services criteria and related controls"],
  ["DC6", "Complementary user entity controls"],
  ["DC7", "Subservice organizations and complementary subservice organization controls"],
  ["DC8", "Criteria that are not relevant to the system"],
  ["DC9", "Significant changes to the system and controls during the period"],
];
const REGISTER_SECTION: Record<string, string> = { cuec: "DC6", subservice: "DC7", change: "DC9" };

const CRITERIA = [
  { id: "CC6.1", title: "Logical access controls restrict access to systems and data" },
  { id: "CC6.2", title: "Users are registered and authorized before access is granted" },
  { id: "CC6.4", title: "Physical access to facilities is restricted" },
  { id: "CC8.1", title: "Changes to the system are authorized, tested, and approved" },
  { id: "A1.2", title: "Environmental protections and recovery infrastructure are in place" },
];
const CRITERIA_IDS = new Set(CRITERIA.map(item => item.id));
const VENDORS: Record<string, string> = {
  "amazon-web-services": "Amazon Web Services", "northwind-analytics": "Northwind Analytics", zendesk: "Zendesk",
};

type Perm = { allowed: boolean; reason: string };
const perm = (allowed: boolean, reason = ""): Perm => ({ allowed, reason: allowed ? "" : reason });

interface FakeSection {
  id: string; content: string; status: "draft" | "in_review" | "approved"; edited_by: string | null;
  submitted_by: string | null; approved_by: string | null;
}
interface FakeCuec { id: string; code: string; description: string; criteria: string[]; status: "active" | "archived"; origin: "sample" | "user" }
interface FakeCsoc { id: string; description: string; criteria: string[] }
interface FakeSubservice {
  id: string; vendor_id: string; services_provided: string; method: "carve_out" | "inclusive"; criteria: string[];
  monitoring_approach: string; status: "active" | "archived"; origin: "sample" | "user"; csocs: FakeCsoc[];
}
interface FakeChange { id: string; changed_on: string; title: string; description: string; criteria: string[]; origin: "sample" | "user" }

function userName(id: string | null): string | null {
  if (!id) return null;
  return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id)?.name ?? id;
}

export class FakeSystemDescriptionApi {
  /** Requests observed, so tests can assert what was sent. */
  readonly requests: Array<{ method: string; path: string; body: unknown }> = [];
  private sections = new Map<string, FakeSection>();
  private cuecs: FakeCuec[] = [];
  private subservices: FakeSubservice[] = [];
  private changes: FakeChange[] = [];
  private next = 1;

  constructor() {
    this.sections.set("DC1", {
      id: "DC1", status: "approved", edited_by: "priya-raman", submitted_by: "priya-raman", approved_by: "alex-kennedy",
      content: "The sample company provides a hosted invoicing service. This is sample text about a fictional service.",
    });
    this.sections.set("DC2", {
      id: "DC2", status: "in_review", edited_by: "priya-raman", submitted_by: "priya-raman", approved_by: null,
      content: "The sample company commits to 99.9 percent availability. This is sample text.",
    });
    this.cuecs.push(
      { id: "cuec-1", code: "CUEC-1", description: "Customers keep their own credentials and API keys secure.", criteria: ["CC6.1"], status: "active", origin: "sample" },
      { id: "cuec-2", code: "CUEC-2", description: "Customers review the permissions of their own users.", criteria: ["CC6.2"], status: "active", origin: "sample" },
    );
    this.subservices.push({
      id: "sub-1", vendor_id: "amazon-web-services", services_provided: "Hosts the production infrastructure.",
      method: "carve_out", criteria: ["CC6.4"], monitoring_approach: "Annual review of the provider's report.",
      status: "active", origin: "sample",
      csocs: [{ id: "csoc-1", description: "The provider restricts physical access to its data centers.", criteria: ["CC6.4"] }],
    });
    this.changes.push({
      id: "change-1", changed_on: "2026-06-10", title: "Changed the single sign-on provider",
      description: "Staff sign-in moved to a new identity provider.", criteria: ["CC6.1"], origin: "sample",
    });
  }

  private actor() {
    const id = readActingAs() ?? "venkatesh";
    const person = [...FAKE_USERS, FAKE_AUDITOR].find(user => user.id === id) ?? FAKE_USERS[0]!;
    return { id: person.id, permissions: new Set(permissionsForRole(currentRole(person.id, person.role))) };
  }

  private id(prefix: string) {
    return `${prefix}-fake-${this.next++}`;
  }

  private section(id: string, who: ReturnType<FakeSystemDescriptionApi["actor"]>) {
    const stored = this.sections.get(id);
    const status = stored?.status ?? "draft";
    const content = stored?.content ?? "";
    const write = who.permissions.has("soc2:write");
    const approve = who.permissions.has("soc2:approve");
    const own = !!stored?.edited_by && stored.edited_by === who.id;
    return {
      id, number: Number(id.slice(2)), title: SECTIONS.find(([key]) => key === id)![1], content, status,
      last_edited_by_user_id: stored?.edited_by ?? null, last_edited_by_name: userName(stored?.edited_by ?? null),
      last_edited_at: stored?.edited_by ? NOW : null,
      submitted_by_name: userName(stored?.submitted_by ?? null), submitted_at: stored?.submitted_by ? NOW : null,
      approved_by_name: userName(stored?.approved_by ?? null), approved_at: stored?.approved_by ? NOW : null,
      origin: stored ? "sample" : "user", updated_at: stored ? NOW : null,
      can: {
        edit: perm(write, "Your role cannot edit the system description"),
        submit: !write ? perm(false, "Your role cannot submit a section for review")
          : status === "in_review" ? perm(false, "This section is already in review")
          : status === "approved" ? perm(false, "This section is approved. Edit it to start a new review.")
          : !content.trim() ? perm(false, "Write the section before submitting it for review") : perm(true),
        approve: !approve ? perm(false, "An approver or admin must approve a section")
          : status === "draft" ? perm(false, "Submit the section for review before it can be approved")
          : status === "approved" ? perm(false, "This section is already approved")
          : own ? perm(false, "The last editor of a section cannot approve it") : perm(true),
      },
    };
  }

  private reopen(register: string, who: ReturnType<FakeSystemDescriptionApi["actor"]>) {
    const id = REGISTER_SECTION[register]!;
    const stored = this.sections.get(id);
    if (stored) this.sections.set(id, { ...stored, status: "draft", edited_by: who.id, submitted_by: null, approved_by: null });
  }

  private cuec(item: FakeCuec, who: ReturnType<FakeSystemDescriptionApi["actor"]>) {
    const write = who.permissions.has("soc2:write");
    const archived = item.status === "archived";
    return {
      ...item, created_at: NOW, updated_at: NOW,
      can: { edit: perm(write && !archived, "Not allowed"), archive: perm(write && !archived, "Not allowed"), restore: perm(write && archived, "Not allowed") },
    };
  }

  private subservice(item: FakeSubservice, who: ReturnType<FakeSystemDescriptionApi["actor"]>) {
    const write = who.permissions.has("soc2:write");
    const archived = item.status === "archived";
    const concerns: string[] = [];
    if (item.vendor_id !== "amazon-web-services") concerns.push("No SOC 2 or ISO 27001 report is on file for this vendor.");
    return {
      ...item, vendor_name: VENDORS[item.vendor_id] ?? item.vendor_id, vendor_status: "active",
      csocs: item.csocs.map(csoc => ({ ...csoc, created_at: NOW, updated_at: NOW })),
      report: item.vendor_id === "amazon-web-services"
        ? { state: "current", kind: "soc2_type2", kind_label: "SOC 2 Type II", title: "AWS SOC 2 Type II 2026", valid_until: "2027-03-31", days_until_expiry: 222 }
        : { state: "none", kind: null, kind_label: null, title: null, valid_until: null, days_until_expiry: null },
      concerns, created_at: NOW, updated_at: NOW,
      can: {
        edit: perm(write && !archived, "Not allowed"), archive: perm(write && !archived, "Not allowed"),
        restore: perm(write && archived, "Not allowed"), add_csoc: perm(write && !archived, "Not allowed"),
      },
    };
  }

  private change(item: FakeChange, who: ReturnType<FakeSystemDescriptionApi["actor"]>) {
    const write = who.permissions.has("soc2:write");
    return { ...item, created_at: NOW, updated_at: NOW, can: { edit: perm(write, "Not allowed"), delete: perm(write, "Not allowed") } };
  }

  private criteria(raw: unknown): string[] | Response {
    const list = Array.isArray(raw) ? raw.map(String) : [];
    const unknown = list.find(item => !CRITERIA_IDS.has(item));
    return unknown ? fail("validation_error", `'${unknown}' is not a SOC 2 criterion`, 422) : [...new Set(list)];
  }

  handler = async (url: string, init?: RequestInit): Promise<Response> => {
    const path = url.split("?")[0]!.replace(/^.*\/api\/v1/, "");
    if (!path.startsWith("/soc2/")) return fail("not_found", `No route for ${path}`, 404);
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {};
    if (method !== "GET") this.requests.push({ method, path, body });
    const who = this.actor();
    const needs = (key: string) => who.permissions.has(key) ? null : fail("forbidden", `Your role cannot ${key}`, 403);

    if (method === "GET") {
      const denied = needs("soc2:read");
      if (denied) return denied;
      if (path === "/soc2/system-description") {
        return json({
          sections: SECTIONS.map(([id]) => this.section(id, who)),
          dc4: { incidents: [], total: 0, source: "none" },
          dc5: { criteria_total: 37, not_applicable: 1, applicable: 36, out_of_scope: 0 },
          dc8: { criteria: [{ id: "A1.2", title: CRITERIA[4]!.title, reason: "Availability is out of scope for this report" }], out_of_scope_categories: [] },
          criteria_options: CRITERIA,
        });
      }
      if (path === "/soc2/system-description/export") {
        return new Response("# System description\n", { status: 200, headers: { "Content-Type": "text/markdown" } });
      }
      if (path === "/soc2/cuecs") return json({ cuecs: this.cuecs.map(item => this.cuec(item, who)) });
      if (path === "/soc2/subservice-orgs") return json({ subservice_orgs: this.subservices.map(item => this.subservice(item, who)) });
      if (path === "/soc2/system-changes") return json({ changes: this.changes.map(item => this.change(item, who)) });
      return fail("not_found", `No route for GET ${path}`, 404);
    }

    const section = path.match(/^\/soc2\/system-description\/sections\/(DC[1-9])(\/submit|\/approve)?$/);
    if (section) {
      const id = section[1]!;
      const stored = this.sections.get(id) ?? { id, content: "", status: "draft" as const, edited_by: null, submitted_by: null, approved_by: null };
      if (!section[2] && method === "PUT") {
        const denied = needs("soc2:write");
        if (denied) return denied;
        const content = String(body.content ?? "");
        if (content.length > 20000) return fail("validation_error", "Keep the section under 20,000 characters", 422);
        this.sections.set(id, { ...stored, content, status: "draft", edited_by: who.id, submitted_by: null, approved_by: null });
      } else if (section[2] === "/submit" && method === "POST") {
        const denied = needs("soc2:write");
        if (denied) return denied;
        if (!stored.content.trim() || stored.status !== "draft") return fail("conflict", `${id} cannot be submitted`, 409);
        this.sections.set(id, { ...stored, status: "in_review", submitted_by: who.id });
      } else if (section[2] === "/approve" && method === "POST") {
        const denied = needs("soc2:approve");
        if (denied) return denied;
        if (stored.status !== "in_review") return fail("conflict", `${id} is not in review`, 409);
        if (stored.edited_by === who.id) return fail("forbidden", "The last editor of a section cannot approve it", 403);
        this.sections.set(id, { ...stored, status: "approved", approved_by: who.id });
      } else {
        return fail("not_found", `No route for ${method} ${path}`, 404);
      }
      return json({ section: this.section(id, who) });
    }

    const denied = needs("soc2:write");
    if (denied) return denied;

    if (path === "/soc2/cuecs" && method === "POST") {
      const description = String(body.description ?? "").trim();
      if (!description) return fail("validation_error", "Describe the control", 422);
      const criteria = this.criteria(body.criteria);
      if (criteria instanceof Response) return criteria;
      const item: FakeCuec = {
        id: this.id("cuec"), code: String(body.code ?? "").trim() || `CUEC-${this.cuecs.length + 1}`, description, criteria,
        status: "active", origin: "user",
      };
      this.cuecs.push(item);
      this.reopen("cuec", who);
      return json({ cuec: this.cuec(item, who) }, 201);
    }
    const cuec = path.match(/^\/soc2\/cuecs\/([^/]+)(\/archive|\/restore)?$/);
    if (cuec) {
      const item = this.cuecs.find(entry => entry.id === cuec[1]);
      if (!item) return fail("not_found", "No such control", 404);
      if (cuec[2]) item.status = cuec[2] === "/archive" ? "archived" : "active";
      else if (method === "PATCH") {
        if ("description" in body) item.description = String(body.description).trim();
        if ("criteria" in body) {
          const criteria = this.criteria(body.criteria);
          if (criteria instanceof Response) return criteria;
          item.criteria = criteria;
        }
      }
      this.reopen("cuec", who);
      return json({ cuec: this.cuec(item, who) });
    }

    if (path === "/soc2/subservice-orgs" && method === "POST") {
      const vendorId = String(body.vendor_id ?? "");
      if (!VENDORS[vendorId]) return fail("not_found", "No such vendor", 404);
      if (this.subservices.some(item => item.vendor_id === vendorId)) return fail("conflict", "That vendor is already recorded", 409);
      const services = String(body.services_provided ?? "").trim();
      if (!services) return fail("validation_error", "Describe the services provided", 422);
      const criteria = this.criteria(body.criteria);
      if (criteria instanceof Response) return criteria;
      const item: FakeSubservice = {
        id: this.id("sub"), vendor_id: vendorId, services_provided: services,
        method: body.method === "inclusive" ? "inclusive" : "carve_out", criteria,
        monitoring_approach: String(body.monitoring_approach ?? ""), status: "active", origin: "user", csocs: [],
      };
      this.subservices.push(item);
      this.reopen("subservice", who);
      return json({ subservice_org: this.subservice(item, who) }, 201);
    }
    const sub = path.match(/^\/soc2\/subservice-orgs\/([^/]+)(?:\/(archive|restore|csocs)(?:\/([^/]+))?)?$/);
    if (sub) {
      const item = this.subservices.find(entry => entry.id === sub[1]);
      if (!item) return fail("not_found", "No such subservice organization", 404);
      if (sub[2] === "archive" || sub[2] === "restore") item.status = sub[2] === "archive" ? "archived" : "active";
      else if (sub[2] === "csocs" && method === "POST") {
        const description = String(body.description ?? "").trim();
        if (!description) return fail("validation_error", "Describe the control", 422);
        const criteria = this.criteria(body.criteria);
        if (criteria instanceof Response) return criteria;
        item.csocs.push({ id: this.id("csoc"), description, criteria });
      } else if (sub[2] === "csocs" && method === "DELETE") {
        item.csocs = item.csocs.filter(csoc => csoc.id !== sub[3]);
      } else if (method === "PATCH") {
        if ("services_provided" in body) item.services_provided = String(body.services_provided).trim();
        if ("method" in body) item.method = body.method === "inclusive" ? "inclusive" : "carve_out";
        if ("monitoring_approach" in body) item.monitoring_approach = String(body.monitoring_approach);
        if ("criteria" in body) {
          const criteria = this.criteria(body.criteria);
          if (criteria instanceof Response) return criteria;
          item.criteria = criteria;
        }
      }
      this.reopen("subservice", who);
      return json({ subservice_org: this.subservice(item, who) });
    }

    if (path === "/soc2/system-changes" && method === "POST") {
      const title = String(body.title ?? "").trim();
      const changedOn = String(body.changed_on ?? "");
      if (!title) return fail("validation_error", "Give the change a title", 422);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(changedOn)) return fail("validation_error", "Use a date like 2026-03-01", 422);
      const criteria = this.criteria(body.criteria);
      if (criteria instanceof Response) return criteria;
      const item: FakeChange = { id: this.id("change"), changed_on: changedOn, title, description: String(body.description ?? ""), criteria, origin: "user" };
      this.changes.push(item);
      this.reopen("change", who);
      return json({ change: this.change(item, who) }, 201);
    }
    const change = path.match(/^\/soc2\/system-changes\/([^/]+)$/);
    if (change) {
      const item = this.changes.find(entry => entry.id === change[1]);
      if (!item) return fail("not_found", "No such change", 404);
      if (method === "DELETE") {
        this.changes = this.changes.filter(entry => entry !== item);
        this.reopen("change", who);
        return json({ deleted: item.id });
      }
      if ("title" in body) item.title = String(body.title).trim();
      if ("description" in body) item.description = String(body.description);
      this.reopen("change", who);
      return json({ change: this.change(item, who) });
    }
    return fail("not_found", `No route for ${method} ${path}`, 404);
  };
}
