/**
 * In-memory regulator clocks API (India pack, first slice).
 *
 * Kept free of `vitest` imports so the design preview can load it; composed
 * for the preview by `fakeSoc2Suite.ts`. Follows the clocks contract: a clock
 * is derived on read from the incident's facts, the organization's profile,
 * and the rules; filings are append-only. Every rule ships unverified, and the
 * RBI and SEBI rows are placeholders. Sample facts are relative to the moment
 * the fake is built, so the countdowns on screen make sense whenever it loads.
 *
 * Incident ids 1 to 4 match `fakeIncidents.ts`.
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";
import { currentRole, permissionsForRole } from "./fakeRoles";

const HOUR = 3_600_000;
const CERT_IN_CATEGORIES = [
  "targeted_scanning", "critical_system_compromise", "unauthorised_access", "website_defacement", "malicious_code",
  "server_attack", "phishing_spoofing", "dos_ddos", "critical_infrastructure_attack", "application_attack",
  "data_breach", "data_leak", "iot_attack", "payment_system_attack", "malicious_mobile_app", "fake_mobile_app",
  "social_media_account_access", "cloud_attack", "emerging_tech_attack", "other_listed",
];

interface Rule {
  code: string; framework_code: string; regulator: string; audience: string; trigger_basis: "noticed_at" | "aware_at" | "detected_at";
  deadline_hours: number | null; applies_when: string; effective_from: string | null; source_ref: string;
  verified_on: string | null; rule_verified: boolean; placeholder: boolean; notes: string;
}
interface Profile {
  cert_in_applicable: boolean; is_data_fiduciary: boolean; is_significant_fiduciary: boolean;
  rbi_entity_type: string | null; sebi_entity_type: string | null; primary_data_region: string; updated_at: string | null;
}
interface Facts {
  noticed_at: string | null; aware_at: string | null; detected_at: string; cert_in_category: string | null; personal_data_involved: boolean;
}
interface Filing {
  id: number; kind: "filed" | "extension" | "not_required"; filed_at: string | null; reference: string; note: string;
  extended_due_at: string | null; recorded_by: string; created_at: string;
}

const rule = (r: Omit<Rule, "framework_code" | "verified_on" | "rule_verified" | "placeholder"> & { framework_code: string; placeholder?: boolean }): Rule =>
  ({ verified_on: null, rule_verified: false, placeholder: false, ...r });

const RULES: Rule[] = [
  rule({ code: "cert_in_6h", framework_code: "cert_in_2022", regulator: "CERT-In", audience: "regulator", trigger_basis: "noticed_at", deadline_hours: 6,
    applies_when: "cert_in_reportable", effective_from: "2022-06-27", source_ref: "CERT-In Directions 28 Apr 2022, para (ii)",
    notes: "Report within 6h of noticing or being told of a listed incident type." }),
  rule({ code: "dpdp_notify_dp", framework_code: "dpdp", regulator: "DPB", audience: "data_principal", trigger_basis: "aware_at", deadline_hours: null,
    applies_when: "personal_data_breach", effective_from: "2027-05-13", source_ref: "DPDP Rules 2025, Rule 7(1)",
    notes: "Inform each affected principal without delay. No fixed hours." }),
  rule({ code: "dpdp_notify_board", framework_code: "dpdp", regulator: "DPB", audience: "regulator", trigger_basis: "aware_at", deadline_hours: null,
    applies_when: "personal_data_breach", effective_from: "2027-05-13", source_ref: "DPDP Rules 2025, Rule 7(2)(a)",
    notes: "Intimation to the Board without delay." }),
  rule({ code: "dpdp_report_72h", framework_code: "dpdp", regulator: "DPB", audience: "regulator", trigger_basis: "aware_at", deadline_hours: 72,
    applies_when: "personal_data_breach", effective_from: "2027-05-13", source_ref: "DPDP Rules 2025, Rule 7(2)(b)",
    notes: "Detailed report within 72h, or longer if the Board allows." }),
  rule({ code: "rbi_incident", framework_code: "rbi_itgrca", regulator: "RBI", audience: "regulator", trigger_basis: "detected_at", deadline_hours: 6,
    applies_when: "rbi_regulated", effective_from: "2026-07-31", source_ref: "RBI entity-wise Directions of 31 July 2026",
    notes: "Report on DAKSH within 6 hours of detection and notify CERT-In." }),
  rule({ code: "sebi_incident", framework_code: "sebi_cscrf", regulator: "SEBI", audience: "regulator", trigger_basis: "noticed_at", deadline_hours: 6,
    applies_when: "sebi_regulated", effective_from: "2025-01-01", source_ref: "SEBI CSCRF circular of 20 August 2024",
    notes: "Email SEBI within 6 hours and copy CERT-In. Read from exchange copies only.", placeholder: true }),
  rule({ code: "sebi_portal_24h", framework_code: "sebi_cscrf", regulator: "SEBI", audience: "regulator", trigger_basis: "noticed_at", deadline_hours: 24,
    applies_when: "sebi_regulated", effective_from: "2025-01-01", source_ref: "SEBI CSCRF circular of 20 August 2024, Annexure-O",
    notes: "File on the SEBI incident portal within 24 hours. Read from exchange copies only.", placeholder: true }),
];

const TITLES: Record<number, string> = {
  1: "Phishing email reported by finance",
  2: "Laptop reported lost",
  3: "Admin credentials exposed in a build log",
  4: "Outage of the customer portal",
};

export class FakeRegulatoryApi {
  readonly calls: string[] = [];
  readonly bodies: Array<{ path: string; method: string; body: unknown }> = [];
  private readonly origin: number;
  private profile: Profile = {
    cert_in_applicable: true, is_data_fiduciary: true, is_significant_fiduciary: false,
    rbi_entity_type: "nbfc", sebi_entity_type: "qualified_re", primary_data_region: "ap-south-1", updated_at: null,
  };
  private facts = new Map<number, Facts>();
  private filings = new Map<string, Filing[]>();
  private nextFilingId = 1;

  constructor(origin: number = Date.now()) {
    this.origin = origin;
    const ago = (hours: number) => this.iso(origin - hours * HOUR);
    // One incident per interesting state: waiting, file now, overdue, and already filed.
    this.facts.set(1, { detected_at: ago(3), noticed_at: null, aware_at: null, cert_in_category: "phishing_spoofing", personal_data_involved: false });
    this.facts.set(2, { detected_at: ago(5.5), noticed_at: ago(5.2), aware_at: ago(5), cert_in_category: "data_breach", personal_data_involved: true });
    this.facts.set(3, { detected_at: ago(10), noticed_at: ago(9), aware_at: null, cert_in_category: "unauthorised_access", personal_data_involved: false });
    this.facts.set(4, { detected_at: ago(31), noticed_at: ago(30), aware_at: null, cert_in_category: "dos_ddos", personal_data_involved: false });
    this.filings.set("3:rbi_incident", [{
      id: this.nextFilingId++, kind: "not_required", filed_at: null, reference: "", note: "Not a regulated service for this incident.",
      extended_due_at: null, recorded_by: "priya-raman", created_at: ago(2),
    }]);
    this.filings.set("4:cert_in_6h", [{
      id: this.nextFilingId++, kind: "filed", filed_at: ago(28), reference: "CERT-IN-SAMPLE-1", note: "",
      extended_due_at: null, recorded_by: "priya-raman", created_at: ago(28),
    }]);
    this.filings.set("4:rbi_incident", [{
      id: this.nextFilingId++, kind: "filed", filed_at: ago(20), reference: "", note: "Sent after the weekly review.",
      extended_due_at: null, recorded_by: "priya-raman", created_at: ago(20),
    }]);
  }

  private iso(ms: number) { return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z"); }

  private actor() {
    const person = [...FAKE_USERS, FAKE_AUDITOR].find(user => user.id === readActingAs()) ?? FAKE_USERS[0]!;
    const held = new Set(permissionsForRole(currentRole(person.id, person.role)));
    return { id: person.id, role: person.role, can: (key: string) => held.has(key) };
  }

  private applies(entry: Rule, facts: Facts) {
    switch (entry.applies_when) {
      case "cert_in_reportable": return facts.cert_in_category !== null && this.profile.cert_in_applicable;
      case "personal_data_breach": return facts.personal_data_involved;
      case "rbi_regulated": return this.profile.rbi_entity_type !== null;
      case "sebi_regulated": return this.profile.sebi_entity_type !== null;
      default: return false;
    }
  }

  private clocks(incidentId: number) {
    const facts = this.facts.get(incidentId)!;
    const now = Date.now();
    return RULES.filter(entry => this.applies(entry, facts)).map(entry => {
      const filings = this.filings.get(`${incidentId}:${entry.code}`) ?? [];
      const startsAt = facts[entry.trigger_basis];
      const extension = [...filings].reverse().find(item => item.kind === "extension" && item.extended_due_at);
      const baseDue = startsAt && entry.deadline_hours !== null ? Date.parse(startsAt) + entry.deadline_hours * HOUR : null;
      const dueMs = extension?.extended_due_at ? Date.parse(extension.extended_due_at) : baseDue;
      const filed = [...filings].reverse().find(item => item.kind === "filed");
      const notRequired = filings.some(item => item.kind === "not_required");
      let state: string;
      let elapsed: number | null = null;
      if (entry.effective_from && Date.parse(entry.effective_from) > (startsAt ? Date.parse(startsAt) : now)) state = "not_in_force";
      else if (notRequired) state = "not_required";
      else if (!startsAt) state = "waiting_for_trigger";
      else if (filed) state = dueMs === null || Date.parse(filed.filed_at ?? filed.created_at) <= dueMs ? "filed_on_time" : "filed_late";
      else if (dueMs === null) state = "without_delay";
      else {
        elapsed = Math.max(0, (now - Date.parse(startsAt)) / (dueMs - Date.parse(startsAt)));
        state = now > dueMs ? "overdue" : elapsed >= 0.8 ? "file_now" : "running";
      }
      return {
        rule_code: entry.code, regulator: entry.regulator, audience: entry.audience, trigger_basis: entry.trigger_basis,
        starts_at: startsAt, due_at: dueMs === null ? null : this.iso(dueMs), deadline_hours: entry.deadline_hours, state,
        elapsed_fraction: elapsed === null ? null : Math.round(elapsed * 1000) / 1000,
        rule_verified: entry.rule_verified, placeholder: entry.placeholder, filings,
      };
    });
  }

  private payload(incidentId: number) {
    return { incident_id: incidentId, facts: this.facts.get(incidentId)!, clocks: this.clocks(incidentId) };
  }

  handler = async (url: string, init?: RequestInit): Promise<Response> => {
    const method = (init?.method ?? "GET").toUpperCase();
    const [path, query = ""] = url.split("?") as [string, string?];
    const match = path.match(/\/api\/v1\/(regulatory-profile|regulatory-rules|regulatory-clocks|incidents\/(\d+)\/(clocks|regulatory-facts|clocks\/([\w-]+)\/filings))$/);
    if (!match) return fail("not_found", `No route for ${method} ${url}`, 404);
    this.calls.push(`${method} ${path}`);
    const actor = this.actor();
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {};
    if (init?.body) this.bodies.push({ path, method, body });
    const refuse = (permission: string) => fail("forbidden", `Role '${actor.role}' lacks permission '${permission}'`, 403);
    const invalid = (message: string) => fail("validation_error", message, 422);
    const resource = match[1]!;

    if (resource === "regulatory-profile") {
      if (method === "GET") return actor.can("regulatory:read") ? json({ profile: this.profile }) : refuse("regulatory:read");
      if (method !== "PUT") return fail("method_not_allowed", "Method not allowed", 405);
      if (!actor.can("regulatory:manage")) return refuse("regulatory:manage");
      if (typeof body.primary_data_region !== "string" || !body.primary_data_region.trim()) return invalid("Give the primary data region");
      this.profile = {
        cert_in_applicable: Boolean(body.cert_in_applicable), is_data_fiduciary: Boolean(body.is_data_fiduciary),
        is_significant_fiduciary: Boolean(body.is_significant_fiduciary),
        rbi_entity_type: (body.rbi_entity_type as string | null) ?? null, sebi_entity_type: (body.sebi_entity_type as string | null) ?? null,
        primary_data_region: body.primary_data_region.trim(), updated_at: this.iso(Date.now()),
      };
      return json({ profile: this.profile });
    }

    if (resource === "regulatory-rules") {
      if (!actor.can("regulatory:read")) return refuse("regulatory:read");
      return json({ rules: RULES.map(({ ...entry }) => entry) });
    }

    if (resource === "regulatory-clocks") {
      if (method !== "GET") return fail("method_not_allowed", "Method not allowed", 405);
      if (!actor.can("regulatory:read")) return refuse("regulatory:read");
      const wanted = new URLSearchParams(query).get("state")?.split(",").filter(Boolean) ?? ["running", "file_now", "overdue"];
      const rows = [...this.facts.keys()].flatMap(id => this.clocks(id)
        .filter(clock => wanted.includes(clock.state))
        .map(clock => ({ incident_id: id, incident_ref: `INC-${String(id).padStart(4, "0")}`, incident_title: TITLES[id] ?? `Incident ${id}`, ...clock })));
      rows.sort((a, b) => (a.due_at ? Date.parse(a.due_at) : Infinity) - (b.due_at ? Date.parse(b.due_at) : Infinity));
      return json({ clocks: rows });
    }

    const incidentId = Number(match[2]);
    if (!this.facts.has(incidentId)) return fail("not_found", `No incident with id ${incidentId}`, 404);
    const sub = match[3]!;
    if (sub === "clocks" && method === "GET") {
      return actor.can("regulatory:read") ? json(this.payload(incidentId)) : refuse("regulatory:read");
    }
    if (!actor.can("regulatory:manage")) return refuse("regulatory:manage");

    if (sub === "regulatory-facts" && method === "PUT") {
      const current = this.facts.get(incidentId)!;
      const next = { ...current };
      const when = (value: unknown) => (typeof value === "string" && value ? value : null);
      if ("noticed_at" in body) next.noticed_at = when(body.noticed_at);
      if ("aware_at" in body) next.aware_at = when(body.aware_at);
      if ("cert_in_category" in body) next.cert_in_category = (body.cert_in_category as string | null) ?? null;
      if ("personal_data_involved" in body) next.personal_data_involved = Boolean(body.personal_data_involved);
      if (next.cert_in_category !== null && !CERT_IN_CATEGORIES.includes(next.cert_in_category)) return invalid("Choose a listed CERT-In category");
      if (next.noticed_at && Date.parse(next.noticed_at) < Date.parse(next.detected_at)) return invalid("The noticed time cannot be earlier than the detected time");
      if (next.personal_data_involved && !next.aware_at) return invalid("Record when you became aware before marking personal data involved");
      this.facts.set(incidentId, next);
      return json(this.payload(incidentId));
    }

    const filingRoute = match[4];
    if (filingRoute && method === "POST") {
      const entry = this.clocks(incidentId).find(clock => clock.rule_code === filingRoute);
      if (!entry) return fail("not_found", `No clock ${filingRoute} on this incident`, 404);
      if (!["filed", "extension", "not_required"].includes(String(body.kind))) return invalid("Choose filed, extension or not required");
      if (body.kind === "extension" && !body.extended_due_at) return invalid("An extension needs the new due time");
      const key = `${incidentId}:${filingRoute}`;
      const stamp = this.iso(Date.now());
      this.filings.set(key, [...(this.filings.get(key) ?? []), {
        id: this.nextFilingId++, kind: body.kind as Filing["kind"],
        filed_at: body.kind === "filed" ? (typeof body.filed_at === "string" && body.filed_at ? body.filed_at : stamp) : null,
        reference: typeof body.reference === "string" ? body.reference : "", note: typeof body.note === "string" ? body.note : "",
        extended_due_at: body.kind === "extension" ? String(body.extended_due_at) : null, recorded_by: actor.id, created_at: stamp,
      }]);
      return json(this.payload(incidentId), 201);
    }
    return fail("method_not_allowed", "Method not allowed", 405);
  };
}
