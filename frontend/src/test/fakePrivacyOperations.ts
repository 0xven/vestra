// Session-local preview. Keep only opaque principal references in the records.
import { readActingAs } from "./actingAs";
import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { currentRole, permissionsForRole } from "./fakeRoles";
import type { RightsRequest } from "../lib/privacyApi";

type Status = RightsRequest["status"];
const steps: Record<Status, Status[]> = {
  received: ["verifying", "rejected"],
  verifying: ["in_progress", "rejected"],
  in_progress: ["fulfilled", "rejected"],
  fulfilled: [],
  rejected: [],
};
type Version = {
  version: number;
  language_code: string;
  body: string;
  body_sha256: string;
  created_by: string;
  created_by_name: string;
  created_at: string;
};
type Notice = { id: number; title: string; description: string; versions: Version[] };
type ConsentEvent = {
  id: number;
  notice_id: number;
  notice_version: number;
  principal_ref: string;
  kind: string;
  purpose: string;
  recorded_at: string;
};
const hex = (buffer: ArrayBuffer) =>
  Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");

export class FakePrivacyOperations {
  private days = 30;
  private rows: RightsRequest[] = [];
  private notices: Notice[] = [];
  private events: ConsentEvent[] = [];
  private key?: Promise<CryptoKey>;
  private async principal(subject: string) {
    this.key ??= crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return hex(
      await crypto.subtle.sign("HMAC", await this.key, new TextEncoder().encode(subject.trim().normalize("NFC"))),
    );
  }
  private consent(ref: string) {
    const history = this.events.filter((e) => e.principal_ref === ref).reverse();
    const notices = this.notices.flatMap((n) => {
      const latest = history.find((e) => e.notice_id === n.id);
      return latest
        ? [
            {
              notice_id: n.id,
              notice_title: n.title,
              state: latest.kind,
              notice_version: latest.notice_version,
              purpose: latest.purpose,
            },
          ]
        : [];
    });
    return { principal_ref: ref, notices, history };
  }
  handler = async (input: string, init?: RequestInit) => {
    const url = new URL(input, "http://localhost");
    const path = url.pathname.replace(/^\/api\/v1\/privacy\//, "");
    const missing = () => fail("not_found", "Unknown privacy record", 404);
    if (!/^(rights-requests|notices|settings|consent-events|consent)(\/|$)/.test(path)) return missing();
    const method = init?.method ?? "GET";
    const person = [...FAKE_USERS, FAKE_AUDITOR].find((u) => u.id === readActingAs()) ?? FAKE_USERS[0]!;
    if (
      !permissionsForRole(currentRole(person.id, person.role)).includes(
        method === "GET" ? "privacy_rights:read" : "privacy_rights:manage",
      )
    )
      return fail("forbidden", "Permission required", 403);
    const data = JSON.parse(String(init?.body ?? "{}"));
    const invalid = () => fail("validation_error", "Check the submitted fields", 422);
    const now = new Date();
    if (path === "settings") {
      if (method === "PUT") {
        if (
          !Number.isInteger(data.rights_response_days) ||
          data.rights_response_days < 1 ||
          data.rights_response_days > 365
        )
          return invalid();
        this.days = data.rights_response_days;
      }
      return json({
        settings: { rights_response_days: this.days, basis: "Organization policy, not the legal maximum" },
      });
    }
    if (path === "rights-requests" && method === "POST") {
      if (!data.subject_id?.trim()) return invalid();
      const received = data.received_at ? Date.parse(data.received_at) : now.getTime();
      if (!Number.isFinite(received) || received > now.getTime()) return invalid();
      const due = received + this.days * 86400000;
      const ref = await this.principal(data.subject_id);
      const id = this.rows.length + 1;
      const row: RightsRequest = {
        id,
        reference: `DSR-${String(id).padStart(4, "0")}`,
        status: "received",
        kind: data.kind,
        summary: data.summary,
        principal_ref: ref,
        allowed_next: steps.received,
        owner_name: null,
        due_at: new Date(due).toISOString(),
        due_basis: "Organization policy window, not the legal maximum",
        is_overdue: due < now.getTime(),
        days_until_due: Math.round((due - now.getTime()) / 8640000) / 10,
      };
      this.rows.unshift(row);
      return json({ request: row }, 201);
    }
    if (path === "rights-requests") {
      const status = url.searchParams.get("status"),
        kind = url.searchParams.get("kind"),
        overdue = url.searchParams.get("overdue");
      return json({
        requests: this.rows.filter(
          (r) =>
            (!status || r.status === status) &&
            (!kind || r.kind === kind) &&
            (!overdue || r.is_overdue === (overdue === "true")),
        ),
        summary: {
          open: this.rows.filter((r) => r.allowed_next.length).length,
          overdue: this.rows.filter((r) => r.is_overdue).length,
        },
      });
    }
    if (path.startsWith("rights-requests/")) {
      const row = this.rows.find((r) => r.id === Number(path.split("/")[1]));
      if (!row) return missing();
      if (method === "PATCH") {
        const status: Status = data.status;
        if (!row.allowed_next.includes(status)) return fail("conflict", "Transition unavailable", 409);
        if (
          (status === "fulfilled" && !data.proof_note?.trim()) ||
          (status === "rejected" && !data.rejection_reason?.trim())
        )
          return invalid();
        Object.assign(row, {
          status,
          allowed_next: steps[status],
          proof_note: data.proof_note,
          rejection_reason: data.rejection_reason,
        });
        if (!row.allowed_next.length) {
          row.is_overdue = false;
          row.days_until_due = null;
        }
      }
      return json({ request: row });
    }
    if (path === "notices") {
      if (method === "GET")
        return json({ notices: this.notices.map((n) => ({ ...n, version_count: n.versions.length })) });
      const notice: Notice = {
        id: this.notices.length + 1,
        title: data.title,
        description: data.description,
        versions: [],
      };
      this.notices.push(notice);
      return json({ notice: { ...notice, version_count: 0 } }, 201);
    }
    if (path.startsWith("notices/")) {
      const n = this.notices.find((n) => n.id === Number(path.split("/")[1]));
      if (!n) return missing();
      if (path.endsWith("/versions") && method === "POST") {
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(data.body));
        const version: Version = {
          version: n.versions.length + 1,
          body: data.body,
          language_code: data.language_code,
          body_sha256: hex(digest),
          created_by: person.id,
          created_by_name: person.id,
          created_at: now.toISOString(),
        };
        n.versions.unshift(version);
        return json({ version }, 201);
      }
      return json({ notice: { ...n, version_count: n.versions.length } });
    }
    if (path === "consent-events" && method === "POST") {
      const n = this.notices.find((n) => n.id === data.notice_id);
      if (!n?.versions.some((v) => v.version === data.notice_version) || !data.subject_id?.trim())
        return invalid();
      const ref = await this.principal(data.subject_id);
      const event = {
        id: this.events.length + 1,
        notice_id: n.id,
        notice_version: data.notice_version,
        principal_ref: ref,
        kind: data.kind,
        purpose: data.purpose,
        recorded_at: now.toISOString(),
      };
      this.events.push(event);
      return json({ event, consent: this.consent(ref) }, 201);
    }
    if (path.startsWith("consent/") && method === "GET") return json({ consent: this.consent(path.slice(8)) });
    return missing();
  };
}
