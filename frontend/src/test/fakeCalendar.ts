/**
 * In-memory `GET /api/v1/calendar?from=&to=`.
 *
 * Built from whichever sibling fakes serve this app, the way the server builds
 * it from the registers (`src/appstore/calendar.py`): it reads the same list
 * endpoints the pages read, as the acting person, gates each source on the
 * same permission, and places only records that carry a real date. A harness
 * without a given fake simply has no events of that kind; nothing is invented.
 *
 * `combinedFetch` and the design preview both wire it in front of their
 * handlers, the same way they wire `fakeNotifications.ts`. Kept free of
 * `vitest` imports so the design preview can load it.
 */

import type {
  AccessRequest, Audit, CalendarEvent, CalendarKind, CalendarStatus, EvidenceDocument, Finding, Policy,
  SecurityTask, Session, Vendor,
} from "../lib/appApi";
import { CALENDAR_KINDS } from "../lib/appApi";
import type { Milestone } from "../lib/programApi";
import { fail, json } from "./fakeHttp";

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

const ROUTE = /\/api\/v1\/calendar(\?.*)?$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const MAX_RANGE_DAYS = 400;
const OPEN_REQUEST_STATES = new Set(["open", "rejected"]);
// `roadmap.DUE_SOON_DAYS`: inside this many days an open milestone is due soon.
const MILESTONE_DUE_SOON_DAYS = 14;
const KIND_RANK = new Map<CalendarKind, number>(CALENDAR_KINDS.map((kind, index) => [kind, index]));

const isPast = (stamp: string | null) => !!stamp && Date.parse(stamp) < Date.now();
const utcToday = () => new Date().toISOString().slice(0, 10);

function dayOf(stamp: string | null | undefined): string | null {
  const day = String(stamp ?? "").slice(0, 10);
  return DAY.test(day) && !Number.isNaN(Date.parse(`${day}T00:00:00Z`)) ? day : null;
}

/** The same refusals, and the same wording, as `calendar.parse_range`. */
function parseRange(url: string): { from: string; to: string } | Response {
  const query = new URLSearchParams(url.split("?")[1] ?? "");
  const bound = (name: "from" | "to"): string | Response => {
    const text = (query.get(name) ?? "").trim();
    if (!text) return fail("validation_failed", `'${name}' is required, as a date like 2026-10-01`, 422);
    if (!DAY.test(text)) return fail("validation_failed", `'${name}' must be a date like 2026-10-01`, 422);
    const parsed = new Date(`${text}T00:00:00Z`);
    if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== text) {
      return fail("validation_failed", `'${name}' is not a real calendar date`, 422);
    }
    return text;
  };
  const from = bound("from");
  if (from instanceof Response) return from;
  const to = bound("to");
  if (to instanceof Response) return to;
  if (to < from) return fail("validation_failed", "'to' must be on or after 'from'", 422);
  const span = Math.round((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / 86_400_000) + 1;
  if (span > MAX_RANGE_DAYS) {
    return fail("validation_failed", `A range can cover at most ${MAX_RANGE_DAYS} days, counting both ends. This one covers ${span}.`, 422);
  }
  return { from, to };
}

export function calendarHandler(handlers: readonly FetchLike[]): FetchLike {
  return async (input, init) => {
    const url = String(input);
    if (!ROUTE.test(url) || (init?.method ?? "GET").toUpperCase() !== "GET") {
      return fail("not_found", `No route for ${url}`, 404);
    }
    const range = parseRange(url);
    if (range instanceof Response) return range;
    const { from, to } = range;

    const read = async <Payload>(path: string): Promise<Payload | null> => {
      for (const handler of handlers) {
        const response = await handler(path, { method: "GET" });
        if (response.status === 404) continue;
        return response.ok ? await response.json() as Payload : null;
      }
      return null;
    };

    const session = await read<Session>("/api/v1/session");
    const me = session?.actor.user_id;
    if (!session || !me) return fail("unauthenticated", "Sign in to continue", 401);
    const held = new Set(session.actor.permissions ?? []);
    const can = (key: string) => held.has(key);
    const today = utcToday();
    const events: CalendarEvent[] = [];
    const kinds: CalendarKind[] = [];

    const place = (kind: CalendarKind, id: string | number, title: string, stamp: string | null | undefined,
                   href: string, status: CalendarStatus, owner: string | null | undefined, part = "") => {
      const day = dayOf(stamp);
      if (!day || day < from || day > to) return;
      events.push({ id: `${kind}:${id}${part ? `:${part}` : ""}`, kind, title, date: day, href, status, owner_name: owner ?? null });
    };

    if (can("policies:read")) {
      kinds.push("policy_review");
      const payload = await read<{ policies: Policy[] }>("/api/v1/policies");
      for (const policy of payload?.policies ?? []) {
        if (policy.status === "archived") continue;
        const late = policy.status === "needs_review" || isPast(policy.next_review_at);
        place("policy_review", policy.id, `Review ${policy.title}`, policy.next_review_at, "/policies",
          late ? "overdue" : "upcoming", policy.owner_name);
      }
    }
    if (can("documents:read")) {
      kinds.push("document_expiry");
      const payload = await read<{ documents: EvidenceDocument[] }>("/api/v1/documents");
      for (const document of payload?.documents ?? []) {
        if (document.status !== "current" && document.status !== "expired") continue;
        const status = document.effective_status === "expired" ? "overdue" : document.is_expiring ? "due_soon" : "upcoming";
        place("document_expiry", document.id, `${document.title} expires`, document.expires_at, "/documents", status, document.owner_name);
      }
    }
    if (can("vendors:read")) {
      kinds.push("vendor_review");
      const payload = await read<{ vendors: Vendor[] }>("/api/v1/vendors");
      for (const vendor of payload?.vendors ?? []) {
        if (vendor.status === "terminated") continue;
        place("vendor_review", vendor.id, `Review vendor ${vendor.name}`, vendor.next_review_at, "/vendors",
          vendor.review_overdue ? "overdue" : "upcoming", vendor.security_owner_name ?? vendor.business_owner_name);
      }
    }
    if (can("tasks:read") || can("tasks:read_own")) {
      kinds.push("task");
      const all = can("tasks:read");
      const payload = await read<{ tasks: SecurityTask[] }>(all ? "/api/v1/tasks" : `/api/v1/tasks?user_id=${encodeURIComponent(me)}`);
      for (const task of payload?.tasks ?? []) {
        if (task.status !== "open" || (!all && task.user_id !== me)) continue;
        place("task", task.id, task.title, task.due_at, task.user_id === me ? "/my-tasks" : "/personnel",
          task.is_overdue ? "overdue" : "upcoming", task.user_name);
      }
    }
    if (can("audits:read")) {
      kinds.push("audit", "information_request");
      const payload = await read<{ audits: Audit[] }>("/api/v1/audits");
      for (const audit of payload?.audits ?? []) {
        for (const [part, stamp, wording] of [["start", audit.period_start, "begins"], ["end", audit.period_end, "ends"]] as const) {
          const day = dayOf(stamp);
          place("audit", audit.id, `${audit.name} period ${wording}`, stamp, "/audits",
            day && day < today ? "past" : "upcoming", audit.lead_name, part);
        }
        for (const request of audit.requests) {
          if (!OPEN_REQUEST_STATES.has(request.status)) continue;
          place("information_request", request.id, `${request.code} ${request.title}`, request.due_at, "/audits",
            isPast(request.due_at) ? "overdue" : "upcoming", request.owner_name);
        }
      }
    }
    if (can("access:read")) {
      kinds.push("access_expiry");
      const payload = await read<{ requests: AccessRequest[] }>("/api/v1/access-requests");
      for (const request of payload?.requests ?? []) {
        if (request.status !== "approved") continue;
        const status = request.effective_status === "expired" ? "past" : request.is_expiring ? "due_soon" : "upcoming";
        place("access_expiry", request.id, `Access for ${request.requester_name} ends (${request.resource})`,
          request.expires_at, "/access-requests", status, null);
      }
    }
    if (can("vulnerabilities:read")) {
      kinds.push("vulnerability");
      const payload = await read<{ findings: Finding[] }>("/api/v1/vulnerabilities");
      const grade: Partial<Record<Finding["sla_state"], CalendarStatus>> = { breached: "overdue", due_soon: "due_soon", on_track: "upcoming" };
      for (const finding of payload?.findings ?? []) {
        const status = grade[finding.sla_state];
        if ((finding.status !== "open" && finding.status !== "in_progress") || !status) continue;
        place("vulnerability", finding.id, `Remediate ${finding.identifier}, ${finding.title}`, finding.sla_due_at,
          "/vulnerabilities", status, finding.owner_name);
      }
    }
    if (can("roadmap:read")) {
      kinds.push("milestone");
      const payload = await read<{ milestones: Milestone[] }>("/api/v1/roadmap");
      for (const milestone of payload?.milestones ?? []) {
        if (milestone.status === "complete" || milestone.days_until_due === null) continue;
        // `roadmap.due_state`: the date alone, whatever else holds the milestone up.
        const days = milestone.days_until_due;
        const status = days < 0 ? "overdue" : days <= MILESTONE_DUE_SOON_DAYS ? "due_soon" : "upcoming";
        place("milestone", milestone.id, milestone.title, milestone.due_date, "/roadmap", status, milestone.owner_name);
      }
    }

    // The SOC 2 registers: offered as kinds under their own read permissions. The fake does not place
    // their dates (the server derives an incident limit and a cadence from rules the fakes do not model).
    for (const [permission, kind] of [
      ["incidents:read", "incident"], ["continuity:read", "continuity_exercise"],
      ["access_reviews:read", "access_review"], ["soc2:read", "soc2_program"],
    ] as const) {
      if (can(permission)) kinds.push(kind);
    }

    events.sort((a, b) => a.date.localeCompare(b.date)
      || (KIND_RANK.get(a.kind) ?? 0) - (KIND_RANK.get(b.kind) ?? 0)
      || a.title.localeCompare(b.title)
      || a.id.localeCompare(b.id));
    return json({ events, kinds });
  };
}
