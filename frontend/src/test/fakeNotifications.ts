/**
 * In-memory `GET /api/v1/notifications`.
 *
 * Built from whichever sibling fakes serve this app, the way the server builds
 * it from the registers (`src/appstore/notifications.py`): it reads the same
 * list endpoints the pages read, as the acting person, gates each source on the
 * same permission, and keeps only what is waiting on them. A harness without a
 * given fake simply has no items of that kind; nothing here is invented.
 *
 * `combinedFetch` and the design preview both wire it in front of their
 * handlers, so every harness gets the route. Kept free of `vitest` imports so
 * the design preview can load it.
 */

import { VENDOR_FILE_KIND_LABELS } from "../lib/appApi";
import type {
  AccessRequest, Audit, EvidenceDocument, Finding, Notification, Policy, Risk, SecurityTask, Session, Vendor,
} from "../lib/appApi";
import { fail, json } from "./fakeHttp";

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;
type Assignment = { id: number; title: string; version: string; due_at: string | null; acknowledged_at: string | null };

const ROUTE = /\/api\/v1\/notifications(\?.*)?$/;
const RANK: Record<Notification["severity"], number> = { overdue: 0, due_soon: 1, open: 2 };
const OPEN_REQUEST_STATES = new Set(["open", "rejected"]);

const isPast = (stamp: string | null) => !!stamp && Date.parse(stamp) < Date.now();
const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? "" : "s"}`;

function item(
  kind: Notification["kind"], id: string | number, title: string, detail: string, href: string,
  dueAt: string | null, severity: Notification["severity"],
): Notification {
  return { id: `${kind}:${id}`, kind, title, detail, href, due_at: dueAt, severity };
}

/** Sorted the way the server sorts: overdue first, then by due date, undated last. */
export function orderNotifications(items: Notification[]): Notification[] {
  return [...items].sort((a, b) =>
    RANK[a.severity] - RANK[b.severity]
    || Number(a.due_at === null) - Number(b.due_at === null)
    || (a.due_at ?? "").localeCompare(b.due_at ?? "")
    || a.kind.localeCompare(b.kind)
    || a.title.localeCompare(b.title));
}

export function notificationsHandler(handlers: readonly FetchLike[]): FetchLike {
  return async (input, init) => {
    const url = String(input);
    if (!ROUTE.test(url) || (init?.method ?? "GET").toUpperCase() !== "GET") {
      return fail("not_found", `No route for ${url}`, 404);
    }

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
    if (!session || !me) return fail("unauthenticated", "Sign in to see what needs you", 401);
    const held = new Set(session.actor.permissions ?? []);
    const can = (...keys: string[]) => keys.every(key => held.has(key));
    const items: Notification[] = [];

    if (can("tasks:read") || can("tasks:read_own")) {
      const payload = await read<{ tasks: SecurityTask[] }>(`/api/v1/tasks?user_id=${encodeURIComponent(me)}`);
      for (const task of payload?.tasks ?? []) {
        if (task.status !== "open" || task.user_id !== me) continue;
        items.push(item("task", task.id, task.title, `Security task, ${task.category.replace(/_/g, " ")}`,
          "/my-tasks", task.due_at, task.is_overdue ? "overdue" : "open"));
      }
    }
    if (can("policies:acknowledge")) {
      const payload = await read<{ policy_assignments: Assignment[] }>(`/api/v1/people/${encodeURIComponent(me)}/workload`);
      for (const row of payload?.policy_assignments ?? []) {
        if (row.acknowledged_at) continue;
        items.push(item("attestation", row.id, `Accept ${row.title}`, `Policy assigned to you, version ${row.version}`,
          "/my-tasks", row.due_at, isPast(row.due_at) ? "overdue" : "open"));
      }
    }
    if (can("policies:read")) {
      const payload = await read<{ policies: Policy[] }>("/api/v1/policies");
      for (const policy of payload?.policies ?? []) {
        if (policy.status !== "needs_review" || policy.owner_user_id !== me) continue;
        items.push(item("policy_review", policy.id, `Review ${policy.title}`, "Policy you own, review due", "/policies", null, "overdue"));
      }
    }
    if (can("documents:read")) {
      const payload = await read<{ documents: EvidenceDocument[] }>("/api/v1/documents");
      for (const document of payload?.documents ?? []) {
        if (document.owner_user_id !== me) continue;
        const days = document.days_until_expiry;
        if (document.effective_status === "expired") {
          const ago = days !== null && days < 0 ? ` ${plural(-days, "day")} ago` : "";
          items.push(item("document", document.id, `Renew ${document.title}`, `Evidence you own, expired${ago}`,
            "/documents", document.expires_at, "overdue"));
        } else if (document.is_expiring) {
          items.push(item("document", document.id, `Renew ${document.title}`,
            `Evidence you own, expires ${days ? `in ${plural(days, "day")}` : "today"}`, "/documents", document.expires_at, "due_soon"));
        }
      }
    }
    if (can("vendors:read")) {
      const payload = await read<{ vendors: Vendor[] }>("/api/v1/vendors");
      for (const vendor of payload?.vendors ?? []) {
        const owns = vendor.security_owner_user_id === me || vendor.business_owner_user_id === me;
        if (!owns || vendor.status === "terminated") continue;
        if (vendor.review_overdue) {
          items.push(item("vendor_review", vendor.id, `Review vendor ${vendor.name}`,
            `Vendor you own, review overdue by ${plural(-(vendor.days_until_review ?? 0), "day")}`,
            "/vendors", vendor.next_review_at, "overdue"));
        }
        for (const file of vendor.files) {
          const days = file.days_until_expiry;
          if (file.superseded || days === null || (file.validity !== "expired" && file.validity !== "expiring")) continue;
          const state = file.validity === "expired" ? `expired ${plural(-days, "day")} ago`
            : days ? `expires in ${plural(days, "day")}` : "expires today";
          items.push(item("vendor_document", file.id, `Renew ${file.title} from ${vendor.name}`,
            `${VENDOR_FILE_KIND_LABELS[file.kind]} for a vendor you own, ${state}`, "/vendors", file.valid_until,
            file.validity === "expired" ? "overdue" : "due_soon"));
        }
      }
    }
    if (can("risks:read", "risks:approve")) {
      const payload = await read<{ risks: Risk[] }>("/api/v1/risks");
      for (const risk of payload?.risks ?? []) {
        if (risk.status !== "in_review" || risk.owner_user_id === me) continue;
        items.push(item("risk_approval", risk.id, `${risk.code} awaiting your approval`, risk.scenario, "/risks", null, "open"));
      }
    }
    if (can("access:read", "access:approve")) {
      const payload = await read<{ requests: AccessRequest[] }>("/api/v1/access-requests");
      for (const request of payload?.requests ?? []) {
        if (request.status !== "pending") continue;
        items.push(item("access_request", request.id, `Decide access for ${request.requester_name}`,
          `${request.resource}, ${request.organization || "no organization given"}`, "/access-requests", null, "open"));
      }
    }
    if (can("audits:read")) {
      const decide = can("requests:approve");
      const payload = await read<{ audits: Audit[] }>("/api/v1/audits");
      for (const audit of payload?.audits ?? []) {
        for (const request of audit.requests) {
          if (request.status === "submitted" && decide) {
            items.push(item("information_request", request.id, `Decide ${request.code} ${request.title}`,
              `${audit.name}, evidence submitted for a decision`, "/audits", null, "open"));
          } else if (request.owner_user_id === me && OPEN_REQUEST_STATES.has(request.status)) {
            const state = request.status === "rejected" ? "evidence rejected, attach new evidence" : "needs evidence";
            items.push(item("information_request", request.id, `${request.code} ${request.title}`, `${audit.name}, ${state}`,
              "/audits", request.due_at, isPast(request.due_at) ? "overdue" : "open"));
          }
        }
      }
    }
    if (can("vulnerabilities:read")) {
      const payload = await read<{ findings: Finding[] }>("/api/v1/vulnerabilities");
      for (const finding of payload?.findings ?? []) {
        if (finding.owner_user_id !== me || finding.sla_state !== "breached") continue;
        items.push(item("vulnerability", finding.id, `Remediate ${finding.identifier}`,
          `${finding.title}, ${finding.severity} severity, ${plural(-(finding.days_remaining ?? 0), "day")} past its ${finding.sla_days} day window`,
          "/vulnerabilities", finding.sla_due_at, "overdue"));
      }
    }

    const ordered = orderNotifications(items);
    return json({
      items: ordered,
      counts: { total: ordered.length, overdue: ordered.filter(entry => entry.severity === "overdue").length },
    });
  };
}
