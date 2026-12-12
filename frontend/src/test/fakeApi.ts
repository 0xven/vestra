/**
 * In-memory stand-in for the NullExpert application API.
 *
 * Mirrors the real response shapes so the Zod schemas in `appApi.ts` validate
 * against it, and enforces the same lifecycle rules so tests exercise real
 * refusals (403 on segregation of duties, 409 on deleting a published policy)
 * rather than hand-written error fixtures.
 *
 * Every call builds a FRESH Response. A single shared Response can only have
 * its body read once, which silently breaks any test where two components read.
 */

import { FakeRolesApi, currentRole, permissionsForRole, resetFakeRoles, roleNameFor } from "./fakeRoles";
import { fail, json } from "./fakeHttp";
import { calendarHandler } from "./fakeCalendar";
import { handleMvpRequest, resetMvpFake } from "./fakeMvp";
import { handleWave2Request, resetWave2Fake } from "./fakeWave2";
import { notificationsHandler } from "./fakeNotifications";
import { readActingAs } from "./actingAs";

interface FakeUser { id: string; name: string; email: string; role: string; title: string; active: number; origin: string }

interface FakeVersion {
  id: number; policy_id: string; version: string; body: string; change_note: string;
  created_at: string; approved_at: string | null; published_at: string | null;
  author_id: string | null; author_name: string | null; approver_name: string | null;
}

const NOW = "2026-08-20T10:00:00Z";

export const FAKE_USERS: FakeUser[] = [
  { id: "venkatesh", name: "Venkatesh C", email: "v@example.test", role: "admin", title: "CISO", active: 1, origin: "sample" },
  { id: "alex-kennedy", name: "Alex Kennedy", email: "a@example.test", role: "approver", title: "Compliance Lead", active: 1, origin: "sample" },
  { id: "priya-raman", name: "Priya Raman", email: "p@example.test", role: "owner", title: "Security Engineer", active: 1, origin: "sample" },
  { id: "ben-aldridge", name: "Ben Aldridge", email: "b@example.test", role: "employee", title: "Account Manager", active: 1, origin: "sample" },
];

/** Read-only external auditor. Kept out of FAKE_USERS so assignment counts in existing tests stay put. */
export const FAKE_AUDITOR: FakeUser = { id: "quinn-auditor", name: "Quinn Auditor", email: "q@example.test", role: "auditor", title: "External auditor", active: 1, origin: "sample" };

export class FakePolicyApi {
  private policies = new Map<string, Record<string, unknown>>();
  private versions: FakeVersion[] = [];
  private assignments: Array<Record<string, unknown>> = [];
  private events: Array<Record<string, unknown>> = [];
  private nextVersionId = 1;
  private nextAssignmentId = 1;
  private nextEventId = 1;
  /** Requests observed, so tests can assert invalidation actually refetched. */
  readonly calls: string[] = [];

  private readonly roles = new FakeRolesApi(() => [...FAKE_USERS, FAKE_AUDITOR]);

  constructor(seed: Array<{ title: string; status: string; owner?: string }> = []) {
    // One FakePolicyApi per rendered app, so this is where role state starts over.
    resetFakeRoles();
    resetMvpFake();
    resetWave2Fake();
    for (const item of seed) {
      this.insert(item.title, item.owner ?? "security", item.status);
    }
  }

  private user(id: string | null) {
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private insert(title: string, ownerId: string, status: string) {
    const id = title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    const version: FakeVersion = {
      id: this.nextVersionId++, policy_id: id, version: "1", body: `Body of ${title}`,
      change_note: "Initial draft", created_at: NOW,
      approved_at: status === "draft" || status === "in_review" ? null : NOW,
      published_at: status === "published" || status === "needs_review" ? NOW : null,
      author_id: ownerId, author_name: this.user(ownerId).name,
      approver_name: status === "draft" || status === "in_review" ? null : "Alex Kennedy",
    };
    this.versions.push(version);
    if (version.published_at) {
      for (const person of FAKE_USERS) {
        this.assignments.push({
          id: this.nextAssignmentId++, policy_id: id, policy_version_id: version.id, user_id: person.id,
          user_name: person.name, user_email: person.email, user_role: person.role, version: "1",
          assigned_at: NOW, due_at: NOW, acknowledged_at: person.id === "venkatesh" ? NOW : null,
        });
      }
    }
    this.policies.set(id, {
      id, slug: id, title, summary: "", owner_user_id: ownerId, status,
      review_cadence_months: 12, next_review_at: version.published_at ? "2027-08-20T10:00:00Z" : null,
      archived_at: null, origin: "sample", created_at: NOW, updated_at: NOW, controls: [],
    });
    return id;
  }

  private latest(policyId: string) {
    return [...this.versions].reverse().find(version => version.policy_id === policyId) ?? null;
  }

  private publishedVersion(policyId: string) {
    return [...this.versions].reverse().find(version => version.policy_id === policyId && version.published_at) ?? null;
  }

  private permission(allowed: boolean, reason = "") {
    return { allowed, reason };
  }

  private shape(policyId: string): Record<string, unknown> {
    const policy = this.policies.get(policyId)!;
    const current = this.latest(policyId);
    const published = this.publishedVersion(policyId);
    const rows = this.assignments.filter(row => row.policy_id === policyId);
    const done = rows.filter(row => row.acknowledged_at).length;
    const status = policy["status"] as string;
    const hasBody = Boolean((current?.body ?? "").trim());
    const from = (allowed: string[], reason: string) =>
      status === "archived" ? this.permission(false, "Policy is archived")
        : allowed.includes(status) ? this.permission(true) : this.permission(false, reason);

    return {
      ...policy,
      owner_name: this.user(policy["owner_user_id"] as string).name,
      version: `v${current?.version ?? "0"}`,
      published_version: published ? `v${published.version}` : null,
      body: current?.body ?? "",
      change_note: current?.change_note ?? "",
      author_name: current?.author_name ?? null,
      approved_by_name: current?.approver_name ?? null,
      approved_at: current?.approved_at ?? null,
      published_at: published?.published_at ?? null,
      assignment_total: rows.length,
      assignment_acknowledged: done,
      acceptance_percent: rows.length ? Math.round((done / rows.length) * 100) : 0,
      can: {
        edit: from(["draft", "needs_review", "published", "approved"], `Not available from state '${status}'`),
        submit: !hasBody && status === "draft"
          ? this.permission(false, "Add policy content before submitting for review")
          : from(["draft", "needs_review"], `Not available from state '${status}'`),
        approve: from(["in_review"], `Not available from state '${status}'`),
        publish: from(["approved"], `Not available from state '${status}'`),
        archive: from(["draft", "in_review", "approved", "published", "needs_review"], "Already archived"),
        delete: status === "draft" && !published
          ? this.permission(true)
          : this.permission(false, "Only an unpublished draft can be deleted. Archive instead."),
      },
    };
  }

  private record(action: string, policyId: string, actor: FakeUser, summary: string) {
    this.events.unshift({
      id: this.nextEventId++, at: NOW, actor_user_id: actor.id, actor_name: actor.name,
      action, entity_type: "policy", entity_id: policyId, summary, detail: {},
    });
  }

  /** Drop-in replacement for global fetch. */
  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    this.calls.push(`${method} ${url}`);
    const actor = this.user(readActingAs());
    const body = init?.body ? JSON.parse(String(init.body)) : {};

    if (url.endsWith("/api/v1/session")) {
      const role = currentRole(actor.id, actor.role);
      return json({
        actor: { user_id: actor.id, name: actor.name, role, role_name: roleNameFor(role), permissions: permissionsForRole(role) },
        users: FAKE_USERS, authentication: "session", notice: "",
      });
    }

    const roleResponse = this.roles.handle(url, method, body, actor);
    if (roleResponse) return roleResponse;

    const listMatch = url.match(/\/api\/v1\/policies(\?.*)?$/);
    if (listMatch && method === "GET") {
      const includeArchived = String(listMatch[1] ?? "").includes("archived=1");
      const all = [...this.policies.keys()].map(id => this.shape(id))
        .filter(policy => includeArchived || policy["status"] !== "archived");
      return json({ policies: all, sample_counts: { users: FAKE_USERS.length, policies: all.length } });
    }
    if (listMatch && method === "POST") {
      if (actor.role === "employee") return fail("forbidden", `Role '${actor.role}' cannot create policies`, 403);
      if (!String(body.title ?? "").trim()) return fail("validation_failed", "A policy needs a title", 422);
      const id = this.insert(String(body.title), String(body.owner_user_id ?? actor.id), "draft");
      const created = this.latest(id)!;
      created.approved_at = null;
      created.published_at = null;
      created.approver_name = null;
      this.record("policy.create", id, actor, `Created policy '${body.title}'`);
      return json({ policy: this.shape(id) }, 201);
    }

    const action = url.match(/\/api\/v1\/policies\/([^/?]+)\/(submit|approve|publish|archive|restore|versions|assignments|audit)/);
    const single = url.match(/\/api\/v1\/policies\/([^/?]+)$/);
    const ack = url.match(/\/api\/v1\/policy-assignments\/(\d+)\/acknowledge/);
    const policyId = action?.[1] ?? single?.[1];

    if (ack && method === "POST") {
      const row = this.assignments.find(item => item.id === Number(ack[1]));
      if (!row) return fail("not_found", "No such assignment", 404);
      if (row.user_id !== actor.id) return fail("forbidden", "Only the assigned person can acknowledge this policy", 403);
      if (row.acknowledged_at) return fail("conflict", "Already acknowledged", 409);
      row.acknowledged_at = NOW;
      this.record("policy.acknowledge", String(row.policy_id), actor, "Acknowledged");
      return json({ policy: this.shape(String(row.policy_id)) });
    }

    if (!policyId || !this.policies.has(policyId)) return fail("not_found", "No such policy", 404);
    const policy = this.policies.get(policyId)!;
    const current = this.latest(policyId)!;

    if (action?.[2] === "audit" && method === "GET") {
      return json({ events: this.events.filter(event => event.entity_id === policyId) });
    }
    if (action?.[2] === "versions" && method === "GET") {
      return json({
        versions: this.versions.filter(version => version.policy_id === policyId).reverse().map(version => ({
          id: version.id, policy_id: version.policy_id, version: version.version, body: version.body,
          change_note: version.change_note, created_at: version.created_at, approved_at: version.approved_at,
          published_at: version.published_at, author_name: version.author_name, approver_name: version.approver_name,
        })),
      });
    }
    if (action?.[2] === "versions" && method === "POST") {
      const version: FakeVersion = {
        id: this.nextVersionId++, policy_id: policyId, version: String(Number(current.version) + 1),
        body: String(body.body ?? ""), change_note: String(body.change_note ?? ""), created_at: NOW,
        approved_at: null, published_at: null, author_id: actor.id, author_name: actor.name, approver_name: null,
      };
      this.versions.push(version);
      policy["status"] = "draft";
      this.record("policy.version.create", policyId, actor, "Saved a new revision");
      return json({ policy: this.shape(policyId) }, 201);
    }
    if (action?.[2] === "assignments" && method === "GET") {
      return json({ assignments: this.assignments.filter(row => row.policy_id === policyId) });
    }
    if (action?.[2] === "assignments" && method === "POST") {
      for (const userId of body.user_ids ?? []) {
        if (this.assignments.some(row => row.policy_id === policyId && row.user_id === userId)) continue;
        const person = this.user(userId);
        this.assignments.push({
          id: this.nextAssignmentId++, policy_id: policyId, policy_version_id: current.id, user_id: person.id,
          user_name: person.name, user_email: person.email, user_role: person.role, version: current.version,
          assigned_at: NOW, due_at: NOW, acknowledged_at: null,
        });
      }
      this.record("policy.assign", policyId, actor, "Assigned people");
      return json({ assignments: this.assignments.filter(row => row.policy_id === policyId), policy: this.shape(policyId) }, 201);
    }

    if (action?.[2] === "submit" && method === "POST") {
      if (policy["status"] !== "draft" && policy["status"] !== "needs_review") {
        return fail("conflict", `Cannot submit a policy in state '${policy["status"]}'`, 409);
      }
      if (!current.body.trim()) return fail("validation_failed", "Add policy content before submitting for review", 422);
      policy["status"] = "in_review";
      this.record("policy.submit", policyId, actor, "Submitted for review");
      return json({ policy: this.shape(policyId) });
    }
    if (action?.[2] === "approve" && method === "POST") {
      if (!["admin", "approver"].includes(actor.role)) {
        return fail("forbidden", `Role '${actor.role}' cannot approve policies. An approver or admin must review this.`, 403);
      }
      if (policy["status"] !== "in_review") return fail("conflict", `Cannot approve a policy in state '${policy["status"]}'`, 409);
      if (current.author_id === actor.id) {
        return fail("forbidden", "You authored this revision. Segregation of duties requires a different approver.", 403);
      }
      current.approved_at = NOW;
      current.approver_name = actor.name;
      policy["status"] = "approved";
      this.record("policy.approve", policyId, actor, `Approved by ${actor.name}`);
      return json({ policy: this.shape(policyId) });
    }
    if (action?.[2] === "publish" && method === "POST") {
      if (policy["status"] !== "approved") return fail("conflict", "Only an approved revision can be published", 409);
      current.published_at = NOW;
      policy["status"] = "published";
      policy["next_review_at"] = "2027-08-20T10:00:00Z";
      for (const person of FAKE_USERS) {
        if (this.assignments.some(row => row.policy_version_id === current.id && row.user_id === person.id)) continue;
        this.assignments.push({
          id: this.nextAssignmentId++, policy_id: policyId, policy_version_id: current.id, user_id: person.id,
          user_name: person.name, user_email: person.email, user_role: person.role, version: current.version,
          assigned_at: NOW, due_at: NOW, acknowledged_at: null,
        });
      }
      this.record("policy.publish", policyId, actor, `Published by ${actor.name}`);
      return json({ policy: this.shape(policyId) });
    }
    if (action?.[2] === "archive" && method === "POST") {
      policy["status"] = "archived";
      policy["archived_at"] = NOW;
      this.record("policy.archive", policyId, actor, `Archived by ${actor.name}`);
      return json({ policy: this.shape(policyId) });
    }
    if (action?.[2] === "restore" && method === "POST") {
      policy["status"] = this.publishedVersion(policyId) ? "published" : "draft";
      policy["archived_at"] = null;
      this.record("policy.restore", policyId, actor, `Restored by ${actor.name}`);
      return json({ policy: this.shape(policyId) });
    }

    if (single && method === "DELETE") {
      if (policy["status"] !== "draft" || this.publishedVersion(policyId)) {
        return fail("conflict", `Only an unpublished draft can be deleted. Archive '${policyId}' instead to keep its history.`, 409);
      }
      this.policies.delete(policyId);
      this.versions = this.versions.filter(version => version.policy_id !== policyId);
      this.record("policy.delete", policyId, actor, "Deleted draft policy");
      return json({ deleted: policyId });
    }
    if (single && method === "PATCH") {
      Object.assign(policy, body);
      this.record("policy.update", policyId, actor, "Updated");
      return json({ policy: this.shape(policyId) });
    }
    if (single && method === "GET") return json({ policy: this.shape(policyId) });

    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** Routes app-API calls to the fake and everything else to `fallback`. */
export function fakeFetch(api: FakePolicyApi, fallback?: (url: string) => Response) {
  return combinedFetch([api.handler], fallback);
}

/**
 * Tries each handler in order and uses the first that does not 404.
 * Lets a policy fake and a compliance fake serve one app without either
 * needing to know about the other. The notification center and the calendar go
 * first: both are derived from the other handlers' records, so every harness
 * serves them.
 */
export function combinedFetch(handlers: FetchLike[], fallback?: (url: string) => Response) {
  resetMvpFake();
  resetWave2Fake();
  const mvpFallback: FetchLike = async (url, init) => {
    const method = (init?.method ?? "GET").toUpperCase();
    const res = handleMvpRequest(method, url, init?.body);
    return res ?? fail("not_found", `No fake MVP route for ${method} ${url}`, 404);
  };
  const wave2Fallback: FetchLike = async (url, init) => {
    const method = (init?.method ?? "GET").toUpperCase();
    const res = handleWave2Request(method, url, init?.body);
    return res ?? fail("not_found", `No fake Wave 2 route for ${method} ${url}`, 404);
  };
  const routed = [notificationsHandler(handlers), calendarHandler(handlers), ...handlers, mvpFallback, wave2Fallback];
  return async (input: unknown, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    if (url.includes("/api/v1/")) {
      for (const handler of routed) {
        const response = await handler(url, init);
        if (response.status !== 404) return response;
      }
      return new Response(JSON.stringify({ error: "not_found", message: `No fake route for ${url}` }), {
        status: 404, headers: { "Content-Type": "application/json" },
      });
    }
    if (fallback) return fallback(url);
    throw new Error(`unmocked request: ${url}`);
  };
}
