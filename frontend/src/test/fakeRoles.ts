/**
 * In-memory stand-in for the roles API (KLR-080 phase 4), plus the registry the
 * session fake reads, so a role change made through the Users fake shows up
 * in the next session fetch the way it does against the real server.
 *
 * The catalog and the system roles are fixtures generated from the backend
 * (`permissionCatalog.json`, `rolePermissions.json`); a backend test fails if
 * either drifts. Kept free of `vitest` imports so the design preview can load it.
 */

import catalog from "./permissionCatalog.json";
import rolePermissions from "./rolePermissions.json";
import { fail, json } from "./fakeHttp";

interface FakeCustomRole {
  key: string; name: string; description: string; permissions: string[]; created_at: string; updated_at: string;
}

const SYSTEM: Record<string, string[]> = rolePermissions;
const NOW = "2026-09-30T10:00:00Z";
const custom = new Map<string, FakeCustomRole>();
const assigned = new Map<string, string>();

export function resetFakeRoles(): void {
  custom.clear();
  assigned.clear();
}

/** What a role grants: a system role from the fixture, else a stored custom role. */
export function permissionsForRole(role: string): string[] {
  return SYSTEM[role] ?? custom.get(role)?.permissions ?? [];
}

export function roleNameFor(role: string): string {
  return catalog.system_roles.find(entry => entry.key === role)?.name ?? custom.get(role)?.name ?? role;
}

/** The role a fake user holds now, after any change made through a fake. */
export function currentRole(userId: string, fallback: string): string {
  return assigned.get(userId) ?? fallback;
}

export function assignRole(userId: string, role: string): void {
  assigned.set(userId, role);
}

export function isKnownRole(role: string): boolean {
  return role in SYSTEM || custom.has(role);
}

/** Seeds a custom role directly, for tests that need one to exist already. */
export function addFakeCustomRole(key: string, name: string, permissions: string[]): void {
  custom.set(key, { key, name, description: "", permissions: [...permissions].sort(), created_at: NOW, updated_at: NOW });
}

type Actor = { id: string; role: string };
type People = Array<{ id: string; role: string }>;

export class FakeRolesApi {
  constructor(private readonly people: () => People) {}

  private shape(actor: Actor, key: string, name: string, description: string, permissions: string[], system: boolean) {
    const held = new Set(permissionsForRole(currentRole(actor.id, actor.role)));
    const beyond = permissions.some(permission => !held.has(permission));
    const manage = held.has("roles:manage");
    const members = this.people().filter(person => currentRole(person.id, person.role) === key).length;
    const gate = (...checks: Array<[boolean, string]>) => {
      const failed = checks.find(([blocked]) => blocked);
      return failed ? { allowed: false, reason: failed[1] } : { allowed: true, reason: "" };
    };
    const noManage: [boolean, string] = [!manage, "Your role cannot manage roles"];
    const tooStrong: [boolean, string] = [beyond, "It grants permissions you do not hold"];
    return {
      key, name, description, permissions: [...permissions].sort(), is_system: system, member_count: members,
      created_at: system ? null : NOW, updated_at: system ? null : NOW,
      can: {
        assign: gate(tooStrong),
        edit: gate(noManage, [system, "System roles cannot be changed. Duplicate it instead."], tooStrong),
        delete: gate(noManage, [system, "System roles cannot be deleted"], tooStrong,
          [members > 0, `Held by ${members} ${members === 1 ? "person" : "people"}. Move them to another role first.`]),
        duplicate: gate(noManage, tooStrong),
      },
    };
  }

  private list(actor: Actor) {
    return [
      ...catalog.system_roles.map(role => this.shape(actor, role.key, role.name, role.description, SYSTEM[role.key] ?? [], true)),
      ...[...custom.values()].sort((a, b) => a.name.localeCompare(b.name))
        .map(role => this.shape(actor, role.key, role.name, role.description, role.permissions, false)),
    ];
  }

  private create(actor: Actor, body: Record<string, unknown>) {
    const name = String(body.name ?? "").trim();
    if (!name) return fail("validation_failed", "A role needs a name", 422);
    if (catalog.system_roles.some(role => role.name.toLowerCase() === name.toLowerCase() || role.key === name.toLowerCase())) {
      return fail("validation_failed", `'${name}' is a built-in role. Choose another name.`, 422);
    }
    if ([...custom.values()].some(role => role.name.toLowerCase() === name.toLowerCase())) {
      return fail("validation_failed", `A role named '${name}' already exists`, 422);
    }
    const permissions = Array.isArray(body.permissions) ? body.permissions.map(String) : [];
    const key = name.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "") || "role";
    custom.set(key, { key, name, description: String(body.description ?? ""), permissions: [...new Set(permissions)].sort(), created_at: NOW, updated_at: NOW });
    const role = custom.get(key)!;
    return json({ role: this.shape(actor, key, role.name, role.description, role.permissions, false) }, 201);
  }

  /** Returns null when the request is not a roles route. */
  handle(url: string, method: string, body: Record<string, unknown>, actor: Actor): Response | null {
    if (/\/api\/v1\/permissions$/.test(url) && method === "GET") return json({ resources: catalog.resources });
    if (/\/api\/v1\/roles$/.test(url) && method === "GET") return json({ roles: this.list(actor) });

    const manage = permissionsForRole(currentRole(actor.id, actor.role)).includes("roles:manage");
    const refuse = () => fail("forbidden", `Role '${actor.role}' lacks permission 'roles:manage'`, 403);
    if (/\/api\/v1\/roles$/.test(url) && method === "POST") return manage ? this.create(actor, body) : refuse();

    const duplicate = url.match(/\/api\/v1\/roles\/([^/?]+)\/duplicate$/);
    if (duplicate && method === "POST") {
      if (!manage) return refuse();
      const source = this.list(actor).find(role => role.key === decodeURIComponent(duplicate[1]!));
      if (!source) return fail("not_found", "No such role", 404);
      return this.create(actor, { name: body.name || `${source.name} (custom)`, description: source.description, permissions: source.permissions });
    }

    const one = url.match(/\/api\/v1\/roles\/([^/?]+)$/);
    if (one && (method === "PATCH" || method === "DELETE")) {
      if (!manage) return refuse();
      const key = decodeURIComponent(one[1]!);
      if (key in SYSTEM) return fail("conflict", "System roles cannot be changed. Duplicate it as a custom role instead.", 409);
      const role = custom.get(key);
      if (!role) return fail("not_found", `No role '${key}'`, 404);
      if (method === "DELETE") {
        const members = this.people().filter(person => currentRole(person.id, person.role) === key).length;
        if (members > 0) return fail("conflict", `Role '${role.name}' is held by ${members} people. Move them to another role first.`, 409);
        custom.delete(key);
        return json({ deleted: key });
      }
      if (typeof body.name === "string") role.name = body.name.trim();
      if (typeof body.description === "string") role.description = body.description;
      if (Array.isArray(body.permissions)) role.permissions = [...new Set(body.permissions.map(String))].sort();
      return json({ role: this.shape(actor, key, role.name, role.description, role.permissions, false) });
    }
    return null;
  }
}
