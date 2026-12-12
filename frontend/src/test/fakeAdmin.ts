/**
 * In-memory stand-in for the administration API: user management, the
 * organization profile, read-only SSO visibility, and the audit log.
 *
 * Enforces the same rules the server does: every write is admin-only, and the
 * last active admin can neither be demoted nor deactivated.
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";
import { assignRole, isKnownRole, roleNameFor } from "./fakeRoles";

/** An SSO provider as `config.yaml` declares it, minus endpoints and secrets. */
export interface FakeSsoProviderConfig {
  id: string;
  label: string;
  allow_signup?: boolean;
  role_mapping?: { groups_claim?: string; rules?: Array<{ group: string; role: string }>; default_role?: string };
}

/** Mirrors `auth.role_mapping_plan`: each role is checked against the org's
 * roles, and an unknown one is flagged as skipped. */
function shapeRoleMapping(mapping: FakeSsoProviderConfig["role_mapping"]) {
  if (!mapping) return null;
  const ref = (role: string, what: string) => isKnownRole(role)
    ? { role, role_name: roleNameFor(role), valid: true, problem: "" }
    : { role, role_name: role, valid: false, problem: `${what} names '${role}', which is not a role in this workspace` };
  return {
    groups_claim: mapping.groups_claim ?? "groups",
    rules: (mapping.rules ?? []).map((rule, index) => ({ group: rule.group, ...ref(rule.role, `Rule ${index + 1}`) })),
    default_role: mapping.default_role === undefined ? null : ref(mapping.default_role, "default_role"),
    problems: [] as string[],
  };
}

interface FakeAuditEvent {
  id: number; at: string; actor_user_id: string | null; actor_name: string; action: string;
  entity_type: string; entity_id: string; summary: string; detail: unknown;
}

const NOW = "2026-08-24T10:00:00Z";

interface FakeConnectorRow {
  provider_id: string; config: Record<string, unknown>; secret_set: boolean; secret_hint: string | null;
}

const DECLARED_PROVIDERS = [
  "entra", "github", "cloudflare", "aws", "okta", "gws", "jira", "slack",
  "gcp", "azure", "digitalocean", "vercel", "kubernetes",
  "auth0", "jumpcloud", "onelogin", "gitlab", "bitbucket", "circleci",
  "fastly", "datadog", "sentry", "snyk", "crowdstrike", "sentinelone",
  "wiz", "kandji", "jamf", "bamboohr", "rippling",
  "linear", "pagerduty", "snowflake", "mongodb_atlas", "stripe", "mcp",
];

type ConnectorChangeListener = (providerId: string, row: FakeConnectorRow) => void;

export class FakeAdminApi {
  private users = FAKE_USERS.map(user => ({ ...user }));
  private orgSettings: {
    company_name: string;
    legal_entity: string;
    primary_domain: string;
    support_email: string;
    timezone: string;
    policy_profile: Record<string, string>;
    onboarding_dismissed_at: string | null;
  } = {
    company_name: "",
    legal_entity: "",
    primary_domain: "",
    support_email: "",
    timezone: "",
    policy_profile: {},
    onboarding_dismissed_at: null,
  };
  private ssoProviders: FakeSsoProviderConfig[] = [];
  private events: FakeAuditEvent[] = [];
  private nextEventId = 1;
  private connectors: Record<string, FakeConnectorRow> = Object.fromEntries(
    DECLARED_PROVIDERS.map(providerId => [providerId, { provider_id: providerId, config: {}, secret_set: false, secret_hint: null }]),
  );
  private connectorChangeListener: ConnectorChangeListener | null = null;
  readonly calls: string[] = [];

  setConnectorChangeListener(listener: ConnectorChangeListener | null) {
    this.connectorChangeListener = listener;
  }

  seedConnectorCredentials(providerId: string, config: Record<string, unknown>, secretHint: string | null) {
    this.connectors[providerId] = {
      provider_id: providerId,
      config: { ...config },
      secret_set: Boolean(secretHint),
      secret_hint: secretHint,
    };
  }

  // The auditor is not in the managed user list, but must still be recognised
  // as the actor, or it would fall through to the admin and pass admin checks.
  private user(id: string | null) {
    return this.users.find(person => person.id === id) ?? (id === FAKE_AUDITOR.id ? FAKE_AUDITOR : this.users[0]!);
  }

  private record(action: string, entityType: string, entityId: string, actor: { id: string; name: string }, summary: string) {
    this.events.unshift({
      id: this.nextEventId++, at: NOW, actor_user_id: actor.id, actor_name: actor.name,
      action, entity_type: entityType, entity_id: entityId, summary, detail: {},
    });
  }

  /** Declares SSO providers, as editing config.yaml and restarting would. */
  setSsoProviders(providers: FakeSsoProviderConfig[]) {
    this.ssoProviders = providers.map(provider => ({ ...provider }));
  }

  private activeAdminCount(excludeId?: string) {
    return this.users.filter(user => user.role === "admin" && user.active && user.id !== excludeId).length;
  }

  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    this.calls.push(`${method} ${url}`);
    const actor = this.user(readActingAs());
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    const requireAdmin = () => actor.role === "admin";

    if (/\/users(\?.*)?$/.test(url) && method === "GET") {
      return json({ users: this.users });
    }

    if (/\/admin\/users$/.test(url) && method === "POST") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      if (!String(body.name ?? "").trim()) return fail("validation_failed", "A user needs a name", 422);
      if (!String(body.email ?? "").includes("@")) return fail("validation_failed", "A user needs a valid email address", 422);
      if (this.users.some(user => user.email === body.email)) {
        return fail("validation_failed", "A user with that email already exists", 422);
      }
      const id = String(body.name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
      const created = { id, name: String(body.name), email: String(body.email), role: String(body.role ?? "employee"), title: String(body.title ?? ""), active: 1, origin: "user" };
      this.users.push(created);
      this.record("admin.user_create", "user", id, actor, `Added ${created.name}`);
      return json({ user: created }, 201);
    }

    const updateMatch = url.match(/\/admin\/users\/([^/?]+)$/);
    if (updateMatch && method === "PATCH") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      const target = this.user(decodeURIComponent(updateMatch[1]!));
      const demoting = "role" in body && target.role === "admin" && body.role !== "admin";
      const deactivating = "active" in body && target.role === "admin" && !body.active;
      if ((demoting || deactivating) && this.activeAdminCount(target.id) === 0) {
        return fail("conflict", "This is the last active admin. Promote another admin first.", 409);
      }
      if ("role" in body) {
        if (!isKnownRole(String(body.role))) return fail("validation_failed", `Unknown role '${String(body.role)}'`, 422);
        target.role = String(body.role);
        assignRole(target.id, target.role);
      }
      if ("active" in body) target.active = body.active ? 1 : 0;
      if ("title" in body) target.title = String(body.title);
      this.record("admin.user_update", "user", target.id, actor, "Updated");
      return json({ user: target });
    }

    const passwordMatch = url.match(/\/admin\/users\/([^/?]+)\/password$/);
    if (passwordMatch && method === "POST") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      if (String(body.password ?? "").length < 8) return fail("validation_failed", "Password must be at least 8 characters", 422);
      const target = this.user(decodeURIComponent(passwordMatch[1]!));
      this.record("admin.user_password_set", "user", target.id, actor, "Set a password");
      return json({ user: target });
    }

    if (/\/admin\/org-settings$/.test(url) && method === "GET") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      return json({ org_settings: this.orgSettings });
    }
    if (/\/admin\/org-settings$/.test(url) && method === "PATCH") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      const nextPolicyProfile =
        body.policy_profile && typeof body.policy_profile === "object" && !Array.isArray(body.policy_profile)
          ? { ...this.orgSettings.policy_profile, ...(body.policy_profile as Record<string, string>) }
          : this.orgSettings.policy_profile;
      this.orgSettings = { ...this.orgSettings, ...body, policy_profile: nextPolicyProfile };
      this.record("admin.org_settings_update", "org_settings", "1", actor, "Updated organization profile");
      return json({ org_settings: this.orgSettings });
    }

    if (/\/admin\/sso-providers$/.test(url) && method === "GET") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      return json({
        providers: this.ssoProviders.map(provider => ({
          id: provider.id,
          label: provider.label,
          authorize_endpoint: `https://idp.example.test/${provider.id}/authorize`,
          token_endpoint: `https://idp.example.test/${provider.id}/token`,
          userinfo_endpoint: `https://idp.example.test/${provider.id}/userinfo`,
          redirect_uri: `http://127.0.0.1:5173/api/v1/auth/sso/${provider.id}/callback`,
          allow_signup: provider.allow_signup ?? false,
          role_mapping: shapeRoleMapping(provider.role_mapping),
        })),
      });
    }

    if (/\/audit-events(\?.*)?$/.test(url) && method === "GET") {
      return json({ events: this.events });
    }

    if (/\/admin\/connectors$/.test(url) && method === "GET") {
      return json({ connectors: DECLARED_PROVIDERS.map(providerId => this.connectors[providerId]) });
    }

    const connectorMatch = url.match(/\/admin\/connectors\/([^/?]+)$/);
    if (connectorMatch && method === "PUT") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      const providerId = decodeURIComponent(connectorMatch[1]!);
      const row = this.connectors[providerId] ?? { provider_id: providerId, config: {}, secret_set: false, secret_hint: null };
      row.config = body.config ?? {};
      if (typeof body.secret === "string" && body.secret) {
        row.secret_set = true;
        row.secret_hint = body.secret.slice(-4);
      }
      this.connectors[providerId] = row;
      this.connectorChangeListener?.(providerId, { ...row, config: { ...row.config } });
      this.record("connectors.set_credentials", "connector_credentials", providerId, actor, `Updated ${providerId} connector credentials`);
      return json({ connector: row });
    }
    if (connectorMatch && method === "DELETE") {
      if (!requireAdmin()) return fail("forbidden", `Role '${actor.role}' cannot manage administration`, 403);
      const providerId = decodeURIComponent(connectorMatch[1]!);
      const cleared: FakeConnectorRow = { provider_id: providerId, config: {}, secret_set: false, secret_hint: null };
      this.connectors[providerId] = cleared;
      this.connectorChangeListener?.(providerId, { ...cleared, config: {} });
      this.record("connectors.clear_credentials", "connector_credentials", providerId, actor, `Cleared ${providerId} connector credentials`);
      return new Response(null, { status: 204 });
    }

    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
