import { useQuery } from "@tanstack/react-query";
import { appQueryKeys, fetchSession } from "./appApi";

/**
 * Client-side gating is cosmetic: the server checks every request (KLR-080).
 * This only decides what to show. A session with no `permissions` list (an
 * older server, a hand-rolled test mock) is treated as unrestricted so the UI
 * never hides something on missing information; the server still answers 403.
 */
export type Permissions = ReadonlySet<string> | null;

export function toPermissions(list: readonly string[] | undefined): Permissions {
  return list ? new Set(list) : null;
}

/**
 * For code that already holds the session: false while it is still loading
 * (controls stay disabled until the server has said who this is), otherwise
 * `canAny` over the session's permission list.
 */
export function actorCan(
  session: { actor: { permissions?: readonly string[] | undefined } } | undefined,
  ...keys: string[]
): boolean {
  if (!session) return false;
  return canAny(toPermissions(session.actor.permissions), ...keys);
}

/** True when any one of the keys is held. */
export function canAny(permissions: Permissions, ...keys: string[]): boolean {
  if (permissions === null || keys.length === 0) return true;
  return keys.some(key => permissions.has(key));
}

/**
 * What each destination needs, matched by longest path prefix; any one key is
 * enough. A path with no entry needs only a session. Mirrors the read table in
 * docs/design/plans/2026-09-29-authorization-phase3.md.
 */
export const ROUTE_REQUIRES: ReadonlyArray<readonly [string, readonly string[]]> = [
  ["/dashboard", ["evidence:read"]],
  ["/monitoring", ["evidence:read"]],
  ["/tests", ["evidence:read"]],
  ["/roadmap", ["roadmap:read"]],
  // Any signed-in user, as the route is AUTHENTICATED: each register's dates
  // appear only when the caller may read that register (calendar.py).
  ["/calendar", []],
  ["/reports", ["reports:read"]],
  ["/frameworks", ["frameworks:read"]],
  ["/controls", ["controls:read"]],
  ["/common-controls", ["controls:read"]],
  ["/policies", ["policies:read"]],
  ["/policy-builder", ["policies:write"]],
  ["/documents", ["documents:read"]],
  ["/audits", ["audits:read", "audits:review_assigned"]],
  ["/trust-center", ["trust_center:read"]],
  ["/questionnaires", ["questionnaires:read"]],
  ["/answer-library", ["answers:read"]],
  ["/risks", ["risks:read"]],
  ["/vulnerabilities", ["vulnerabilities:read"]],
  ["/vendors", ["vendors:read"]],
  ["/ai-inventory", ["ai_systems:read"]],
  ["/privacy/rights", ["privacy_rights:read"]],
  ["/privacy/notices", ["privacy_rights:read"]],
  ["/privacy", ["privacy:read"]],
  ["/assets", ["assets:read"]],
  ["/personnel", ["people:read"]],
  ["/integrations", ["integrations:read"]],
  ["/integrations/mcp", ["integrations:read"]],
  ["/my-tasks", ["tasks:read", "tasks:read_own"]],
  ["/access-requests", ["access:read"]],
  ["/soc2", ["soc2:read"]],
  ["/monitors", ["monitors:read"]],
  ["/incidents", ["incidents:read", "incidents:report"]],
  ["/regulatory-clocks", ["regulatory:read"]],
  ["/continuity", ["continuity:read"]],
  ["/access-reviews", ["access_reviews:read"]],
  ["/admin/users", ["users:manage"]],
  ["/admin/sso", ["org_settings:manage"]],
  ["/admin/organization", ["org_settings:manage"]],
  ["/admin/audit-log", ["audit_log:read"]],
  ["/admin/connectors", ["connectors:manage"]],
  ["/admin/roles", ["roles:manage"]],
];

export function canVisit(permissions: Permissions, path: string): boolean {
  let best: readonly string[] | null = null;
  let bestLength = -1;
  for (const [prefix, keys] of ROUTE_REQUIRES) {
    if ((path === prefix || path.startsWith(prefix + "/")) && prefix.length > bestLength) {
      best = keys;
      bestLength = prefix.length;
    }
  }
  return best === null || canAny(permissions, ...best);
}

export function usePermissions() {
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const permissions = toPermissions(session.data?.actor.permissions);
  return {
    permissions,
    can: (...keys: string[]) => canAny(permissions, ...keys),
    canVisit: (path: string) => canVisit(permissions, path),
  };
}
