/**
 * Who the fakes treat as signed in, for tests only.
 *
 * The real app resolves this from a session cookie (see `authApi.ts`); the
 * fakes have no cookie jar, so tests set it directly instead. Replaces the
 * old localStorage-backed "acting as" switcher now that there is no
 * X-NullExpert-Actor header to read.
 */

import rolePermissions from "./rolePermissions.json";
import { vi } from "vitest";

// The actor state itself lives in a vitest-free module so the fakes can also
// back the dev-only design preview in a real browser.
export { readActingAs, writeActingAs } from "./actingAs";

/**
 * A valid `/api/v1/session` response, for tests that render `<App/>` with a
 * hand-rolled `fetch` mock rather than the `Fake*Api` classes. `App.tsx` gates
 * every route behind a successful session fetch, so any such mock needs this
 * even when the test is really exercising something else.
 */
export const FAKE_SESSION_RESPONSE = {
  actor: { user_id: "venkatesh", name: "Venkatesh C", role: "admin", permissions: rolePermissions.admin },
  users: [{ id: "venkatesh", name: "Venkatesh C", email: "venkatesh@example.test", role: "admin", title: "CISO", active: 1, origin: "sample" }],
  authentication: "session",
  notice: "",
};

function sessionResponse(): Response {
  return new Response(JSON.stringify(FAKE_SESSION_RESPONSE), { status: 200, headers: { "Content-Type": "application/json" } });
}

/** Wraps a fetch mock implementation so /api/v1/session always resolves. */
export function withSession(fetchImpl: (input: string, init?: RequestInit) => Promise<Response>) {
  return vi.fn((input: string, init?: RequestInit) => {
    if (String(input).endsWith("/api/v1/session")) return Promise.resolve(sessionResponse());
    return fetchImpl(input, init);
  });
}
