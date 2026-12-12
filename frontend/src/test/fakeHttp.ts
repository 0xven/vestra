/**
 * The response shape every in-memory API stand-in returns.
 *
 * Five fakes each held a verbatim copy of these two helpers. One copy means the
 * fakes cannot drift from each other on what an error body looks like.
 */

export const json = (payload: unknown, status = 200) =>
  new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });

export const fail = (code: string, message: string, status: number) =>
  json({ error: code, message }, status);
