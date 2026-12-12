// Portable request handler: Web-standard APIs only. Adapters (Cloudflare, ...)
// supply Deps. Nothing is stored; the only side effect is sendEmail.
import { findClaim } from "../../src/data/derived";
import { emailSubject, emailText } from "./emailText";
import { validateSiteRequest } from "./validation";

export interface Deps {
  /** Absent when the deployment is not configured to send email. */
  sendEmail?(msg: { subject: string; text: string; replyTo: string }): Promise<boolean>;
  rateLimit(key: string): Promise<boolean>;
  allowedOrigins: ReadonlySet<string>;
  allowLocalOrigins: boolean;
  clientKey(req: Request): string;
  now(): Date;
}

const MAX_BODY_BYTES = 8 * 1024;
const LOCAL_ORIGIN_RE = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/;

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...extra },
  });
}

function fail(status: number, error: string, extra: Record<string, string> = {}): Response {
  return json(status, { ok: false, error }, extra);
}

const isRoadmapItem = (id: string): boolean => {
  const claim = findClaim(id);
  return claim !== undefined && claim.tier !== "live";
};

async function handleRequest(request: Request, deps: Deps): Promise<Response> {
  if (request.method !== "POST") return fail(405, "Method not allowed.", { Allow: "POST" });

  const origin = request.headers.get("Origin") ?? "";
  if (!deps.allowedOrigins.has(origin) && !(deps.allowLocalOrigins && LOCAL_ORIGIN_RE.test(origin))) {
    return fail(403, "Forbidden.");
  }

  const contentType = (request.headers.get("Content-Type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (contentType !== "application/json") return fail(415, "Content-Type must be application/json.");

  const declared = Number(request.headers.get("Content-Length") ?? "0");
  if (declared > MAX_BODY_BYTES) return fail(413, "Request is too large.");
  const bodyText = await request.text();
  if (new TextEncoder().encode(bodyText).length > MAX_BODY_BYTES) return fail(413, "Request is too large.");

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return fail(400, "Request body is not valid JSON.");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return fail(400, "Request body must be a JSON object.");
  }

  if (!(await deps.rateLimit(deps.clientKey(request)))) {
    return fail(429, "Too many requests. Please wait a minute and try again.", { "Retry-After": "60" });
  }

  const record = parsed as Record<string, unknown>;
  const honeypot = record["website"];
  if (typeof honeypot === "string" ? honeypot.trim() !== "" : honeypot !== undefined && honeypot !== null && honeypot !== "") {
    return json(200, { ok: true });
  }

  const result = validateSiteRequest(record, isRoadmapItem);
  if (!result.ok) return json(400, { ok: false, error: "Please check the highlighted fields.", fields: result.fields });

  if (!deps.sendEmail) {
    console.error("request: email delivery is not configured");
    return fail(503, "The form is not configured yet.");
  }

  const v = result.value;
  let sent = false;
  try {
    sent = await deps.sendEmail({
      subject: emailSubject(v),
      text: emailText(v, deps.now().toISOString(), request.headers.get("CF-IPCountry")),
      replyTo: v.email,
    });
  } catch {
    sent = false;
  }
  if (!sent) return fail(502, "We could not send your request. Please try again in a few minutes.");
  return json(200, { ok: true });
}

export async function handle(request: Request, deps: Deps): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (pathname === "/api/request") return handleRequest(request, deps);
  return fail(404, "Not found.");
}
