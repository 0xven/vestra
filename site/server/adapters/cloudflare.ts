// Cloudflare Worker entry. Only /api/* runs this script (wrangler.toml
// run_worker_first); everything else is served from static assets.
//
// Secrets (never committed): RESEND_API_KEY, CONTACT_TO.
// Variable: CONTACT_FROM. Binding: REQUEST_LIMITER (Workers rate limiting).
// Local `wrangler dev`: copy .dev.vars.example to .dev.vars (gitignored).
import { handle, type Deps } from "../core/requestHandler";

export interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  RESEND_API_KEY?: string;
  CONTACT_TO?: string;
  CONTACT_FROM?: string;
  ALLOW_LOCAL_ORIGINS?: string;
  REQUEST_LIMITER?: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

const DEFAULT_FROM = "Vestra website <noreply@vestra.example>";
const ALLOWED_ORIGINS: ReadonlySet<string> = new Set(["https://vestra.example", "https://www.vestra.example"]);

export function buildDeps(env: Env): Deps {
  const { RESEND_API_KEY: apiKey, CONTACT_TO: to } = env;
  const deps: Deps = {
    rateLimit: async (key) => {
      if (!env.REQUEST_LIMITER) return true;
      const { success } = await env.REQUEST_LIMITER.limit({ key });
      return success;
    },
    allowedOrigins: ALLOWED_ORIGINS,
    allowLocalOrigins: env.ALLOW_LOCAL_ORIGINS === "true",
    clientKey: (req) => req.headers.get("CF-Connecting-IP") ?? "unknown",
    now: () => new Date(),
  };
  if (apiKey && to) {
    deps.sendEmail = async ({ subject, text, replyTo }) => {
      try {
        const response = await fetch("https://api.resend.com/emails", {
          method: "POST",
          headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
          body: JSON.stringify({ from: env.CONTACT_FROM || DEFAULT_FROM, to: [to], reply_to: replyTo, subject, text }),
        });
        if (!response.ok) console.error(`request: Resend returned status ${response.status}`);
        return response.ok;
      } catch {
        console.error("request: Resend request failed (network)");
        return false;
      }
    };
  }
  return deps;
}

export async function fetchHandler(request: Request, env: Env): Promise<Response> {
  const { pathname } = new URL(request.url);
  if (pathname === "/api" || pathname.startsWith("/api/")) return handle(request, buildDeps(env));
  return env.ASSETS.fetch(request);
}

export default { fetch: fetchHandler };
