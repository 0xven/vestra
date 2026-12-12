// Security headers, defined once. scripts/gen-headers.ts writes them to dist/_headers,
// which Workers static assets apply to every asset response. Cloudflare Web Analytics
// (cookieless) widens script-src and connect-src, and only when enabled.
const ANALYTICS_SCRIPT = "https://static.cloudflareinsights.com";
const ANALYTICS_CONNECT = "https://cloudflareinsights.com";

export function securityHeaders(opts: { analytics: boolean }): Record<string, string> {
  const csp = [
    "default-src 'self'",
    `script-src 'self'${opts.analytics ? ` ${ANALYTICS_SCRIPT}` : ""}`,
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src 'self'${opts.analytics ? ` ${ANALYTICS_CONNECT}` : ""}`,
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "object-src 'none'",
  ].join("; ");
  return {
    "Content-Security-Policy": csp,
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  };
}

/** Cloudflare `_headers` file: one rule for every path. */
export function renderHeadersFile(headers: Record<string, string>): string {
  const lines = Object.entries(headers).map(([k, v]) => `  ${k}: ${v}`);
  return `/*\n${lines.join("\n")}\n`;
}
