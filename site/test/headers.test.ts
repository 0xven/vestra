import { describe, expect, it } from "vitest";
import { renderHeadersFile, securityHeaders } from "../config/headers";

describe("securityHeaders", () => {
  it("is strict by default", () => {
    const h = securityHeaders({ analytics: false });
    expect(h["Content-Security-Policy"]).toBe(
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    );
    expect(h["Strict-Transport-Security"]).toBe("max-age=31536000");
    expect(h["X-Content-Type-Options"]).toBe("nosniff");
    expect(h["Referrer-Policy"]).toBe("strict-origin-when-cross-origin");
    expect(h["Permissions-Policy"]).toBe("camera=(), microphone=(), geolocation=()");
    expect(h["Content-Security-Policy"]).not.toContain("unsafe-inline");
  });

  it("widens only script-src and connect-src when analytics is on", () => {
    const off = securityHeaders({ analytics: false })["Content-Security-Policy"] ?? "";
    const on = securityHeaders({ analytics: true })["Content-Security-Policy"] ?? "";
    expect(on).toContain("script-src 'self' https://static.cloudflareinsights.com;");
    expect(on).toContain("connect-src 'self' https://cloudflareinsights.com;");
    expect(on.replace(" https://static.cloudflareinsights.com", "").replace(" https://cloudflareinsights.com", "")).toBe(off);
  });

  it("renders a _headers file applying to every path", () => {
    const text = renderHeadersFile(securityHeaders({ analytics: false }));
    expect(text.startsWith("/*\n  ")).toBe(true);
    expect(text).toContain("  Content-Security-Policy: default-src 'self'");
  });
});
