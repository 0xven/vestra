import { describe, expect, it } from "vitest";
import { handle, type Deps } from "../server/core/requestHandler";
import { fetchHandler } from "../server/adapters/cloudflare";

interface Sent {
  subject: string;
  text: string;
  replyTo: string;
}

function makeDeps(over: Partial<Deps> = {}, result = true) {
  const sent: Sent[] = [];
  const deps: Deps = {
    sendEmail: async (m) => {
      sent.push(m);
      return result;
    },
    rateLimit: async () => true,
    allowedOrigins: new Set(["https://vestra.example"]),
    allowLocalOrigins: false,
    clientKey: () => "k",
    now: () => new Date("2026-10-08T12:00:00Z"),
    ...over,
  };
  return { deps, sent };
}

const good = { kind: "pilot", name: "Ada", email: "ada@acme.example", company: "Acme" };

function req(body: unknown, init: { method?: string; origin?: string | null; type?: string; path?: string; raw?: string } = {}) {
  const headers: Record<string, string> = { "Content-Type": init.type ?? "application/json" };
  if (init.origin !== null) headers["Origin"] = init.origin ?? "https://vestra.example";
  return new Request(`https://vestra.example${init.path ?? "/api/request"}`, {
    method: init.method ?? "POST",
    headers,
    body: init.method === "GET" ? undefined : (init.raw ?? JSON.stringify(body)),
  });
}

describe("handle", () => {
  it("405 on GET", async () => {
    const { deps } = makeDeps();
    expect((await handle(req(null, { method: "GET" }), deps)).status).toBe(405);
  });

  it("403 on a foreign origin, with no send", async () => {
    const { deps, sent } = makeDeps();
    const r = await handle(req(good, { origin: "https://evil.example" }), deps);
    expect(r.status).toBe(403);
    expect(sent).toHaveLength(0);
  });

  it("403 on missing origin; local origin only when allowed", async () => {
    const { deps } = makeDeps();
    expect((await handle(req(good, { origin: null }), deps)).status).toBe(403);
    expect((await handle(req(good, { origin: "http://localhost:4321" }), deps)).status).toBe(403);
    const { deps: local } = makeDeps({ allowLocalOrigins: true });
    expect((await handle(req(good, { origin: "http://localhost:4321" }), local)).status).toBe(200);
    expect((await handle(req(good, { origin: "http://localhost.evil.example" }), local)).status).toBe(403);
  });

  it("415 on text/plain", async () => {
    const { deps } = makeDeps();
    expect((await handle(req(good, { type: "text/plain" }), deps)).status).toBe(415);
  });

  it("413 on a 9 KB body", async () => {
    const { deps } = makeDeps();
    expect((await handle(req({ ...good, message: "x".repeat(9 * 1024) }), deps)).status).toBe(413);
  });

  it("400 on invalid JSON or non-object", async () => {
    const { deps } = makeDeps();
    expect((await handle(req(null, { raw: "{nope" }), deps)).status).toBe(400);
    expect((await handle(req(null, { raw: "[1]" }), deps)).status).toBe(400);
  });

  it("429 with Retry-After when rate limited", async () => {
    const { deps, sent } = makeDeps({ rateLimit: async () => false });
    const r = await handle(req(good), deps);
    expect(r.status).toBe(429);
    expect(r.headers.get("Retry-After")).toBe("60");
    expect(sent).toHaveLength(0);
  });

  it("honeypot returns 200 without sending", async () => {
    const { deps, sent } = makeDeps();
    const r = await handle(req({ ...good, website: "http://spam.example" }), deps);
    expect(r.status).toBe(200);
    expect(sent).toHaveLength(0);
  });

  it("400 with fields on invalid input", async () => {
    const { deps, sent } = makeDeps();
    const r = await handle(req({ kind: "pilot" }), deps);
    expect(r.status).toBe(400);
    const body = (await r.json()) as { fields: Record<string, string> };
    expect(body.fields.email).toBeDefined();
    expect(sent).toHaveLength(0);
  });

  it("400 for interest with an unknown or live item", async () => {
    const { deps, sent } = makeDeps();
    expect((await handle(req({ ...good, kind: "interest", item: "framework:nope" }), deps)).status).toBe(400);
    expect((await handle(req({ ...good, kind: "interest", item: "framework:pci-dss" }), deps)).status).toBe(400);
    expect(sent).toHaveLength(0);
  });

  it("502 without provider details when sending fails", async () => {
    const { deps } = makeDeps({}, false);
    const r = await handle(req(good), deps);
    expect(r.status).toBe(502);
    expect(await r.text()).not.toMatch(/resend|api\.|key/i);
  });

  it("502 when sendEmail throws", async () => {
    const { deps } = makeDeps({
      sendEmail: async () => {
        throw new Error("secret-token-123");
      },
    });
    const r = await handle(req(good), deps);
    expect(r.status).toBe(502);
    expect(await r.text()).not.toContain("secret-token-123");
  });

  it("503 when email is not configured", async () => {
    const { deps } = makeDeps();
    delete deps.sendEmail;
    expect((await handle(req(good), deps)).status).toBe(503);
  });

  it("sends a valid pilot request with reply-to and subject", async () => {
    const { deps, sent } = makeDeps();
    const r = await handle(req(good), deps);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ ok: true });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.subject).toBe("Pilot request: Ada (Acme)");
    expect(sent[0]?.replyTo).toBe("ada@acme.example");
  });

  it("interest subject carries the item", async () => {
    const { deps, sent } = makeDeps();
    await handle(req({ kind: "interest", email: "a@b.example", name: "Ada", company: "Acme", item: "framework:cis-v8" }), deps);
    expect(sent[0]?.subject).toBe("Interest: Ada (Acme) [framework:cis-v8]");
  });

  it("CR/LF can never reach the subject", async () => {
    const { deps, sent } = makeDeps();
    // Validation rejects line breaks; the subject builder also strips them.
    const r = await handle(req({ ...good, name: "Ada\r\nBcc: x@evil.example" }), deps);
    expect(r.status).toBe(400);
    expect(sent).toHaveLength(0);
  });

  it("404 JSON for other /api paths", async () => {
    const { deps } = makeDeps();
    const r = await handle(req(good, { path: "/api/other" }), deps);
    expect(r.status).toBe(404);
    expect(r.headers.get("Content-Type")).toContain("application/json");
  });
});

describe("cloudflare adapter", () => {
  const assets = { fetch: async () => new Response("asset") };

  it("serves non-api paths from assets", async () => {
    const r = await fetchHandler(new Request("https://vestra.example/pricing"), { ASSETS: assets });
    expect(await r.text()).toBe("asset");
  });

  it("returns 503 when no secrets are configured", async () => {
    const r = await fetchHandler(req(good), { ASSETS: assets });
    expect(r.status).toBe(503);
  });

  it("local origins need ALLOW_LOCAL_ORIGINS=true", async () => {
    const local = req(good, { origin: "http://localhost:4321" });
    expect((await fetchHandler(local.clone(), { ASSETS: assets })).status).toBe(403);
    expect((await fetchHandler(local, { ASSETS: assets, ALLOW_LOCAL_ORIGINS: "true" })).status).toBe(503);
  });

  it("uses the rate limit binding", async () => {
    const limiter = { limit: async () => ({ success: false }) };
    const r = await fetchHandler(req(good), { ASSETS: assets, REQUEST_LIMITER: limiter });
    expect(r.status).toBe(429);
  });
});
