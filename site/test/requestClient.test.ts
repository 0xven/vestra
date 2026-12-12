import { describe, expect, it, vi } from "vitest";
import { createSender } from "../src/scripts/requestClient";

describe("createSender", () => {
  it("sends one request when submitted twice quickly", async () => {
    let release: (r: Response) => void = () => {};
    const fetchFn = vi.fn(() => new Promise<Response>((res) => (release = res)));
    const sender = createSender(fetchFn as unknown as typeof fetch);
    const first = sender.send({ a: 1 });
    const second = await sender.send({ a: 1 });
    expect(second).toEqual({ status: "busy" });
    expect(sender.pending).toBe(true);
    release(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    expect(await first).toEqual({ status: "sent" });
    expect(fetchFn).toHaveBeenCalledTimes(1);
    expect(sender.pending).toBe(false);
  });

  it("maps server field errors and keeps working after an error", async () => {
    const body = { ok: false, error: "Please check the highlighted fields.", fields: { email: "Enter a valid email address." } };
    const fetchFn = vi.fn(async () => new Response(JSON.stringify(body), { status: 400 }));
    const sender = createSender(fetchFn as unknown as typeof fetch);
    const r = await sender.send({});
    expect(r).toEqual({ status: "error", error: body.error, fields: body.fields });
    await sender.send({});
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });

  it("reports a network failure", async () => {
    const sender = createSender((async () => {
      throw new TypeError("x");
    }) as unknown as typeof fetch);
    const r = await sender.send({});
    expect(r.status).toBe("error");
  });
});
