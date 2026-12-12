import { describe, expect, it } from "vitest";
import { findClaim } from "../src/data/derived";
import { validateSiteRequest } from "../server/core/validation";

const known = (id: string) => {
  const c = findClaim(id);
  return c !== undefined && c.tier !== "live";
};
const base = { kind: "demo", name: "Ada", email: "ada@acme.example", company: "Acme" };

describe("validateSiteRequest", () => {
  it("accepts a valid demo request", () => {
    const r = validateSiteRequest(base, known);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value).toMatchObject({ kind: "demo", name: "Ada", role: "", message: "", frameworks: [] });
  });

  it("requires name, email and company", () => {
    const r = validateSiteRequest({ kind: "demo" }, known);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.fields.name).toBe("Name is required.");
      expect(r.fields.email).toBe("Work email is required.");
      expect(r.fields.company).toBe("Company is required.");
    }
  });

  it("rejects a multi-line name and a bad email", () => {
    const r = validateSiteRequest({ ...base, name: "Bob\nX", email: "nope" }, known);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.fields.name).toBe("Name must be a single line.");
      expect(r.fields.email).toBe("Enter a valid email address.");
    }
  });

  it("accepts an investor message without a firm, but still needs name and email", () => {
    const ok = validateSiteRequest({ kind: "investor", name: "Ada", email: "ada@fund.example" }, known);
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.value).toMatchObject({ kind: "investor", company: "" });
    const bad = validateSiteRequest({ kind: "investor" }, known);
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.fields.name).toBe("Name is required.");
      expect(bad.fields.email).toBe("Email is required.");
      expect(bad.fields.company).toBeUndefined();
    }
  });

  it("rejects an unknown kind", () => {
    const r = validateSiteRequest({ ...base, kind: "spam" }, known);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.fields.kind).toBeDefined();
  });

  it("interest needs a roadmap item", () => {
    const miss = validateSiteRequest({ ...base, kind: "interest" }, known);
    expect(miss.ok).toBe(false);
    const live = validateSiteRequest({ ...base, kind: "interest", item: "framework:pci-dss" }, known);
    expect(live.ok).toBe(false);
    const ok = validateSiteRequest({ ...base, kind: "interest", item: "framework:cis-v8" }, known);
    expect(ok.ok).toBe(true);
    const nameless = validateSiteRequest({ kind: "interest", email: base.email, company: "Acme", item: "framework:cis-v8" }, known);
    expect(nameless.ok).toBe(true);
  });

  it("rejects unknown framework options and dedupes repeats", () => {
    expect(validateSiteRequest({ ...base, frameworks: ["Bogus"] }, known).ok).toBe(false);
    const r = validateSiteRequest({ ...base, frameworks: ["PCI DSS", "PCI DSS", "Not sure yet"] }, known);
    expect(r.ok && r.value.frameworks).toEqual(["PCI DSS", "Not sure yet"]);
  });

  it("enforces length limits", () => {
    const r = validateSiteRequest({ ...base, message: "x".repeat(2001) }, known);
    expect(r.ok).toBe(false);
  });
});
