import { describe, expect, it } from "vitest";
import { emailSubject, emailText } from "../server/core/emailText";
import type { SiteRequest } from "../server/core/validation";

const base: SiteRequest = { kind: "investor", name: "Ada", email: "ada@fund.example", company: "", role: "", message: "", frameworks: [] };

describe("email text", () => {
  it("omits empty brackets when an investor gives no firm", () => {
    expect(emailSubject(base)).toBe("Investor conversation: Ada");
    expect(emailText(base, "2026-10-11T00:00:00Z", null)).toContain("Company: (not given)");
  });

  it("keeps the company in the subject when given", () => {
    expect(emailSubject({ ...base, kind: "demo", company: "Acme" })).toBe("Demo request: Ada (Acme)");
  });
});
