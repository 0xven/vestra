import { describe, expect, it } from "vitest";
import { findClaim, liveChecks, liveProviders, totalLiveControls } from "../src/data/derived";

describe("derived data", () => {
  it("totals live controls", () => expect(totalLiveControls()).toBe(128 + 61));
  it("has seventy-three live checks", () => expect(liveChecks().length).toBe(73));
  it("finds claims by prefixed id", () => {
    expect(findClaim("framework:iso-27001")?.tier).toBe("in_build");
    expect(findClaim("framework:cis-v8")?.tier).toBe("roadmap");
    expect(findClaim("feature:open-source-checks")?.tier).toBe("live");
    expect(findClaim("nope")).toBeUndefined();
  });
});

describe("liveProviders", () => {
  it("lists all 36 connectors with live checks once; Intune is read through Microsoft Entra ID", () => {
    const providers = liveProviders();
    expect(providers).toHaveLength(36);
    expect(new Set(providers).size).toBe(36);
    expect(providers).not.toContain("Microsoft Intune");
    for (const expected of [
      "Microsoft Entra ID",
      "GitHub",
      "Cloudflare",
      "AWS",
      "Okta",
      "Google Workspace",
      "Jira",
      "Slack",
      "Google Cloud Platform",
      "Microsoft Azure",
      "Kubernetes",
      "CrowdStrike",
      "Wiz",
      "Snowflake",
      "MongoDB Atlas",
      "External MCP Server",
    ]) {
      expect(providers, expected).toContain(expected);
    }
  });
});
