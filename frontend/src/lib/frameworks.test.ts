import { describe, expect, it } from "vitest";
import { frameworkLabel } from "./frameworks";

describe("frameworkLabel", () => {
  it("joins the name and a version number", () => {
    expect(frameworkLabel({ name: "PCI DSS", version: "4.0.1" })).toBe("PCI DSS 4.0.1");
  });

  it("leaves off a version written as prose", () => {
    expect(frameworkLabel({ name: "SOC 2", version: "2017 Trust Services Criteria, with the 2022 revised points of focus" })).toBe("SOC 2");
  });
});
