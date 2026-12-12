import { describe, expect, it } from "vitest";
import { soc2Articles } from "./knowledgeArticles";
import { policyTemplates } from "./policyTemplates";

const range = (prefix: string, family: number, count: number) =>
  Array.from({ length: count }, (_, i) => `${prefix}${family}.${i + 1}`);

const SOC2_IDS = new Set<string>([
  ...range("CC", 1, 5), ...range("CC", 2, 3), ...range("CC", 3, 4), ...range("CC", 4, 2),
  ...range("CC", 5, 3), ...range("CC", 6, 8), ...range("CC", 7, 5), ...range("CC", 8, 1),
  ...range("CC", 9, 2), ...range("A", 1, 3), ...range("C", 1, 2), ...range("PI", 1, 5),
  "P1.1", "P2.1", "P3.1", "P3.2", "P4.1", "P4.2", "P4.3", "P5.1", "P5.2",
  "P6.1", "P6.2", "P6.3", "P6.4", "P6.5", "P6.6", "P6.7", "P7.1", "P8.1",
]);

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.flatMap(strings);
  if (value && typeof value === "object") return Object.values(value).flatMap(strings);
  return [];
}

describe("SOC 2 library content", () => {
  it("has 61 reference ids and no CC6.9", () => {
    expect(SOC2_IDS.size).toBe(61);
    expect(SOC2_IDS.has("CC6.9")).toBe(false);
  });

  it("maps templates only to real SOC 2 criterion ids", () => {
    const mapped = policyTemplates.flatMap(t => t.criteria.soc2);
    expect(mapped.length).toBeGreaterThan(0);
    for (const id of mapped) expect(SOC2_IDS.has(id), id).toBe(true);
  });

  it("uses no em dashes and never claims SOC 2 certified or compliant", () => {
    const text = strings([policyTemplates, soc2Articles]).join("\n");
    expect(text).not.toContain("—");
    expect(text).not.toMatch(/SOC 2[- ](certified|certification of)/i);
    expect(text).not.toMatch(/SOC 2[- ]compliant/i);
  });
});
