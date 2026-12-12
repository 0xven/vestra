import { expect, it } from "vitest";
import { BULLETIN, RECORD } from "../src/data/readings";
import { liveChecks } from "../src/data/derived";
import { CHECKS } from "../src/data/claims";

it("ties each illustrative reading to its registered check and controls", () => {
  for (const reading of [...BULLETIN, RECORD]) {
    const check = liveChecks().find(check => check.id === reading.checkId)!;
    expect(reading.controls).toEqual([...(check.controls.pci ?? []).map(id => `PCI ${id}`), ...(check.controls.soc2 ?? [])]);
  }
  expect(BULLETIN[0]).toMatchObject({ checkId: "cloudflare-tls-minimum", state: "Failing" });
  expect(RECORD).toMatchObject({ ...BULLETIN[0], time: "2026-11-22 " + BULLETIN[0].time });
  expect(RECORD.trigger).toBe("demo");
});

it("labels the four documented limits separately", () => {
  const limited = CHECKS.filter(check => check.limit);
  expect(limited.map(check => check.id).sort()).toEqual(["cloudflare-managed-waf", "entra-conditional-access", "github-dependabot-alerts", "intune-device-compliance"]);
  for (const check of limited) {
    expect(check.tier).toBe("live");
    expect(check.reads + check.failsWhen).not.toContain(check.limit);
  }
});
