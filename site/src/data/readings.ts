import { liveChecks } from "./derived";

export interface SampleReading {
  checkId: string;
  time: string;
  state: "Passing" | "Failing" | "Check failed";
  line: string;
  controls: string[];
}
export const SAMPLE_LABEL = "Illustrative sample";

function sample(checkId: string, time: string, state: SampleReading["state"], line: string): SampleReading {
  const check = liveChecks().find(check => check.id === checkId);
  if (!check) throw Error(`Unknown sample check: ${checkId}`);
  const controls = [...(check.controls.pci ?? []).map(id => `PCI ${id}`), ...(check.controls.soc2 ?? [])];
  return { checkId, time, state, line, controls };
}
export const BULLETIN = [
  sample("cloudflare-tls-minimum", "09:04 UTC", "Failing", "No active zones returned."),
  sample("github-org-two-factor", "09:02 UTC", "Passing", "Organization requires two-factor authentication."),
  sample("entra-mfa-coverage", "09:00 UTC", "Failing", "One enabled member has no MFA method registered."),
];
export const RECORD = { ...BULLETIN[0], time: "2026-11-22 " + BULLETIN[0].time, trigger: "demo" as const };
