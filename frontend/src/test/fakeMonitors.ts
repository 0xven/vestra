/**
 * In-memory control monitors API (workstream G, docs/design/specs/2026-10-24-soc2-platform.md).
 *
 * Kept free of `vitest` imports so the design preview can load it; composed
 * for the preview by `fakeSoc2Suite.ts`.
 */

import { fail, json } from "./fakeHttp";

const NOW = "2026-10-29T09:00:00Z";

export const FAKE_MONITORS = [
  {
    id: "policy_acknowledgements_current", title: "Policy acknowledgements are current",
    description: "Every active person has acknowledged the latest revision of each policy assigned to them.",
    rationale: "An acknowledgement is the record that a policy reached the person who has to follow it.",
    criteria: { soc2: ["CC1.1", "CC2.2"] }, status: "failing", population: 12,
    failing: [{ kind: "person", id: "u-bob", label: "Bob Stone", reason: "Has not acknowledged \"Acceptable use\" (overdue since 2026-10-22)" }],
    failing_count: 1, sample_based: false, evaluated_at: NOW,
  },
  {
    id: "assets_have_owners", title: "Assets have owners",
    description: "Every in-scope asset names an owner.",
    rationale: "Ownership is what makes an asset accountable.",
    criteria: { soc2: ["CC6.1"] }, status: "passing", population: 5, failing: [], failing_count: 0,
    sample_based: true, evaluated_at: NOW,
  },
  {
    id: "vulnerabilities_within_window", title: "Vulnerabilities are inside their remediation window",
    description: "No open finding is past the window its severity implies.",
    rationale: "Timely remediation is evidence for vulnerability management.",
    criteria: { soc2: ["CC7.1"] }, status: "no_data", population: 0, failing: [], failing_count: 0,
    sample_based: false, evaluated_at: NOW,
  },
];

export class FakeMonitorsApi {
  handler = async (url: string, init?: RequestInit): Promise<Response> => {
    const method = (init?.method ?? "GET").toUpperCase();
    const path = new URL(url, "http://localhost").pathname;
    if (method === "GET" && path === "/api/v1/monitors") return json({ monitors: FAKE_MONITORS, evaluated_at: NOW });
    const match = /^\/api\/v1\/monitors\/([^/]+)$/.exec(path);
    if (method === "GET" && match) {
      const found = FAKE_MONITORS.find(item => item.id === match[1]);
      return found ? json({ monitor: found }) : fail("not_found", "No such control monitor", 404);
    }
    return fail("not_found", `No route for ${method} ${url}`, 404);
  };
}
