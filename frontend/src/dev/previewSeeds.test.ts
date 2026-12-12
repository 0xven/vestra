import { describe, expect, it } from "vitest";
import type { Framework } from "../lib/appApi";
import { buildPreviewReadinessHistory } from "./previewSeeds";

const framework: Framework = {
  id: "pci-dss-4", name: "PCI DSS", version: "4.0", description: "", status: "in_scope", scope_note: "",
  owner_user_id: null, owner_name: null, control_total: 12, control_applicable: 10, control_ready: 4,
  control_excluded: 2, readiness_percent: 40, monitored_controls: 0, failing_controls: 0, unowned_controls: 0,
  requirements: [],
};

describe("buildPreviewReadinessHistory", () => {
  it("draws enough recorded days for the preview chart, ending at today's readiness", () => {
    const { framework_id, history } = buildPreviewReadinessHistory("pci-dss-4::org", framework);
    expect(framework_id).toBe("pci-dss-4");
    expect(history.length).toBeGreaterThanOrEqual(2);

    const last = history[history.length - 1]!;
    expect(last.date).toBe(new Date().toISOString().slice(0, 10));
    expect([last.percent, last.passing, last.total]).toEqual([framework.readiness_percent, 4, 10]);

    // Oldest first, inside the 30 day window, with gaps like a real history.
    const dates = history.map(point => point.date);
    expect([...dates].sort()).toEqual(dates);
    expect(new Set(dates).size).toBe(dates.length);
    const span = (Date.parse(dates[dates.length - 1]!) - Date.parse(dates[0]!)) / 86_400_000;
    expect(span).toBeLessThanOrEqual(29);
    expect(history.length).toBeLessThan(span + 1);

    // Each day's percent is derived from its own counts, the backend's way.
    for (const point of history) expect(point.percent).toBe(Math.round((point.passing / point.total) * 100));
  });

  it("records nothing for a framework with no applicable controls", () => {
    expect(buildPreviewReadinessHistory("soc2", { ...framework, id: "soc2", control_applicable: 0 }).history).toEqual([]);
    expect(buildPreviewReadinessHistory("soc2", undefined).history).toEqual([]);
  });
});
