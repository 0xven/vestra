import { afterEach, describe, expect, it, vi } from "vitest";
import { AppApiError, fetchControls, fetchFrameworks } from "./appApi";
import { FakeComplianceApi, frameworkRowId } from "../test/fakeCompliance";

/**
 * `controls.origin` is 'sample', 'user' or 'catalog': migration 0034 widened the
 * CHECK on `controls` and `frameworks`, and `sync_catalogs()` writes 'catalog'.
 * Only 'sample' is demonstration data, so a real workspace is full of 'catalog'
 * rows, and a schema that refused them would fail the whole Controls page.
 */
const ROW_ID = frameworkRowId("pci-dss-4");

/** One control exactly as the API shapes it, taken from the fake so it tracks the real schema. */
async function shapedControl(): Promise<Record<string, unknown>> {
  const response = await new FakeComplianceApi().handler(`/api/v1/controls?framework_id=${encodeURIComponent(ROW_ID)}`);
  const { controls } = await response.json() as { controls: Array<Record<string, unknown>> };
  return controls[0]!;
}

function serve(payload: unknown) {
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response(JSON.stringify(payload), {
    status: 200, headers: { "Content-Type": "application/json" },
  }))));
}

describe("controls API boundary", () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each(["sample", "user", "catalog"])("accepts a control whose origin is %s", async origin => {
    serve({ controls: [{ ...(await shapedControl()), origin }] });

    const { controls } = await fetchControls(ROW_ID);

    expect(controls.map(control => control.origin)).toEqual([origin]);
  });

  it("refuses an origin the controls table cannot hold", async () => {
    serve({ controls: [{ ...(await shapedControl()), origin: "imported" }] });

    await expect(fetchControls(ROW_ID)).rejects.toMatchObject({ name: "AppApiError", code: "invalid_response" });
    await expect(fetchControls(ROW_ID)).rejects.toBeInstanceOf(AppApiError);
  });
});

describe("frameworks API boundary", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("accepts the SOC 2 catalog version, which is longer than a version number", async () => {
    const response = await new FakeComplianceApi().handler("/api/v1/frameworks");
    const { frameworks } = await response.json() as { frameworks: Array<Record<string, unknown>> };
    const version = "2017 Trust Services Criteria, with the 2022 revised points of focus";
    serve({ frameworks: [{ ...frameworks[0]!, version }] });

    const parsed = await fetchFrameworks();

    expect(parsed.frameworks.map(framework => framework.version)).toEqual([version]);
  });
});
