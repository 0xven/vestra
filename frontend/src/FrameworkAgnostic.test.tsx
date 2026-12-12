import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FrameworkSwitcher } from "./components/FrameworkSwitcher";
import type { Framework } from "./lib/appApi";
import { frameworkKey, readFrameworkPreference, resolveFramework, soc2Category, writeFrameworkPreference } from "./lib/frameworks";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { writeActingAs } from "./test/fakeSession";

function fw(key: string, name: string, version: string, total: number, applicable = total): Framework {
  return {
    id: `${key}::org-1`, name, version, description: "", status: "in_scope", scope_note: "", owner_user_id: null,
    owner_name: null, control_total: total, control_applicable: applicable, control_ready: 0, control_excluded: 0,
    readiness_percent: 0, monitored_controls: 0, failing_controls: 0, unowned_controls: 0, requirements: [],
  } as Framework;
}
const PCI = fw("pci-dss-4", "PCI DSS", "4.0.1", 128);
const SOC2 = fw("soc2", "SOC 2", "Type II", 37);

function renderApp(route: string) {
  const policies = new FakePolicyApi([{ title: "Access Control Policy", status: "published", owner: "alex-kennedy" }]);
  const compliance = new FakeComplianceApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch([policies.handler, compliance.handler], () => new Response("{}", { status: 500 }))));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => { writeActingAs(null); window.localStorage.clear(); });
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("framework helpers", () => {
  it("resolves by catalog id or row id and falls back to the first (or largest) framework with controls", () => {
    expect(frameworkKey("soc2::org-1")).toBe("soc2");
    expect(resolveFramework([PCI, SOC2], "soc2")?.id).toBe(SOC2.id);
    expect(resolveFramework([PCI, SOC2], "soc2::org-1")?.id).toBe(SOC2.id);
    expect(resolveFramework([PCI, SOC2], "nope")?.id).toBe(PCI.id);
    expect(resolveFramework([SOC2, PCI], null, "largest")?.id).toBe(PCI.id);
    expect(resolveFramework([fw("empty", "E", "1", 0), SOC2], null)?.id).toBe(SOC2.id);
    expect(resolveFramework([], null)).toBeNull();
  });

  it("starts a control library on a framework whose controls are all excluded, but never headlines it", () => {
    const excluded = fw("excluded", "X", "1", 12, 0); // 12 controls, none applicable
    // The library lists excluded controls too, so they can be re-included.
    expect(resolveFramework([excluded, SOC2], null)?.id).toBe(excluded.id);
    // Readiness is a share of applicable controls: this one has nothing to report.
    expect(resolveFramework([excluded, SOC2], null, "largest")?.id).toBe(SOC2.id);
    expect(resolveFramework([excluded], null, "largest")).toBeNull();
    // A readiness headline needs applicable controls, not merely controls.
    expect(resolveFramework([fw("empty", "E", "1", 0), excluded], null, "largest")).toBeNull();
  });

  it("derives the SOC 2 category from the criterion code", () => {
    expect(soc2Category("CC6.1")).toBe("Security");
    expect(soc2Category("A1.2")).toBe("Availability");
    expect(soc2Category("C1.1")).toBe("Confidentiality");
    expect(soc2Category("PI1.1")).toBe("Processing integrity");
    expect(soc2Category("P1.1")).toBe("Privacy");
    expect(soc2Category("8.4.2")).toBeNull();
  });

  it("keeps the preference in storage and survives storage that throws", () => {
    writeFrameworkPreference("soc2");
    expect(readFrameworkPreference()).toBe("soc2");
    vi.spyOn(window.localStorage, "getItem").mockImplementation(() => { throw new Error("blocked"); });
    vi.spyOn(window.localStorage, "setItem").mockImplementation(() => { throw new Error("blocked"); });
    expect(readFrameworkPreference()).toBeNull();
    expect(() => writeFrameworkPreference("soc2")).not.toThrow();
  });
});

describe("FrameworkSwitcher", () => {
  it("offers every framework the API returned and reports the choice", () => {
    const onChange = vi.fn();
    render(<FrameworkSwitcher frameworks={[PCI, SOC2]} value={PCI} onChange={onChange}/>);
    fireEvent.click(screen.getByRole("button", { name: /SOC 2 Type II/ }));
    expect(onChange).toHaveBeenCalledWith(SOC2);
  });

  it("is a plain label for one framework and absent for none", () => {
    const { container, rerender } = render(<FrameworkSwitcher frameworks={[PCI]} value={PCI} onChange={() => {}}/>);
    expect(screen.getByText("PCI DSS 4.0.1")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    rerender(<FrameworkSwitcher frameworks={[]} value={null} onChange={() => {}}/>);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("Controls follow the selected framework", () => {
  it("renders SOC 2 criteria with category, checks and monitors", async () => {
    renderApp("/controls?framework=soc2");
    const table = await screen.findByRole("table", { name: "Control library" });
    expect(within(table).getByText("CC6.1")).toBeInTheDocument();
    expect(within(table).queryByText("8.4.2")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Category/ })).toBeInTheDocument();

    fireEvent.click(within(table).getByText("CC6.1"));
    const drawer = await screen.findByRole("dialog", { name: /CC6.1/ });
    expect(within(drawer).getAllByText("Security").length).toBeGreaterThan(0);
    expect(within(drawer).getByText("entra_mfa_coverage")).toBeInTheDocument();
    expect(within(drawer).getByText("Every active person has a recorded role")).toBeInTheDocument();
  });

  it("renders PCI controls without a category filter", async () => {
    renderApp("/controls?framework=pci-dss-4");
    const table = await screen.findByRole("table", { name: "Control library" });
    expect(within(table).getByText("8.4.2")).toBeInTheDocument();
    expect(within(table).queryByText("CC6.1")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Category/ })).not.toBeInTheDocument();
  });

  it("switching framework updates the list and remembers the choice for this viewer", async () => {
    renderApp("/controls?framework=pci-dss-4");
    await screen.findByRole("table", { name: "Control library" });
    fireEvent.click(await screen.findByRole("button", { name: /SOC 2/ }));
    expect(await screen.findByText("CC6.1")).toBeInTheDocument();
    expect(readFrameworkPreference()).toBe("soc2");
  });
});
