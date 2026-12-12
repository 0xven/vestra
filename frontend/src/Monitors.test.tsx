import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeMonitorsApi, FAKE_MONITORS } from "./test/fakeMonitors";
import { writeActingAs } from "./test/fakeSession";
import { monitorSchema } from "./lib/monitorsApi";

function renderApp() {
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeMonitorsApi().handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/monitors"]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("monitors schema", () => {
  it("accepts every fake monitor and rejects an unknown status", () => {
    for (const item of FAKE_MONITORS) expect(monitorSchema.safeParse(item).success).toBe(true);
    expect(monitorSchema.safeParse({ ...FAKE_MONITORS[0], status: "unknown" }).success).toBe(false);
  });
});

describe("Control monitors page", () => {
  it("lists monitors with status, mapped criteria and the sample-based badge", async () => {
    renderApp();
    expect(await screen.findByRole("heading", { name: "Control monitors", level: 1 })).toBeInTheDocument();
    const failing = (await screen.findByRole("heading", { name: "Policy acknowledgements are current" })).closest(".monitor") as HTMLElement;
    expect(within(failing).getByText("Failing")).toBeInTheDocument();
    expect(within(failing).getByText("CC1.1")).toBeInTheDocument();
    expect(within(failing).queryByText("Sample-based")).not.toBeInTheDocument();
    const sample = screen.getByRole("heading", { name: "Assets have owners" }).closest(".monitor") as HTMLElement;
    expect(within(sample).getByText("Sample-based")).toBeInTheDocument();
    expect(within(sample).getByText(/does not count as proof/)).toBeInTheDocument();
  });

  it("shows the failing records of a failing monitor", async () => {
    renderApp();
    const list = await screen.findByRole("list", { name: "Failing records for Policy acknowledgements are current" });
    expect(within(list).getByText("Bob Stone")).toBeInTheDocument();
    expect(within(list).getByText(/overdue since 2026-10-22/)).toBeInTheDocument();
  });

  it("filters by status and says an empty monitor proves nothing", async () => {
    renderApp();
    await screen.findByRole("heading", { name: "Assets have owners" });
    fireEvent.click(screen.getByRole("button", { name: "No data" }));
    expect(screen.queryByRole("heading", { name: "Assets have owners" })).not.toBeInTheDocument();
    expect(screen.getByText(/proves nothing/)).toBeInTheDocument();
  });
});
