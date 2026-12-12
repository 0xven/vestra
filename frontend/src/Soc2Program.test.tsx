import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeSoc2ProgramApi } from "./test/fakeSoc2Program";
import { writeActingAs } from "./test/fakeSession";

function renderPage(actor: string | null = null) {
  writeActingAs(actor);
  const soc2 = new FakeSoc2ProgramApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeComplianceApi().handler, soc2.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={["/soc2"]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { soc2 };
}

beforeEach(() => {
  Object.assign(URL, { createObjectURL: vi.fn(() => "blob:nullexpert"), revokeObjectURL: vi.fn() });
});
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

const field = async (label: string) => screen.findByLabelText(label);

describe("SOC 2 program page", () => {
  it("shows readiness for Security only before a program exists, with no certification claim", async () => {
    renderPage();
    expect(await screen.findByText("No program is set up yet, so only Security is counted.")).toBeInTheDocument();
    const list = (await screen.findAllByText("Availability", { selector: "strong" })).find(node => node.closest("li"))!;
    expect(within(list.closest("li")!).getByText("Out of scope")).toBeInTheDocument();
    expect(screen.getByText(/not an auditor's opinion/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/certified/i);
  });

  it("creates a Type 2 program and recalculates readiness for the added category", async () => {
    const { soc2 } = renderPage();
    fireEvent.change(await field("Period start"), { target: { value: "2026-07-01" } });
    fireEvent.change(await field("Period end"), { target: { value: "2026-12-31" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /Availability/ }));
    fireEvent.click(screen.getByRole("button", { name: "Create program" }));
    await waitFor(() => expect(soc2.program?.categories).toEqual(["security", "availability"]));
    expect(await screen.findByRole("button", { name: "Save program" })).toBeInTheDocument();
    expect(await screen.findByText("0 of 1 ready")).toBeInTheDocument();
  });

  it("keeps Security checked and locked", async () => {
    renderPage();
    const security = await screen.findByRole("checkbox", { name: /Security/ });
    expect(security).toBeChecked();
    expect(security).toBeDisabled();
  });

  it("blocks a Type 2 period shorter than 90 days before saving", async () => {
    const { soc2 } = renderPage();
    fireEvent.change(await field("Period start"), { target: { value: "2026-07-01" } });
    fireEvent.change(await field("Period end"), { target: { value: "2026-08-01" } });
    expect(await screen.findByText(/covers 31 days/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create program" })).toBeDisabled();
    expect(soc2.saves).toHaveLength(0);
  });

  it("asks a Type 1 program for an as-of date and shows the server's complaint", async () => {
    renderPage();
    fireEvent.change(await field("Report type"), { target: { value: "type_1" } });
    expect(screen.queryByLabelText("Period start")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Create program" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("A Type 1 report needs an as-of date");
  });

  it("browses criteria by category with points of focus and the COSO principle", async () => {
    renderPage();
    const code = await screen.findByText("CC6.1");
    fireEvent.click(code);
    expect((await screen.findAllByText("Principle 12", { selector: "dd" })).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Restricts logical access").length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("tab", { name: /Availability/ }));
    expect(await screen.findByText("A1.1")).toBeInTheDocument();
  });

  it("exports the control matrix as CSV and JSON", async () => {
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: /Export matrix \(CSV\)/ }));
    await waitFor(() => expect(URL.createObjectURL).toHaveBeenCalledTimes(1));
    fireEvent.click(screen.getByRole("button", { name: /Export matrix \(JSON\)/ }));
    await waitFor(() => expect(URL.createObjectURL).toHaveBeenCalledTimes(2));
    const urls = (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.map(call => String(call[0]));
    expect(urls.some(url => url.includes("control-matrix?format=csv"))).toBe(true);
    expect(urls.some(url => url.includes("control-matrix?format=json"))).toBe(true);
  });

  it("disables the form for a role that cannot edit the program", async () => {
    renderPage("quinn-auditor");
    expect(await screen.findByText("Your role cannot edit the SOC 2 program")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Create program" })).toBeDisabled();
  });
});
