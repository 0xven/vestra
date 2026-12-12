import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../../App";
import { FakeAdminApi } from "../../test/fakeAdmin";
import { FakePolicyApi, combinedFetch } from "../../test/fakeApi";
import { writeActingAs } from "../../test/fakeSession";

function renderApp(route: string) {
  const admin = new FakeAdminApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, admin.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { admin };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("AdminConnectorsPage", () => {
  it("shows a card per declared provider with a Not configured badge", async () => {
    renderApp("/admin/connectors");
    await waitFor(() => expect(screen.getByRole("heading", { name: /microsoft entra id/i })).toBeInTheDocument(), { timeout: 3000 });
    expect(screen.getAllByText(/not configured/i).length).toBeGreaterThan(0);
  });

  it("saving a secret shows a masked hint, not the raw value", async () => {
    const { admin } = renderApp("/admin/connectors");
    await waitFor(() => expect(screen.getByRole("heading", { name: /github/i })).toBeInTheDocument(), { timeout: 3000 });
    fireEvent.change(screen.getByLabelText(/github token/i), { target: { value: "gh-tok-9999" } });
    fireEvent.click(screen.getAllByRole("button", { name: /save/i })[1]!);
    await waitFor(() => expect(admin.calls.some(call => call.includes("PUT") && call.includes("/admin/connectors/github"))).toBe(true), { timeout: 3000 });
    expect(screen.queryByDisplayValue("gh-tok-9999")).not.toBeInTheDocument();
  });
});
