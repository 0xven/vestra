import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import LoginPage from "./pages/LoginPage";
import { FakeAdminApi } from "./test/fakeAdmin";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakePeopleApi } from "./test/fakePeople";
import { FakeRiskApi } from "./test/fakeRisk";
import { FakeSoc2ProgramApi } from "./test/fakeSoc2Program";
import { FakeTrustApi } from "./test/fakeTrust";
import { writeActingAs } from "./test/fakeSession";

/** Routes matching `failing` answer 500 until `recover()` is called. */
function renderApp(route: string, failing: RegExp[] = []) {
  const admin = new FakeAdminApi();
  const trust = new FakeTrustApi();
  const handlers = [
    new FakePolicyApi([]).handler, new FakeComplianceApi().handler, new FakePeopleApi().handler,
    new FakeRiskApi().handler, new FakeSoc2ProgramApi().handler, trust.handler, admin.handler,
  ];
  const inner = combinedFetch(handlers, () => new Response("{}", { status: 500 }));
  const state = { failing };
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    calls.push(`${init?.method ?? "GET"} ${url}`);
    if (state.failing.some(pattern => pattern.test(url))) {
      return new Response(JSON.stringify({ error: "server_error", message: "Down for the test" }), {
        status: 500, headers: { "Content-Type": "application/json" },
      });
    }
    return inner(input, init);
  }));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { calls, recover: () => { state.failing = []; }, admin, trust };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

describe("My work", () => {
  it("shows an error with Retry, never the empty state or zero tiles, when the workload fails", async () => {
    const { recover } = renderApp("/overview", [/\/workload/]);
    expect(await screen.findByText("Could not load your work")).toBeInTheDocument();
    expect(screen.queryByText("Nothing is waiting on you")).not.toBeInTheDocument();
    expect(screen.queryByText("Nothing outstanding")).not.toBeInTheDocument();
    const tiles = document.querySelector(".work-kpis") as HTMLElement;
    expect(within(tiles).queryByText("0")).not.toBeInTheDocument();

    recover();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText("Could not load your work")).not.toBeInTheDocument());
  });

  it("greets by the local time of day", async () => {
    vi.spyOn(Date.prototype, "getHours").mockReturnValue(20);
    renderApp("/overview");
    expect(await screen.findByRole("heading", { name: "Good evening, Venkatesh", level: 1 })).toBeInTheDocument();
  });
});

describe("Admin users", () => {
  it("shows an error with Retry instead of an empty table when the user list fails", async () => {
    const { recover } = renderApp("/admin/users", [/\/api\/v1\/users/]);
    expect(await screen.findByText("Could not load users")).toBeInTheDocument();
    expect(screen.queryByText("No users match")).not.toBeInTheDocument();
    recover();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("table", { name: "Users" })).toBeInTheDocument();
  });

  it("asks for confirmation before deactivating, naming the person", async () => {
    const { calls } = renderApp("/admin/users");
    const table = await screen.findByRole("table", { name: "Users" });
    const buttons = within(table).getAllByRole("button", { name: /^Actions for / });
    const label = buttons.find(button => button.getAttribute("aria-label") !== "Actions for Venkatesh C")!;
    const name = label.getAttribute("aria-label")!.replace("Actions for ", "");
    fireEvent.click(label);
    fireEvent.click(await screen.findByRole("menuitem", { name: "Deactivate" }));

    const dialog = await screen.findByRole("dialog", { name: `Deactivate ${name}?` });
    expect(within(dialog).getByText(/sessions end now and they can no longer sign in/)).toBeInTheDocument();
    expect(calls.some(call => call.startsWith("PATCH"))).toBe(false);

    fireEvent.click(within(dialog).getByRole("button", { name: "Deactivate" }));
    await waitFor(() => expect(calls.some(call => call.startsWith("PATCH") && call.includes("/admin/users/"))).toBe(true));
    expect(await screen.findByText("User deactivated")).toBeInTheDocument();
  });
});

describe("Admin audit log and roles", () => {
  it("offers Retry and shows dashes, not zeros, when the audit log fails", async () => {
    const { recover } = renderApp("/admin/audit-log", [/\/audit-events/]);
    expect(await screen.findByText("Could not load the audit log")).toBeInTheDocument();
    const tiles = document.querySelector(".kpi-grid") as HTMLElement;
    expect(within(tiles).queryByText("0")).not.toBeInTheDocument();
    expect(within(tiles).getAllByText("–")).toHaveLength(3);
    recover();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("table", { name: "Audit events" })).toBeInTheDocument();
  });

  it("offers Retry when the roles fail to load", async () => {
    const { recover } = renderApp("/admin/roles", [/\/api\/v1\/roles/]);
    expect(await screen.findByText("The roles could not be loaded.")).toBeInTheDocument();
    recover();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("table", { name: "Roles" })).toBeInTheDocument();
  });
});

describe("SOC 2 program", () => {
  it("offers Retry when the program fails to load", async () => {
    const { recover } = renderApp("/soc2", [/\/soc2\/program/]);
    expect(await screen.findByText("The SOC 2 program could not be loaded")).toBeInTheDocument();
    recover();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText("The SOC 2 program could not be loaded")).not.toBeInTheDocument());
  });
});

describe("List rows and tiles", () => {
  it.each([["/risks", "Risk register"], ["/vendors", "Vendor register"], ["/personnel", "Personnel directory"]])(
    "badges sample rows in the %s list", async (route, caption) => {
      renderApp(route);
      const grid = await screen.findByRole("table", { name: caption });
      expect(within(grid).getAllByText("Sample").length).toBeGreaterThan(0);
    });

  it("shows dashes rather than zeros on KPI tiles when a register fails to load", async () => {
    renderApp("/risks", [/\/api\/v1\/risks/]);
    expect(await screen.findByText("Could not load the register")).toBeInTheDocument();
    const tiles = document.querySelector(".kpi-grid") as HTMLElement;
    expect(within(tiles).queryByText("0")).not.toBeInTheDocument();
    expect(within(tiles).getAllByText("–").length).toBeGreaterThan(0);
  });
});

describe("Single sign-on errors", () => {
  function renderLogin(sso: () => Response) {
    vi.stubGlobal("fetch", vi.fn(async (input: unknown) => {
      const url = String(input);
      if (url.endsWith("/auth/sso/providers")) {
        return new Response(JSON.stringify({ providers: [{ id: "okta", label: "Okta" }] }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (url.includes("/auth/sso/okta/start")) return sso();
      return new Response("{}", { status: 404 });
    }));
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(<QueryClientProvider client={queryClient}><LoginPage/></QueryClientProvider>);
  }

  it("says so when single sign-on cannot start", async () => {
    renderLogin(() => new Response(JSON.stringify({ error: "x", message: "no" }), { status: 500, headers: { "Content-Type": "application/json" } }));
    fireEvent.click(await screen.findByRole("button", { name: /Sign in with Okta/ }));
    expect(await screen.findByText("Single sign-on could not start. Try again.")).toBeInTheDocument();
  });

  it("says so when the server redirects back with sso_error", async () => {
    window.history.replaceState(null, "", "/?sso_error=1");
    renderLogin(() => new Response("{}", { status: 500 }));
    expect(await screen.findByText("Single sign-on did not complete. Start it again from this page.")).toBeInTheDocument();
  });
});

describe("Trust Center confirmations", () => {
  it("confirms before taking the page offline", async () => {
    const { trust } = renderApp("/trust-center");
    fireEvent.click(await screen.findByRole("button", { name: /^Publish/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Take down/ }));
    const dialog = await screen.findByRole("dialog", { name: "Take the Trust Center offline?" });
    expect(trust.calls.some(call => call.includes("/trust-center/unpublish"))).toBe(false);
    fireEvent.click(within(dialog).getByRole("button", { name: "Unpublish" }));
    await waitFor(() => expect(trust.calls.some(call => call.includes("/trust-center/unpublish"))).toBe(true));
  });

  it("confirms before removing the public address", async () => {
    const { trust } = renderApp("/trust-center");
    trust.slug = "example-payments";
    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    const address = await screen.findByRole("dialog", { name: "Public address" });
    fireEvent.click(within(address).getByRole("button", { name: "Remove address" }));
    const confirm = await screen.findByRole("dialog", { name: "Remove the public address?" });
    expect(trust.slug).toBe("example-payments");
    fireEvent.click(within(confirm).getByRole("button", { name: "Remove address" }));
    await waitFor(() => expect(trust.slug).toBeNull());
  });
});
