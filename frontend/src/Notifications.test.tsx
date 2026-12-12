import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { notificationDue } from "./lib/appApi";
import { withSession } from "./test/fakeSession";

function jsonResponse(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
}

function serveNotifications(respond: () => Response | Promise<Response>) {
  const fetchMock = withSession((url: string) => url.endsWith("/api/v1/notifications")
    ? Promise.resolve(respond())
    : Promise.reject(new Error("not mocked in this test")));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function renderApp(route = "/overview") {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App/></MemoryRouter>
    </QueryClientProvider>,
  );
}

async function openBell() {
  fireEvent.click(await screen.findByRole("button", { name: "Notifications" }));
  return screen.findByRole("menu", { name: "Notifications" });
}

const document_item = {
  id: "document:pen-test", kind: "document", title: "Renew External penetration test report",
  detail: "Evidence you own, expires in 12 days", href: "/documents", due_at: "2026-10-12T09:00:00Z", severity: "due_soon",
};
const risk_item = {
  id: "risk_approval:r-3", kind: "risk_approval", title: "R-003 awaiting your approval",
  detail: "Payment processor outage", href: "/risks", due_at: null, severity: "open",
};

afterEach(() => { vi.unstubAllGlobals(); });

describe("Notification center", () => {
  it("says nothing needs you when the list is empty, and shows no badge", async () => {
    serveNotifications(() => jsonResponse({ items: [], counts: { total: 0, overdue: 0 } }));
    renderApp();

    const menu = await openBell();
    expect(await within(menu).findByRole("menuitem", { name: "Nothing needs you right now" })).toBeDisabled();
    expect(screen.getByText("All clear")).toBeInTheDocument();
    expect(document.querySelector(".notification-count")).toBeNull();
  });

  it("counts every item, and keeps the badge out of the overdue tone when nothing is late", async () => {
    serveNotifications(() => jsonResponse({ items: [document_item, risk_item], counts: { total: 2, overdue: 0 } }));
    renderApp();

    await waitFor(() => expect(document.querySelector(".notification-count")).toHaveTextContent("2 items need you"));
    const badge = document.querySelector(".notification-count");
    expect(badge).toHaveClass("badge--amber");
    expect(badge).not.toHaveClass("is-overdue");

    const menu = await openBell();
    const items = within(menu).getAllByRole("menuitem");
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent("Renew External penetration test report");
    expect(items[0]).toHaveTextContent("Evidence you own, expires in 12 days");
    expect(items[0]).toHaveTextContent("Due 2026-10-12");
    expect(items[1]).toHaveTextContent("Waiting on you");
    expect(screen.getByText("2 items")).toBeInTheDocument();

    fireEvent.click(items[1]!);
    expect(await screen.findByRole("heading", { name: "Risk register", level: 1 })).toBeInTheDocument();
  });

  it("says when the list could not be loaded, and retries on request", async () => {
    let calls = 0;
    const fetchMock = serveNotifications(() => {
      calls += 1;
      return calls === 1
        ? jsonResponse({ error: "server_error", message: "Down" }, 500)
        : jsonResponse({ items: [risk_item], counts: { total: 1, overdue: 0 } });
    });
    renderApp();

    let menu = await openBell();
    expect(await within(menu).findByRole("menuitem", { name: "Notifications could not be loaded" })).toBeDisabled();
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Try again" }));
    await waitFor(() => expect(document.querySelector(".notification-count")).toHaveTextContent(/^1 item needs you/));

    menu = await openBell();
    expect(within(menu).getByRole("menuitem", { name: /R-003 awaiting your approval/ })).toBeInTheDocument();
    expect(fetchMock.mock.calls.filter(([input]) => String(input).endsWith("/api/v1/notifications")).length).toBe(2);
  });

  it("refuses an item that would link off-site", async () => {
    serveNotifications(() => jsonResponse({
      items: [{ ...risk_item, href: "//evil.example/steal" }], counts: { total: 1, overdue: 0 },
    }));
    renderApp();

    const menu = await openBell();
    expect(await within(menu).findByRole("menuitem", { name: "Notifications could not be loaded" })).toBeInTheDocument();
    expect(within(menu).queryByRole("menuitem", { name: /R-003/ })).not.toBeInTheDocument();
  });
});

describe("notificationDue", () => {
  it("matches the digest's due label", () => {
    expect(notificationDue({ severity: "overdue", due_at: "2026-09-01T00:00:00Z" })).toBe("Overdue");
    expect(notificationDue({ severity: "due_soon", due_at: "2026-10-12T09:00:00Z" })).toBe("Due 2026-10-12");
    expect(notificationDue({ severity: "open", due_at: null })).toBe("Waiting on you");
  });
});
