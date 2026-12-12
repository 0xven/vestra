import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, fakeFetch } from "./test/fakeApi";
import { withSession, writeActingAs } from "./test/fakeSession";

function renderApp(api: FakePolicyApi, route = "/policies") {
  vi.stubGlobal("fetch", vi.fn(fakeFetch(api, () => new Response("{}", { status: 500 }))));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const result = render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...result, queryClient };
}

function seeded() {
  return new FakePolicyApi([
    { title: "Access Control Policy", status: "published", owner: "alex-kennedy" },
    { title: "Information Security Policy", status: "draft", owner: "security" },
    { title: "Incident Response Plan", status: "needs_review", owner: "security" },
  ]);
}

beforeEach(() => writeActingAs(null));
afterEach(() => {
  writeActingAs(null);
  vi.unstubAllGlobals();
});

describe("Policies library", () => {
  it("renders policies from the API with derived attestation", async () => {
    renderApp(seeded());

    expect(await screen.findByRole("heading", { name: "Policies", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Policy library" });
    expect(within(table).getByText("Access Control Policy")).toBeInTheDocument();

    const row = within(table).getByText("Access Control Policy").closest("tr") as HTMLElement;
    expect(within(row).getByText("Published")).toBeInTheDocument();
    // One of four seeded users acknowledged, so the derived figure is 1 of 4.
    expect(within(row).getByText("1 of 4")).toBeInTheDocument();

    const draftRow = within(table).getByText("Information Security Policy").closest("tr") as HTMLElement;
    expect(within(draftRow).getByText("Not assigned")).toBeInTheDocument();
  });

  it("surfaces the server's reason when the API is unreachable", async () => {
    vi.stubGlobal("fetch", withSession(async () => new Response("nope", { status: 503 })));
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={["/policies"]}><App /></MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("Could not load policies")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});

describe("Policy lifecycle", () => {
  it("walks draft to published and reports what publishing actually did", async () => {
    const api = seeded();
    // Author as an owner, then approve as someone else, because a revision's
    // author may never approve their own work.
    writeActingAs("priya-raman");
    const { queryClient } = renderApp(api);

    await screen.findByRole("table", { name: "Policy library" });
    fireEvent.click(screen.getByRole("button", { name: /Add policy/ }));
    const dialog = await screen.findByRole("dialog", { name: "Add policy" });
    fireEvent.change(within(dialog).getByPlaceholderText("e.g. Remote Access Policy"), {
      target: { value: "AI Model Governance Policy" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create draft" }));

    const drawer = await screen.findByRole("dialog", { name: "AI Model Governance Policy" });
    expect(await screen.findByText("AI Model Governance Policy created")).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole("button", { name: /Submit for review/ }));
    await waitFor(() => expect(within(drawer).getByText("In review")).toBeInTheDocument());

    // Segregation of duties needs a different person to approve. There is no
    // in-app actor switcher anymore, so simulate a different signed-in session
    // the way a real second sign-in would: change who the server treats as the
    // caller, then refetch everything that depends on identity.
    writeActingAs("venkatesh");
    // Every read is actor-dependent, so drop the whole application cache, the
    // same way the old actor switcher did on every change.
    await queryClient.invalidateQueries({ queryKey: ["app"] });

    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Approve/ })).toBeInTheDocument());
    fireEvent.click(within(drawer).getByRole("button", { name: /Approve/ }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Publish/ })).toBeInTheDocument());

    fireEvent.click(within(drawer).getByRole("button", { name: /Publish/ }));

    // The response the prototype never gave: version, approver, assignment count.
    // The same facts appear in the toast, so scope to the result panel.
    const result = (await screen.findByText("Published v1")).closest(".publish-result") as HTMLElement;
    expect(within(result).getByText(/Approved by Venkatesh C/)).toBeInTheDocument();
    expect(within(result).getByText(/Assigned to 4 people/)).toBeInTheDocument();
    expect(within(result).getByText(/Next review/)).toBeInTheDocument();
    expect(screen.getByText(/AI Model Governance Policy published as v1/)).toBeInTheDocument();
  });

  it("refuses approval by the author and says why", async () => {
    const api = seeded();
    writeActingAs("alex-kennedy");   // approver, and will author the draft
    renderApp(api);

    await screen.findByRole("table", { name: "Policy library" });
    fireEvent.click(screen.getByRole("button", { name: /Add policy/ }));
    const dialog = await screen.findByRole("dialog", { name: "Add policy" });
    fireEvent.change(within(dialog).getByPlaceholderText("e.g. Remote Access Policy"), {
      target: { value: "Self Approved Policy" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create draft" }));

    const drawer = await screen.findByRole("dialog", { name: "Self Approved Policy" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Submit for review/ }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Approve/ })).toBeInTheDocument());
    fireEvent.click(within(drawer).getByRole("button", { name: /Approve/ }));

    expect(await screen.findByText("Action refused")).toBeInTheDocument();
    expect(await screen.findByText(/Segregation of duties requires a different approver/)).toBeInTheDocument();
  });

  it("saves an edit as a new revision and keeps the published one live", async () => {
    const api = seeded();
    renderApp(api);

    const table = await screen.findByRole("table", { name: "Policy library" });
    fireEvent.click(within(table).getByText("Access Control Policy"));
    const drawer = await screen.findByRole("dialog", { name: "Access Control Policy" });

    fireEvent.click(within(drawer).getByRole("button", { name: /Edit/ }));
    const editor = within(drawer).getByRole("textbox", { name: /Policy content/ });
    fireEvent.change(editor, { target: { value: "Revised access control requirements." } });
    fireEvent.change(within(drawer).getByPlaceholderText("What changed and why"), {
      target: { value: "Annual review" },
    });
    fireEvent.click(within(drawer).getByRole("button", { name: /Save as new revision/ }));

    expect(await screen.findByText("Saved v2")).toBeInTheDocument();
    // v2 is the working revision; v1 is still what people are held to.
    await waitFor(() => expect(within(drawer).getByText("v2")).toBeInTheDocument());
    const libraryRow = within(screen.getByRole("table", { name: "Policy library" }))
      .getByText("Access Control Policy").closest("tr") as HTMLElement;
    expect(within(libraryRow).getByText("v1 live")).toBeInTheDocument();
  });
});

describe("Deletion rules", () => {
  it("deletes an unpublished draft after confirmation", async () => {
    const api = seeded();
    renderApp(api);

    const table = await screen.findByRole("table", { name: "Policy library" });
    const row = within(table).getByText("Information Security Policy").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for Information Security Policy/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Information Security Policy/ });
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Delete" }));

    const confirm = await screen.findByRole("dialog", { name: /Delete Information Security Policy/ });
    fireEvent.click(within(confirm).getByRole("button", { name: /Delete permanently/ }));

    expect(await screen.findByText("Draft deleted")).toBeInTheDocument();
    await waitFor(() =>
      expect(within(screen.getByRole("table", { name: "Policy library" }))
        .queryByText("Information Security Policy")).toBeNull());
  });

  it("disables delete for a published policy and states the reason", async () => {
    const api = seeded();
    renderApp(api);

    const table = await screen.findByRole("table", { name: "Policy library" });
    const row = within(table).getByText("Access Control Policy").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for Access Control Policy/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Access Control Policy/ });

    const deleteItem = within(menu).getByRole("menuitem", { name: /Delete/ });
    expect(deleteItem).toBeDisabled();
    expect(deleteItem).toHaveTextContent(/Only an unpublished draft can be deleted/);
  });
});

describe("Assignments and attestation", () => {
  it("lets a person accept only their own assignment, and moves the derived percentage", async () => {
    writeActingAs("ben-aldridge");
    const api = seeded();
    renderApp(api);

    const table = await screen.findByRole("table", { name: "Policy library" });
    fireEvent.click(within(table).getByText("Access Control Policy"));
    const drawer = await screen.findByRole("dialog", { name: "Access Control Policy" });
    fireEvent.click(within(drawer).getByRole("tab", { name: /Assignments/ }));

    expect(await screen.findByText(/1 of 4 people have accepted/)).toBeInTheDocument();
    // Three people have not accepted, but only the signed-in person's row offers it.
    const pending = await within(drawer).findAllByRole("button", { name: "Accept" });
    expect(pending).toHaveLength(1);
    expect(within(drawer).getAllByText("Awaiting acceptance")).toHaveLength(2);
    fireEvent.click(pending[0]!);

    expect(await screen.findByText("Acknowledged")).toBeInTheDocument();
    await waitFor(() => expect(within(drawer).getByText(/2 of 4 people have accepted/)).toBeInTheDocument());
  });

  it("shows the audit trail for a policy", async () => {
    const api = seeded();
    renderApp(api);

    const table = await screen.findByRole("table", { name: "Policy library" });
    fireEvent.click(within(table).getByText("Incident Response Plan"));
    const drawer = await screen.findByRole("dialog", { name: "Incident Response Plan" });
    fireEvent.click(within(drawer).getByRole("tab", { name: /Audit trail/ }));

    fireEvent.click(within(drawer).getByRole("tab", { name: /Content/ }));
    fireEvent.click(within(drawer).getByRole("button", { name: /Submit for review/ }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Approve/ })).toBeInTheDocument());

    fireEvent.click(within(drawer).getByRole("tab", { name: /Audit trail/ }));
    expect(await screen.findByText("submit")).toBeInTheDocument();
  });
});

describe("Session actor", () => {
  it("disables author-only controls for an employee session", async () => {
    writeActingAs("ben-aldridge");
    renderApp(seeded());

    await screen.findByRole("table", { name: "Policy library" });
    // An employee cannot author, so the create control is disabled.
    await waitFor(() => expect(screen.getByRole("button", { name: /Add policy/ })).toBeDisabled());
  });
});
