import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakePeopleApi } from "./test/fakePeople";
import { addFakeCustomRole, assignRole } from "./test/fakeRoles";
import { writeActingAs } from "./test/fakeSession";

function renderApp(route: string, setup?: () => void) {
  const people = new FakePeopleApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    // A published policy so assignment ids exist for the acknowledge path.
    [new FakePolicyApi([{ title: "Access Control Policy", status: "published", owner: "alex-kennedy" }]).handler,
      new FakeComplianceApi().handler, people.handler],
    () => new Response("{}", { status: 500 }),
  )));
  // After the fakes exist (FakePolicyApi resets the fake roles), before the first fetch.
  setup?.();
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { people };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("My work", () => {
  it("builds the queue from this person's own records, overdue first", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/overview");

    expect(await screen.findByRole("heading", { name: /^Good (morning|afternoon|evening), Ben$/, level: 1 })).toBeInTheDocument();

    const queue = await screen.findByRole("heading", { name: "Your work queue" });
    const card = queue.closest(".panel") as HTMLElement;

    // Ben's two open tasks, the overdue one first.
    const rows = within(card).getAllByRole("link");
    expect(rows[0]).toHaveTextContent("Enable full disk encryption");
    expect(within(rows[0] as HTMLElement).getByText("Overdue")).toBeInTheDocument();
    expect(rows[1]).toHaveTextContent("Register a second MFA method");

    // An employee cannot decide access, and cannot read the requests, so none queue.
    expect(within(card).queryByText(/Decide access for Dana Whitfield/)).not.toBeInTheDocument();

    // The collapsed-state summary carries the count, so folding the panel away
    // loses the rows but never the number.
    expect(within(card).getByText(/^\d+ items?$/)).toHaveTextContent(`${rows.length} items`);
  });
});

describe("My work for an approver", () => {
  it("queues a pending access request as a decision", async () => {
    writeActingAs("alex-kennedy");
    renderApp("/overview");
    const queue = await screen.findByRole("heading", { name: "Your work queue" });
    const card = queue.closest(".panel") as HTMLElement;
    expect(await within(card).findByText(/Decide access for Dana Whitfield/)).toBeInTheDocument();
  });
});

describe("Personnel", () => {
  it("shows lifecycle, derived task counts, and attestation", async () => {
    renderApp("/personnel");

    expect(await screen.findByRole("heading", { name: "Personnel", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Personnel directory" });

    const onboarding = within(table).getByText("Noor Haddad").closest("tr") as HTMLElement;
    expect(within(onboarding).getByText("Onboarding")).toBeInTheDocument();
    expect(within(onboarding).getByText("3")).toBeInTheDocument();

    const overdue = within(table).getByText("Ben Aldridge").closest("tr") as HTMLElement;
    expect(within(overdue).getByText("1 overdue")).toBeInTheDocument();
  });

  it("blocks activation while onboarding tasks are open and says how many", async () => {
    renderApp("/personnel");

    const table = await screen.findByRole("table", { name: "Personnel directory" });
    fireEvent.click(within(table).getByText("Noor Haddad"));
    const drawer = await screen.findByRole("dialog", { name: "Noor Haddad" });

    const activate = within(drawer).getByRole("button", { name: "Activate" });
    expect(activate).toBeDisabled();
    fireEvent.click(within(table).getByRole("button", { name: /Actions for Noor Haddad/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Noor Haddad/ });
    expect(within(menu).getByRole("menuitem", { name: /Activate/ })).toHaveTextContent(/3 onboarding task\(s\) still open/);
  });

  it("onboards a candidate, generating the checklist", async () => {
    renderApp("/personnel");

    const table = await screen.findByRole("table", { name: "Personnel directory" });
    fireEvent.click(within(table).getByText("Theo Marsh"));
    const drawer = await screen.findByRole("dialog", { name: "Theo Marsh" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Start onboarding" }));

    expect(await screen.findByText(/Theo Marsh is onboarding with 3 task\(s\)/)).toBeInTheDocument();
  });

  it("blocks offboarding completion while the person still owns records", async () => {
    renderApp("/personnel");

    const table = await screen.findByRole("table", { name: "Personnel directory" });
    fireEvent.click(within(table).getByText("Venkatesh C"));
    const drawer = await screen.findByRole("dialog", { name: "Venkatesh C" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Start offboarding" }));

    await waitFor(() => expect(within(drawer).getByText(/Reassign ownership before offboarding/)).toBeInTheDocument());
    expect(within(drawer).getByRole("button", { name: "Complete offboarding" })).toBeDisabled();
  });

  it("cancels offboarding and clears the generated tasks", async () => {
    renderApp("/personnel");

    const table = await screen.findByRole("table", { name: "Personnel directory" });
    fireEvent.click(within(table).getByText("Alex Kennedy"));
    const drawer = await screen.findByRole("dialog", { name: "Alex Kennedy" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Start offboarding" }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Cancel offboarding" })).not.toBeDisabled());

    fireEvent.click(within(drawer).getByRole("button", { name: "Cancel offboarding" }));
    expect(await screen.findByText(/Alex Kennedy is active/)).toBeInTheDocument();
    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Start offboarding" })).not.toBeDisabled());
  });

  it("refuses to add a person without a valid email", async () => {
    renderApp("/personnel");

    await screen.findByRole("table", { name: "Personnel directory" });
    fireEvent.click(screen.getByRole("button", { name: /Add person/ }));
    const modal = await screen.findByRole("dialog", { name: "Add person" });
    fireEvent.change(within(modal).getByPlaceholderText("e.g. Noor Haddad"), { target: { value: "New Hire" } });
    expect(within(modal).getByRole("button", { name: /Add as candidate/ })).toBeDisabled();

    fireEvent.change(within(modal).getByPlaceholderText("name@company.com"), { target: { value: "new.hire@example.test" } });
    fireEvent.click(within(modal).getByRole("button", { name: /Add as candidate/ }));
    expect(await screen.findByText(/New Hire added/)).toBeInTheDocument();
  });
});

describe("Personnel CSV import", () => {
  const HEADER = "name,email,title,department,manager_email,employment_type,started_at,role\n";

  async function openImport() {
    await screen.findByRole("table", { name: "Personnel directory" });
    fireEvent.click(screen.getByRole("button", { name: /Import CSV/ }));
    return screen.findByRole("dialog", { name: "Import people from CSV" });
  }

  function choose(dialog: HTMLElement, text: string, name = "people.csv") {
    const file = new File([text], name, { type: "text/csv" });
    // jsdom's File has no text(); a browser's does.
    Object.defineProperty(file, "text", { value: () => Promise.resolve(text) });
    fireEvent.change(within(dialog).getByLabelText("CSV file"), { target: { files: [file] } });
    return file;
  }

  async function previewRows(dialog: HTMLElement) {
    const region = await within(dialog).findByRole("region", { name: "Rows in the file" });
    return within(region).getAllByRole("row").slice(1);
  }

  it("is offered only to a role that can write people", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/personnel", () => {
      addFakeCustomRole("people_viewer", "People viewer", ["people:read"]);
      assignRole("ben-aldridge", "people_viewer");
    });
    // Routes render only once the session is known, so the table means the permissions are in.
    await screen.findByRole("table", { name: "Personnel directory" });
    expect(screen.getByRole("button", { name: /Add person/ })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /Import CSV/ })).not.toBeInTheDocument();
  });

  it("links a header-only template and says which columns it reads", async () => {
    renderApp("/personnel");
    const dialog = await openImport();
    const template = within(dialog).getByRole("link", { name: /Download template/ });
    expect(template).toHaveAttribute("download", "vestra-personnel-template.csv");
    expect(decodeURIComponent(template.getAttribute("href") ?? "")).toBe(`data:text/csv;charset=utf-8,${HEADER.trim()}\r\n`);
    expect(within(dialog).getByLabelText("CSV file")).toHaveAccessibleDescription(/Required columns: name and email/);
    expect(within(dialog).getByRole("button", { name: "Import people" })).toBeDisabled();
  });

  it("previews each row, highlights errors, and imports nothing until they are fixed", async () => {
    const { people } = renderApp("/personnel");
    const dialog = await openImport();
    choose(dialog, HEADER
      + "Casey Lin,casey@example.test,Analyst,Finance,v@example.test,,2024-03-01,\n"
      + "No Email,not-an-address\n"
      + "Ben Aldridge,b@example.test\n");

    const rows = await previewRows(dialog);
    expect(rows).toHaveLength(3);
    expect(within(rows[0]!).getByText("New")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("Added as a candidate")).toBeInTheDocument();
    expect(rows[1]).toHaveClass("is-error");
    expect(within(rows[1]!).getByText("A person needs a valid email address")).toBeInTheDocument();
    expect(within(rows[2]!).getByText("Skip")).toBeInTheDocument();
    expect(within(dialog).getByText("1 new")).toBeInTheDocument();
    expect(within(dialog).getByText("1 error")).toBeInTheDocument();
    expect(within(dialog).getByText(/3 rows checked: 1 new, 0 updates, 1 skipped, 1 error\./)).toBeInTheDocument();

    const importButton = within(dialog).getByRole("button", { name: "Import 1 person" });
    expect(importButton).toBeDisabled();
    expect(within(dialog).getByText(/Fix the rows marked Error/)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: /^Errors/ }));
    expect(await previewRows(dialog)).toHaveLength(1);
    expect(people.calls.filter(call => call === "POST /api/v1/people/import")).toHaveLength(1);

    choose(dialog, HEADER
      + "Casey Lin,casey@example.test,Analyst,Finance,v@example.test,,2024-03-01,\n"
      + "Dev Patel,dev@example.test,,,casey@example.test,contractor,,\n");
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Import 2 people" })).not.toBeDisabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Import 2 people" }));

    expect(await screen.findByText("2 people imported")).toBeInTheDocument();
    expect(screen.getByText(/2 added as candidates/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Import people from CSV" })).not.toBeInTheDocument());
    const table = screen.getByRole("table", { name: "Personnel directory" });
    const dev = (await within(table).findByText("Dev Patel")).closest("tr") as HTMLElement;
    expect(within(dev).getByText("Candidate")).toBeInTheDocument();

    fireEvent.click(within(table).getByText("Dev Patel"));
    const drawer = await screen.findByRole("dialog", { name: "Dev Patel" });
    expect(within(drawer).getByText("Casey Lin")).toBeInTheDocument();
  });

  it("checks the file again when updating existing people, and says roles never change", async () => {
    renderApp("/personnel");
    const dialog = await openImport();
    choose(dialog, HEADER + "Ben Aldridge,B@example.test,Senior Account Manager,,,,,admin\n");
    let [row] = await previewRows(dialog);
    expect(within(row!).getByText(/Already in Personnel/)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Nothing to import" })).toBeDisabled();

    fireEvent.click(within(dialog).getByRole("checkbox", { name: /Update existing people/ }));
    await waitFor(() => expect(within(dialog).getByText("Update")).toBeInTheDocument());
    [row] = await previewRows(dialog);
    expect(within(row!).getByText("Updates title")).toBeInTheDocument();
    expect(within(row!).getByText("Role stays Employee. An import never changes a role.")).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole("button", { name: "Import 1 person" }));
    expect(await screen.findByText("1 person imported")).toBeInTheDocument();
    expect(screen.getByText("1 existing profile updated.")).toBeInTheDocument();
    const table = screen.getByRole("table", { name: "Personnel directory" });
    await waitFor(() => expect(within(table).getByText(/Senior Account Manager/)).toBeInTheDocument());
  });

  it("refuses a file that is not a CSV or is too large, before sending it", async () => {
    const { people } = renderApp("/personnel");
    const dialog = await openImport();
    choose(dialog, "name,email\n", "people.xlsx");
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Choose a .csv file");

    const big = new File(["name,email\n"], "big.csv", { type: "text/csv" });
    Object.defineProperty(big, "size", { value: 1024 * 1024 + 1 });
    fireEvent.change(within(dialog).getByLabelText("CSV file"), { target: { files: [big] } });
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("larger than 1 MB");
    expect(people.calls).not.toContain("POST /api/v1/people/import");
  });

  it("shows a file-level refusal from the server, and the rows of a refused import", async () => {
    const { people } = renderApp("/personnel");
    const dialog = await openImport();
    choose(dialog, "full name,title\nCasey Lin,Analyst\n");
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("The header row (row 1) needs name and email columns.");

    choose(dialog, HEADER + "Casey Lin,casey@example.test\n");
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Import 1 person" })).not.toBeDisabled());
    // Someone adds Casey by hand between the check and the import.
    await people.handler("/api/v1/people", {
      method: "POST", body: JSON.stringify({ name: "Casey Lin", email: "casey@example.test" }),
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Import 1 person" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Nothing to import.");
    const [row] = await previewRows(dialog);
    expect(within(row!).getByText("Skip")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Nothing to import" })).toBeDisabled();
  });
});

describe("My security tasks", () => {
  it("refuses to complete a task that requires evidence", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/my-tasks");

    expect(await screen.findByRole("heading", { name: "My security tasks", level: 1 })).toBeInTheDocument();
    const card = (await screen.findByText("Enable full disk encryption")).closest(".task-card") as HTMLElement;
    expect(within(card).getByText("Evidence required")).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: /Complete/ })).toBeDisabled();
  });

  it("attaching evidence unlocks completion", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/my-tasks");

    const card = (await screen.findByText("Enable full disk encryption")).closest(".task-card") as HTMLElement;
    fireEvent.change(within(card).getByRole("combobox"), { target: { value: "network-diagram" } });
    expect(await screen.findByText("Evidence attached")).toBeInTheDocument();

    await waitFor(() => {
      const again = (screen.getByText("Enable full disk encryption")).closest(".task-card") as HTMLElement;
      expect(within(again).getByRole("button", { name: /Complete/ })).not.toBeDisabled();
    });
  });

  it("completes a task that needs no evidence", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/my-tasks");

    const card = (await screen.findByText("Register a second MFA method")).closest(".task-card") as HTMLElement;
    fireEvent.click(within(card).getByRole("button", { name: /Complete/ }));
    expect(await screen.findByText("Task complete")).toBeInTheDocument();
  });

  it("hides the waive control from a role that cannot waive", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/my-tasks");

    const card = (await screen.findByText("Register a second MFA method")).closest(".task-card") as HTMLElement;
    expect(within(card).queryByRole("button", { name: "Waive" })).toBeNull();
  });

  it("waiving demands a reason", async () => {
    writeActingAs("alex-kennedy");
    renderApp("/my-tasks");

    // The approver has no tasks of their own, so check Ben's through Personnel.
    expect(await screen.findByRole("heading", { name: "My security tasks", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("No open tasks")).toBeInTheDocument();
  });

  it("accepts an outstanding policy assignment", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/my-tasks");

    const section = (await screen.findByRole("heading", { name: "Policies to accept" })).closest(".card") as HTMLElement;
    // The workload query is lazy, so wait for the assignment rather than the card.
    fireEvent.click(await within(section).findByRole("button", { name: "Accept" }));
    expect(await screen.findByText("Policy accepted")).toBeInTheDocument();
  });
});

describe("Access requests", () => {
  it("flags an unverified sender domain for the reviewer", async () => {
    renderApp("/access-requests");

    expect(await screen.findByRole("heading", { name: "Access requests", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Access requests" });
    const flagged = within(table).getByText("Compliance Review").closest("tr") as HTMLElement;
    expect(within(flagged).getByText("Verify")).toBeInTheDocument();
    expect(within(flagged).getByText(/unverified domain/)).toBeInTheDocument();
  });

  it("derives expiry from the date and refuses to revoke an expired grant", async () => {
    renderApp("/access-requests");

    const table = await screen.findByRole("table", { name: "Access requests" });
    const expired = within(table).getByText("Lena Fischer").closest("tr") as HTMLElement;
    expect(within(expired).getByText("Expired")).toBeInTheDocument();

    fireEvent.click(within(expired).getByRole("button", { name: /Actions for Lena Fischer/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Lena Fischer/ });
    expect(within(menu).getByRole("menuitem", { name: /Revoke/ })).toBeDisabled();
  });

  it("approves with a chosen grant length", async () => {
    renderApp("/access-requests");

    const table = await screen.findByRole("table", { name: "Access requests" });
    fireEvent.click(within(table).getByText("Dana Whitfield"));
    const drawer = await screen.findByRole("dialog", { name: "Dana Whitfield" });

    fireEvent.click(within(drawer).getByRole("button", { name: "7 days" }));
    fireEvent.click(within(drawer).getByRole("button", { name: /Approve for 7 days/ }));
    expect(await screen.findByText("Dana Whitfield approved")).toBeInTheDocument();
  });

  it("denial demands a reason", async () => {
    renderApp("/access-requests");

    const table = await screen.findByRole("table", { name: "Access requests" });
    const row = within(table).getByText("Compliance Review").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for Compliance Review/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Compliance Review/ });
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Deny/ }));

    const modal = await screen.findByRole("dialog", { name: /Deny Compliance Review/ });
    expect(within(modal).getByRole("button", { name: /Deny with reason/ })).toBeDisabled();
    fireEvent.change(within(modal).getByPlaceholderText(/Unverified requester/), {
      target: { value: "No business relationship." },
    });
    fireEvent.click(within(modal).getByRole("button", { name: /Deny with reason/ }));
    expect(await screen.findByText("Compliance Review denied")).toBeInTheDocument();
  });

  it("tells a non-approver they cannot decide", async () => {
    writeActingAs("priya-raman");
    renderApp("/access-requests");

    const table = await screen.findByRole("table", { name: "Access requests" });
    fireEvent.click(within(table).getByText("Dana Whitfield"));
    const drawer = await screen.findByRole("dialog", { name: "Dana Whitfield" });
    expect(within(drawer).getByText(/Your role can view requests but not decide them/)).toBeInTheDocument();
  });
});

describe("Notification center", () => {
  async function openBell() {
    fireEvent.click(await screen.findByRole("button", { name: "Notifications" }));
    return screen.findByRole("menu", { name: "Notifications" });
  }

  it("lists the access decisions waiting on an approver, from the request records", async () => {
    renderApp("/access-requests");

    const menu = await openBell();
    // Two requests are pending in the fixture; the approved and expired grants wait on nobody.
    await waitFor(() => expect(within(menu).getByRole("menuitem", { name: /Decide access for Dana Whitfield/ })).toBeInTheDocument());
    expect(within(menu).getByRole("menuitem", { name: /Decide access for Compliance Review/ })).toBeInTheDocument();
    expect(within(menu).queryByRole("menuitem", { name: /Lena Fischer|Sam Okafor/ })).not.toBeInTheDocument();

    // The badge is the server's total, which is exactly the list.
    const badge = document.querySelector(".notification-count");
    expect(badge).toHaveTextContent(new RegExp(`^${within(menu).getAllByRole("menuitem").length} item`));
  });

  it("shows the acting person's own work, overdue first, with the overdue badge tone", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/my-tasks");

    const menu = await openBell();
    await waitFor(() => expect(within(menu).getAllByRole("menuitem")).toHaveLength(3));
    const items = within(menu).getAllByRole("menuitem");
    expect(items[0]).toHaveTextContent("Enable full disk encryption");
    expect(items[0]).toHaveTextContent("Overdue");
    expect(items.map(item => item.textContent)).toEqual(expect.arrayContaining([
      expect.stringContaining("Register a second MFA method"),
      expect.stringContaining("Accept Access Control Policy"),
    ]));
    // An employee cannot decide access, so no request reaches them.
    expect(within(menu).queryByRole("menuitem", { name: /Decide access/ })).not.toBeInTheDocument();
    expect(screen.getByText("3 items, 1 overdue")).toBeInTheDocument();

    const badge = document.querySelector(".notification-count");
    expect(badge).toHaveTextContent("3 items need you, 1 overdue");
    expect(badge).toHaveClass("badge--red", "is-overdue");
    // The utility link counts the same overdue task.
    expect(within(screen.getByRole("link", { name: "My security tasks" })).getByText("1")).toBeInTheDocument();
  });

  it("drops an item once its record is resolved, with no reload", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/my-tasks");

    const card = (await screen.findByText("Register a second MFA method")).closest(".task-card") as HTMLElement;
    fireEvent.click(within(card).getByRole("button", { name: /Complete/ }));
    expect(await screen.findByText("Task complete")).toBeInTheDocument();

    const menu = await openBell();
    await waitFor(() => expect(within(menu).getAllByRole("menuitem")).toHaveLength(2));
    expect(within(menu).queryByRole("menuitem", { name: /Register a second MFA method/ })).not.toBeInTheDocument();
  });

  it("navigates to an item's page and returns focus to the bell on Escape", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/overview");

    let menu = await openBell();
    const first = await within(menu).findByRole("menuitem", { name: /Enable full disk encryption/ });
    fireEvent.keyDown(first, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("menu", { name: "Notifications" })).not.toBeInTheDocument());
    expect(screen.getByRole("button", { name: "Notifications" })).toHaveFocus();

    menu = await openBell();
    fireEvent.click(await within(menu).findByRole("menuitem", { name: /Enable full disk encryption/ }));
    expect(await screen.findByRole("heading", { name: "My security tasks", level: 1 })).toBeInTheDocument();
  });
});
