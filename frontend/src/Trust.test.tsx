import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakePeopleApi } from "./test/fakePeople";
import { FakeTrustApi } from "./test/fakeTrust";
import { writeActingAs } from "./test/fakeSession";

function renderApp(route: string, setup?: (trust: FakeTrustApi) => void) {
  const trust = new FakeTrustApi();
  setup?.(trust);
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([{ title: "Access Control Policy", status: "published" }]).handler,
      new FakeComplianceApi().handler, new FakePeopleApi().handler, trust.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { trust };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("Answer library", () => {
  it("shows derived state, source counts, and reuse", async () => {
    renderApp("/answer-library");

    expect(await screen.findByRole("heading", { name: "Answer library", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Answer library" });

    const approved = within(table).getByText(/multi-factor authentication required/i).closest("tr") as HTMLElement;
    expect(within(approved).getByText("Approved")).toBeInTheDocument();

    // Approved but past its review date reports review due, derived from the date.
    const stale = within(table).getByText("How is data encrypted in transit?").closest("tr") as HTMLElement;
    expect(within(stale).getByText("Review due")).toBeInTheDocument();

    // A draft with no source says so rather than looking merely unapproved.
    const unproven = within(table).getByText(/retain customer data/i).closest("tr") as HTMLElement;
    expect(within(unproven).getByText("Nothing")).toBeInTheDocument();
  });

  it("refuses approval while nothing backs the answer, and says what is needed", async () => {
    renderApp("/answer-library");

    const table = await screen.findByRole("table", { name: "Answer library" });
    const row = within(table).getByText(/retain customer data/i).closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for/ });
    expect(within(menu).getByRole("menuitem", { name: /Approve/ }))
      .toHaveTextContent(/Link a policy, document, or control/);
  });

  it("links a source and then approves, both persisting", async () => {
    renderApp("/answer-library");

    const table = await screen.findByRole("table", { name: "Answer library" });
    fireEvent.click(within(table).getByText(/retain customer data/i));
    const drawer = await screen.findByRole("dialog", { name: /retain customer data/i });

    expect(within(drawer).getByText(/Nothing backs this answer yet/)).toBeInTheDocument();
    fireEvent.change(within(drawer).getByLabelText("Record"), {
      target: { value: "access-control-policy" },
    });
    fireEvent.click(within(drawer).getByRole("button", { name: /Link source/ }));

    await waitFor(() => expect(screen.getByText("Source linked")).toBeInTheDocument());
    fireEvent.click(within(drawer).getByRole("button", { name: /^Approve$/ }));
    await waitFor(() => expect(screen.getByText(/Approved by/)).toBeInTheDocument());
  });

  it("warns that rewording approved wording withdraws the approval", async () => {
    renderApp("/answer-library");

    const table = await screen.findByRole("table", { name: "Answer library" });
    fireEvent.click(within(table).getByText(/multi-factor authentication required/i));
    const drawer = await screen.findByRole("dialog", { name: /multi-factor authentication/i });

    fireEvent.change(within(drawer).getByLabelText(/Answer given to customers/), {
      target: { value: "Different wording entirely." },
    });
    expect(within(drawer).getByText(/returns the answer to draft/)).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole("button", { name: "Save wording" }));
    await waitFor(() => {
      const row = within(screen.getByRole("table", { name: "Answer library" }))
        .getByText(/multi-factor authentication required/i).closest("tr") as HTMLElement;
      expect(within(row).getByText("Draft")).toBeInTheDocument();
    });
  });

  it("removing the last source demotes the answer and says so", async () => {
    renderApp("/answer-library");

    const table = await screen.findByRole("table", { name: "Answer library" });
    fireEvent.click(within(table).getByText("How is data encrypted in transit?"));
    const drawer = await screen.findByRole("dialog", { name: "How is data encrypted in transit?" });

    fireEvent.click(within(drawer).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(screen.getByText(/went back to draft/)).toBeInTheDocument());
  });

  it("sends an employee, who cannot read the answer library, back to My work", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/answer-library");
    expect(await screen.findByRole("heading", { name: /^Good \w+, Ben$/, level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Answer library" })).not.toBeInTheDocument();
  });

  it("keeps an approved answer from being deleted", async () => {
    renderApp("/answer-library");

    const table = await screen.findByRole("table", { name: "Answer library" });
    const row = within(table).getByText(/multi-factor authentication required/i).closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for/ });
    expect(within(menu).getByRole("menuitem", { name: /Delete/ })).toHaveTextContent(/Archive it instead/);
  });
});

describe("Questionnaires", () => {
  it("counts progress from approved answers only", async () => {
    renderApp("/questionnaires");

    expect(await screen.findByRole("heading", { name: "Questionnaires", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Questionnaires" });
    const row = within(table).getByText("Cyber insurance renewal").closest("tr") as HTMLElement;
    // One of three approved, so a third, even though a second answer is written.
    expect(within(row).getByText("1 of 3")).toBeInTheDocument();
  });

  it("refuses to send while answers are unapproved and says how many", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });

    const send = within(drawer).getByRole("button", { name: /Send to the customer/ });
    expect(send).toBeDisabled();
    expect(within(drawer).getByText(/2 of 3 answers still need approval/)).toBeInTheDocument();
  });

  it("offers library matches with the score and the words that matched", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });

    // The unanswered question is a paraphrase of an approved library question.
    fireEvent.click(within(drawer).getByRole("button", { name: /Do you require MFA for every administrator/ }));
    await waitFor(() => expect(drawer.querySelector(".library-match")).not.toBeNull());
    const card = drawer.querySelector(".library-match") as HTMLElement;
    expect(within(card).getByText(/Is multi-factor authentication required/)).toBeInTheDocument();
    expect(within(card).getByText(/% overlap/)).toBeInTheDocument();
    expect(within(card).getByText(/Matched on/)).toBeInTheDocument();
  });

  it("says plainly that matching is term overlap, not a language model", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });
    expect(await within(drawer).findByText(/Term overlap, not a\s+language model/)).toBeInTheDocument();
  });

  it("reuses library wording and records that it came from the library", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });

    fireEvent.click(within(drawer).getByRole("button", { name: /Do you require MFA for every administrator/ }));
    const useThis = await within(drawer).findByRole("button", { name: /Use this/ });
    fireEvent.click(useThis);

    await waitFor(() => expect(screen.getByText(/Pulled from the library/)).toBeInTheDocument());
  });

  it("approves an answer and moves the derived progress", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });

    // Opening the drawer expands the first answer still needing approval.
    const expanded = drawer.querySelector(".question-card.is-selected") as HTMLElement;
    expect(within(expanded).getByText(/disaster recovery testing/)).toBeInTheDocument();
    fireEvent.click(within(expanded).getByRole("button", { name: /^Approve$/ }));

    await waitFor(() => expect(screen.getByText("2 of 3 approved.")).toBeInTheDocument());
  });

  it("locks a questionnaire that was sent, and keeps it as a record", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    const row = within(table).getByText("Healthcare vendor assessment").closest("tr") as HTMLElement;
    expect(within(row).getByText("Sent")).toBeInTheDocument();

    fireEvent.click(within(row).getByRole("button", { name: /Actions for/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for/ });
    expect(within(menu).getByRole("menuitem", { name: /Delete/ })).toHaveTextContent(/kept as a record/);
  });

  it("tells an owner they cannot approve an answer to a customer", async () => {
    writeActingAs("priya-raman");
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });

    const expanded = drawer.querySelector(".question-card.is-selected") as HTMLElement;
    expect(within(expanded).getByText(/An approver or admin must approve an answer/)).toBeInTheDocument();
  });

  it("imports questions from a CSV file and reports what the server counted", async () => {
    const { trust } = renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });
    expect(within(drawer).getByRole("button", { name: /Import CSV/ })).toBeEnabled();

    // A header column named Question, one question already held (in other case), and one blank row.
    const content = "ID,Question\n1,Do you encrypt backups?\n2,DO YOU CARRY OUT DISASTER RECOVERY TESTING?\n3,\n"
      + "4,\"Is there a written incident response plan, and is it tested?\"\n";
    const file = new File([content], "questions.csv", { type: "text/csv" });
    // jsdom's File has no text(); a browser's does.
    Object.defineProperty(file, "text", { value: () => Promise.resolve(content) });
    fireEvent.change(within(drawer).getByLabelText("CSV file of questions to import"), { target: { files: [file] } });

    expect(await screen.findByText("2 questions imported")).toBeInTheDocument();
    expect(screen.getByText("1 question was already in the questionnaire. 1 blank row skipped.")).toBeInTheDocument();
    expect(trust.calls).toContain("POST /api/v1/questionnaires/cyber-insurance/import");
    expect(await within(drawer).findByRole("button", { name: /Do you encrypt backups\?/ })).toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: /written incident response plan, and is it tested\?/ }))
      .toBeInTheDocument();
    expect(within(drawer).getByText("1 of 5 approved")).toBeInTheDocument();
  });

  it("offers export but not import on a questionnaire that was sent", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Healthcare vendor assessment"));
    const drawer = await screen.findByRole("dialog", { name: "Healthcare vendor assessment" });
    expect(within(drawer).queryByRole("button", { name: /Import CSV/ })).not.toBeInTheDocument();
    expect(within(drawer).queryByLabelText("CSV file of questions to import")).not.toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: "Export questionnaire" })).toBeEnabled();
  });

  it("exports the questionnaire and downloads the file the server built", async () => {
    Object.assign(URL, { createObjectURL: vi.fn(() => "blob:nullexpert"), revokeObjectURL: vi.fn() });
    const downloads: string[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(this.download);
    });
    const { trust } = renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Export questionnaire" }));
    const menu = await screen.findByRole("menu", { name: "Export questionnaire" });
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Export as CSV" }));

    expect(await screen.findByText("Cyber insurance renewal exported")).toBeInTheDocument();
    expect(screen.getByText("3 questions, 1 approved, downloaded as CSV.")).toBeInTheDocument();
    expect(trust.calls).toContain("GET /api/v1/questionnaires/cyber-insurance/export?format=csv");
    expect(downloads).toEqual(["nullexpert-questionnaire-cyber-insurance-2026-08-22.csv"]);
    const blob = vi.mocked(URL.createObjectURL).mock.calls[0]![0] as Blob;
    expect(blob.type).toBe("text/csv;charset=utf-8");
    expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:nullexpert");
    click.mockRestore();
  });

  it("will not promote a question the library already holds", async () => {
    renderApp("/questionnaires");

    const table = await screen.findByRole("table", { name: "Questionnaires" });
    fireEvent.click(within(table).getByText("Cyber insurance renewal"));
    const drawer = await screen.findByRole("dialog", { name: "Cyber insurance renewal" });

    // The expanded answer is freehand for a question the library does not hold,
    // so it can be promoted. The MFA answer came from the library and cannot.
    const expanded = drawer.querySelector(".question-card.is-selected") as HTMLElement;
    expect(within(expanded).getByRole("button", { name: /Add to library/ })).toBeEnabled();

    fireEvent.click(within(drawer).getByRole("button", { name: /Is multi-factor authentication required/ }));
    const reused = drawer.querySelector(".question-card.is-selected") as HTMLElement;
    expect(within(reused).getByRole("button", { name: /Add to library/ })).toBeDisabled();
    expect(within(reused).getByText(/already came from the library/)).toBeInTheDocument();
  });
});

describe("Trust Center", () => {
  it("shows the derived readiness the internal register reports", async () => {
    renderApp("/trust-center");

    expect(await screen.findByRole("heading", { name: "Trust Center", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("6 of 25 controls ready")).toBeInTheDocument();
    expect(screen.getByText(/computed from the control register, not entered by hand/)).toBeInTheDocument();
  });

  it("reports the publication as an act with a revision and a publisher", async () => {
    renderApp("/trust-center");
    expect(await screen.findByText("Revision 3")).toBeInTheDocument();
    expect(screen.getByText(/by Alex Kennedy/)).toBeInTheDocument();
  });

  it("withholds an item whose record stops holding up, and says why", async () => {
    const { trust } = renderApp("/trust-center");

    // Published to start with.
    expect(await screen.findByText("External penetration test report 2026")).toBeInTheDocument();

    // The document is archived elsewhere in the product. Nobody edits the page.
    trust.archivedDocuments.add("pentest-2026");

    // Publishing again must not resurrect it: the projection is recomputed.
    fireEvent.click(screen.getByRole("button", { name: /Publish changes/ }));
    await waitFor(() => expect(screen.getByText(/1 withheld/)).toBeInTheDocument());
    expect(await screen.findByText(/are not being shown to customers/)).toBeInTheDocument();
    expect(screen.getByText("The document is archived")).toBeInTheDocument();
  });

  it("stops showing a demoted library answer to customers", async () => {
    const { trust } = renderApp("/trust-center");
    await screen.findByRole("tab", { name: /What is published/ });

    // Reword the published answer through the library, which withdraws approval.
    await trust.handler("/api/v1/answers/mfa-required", {
      method: "PATCH",
      headers: { "X-NullExpert-Actor": "venkatesh", "Content-Type": "application/json" },
      body: JSON.stringify({ answer: "Reworded and no longer approved." }),
    });

    fireEvent.click(screen.getByRole("button", { name: /Publish changes/ }));
    await waitFor(() => expect(screen.getByText(/1 withheld/)).toBeInTheDocument());
    expect(await screen.findByText(/is draft, not approved/)).toBeInTheDocument();
  });

  it("shows nothing to a visitor once the page is taken down", async () => {
    renderApp("/trust-center");
    await screen.findByRole("heading", { name: "Trust Center", level: 1 });

    fireEvent.click(await screen.findByRole("button", { name: /Take down/ }));
    const confirm = await screen.findByRole("dialog", { name: "Take the Trust Center offline?" });
    fireEvent.click(within(confirm).getByRole("button", { name: "Unpublish" }));
    await waitFor(() => expect(screen.getByText("Trust Center taken down")).toBeInTheDocument());
    expect(await screen.findByText("Nothing is public yet")).toBeInTheDocument();
  });

  it("offers only records that are fit to publish", async () => {
    renderApp("/trust-center");
    fireEvent.click(await screen.findByRole("tab", { name: /What is published/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Add to the page/ }));
    const modal = await screen.findByRole("dialog", { name: /Add to the Trust Center/ });

    const options = within(modal).getByLabelText("Record");
    // The unapproved retention answer must not be offered.
    expect(within(options).queryByText(/retain customer data/i)).not.toBeInTheDocument();
    expect(within(options).getByText(/multi-factor authentication/i)).toBeInTheDocument();
  });

  it("tells an owner they cannot publish", async () => {
    writeActingAs("priya-raman");
    renderApp("/trust-center");

    await screen.findByRole("heading", { name: "Trust Center", level: 1 });
    expect(await screen.findByText(/An approver or admin publishes the Trust Center/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Publish changes/ })).toBeDisabled();
  });

  it("sets the public address and shows the link to copy", async () => {
    const writeText = vi.fn(async (_text: string) => undefined);
    Object.defineProperty(window.navigator, "clipboard", { value: { writeText }, configurable: true });
    const { trust } = renderApp("/trust-center");

    expect(await screen.findByText(/No address yet/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Set address" }));
    const dialog = await screen.findByRole("dialog", { name: "Public address" });
    const field = within(dialog).getByLabelText("Address");

    // Explained before it is sent.
    fireEvent.change(field, { target: { value: "ab" } });
    expect(within(dialog).getByText("Use 3 to 60 characters.")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Save address" })).toBeDisabled();

    // Typed in capitals, stored lowercase.
    fireEvent.change(field, { target: { value: "Example-Payments" } });
    expect(field).toHaveValue("example-payments");
    fireEvent.click(within(dialog).getByRole("button", { name: "Save address" }));

    await waitFor(() => expect(screen.getByText("Public address saved")).toBeInTheDocument());
    expect(trust.slug).toBe("example-payments");
    const link = await screen.findByRole("link", { name: /\/trust\/example-payments$/ });
    expect(link).toHaveAttribute("href", "/trust/example-payments");
    expect(screen.getByText(/can read the published page without signing in/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Copy link" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(`${window.location.origin}/trust/example-payments`));
    Reflect.deleteProperty(window.navigator, "clipboard");
  });

  it("refuses an address another company holds, and says so beside the field", async () => {
    const { trust } = renderApp("/trust-center", fake => { fake.slug = "example-payments"; });

    fireEvent.click(await screen.findByRole("button", { name: "Change address" }));
    const dialog = await screen.findByRole("dialog", { name: "Public address" });
    expect(within(dialog).getByText(/breaks any link already shared/)).toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText("Address"), { target: { value: "taken-elsewhere" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save address" }));

    expect(await within(dialog).findByText(/'taken-elsewhere' is already in use/)).toBeInTheDocument();
    expect(trust.slug).toBe("example-payments");
  });
});

/** No session at all: the session route and every console route answer 401, as the server does. */
function renderSignedOut(route: string, trust: FakeTrustApi) {
  const requested: string[] = [];
  const unauthenticated = () => new Response(
    JSON.stringify({ error: "unauthenticated", message: "Sign in to continue" }),
    { status: 401, headers: { "Content-Type": "application/json" } },
  );
  vi.stubGlobal("fetch", vi.fn(async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    requested.push(url);
    return url.includes("/api/v1/public/") ? trust.handler(url, init) : unauthenticated();
  }));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { requested };
}

describe("Public Trust Center", () => {
  it("renders at its address without a session", async () => {
    const trust = new FakeTrustApi();
    trust.slug = "example-payments";
    const { requested } = renderSignedOut("/trust/example-payments", trust);

    expect(await screen.findByRole("heading", { name: "Security you can check", level: 1 })).toBeInTheDocument();
    expect(screen.getByText("Example Payments Co")).toBeInTheDocument();
    expect(screen.getByText("6 of 25 controls ready")).toBeInTheDocument();
    expect(screen.getByText("Is multi-factor authentication required for administrative access?")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /security@example\.test/ })).toHaveAttribute("href", "mailto:security@example.test");
    expect(screen.getByText(/Powered by Vestra/)).toBeInTheDocument();

    // No sign-in form, no console, and it never even asked who is signed in.
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Primary navigation" })).not.toBeInTheDocument();
    expect(requested.some(url => url.endsWith("/api/v1/session"))).toBe(false);
    expect(requested).toEqual(["/api/v1/public/trust/example-payments"]);
  });

  it("shows not found for an address nobody holds", async () => {
    const trust = new FakeTrustApi();
    trust.slug = "example-payments";
    renderSignedOut("/trust/no-such-company", trust);

    expect(await screen.findByRole("heading", { name: "This Trust Center is not available", level: 1 })).toBeInTheDocument();
    expect(screen.queryByText("Example Payments Co")).not.toBeInTheDocument();
  });

  it("shows the same not found for a page that is not published", async () => {
    const trust = new FakeTrustApi();
    trust.slug = "example-payments";
    await trust.handler("/api/v1/trust-center/unpublish", { method: "POST" });
    renderSignedOut("/trust/example-payments", trust);

    expect(await screen.findByRole("heading", { name: "This Trust Center is not available", level: 1 })).toBeInTheDocument();
    expect(screen.queryByText("Security you can check")).not.toBeInTheDocument();
  });

  it("shows not found when the address is missing", async () => {
    const { requested } = renderSignedOut("/trust", new FakeTrustApi());

    expect(await screen.findByRole("heading", { name: "This Trust Center is not available", level: 1 })).toBeInTheDocument();
    expect(requested).toEqual([]);
  });

  it("renders the same page, outside the console, for someone signed in", async () => {
    renderApp("/trust/example-payments", fake => { fake.slug = "example-payments"; });

    expect(await screen.findByRole("heading", { name: "Security you can check", level: 1 })).toBeInTheDocument();
    expect(screen.getByText("Example Payments Co")).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Primary navigation" })).not.toBeInTheDocument();
  });
});
