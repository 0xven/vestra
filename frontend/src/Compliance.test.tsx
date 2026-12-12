import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { writeActingAs } from "./test/fakeSession";

function renderApp(route: string, compliance = new FakeComplianceApi()) {
  const policies = new FakePolicyApi([{ title: "Access Control Policy", status: "published", owner: "alex-kennedy" }]);
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [policies.handler, compliance.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { policies, compliance };
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("Controls", () => {
  it("shows readiness and honest monitoring state per control", async () => {
    renderApp("/controls");

    expect(await screen.findByRole("heading", { name: "Controls", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Control library" });

    const monitored = within(table).getByText("8.4.2").closest("tr") as HTMLElement;
    expect(within(monitored).getByText("Awaiting first run")).toBeInTheDocument();

    // A control declaring an unregistered module must say so rather than imply coverage.
    const declared = within(table).getByText("8.3.6").closest("tr") as HTMLElement;
    expect(within(declared).getByText("Declared, not registered")).toBeInTheDocument();

    const manual = within(table).getByText("9.1.1").closest("tr") as HTMLElement;
    expect(within(manual).getByText("Manual")).toBeInTheDocument();
  });

  it("refuses to mark a control implemented with nothing to prove it", async () => {
    renderApp("/controls");

    const table = await screen.findByRole("table", { name: "Control library" });
    fireEvent.click(within(table).getByText("3.2.1"));
    const drawer = await screen.findByRole("dialog", { name: /3.2.1/ });

    const button = within(drawer).getByRole("button", { name: /Implemented/ });
    expect(button).toBeDisabled();
    expect(within(drawer).getByText("Gap")).toBeInTheDocument();
  });

  it("linking evidence unlocks implementation and moves readiness to ready", async () => {
    renderApp("/controls");

    const table = await screen.findByRole("table", { name: "Control library" });
    fireEvent.click(within(table).getByText("3.2.1"));
    const drawer = await screen.findByRole("dialog", { name: /3.2.1/ });

    fireEvent.click(within(drawer).getByRole("tab", { name: /Evidence/ }));
    const pickers = await within(drawer).findAllByRole("combobox");
    fireEvent.change(pickers[0]!, { target: { value: "network-diagram" } });

    expect(await screen.findByText("Evidence linked")).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole("tab", { name: /State/ }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Implemented/ })).not.toBeDisabled());
    fireEvent.click(within(drawer).getByRole("button", { name: /Implemented/ }));
    await waitFor(() => expect(within(drawer).getByText("Ready")).toBeInTheDocument());
  });

  it("demotes an implemented control when its last proof is removed", async () => {
    renderApp("/controls");

    const table = await screen.findByRole("table", { name: "Control library" });
    fireEvent.click(within(table).getByText("1.2.1"));
    const drawer = await screen.findByRole("dialog", { name: /1.2.1/ });
    expect(within(drawer).getByText("Ready")).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole("tab", { name: /Evidence/ }));
    fireEvent.click(await within(drawer).findByRole("button", { name: /Unlink/ }));

    expect(await screen.findByText(/lost its last proof/)).toBeInTheDocument();
  });

  it("maps a policy as proof and unmaps it again", async () => {
    renderApp("/controls");

    const table = await screen.findByRole("table", { name: "Control library" });
    fireEvent.click(within(table).getByText("3.2.1"));
    const drawer = await screen.findByRole("dialog", { name: /3.2.1/ });

    fireEvent.click(within(drawer).getByRole("tab", { name: /Evidence/ }));
    const pickers = await within(drawer).findAllByRole("combobox");
    fireEvent.change(pickers[1]!, { target: { value: "access-control-policy" } });
    expect(await screen.findByText("Policy linked")).toBeInTheDocument();

    fireEvent.click(within(drawer).getByRole("tab", { name: /State/ }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Implemented/ })).not.toBeDisabled());
    fireEvent.click(within(drawer).getByRole("button", { name: /Implemented/ }));
    await waitFor(() => expect(within(drawer).getByText("Ready")).toBeInTheDocument());

    // A mapping that can be made must be removable, and removing the last proof
    // must not leave the control claiming to be implemented.
    fireEvent.click(within(drawer).getByRole("tab", { name: /Evidence/ }));
    fireEvent.click(await within(drawer).findByRole("button", { name: /Unmap/ }));
    expect(await screen.findByText(/lost its last proof/)).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole("tab", { name: /State/ }));
    await waitFor(() => expect(within(drawer).getByText("Partial")).toBeInTheDocument());
  });

  it("does not accept a declared check module as proof", async () => {
    renderApp("/controls");

    const table = await screen.findByRole("table", { name: "Control library" });
    // 8.4.2 declares a registered module that has never produced a result.
    fireEvent.click(within(table).getByText("8.4.2"));
    const drawer = await screen.findByRole("dialog", { name: /8.4.2/ });

    expect(within(drawer).getAllByText("Awaiting first run").length).toBeGreaterThan(0);
    expect(within(drawer).getByRole("button", { name: /Implemented/ })).toBeDisabled();
    expect(within(drawer).getByText(/passing registered check/)).toBeInTheDocument();
  });

  it("requires an exception note before excluding a control", async () => {
    renderApp("/controls");

    const table = await screen.findByRole("table", { name: "Control library" });
    fireEvent.click(within(table).getByText("9.1.1"));
    const drawer = await screen.findByRole("dialog", { name: /9.1.1/ });

    const exclude = within(drawer).getByRole("button", { name: /Not applicable/ });
    expect(exclude).toBeDisabled();

    fireEvent.change(within(drawer).getByPlaceholderText(/Required before excluding/), {
      target: { value: "All infrastructure is cloud hosted." },
    });
    fireEvent.click(within(drawer).getByRole("button", { name: "Save exception note" }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Not applicable/ })).not.toBeDisabled());

    fireEvent.click(within(drawer).getByRole("button", { name: /Not applicable/ }));
    await waitFor(() => expect(within(drawer).getByText("Excluded")).toBeInTheDocument());
  });

  it("sends an employee, who cannot read controls, back to My work", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/controls");
    expect(await screen.findByRole("heading", { name: /^Good \w+, Ben$/, level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Control library" })).not.toBeInTheDocument();
  });

  it("blocks control edits for a read-only auditor", async () => {
    writeActingAs("quinn-auditor");
    renderApp("/controls");

    const table = await screen.findByRole("table", { name: "Control library" });
    fireEvent.click(within(table).getByText("3.2.1"));
    const drawer = await screen.findByRole("dialog", { name: /3.2.1/ });
    expect(within(drawer).getByRole("button", { name: /In progress/ })).toBeDisabled();
  });
});

describe("Frameworks", () => {
  it("derives readiness from control state and shows unmapped frameworks honestly", async () => {
    renderApp("/frameworks");

    expect(await screen.findByRole("heading", { name: "Frameworks", level: 1 })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: /PCI DSS 4.0/ })).toBeInTheDocument();
    // One of five seeded controls is ready, and none are excluded.
    expect(screen.getByText("20%")).toBeInTheDocument();
    expect(screen.getByText("No controls mapped")).toBeInTheDocument();
  });

  it("saves a scope note", async () => {
    renderApp("/frameworks");

    fireEvent.click((await screen.findAllByRole("button", { name: /Open scope/ }))[0]!);
    const drawer = await screen.findByRole("dialog", { name: /PCI DSS 4.0/ });
    fireEvent.change(within(drawer).getByPlaceholderText(/What is in and out of scope/), {
      target: { value: "Cardholder data environment only." },
    });
    fireEvent.click(within(drawer).getByRole("button", { name: "Save scope note" }));
    expect(await screen.findByText("Scope note saved")).toBeInTheDocument();
  });
});

describe("Documents", () => {
  it("derives expiry state from the date rather than the stored status", async () => {
    renderApp("/documents");

    expect(await screen.findByRole("heading", { name: "Documents", level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Evidence documents" });
    const expired = within(table).getByText("Security awareness training completion").closest("tr") as HTMLElement;
    expect(within(expired).getByText("Expired")).toBeInTheDocument();
    expect(within(expired).getByText(/217d overdue/)).toBeInTheDocument();
  });

  it("refuses to make an empty draft current", async () => {
    renderApp("/documents");

    const table = await screen.findByRole("table", { name: "Evidence documents" });
    const row = within(table).getByText("Scratch note").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for Scratch note/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Scratch note/ });
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Make current/ }));

    expect(await screen.findByText("Action refused")).toBeInTheDocument();
    expect(await screen.findByText(/Add content, a source file name, or a link/)).toBeInTheDocument();
  });

  it("renews an expired document and pushes the expiry forward", async () => {
    renderApp("/documents");

    const table = await screen.findByRole("table", { name: "Evidence documents" });
    const row = within(table).getByText("Security awareness training completion").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for Security awareness/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Security awareness/ });
    fireEvent.click(within(menu).getByRole("menuitem", { name: /Renew evidence/ }));

    expect(await screen.findByText(/renewed/)).toBeInTheDocument();
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Evidence documents" }))
      .getByText("Security awareness training completion").closest("tr")!.textContent).toContain("365d left"));
  });

  it("will not delete a document that proves a control", async () => {
    renderApp("/documents");

    const table = await screen.findByRole("table", { name: "Evidence documents" });
    const row = within(table).getByText("Production network diagram").closest("tr") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: /Actions for Production network diagram/ }));
    const menu = await screen.findByRole("menu", { name: /Actions for Production network diagram/ });

    const remove = within(menu).getByRole("menuitem", { name: /Delete/ });
    expect(remove).toBeDisabled();
    expect(remove).toHaveTextContent(/Only an unlinked draft can be deleted/);
  });
});

describe("Document files", () => {
  const PDF = "%PDF-1.7\n%%EOF\n";

  async function openDrawer(title: string) {
    const table = await screen.findByRole("table", { name: "Evidence documents" });
    fireEvent.click(within(table).getByText(title));
    return screen.findByRole("dialog", { name: title });
  }

  /** Attaches a file through the fake as the admin, before anything renders. */
  async function seedFile(compliance: FakeComplianceApi, documentId: string, filename: string) {
    const response = await compliance.handler(`/api/v1/documents/${documentId}/files`, {
      method: "POST",
      body: JSON.stringify({ filename, content_type: "application/pdf", data_base64: btoa(PDF) }),
    });
    expect(response.status).toBe(201);
  }

  it("uploads a file as base64 and lists it with a download link", async () => {
    const { compliance } = renderApp("/documents");
    const drawer = await openDrawer("Scratch note");
    expect(within(drawer).getByText("No file is attached yet.")).toBeInTheDocument();

    const file = new File([PDF], "access-review.pdf", { type: "application/pdf" });
    fireEvent.change(within(drawer).getByLabelText("File to attach to this document"), { target: { files: [file] } });

    expect(await screen.findByText("access-review.pdf attached")).toBeInTheDocument();
    expect(compliance.calls).toContain("POST /api/v1/documents/scratch-note/files");
    const link = await within(drawer).findByRole("link", { name: "Download access-review.pdf" });
    expect(link).toHaveAttribute("href", "/api/v1/documents/scratch-note/files/1");
    expect(link).toHaveAttribute("download", "access-review.pdf");
    expect(within(drawer).getByText(/PDF, 15 bytes\./)).toBeInTheDocument();
    // A draft's file can still come off.
    expect(within(drawer).getByRole("button", { name: "Remove access-review.pdf" })).toBeEnabled();
    await waitFor(() => expect(within(screen.getByRole("table", { name: "Evidence documents" }))
      .getByText("Scratch note").closest("tr")!.textContent).toContain("1 file attached"));
  });

  it("refuses a file over 10 MB before sending it", async () => {
    const { compliance } = renderApp("/documents");
    const drawer = await openDrawer("Scratch note");
    const file = new File([PDF], "huge.pdf", { type: "application/pdf" });
    Object.defineProperty(file, "size", { value: 10 * 1024 * 1024 + 1 });
    fireEvent.change(within(drawer).getByLabelText("File to attach to this document"), { target: { files: [file] } });

    expect(await screen.findByText("File too large")).toBeInTheDocument();
    expect(compliance.calls).not.toContain("POST /api/v1/documents/scratch-note/files");
  });

  it("refuses a file type the server does not accept", async () => {
    const { compliance } = renderApp("/documents");
    const drawer = await openDrawer("Scratch note");
    const file = new File(["<html></html>"], "page.html", { type: "text/html" });
    fireEvent.change(within(drawer).getByLabelText("File to attach to this document"), { target: { files: [file] } });

    expect(await screen.findByText("File type not accepted")).toBeInTheDocument();
    expect(compliance.calls).not.toContain("POST /api/v1/documents/scratch-note/files");
  });

  it("keeps a current document's files attached", async () => {
    const compliance = new FakeComplianceApi();
    await seedFile(compliance, "network-diagram", "diagram.pdf");
    renderApp("/documents", compliance);
    const drawer = await openDrawer("Production network diagram");

    expect(await within(drawer).findByRole("link", { name: "Download diagram.pdf" })).toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: "Remove diagram.pdf" })).not.toBeInTheDocument();
    expect(within(drawer).getByText(/files stay attached/)).toBeInTheDocument();
  });

  it("lets an auditor download a file but not attach one", async () => {
    const compliance = new FakeComplianceApi();
    await seedFile(compliance, "network-diagram", "diagram.pdf");
    writeActingAs("quinn-auditor");
    renderApp("/documents", compliance);
    const drawer = await openDrawer("Production network diagram");

    expect(await within(drawer).findByRole("link", { name: "Download diagram.pdf" }))
      .toHaveAttribute("href", "/api/v1/documents/network-diagram/files/1");
    expect(within(drawer).queryByRole("button", { name: /Attach file/ })).not.toBeInTheDocument();
    expect(within(drawer).queryByLabelText("File to attach to this document")).not.toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: /Remove/ })).not.toBeInTheDocument();
  });
});

describe("Audits", () => {
  it("blocks completion while requests are open and says how many", async () => {
    renderApp("/audits");

    expect(await screen.findByRole("heading", { name: "Audits", level: 1 })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("heading", { name: "PCI DSS 4.0 annual assessment" }));
    const drawer = await screen.findByRole("dialog", { name: "PCI DSS 4.0 annual assessment" });

    // fieldwork -> remediation is allowed.
    fireEvent.click(within(drawer).getByRole("button", { name: /Move to Remediation/ }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Complete/ })).toBeInTheDocument());

    // remediation -> complete is not, because two requests are unresolved.
    await waitFor(() => expect(within(drawer).getByRole("button", { name: /Complete/ })).toBeDisabled());
    // The reason appears in the tooltip and inline, so read the inline note.
    expect(within(drawer).getByText(/request\(s\) are still open or rejected/, { selector: ".audit-block-reason" })).toBeInTheDocument();
  });

  it("refuses to submit a request with no evidence attached", async () => {
    renderApp("/audits");

    fireEvent.click(await screen.findByRole("heading", { name: "PCI DSS 4.0 annual assessment" }));
    const drawer = await screen.findByRole("dialog", { name: "PCI DSS 4.0 annual assessment" });

    const empty = within(drawer).getByText("Key management procedure").closest(".card") as HTMLElement;
    const submit = within(empty).getByRole("button", { name: /Submit/ });
    expect(submit).toBeDisabled();
  });

  it("attaching evidence then submitting works, and rejection demands a reason", async () => {
    renderApp("/audits");

    fireEvent.click(await screen.findByRole("heading", { name: "PCI DSS 4.0 annual assessment" }));
    const drawer = await screen.findByRole("dialog", { name: "PCI DSS 4.0 annual assessment" });

    const open = within(drawer).getByText("Key management procedure").closest(".card") as HTMLElement;
    fireEvent.change(within(open).getByRole("combobox"), { target: { value: "scratch-note" } });
    expect(await screen.findByText("Evidence attached")).toBeInTheDocument();

    await waitFor(() => {
      const card = within(drawer).getByText("Key management procedure").closest(".card") as HTMLElement;
      expect(within(card).getByRole("button", { name: /Submit/ })).not.toBeDisabled();
    });

    const submitted = within(drawer).getByText("Training completion for the period").closest(".card") as HTMLElement;
    fireEvent.click(within(submitted).getByRole("button", { name: /Reject/ }));
    const modal = await screen.findByRole("dialog", { name: /Reject IR-002/ });
    expect(within(modal).getByRole("button", { name: /Reject with reason/ })).toBeDisabled();

    fireEvent.change(within(modal).getByPlaceholderText(/The export covers 2025/), {
      target: { value: "Covers the wrong period." },
    });
    fireEvent.click(within(modal).getByRole("button", { name: /Reject with reason/ }));
    expect(await screen.findByText("Evidence rejected")).toBeInTheDocument();
  });

  it("only an approver can decide a request", async () => {
    writeActingAs("priya-raman");
    renderApp("/audits");

    fireEvent.click(await screen.findByRole("heading", { name: "PCI DSS 4.0 annual assessment" }));
    const drawer = await screen.findByRole("dialog", { name: "PCI DSS 4.0 annual assessment" });
    const submitted = within(drawer).getByText("Training completion for the period").closest(".card") as HTMLElement;
    fireEvent.click(within(submitted).getByRole("button", { name: /Accept/ }));

    expect(await screen.findByText("Action refused")).toBeInTheDocument();
    expect(await screen.findByText(/cannot decide audit requests/)).toBeInTheDocument();
  });
});
