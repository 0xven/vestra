import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeRiskApi } from "./test/fakeRisk";
import { writeActingAs } from "./test/fakeSession";

const PDF = "%PDF-1.7\n%%EOF\n";

function renderApp(route = "/vendors", risk = new FakeRiskApi()) {
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, new FakeComplianceApi().handler, risk.handler],
    () => new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { risk };
}

async function openVendor(name: string) {
  const table = await screen.findByRole("table", { name: "Vendor register" });
  fireEvent.click(within(table).getByText(name));
  return screen.findByRole("dialog", { name });
}

async function openAttach(drawer: HTMLElement, vendor: string) {
  fireEvent.click(within(drawer).getByRole("button", { name: "Attach document" }));
  return screen.findByRole("dialog", { name: `Attach a document to ${vendor}` });
}

beforeEach(() => writeActingAs(null));
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

describe("Vendor documents", () => {
  it("shows each vendor's assurance status in the register", async () => {
    renderApp();
    const table = await screen.findByRole("table", { name: "Vendor register" });
    const row = (name: string) => within(table).getByText(name).closest("tr") as HTMLElement;
    expect(within(row("Amazon Web Services")).getByText("Current")).toBeInTheDocument();
    // Forty days left of the sixty day warning window.
    expect(within(row("Zendesk")).getByText("Expires in 40d")).toBeInTheDocument();
    expect(within(row("Northwind Analytics")).getByText("Missing")).toBeInTheDocument();
  });

  it("lists a vendor's documents with kind, validity, and a download link", async () => {
    renderApp();
    const drawer = await openVendor("Amazon Web Services");
    expect(within(drawer).getByText("Assurance current")).toBeInTheDocument();
    expect(within(drawer).getByText(/^SOC 2 Type II report valid until /)).toBeInTheDocument();

    const list = within(drawer).getByRole("list", { name: "Documents for Amazon Web Services" });
    const rows = within(list).getAllByRole("listitem");
    expect(rows).toHaveLength(3);
    const current = within(list).getByRole("link", { name: "Download AWS SOC 2 Type II 2026" });
    expect(current).toHaveAttribute("href", "/api/v1/vendors/amazon-web-services/files/1");
    expect(current).toHaveAttribute("download", "aws-soc-2-type-ii-2026.pdf");
    expect(within(rows[0]!).getByText(/^Valid until /)).toBeInTheDocument();
    // Last year's report is kept, and a newer one replaced it.
    expect(within(rows[1]!).getByText("AWS SOC 2 Type II 2025")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("Superseded")).toBeInTheDocument();
    expect(within(rows[2]!).getByText(/^Data processing agreement\./)).toBeInTheDocument();
    expect(within(rows[2]!).getByText("No expiry")).toBeInTheDocument();
    // The linked evidence documents are a separate list.
    expect(within(drawer).getByRole("heading", { name: "Linked evidence" })).toBeInTheDocument();
  });

  it("attaching a current SOC 2 report sets assurance and unlocks the assessment", async () => {
    const { risk } = renderApp();
    const drawer = await openVendor("Northwind Analytics");
    fireEvent.click(within(drawer).getByRole("button", { name: "Start assessment" }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Complete assessment" })).toBeDisabled());

    const modal = await openAttach(drawer, "Northwind Analytics");
    const attach = within(modal).getByRole("button", { name: "Attach document" });
    expect(within(modal).getByLabelText("Kind")).toHaveValue("soc2_type2");
    fireEvent.change(within(modal).getByLabelText("Title"), { target: { value: "Northwind SOC 2 Type II" } });
    fireEvent.change(within(modal).getByLabelText("File"), {
      target: { files: [new File([PDF], "northwind-soc2.pdf", { type: "application/pdf" })] },
    });
    // A SOC 2 report needs its date before it can be attached.
    expect(attach).toBeDisabled();
    fireEvent.change(within(modal).getByLabelText("Valid until (required)"), { target: { value: "2027-06-30" } });
    expect(attach).toBeEnabled();
    fireEvent.click(attach);

    expect(await screen.findByText("Northwind SOC 2 Type II attached")).toBeInTheDocument();
    expect(risk.calls).toContain("POST /api/v1/vendors/northwind-analytics/files");
    expect(await within(drawer).findByRole("link", { name: "Download Northwind SOC 2 Type II" }))
      .toHaveAttribute("href", "/api/v1/vendors/northwind-analytics/files/5");
    expect(within(drawer).getByText("Assurance current")).toBeInTheDocument();

    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Complete assessment" })).toBeEnabled());
    fireEvent.click(within(drawer).getByRole("button", { name: "Complete assessment" }));
    await waitFor(() => expect(within(drawer).getByRole("button", { name: "Activate" })).toBeEnabled());
  });

  it("a contract attaches without a date", async () => {
    const { risk } = renderApp();
    const drawer = await openVendor("Northwind Analytics");
    const modal = await openAttach(drawer, "Northwind Analytics");
    fireEvent.change(within(modal).getByLabelText("Kind"), { target: { value: "contract" } });
    expect(within(modal).getByLabelText("Valid until")).not.toBeRequired();
    fireEvent.change(within(modal).getByLabelText("File"), {
      target: { files: [new File([PDF], "msa.pdf", { type: "application/pdf" })] },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Attach document" }));

    expect(await screen.findByText("msa.pdf attached")).toBeInTheDocument();
    expect(risk.calls).toContain("POST /api/v1/vendors/northwind-analytics/files");
    const link = await within(drawer).findByRole("link", { name: "Download msa.pdf" });
    expect(within(link.closest("li") as HTMLElement).getByText("No expiry")).toBeInTheDocument();
    // A contract is not independent assurance.
    expect(within(drawer).getByText("Assurance missing")).toBeInTheDocument();
  });

  it("checks size and type in the browser before sending anything", async () => {
    const { risk } = renderApp();
    const drawer = await openVendor("Northwind Analytics");
    const modal = await openAttach(drawer, "Northwind Analytics");

    const huge = new File([PDF], "huge.pdf", { type: "application/pdf" });
    Object.defineProperty(huge, "size", { value: 10 * 1024 * 1024 + 1 });
    fireEvent.change(within(modal).getByLabelText("File"), { target: { files: [huge] } });
    expect(await within(modal).findByRole("alert")).toHaveTextContent("File too large. Attach files up to 10 MB each.");

    fireEvent.change(within(modal).getByLabelText("File"), {
      target: { files: [new File(["<html></html>"], "page.html", { type: "text/html" })] },
    });
    expect(await within(modal).findByRole("alert")).toHaveTextContent(/File type not accepted/);
    fireEvent.change(within(modal).getByLabelText("Valid until (required)"), { target: { value: "2027-06-30" } });
    expect(within(modal).getByRole("button", { name: "Attach document" })).toBeDisabled();
    expect(risk.calls.filter(call => call.startsWith("POST") && call.includes("/files"))).toEqual([]);
  });

  it("corrects a validity date, and a report cannot lose its date", async () => {
    const { risk } = renderApp();
    const drawer = await openVendor("Zendesk");
    fireEvent.click(within(drawer).getByRole("button", { name: "Change the valid until date of Zendesk ISO 27001 certificate" }));
    const modal = await screen.findByRole("dialog", { name: "Change the valid until date" });
    const save = within(modal).getByRole("button", { name: "Save date" });
    const date = within(modal).getByLabelText("Valid until (required)");
    expect(date).toHaveValue("2026-09-30");
    expect(save).toBeDisabled();
    fireEvent.change(date, { target: { value: "" } });
    expect(save).toBeDisabled();
    fireEvent.change(date, { target: { value: "2029-09-30" } });
    fireEvent.click(save);

    expect(await screen.findByText("Date changed")).toBeInTheDocument();
    expect(risk.calls).toContain("PATCH /api/v1/vendors/zendesk/files/4");
    await waitFor(() => expect(within(drawer).getByText("Assurance current")).toBeInTheDocument());
    const table = screen.getByRole("table", { name: "Vendor register" });
    expect(within(within(table).getByText("Zendesk").closest("tr") as HTMLElement).getByText("Current")).toBeInTheDocument();
  });

  it("removes a document after confirmation", async () => {
    const { risk } = renderApp();
    const drawer = await openVendor("Amazon Web Services");
    fireEvent.click(within(drawer).getByRole("button", { name: "Remove AWS data processing addendum" }));
    const modal = await screen.findByRole("dialog", { name: "Remove AWS data processing addendum?" });
    fireEvent.click(within(modal).getByRole("button", { name: "Remove document" }));

    expect(await screen.findByText("AWS data processing addendum removed")).toBeInTheDocument();
    expect(risk.calls).toContain("DELETE /api/v1/vendors/amazon-web-services/files/3");
    await waitFor(() => expect(within(drawer).queryByRole("link", { name: "Download AWS data processing addendum" }))
      .not.toBeInTheDocument());
  });

  it("a terminated vendor keeps its documents and closes every document control", async () => {
    const risk = new FakeRiskApi();
    for (const action of ["offboard", "terminate"]) {
      const response = await risk.handler(`/api/v1/vendors/amazon-web-services/${action}`, { method: "POST" });
      expect(response.status).toBe(200);
    }
    renderApp("/vendors", risk);
    fireEvent.click(await screen.findByRole("button", { name: "Include terminated" }));
    const drawer = await openVendor("Amazon Web Services");
    expect(within(drawer).getByRole("button", { name: "Attach document" })).toBeDisabled();
    expect(within(drawer).getByText("A terminated vendor's documents are kept as they were.")).toBeInTheDocument();
    expect(within(drawer).getByRole("link", { name: "Download AWS SOC 2 Type II 2026" })).toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: /^Remove / })).not.toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: /^Change the valid until date/ })).not.toBeInTheDocument();
  });

  it("the bell reminds the vendor's owner of a document about to lapse", async () => {
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: "Notifications" }));
    const menu = await screen.findByRole("menu", { name: "Notifications" });
    expect(await within(menu).findByRole("menuitem", { name: /Renew Zendesk ISO 27001 certificate from Zendesk/ }))
      .toBeInTheDocument();
    // The replaced 2025 report raises nothing.
    expect(within(menu).queryByRole("menuitem", { name: /AWS SOC 2 Type II 2025/ })).not.toBeInTheDocument();
  });
});
