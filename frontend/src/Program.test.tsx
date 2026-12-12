import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { FakeComplianceApi } from "./test/fakeCompliance";
import { FakeProgramApi } from "./test/fakeProgram";
import { writeActingAs } from "./test/fakeSession";

const PROVIDERS = {
  providers: [
    { id: "entra", name: "Microsoft Entra ID", vendor: "Microsoft", docs_url: "https://learn.microsoft.com/graph",
      auth: "oauth2_client_credentials", api_root: "https://graph.microsoft.com", required_scopes: ["User.Read.All"],
      capabilities: ["Access"], required_config: ["tenant_id", "client_id"], check_modules: ["entra_mfa_coverage"],
      registered_check_modules: ["entra_mfa_coverage"], configured: true, state: "verified" },
    { id: "github", name: "GitHub", vendor: "GitHub", docs_url: "https://docs.github.com/rest",
      auth: "bearer_token", api_root: "https://api.github.com", required_scopes: ["Administration:read"],
      capabilities: ["Code"], required_config: ["organization"], check_modules: ["github_branch_protection"],
      registered_check_modules: ["github_branch_protection"], configured: false, state: "registered" },
    { id: "cloudflare", name: "Cloudflare", vendor: "Cloudflare", docs_url: "https://developers.cloudflare.com/api",
      auth: "bearer_token", api_root: "https://api.cloudflare.com", required_scopes: ["Zone:Read"],
      capabilities: ["Network"], required_config: [], check_modules: ["cloudflare_tls_minimum"],
      registered_check_modules: ["cloudflare_tls_minimum"], configured: true, state: "check_failed" },
  ],
  registered_check_modules: ["cloudflare_tls_minimum", "entra_mfa_coverage", "github_branch_protection"],
  generated_at: "2026-08-20",
};

function renderApp(route: string, options?: { disableCatalog?: boolean }) {
  const program = new FakeProgramApi();
  const catalogDisabler = async (url: string): Promise<Response> =>
    options?.disableCatalog && url.includes("/api/v1/connectors/catalog")
      ? new Response(JSON.stringify({ error: "unavailable" }), { status: 503, headers: { "Content-Type": "application/json" } })
      : new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [
      ...(options?.disableCatalog ? [catalogDisabler] : []),
      new FakePolicyApi([]).handler,
      new FakeComplianceApi().handler,
      program.handler,
    ],
    (url: string) => url.endsWith("/api/integrations")
      ? new Response(JSON.stringify(PROVIDERS), { status: 200, headers: { "Content-Type": "application/json" } })
      : new Response("{}", { status: 500 }),
  )));
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}><App /></MemoryRouter>
    </QueryClientProvider>,
  );
  return { program };
}

beforeEach(() => {
  writeActingAs(null);
  Object.assign(URL, { createObjectURL: vi.fn(() => "blob:nullexpert"), revokeObjectURL: vi.fn() });
});
afterEach(() => { writeActingAs(null); vi.unstubAllGlobals(); });

async function openSystem(name: string) {
  const table = await screen.findByRole("table", { name: "AI system inventory" });
  fireEvent.click(within(table).getByText(name));
  return screen.findByRole("dialog", { name });
}

function rowFor(name: string) {
  const table = screen.getByRole("table", { name: "AI system inventory" });
  return within(table).getByText(name).closest("tr") as HTMLElement;
}

describe("AI inventory", () => {
  it("approves a system under review and records who decided", async () => {
    const { program } = renderApp("/ai-inventory");
    expect(await screen.findByRole("heading", { name: "AI inventory", level: 1 })).toBeInTheDocument();

    const drawer = await openSystem("Support reply assistant");
    expect(within(drawer).getByText(/Every required fact is recorded/)).toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole("button", { name: /Approve use/ }));

    expect(await screen.findByText("Support reply assistant approved for use")).toBeInTheDocument();
    await waitFor(() => expect(within(rowFor("Support reply assistant")).getByText("Approved")).toBeInTheDocument());
    expect(await within(drawer).findByText("Decision by Venkatesh C")).toBeInTheDocument();
    expect(program.calls).toContain("POST ai-systems/approve");
  });

  it("lists the gaps that block approval and disables the action", async () => {
    renderApp("/ai-inventory");
    const drawer = await openSystem("Fraud scoring model");
    expect(within(drawer).getByText("Justify training on customer data", { selector: ".simple-row span" })).toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: /Approve use/ })).toBeDisabled();
  });

  it("does not let an owner role approve AI use", async () => {
    writeActingAs("priya-raman");
    renderApp("/ai-inventory");
    const drawer = await openSystem("Support reply assistant");
    expect(within(drawer).getByRole("button", { name: /Approve use/ })).toBeDisabled();
    expect(within(drawer).getByRole("button", { name: /Restrict/ })).toBeDisabled();
  });

  it("withdraws approval when an approved system's data handling changes", async () => {
    renderApp("/ai-inventory");
    const drawer = await openSystem("Code completion");
    fireEvent.click(within(drawer).getByRole("button", { name: /Edit/ }));

    const form = await screen.findByRole("dialog", { name: "Edit Code completion" });
    expect(within(form).getByText(/withdraws the approval/)).toBeInTheDocument();
    fireEvent.change(within(form).getByLabelText("Data classes"), { target: { value: "Source code, Customer data" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText("Approval withdrawn")).toBeInTheDocument();
    await waitFor(() => expect(within(rowFor("Code completion")).getByText("In review")).toBeInTheDocument());
  });

  it("needs a written reason to restrict use", async () => {
    renderApp("/ai-inventory");
    const drawer = await openSystem("Support reply assistant");
    fireEvent.click(within(drawer).getByRole("button", { name: /Restrict/ }));

    const modal = await screen.findByRole("dialog", { name: "Restrict Support reply assistant" });
    const confirm = within(modal).getByRole("button", { name: /Restrict use/ });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(modal).getByLabelText("Reason"), { target: { value: "Vendor failed its security review" } });
    fireEvent.click(confirm);

    expect(await screen.findByText("Use of Support reply assistant restricted")).toBeInTheDocument();
    await waitFor(() => expect(within(rowFor("Support reply assistant")).getByText("Restricted")).toBeInTheDocument());
  });

  it("adds a system that starts unreviewed with its gaps visible", async () => {
    renderApp("/ai-inventory");
    fireEvent.click(await screen.findByRole("button", { name: /Add AI system/ }));
    const modal = await screen.findByRole("dialog", { name: "Add AI system" });
    fireEvent.change(within(modal).getByLabelText("System name"), { target: { value: "Contract summariser" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Add to inventory" }));

    expect(await screen.findByText("Contract summariser added to the inventory")).toBeInTheDocument();
    const drawer = await screen.findByRole("dialog", { name: "Contract summariser" });
    expect(within(drawer).getByText("Assign an owner", { selector: ".simple-row span" })).toBeInTheDocument();
    expect(within(drawer).getByText("Document the purpose", { selector: ".simple-row span" })).toBeInTheDocument();
    expect(within(rowFor("Contract summariser")).getByText("Not reviewed")).toBeInTheDocument();
  });
});

describe("Roadmap", () => {
  it("groups milestones by phase with progress measured from linked controls", async () => {
    renderApp("/roadmap");
    expect(await screen.findByRole("heading", { name: "Roadmap", level: 1 })).toBeInTheDocument();

    const implement = await screen.findByRole("region", { name: "Implement" });
    const card = within(implement).getByText("Enforce MFA on administrative access").closest("button") as HTMLElement;
    expect(within(card).getByText("50%")).toBeInTheDocument();
    expect(within(card).getByText("Due soon")).toBeInTheDocument();

    const evidence = screen.getByRole("region", { name: "Collect evidence" });
    expect(within(evidence).getByText("Overdue")).toBeInTheDocument();
    expect(within(evidence).getByText("Blocked")).toBeInTheDocument();
    // The next audit comes from the audit register, not a hardcoded date.
    expect(screen.getByText("PCI DSS 4.0 annual assessment")).toBeInTheDocument();
  });

  it("refuses to complete a milestone while a linked control is unfinished", async () => {
    renderApp("/roadmap");
    fireEvent.click(await screen.findByText("Enforce MFA on administrative access"));
    const drawer = await screen.findByRole("dialog", { name: "Enforce MFA on administrative access" });
    expect(within(drawer).getByRole("button", { name: /Complete/ })).toBeDisabled();
    expect(within(drawer).getByText("Control 8.4.2 is not implemented yet")).toBeInTheDocument();
  });

  it("completes a milestone whose controls are done, and walks a dependency", async () => {
    renderApp("/roadmap");
    fireEvent.click(await screen.findByText("Collect access review evidence"));
    const drawer = await screen.findByRole("dialog", { name: "Collect access review evidence" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Complete/ }));
    expect(await screen.findByText("Collect access review evidence completed")).toBeInTheDocument();

    fireEvent.click(within(screen.getByRole("region", { name: "Readiness review" })).getByText("Run readiness review"));
    const next = await screen.findByRole("dialog", { name: "Run readiness review" });
    fireEvent.click(within(next).getByRole("button", { name: "Close vendor assessment gaps" }));
    expect(await screen.findByRole("dialog", { name: "Close vendor assessment gaps" })).toBeInTheDocument();
    expect(screen.getByText("Waiting on signed NDAs")).toBeInTheDocument();
  });

  it("needs a note to block a milestone", async () => {
    renderApp("/roadmap");
    fireEvent.click(await screen.findByText("Run readiness review"));
    const drawer = await screen.findByRole("dialog", { name: "Run readiness review" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Block/ }));
    const modal = await screen.findByRole("dialog", { name: "Block Run readiness review" });
    const confirm = within(modal).getByRole("button", { name: "Mark blocked" });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(modal).getByLabelText("What is blocking it"), { target: { value: "Auditor not engaged" } });
    fireEvent.click(confirm);
    expect(await screen.findByText("Run readiness review marked blocked")).toBeInTheDocument();
  });

  it("adds a milestone that starts unmeasured until controls are linked", async () => {
    renderApp("/roadmap");
    fireEvent.click(await screen.findByRole("button", { name: /Add milestone/ }));
    const modal = await screen.findByRole("dialog", { name: "Add milestone" });
    fireEvent.change(within(modal).getByLabelText("Title"), { target: { value: "Rotate service credentials" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Add milestone" }));
    expect(await screen.findByText("Rotate service credentials added")).toBeInTheDocument();
    const scope = screen.getByRole("region", { name: "Scope" });
    const card = within(scope).getByText("Rotate service credentials").closest("button") as HTMLElement;
    expect(within(card).getByText("No controls linked")).toBeInTheDocument();
  });
});

describe("Assets", () => {
  function assetRow(name: string) {
    const table = screen.getByRole("table", { name: "Asset inventory" });
    return within(table).getByText(name).closest("tr") as HTMLElement;
  }

  it("derives attention from the record instead of claiming live coverage", async () => {
    renderApp("/assets");
    expect(await screen.findByRole("heading", { name: "Assets", level: 1 })).toBeInTheDocument();
    await screen.findByRole("table", { name: "Asset inventory" });
    expect(within(assetRow("nullexpert-production")).getByText("Healthy")).toBeInTheDocument();
    expect(within(assetRow("customer-data-primary")).getByText("Encryption not confirmed")).toBeInTheDocument();
    expect(within(assetRow("analytics-staging")).getByText(/No owner assigned/)).toBeInTheDocument();
    expect(within(assetRow("nullexpert-marketing")).getByText("Out of scope")).toBeInTheDocument();
    expect(screen.queryByText("Live sync")).not.toBeInTheDocument();
    expect(screen.queryByText("94%")).not.toBeInTheDocument();
  });

  it("records a review and clears the never reviewed flag", async () => {
    renderApp("/assets");
    fireEvent.click(await screen.findByText("payments-api"));
    const drawer = await screen.findByRole("dialog", { name: "payments-api" });
    expect(within(drawer).getByText("Never reviewed")).toBeInTheDocument();
    expect(within(drawer).getAllByText(/Sample finding/)).toHaveLength(2);
    fireEvent.click(within(drawer).getByRole("button", { name: /Record review/ }));
    expect(await screen.findByText("Review recorded for payments-api")).toBeInTheDocument();
    await waitFor(() => expect(within(assetRow("payments-api")).getByText("Healthy")).toBeInTheDocument());
  });

  it("cannot review an asset without an owner", async () => {
    renderApp("/assets");
    fireEvent.click(await screen.findByText("analytics-staging"));
    const drawer = await screen.findByRole("dialog", { name: "analytics-staging" });
    expect(within(drawer).getByRole("button", { name: /Record review/ })).toBeDisabled();
  });

  it("takes an asset out of scope only with a reason", async () => {
    renderApp("/assets");
    fireEvent.click(await screen.findByText("customer-data-primary"));
    const drawer = await screen.findByRole("dialog", { name: "customer-data-primary" });
    fireEvent.click(within(drawer).getByRole("button", { name: "Move out of scope" }));
    const modal = await screen.findByRole("dialog", { name: "Move customer-data-primary out of scope" });
    const confirm = within(modal).getByRole("button", { name: "Move out of scope" });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(modal).getByLabelText("Reason"), { target: { value: "Replaced by the new cluster" } });
    fireEvent.click(confirm);
    expect(await screen.findByText("customer-data-primary taken out of scope")).toBeInTheDocument();
    await waitFor(() => expect(within(assetRow("customer-data-primary")).getByText("Out of scope")).toBeInTheDocument());
  });

  it("does not let an owner role shrink scope", async () => {
    writeActingAs("priya-raman");
    renderApp("/assets");
    fireEvent.click(await screen.findByText("customer-data-primary"));
    const drawer = await screen.findByRole("dialog", { name: "customer-data-primary" });
    expect(within(drawer).getByRole("button", { name: "Move out of scope" })).toBeDisabled();
  });

  it("adds an asset that starts flagged until someone confirms it", async () => {
    renderApp("/assets");
    fireEvent.click(await screen.findByRole("button", { name: /Add asset/ }));
    const modal = await screen.findByRole("dialog", { name: "Add asset" });
    fireEvent.change(within(modal).getByLabelText("Name"), { target: { value: "billing-worker" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Add asset" }));
    expect(await screen.findByText("billing-worker added to the inventory")).toBeInTheDocument();
    const drawer = await screen.findByRole("dialog", { name: "billing-worker" });
    expect(within(drawer).getByText("No owner assigned")).toBeInTheDocument();
    expect(within(drawer).getByText("Encryption not confirmed", { selector: ".simple-row span" })).toBeInTheDocument();
  });
});

describe("Integration directory", () => {
  it("derives connector state from the API and labels the rest as having no connector", async () => {
    renderApp("/integrations", { disableCatalog: true });
    expect(await screen.findByRole("heading", { name: "Integrations", level: 1 })).toBeInTheDocument();
    const strip = screen.getByRole("region", { name: "Integration status summary" });
    await waitFor(() => expect(within(strip).getByText("Have a connector").nextSibling).toHaveTextContent("3"));
    expect(within(strip).getByText("Collecting evidence").nextSibling).toHaveTextContent("1");
    expect(within(strip).getByText("Needs attention").nextSibling).toHaveTextContent("1");

    const aws = screen.getByText("Amazon Web Services", { selector: ".integration-card strong" }).closest(".integration-card") as HTMLElement;
    expect(within(aws).getByText("No connector")).toBeInTheDocument();
    const entra = screen.getByText("Microsoft Entra ID", { selector: ".integration-card strong" }).closest(".integration-card") as HTMLElement;
    expect(within(entra).getByText("Collecting evidence")).toBeInTheDocument();
  });

  it("saves an integration for the signed-in person", async () => {
    const { program } = renderApp("/integrations");
    fireEvent.click(await screen.findByRole("tab", { name: /Planned Directory/ }));
    const save = await screen.findByRole("button", { name: "Save Heroku" });
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(await screen.findByRole("button", { name: "Remove Heroku from saved" })).toHaveAttribute("aria-pressed", "true");
    expect(program.bookmarks.get("venkatesh")?.has("heroku")).toBe(true);
    fireEvent.click(screen.getByRole("tab", { name: /Saved/ }));
    expect(screen.getByText("Heroku")).toBeInTheDocument();
    expect(screen.queryByText("Tenable")).not.toBeInTheDocument();
  });

  it("offers no setup for a directory entry without a connector", async () => {
    renderApp("/integrations/heroku");
    expect(await screen.findByRole("heading", { name: "Heroku", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("No connector yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Manage credentials/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Start setup/ })).not.toBeInTheDocument();
  });

  it("sends an admin to the connector credentials page for a real provider", async () => {
    renderApp("/integrations/github");
    expect(await screen.findByText("github_branch_protection")).toBeInTheDocument();
    expect(screen.getAllByText("Not configured").length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: /Manage credentials/ })).toBeEnabled();
  });

  it("does not let a non-admin reach connector credentials", async () => {
    writeActingAs("priya-raman");
    renderApp("/integrations/cloudflare");
    expect(await screen.findByText("The last real run could not collect evidence")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Manage credentials/ })).toBeDisabled();
  });
});

describe("Custom test definitions", () => {
  it("saves a definition to the workspace and never claims it ran", async () => {
    const { program } = renderApp("/tests");
    fireEvent.click(await screen.findByRole("button", { name: /Create test/ }));
    const modal = await screen.findByRole("dialog", { name: "Create automated test" });
    expect(within(modal).getByText(/Nothing executes it until a check module is registered/)).toBeInTheDocument();
    fireEvent.change(within(modal).getByLabelText("Test name"), { target: { value: "Databases are encrypted" } });
    fireEvent.change(within(modal).getByLabelText("Evidence source"), { target: { value: "AWS" } });
    fireEvent.click(within(modal).getByRole("button", { name: /Create test/ }));

    expect(await screen.findByText(/saved as a definition/)).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Custom test definitions" });
    const row = within(table).getByText("Databases are encrypted").closest("tr") as HTMLElement;
    expect(within(row).getByText("Not run")).toBeInTheDocument();
    expect(within(row).getByRole("button", { name: /Run now/ })).toBeDisabled();
    expect(program.calls).toContain("POST custom-tests");
    expect(window.localStorage.getItem("nullexpert.local-tests")).toBeNull();
  });

  it("opens a definition, explains why it is not run, and deletes it", async () => {
    renderApp("/tests");
    fireEvent.click(await screen.findByRole("button", { name: /Create test/ }));
    const modal = await screen.findByRole("dialog", { name: "Create automated test" });
    fireEvent.change(within(modal).getByLabelText("Test name"), { target: { value: "Logs are retained" } });
    fireEvent.click(within(modal).getByRole("button", { name: /Create test/ }));
    const table = await screen.findByRole("table", { name: "Custom test definitions" });
    fireEvent.click(within(table).getByText("Logs are retained"));

    expect(await screen.findByRole("heading", { name: "Logs are retained", level: 1 })).toBeInTheDocument();
    expect(screen.getByText(/No check module implements this definition/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(await screen.findByRole("heading", { name: "Tests", level: 1 })).toBeInTheDocument();
  });

  it("does not let an employee define tests", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/tests");
    expect(await screen.findByRole("button", { name: /Create test/ })).toBeDisabled();
  });
});

describe("Reports", () => {
  it("generates a report from live records, downloads it, and keeps the run", async () => {
    const { program } = renderApp("/reports");
    expect(await screen.findByRole("heading", { name: "Reports", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("No runs yet")).toBeInTheDocument();

    const table = screen.getByRole("table", { name: "Report definitions" });
    fireEvent.click(within(table).getByText("Control readiness"));
    const drawer = await screen.findByRole("dialog", { name: "Control readiness" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Generate now/ }));

    const modal = await screen.findByRole("dialog", { name: "Generate Control readiness" });
    expect(within(modal).queryByText("Period")).not.toBeInTheDocument();
    fireEvent.click(within(modal).getByRole("button", { name: "JSON" }));
    fireEvent.click(within(modal).getByRole("button", { name: /Generate and download/ }));

    expect(await screen.findByText("Control readiness generated")).toBeInTheDocument();
    expect(URL.createObjectURL).toHaveBeenCalled();
    expect(program.reportRuns[0]?.format).toBe("json");
    expect(await screen.findByText(/JSON · 1 rows · Current state · Venkatesh C/)).toBeInTheDocument();
  });

  it("asks for a period only for reports that cover one", async () => {
    const { program } = renderApp("/reports");
    const table = await screen.findByRole("table", { name: "Report definitions" });
    fireEvent.click(within(table).getByText("Access decisions"));
    const drawer = await screen.findByRole("dialog", { name: "Access decisions" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Generate now/ }));
    const modal = await screen.findByRole("dialog", { name: "Generate Access decisions" });
    fireEvent.click(within(modal).getByRole("button", { name: "Last 12 months" }));
    fireEvent.click(within(modal).getByRole("button", { name: /Generate and download/ }));
    expect(await screen.findByText("Access decisions generated")).toBeInTheDocument();
    expect(program.reportRuns[0]?.period).toBe("year");
  });

  it("keeps the audit trail export for admins", async () => {
    writeActingAs("priya-raman");
    renderApp("/reports");
    const table = await screen.findByRole("table", { name: "Report definitions" });
    fireEvent.click(within(table).getByText("Audit trail"));
    const drawer = await screen.findByRole("dialog", { name: "Audit trail" });
    expect(within(drawer).getByRole("button", { name: /Generate now/ })).toBeDisabled();
  });

  it("sorts the report table by category", async () => {
    renderApp("/reports");
    const table = await screen.findByRole("table", { name: "Report definitions" });
    const categoryHeader = within(table).getByRole("button", { name: /Category/ });
    fireEvent.click(categoryHeader);
    await waitFor(() => expect(within(table).getAllByRole("columnheader")[1]).toHaveAttribute("aria-sort", "ascending"));
  });
});

describe("Privacy processing activities", () => {
  function cardFor(name: string) {
    return screen.getByRole("button", { name: `Open ${name}` });
  }

  it("lists processing records with real search and a separate archive", async () => {
    renderApp("/privacy");
    expect(await screen.findByRole("heading", { name: "Data inventory", level: 1 })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Open Employee management" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open Old survey" })).not.toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("Search activities"), { target: { value: "lead" } });
    expect(screen.getByRole("button", { name: "Open Lead generation" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Open Employee management" })).not.toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("Search activities"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("tab", { name: /Data processing archive/ }));
    expect(await screen.findByRole("button", { name: "Open Old survey" })).toBeInTheDocument();
  });

  it("blocks activation of legitimate interests without an assessment", async () => {
    renderApp("/privacy");
    fireEvent.click(await screen.findByRole("button", { name: "Open Lead generation" }));
    const drawer = await screen.findByRole("dialog", { name: "Lead generation" });
    expect(within(drawer).getByText("Link an assessment document for legitimate interests", { selector: ".simple-row span" })).toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: /Activate/ })).toBeDisabled();
  });

  it("activates a complete record", async () => {
    renderApp("/privacy");
    fireEvent.click(await screen.findByRole("button", { name: "Open Invoicing" }));
    const drawer = await screen.findByRole("dialog", { name: "Invoicing" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Activate/ }));
    expect(await screen.findByText("Invoicing activated")).toBeInTheDocument();
    await waitFor(() => expect(within(cardFor("Invoicing")).getByText("Active")).toBeInTheDocument());
  });

  it("returns an active record to draft when an edit removes a required fact", async () => {
    renderApp("/privacy");
    fireEvent.click(await screen.findByRole("button", { name: "Open Employee management" }));
    const drawer = await screen.findByRole("dialog", { name: "Employee management" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Edit/ }));
    const modal = await screen.findByRole("dialog", { name: "Edit processing activity" });
    fireEvent.change(within(modal).getByLabelText("Retention"), { target: { value: "" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Save record" }));
    expect(await screen.findByText("Returned to draft")).toBeInTheDocument();
  });

  it("archives only with a reason", async () => {
    renderApp("/privacy");
    fireEvent.click(await screen.findByRole("button", { name: "Open Invoicing" }));
    const drawer = await screen.findByRole("dialog", { name: "Invoicing" });
    fireEvent.click(within(drawer).getByRole("button", { name: /Archive/ }));
    const modal = await screen.findByRole("dialog", { name: "Archive Invoicing" });
    const confirm = within(modal).getByRole("button", { name: "Archive" });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(modal).getByLabelText("Reason"), { target: { value: "Billing moved to a new provider" } });
    fireEvent.click(confirm);
    expect(await screen.findByText("Invoicing archived")).toBeInTheDocument();
  });

  it("records a new activity as a draft with its gaps listed", async () => {
    renderApp("/privacy");
    fireEvent.click(await screen.findByRole("button", { name: /Create processing activity/ }));
    const modal = await screen.findByRole("dialog", { name: "New processing activity" });
    fireEvent.change(within(modal).getByLabelText("Processing activity name"), { target: { value: "Event registration" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Create" }));
    expect(await screen.findByText("Event registration recorded")).toBeInTheDocument();
    const drawer = await screen.findByRole("dialog", { name: "Event registration" });
    expect(within(drawer).getByText("Choose a lawful basis", { selector: ".simple-row span" })).toBeInTheDocument();
  });
});
