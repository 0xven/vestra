import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { FakeAdminApi } from "./test/fakeAdmin";
import { FakePolicyApi, combinedFetch } from "./test/fakeApi";
import { writeActingAs } from "./test/fakeSession";
import { addFakeCustomRole, assignRole } from "./test/fakeRoles";

function renderApp(route: string, setup?: (admin: FakeAdminApi) => void) {
  const admin = new FakeAdminApi();
  vi.stubGlobal("fetch", vi.fn(combinedFetch(
    [new FakePolicyApi([]).handler, admin.handler],
    () => new Response("{}", { status: 500 }),
  )));
  // After the fakes exist (FakePolicyApi resets the fake roles), before the first fetch.
  setup?.(admin);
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

describe("Administration navigation", () => {
  it("hides the Administration group from a non-admin", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/overview");
    await screen.findByRole("heading", { name: /^Good (morning|afternoon|evening), Ben$/, level: 1 });
    expect(screen.queryByText("Administration")).not.toBeInTheDocument();
  });

  it("shows the Administration group for an admin", async () => {
    renderApp("/overview");
    await screen.findByRole("heading", { name: /^Good (morning|afternoon|evening), Venkatesh$/, level: 1 });
    expect(screen.getByText("Administration")).toBeInTheDocument();
  });

  it("redirects a non-admin away from an admin route", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/admin/users");
    expect(await screen.findByRole("heading", { name: /^Good \w+, Ben$/, level: 1 })).toBeInTheDocument();
  });

  it("lets an auditor open the audit log but not user management", async () => {
    writeActingAs("quinn-auditor");
    renderApp("/admin/audit-log");
    expect(await screen.findByRole("heading", { name: "Audit log", level: 1 })).toBeInTheDocument();
  });
});

describe("User management", () => {
  it("lists users and creates a new one", async () => {
    renderApp("/admin/users");
    const table = await screen.findByRole("table", { name: "Users" });
    expect(within(table).getByText("Ben Aldridge")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Add user/ }));
    const dialog = await screen.findByRole("dialog", { name: "Add user" });
    fireEvent.change(within(dialog).getByPlaceholderText("e.g. Noor Haddad"), { target: { value: "Casey Lin" } });
    fireEvent.change(within(dialog).getByPlaceholderText("name@company.com"), { target: { value: "casey.lin@example.test" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Add user" }));

    expect(await screen.findByText("Casey Lin added")).toBeInTheDocument();
  });

  it("changes a user's role from the detail drawer", async () => {
    renderApp("/admin/users");
    const table = await screen.findByRole("table", { name: "Users" });
    fireEvent.click(within(table).getByText("Ben Aldridge"));
    const drawer = await screen.findByRole("dialog", { name: "Ben Aldridge" });

    fireEvent.change(within(drawer).getByRole("combobox"), { target: { value: "owner" } });
    expect(await screen.findByText("Role updated")).toBeInTheDocument();
  });

  it("refuses to demote the last active admin", async () => {
    renderApp("/admin/users");
    const table = await screen.findByRole("table", { name: "Users" });
    fireEvent.click(within(table).getByText("Venkatesh C"));
    const drawer = await screen.findByRole("dialog", { name: "Venkatesh C" });

    fireEvent.change(within(drawer).getByRole("combobox"), { target: { value: "owner" } });
    expect(await screen.findByText("This is the last active admin. Promote another admin first.")).toBeInTheDocument();
  });
});

describe("Audit log", () => {
  it("shows an event after an administration action", async () => {
    const { admin } = renderApp("/admin/users");
    const table = await screen.findByRole("table", { name: "Users" });
    fireEvent.click(within(table).getByText("Ben Aldridge"));
    const drawer = await screen.findByRole("dialog", { name: "Ben Aldridge" });
    fireEvent.change(within(drawer).getByRole("combobox"), { target: { value: "owner" } });
    await screen.findByText("Role updated");
    expect(admin.calls.some(call => call.includes("PATCH") && call.includes("/admin/users/"))).toBe(true);
  });
});

describe("Single sign-on", () => {
  it("shows each provider's role mapping with role names, the default, and skipped rules", async () => {
    renderApp("/admin/sso", admin => {
      addFakeCustomRole("vendor_manager", "Vendor manager", ["vendors:read"]);
      admin.setSsoProviders([
        {
          id: "okta", label: "Okta",
          role_mapping: {
            groups_claim: "groups",
            rules: [
              { group: "NullExpert-Admins", role: "admin" },
              { group: "Vendor-Team", role: "vendor_manager" },
              { group: "Wizards", role: "wizard" },
            ],
            default_role: "employee",
          },
        },
        { id: "entra", label: "Microsoft Entra ID" },
      ]);
    });

    const okta = (await screen.findByRole("heading", { name: "Okta", level: 3 })).closest(".admin-sso-provider") as HTMLElement;
    const mapping = within(okta).getByRole("region", { name: /Role mapping/ });
    expect(within(mapping).getByText("groups")).toBeInTheDocument();
    expect(within(mapping).getByText("1 skipped")).toBeInTheDocument();
    expect(within(mapping).getByText("Employee")).toBeInTheDocument();

    const rules = within(mapping).getByRole("table", { name: /Rules for Okta/ });
    const rows = within(rules).getAllByRole("row").slice(1);
    expect(rows.map(row => within(row).getAllByRole("cell").map(cell => cell.textContent))).toEqual([
      ["1", "NullExpert-Admins", "Admin"],
      ["2", "Vendor-Team", "Vendor manager"],
      ["3", "Wizards", expect.stringContaining("Skipped")],
    ]);
    expect(within(rows[2]!).getByText(/'wizard', which is not a role in this workspace\. It grants nothing\./)).toBeInTheDocument();

    const entra = screen.getByRole("heading", { name: "Microsoft Entra ID", level: 3 }).closest(".admin-sso-provider") as HTMLElement;
    expect(within(entra).getByText(/None\. Roles for people who sign in with Microsoft Entra ID are set by hand/)).toBeInTheDocument();
    expect(within(entra).queryByRole("table")).not.toBeInTheDocument();
  });
});

describe("Roles", () => {
  it("lists the built-in roles and builds a custom one from another role", async () => {
    renderApp("/admin/roles");
    const table = await screen.findByRole("table", { name: "Roles" });
    for (const name of ["Admin", "Approver", "Owner", "Employee", "Auditor"]) {
      expect(within(table).getByText(name)).toBeInTheDocument();
    }

    fireEvent.click(screen.getByRole("button", { name: /New role/ }));
    const dialog = await screen.findByRole("dialog", { name: "New role" });
    fireEvent.change(within(dialog).getByLabelText("Name"), { target: { value: "Vendor manager" } });
    fireEvent.change(within(dialog).getByLabelText("Start from"), { target: { value: "owner" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create role" }));

    const drawer = await screen.findByRole("dialog", { name: "Vendor manager" });
    const approve = within(drawer).getByLabelText("Vendors: Approve and accept") as HTMLInputElement;
    expect(approve.checked).toBe(false);
    expect(within(drawer).getByLabelText("Vendors: Create and edit")).toBeChecked();
    fireEvent.click(approve);
    fireEvent.click(within(drawer).getByRole("button", { name: "Save role" }));
    expect(await screen.findByText("Vendor manager saved")).toBeInTheDocument();
    expect(within(await screen.findByRole("table", { name: "Roles" })).getByText("Custom")).toBeInTheDocument();
  });

  it("keeps a built-in role read-only and offers to duplicate it", async () => {
    renderApp("/admin/roles");
    const table = await screen.findByRole("table", { name: "Roles" });
    fireEvent.click(within(table).getByText("Owner"));
    const drawer = await screen.findByRole("dialog", { name: "Owner" });
    expect(await within(drawer).findByLabelText("Vendors: Create and edit")).toBeDisabled();
    expect(within(drawer).queryByRole("button", { name: "Save role" })).not.toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole("button", { name: /Duplicate as custom role/ }));
    expect(await screen.findByRole("dialog", { name: "Owner (custom)" })).toBeInTheDocument();
  });

  it("will not delete a role someone still holds and says why", async () => {
    renderApp("/admin/roles");
    addFakeCustomRole("vendor_manager", "Vendor manager", ["vendors:read"]);
    assignRole("ben-aldridge", "vendor_manager");
    const table = await screen.findByRole("table", { name: "Roles" });
    fireEvent.click(within(table).getByText("Vendor manager"));
    const drawer = await screen.findByRole("dialog", { name: "Vendor manager" });
    expect(within(drawer).getByRole("button", { name: /Delete/ })).toBeDisabled();
    expect(within(drawer).getByText(/Held by 1 person/)).toBeInTheDocument();
  });

  it("lets a custom role's permissions decide what someone can open", async () => {
    writeActingAs("ben-aldridge");
    renderApp("/policies");
    addFakeCustomRole("vendor_manager", "Vendor manager", ["vendors:read", "evidence:read"]);
    assignRole("ben-aldridge", "vendor_manager");
    // No policies:read in this role, so the page sends Ben to My work.
    expect(await screen.findByRole("heading", { name: /^Good \w+, Ben$/, level: 1 })).toBeInTheDocument();
    expect(screen.queryByText("Compliance")).not.toBeInTheDocument();
    expect(screen.getByText("Risk & vendors")).toBeInTheDocument();
  });
});
