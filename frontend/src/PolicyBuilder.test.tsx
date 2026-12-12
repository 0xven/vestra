import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { policyTemplates, renderPolicyText } from "./policyTemplates";
import { withSession } from "./test/fakeSession";

function fakePolicyResponse(overrides: Partial<Record<string, unknown>> = {}) {
  return {
    policy: {
      id: "access-control", slug: "access-control", title: "Access Control Policy", summary: "",
      owner_user_id: "venkatesh", owner_name: "Venkatesh C", status: "draft", version: "1",
      published_version: null, body: "policy text", change_note: "Initial draft",
      author_name: "Venkatesh C", approved_by_name: null, approved_at: null, published_at: null,
      review_cadence_months: 12, next_review_at: null, archived_at: null, origin: "user",
      created_at: "2026-09-06T00:00:00Z", updated_at: "2026-09-06T00:00:00Z",
      assignment_total: 0, assignment_acknowledged: 0, acceptance_percent: 0,
      controls: ["7.1.1", "7.2.1", "7.2.2", "7.2.4", "8.1.1", "8.2.1", "8.4.2", "CC6.1", "CC6.2", "CC6.3"],
      can: {
        edit: { allowed: true, reason: "" }, submit: { allowed: true, reason: "" },
        approve: { allowed: false, reason: "" }, publish: { allowed: false, reason: "" },
        archive: { allowed: true, reason: "" }, delete: { allowed: true, reason: "" },
      },
      ...overrides,
    },
  };
}

function renderApp(route: string, fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>) {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  vi.stubGlobal("fetch", withSession(fetchImpl ?? (() => Promise.reject(new Error("offline")))));
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Policy builder", () => {
  it("substitutes the company profile into the policy body and marks unfilled slots", async () => {
    renderApp("/policy-builder");

    expect(await screen.findByRole("heading", { name: "Policy builder", level: 1 })).toBeInTheDocument();

    // Two of eight required fields carry a default, so the profile starts partly filled.
    expect(screen.getByText("2 of 8 fields")).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText("Acme Corp"), { target: { value: "Acme Corp" } });
    fireEvent.change(screen.getByPlaceholderText("security@example.com"), { target: { value: "security@acme.example" } });
    await waitFor(() => expect(screen.getByText("4 of 8 fields")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: /Choose policies/ }));
    fireEvent.click(await screen.findByRole("button", { name: "Select all" }));
    fireEvent.click(screen.getByRole("button", { name: /Review selection/ }));

    const preview = await screen.findByRole("heading", { name: "Information Security Policy", level: 3 });
    expect(preview).toBeInTheDocument();

    // Filled variables render as text; unfilled ones render as a visible labelled gap.
    const article = preview.closest("article");
    expect(within(article as HTMLElement).getAllByText("Acme Corp").length).toBeGreaterThan(0);
    expect(within(article as HTMLElement).getAllByText("Legal entity not set").length).toBeGreaterThan(0);
    expect(within(article as HTMLElement).queryByText(/\{\{/)).toBeNull();
  });

  it("creates a real draft policy per selected template and links to it", async () => {
    const calls: string[] = [];
    const bodies: Record<string, unknown>[] = [];
    renderApp("/policy-builder", (input, init) => {
      calls.push(String(input));
      if (init?.body) bodies.push(JSON.parse(String(init.body)));
      return Promise.resolve(new Response(JSON.stringify(fakePolicyResponse()), { status: 201 }));
    });

    fireEvent.change(await screen.findByPlaceholderText("Acme Corp"), { target: { value: "Acme Financial" } });
    fireEvent.click(screen.getByRole("button", { name: /Choose policies/ }));

    fireEvent.click(await screen.findByRole("button", { name: /Access Control Policy/ }));
    fireEvent.click(screen.getByRole("button", { name: /Review selection/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Generate policies/ }));

    expect(await screen.findByText("1 policy saved as a draft for Acme Financial")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Generated policies" })).toBeInTheDocument();
    expect(screen.getByText("Saved as draft")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Access Control Policy/ })).toHaveAttribute("href", "/policies");

    expect(calls.some(call => call.endsWith("/api/v1/policies"))).toBe(true);
    const policyBody = bodies.find(body => body.title === "Access Control Policy");
    expect(policyBody?.controls).toEqual(["7.1.1", "7.2.1", "7.2.2", "7.2.4", "8.1.1", "8.2.1", "8.4.2", "CC6.1", "CC6.2", "CC6.3"]);
    expect(policyBody).not.toHaveProperty("origin");
  });

  it("reports one failed template without blocking the others, and offers a retry", async () => {
    let policyCallCount = 0;
    renderApp("/policy-builder", (input) => {
      if (String(input).endsWith("/api/v1/policies")) {
        policyCallCount += 1;
        if (policyCallCount === 1) return Promise.resolve(new Response("Server error", { status: 500 }));
        return Promise.resolve(new Response(JSON.stringify(fakePolicyResponse()), { status: 201 }));
      }
      return Promise.resolve(new Response(JSON.stringify({ requests: [] }), { status: 200 }));
    });

    fireEvent.change(await screen.findByPlaceholderText("Acme Corp"), { target: { value: "Acme Financial" } });
    fireEvent.click(screen.getByRole("button", { name: /Choose policies/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Access Control Policy/ }));
    fireEvent.click(screen.getByRole("button", { name: /Review selection/ }));
    fireEvent.click(await screen.findByRole("button", { name: /Generate policies/ }));

    expect(await screen.findByText("Could not save")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByText("Saved as draft")).toBeInTheDocument());
  });

  it("filters the template library and recovers from an empty result", async () => {
    renderApp("/policy-builder");

    fireEvent.click(await screen.findByRole("button", { name: /Choose policies/ }));
    const search = await screen.findByPlaceholderText("Search templates");

    fireEvent.change(search, { target: { value: "incident" } });
    await waitFor(() => expect(screen.getByRole("button", { name: /Incident Response Policy/ })).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: /Acceptable Use Policy/ })).toBeNull();

    fireEvent.change(search, { target: { value: "zzz nothing" } });
    expect(await screen.findByText("No templates match")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset filters" }));
    expect(await screen.findByRole("button", { name: /Acceptable Use Policy/ })).toBeInTheDocument();
  });
});

describe("Policy template rendering", () => {
  it("emits a named placeholder rather than raw syntax when a variable is missing", () => {
    const template = policyTemplates[0]!;
    const text = renderPolicyText(template, { companyName: "Acme Financial" });

    expect(text).toContain("Acme Financial");
    expect(text).toContain("[Legal entity not set]");
    expect(text).not.toContain("{{");
    expect(text).not.toContain("}}");
  });

  it("fills every slot when the whole profile is supplied", () => {
    const values = {
      companyName: "Acme Financial", legalEntity: "Acme Financial LLC",
      securityOfficer: "Dana Reed", securityOfficerTitle: "CISO",
      effectiveDate: "September 1, 2026", reviewCadence: "Annually",
      jurisdiction: "Delaware, United States", contactEmail: "security@acme.example",
    };
    for (const template of policyTemplates) {
      const text = renderPolicyText(template, values);
      expect(text).not.toContain("not set]");
      expect(text).not.toContain("{{");
    }
  });

  it("keeps every template structurally complete", () => {
    for (const template of policyTemplates) {
      expect(template.sections.length).toBeGreaterThanOrEqual(4);
      expect(template.frameworks.length).toBeGreaterThan(0);
      expect(template.sections.some(section => section.heading === "Approval and review")).toBe(true);
      for (const section of template.sections) {
        expect(section.body.length).toBeGreaterThan(0);
        for (const paragraph of section.body) expect(paragraph.length).toBeGreaterThan(40);
      }
    }
  });
});
