import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";
import { combinedFetch, FakePolicyApi } from "./test/fakeApi";
import { FakePrivacyOperations } from "./test/fakePrivacyOperations";
import { writeActingAs } from "./test/fakeSession";

const { webcrypto } = await vi.importActual<{ webcrypto: Crypto }>("node:crypto");

function open(path: string, actor = "venkatesh") {
  writeActingAs(actor);
  vi.stubGlobal("crypto", webcrypto);
  vi.stubGlobal(
    "fetch",
    combinedFetch([new FakePrivacyOperations().handler, new FakePolicyApi([]).handler], () => new Response("{}")),
  );
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
afterEach(() => {
  writeActingAs(null);
  vi.unstubAllGlobals();
});
it("creates a request, clears the raw identifier, and closes the request with a reason", async () => {
  open("/privacy/rights");
  const subject = await screen.findByLabelText("Subject identifier");
  fireEvent.change(subject, { target: { value: "synthetic-123" } });
  fireEvent.click(screen.getByRole("button", { name: "Create request" }));
  expect(subject).toHaveValue("");
  await screen.findByRole("heading", { name: "DSR-0001" });
  fireEvent.change(screen.getByLabelText("Next status"), { target: { value: "rejected" } });
  fireEvent.change(screen.getByLabelText("Rejection reason"), { target: { value: "Duplicate request" } });
  fireEvent.click(screen.getByRole("button", { name: "Update status" }));
  expect(await screen.findByText("Reason: Duplicate request")).toBeInTheDocument();
  expect(screen.queryByLabelText("Next status")).toBeNull();
});
it("publishes an immutable notice and records consent against its version", async () => {
  open("/privacy/notices");
  const title = await screen.findByLabelText("Notice title");
  const create = title.closest("form")!;
  fireEvent.change(title, { target: { value: "Service updates" } });
  fireEvent.submit(create);
  await screen.findByRole("heading", { name: "Service updates" });
  const body = screen.getByLabelText("Notice text");
  fireEvent.change(body, { target: { value: "Sample notice text." } });
  fireEvent.submit(body.closest("form")!);
  const version = await screen.findByLabelText("Notice version");
  const form = within(version.closest("form")!);
  fireEvent.change(form.getByLabelText("Subject identifier"), { target: { value: "synthetic-123" } });
  fireEvent.change(form.getByLabelText("Purpose"), { target: { value: "Product updates" } });
  fireEvent.submit(version.closest("form")!);
  expect(await screen.findByRole("heading", { name: "Current consent" })).toBeInTheDocument();
  expect(screen.getByText("Service updates · version 1 · granted · Product updates")).toBeInTheDocument();
});
it("gives auditors access to rights records without write controls", async () => {
  open("/privacy/rights", "quinn-auditor");
  await screen.findByText("No requests yet.");
  expect(screen.queryByRole("button", { name: "Create request" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Save window" })).toBeNull();
});

it("keeps the original policy deadline on existing requests when the policy changes", async () => {
  open("/privacy/rights");
  const received = await screen.findByLabelText(/Received at/);
  fireEvent.change(received, { target: { value: "2020-02-01T12:00" } });
  fireEvent.change(screen.getByLabelText("Subject identifier"), { target: { value: "synthetic-old" } });
  fireEvent.click(screen.getByRole("button", { name: "Create request" }));
  await screen.findByRole("heading", { name: "DSR-0001" });
  const deadline = within(screen.getByRole("table")).getByText(/overdue/).textContent;
  fireEvent.change(screen.getByLabelText("Response days"), { target: { value: "10" } });
  fireEvent.click(screen.getByRole("button", { name: "Save window" }));
  expect(await screen.findByText(/10 days. Organization policy/)).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("Overdue only"));
  expect(await screen.findByRole("button", { name: "DSR-0001" })).toBeInTheDocument();
  expect(within(screen.getByRole("table")).getByText(/overdue/).textContent).toBe(deadline);
});
