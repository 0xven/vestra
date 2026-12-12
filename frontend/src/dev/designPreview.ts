/**
 * Dev-only design preview: every signed-in page, populated, with no backend
 * and no password.
 *
 * `main.tsx` imports this module only inside an `import.meta.env.DEV` guard,
 * so production builds contain none of it. When active it replaces
 * `window.fetch` with the same in-memory fakes the Vitest suite uses (see
 * `src/test/fake*.ts`), seeded with sample data, and signs the viewer in as
 * a sample person (the admin unless `?as=` says otherwise). A fixed corner
 * label marks the page as sample data and switches the person.
 *
 * Activate with `?preview=1` (remembered for the tab in sessionStorage);
 * act as someone else with `?as=<role or sample user id>` (also remembered);
 * turn off with `?preview=0`.
 */

import type { Framework } from "../lib/appApi";
import { resolvePreviewPerson } from "./previewPerson";

const STORAGE_KEY = "nullexpert.designPreview";
const PERSON_KEY = "nullexpert.designPreview.as";
const LABEL_ID = "nullexpert-design-preview-label";
const PICKER_ID = "nullexpert-design-preview-person";
const PICKER_HINT_ID = "nullexpert-design-preview-person-hint";

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;
type LabelPerson = { id: string; role: string; name: string; roleName: string };

function readFlag(): boolean {
  const param = new URLSearchParams(window.location.search).get("preview");
  try {
    if (param === "1") window.sessionStorage.setItem(STORAGE_KEY, "1");
    if (param === "0") {
      window.sessionStorage.removeItem(STORAGE_KEY);
      window.sessionStorage.removeItem(PERSON_KEY);
    }
    return window.sessionStorage.getItem(STORAGE_KEY) === "1";
  } catch {
    return param === "1";
  }
}

/** The `?as=` value if present, else the person remembered for this tab. */
function requestedPerson(): string | null {
  const param = new URLSearchParams(window.location.search).get("as");
  if (param !== null) return param;
  try {
    return window.sessionStorage.getItem(PERSON_KEY);
  } catch {
    return null;
  }
}

function rememberPerson(id: string): void {
  try {
    window.sessionStorage.setItem(PERSON_KEY, id);
  } catch {
    // Storage is blocked: the `?as=` the picker writes into the URL still carries it.
  }
}

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.pathname + input.search;
  return input.url;
}

/** Strips the origin so absolute same-origin URLs route like relative ones. */
function toPath(raw: string): string {
  try {
    const parsed = new URL(raw, window.location.origin);
    return parsed.origin === window.location.origin ? parsed.pathname + parsed.search : raw;
  } catch {
    return raw;
  }
}

/**
 * Reads "Design preview: sample data, acting as [person]", where the person is
 * a native select labelled "acting as". Changing it remembers the choice and
 * reloads, so the whole app re-reads the session as that person.
 */
function showLabel(people: LabelPerson[], actingAs: string | null): void {
  if (document.getElementById(LABEL_ID)) return;
  const label = document.createElement("div");
  label.id = LABEL_ID;
  label.setAttribute("role", "note");
  label.style.cssText = [
    "position:fixed", "right:12px", "bottom:12px", "z-index:2147483647",
    "display:flex", "flex-wrap:wrap", "gap:4px 8px", "align-items:center",
    "box-sizing:border-box", "max-width:calc(100vw - 24px)",
    "padding:6px 10px", "border-radius:16px",
    "background:#1f2937", "color:#f9fafb", "color-scheme:dark",
    "font:600 12px/1.2 'Figtree Variable',system-ui,sans-serif",
    "box-shadow:0 2px 8px rgba(0,0,0,.25)", "pointer-events:auto",
  ].join(";");
  const text = document.createElement("span");
  text.textContent = "Design preview: sample data,";
  const pickerLabel = document.createElement("label");
  pickerLabel.htmlFor = PICKER_ID;
  pickerLabel.textContent = "acting as";
  const picker = document.createElement("select");
  picker.id = PICKER_ID;
  picker.setAttribute("aria-describedby", PICKER_HINT_ID);
  picker.style.cssText = [
    "font:inherit", "color:inherit", "background:#374151",
    "border:1px solid #9ca3af", "border-radius:999px", "padding:2px 6px", "max-width:100%",
  ].join(";");
  for (const person of people) {
    picker.add(new Option(`${person.name} (${person.roleName})`, person.id, false, person.id === actingAs));
  }
  picker.addEventListener("change", () => {
    rememberPerson(picker.value);
    const url = new URL(window.location.href);
    url.searchParams.set("as", picker.value);
    window.location.replace(url.href);
  });
  const hint = document.createElement("span");
  hint.id = PICKER_HINT_ID;
  hint.textContent = "Changing this reloads the page.";
  hint.style.cssText = "position:absolute;width:1px;height:1px;margin:-1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap";
  const exit = document.createElement("a");
  exit.href = "?preview=0";
  exit.textContent = "Exit";
  exit.style.cssText = "color:#93c5fd;text-decoration:underline";
  label.append(text, pickerLabel, picker, hint, exit);
  const mount = () => document.body.appendChild(label);
  if (document.body) mount();
  else document.addEventListener("DOMContentLoaded", mount, { once: true });
}

async function buildFetch(): Promise<typeof window.fetch> {
  const [
    { FakePolicyApi, FAKE_USERS },
    { FakeComplianceApi },
    { FakePeopleApi },
    { FakeRiskApi },
    { FakeProgramApi },
    { FakeTrustApi },
    { FakeAdminApi },
    { notificationsHandler },
    { calendarHandler },
    { writeActingAs },
    seeds,
    { soc2Handlers },
    { FakePrivacyOperations },
    { getFakeSeededAuditRequests, handleMvpRequest, resetMvpFake, syncFakeMvpConnector },
    { handleWave2Request, resetWave2Fake },
  ] = await Promise.all([
    import("../test/fakeApi"),
    import("../test/fakeCompliance"),
    import("../test/fakePeople"),
    import("../test/fakeRisk"),
    import("../test/fakeProgram"),
    import("../test/fakeTrust"),
    import("../test/fakeAdmin"),
    import("../test/fakeNotifications"),
    import("../test/fakeCalendar"),
    import("../test/actingAs"),
    import("./previewSeeds"),
    import("../test/fakeSoc2Suite"),
    import("../test/fakePrivacyOperations"),
    import("../test/fakeMvp"),
    import("../test/fakeWave2"),
  ]);

  // Seed as the first sample user, the admin: the replayed admin writes below
  // are admin-only. `actAsRequestedPerson` switches to the `?as=` person after.
  writeActingAs(FAKE_USERS[0]!.id);
  resetMvpFake();
  resetWave2Fake();

  const policies = new FakePolicyApi(seeds.PREVIEW_POLICIES);
  const admin = new FakeAdminApi();
  admin.seedConnectorCredentials(
    "entra",
    { tenant_id: "11111111-2222-3333-4444-555555555555", client_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
    "7c2e",
  );
  admin.seedConnectorCredentials("github", { organization: "vestra-demo" }, "9f41");
  admin.setConnectorChangeListener((providerId, row) => {
    syncFakeMvpConnector(providerId, row);
  });
  const compliance = new FakeComplianceApi();
  // A sample public address, so /trust/sample-company?preview=1 renders the
  // public page. Every page load rebuilds these fakes, so the public page could
  // never see an address set earlier from /trust-center.
  const trust = new FakeTrustApi();
  trust.slug = "sample-company";
  const privacy = new FakePrivacyOperations();
  if (globalThis.crypto?.subtle) {
    const examples = [
      {kind: "access", age: 32, summary: "Request a copy of account records."},
      {kind: "correction", age: 12, summary: "Correct contact preferences."},
      {kind: "erasure", age: 2, summary: "Remove a closed account."},
    ];
    for (const {kind, age, summary} of examples) {
      await privacy.handler("/api/v1/privacy/rights-requests", {
        method: "POST",
        body: JSON.stringify({
          kind, summary, subject_id: `sample-${kind}`,
          received_at: new Date(Date.now() - age * 86400000).toISOString(),
        }),
      });
    }
    await privacy.handler("/api/v1/privacy/rights-requests/1", {
      method: "PATCH", body: JSON.stringify({status: "verifying"}),
    });
    await privacy.handler("/api/v1/privacy/notices", {
      method: "POST", body: JSON.stringify({title: "Account privacy notice", description: "How account details are used and retained."}),
    });
    await privacy.handler("/api/v1/privacy/notices/1/versions", {
      method: "POST", body: JSON.stringify({language_code: "en", body: "Sample notice for account setup and service delivery."}),
    });
  }
  const mvpFallback: FetchLike = async (url, init) => {
    const method = (init?.method ?? "GET").toUpperCase();
    const response = handleMvpRequest(method, url, init?.body);
    return response ?? jsonResponse({ error: "not_found", message: `No fake MVP route for ${method} ${url}` }, 404);
  };
  const wave2Fallback: FetchLike = async (url, init) => {
    const method = (init?.method ?? "GET").toUpperCase();
    const response = handleWave2Request(method, url, init?.body);
    return response ?? jsonResponse({ error: "not_found", message: `No fake Wave 2 route for ${method} ${url}` }, 404);
  };
  const handlers: FetchLike[] = [
    privacy.handler,
    policies.handler,
    compliance.handler,
    new FakePeopleApi().handler,
    new FakeRiskApi().handler,
    new FakeProgramApi().handler,
    trust.handler,
    admin.handler,
    ...soc2Handlers(),
    mvpFallback,
    wave2Fallback,
  ];
  // Derived from the handlers above, as combinedFetch does for the tests.
  const routed: FetchLike[] = [notificationsHandler(handlers), calendarHandler(handlers), ...handlers];

  // Replay a few writes through the fakes' own rules so states that start
  // empty (archived policies, org profile, audit log) have something to show.
  for (const id of seeds.PREVIEW_ARCHIVED_POLICIES) {
    await policies.handler(`/api/v1/policies/${id}/archive`, { method: "POST" });
  }
  for (const write of seeds.PREVIEW_ADMIN_WRITES) {
    await admin.handler(write.url, { method: write.method, body: JSON.stringify(write.body) });
  }

  const route = async (path: string, init?: RequestInit): Promise<Response | null> => {
    const method = (init?.method ?? "GET").toUpperCase();
    const bare = path.split("?")[0];
    if (bare === "/api/v1/readiness-history" && method === "GET") {
      // Sample history that ends at the fake framework's current readiness.
      const framework = new URLSearchParams(path.split("?")[1] ?? "").get("framework") ?? "";
      const listed = await compliance.handler("/api/v1/frameworks", { method: "GET" });
      if (!listed.ok) return listed;
      const { frameworks } = await listed.json() as { frameworks: Framework[] };
      const match = frameworks.find(item => item.id.split("::")[0] === framework.split("::")[0]);
      return jsonResponse(seeds.buildPreviewReadinessHistory(framework, match));
    }
    if (bare === "/api/v1/audits" && method === "GET") {
      const response = await compliance.handler(path, init);
      if (!response.ok) return response;
      const payload = await response.json() as { audits: Array<{
        id: string;
        requests: Array<{ code: string; status: string }>;
        request_total: number;
        request_open: number;
        request_submitted: number;
        request_accepted: number;
        request_rejected: number;
        completion_percent: number;
      }> };
      const merged = payload.audits.map(audit => {
        const seeded = getFakeSeededAuditRequests(audit.id);
        if (!seeded || seeded.length === 0) return audit;
        const existingCodes = new Set(audit.requests.map(req => req.code));
        const additions = seeded.filter(req => !existingCodes.has(req.code));
        if (additions.length === 0) return audit;
        const requests = [...audit.requests, ...additions];
        const openCount = requests.filter(req => req.status === "open" || req.status === "rejected").length;
        const submittedCount = requests.filter(req => req.status === "submitted").length;
        const acceptedCount = requests.filter(req => req.status === "accepted").length;
        const rejectedCount = requests.filter(req => req.status === "rejected").length;
        return {
          ...audit,
          requests,
          request_total: requests.length,
          request_open: openCount,
          request_submitted: submittedCount,
          request_accepted: acceptedCount,
          request_rejected: rejectedCount,
          completion_percent: requests.length ? Math.round((acceptedCount * 100) / requests.length) : 0,
        };
      });
      return jsonResponse({ ...payload, audits: merged });
    }
    if (path.startsWith("/api/v1/")) {
      for (const handler of routed) {
        const response = await handler(path, init);
        if (response.status !== 404) return response;
      }
      return null;
    }
    if (bare === "/api/health" && method === "GET") return jsonResponse({ status: "ok", service: "vestra-design-preview" });
    if (bare === "/api/dashboard" && method === "GET") return jsonResponse(seeds.buildPreviewDashboard());
    if (bare === "/api/integrations" && method === "GET") return jsonResponse(seeds.PREVIEW_INTEGRATIONS);
    if (bare === "/api/checks/run" && method === "POST") return jsonResponse(seeds.buildPreviewCheckRun());
    return null;
  };

  const realFetch = window.fetch.bind(window);
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const path = toPath(requestUrl(input));
    // Only API calls are faked. Vite's own module and asset requests pass through.
    if (!path.startsWith("/api/")) return realFetch(input, init);
    const effectiveInit = init ?? (input instanceof Request ? { method: input.method } : undefined);
    try {
      const response = await route(path, effectiveInit);
      if (response) return response;
    } catch (error) {
      console.warn(`[design preview] fake handler threw for ${path}`, error);
      return jsonResponse({ error: "preview_error", message: `Design preview handler failed for ${path}` }, 500);
    }
    const method = (effectiveInit?.method ?? "GET").toUpperCase();
    console.warn(`[design preview] no fake route for ${method} ${path}`);
    return jsonResponse({ error: "not_found", message: `Design preview has no fake route for ${method} ${path}` }, 404);
  };
}

/**
 * Signs the fakes in as the requested sample person, the admin when the value
 * is missing or unknown, and remembers the resolved id for this tab. Runs after
 * `buildFetch`, whose seeding has to act as the admin.
 */
async function actAsRequestedPerson(): Promise<{ people: LabelPerson[]; actingAs: LabelPerson | undefined }> {
  const [{ FAKE_USERS, FAKE_AUDITOR }, { roleNameFor }, { writeActingAs }] = await Promise.all([
    import("../test/fakeApi"),
    import("../test/fakeRoles"),
    import("../test/actingAs"),
  ]);
  const people = [...FAKE_USERS, FAKE_AUDITOR].map(person => ({
    id: person.id, role: person.role, name: person.name, roleName: roleNameFor(person.role),
  }));
  const id = resolvePreviewPerson(requestedPerson(), people);
  writeActingAs(id);
  if (id) rememberPerson(id);
  return { people, actingAs: people.find(person => person.id === id) };
}

/** Installs the preview when `?preview=1` is (or was) set for this tab. */
export async function startDesignPreviewIfRequested(): Promise<boolean> {
  if (!readFlag()) return false;
  window.fetch = await buildFetch();
  const { people, actingAs } = await actAsRequestedPerson();
  showLabel(people, actingAs?.id ?? null);
  const who = actingAs ? `${actingAs.name} (${actingAs.roleName})` : "the sample admin";
  console.info(`[design preview] active as ${who}: API calls are served from in-memory sample data. Use ?as=<role or user id> to switch, ?preview=0 to turn off.`);
  return true;
}
