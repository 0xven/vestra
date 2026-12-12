import { describe, expect, it } from "vitest";
import { CHECKS, FEATURES, FRAMEWORKS, INTEGRATIONS } from "../src/data/claims";
import { liveChecks, liveFrameworks, liveProviders } from "../src/data/derived";
import {
  catalogControls,
  checkConnectors,
  checkRegistryModules,
  controlIdsForModule,
  declaredModules,
  productConnectors,
  readCatalog,
  readRepo,
} from "./repo";

interface IndexEntry {
  id: string;
  path: string;
}
const index = JSON.parse(readRepo("catalogs/index.json")) as { frameworks: IndexEntry[] };

describe("claims vs catalogs", () => {
  it("every catalog has exactly one live framework with matching control count", () => {
    for (const entry of index.frameworks) {
      const live = FRAMEWORKS.filter((f) => f.tier === "live" && f.catalogId === entry.id);
      expect(live.length, `catalog ${entry.id}: expected exactly one live framework, found ${live.length}`).toBe(1);
      const expected = catalogControls(readCatalog(entry.path)).length;
      const actual = live[0].controlCount;
      expect(actual, `${live[0].slug}: expected ${expected} controls (catalog ${entry.path}), claims say ${actual}`).toBe(expected);
    }
  });

  it("every live framework points at a catalog in the index", () => {
    const ids = index.frameworks.map((e) => e.id);
    for (const f of liveFrameworks()) {
      expect(f.catalogId, `${f.slug} is live but has no catalogId`).toBeTruthy();
      expect(ids, `${f.slug} catalogId ${f.catalogId} not in catalogs/index.json`).toContain(f.catalogId);
    }
  });

  it("live check modules equal CHECK_REGISTRY exactly", () => {
    const claimed = liveChecks().map((c) => c.module ?? "").sort();
    const registry = checkRegistryModules();
    const missing = registry.filter((m) => !claimed.includes(m));
    const extra = claimed.filter((m) => !registry.includes(m));
    expect({ missing, extra }, `missing from claims: ${missing.join(", ")}; extra in claims: ${extra.join(", ")}`).toEqual({ missing: [], extra: [] });
  });

  it("check controls match the catalogs, for live and in-development modules alike", () => {
    const pci = readCatalog("catalogs/pci_dss.json");
    const soc2 = readCatalog("catalogs/soc2.json");
    for (const c of CHECKS.filter((x) => x.module)) {
      const m = c.module as string;
      expect([...(c.controls.pci ?? [])].sort(), `${m}: pci controls`).toEqual(controlIdsForModule(pci, m));
      expect([...(c.controls.soc2 ?? [])].sort(), `${m}: soc2 controls`).toEqual(controlIdsForModule(soc2, m));
    }
  });

  it("every live check evidences at least one catalog control", () => {
    for (const c of liveChecks()) {
      const mapped = (c.controls.pci?.length ?? 0) + (c.controls.soc2?.length ?? 0);
      expect(mapped, `${c.module} maps to no PCI DSS or SOC 2 control`).toBeGreaterThan(0);
    }
  });

  it("every module a catalog declares is claimed, live or in development", () => {
    const declared = [...new Set(["catalogs/pci_dss.json", "catalogs/soc2.json"].flatMap((p) => declaredModules(readCatalog(p))))].sort();
    const claimed = CHECKS.map((c) => c.module).filter((m): m is string => Boolean(m));
    const unclaimed = declared.filter((m) => !claimed.includes(m));
    expect(unclaimed, `catalog modules missing from claims: ${unclaimed.join(", ")}`).toEqual([]);
  });

  it("framework summaries quote the catalog count, never a stale one", () => {
    for (const f of FRAMEWORKS.filter((x) => x.tier === "live")) {
      for (const m of f.summary.matchAll(/\b(\d+) (?:controls|criteria)\b/g)) {
        expect(Number(m[1]), `${f.slug}: summary says ${m[1]}, catalog has ${f.controlCount}`).toBe(f.controlCount);
      }
    }
  });

  it("all 73 registered check modules across 36 connectors are live", () => {
    const registry = checkRegistryModules();
    expect(registry).toHaveLength(73);
    expect(registry).toContain("entra_password_policy");
    expect(registry).toContain("mcp_server_governance");
    expect(registry).toContain("mcp_tool_evidence_check");
    const c = CHECKS.find((x) => x.module === "entra_password_policy");
    expect(c?.tier).toBe("live");
    expect(liveChecks()).toHaveLength(73);
    expect(Object.keys(productConnectors())).toHaveLength(36);
  });

  it("every live feature and live check has proof or reads/failsWhen text", () => {
    for (const f of FEATURES.filter((x) => x.tier === "live")) expect(f.proof?.trim(), `feature ${f.slug} lacks proof`).toBeTruthy();
    for (const c of CHECKS) {
      expect(c.reads.trim(), `check ${c.id} lacks reads`).toBeTruthy();
      expect(c.failsWhen.trim(), `check ${c.id} lacks failsWhen`).toBeTruthy();
    }
  });

  it("non-live frameworks carry no controlCount", () => {
    for (const f of FRAMEWORKS.filter((x) => x.tier !== "live")) {
      expect(f.controlCount, `${f.slug} is ${f.tier} but has controlCount`).toBeUndefined();
    }
  });

  it("roadmap checks have no module and live checks have one", () => {
    for (const c of CHECKS) {
      if (c.tier === "roadmap") expect(c.module, `${c.id}`).toBeUndefined();
      if (c.tier === "live") expect(c.module, `${c.id}`).toBeTruthy();
    }
  });

  it("integrations reference real checks; live integrations only when they have a live check", () => {
    const ids = new Set(CHECKS.map((c) => c.id));
    for (const i of INTEGRATIONS) {
      for (const id of i.checkIds) expect(ids.has(id), `${i.slug} references unknown check ${id}`).toBe(true);
      if (i.tier === "live") expect(i.checkIds.some((id) => CHECKS.find((c) => c.id === id)?.tier === "live"), `${i.slug} is live without a live check`).toBe(true);
    }
  });

  it("ids are unique and slugs are url-safe", () => {
    const slug = /^[a-z0-9-]+$/;
    const groups: [string, string[]][] = [
      ["framework", FRAMEWORKS.map((f) => f.slug)],
      ["check", CHECKS.map((c) => c.id)],
      ["integration", INTEGRATIONS.map((i) => i.slug)],
      ["feature", FEATURES.map((f) => f.slug)],
    ];
    for (const [kind, ids] of groups) {
      expect(new Set(ids).size, `duplicate ${kind} id`).toBe(ids.length);
      for (const id of ids) expect(slug.test(id), `${kind} id "${id}" is not url-safe`).toBe(true);
    }
  });
});

describe("claims vs the connectors a customer sets up", () => {
  const connectors = productConnectors();
  const connectorOf = checkConnectors();

  it("every registered check module is read through a registered connector", () => {
    for (const module of checkRegistryModules()) {
      const id = connectorOf[module];
      expect(id, `${module} has no entry in CHECK_PROVIDERS`).toBeTruthy();
      expect(connectors[id ?? ""], `${module} names connector ${id}, which is not registered`).toBeTruthy();
    }
  });

  it("each live check names the connector the product reads it through", () => {
    for (const c of liveChecks()) {
      const name = connectors[connectorOf[c.module ?? ""] ?? ""];
      expect(c.provider, `${c.module}: the product reads it through ${name}, the site says ${c.provider}`).toBe(name);
    }
  });

  it("live integrations and providers are exactly the connectors in use, so Intune adds none", () => {
    const inUse = [...new Set(checkRegistryModules().map((m) => connectors[connectorOf[m] ?? ""]))].sort();
    const live = INTEGRATIONS.filter((i) => i.tier === "live").map((i) => i.name).sort();
    expect(live, "live integrations").toEqual(inUse);
    expect([...liveProviders()].sort(), "providers counted from live checks").toEqual(inUse);
  });
});
