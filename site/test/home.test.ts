import { describe, expect, it } from "vitest";
import { INTEGRATIONS } from "../src/data/claims";
import { CONNECTOR_META, CONNECTOR_META_LIST, CONNECTOR_OPERATIONS, getConnectorMeta } from "../src/data/connectorMeta";
import { findClaim, liveChecks, liveFrameworks, liveIntegrations } from "../src/data/derived";
import {
  GRC_COMPARISON,
  HERO_CONSOLE_TABS,
  HERO_PROOF_STRIP,
  HOME_ARCHITECTURE,
  HOME_CLOSE,
  HOME_HERO,
  HOME_META,
  HOME_PRIVACY,
  PLATFORM_PILLARS,
  PRIVACY_TABS,
  SECURITY_ARCHITECTURE_CARDS,
} from "../src/data/home";
import {
  MCP_CLIENTS,
  MCP_COMPLIANCE_OPS_TOOLS,
  MCP_ENDPOINT_URL,
  MCP_PROMPTS,
  MCP_PROTOCOL_VERSION,
  MCP_READ_ONLY_TOOLS,
  MCP_RESOURCES,
  MCP_RESOURCE_TEMPLATES,
  MCP_SAMPLE_OUTPUTS,
  MCP_TOKEN_PLACEHOLDER,
  MCP_TOKEN_PREFIX,
  MCP_TOOLS,
} from "../src/data/mcp";
import { FAQ, FIRST_30_DAYS, HOW_STEPS, REPLY_TIME, ROADMAP_TEASER } from "../src/data/site";

describe("homepage copy", () => {
  it("explains collection in order", () => {
    expect(HOW_STEPS.map((s) => s.step)).toEqual(["Connect", "Ask", "Read", "File"]);
  });

  it("roadmap teaser lists six roadmap claims", () => {
    expect(ROADMAP_TEASER).toHaveLength(6);
    for (const id of ROADMAP_TEASER) expect(findClaim(id)?.tier, id).toBe("roadmap");
  });

  it("FAQ names every live framework", () => {
    const live = FAQ.find((f) => f.q === "What is live today?");
    expect(live).toBeDefined();
    for (const fw of liveFrameworks()) expect(live!.a, fw.name).toContain(fw.name);
  });

  it("has a four week plan and states the reply time from one constant", () => {
    expect(FIRST_30_DAYS).toHaveLength(4);
    const reply = FAQ.find((f) => f.q === "How quickly will you reply?");
    expect(reply?.a).toContain(REPLY_TIME);
  });
});

describe("mcp.ts contract", () => {
  it("targets protocol 2025-03-26 on app.vestra.example with vst_mcp_ prefix", () => {
    expect(MCP_PROTOCOL_VERSION).toBe("2025-03-26");
    expect(MCP_ENDPOINT_URL).toBe("https://app.vestra.example/api/v1/mcp");
    expect(MCP_TOKEN_PREFIX).toBe("vst_mcp_");
  });

  it("declares the exact 15 shipped tools (11 read_only + 4 compliance_ops)", () => {
    expect(MCP_TOOLS).toHaveLength(15);
    expect(MCP_READ_ONLY_TOOLS).toHaveLength(11);
    expect(MCP_COMPLIANCE_OPS_TOOLS).toHaveLength(4);
    expect(MCP_READ_ONLY_TOOLS.map((t) => t.name)).toEqual([
      "list_frameworks_readiness",
      "list_failing_tests",
      "get_test_remediation",
      "list_controls_status",
      "list_connectors_health",
      "search_evidence_and_policies",
      "get_audit_readiness_summary",
      "list_common_controls",
      "get_connector_setup_guide",
      "list_monitored_resources",
      "get_audit_package_manifest",
    ]);
    expect(MCP_COMPLIANCE_OPS_TOOLS.map((t) => t.name)).toEqual([
      "trigger_connector_sync",
      "create_remediation_ticket",
      "test_connector_connection",
      "create_test_exception",
    ]);
  });

  it("declares the exact 6 vestra:// resources, 4 URI templates, and 4 prompts", () => {
    expect(MCP_RESOURCES).toHaveLength(6);
    expect(MCP_RESOURCES.map((r) => r.uri)).toEqual([
      "vestra://readiness",
      "vestra://tests/failing",
      "vestra://connectors",
      "vestra://audits",
      "vestra://common-controls",
      "vestra://connectors/catalog",
    ]);
    for (const r of MCP_RESOURCES) expect(r.uri.startsWith("vestra://"), r.uri).toBe(true);

    expect(MCP_RESOURCE_TEMPLATES).toHaveLength(4);
    expect(MCP_RESOURCE_TEMPLATES.map((t) => t.uriTemplate)).toEqual([
      "vestra://connectors/{provider_id}",
      "vestra://tests/{test_id}",
      "vestra://frameworks/{framework_id}",
      "vestra://common-controls/{code}",
    ]);
    for (const t of MCP_RESOURCE_TEMPLATES) expect(t.uriTemplate.startsWith("vestra://"), t.uriTemplate).toBe(true);

    expect(MCP_PROMPTS).toHaveLength(4);
    expect(MCP_PROMPTS.map((p) => p.name)).toEqual([
      "audit_gap_brief",
      "remediation_plan",
      "connector_onboarding_guide",
      "cross_framework_gap_analysis",
    ]);
  });

  it("provides 6 client configs using placeholders and zero real tokens", () => {
    expect(MCP_CLIENTS).toHaveLength(6);
    expect(MCP_CLIENTS.map((c) => c.id)).toEqual([
      "claude-desktop",
      "claude-code",
      "cursor",
      "vscode",
      "antigravity",
      "http-curl",
    ]);
    for (const client of MCP_CLIENTS) {
      expect(client.code, client.id).toContain(MCP_TOKEN_PLACEHOLDER);
      expect(client.code, client.id).not.toMatch(/vst_mcp_[0-9a-zA-Z_-]{8,}/);
    }
    for (const sample of MCP_SAMPLE_OUTPUTS) {
      expect(sample.code, sample.id).not.toMatch(/vst_mcp_[0-9a-zA-Z_-]{8,}/);
    }
  });
});

describe("connectorMeta.ts contract", () => {
  it("covers all 36 live connectors 1:1 with claims.ts", () => {
    const liveSlugs = INTEGRATIONS.filter((i) => i.tier === "live")
      .map((i) => i.slug)
      .sort();
    expect(liveSlugs).toHaveLength(36);
    expect(CONNECTOR_META_LIST).toHaveLength(36);
    expect(CONNECTOR_META_LIST.map((m) => m.slug).sort()).toEqual(liveSlugs);
    expect(Object.keys(CONNECTOR_META).sort()).toEqual(liveSlugs);

    for (const slug of liveSlugs) {
      const meta = getConnectorMeta(slug);
      expect(meta.readOnlyScopes.length, slug).toBeGreaterThan(0);
      expect(meta.probeSummary.trim().length, slug).toBeGreaterThan(0);
      expect(meta.syncCadences.length, slug).toBeGreaterThan(0);
      expect(meta.webhookSupport.supported, slug).toBe(true);
    }
    expect(CONNECTOR_OPERATIONS).toHaveLength(4);
  });
});

describe("home.ts structured homepage data", () => {
  it("derives live counts and defines all four hero tabs and platform pillars", () => {
    expect(HOME_META.title).toContain("Vestra");
    expect(HOME_HERO.subheadline).toContain(String(liveChecks().length));
    expect(HOME_META.description).toContain(String(liveIntegrations().length));
    expect(HERO_CONSOLE_TABS).toHaveLength(4);
    expect(HERO_PROOF_STRIP).toHaveLength(4);
    for (const tab of HERO_CONSOLE_TABS) {
      expect(tab.consoleUrl, tab.id).toContain("app.vestra.example");
    }

    expect(PLATFORM_PILLARS.map((p) => p.title)).toEqual([
      "Compliance & evidence",
      "Risk & vendor oversight",
      "Audit preparation",
      "Customer trust",
    ]);
  });

  it("keeps architectural honesty, unverified privacy clock disclaimers, and distinct home-demo-panel", () => {
    expect(GRC_COMPARISON.length).toBeGreaterThanOrEqual(5);
    expect(SECURITY_ARCHITECTURE_CARDS).toHaveLength(6);
    expect(HOME_ARCHITECTURE.honestAssurance).toContain("does not hold a SOC 2 report");

    expect(PRIVACY_TABS).toHaveLength(4);
    expect(HOME_PRIVACY.unverifiedBadge).toBe("Unverified rule");
    for (const tab of PRIVACY_TABS) {
      expect(tab.unverifiedNotice, tab.id).toBe("Deadlines are research grade and not yet confirmed by counsel.");
    }
    const clocks = PRIVACY_TABS.find((t) => t.id === "regulator-clocks");
    expect(clocks).toBeDefined();
    for (const row of clocks!.rows) {
      expect(row.badge, row.label).toBe("Unverified rule");
    }

    expect(HOME_CLOSE.formPanelId).toBe("home-demo-panel");
    expect(HOME_CLOSE.formPrefix).toBe("home-demo");
    expect(HOME_CLOSE.subhead).toContain(REPLY_TIME);
  });
});
