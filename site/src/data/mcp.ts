/**
 * Exact Model Context Protocol (MCP 2025-03-26) catalog matching
 * src/mcp_server/tools.py, src/mcp_server/protocol.py, and
 * src/api/features/mcp_server.py, plus Vestra's outbound MCP connector.
 * All client templates use placeholder tokens (<YOUR_VST_MCP_TOKEN>) and
 * the canonical app.vestra.example endpoint.
 */

export type McpScope = "read_only" | "compliance_ops";

export interface McpScopeInfo {
  id: McpScope;
  label: string;
  description: string;
}

export interface McpTool {
  name: string;
  scope: McpScope;
  readOnlyHint: boolean;
  description: string;
  exampleArgs: string;
}

export interface McpResource {
  uri: string;
  name: string;
  description: string;
  mimeType: string;
}

export interface McpResourceTemplate {
  uriTemplate: string;
  name: string;
  description: string;
  mimeType: string;
}

export interface McpPrompt {
  name: string;
  description: string;
  arguments: readonly { name: string; required: boolean; description: string }[];
}

export interface McpClientSnippet {
  id: "claude-desktop" | "claude-code" | "cursor" | "vscode" | "antigravity" | "http-curl";
  label: string;
  transport: "stdio" | "Streamable HTTP";
  filename: string;
  language: "json" | "bash";
  code: string;
}

export interface McpSampleOutput {
  id: "list_failing_tests" | "list_frameworks_readiness";
  label: string;
  toolName: string;
  scope: McpScope;
  code: string;
}

export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const MCP_SUPPORTED_VERSIONS = ["2025-03-26", "2024-11-05"] as const;
export const MCP_ENDPOINT_URL = "https://app.vestra.example/api/v1/mcp";
export const MCP_TOKEN_PREFIX = "vst_mcp_";
export const MCP_TOKEN_PLACEHOLDER = "<YOUR_VST_MCP_TOKEN>";

export const MCP_SCOPES: readonly McpScopeInfo[] = [
  {
    id: "read_only",
    label: "Read-only",
    description:
      "Read compliance readiness, failing tests, controls, common controls, connector health and setup guides, monitored resources, evidence, policies, audits, and audit package manifests.",
  },
  {
    id: "compliance_ops",
    label: "Compliance Ops",
    description:
      "Includes read-only tools plus testing saved connectors, triggering connector syncs, creating time-boxed test exceptions, and creating remediation tickets.",
  },
] as const;

export const MCP_TOOLS: readonly McpTool[] = [
  {
    name: "list_frameworks_readiness",
    scope: "read_only",
    readOnlyHint: true,
    description: "Return derived compliance readiness across PCI DSS and SOC 2 frameworks using only verified non-demo checks and non-sample evidence.",
    exampleArgs: "{}",
  },
  {
    name: "list_failing_tests",
    scope: "read_only",
    readOnlyHint: true,
    description: "List failing or errored automated compliance checks and internal monitors with truth-boundary provenance flags.",
    exampleArgs: '{ "include_stale": false }',
  },
  {
    name: "get_test_remediation",
    scope: "read_only",
    readOnlyHint: true,
    description: "Get detailed remediation steps, failing entities, active exceptions, and recent evidence snapshots for a single compliance test.",
    exampleArgs: '{ "test_id": "entra_mfa_coverage" }',
  },
  {
    name: "list_controls_status",
    scope: "read_only",
    readOnlyHint: true,
    description: "List controls with derived readiness, implementation status, owner, and proving artifact counts, filtered by framework or readiness.",
    exampleArgs: '{ "readiness": "gap", "limit": 20 }',
  },
  {
    name: "list_connectors_health",
    scope: "read_only",
    readOnlyHint: true,
    description: "Return live connector configuration state, diagnostic test results, and real check pass/fail counts without exposing any secrets.",
    exampleArgs: "{}",
  },
  {
    name: "search_evidence_and_policies",
    scope: "read_only",
    readOnlyHint: true,
    description: "Search organization policies, evidence documents, and answer library entries by keyword while flagging sample data and proof eligibility.",
    exampleArgs: '{ "query": "access control", "limit": 10 }',
  },
  {
    name: "get_audit_readiness_summary",
    scope: "read_only",
    readOnlyHint: true,
    description: "Summarize active audits, open or rejected PBC information requests, framework readiness, and workspace onboarding progress.",
    exampleArgs: "{}",
  },
  {
    name: "list_common_controls",
    scope: "read_only",
    readOnlyHint: true,
    description: "List cross-framework common controls with deduplicated PCI DSS and SOC 2 coverage, proving counts, and derived readiness.",
    exampleArgs: '{ "limit": 20 }',
  },
  {
    name: "get_connector_setup_guide",
    scope: "read_only",
    readOnlyHint: true,
    description: "Return non-secret setup steps, required read-only scopes, config fields, and automated checks for one registered connector or the full connector catalog.",
    exampleArgs: '{ "provider_id": "github" }',
  },
  {
    name: "list_monitored_resources",
    scope: "read_only",
    readOnlyHint: true,
    description: "List real discovered cloud, identity, endpoint, and MCP resources recorded by non-demo compliance check runs.",
    exampleArgs: '{ "limit": 25 }',
  },
  {
    name: "get_audit_package_manifest",
    scope: "read_only",
    readOnlyHint: true,
    description: "Return a non-binary audit package readiness manifest summarizing control matrix readiness, non-sample linked documents, real observations, and active exceptions.",
    exampleArgs: '{ "audit_id": "audit-1" }',
  },
  {
    name: "trigger_connector_sync",
    scope: "compliance_ops",
    readOnlyHint: false,
    description: "Trigger a compliance check sync for a registered connector provider. Requires compliance_ops scope.",
    exampleArgs: '{ "provider": "github", "mode": "live" }',
  },
  {
    name: "create_remediation_ticket",
    scope: "compliance_ops",
    readOnlyHint: false,
    description: "Create a tracked remediation ticket (external Jira issue when configured, or an audited Vestra security task) for a failing test. Requires compliance_ops scope.",
    exampleArgs: '{ "test_id": "entra_mfa_coverage", "due_days": 7 }',
  },
  {
    name: "test_connector_connection",
    scope: "compliance_ops",
    readOnlyHint: false,
    description: "Run a read-only connection probe for a registered connector using only saved server-side encrypted credentials (never accepts raw secrets). Requires compliance_ops scope.",
    exampleArgs: '{ "provider": "github" }',
  },
  {
    name: "create_test_exception",
    scope: "compliance_ops",
    readOnlyHint: false,
    description: "Create a time-boxed audited entity exception (snooze up to 90 days) for a failing compliance test resource. Requires compliance_ops scope.",
    exampleArgs: '{ "test_id": "entra_mfa_coverage", "resource_key": "user:breakglass-1", "reason": "Documented emergency account protected by FIDO key.", "expires_days": 30 }',
  },
] as const;

export const MCP_READ_ONLY_TOOLS = MCP_TOOLS.filter((t) => t.scope === "read_only");
export const MCP_COMPLIANCE_OPS_TOOLS = MCP_TOOLS.filter((t) => t.scope === "compliance_ops");

export const MCP_RESOURCES: readonly McpResource[] = [
  {
    uri: "vestra://readiness",
    name: "Framework Readiness",
    description: "Derived PCI DSS and SOC 2 readiness plus unified test summary counts.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://tests/failing",
    name: "Failing Compliance Tests",
    description: "Current failing and check_failed vendor checks and internal monitors.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://connectors",
    name: "Live Connectors Health",
    description: "Non-secret health and check status for every registered connector.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://audits",
    name: "Audits and Open PBC Requests",
    description: "Active audit periods, open PBC information requests, and onboarding progress.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://common-controls",
    name: "Common Controls Readiness",
    description: "Cross-framework common controls with deduplicated PCI DSS and SOC 2 readiness.",
    mimeType: "application/json",
  },
  {
    uri: "vestra://connectors/catalog",
    name: "Connector Setup Catalog",
    description: "Non-secret setup guides, required read-only scopes, and automated checks for every registered connector.",
    mimeType: "application/json",
  },
] as const;

export const MCP_RESOURCE_TEMPLATES: readonly McpResourceTemplate[] = [
  {
    uriTemplate: "vestra://connectors/{provider_id}",
    name: "Connector Detail and Health",
    description: "Non-secret setup schema, configuration state, and live check health for a single connector.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "vestra://tests/{test_id}",
    name: "Compliance Test Detail",
    description: "Remediation steps, failing entities, active exceptions, and recent snapshots for one compliance test.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "vestra://frameworks/{framework_id}",
    name: "Framework Readiness and Controls",
    description: "Derived readiness summary and control status breakdown for a single framework.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "vestra://common-controls/{code}",
    name: "Common Control Cross-Framework Mapping",
    description: "Hydrated cross-framework common control matched by code or id.",
    mimeType: "application/json",
  },
] as const;

export const MCP_PROMPTS: readonly McpPrompt[] = [
  {
    name: "audit_gap_brief",
    description: "Generate an executive audit gap brief from live framework readiness, failing tests, and open PBC requests while separating real proof from demo or sample records.",
    arguments: [
      {
        name: "framework_id",
        required: false,
        description: "Optional framework id or key (for example 'pci-dss-4' or 'soc2').",
      },
    ],
  },
  {
    name: "remediation_plan",
    description: "Generate a prioritized remediation plan for a specific failing compliance test using live failing entities, control mappings, and recommended remediation steps.",
    arguments: [
      {
        name: "test_id",
        required: true,
        description: "Compliance test id (check module name or monitor id).",
      },
    ],
  },
  {
    name: "connector_onboarding_guide",
    description: "Generate a step-by-step read-only onboarding checklist for a specific Vestra connector using its live configuration state, required scopes, and checks.",
    arguments: [
      {
        name: "provider_id",
        required: true,
        description: "Registered connector provider id (for example 'github', 'aws', or 'mcp').",
      },
    ],
  },
  {
    name: "cross_framework_gap_analysis",
    description: "Analyze cross-framework PCI DSS and SOC 2 common controls to identify highest-leverage shared gaps that satisfy multiple requirements at once.",
    arguments: [
      {
        name: "domain",
        required: false,
        description: "Optional common control domain filter (for example 'Identity & Access').",
      },
    ],
  },
] as const;

export const MCP_CLIENTS: readonly McpClientSnippet[] = [
  {
    id: "claude-desktop",
    label: "Claude Desktop",
    transport: "stdio",
    filename: "claude_desktop_config.json",
    language: "json",
    code: JSON.stringify(
      {
        mcpServers: {
          vestra: {
            command: "python3",
            args: [
              "-m",
              "src.mcp_server.stdio",
              "--org",
              "<ORG_UUID>",
              "--token-env",
              "VESTRA_MCP_TOKEN",
            ],
            env: {
              VESTRA_MCP_TOKEN: MCP_TOKEN_PLACEHOLDER,
            },
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: "claude-code",
    label: "Claude Code",
    transport: "Streamable HTTP",
    filename: "claude-cli",
    language: "bash",
    code: [
      `claude mcp add --transport http vestra '${MCP_ENDPOINT_URL}' \\`,
      `  --header 'Authorization: Bearer ${MCP_TOKEN_PLACEHOLDER}'`,
    ].join("\n"),
  },
  {
    id: "cursor",
    label: "Cursor",
    transport: "Streamable HTTP",
    filename: ".cursor/mcp.json",
    language: "json",
    code: JSON.stringify(
      {
        mcpServers: {
          vestra: {
            url: MCP_ENDPOINT_URL,
            headers: {
              Authorization: `Bearer ${MCP_TOKEN_PLACEHOLDER}`,
            },
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: "vscode",
    label: "VS Code",
    transport: "Streamable HTTP",
    filename: ".vscode/mcp.json",
    language: "json",
    code: JSON.stringify(
      {
        servers: {
          vestra: {
            type: "http",
            url: MCP_ENDPOINT_URL,
            headers: {
              Authorization: `Bearer ${MCP_TOKEN_PLACEHOLDER}`,
            },
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: "antigravity",
    label: "Antigravity",
    transport: "Streamable HTTP",
    filename: "mcp_config.json",
    language: "json",
    code: JSON.stringify(
      {
        mcpServers: {
          vestra: {
            serverUrl: MCP_ENDPOINT_URL,
            headers: {
              Authorization: `Bearer ${MCP_TOKEN_PLACEHOLDER}`,
            },
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: "http-curl",
    label: "HTTP / cURL",
    transport: "Streamable HTTP",
    filename: "curl",
    language: "bash",
    code: [
      `curl -sS -X POST '${MCP_ENDPOINT_URL}' \\`,
      "  -H 'Content-Type: application/json' \\",
      `  -H 'MCP-Protocol-Version: ${MCP_PROTOCOL_VERSION}' \\`,
      `  -H 'Authorization: Bearer ${MCP_TOKEN_PLACEHOLDER}' \\`,
      `  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
    ].join("\n"),
  },
] as const;

export const MCP_OUTBOUND_FEDERATION = {
  eyebrow: "OUTBOUND FEDERATED MCP CONNECTOR",
  title: "Audit external MCP servers with the same read-only proof boundary.",
  body: "Register any external Streamable HTTP MCP server as a Vestra connector (mcp). Vestra verifies HTTPS transport, negotiates MCP 2025-03-26, refuses federation loops via X-Vestra-Federation-Hop, inspects tool annotations before every tools/call, and records normalized evidence entities.",
  checks: ["mcp_server_governance", "mcp_tool_evidence_check"] as const,
} as const;

export const MCP_SAMPLE_OUTPUTS: readonly McpSampleOutput[] = [
  {
    id: "list_failing_tests",
    label: "list_failing_tests",
    toolName: "list_failing_tests",
    scope: "read_only",
    code: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 1,
        result: {
          structuredContent: {
            total: 1,
            returned: 1,
            tests: [
              {
                id: "aws_s3_public_access",
                kind: "vendor_check",
                provider: "aws",
                status: "failing",
                is_demo_only: false,
                sample_based: false,
                counts_as_proof: true,
                controls: ["PCI 7.3.1", "CC6.6"],
                failing_count: 1,
                total_count: 14,
                entities: [
                  {
                    resource_key: "s3://acme-exports-staging",
                    status: "fail",
                    reason: "BlockPublicPolicy=false",
                  },
                ],
                remediation_steps: [
                  "Enable all four S3 Block Public Access flags on s3://acme-exports-staging.",
                  "Re-run trigger_connector_sync for provider 'aws' in live mode.",
                ],
              },
            ],
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: "list_frameworks_readiness",
    label: "list_frameworks_readiness",
    toolName: "list_frameworks_readiness",
    scope: "read_only",
    code: JSON.stringify(
      {
        jsonrpc: "2.0",
        id: 2,
        result: {
          structuredContent: {
            evidence_counts: {
              real_snapshots: 73,
              demo_snapshots: 0,
            },
            truth_note:
              "Readiness counts only real non-demo check runs, current non-sample documents, approved or published non-sample policies, and real-data monitors.",
          },
        },
      },
      null,
      2,
    ),
  },
] as const;

export const MCP_SPEC_CHIPS: readonly string[] = [
  `MCP ${MCP_PROTOCOL_VERSION}`,
  `${MCP_TOOLS.length} tools`,
  `${MCP_RESOURCES.length} resources`,
  `${MCP_RESOURCE_TEMPLATES.length} templates`,
  `${MCP_PROMPTS.length} prompts`,
  "Outbound MCP Federation",
  "OpenAPI 3.1.0",
] as const;
