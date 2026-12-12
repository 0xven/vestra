import { useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties, FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  ArrowLeft,
  BookOpen,
  Cpu,
  Database,
  ExternalLink,
  KeyRound,
  Lock,
  MessageSquareCode,
  Play,
  RefreshCcw,
  Save,
  ShieldCheck,
  Terminal,
  Trash2,
  Wrench,
  Zap,
} from "lucide-react";
import {
  AppApiError,
  appQueryKeys,
  clearConnectorCredentials,
  connectorQueryKeys,
  fetchSession,
  setConnectorCredentials,
} from "../lib/appApi";
import { complianceQueryKeys } from "../lib/complianceApi";
import { PRODUCT_NAME } from "../lib/brand";
import { actorCan } from "../lib/permissions";
import {
  connectorsV2QueryKeys,
  fetchConnectorsCatalog,
  formatConnectorTimestamp,
  LIVE_CONNECTOR_STATE_LABEL,
  LIVE_CONNECTOR_STATE_TONE,
  syncConnectorNow,
  testConnectorConnection,
} from "../lib/connectorsV2Api";
import type {
  ConnectorCatalogItem,
  ConnectorSyncResponse,
  ConnectorTestResponse,
} from "../lib/connectorsV2Api";
import {
  createMcpToken,
  fetchMcpCatalog,
  fetchMcpTokens,
  formatMcpTimestamp,
  MCP_PLAYGROUND_METHODS,
  MCP_SCOPE_LABEL,
  mcpQueryKeys,
  revokeMcpToken,
  runMcpPlayground,
} from "../lib/mcpApi";
import type {
  CreateMcpTokenResponse,
  McpClientKey,
  McpPlaygroundMethod,
  McpPlaygroundResponse,
  McpPromptSpec,
  McpResourceSpec,
  McpScope,
  McpToken,
  McpToolSpec,
} from "../lib/mcpApi";
import {
  Badge,
  Button,
  Card,
  CopyButton,
  DataTable,
  EmptyState,
  KpiTile,
  Modal,
  Page,
  PageHeader,
  Panel,
  SearchField,
  SegmentedControl,
  SkeletonText,
  Status,
  tabButtonId,
  tabPanelId,
  Tabs,
  useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const CODE_BLOCK_STYLE: CSSProperties = {
  margin: 0,
  padding: "var(--space-4)",
  border: "1px solid var(--line)",
  borderRadius: "var(--radius-md)",
  background: "var(--subtle)",
  color: "var(--ink)",
  fontFamily: "var(--font-mono)",
  fontSize: "var(--text-xs)",
  lineHeight: 1.55,
  overflowX: "auto",
  whiteSpace: "pre-wrap",
  overflowWrap: "anywhere",
};

const STACK_STYLE: CSSProperties = { display: "grid", gap: "var(--space-5)" };
const GRID_4_STYLE: CSSProperties = { display: "grid", gap: "var(--space-4)" };
const ROW_BETWEEN_STYLE: CSSProperties = { display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: "var(--space-3)" };
const INLINE_META_STYLE: CSSProperties = { display: "flex", flexWrap: "wrap", alignItems: "center", gap: "var(--space-2)" };
const FIELD_LABEL_STYLE: CSSProperties = { display: "grid", gap: "var(--space-1)", fontSize: "var(--text-sm)", fontWeight: 550, color: "var(--ink)" };
const MUTED_COPY_STYLE: CSSProperties = { margin: 0, color: "var(--muted)", fontSize: "var(--text-sm)" };
const CARD_BODY_COPY_STYLE: CSSProperties = { margin: 0, color: "var(--ink-2)", fontSize: "var(--text-sm)", lineHeight: 1.5 };
const MONO_TITLE_STYLE: CSSProperties = { fontFamily: "var(--font-mono)", fontSize: "var(--text-sm)", fontWeight: 650, color: "var(--ink)", overflowWrap: "anywhere" };

const EXPIRY_OPTIONS = [
  { value: 30, label: "30 days" },
  { value: 90, label: "90 days (recommended)" },
  { value: 180, label: "180 days" },
] as const;

const CLIENT_TAB_ORDER: ReadonlyArray<{ id: McpClientKey; fallbackLabel: string }> = [
  { id: "claude_desktop", fallbackLabel: "Claude Desktop" },
  { id: "claude_code", fallbackLabel: "Claude Code" },
  { id: "cursor", fallbackLabel: "Cursor" },
  { id: "antigravity", fallbackLabel: "Antigravity" },
  { id: "vscode", fallbackLabel: "VS Code" },
  { id: "http", fallbackLabel: "HTTP (curl)" },
];

type CatalogTab = "tools" | "resources" | "prompts";
type ToolScopeFilter = "all" | McpScope;

function OutboundMcpConnectorPanel({
  connector,
  canManage,
}: {
  connector: ConnectorCatalogItem;
  canManage: boolean;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [configDraft, setConfigDraft] = useState<Record<string, string>>(() =>
    Object.fromEntries(
      connector.config_fields.map(field => [field.name, String(connector.config[field.name] ?? "")]),
    ),
  );
  const [secretDraft, setSecretDraft] = useState("");
  const [replacingSecret, setReplacingSecret] = useState(!connector.secret_set);
  const [probeOutcome, setProbeOutcome] = useState<ConnectorTestResponse | null>(null);
  const [syncOutcome, setSyncOutcome] = useState<ConnectorSyncResponse | null>(null);

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: connectorsV2QueryKeys.catalog });
    void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.integrations });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.dashboard });
  };

  const hasUnsavedConfig = connector.config_fields.some(
    field => (configDraft[field.name] ?? "").trim() !== String(connector.config[field.name] ?? "").trim(),
  );
  const hasUnsavedSecret = replacingSecret && secretDraft.trim().length > 0;

  const testMutation = useMutation({
    mutationFn: () => {
      const body: { config?: Record<string, string>; secret?: string } = {};
      if (hasUnsavedConfig || hasUnsavedSecret || !connector.secret_set) {
        if (connector.config_fields.length > 0) {
          body.config = Object.fromEntries(
            Object.entries(configDraft).map(([key, value]) => [key, value.trim()]),
          );
        }
        if (hasUnsavedSecret) body.secret = secretDraft.trim();
      }
      return testConnectorConnection(connector.provider_id, body);
    },
    onSuccess: result => {
      setProbeOutcome(result);
      if (result.tested_saved_credentials) invalidateAll();
      toast.push({
        title: result.test.ok ? "External MCP server verified" : "External MCP probe failed",
        body: result.test.message,
        tone: result.test.ok ? "success" : "error",
      });
    },
    onError: error => toast.push({
      title: "Could not probe external MCP server",
      body: error instanceof AppApiError ? error.message : "The connection probe failed.",
      tone: "error",
    }),
  });

  const saveMutation = useMutation({
    mutationFn: () => setConnectorCredentials(connector.provider_id, {
      config: Object.fromEntries(Object.entries(configDraft).map(([key, value]) => [key, value.trim()])),
      ...(replacingSecret && secretDraft.trim() ? { secret: secretDraft.trim() } : {}),
    }),
    onSuccess: () => {
      setSecretDraft("");
      setReplacingSecret(false);
      invalidateAll();
      toast.push({
        title: "External MCP connector saved",
        body: "Credentials are stored encrypted server-side. Run Test Connection or Sync Now to collect evidence.",
        tone: "success",
      });
    },
    onError: error => toast.push({
      title: "Could not save external MCP connector",
      body: error instanceof AppApiError ? error.message : "The save request was refused.",
      tone: "error",
    }),
  });

  const clearMutation = useMutation({
    mutationFn: () => clearConnectorCredentials(connector.provider_id),
    onSuccess: () => {
      setConfigDraft(Object.fromEntries(connector.config_fields.map(field => [field.name, ""])));
      setSecretDraft("");
      setReplacingSecret(true);
      setProbeOutcome(null);
      setSyncOutcome(null);
      invalidateAll();
      toast.push({ title: "External MCP connector cleared", tone: "success" });
    },
    onError: error => toast.push({
      title: "Could not clear credentials",
      body: error instanceof AppApiError ? error.message : "The clear request failed.",
      tone: "error",
    }),
  });

  const syncMutation = useMutation({
    mutationFn: () => syncConnectorNow(connector.provider_id, "live"),
    onSuccess: result => {
      setSyncOutcome(result);
      invalidateAll();
      toast.push({
        title: "External MCP sync finished",
        body: `${result.counts.pass} pass, ${result.counts.fail} fail, ${result.counts.check_failed} check failed (${result.snapshots_recorded} snapshot${result.snapshots_recorded === 1 ? "" : "s"}).`,
        tone: result.has_errors ? "warning" : "success",
      });
    },
    onError: error => toast.push({
      title: "Could not sync external MCP server",
      body: error instanceof AppApiError ? error.message : "The sync request failed.",
      tone: "error",
    }),
  });

  const probeDetails = probeOutcome
    ? Object.entries(probeOutcome.test.details).filter(([, v]) => v !== null && v !== undefined && v !== "")
    : [];

  return (
    <Panel
      title="Outbound federated MCP connector"
      summary={`${connector.check_counts.passing}/${connector.check_counts.total} checks passing · ${connector.check_modules.join(", ")}`}
      badge={
        <Badge tone={LIVE_CONNECTOR_STATE_TONE[connector.state]}>
          {LIVE_CONNECTOR_STATE_LABEL[connector.state]}
        </Badge>
      }
      defaultOpen
    >
      <div style={GRID_4_STYLE}>
        <p style={CARD_BODY_COPY_STYLE}>
          {connector.summary} Strictly read-only federation: {PRODUCT_NAME} runs <code>tools/list</code> before any <code>tools/call</code> and refuses destructive or non-read-only tools.
        </p>

        <div className="connector-diag-strip">
          <span>
            Last test:{" "}
            <strong>
              {connector.last_tested_at
                ? `${connector.last_test_ok ? "Passed" : "Failed"} (${formatConnectorTimestamp(connector.last_tested_at)})`
                : "Not tested yet"}
            </strong>
          </span>
          <span>
            Last live sync: <strong>{formatConnectorTimestamp(connector.last_sync_at)}</strong>
          </span>
        </div>

        {canManage ? (
          <div
            className="form-grid"
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(230px, 1fr))",
              gap: "var(--space-3)",
              padding: "var(--space-4)",
              border: "1px solid var(--line)",
              borderRadius: "var(--radius-md)",
              background: "var(--subtle)",
            }}
          >
            {connector.config_fields.map(field => {
              const inputId = `outbound-mcp-${field.name}`;
              return (
                <label key={field.name} htmlFor={inputId} style={FIELD_LABEL_STYLE}>
                  <span>{field.label}{field.required ? " *" : ""}</span>
                  <input
                    id={inputId}
                    type="text"
                    value={configDraft[field.name] ?? ""}
                    placeholder={field.placeholder}
                    onChange={event => setConfigDraft(prev => ({ ...prev, [field.name]: event.target.value }))}
                  />
                  <small style={{ color: "var(--muted)", fontWeight: 450, fontSize: "var(--text-xs)" }}>
                    {field.help_text}
                  </small>
                </label>
              );
            })}

            {connector.secret_fields.map(field => {
              const inputId = `outbound-mcp-${field.name}`;
              return (
                <div key={field.name} style={FIELD_LABEL_STYLE}>
                  <label htmlFor={inputId}>{field.label}</label>
                  {!replacingSecret && connector.secret_set ? (
                    <div className="connector-diag-strip" style={{ background: "var(--surface)" }}>
                      <code style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-xs)" }}>
                        {connector.secret_hint ? `••••••${connector.secret_hint}` : "Saved on server"}
                      </code>
                      <Button size="sm" onClick={() => setReplacingSecret(true)}>Replace</Button>
                    </div>
                  ) : (
                    <>
                      <input
                        id={inputId}
                        type="password"
                        autoComplete="off"
                        value={secretDraft}
                        placeholder={connector.secret_set ? "Enter a new token to replace saved value" : field.placeholder}
                        onChange={event => setSecretDraft(event.target.value)}
                      />
                      {connector.secret_set && (
                        <button
                          type="button"
                          className="text-action"
                          style={{ justifySelf: "start", fontSize: "var(--text-xs)", padding: 0 }}
                          onClick={() => { setReplacingSecret(false); setSecretDraft(""); }}
                        >
                          Keep saved token
                        </button>
                      )}
                    </>
                  )}
                  <small style={{ color: "var(--muted)", fontWeight: 450, fontSize: "var(--text-xs)" }}>
                    {field.help_text}
                  </small>
                </div>
              );
            })}

            <div style={{ gridColumn: "1 / -1", display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
              {connector.secret_set && (
                <Button
                  size="sm"
                  variant="ghost"
                  className="ws-danger-ghost"
                  loading={clearMutation.isPending}
                  onClick={() => {
                    if (window.confirm("Clear External MCP Server credentials? Governance and evidence checks will fail until reconfigured.")) {
                      clearMutation.mutate();
                    }
                  }}
                >
                  <Trash2 size={14} aria-hidden="true" /> Clear credentials
                </Button>
              )}
              <Button size="sm" loading={testMutation.isPending} onClick={() => testMutation.mutate()}>
                <Zap size={14} aria-hidden="true" /> Test MCP connection
              </Button>
              <Button size="sm" loading={saveMutation.isPending} onClick={() => saveMutation.mutate()}>
                <Save size={14} aria-hidden="true" /> Save MCP connector
              </Button>
              <Button
                size="sm"
                variant="primary"
                loading={syncMutation.isPending}
                disabled={!connector.configured}
                onClick={() => syncMutation.mutate()}
              >
                <RefreshCcw size={14} aria-hidden="true" /> Sync MCP checks
              </Button>
            </div>
          </div>
        ) : (
          <p style={MUTED_COPY_STYLE}>
            Configuring outbound external MCP server credentials requires <code>connectors:manage</code> permission.
          </p>
        )}

        {probeOutcome && (
          <div className={`connector-diag-strip ${probeOutcome.test.ok ? "is-ok" : "is-error"}`} role="status">
            <div style={{ display: "grid", gap: 4 }}>
              <strong>
                {probeOutcome.test.ok ? "MCP probe passed" : "MCP probe failed"} ({probeOutcome.test.latency_ms} ms)
              </strong>
              <span>{probeOutcome.test.message}</span>
              {probeDetails.length > 0 && (
                <small style={{ fontFamily: "var(--font-mono)" }}>
                  {probeDetails.map(([k, v]) => `${k}=${String(v)}`).join(" · ")}
                </small>
              )}
            </div>
          </div>
        )}

        {syncOutcome && (
          <div className={`connector-diag-strip ${syncOutcome.has_errors ? "is-error" : "is-ok"}`} role="status">
            <span>
              <strong>{syncOutcome.is_demo ? "Demo sample sync" : "Live MCP sync"}</strong>:{" "}
              {syncOutcome.counts.pass} pass, {syncOutcome.counts.fail} fail, {syncOutcome.counts.check_failed} check failed ({syncOutcome.snapshots_recorded} snapshot{syncOutcome.snapshots_recorded === 1 ? "" : "s"}).
            </span>
          </div>
        )}
      </div>
    </Panel>
  );
}

interface PlaygroundResultState {
  response: McpPlaygroundResponse;
  latencyMs: number;
  method: McpPlaygroundMethod;
}

function defaultPromptArgs(prompt: McpPromptSpec | undefined): Record<string, unknown> {
  if (!prompt) return {};
  if (prompt.name === "remediation_plan") return { test_id: "entra_mfa_coverage" };
  return {};
}

function formatTransportLabel(transport: string): string {
  if (transport === "streamable_http") return "Streamable HTTP";
  if (transport === "stdio") return "stdio";
  return transport;
}

function tokenStatusVisual(token: McpToken): {
  state: "connected" | "failing" | "overdue";
  label: string;
} {
  if (token.status === "active") return { state: "connected", label: "Active" };
  if (token.status === "revoked") return { state: "failing", label: "Revoked" };
  return { state: "overdue", label: "Expired" };
}

export function McpIntegrationsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const playgroundRef = useRef<HTMLDivElement>(null);

  const sessionQuery = useQuery({
    queryKey: appQueryKeys.session,
    queryFn: fetchSession,
  });
  const canManage = actorCan(sessionQuery.data, "connectors:manage");

  const catalogQuery = useQuery({
    queryKey: mcpQueryKeys.catalog,
    queryFn: fetchMcpCatalog,
  });
  const tokensQuery = useQuery({
    queryKey: mcpQueryKeys.tokens,
    queryFn: fetchMcpTokens,
    enabled: canManage,
  });
  const connectorsCatalogQuery = useQuery({
    queryKey: connectorsV2QueryKeys.catalog,
    queryFn: fetchConnectorsCatalog,
    retry: false,
  });

  // Client setup state
  const [clientTab, setClientTab] = useState<McpClientKey>("claude_desktop");

  // Token creation and revocation state
  const [tokenName, setTokenName] = useState("");
  const [tokenScope, setTokenScope] = useState<McpScope>("read_only");
  const [tokenExpiryDays, setTokenExpiryDays] = useState<number>(90);
  const [mintedToken, setMintedToken] = useState<CreateMcpTokenResponse | null>(null);
  const [revokeCandidate, setRevokeCandidate] = useState<McpToken | null>(null);

  // Catalog + Playground state
  const [catalogTab, setCatalogTab] = useState<CatalogTab>("tools");
  const [toolSearch, setToolSearch] = useState("");
  const [toolScopeFilter, setToolScopeFilter] = useState<ToolScopeFilter>("all");
  const [playgroundMethod, setPlaygroundMethod] = useState<McpPlaygroundMethod>("tools/call");
  const [selectedToolName, setSelectedToolName] = useState("");
  const [selectedResourceUri, setSelectedResourceUri] = useState("");
  const [selectedPromptName, setSelectedPromptName] = useState("");
  const [playgroundScope, setPlaygroundScope] = useState<McpScope>("read_only");
  const [playgroundArgsText, setPlaygroundArgsText] = useState("{}");
  const [playgroundArgsError, setPlaygroundArgsError] = useState<string | null>(null);
  const [playgroundOutput, setPlaygroundOutput] = useState<PlaygroundResultState | null>(null);

  const catalog = catalogQuery.data;
  const tokens = tokensQuery.data?.tokens ?? [];
  const outboundMcpConnector = useMemo(
    () => connectorsCatalogQuery.data?.connectors.find(item => item.provider_id === "mcp") ?? null,
    [connectorsCatalogQuery.data],
  );
  const resourceTemplates = catalog?.resource_templates ?? [];

  useEffect(() => {
    if (!catalog) return;
    if (catalog.tools.length > 0 && !catalog.tools.some(item => item.name === selectedToolName)) {
      const firstTool = catalog.tools[0]!;
      setSelectedToolName(firstTool.name);
      setPlaygroundArgsText(JSON.stringify(firstTool.example_args ?? {}, null, 2));
    }
    if (catalog.resources.length > 0 && !catalog.resources.some(item => item.uri === selectedResourceUri)) {
      setSelectedResourceUri(catalog.resources[0]!.uri);
    }
    if (catalog.prompts.length > 0 && !catalog.prompts.some(item => item.name === selectedPromptName)) {
      setSelectedPromptName(catalog.prompts[0]!.name);
    }
  }, [catalog, selectedPromptName, selectedResourceUri, selectedToolName]);

  const createTokenMutation = useMutation({
    mutationFn: () =>
      createMcpToken({
        name: tokenName.trim(),
        scope: tokenScope,
        expires_days: tokenExpiryDays,
      }),
    onSuccess: created => {
      setMintedToken(created);
      setTokenName("");
      void queryClient.invalidateQueries({ queryKey: mcpQueryKeys.tokens });
      toast.push({
        title: "MCP token created",
        body: `Copy ${created.token.name} now. It will not be shown again.`,
        tone: "success",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not create MCP token",
        body: error instanceof AppApiError ? error.message : "The server rejected the token request.",
        tone: "error",
      });
    },
  });

  const revokeTokenMutation = useMutation({
    mutationFn: (tokenId: string) => revokeMcpToken(tokenId),
    onSuccess: result => {
      setRevokeCandidate(null);
      if (mintedToken?.token.id === result.token.id) {
        setMintedToken(null);
      }
      void queryClient.invalidateQueries({ queryKey: mcpQueryKeys.tokens });
      toast.push({
        title: "MCP token revoked",
        body: `${result.token.name} can no longer authenticate.`,
        tone: "info",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not revoke MCP token",
        body: error instanceof AppApiError ? error.message : "Revocation failed.",
        tone: "error",
      });
    },
  });

  const playgroundMutation = useMutation({
    mutationFn: async () => {
      let params: Record<string, unknown> | undefined;
      if (playgroundMethod === "tools/call") {
        const parsed = parseJsonObject(playgroundArgsText);
        params = { name: selectedToolName, arguments: parsed };
      } else if (playgroundMethod === "resources/read") {
        params = { uri: selectedResourceUri };
      } else if (playgroundMethod === "prompts/get") {
        const parsed = parseJsonObject(playgroundArgsText);
        params = { name: selectedPromptName, arguments: parsed };
      }
      const started = performance.now();
      const response = await runMcpPlayground({
        method: playgroundMethod,
        ...(params ? { params } : {}),
        scope: playgroundScope,
        id: `playground-${Date.now()}`,
      });
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      return { response, latencyMs, method: playgroundMethod };
    },
    onSuccess: outcome => {
      setPlaygroundArgsError(null);
      setPlaygroundOutput(outcome);
      if (outcome.response.error) {
        toast.push({
          title: `JSON-RPC error ${outcome.response.error.code}`,
          body: outcome.response.error.message,
          tone: "warning",
        });
      }
    },
    onError: error => {
      toast.push({
        title: "MCP playground call failed",
        body: error instanceof AppApiError ? error.message : "Unable to reach the MCP playground.",
        tone: "error",
      });
    },
  });

  function parseJsonObject(raw: string): Record<string, unknown> {
    const trimmed = raw.trim();
    if (!trimmed) return {};
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("Arguments must be a JSON object (for example {}).");
    }
    return parsed as Record<string, unknown>;
  }

  function handleCreateToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!tokenName.trim()) return;
    createTokenMutation.mutate();
  }

  function handleRunPlayground(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (playgroundMethod === "tools/call" || playgroundMethod === "prompts/get") {
      try {
        parseJsonObject(playgroundArgsText);
        setPlaygroundArgsError(null);
      } catch (err) {
        setPlaygroundArgsError(err instanceof Error ? err.message : "Invalid JSON object.");
        return;
      }
    } else {
      setPlaygroundArgsError(null);
    }
    playgroundMutation.mutate();
  }

  function selectToolForPlayground(tool: McpToolSpec) {
    setPlaygroundMethod("tools/call");
    setSelectedToolName(tool.name);
    setPlaygroundScope(tool.required_scope);
    setPlaygroundArgsText(JSON.stringify(tool.example_args ?? {}, null, 2));
    setPlaygroundArgsError(null);
    playgroundRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function selectResourceForPlayground(resource: McpResourceSpec) {
    setPlaygroundMethod("resources/read");
    setSelectedResourceUri(resource.uri);
    setPlaygroundArgsError(null);
    playgroundRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function selectPromptForPlayground(prompt: McpPromptSpec) {
    setPlaygroundMethod("prompts/get");
    setSelectedPromptName(prompt.name);
    setPlaygroundArgsText(JSON.stringify(defaultPromptArgs(prompt), null, 2));
    setPlaygroundArgsError(null);
    playgroundRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  const activeTokenCount = useMemo(
    () => tokens.filter(token => token.status === "active").length,
    [tokens],
  );
  const inactiveTokenCount = tokens.length - activeTokenCount;

  const toolCounts = useMemo(() => {
    const tools = catalog?.tools ?? [];
    const ops = tools.filter(tool => tool.required_scope === "compliance_ops").length;
    return { total: tools.length, readOnly: tools.length - ops, ops };
  }, [catalog]);

  const filteredTools = useMemo(() => {
    const tools = catalog?.tools ?? [];
    const needle = toolSearch.trim().toLowerCase();
    return tools.filter(tool => {
      if (toolScopeFilter !== "all" && tool.required_scope !== toolScopeFilter) return false;
      if (!needle) return true;
      const haystack = `${tool.name} ${tool.description} ${tool.annotations?.title ?? ""}`.toLowerCase();
      return haystack.includes(needle);
    });
  }, [catalog, toolScopeFilter, toolSearch]);

  const clientTabs = useMemo<Array<{ id: McpClientKey; label: string }>>(() => {
    if (!catalog) return [];
    const items: Array<{ id: McpClientKey; label: string }> = [];
    for (const candidate of CLIENT_TAB_ORDER) {
      const cfg = catalog.client_configs[candidate.id];
      if (!cfg) continue;
      items.push({
        id: candidate.id,
        label: candidate.id === "http" ? "HTTP (curl)" : (cfg.label || candidate.fallbackLabel),
      });
    }
    return items;
  }, [catalog]);

  const resolvedClientTab: McpClientKey = clientTabs.some(item => item.id === clientTab)
    ? clientTab
    : (clientTabs[0]?.id ?? "claude_desktop");

  const activeClientSnippet = useMemo(() => {
    if (!catalog) return null;
    if (resolvedClientTab === "http") {
      const cfg = catalog.client_configs.http;
      return {
        label: cfg.label,
        transport: cfg.transport,
        code: cfg.curl,
        hint: "Replace <YOUR_VST_MCP_TOKEN> with a scoped token created below. Requests authenticate strictly with Bearer tokens.",
      };
    }
    const cfg = catalog.client_configs[resolvedClientTab];
    if (!cfg) return null;
    return {
      label: cfg.label,
      transport: cfg.transport,
      code: JSON.stringify(cfg.config, null, 2),
      hint:
        cfg.transport === "stdio"
          ? `Add this block to your ${cfg.label} MCP configuration and export a scoped ${PRODUCT_NAME} token in VESTRA_MCP_TOKEN.`
          : `Paste this JSON into your ${cfg.label} MCP settings and replace <YOUR_VST_MCP_TOKEN> with a scoped ${PRODUCT_NAME} token.`,
    };
  }, [catalog, resolvedClientTab]);

  const tokenColumns = useMemo<Array<DataColumn<McpToken>>>(
    () => [
      {
        id: "name",
        header: "Name",
        sortValue: row => row.name,
        cell: row => (
          <div>
            <strong>{row.name}</strong>
            <div>
              <small>Created by {row.created_by_name}</small>
            </div>
          </div>
        ),
      },
      {
        id: "prefix",
        header: "Prefix",
        nowrap: true,
        cell: row => <code>{row.token_prefix}...</code>,
      },
      {
        id: "scope",
        header: "Scope",
        nowrap: true,
        sortValue: row => row.scope,
        cell: row => (
          <Badge tone={row.scope === "compliance_ops" ? "amber" : "blue"}>
            {MCP_SCOPE_LABEL[row.scope]}
          </Badge>
        ),
      },
      {
        id: "last_used",
        header: "Last used",
        nowrap: true,
        hideBelow: "md",
        sortValue: row => row.last_used_at ?? "",
        cell: row => formatMcpTimestamp(row.last_used_at),
      },
      {
        id: "expires",
        header: "Expires",
        nowrap: true,
        hideBelow: "sm",
        sortValue: row => row.expires_at,
        cell: row => formatMcpTimestamp(row.expires_at),
      },
      {
        id: "status",
        header: "Status",
        nowrap: true,
        sortValue: row => row.status,
        cell: row => {
          const visual = tokenStatusVisual(row);
          return <Status state={visual.state}>{visual.label}</Status>;
        },
      },
      {
        id: "actions",
        header: "Actions",
        align: "end",
        nowrap: true,
        cell: row => (
          <Button
            size="sm"
            variant="danger"
            disabled={row.status !== "active"}
            onClick={() => setRevokeCandidate(row)}
          >
            Revoke
          </Button>
        ),
      },
    ],
    [],
  );

  const selectedScopeMeta = catalog?.scopes.find(scope => scope.id === tokenScope);
  const formattedPlaygroundJson = playgroundOutput
    ? JSON.stringify(playgroundOutput.response, null, 2)
    : "";
  const playgroundToolIsError = Boolean(
    playgroundOutput?.response.result &&
      typeof playgroundOutput.response.result === "object" &&
      (playgroundOutput.response.result as { isError?: unknown }).isError === true,
  );

  return (
    <Page className="mcp-integrations-page">
      <PageHeader
        eyebrow="Integrations"
        title="MCP Integrations"
        description={`Connect AI coding agents and security assistants to live ${PRODUCT_NAME} compliance readiness, failing checks, controls, and audited remediation workflows over Model Context Protocol.`}
        actions={
          <>
            <Link className="button button--ghost button--sm" to="/integrations">
              <ArrowLeft size={15} aria-hidden="true" />
              Integrations
            </Link>
            <a
              className="button button--default button--sm"
              href="/api/v1/openapi.json"
              target="_blank"
              rel="noreferrer"
            >
              <BookOpen size={15} aria-hidden="true" />
              OpenAPI 3.1
              <ExternalLink size={13} aria-hidden="true" />
            </a>
          </>
        }
      />

      {catalogQuery.isPending ? (
        <Card style={{ padding: "var(--space-5)" }}>
          <SkeletonText lines={5} />
        </Card>
      ) : catalogQuery.isError || !catalog ? (
        <Card style={{ padding: "var(--space-5)" }} role="alert">
          <EmptyState
            icon={<Cpu size={24} />}
            title="Could not load MCP catalog"
            copy={
              catalogQuery.error instanceof AppApiError
                ? catalogQuery.error.message
                : `The ${PRODUCT_NAME} MCP catalog endpoint did not respond.`
            }
            action={
              <Button variant="primary" onClick={() => void catalogQuery.refetch()}>
                Try again
              </Button>
            }
          />
        </Card>
      ) : (
        <div style={STACK_STYLE}>
          {/* Protocol Banner */}
          <Card style={{ padding: "var(--space-5)", display: "grid", gap: "var(--space-4)" }}>
            <div style={ROW_BETWEEN_STYLE}>
              <div style={INLINE_META_STYLE}>
                <Badge tone="blue">MCP {catalog.protocol_version}</Badge>
                <Badge tone="neutral">
                  {catalog.server_info.name} v{catalog.server_info.version}
                </Badge>
                <Badge tone="green">Streamable HTTP + stdio</Badge>
              </div>
              <a
                className="inline-link"
                href="/api/v1/openapi.json"
                target="_blank"
                rel="noreferrer"
                style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: "var(--text-sm)" }}
              >
                OpenAPI 3.1 schema (/api/v1/openapi.json)
                <ExternalLink size={14} aria-hidden="true" />
              </a>
            </div>

            <div className="connector-diag-strip">
              <div style={INLINE_META_STYLE}>
                <Badge tone="neutral">POST</Badge>
                <code style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-xs)", overflowWrap: "anywhere" }}>
                  {catalog.endpoint_url}
                </code>
              </div>
              <CopyButton value={catalog.endpoint_url} label="Copy endpoint" />
            </div>

            <p style={MUTED_COPY_STYLE}>
              Every MCP call is org-scoped, audited, and truth-bounded: demo check runs and sample records are always flagged and never count as verified audit evidence.
            </p>
          </Card>

          {/* Summary KPI strip (single dark feature tile per KLR-078) */}
          <div className="kpi-grid">
            <KpiTile
              feature
              label="MCP tools"
              value={toolCounts.total}
              hint={`${toolCounts.readOnly} read-only, ${toolCounts.ops} compliance ops`}
              icon={<Wrench size={15} aria-hidden="true" />}
            />
            <KpiTile
              label="Resources"
              value={catalog.resources.length + resourceTemplates.length}
              hint={
                resourceTemplates.length > 0
                  ? `${catalog.resources.length} static, ${resourceTemplates.length} URI templates`
                  : "Live vestra:// JSON snapshots"
              }
              icon={<Database size={15} aria-hidden="true" />}
            />
            <KpiTile
              label="Prompts"
              value={catalog.prompts.length}
              hint="Audit gap and remediation briefs"
              icon={<MessageSquareCode size={15} aria-hidden="true" />}
            />
            <KpiTile
              label="Active tokens"
              value={canManage ? activeTokenCount : "Restricted"}
              hint={
                canManage
                  ? `${inactiveTokenCount} revoked or expired`
                  : "Requires connectors:manage"
              }
              icon={<KeyRound size={15} aria-hidden="true" />}
            />
          </div>

          {/* Section 1: Connect Your AI Client */}
          <Panel
            title="Connect your AI client"
            summary={`${clientTabs.length} ready-to-paste client config${clientTabs.length === 1 ? "" : "s"}`}
            badge={<Badge tone="neutral">Bearer vst_mcp_</Badge>}
            defaultOpen
          >
            <div style={GRID_4_STYLE}>
              <Tabs
                idPrefix="mcp-client"
                items={clientTabs}
                active={resolvedClientTab}
                onChange={id => setClientTab(id as McpClientKey)}
              />
              {activeClientSnippet && (
                <div
                  role="tabpanel"
                  id={tabPanelId("mcp-client", resolvedClientTab)}
                  aria-labelledby={tabButtonId("mcp-client", resolvedClientTab)}
                  style={{ display: "grid", gap: "var(--space-3)" }}
                >
                  <div style={ROW_BETWEEN_STYLE}>
                    <div style={INLINE_META_STYLE}>
                      <strong style={{ fontSize: "var(--text-sm)" }}>{activeClientSnippet.label}</strong>
                      <Badge tone="blue">{formatTransportLabel(activeClientSnippet.transport)}</Badge>
                    </div>
                    <CopyButton value={activeClientSnippet.code} label="Copy config" />
                  </div>
                  <p style={MUTED_COPY_STYLE}>{activeClientSnippet.hint}</p>
                  <pre style={CODE_BLOCK_STYLE}>
                    <code>{activeClientSnippet.code}</code>
                  </pre>
                </div>
              )}
            </div>
          </Panel>

          {/* Section 2: Scoped MCP Access Tokens */}
          <Panel
            title="Scoped MCP access tokens"
            summary={
              canManage
                ? `${activeTokenCount} active of ${tokens.length} total`
                : "Managed by admins with connectors:manage"
            }
            badge={
              canManage ? (
                <Badge tone="green">connectors:manage</Badge>
              ) : (
                <Badge tone="neutral">Read-only view</Badge>
              )
            }
            defaultOpen
          >
            {!canManage ? (
              <EmptyState
                icon={<Lock size={24} />}
                title="Token management requires connectors:manage"
                copy="Ask a workspace administrator with connector management permission to mint or revoke scoped MCP Bearer tokens."
              />
            ) : (
              <div style={GRID_4_STYLE}>
                {/* Create Token Form */}
                <form
                  onSubmit={handleCreateToken}
                  className="form-grid"
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
                    alignItems: "end",
                    padding: "var(--space-4)",
                    border: "1px solid var(--line)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--subtle)",
                  }}
                >
                  <label style={FIELD_LABEL_STYLE}>
                    <span>Token name</span>
                    <input
                      type="text"
                      required
                      maxLength={120}
                      value={tokenName}
                      onChange={event => setTokenName(event.target.value)}
                      placeholder="Cursor compliance assistant"
                    />
                  </label>

                  <label style={FIELD_LABEL_STYLE}>
                    <span>Scope</span>
                    <select
                      value={tokenScope}
                      onChange={event => setTokenScope(event.target.value as McpScope)}
                    >
                      {catalog.scopes.map(scope => (
                        <option key={scope.id} value={scope.id}>
                          {scope.label}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label style={FIELD_LABEL_STYLE}>
                    <span>Expiry</span>
                    <select
                      value={tokenExpiryDays}
                      onChange={event => setTokenExpiryDays(Number(event.target.value))}
                    >
                      {EXPIRY_OPTIONS.map(option => (
                        <option key={option.value} value={option.value}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                  </label>

                  <div style={{ display: "flex", justifyContent: "flex-end" }}>
                    <Button
                      type="submit"
                      variant="primary"
                      loading={createTokenMutation.isPending}
                      disabled={!tokenName.trim()}
                    >
                      <KeyRound size={15} aria-hidden="true" />
                      Create token
                    </Button>
                  </div>

                  {selectedScopeMeta && (
                    <p
                      className="span-2"
                      style={{
                        gridColumn: "1 / -1",
                        margin: 0,
                        color: "var(--muted)",
                        fontSize: "var(--text-xs)",
                      }}
                    >
                      <strong>{selectedScopeMeta.label}:</strong> {selectedScopeMeta.description}
                    </p>
                  )}
                </form>

                {/* One-time raw token banner */}
                {mintedToken && (
                  <div
                    role="status"
                    aria-live="polite"
                    style={{
                      display: "grid",
                      gap: "var(--space-3)",
                      padding: "var(--space-4)",
                      border: "1px solid var(--green)",
                      borderRadius: "var(--radius-md)",
                      background: "var(--green-soft)",
                      color: "var(--green-ink)",
                    }}
                  >
                    <div style={ROW_BETWEEN_STYLE}>
                      <div style={INLINE_META_STYLE}>
                        <ShieldCheck size={17} aria-hidden="true" />
                        <strong>One-time MCP token: {mintedToken.token.name}</strong>
                        <Badge tone={mintedToken.token.scope === "compliance_ops" ? "amber" : "blue"}>
                          {MCP_SCOPE_LABEL[mintedToken.token.scope]}
                        </Badge>
                      </div>
                      <Button size="sm" variant="ghost" onClick={() => setMintedToken(null)}>
                        Dismiss
                      </Button>
                    </div>
                    <p style={{ margin: 0, fontSize: "var(--text-sm)" }}>
                      Copy and store this Bearer token now. For security, {PRODUCT_NAME} stores only a SHA-256 digest and shows the raw value only once.
                    </p>
                    <div className="trust-share-link-box" style={{ background: "var(--surface)" }}>
                      <code data-testid="mcp-raw-token">{mintedToken.raw_token}</code>
                      <CopyButton value={mintedToken.raw_token} label="Copy token" />
                    </div>
                  </div>
                )}

                {/* Token list table */}
                {tokensQuery.isPending ? (
                  <SkeletonText lines={3} />
                ) : tokensQuery.isError ? (
                  <div className="connector-diag-strip is-error" role="alert">
                    <span>
                      {tokensQuery.error instanceof AppApiError
                        ? tokensQuery.error.message
                        : "Could not load MCP tokens."}
                    </span>
                    <Button size="sm" onClick={() => void tokensQuery.refetch()}>
                      Retry
                    </Button>
                  </div>
                ) : (
                  <DataTable
                    columns={tokenColumns}
                    rows={tokens}
                    rowKey={row => row.id}
                    caption={`Scoped ${PRODUCT_NAME} MCP access tokens`}
                    empty={
                      <EmptyState
                        icon={<KeyRound size={24} />}
                        title="No MCP access tokens yet"
                        copy="Create a scoped token above to authenticate Claude Desktop, Cursor, Antigravity, or custom HTTP clients."
                      />
                    }
                  />
                )}
              </div>
            )}
          </Panel>

          {/* Section 2b: Outbound Federated External MCP Server Connector */}
          {outboundMcpConnector && (
            <OutboundMcpConnectorPanel
              key={outboundMcpConnector.provider_id}
              connector={outboundMcpConnector}
              canManage={canManage}
            />
          )}

          {/* Section 3: Tool & Resource Catalog + Live Interactive Playground */}
          <Panel
            title="Tool & resource catalog and live playground"
            summary={`${catalog.tools.length} tools, ${catalog.resources.length} resources${resourceTemplates.length > 0 ? `, ${resourceTemplates.length} templates` : ""}, ${catalog.prompts.length} prompts`}
            defaultOpen
          >
            <div style={STACK_STYLE}>
              {/* Catalog browser */}
              <div style={GRID_4_STYLE}>
                <Tabs
                  idPrefix="mcp-catalog"
                  items={[
                    { id: "tools", label: "Tools", count: catalog.tools.length },
                    { id: "resources", label: "Resources", count: catalog.resources.length + resourceTemplates.length },
                    { id: "prompts", label: "Prompts", count: catalog.prompts.length },
                  ]}
                  active={catalogTab}
                  onChange={id => setCatalogTab(id as CatalogTab)}
                />

                {catalogTab === "tools" && (
                  <div
                    role="tabpanel"
                    id={tabPanelId("mcp-catalog", "tools")}
                    aria-labelledby={tabButtonId("mcp-catalog", "tools")}
                    style={GRID_4_STYLE}
                  >
                    <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
                      <SearchField
                        value={toolSearch}
                        onChange={setToolSearch}
                        placeholder="Search MCP tools"
                      />
                      <SegmentedControl<ToolScopeFilter>
                        label="Filter MCP tools by scope"
                        value={toolScopeFilter}
                        onChange={setToolScopeFilter}
                        options={[
                          { id: "all", label: "All", count: toolCounts.total },
                          { id: "read_only", label: "Read-only", count: toolCounts.readOnly },
                          { id: "compliance_ops", label: "Compliance Ops", count: toolCounts.ops },
                        ]}
                      />
                    </div>
                    {filteredTools.length === 0 ? (
                      <EmptyState
                        icon={<Wrench size={22} />}
                        title="No MCP tools match"
                        copy="Clear the search or scope filter to see every tool exposed by the server."
                        action={
                          <Button size="sm" onClick={() => { setToolSearch(""); setToolScopeFilter("all"); }}>
                            Reset tool filters
                          </Button>
                        }
                      />
                    ) : (
                      <div className="connector-live-grid" style={{ marginBottom: 0 }}>
                        {filteredTools.map(tool => (
                          <div key={tool.name} className="connector-live-card">
                            <header>
                              <code style={MONO_TITLE_STYLE}>{tool.name}</code>
                              <div style={INLINE_META_STYLE}>
                                <Badge tone={tool.required_scope === "compliance_ops" ? "amber" : "blue"}>
                                  {tool.required_scope}
                                </Badge>
                                {tool.annotations?.readOnlyHint === true && (
                                  <Badge tone="green">readOnlyHint</Badge>
                                )}
                                {tool.annotations?.destructiveHint === true && (
                                  <Badge tone="red">destructiveHint</Badge>
                                )}
                                {tool.annotations?.idempotentHint === true && (
                                  <Badge tone="neutral">idempotent</Badge>
                                )}
                              </div>
                            </header>
                            <p style={CARD_BODY_COPY_STYLE}>{tool.description}</p>
                            {canManage && (
                              <footer>
                                <Button
                                  size="sm"
                                  variant="default"
                                  onClick={() => selectToolForPlayground(tool)}
                                >
                                  <Play size={13} aria-hidden="true" />
                                  Try in playground
                                </Button>
                              </footer>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {catalogTab === "resources" && (
                  <div
                    role="tabpanel"
                    id={tabPanelId("mcp-catalog", "resources")}
                    aria-labelledby={tabButtonId("mcp-catalog", "resources")}
                    style={GRID_4_STYLE}
                  >
                    <div className="connector-live-grid" style={{ marginBottom: 0 }}>
                      {catalog.resources.map(resource => (
                        <div key={resource.uri} className="connector-live-card">
                          <header>
                            <div style={{ display: "grid", gap: "var(--space-1)", minWidth: 0 }}>
                              <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink)" }}>
                                {resource.name}
                              </strong>
                              <code style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-xs)", color: "var(--accent-dark)", overflowWrap: "anywhere" }}>
                                {resource.uri}
                              </code>
                            </div>
                            <Badge tone="neutral">{resource.mimeType}</Badge>
                          </header>
                          <p style={CARD_BODY_COPY_STYLE}>{resource.description}</p>
                          {canManage && (
                            <footer>
                              <Button
                                size="sm"
                                variant="default"
                                onClick={() => selectResourceForPlayground(resource)}
                              >
                                <Play size={13} aria-hidden="true" />
                                Read in playground
                              </Button>
                            </footer>
                          )}
                        </div>
                      ))}
                    </div>

                    {resourceTemplates.length > 0 && (
                      <div style={{ display: "grid", gap: "var(--space-3)" }}>
                        <div style={INLINE_META_STYLE}>
                          <h3 style={{ margin: 0, fontSize: "var(--text-sm)" }}>Parameterized resource templates</h3>
                          <Badge tone="purple">{resourceTemplates.length} templates</Badge>
                        </div>
                        <div className="connector-live-grid" style={{ marginBottom: 0 }}>
                          {resourceTemplates.map(template => (
                            <div key={template.uriTemplate} className="connector-live-card">
                              <header>
                                <div style={{ display: "grid", gap: "var(--space-1)", minWidth: 0 }}>
                                  <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink)" }}>
                                    {template.name}
                                  </strong>
                                  <code style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-xs)", color: "var(--accent-dark)", overflowWrap: "anywhere" }}>
                                    {template.uriTemplate}
                                  </code>
                                </div>
                                {template.mimeType && <Badge tone="neutral">{template.mimeType}</Badge>}
                              </header>
                              <p style={CARD_BODY_COPY_STYLE}>{template.description}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {catalogTab === "prompts" && (
                  <div
                    role="tabpanel"
                    id={tabPanelId("mcp-catalog", "prompts")}
                    aria-labelledby={tabButtonId("mcp-catalog", "prompts")}
                    className="connector-live-grid"
                    style={{ marginBottom: 0 }}
                  >
                    {catalog.prompts.map(prompt => (
                      <div key={prompt.name} className="connector-live-card">
                        <header>
                          <code style={MONO_TITLE_STYLE}>{prompt.name}</code>
                          <Badge tone="purple">prompt</Badge>
                        </header>
                        <p style={CARD_BODY_COPY_STYLE}>{prompt.description}</p>
                        {prompt.arguments.length > 0 && (
                          <ul className="connector-scope-list">
                            {prompt.arguments.map(arg => (
                              <li key={arg.name}>
                                {arg.name} ({arg.required ? "required" : "optional"})
                              </li>
                            ))}
                          </ul>
                        )}
                        {canManage && (
                          <footer>
                            <Button
                              size="sm"
                              variant="default"
                              onClick={() => selectPromptForPlayground(prompt)}
                            >
                              <Play size={13} aria-hidden="true" />
                              Try in playground
                            </Button>
                          </footer>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Interactive MCP Playground */}
              <div
                ref={playgroundRef}
                style={{
                  display: "grid",
                  gap: "var(--space-4)",
                  padding: "var(--space-5)",
                  border: "1px solid var(--line)",
                  borderRadius: "var(--radius-lg)",
                  background: "var(--subtle)",
                }}
              >
                <div style={ROW_BETWEEN_STYLE}>
                  <div style={INLINE_META_STYLE}>
                    <Terminal size={17} aria-hidden="true" />
                    <h3 style={{ margin: 0, fontSize: "var(--text-md)" }}>Live MCP playground</h3>
                    <Badge tone="blue">JSON-RPC 2.0</Badge>
                  </div>
                  <span style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                    Executes against your live organization state with full audit logging
                  </span>
                </div>

                {!canManage ? (
                  <p style={{ margin: 0, color: "var(--muted)", fontSize: "var(--text-sm)" }}>
                    The live MCP playground requires <code>connectors:manage</code> permission.
                  </p>
                ) : (
                  <>
                    <form
                      onSubmit={handleRunPlayground}
                      className="form-grid"
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))",
                        gap: "var(--space-3)",
                      }}
                    >
                      <label style={FIELD_LABEL_STYLE}>
                        <span>Method</span>
                        <select
                          value={playgroundMethod}
                          onChange={event => {
                            const nextMethod = event.target.value as McpPlaygroundMethod;
                            setPlaygroundMethod(nextMethod);
                            setPlaygroundArgsError(null);
                            if (nextMethod === "tools/call") {
                              const tool = catalog.tools.find(item => item.name === selectedToolName);
                              setPlaygroundArgsText(JSON.stringify(tool?.example_args ?? {}, null, 2));
                            } else if (nextMethod === "prompts/get") {
                              const prompt = catalog.prompts.find(item => item.name === selectedPromptName);
                              setPlaygroundArgsText(JSON.stringify(defaultPromptArgs(prompt), null, 2));
                            }
                          }}
                        >
                          {MCP_PLAYGROUND_METHODS.map(method => (
                            <option key={method} value={method}>
                              {method}
                            </option>
                          ))}
                        </select>
                      </label>

                      {playgroundMethod === "tools/call" && (
                        <label style={FIELD_LABEL_STYLE}>
                          <span>Tool</span>
                          <select
                            value={selectedToolName}
                            onChange={event => {
                              const nextName = event.target.value;
                              setSelectedToolName(nextName);
                              const tool = catalog.tools.find(item => item.name === nextName);
                              if (tool) {
                                setPlaygroundScope(tool.required_scope);
                                setPlaygroundArgsText(JSON.stringify(tool.example_args ?? {}, null, 2));
                                setPlaygroundArgsError(null);
                              }
                            }}
                          >
                            {catalog.tools.map(tool => (
                              <option key={tool.name} value={tool.name}>
                                {tool.name} ({tool.required_scope})
                              </option>
                            ))}
                          </select>
                        </label>
                      )}

                      {playgroundMethod === "resources/read" && (
                        <label style={FIELD_LABEL_STYLE}>
                          <span>Resource URI</span>
                          <select
                            value={selectedResourceUri}
                            onChange={event => setSelectedResourceUri(event.target.value)}
                          >
                            {catalog.resources.map(resource => (
                              <option key={resource.uri} value={resource.uri}>
                                {resource.uri}
                              </option>
                            ))}
                          </select>
                        </label>
                      )}

                      {playgroundMethod === "prompts/get" && (
                        <label style={FIELD_LABEL_STYLE}>
                          <span>Prompt</span>
                          <select
                            value={selectedPromptName}
                            onChange={event => {
                              const nextPrompt = event.target.value;
                              setSelectedPromptName(nextPrompt);
                              const prompt = catalog.prompts.find(item => item.name === nextPrompt);
                              setPlaygroundArgsText(JSON.stringify(defaultPromptArgs(prompt), null, 2));
                              setPlaygroundArgsError(null);
                            }}
                          >
                            {catalog.prompts.map(prompt => (
                              <option key={prompt.name} value={prompt.name}>
                                {prompt.name}
                              </option>
                            ))}
                          </select>
                        </label>
                      )}

                      <label style={FIELD_LABEL_STYLE}>
                        <span>Simulated token scope</span>
                        <select
                          value={playgroundScope}
                          onChange={event => setPlaygroundScope(event.target.value as McpScope)}
                        >
                          {catalog.scopes.map(scope => (
                            <option key={scope.id} value={scope.id}>
                              {scope.label}
                            </option>
                          ))}
                        </select>
                      </label>

                      {(playgroundMethod === "tools/call" || playgroundMethod === "prompts/get") && (
                        <label style={{ ...FIELD_LABEL_STYLE, gridColumn: "1 / -1" }}>
                          <span>Arguments (JSON object)</span>
                          <textarea
                            rows={4}
                            value={playgroundArgsText}
                            onChange={event => {
                              setPlaygroundArgsText(event.target.value);
                              if (playgroundArgsError) setPlaygroundArgsError(null);
                            }}
                            aria-invalid={playgroundArgsError ? true : undefined}
                            style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-xs)" }}
                          />
                          {playgroundArgsError && (
                            <small style={{ color: "var(--red-ink)" }}>{playgroundArgsError}</small>
                          )}
                        </label>
                      )}

                      <div style={{ gridColumn: "1 / -1", display: "flex", alignItems: "center", gap: "var(--space-3)", flexWrap: "wrap" }}>
                        <Button
                          type="submit"
                          variant="primary"
                          loading={playgroundMutation.isPending}
                        >
                          <Play size={15} aria-hidden="true" />
                          Run MCP call
                        </Button>
                        <small style={{ color: "var(--muted)" }}>
                          Compliance Ops tools require both Compliance Ops scope and evidence:write permission.
                        </small>
                      </div>
                    </form>

                    {playgroundOutput && (
                      <div style={{ display: "grid", gap: "var(--space-2)" }}>
                        <div style={ROW_BETWEEN_STYLE}>
                          <div style={INLINE_META_STYLE}>
                            <strong style={{ fontSize: "var(--text-sm)" }}>Response</strong>
                            {playgroundOutput.response.error ? (
                              <Badge tone="red">
                                JSON-RPC error {playgroundOutput.response.error.code}
                              </Badge>
                            ) : playgroundToolIsError ? (
                              <Badge tone="amber">Tool returned error</Badge>
                            ) : (
                              <Badge tone="green">200 OK</Badge>
                            )}
                            <Badge tone="neutral">{playgroundOutput.method}</Badge>
                            <Badge tone="neutral">{playgroundOutput.latencyMs} ms</Badge>
                          </div>
                          <CopyButton value={formattedPlaygroundJson} label="Copy response" />
                        </div>
                        <pre
                          style={{
                            ...CODE_BLOCK_STYLE,
                            background: "var(--surface)",
                            maxHeight: 420,
                            overflowY: "auto",
                          }}
                        >
                          <code>{formattedPlaygroundJson}</code>
                        </pre>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* Revoke confirmation modal */}
      <Modal
        open={revokeCandidate !== null}
        onClose={() => setRevokeCandidate(null)}
        title="Revoke MCP access token"
        description={
          revokeCandidate
            ? `Revoking "${revokeCandidate.name}" (${revokeCandidate.token_prefix}...) immediately blocks any AI client using this token.`
            : undefined
        }
        footer={
          <>
            <Button variant="ghost" onClick={() => setRevokeCandidate(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={revokeTokenMutation.isPending}
              onClick={() => {
                if (revokeCandidate) revokeTokenMutation.mutate(revokeCandidate.id);
              }}
            >
              Revoke token
            </Button>
          </>
        }
      >
        <p style={{ margin: 0, color: "var(--ink-2)", fontSize: "var(--text-sm)" }}>
          This action is permanent and recorded in the workspace audit log. Clients will need a newly created token to reconnect.
        </p>
      </Modal>
    </Page>
  );
}
