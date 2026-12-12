import { actorCan } from "../lib/permissions";
import { useEffect, useMemo, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router";
import {
  Activity, ArrowLeft, BellRing, Blocks, Bookmark, Briefcase, CheckCircle2, ChevronRight, CircleAlert,
  Clock, Cloud, Code2, Cpu, Database, ExternalLink, Info, KeyRound, LayoutGrid, Link2, ListChecks,
  LockKeyhole, MessagesSquare, MonitorSmartphone, PlugZap, RefreshCcw, Save, Send, ServerCog, Settings2,
  ShieldCheck, ShieldHalf, Ticket, Trash2, UsersRound, Webhook, Zap,
} from "lucide-react";
import { integrations, toDirectoryId, toServerProviderId } from "../data";
import type { Integration, IntegrationGroup } from "../types";
import {
  AppApiError, appQueryKeys, clearConnectorCredentials, connectorQueryKeys, fetchSession, setConnectorCredentials,
} from "../lib/appApi";
import { complianceQueryKeys, fetchComplianceHealth, fetchIntegrationFramework } from "../lib/complianceApi";
import type { IntegrationProvider } from "../lib/complianceApi";
import { PRODUCT_NAME } from "../lib/brand";
import {
  CONNECTOR_STATE_LABELS, CONNECTOR_STATUS, connectorState,
} from "../lib/integrationState";
import type { ConnectorState } from "../lib/integrationState";
import {
  connectorsV2QueryKeys, fetchConnectorsCatalog, formatConnectorTimestamp,
  LIVE_CONNECTOR_STATE_LABEL, LIVE_CONNECTOR_STATE_TONE, syncConnectorNow, testConnectorConnection,
} from "../lib/connectorsV2Api";
import type {
  ConnectorCatalogItem, ConnectorSyncResponse, ConnectorTestResponse,
} from "../lib/connectorsV2Api";
import {
  SYNC_CADENCE_LABELS, SYNC_CADENCE_OPTIONS, createIntegrationWebhook, fetchIntegrationSchedules,
  fetchIntegrationWebhooks, fetchWebhookDeliveries, integrationOpsQueryKeys, revokeIntegrationWebhook,
  saveIntegrationSchedule, sendSlackAlert,
} from "../lib/integrationOpsApi";
import type {
  AlertSeverity, CreateWebhookResponse, IntegrationSchedule, SlackAlertResult, SyncCadence,
} from "../lib/integrationOpsApi";
import { fetchBookmarks, programQueryKeys, setBookmark } from "../lib/programApi";
import {
  Badge, Button, Card, CopyButton, Drawer, EmptyState, FilterButton, IconButton, Page, PageHeader,
  SearchField, SegmentedControl, Skeleton, SkeletonText, Status, Switch, Tabs, Tooltip, trackSpotlight, useToast,
} from "../components/ui";

const STATE_COPY: Record<ConnectorState, string> = {
  directory: `${PRODUCT_NAME} has no connector for this system yet. Nothing is collected from it.`,
  checking: `Asking the ${PRODUCT_NAME} API what this connector can do.`,
  declared_only: "A provider is declared on the server, but no check module is registered for it.",
  registered: "A check is registered on the server, but no credentials are stored for this workspace.",
  configured: "Credentials are stored. No real run has recorded evidence yet.",
  check_failed: "The last real run could not collect evidence. Review the stored credentials and the run's error.",
  verified: "The last real run reached the vendor and recorded evidence.",
};

type LiveStatusFilter = "all" | "configured" | "verified" | "attention" | "unconfigured";
type IntegrationView = "live" | "webhooks" | "directory";
type IntegrationTab = "all" | "connector" | "attention" | "saved";
type ApiTestState = "idle" | "pending" | "success" | "error";

// One quiet icon per browse group, so the category rail scans like an app store.
const GROUP_ICONS: Record<IntegrationGroup, ReactNode> = {
  "Cloud infrastructure": <Cloud size={15}/>,
  "Identity and access": <KeyRound size={15}/>,
  "Devices and endpoints": <MonitorSmartphone size={15}/>,
  "Code and development": <Code2 size={15}/>,
  "Security and vulnerabilities": <ShieldHalf size={15}/>,
  "Observability and logging": <Activity size={15}/>,
  "Ticketing and projects": <Ticket size={15}/>,
  "People and HR": <UsersRound size={15}/>,
  "Data platforms": <Database size={15}/>,
  "Communication": <MessagesSquare size={15}/>,
  "Business systems": <Briefcase size={15}/>,
};

function markStyle(integration: { color: string }): CSSProperties {
  return { "--mark": integration.color } as CSSProperties;
}

function formatAuthKind(authKind: string): string {
  if (authKind === "oauth2_client_credentials") return "OAuth 2.0 client credentials";
  if (authKind === "oauth2_bearer") return "OAuth 2.0 bearer token";
  if (authKind === "bearer_token") return "Bearer token";
  if (authKind === "api_key_header") return "API key header";
  if (authKind === "aws_sigv4") return "AWS SigV4";
  if (authKind === "ssws_or_bearer") return "SSWS / Bearer token";
  if (authKind === "basic_token") return "API token (Basic)";
  return authKind.replace(/_/g, " ");
}

function matchesLiveStatus(connector: ConnectorCatalogItem, filter: LiveStatusFilter): boolean {
  if (filter === "all") return true;
  if (filter === "configured") return connector.configured || connector.secret_set;
  if (filter === "verified") return connector.state === "verified";
  if (filter === "attention") return connector.state === "check_failed" || connector.last_test_ok === false;
  return !connector.configured && !connector.secret_set;
}

function formatDetailKey(key: string): string {
  return key.replace(/_/g, " ").replace(/^\w/, ch => ch.toUpperCase());
}

function useProviders() {
  return useQuery({
    queryKey: complianceQueryKeys.integrations,
    queryFn: ({ signal }) => fetchIntegrationFramework({ signal }),
  });
}

function useConnectorsCatalog() {
  return useQuery({
    queryKey: connectorsV2QueryKeys.catalog,
    queryFn: fetchConnectorsCatalog,
    retry: false,
  });
}

function useSchedules() {
  return useQuery({
    queryKey: integrationOpsQueryKeys.schedules,
    queryFn: fetchIntegrationSchedules,
    retry: false,
  });
}

export function IntegrationsPage() {
  const { integrationId } = useParams();
  return integrationId ? <IntegrationDetail id={integrationId}/> : <IntegrationIndex/>;
}

function IntegrationStatus({ state }: { state: ConnectorState }) {
  return <Status state={CONNECTOR_STATUS[state]}>{CONNECTOR_STATE_LABELS[state]}</Status>;
}

function ConnectorSetupDrawerBody({
  connector,
  schedule,
  canManage,
}: {
  connector: ConnectorCatalogItem;
  schedule: IntegrationSchedule | undefined;
  canManage: boolean;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [configDraft, setConfigDraft] = useState<Record<string, string>>(() =>
    Object.fromEntries(
      connector.config_fields.map(field => [field.name, String(connector.config[field.name] ?? "")]),
    ),
  );
  const [secretDrafts, setSecretDrafts] = useState<Record<string, string>>({});
  const [replacingSecret, setReplacingSecret] = useState(!connector.secret_set);
  const [probeOutcome, setProbeOutcome] = useState<ConnectorTestResponse | null>(null);
  const [syncOutcome, setSyncOutcome] = useState<ConnectorSyncResponse | null>(null);
  const [cadence, setCadence] = useState<SyncCadence>(schedule?.cadence ?? "manual");
  const [alertOnFailure, setAlertOnFailure] = useState<boolean>(schedule?.alert_on_failure ?? true);

  useEffect(() => {
    setCadence(schedule?.cadence ?? "manual");
    setAlertOnFailure(schedule?.alert_on_failure ?? true);
  }, [schedule?.cadence, schedule?.alert_on_failure]);

  const combinedSecretDraft = connector.secret_fields.length <= 1
    ? (secretDrafts[connector.secret_fields[0]?.name ?? "secret"] ?? "").trim()
    : connector.secret_fields
      .map(field => (secretDrafts[field.name] ?? "").trim())
      .filter(Boolean)
      .join(":");

  const hasUnsavedConfig = connector.config_fields.some(
    field => (configDraft[field.name] ?? "").trim() !== String(connector.config[field.name] ?? "").trim(),
  );
  const hasUnsavedSecret = replacingSecret && combinedSecretDraft.length > 0;

  const invalidateConnectorQueries = () => {
    void queryClient.invalidateQueries({ queryKey: connectorsV2QueryKeys.catalog });
    void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.integrations });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.dashboard });
  };

  const testMutation = useMutation({
    mutationFn: () => {
      const body: { config?: Record<string, string>; secret?: string } = {};
      if (hasUnsavedConfig || hasUnsavedSecret || !connector.secret_set) {
        if (connector.config_fields.length > 0) {
          body.config = Object.fromEntries(
            Object.entries(configDraft).map(([key, value]) => [key, value.trim()]),
          );
        }
        if (hasUnsavedSecret) {
          body.secret = combinedSecretDraft;
        }
      }
      return testConnectorConnection(connector.provider_id, body);
    },
    onSuccess: result => {
      setProbeOutcome(result);
      if (result.tested_saved_credentials) {
        void queryClient.invalidateQueries({ queryKey: connectorsV2QueryKeys.catalog });
        void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
      }
      toast.push({
        title: result.test.ok ? `${connector.name} connection verified` : `${connector.name} connection test failed`,
        body: result.test.message,
        tone: result.test.ok ? "success" : "error",
      });
    },
    onError: error => toast.push({
      title: `Could not test ${connector.name}`,
      body: error instanceof AppApiError ? error.message : "The connection probe failed.",
      tone: "error",
    }),
  });

  const saveMutation = useMutation({
    mutationFn: () => {
      const cleanedConfig = Object.fromEntries(
        Object.entries(configDraft).map(([key, value]) => [key, value.trim()]),
      );
      return setConnectorCredentials(connector.provider_id, {
        config: cleanedConfig,
        ...(replacingSecret && combinedSecretDraft ? { secret: combinedSecretDraft } : {}),
      });
    },
    onSuccess: () => {
      setSecretDrafts({});
      setReplacingSecret(false);
      invalidateConnectorQueries();
      toast.push({
        title: `${connector.name} credentials saved`,
        body: "Saved server-side. Run Test Connection or Sync Now to verify live access.",
        tone: "success",
      });
    },
    onError: error => toast.push({
      title: "Could not save credentials",
      body: error instanceof AppApiError ? error.message : "The change was refused.",
      tone: "error",
    }),
  });

  const clearMutation = useMutation({
    mutationFn: () => clearConnectorCredentials(connector.provider_id),
    onSuccess: () => {
      setConfigDraft(Object.fromEntries(connector.config_fields.map(field => [field.name, ""])));
      setSecretDrafts({});
      setReplacingSecret(true);
      setProbeOutcome(null);
      setSyncOutcome(null);
      invalidateConnectorQueries();
      toast.push({
        title: `${connector.name} credentials cleared`,
        body: "Stored credentials and configuration were removed from the server.",
        tone: "success",
      });
    },
    onError: error => toast.push({
      title: "Could not clear credentials",
      body: error instanceof AppApiError ? error.message : "The change was refused.",
      tone: "error",
    }),
  });

  const syncMutation = useMutation({
    mutationFn: () => syncConnectorNow(connector.provider_id, "live"),
    onSuccess: result => {
      setSyncOutcome(result);
      invalidateConnectorQueries();
      toast.push({
        title: `${connector.name} sync finished`,
        body: `${result.counts.pass} pass, ${result.counts.fail} fail, ${result.counts.check_failed} check failed (${result.snapshots_recorded} snapshot${result.snapshots_recorded === 1 ? "" : "s"}).`,
        tone: result.has_errors ? "warning" : "success",
      });
    },
    onError: error => toast.push({
      title: `Could not sync ${connector.name}`,
      body: error instanceof AppApiError ? error.message : "The sync request failed.",
      tone: "error",
    }),
  });

  const scheduleMutation = useMutation({
    mutationFn: () => saveIntegrationSchedule(connector.provider_id, {
      cadence,
      enabled: cadence !== "manual",
      alert_on_failure: alertOnFailure,
    }),
    onSuccess: result => {
      void queryClient.invalidateQueries({ queryKey: integrationOpsQueryKeys.schedules });
      toast.push({
        title: `${connector.name} sync schedule updated`,
        body: result.schedule.enabled
          ? `Runs ${SYNC_CADENCE_LABELS[result.schedule.cadence].toLowerCase()}${result.schedule.alert_on_failure ? " with failure alerts" : ""}.`
          : "Switched to manual runs only.",
        tone: "success",
      });
    },
    onError: error => toast.push({
      title: "Could not update schedule",
      body: error instanceof AppApiError ? error.message : "The schedule update failed.",
      tone: "error",
    }),
  });

  const probeDetails = probeOutcome
    ? Object.entries(probeOutcome.test.details).filter(([, value]) => value !== null && value !== undefined && value !== "")
    : [];

  return <div className="prg-drawer">
    <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
      <Badge tone={LIVE_CONNECTOR_STATE_TONE[connector.state]}>{LIVE_CONNECTOR_STATE_LABEL[connector.state]}</Badge>
      <Badge>{formatAuthKind(connector.auth_kind)}</Badge>
      <a
        className="inline-link"
        href={connector.docs_url}
        target="_blank"
        rel="noreferrer"
        style={{ marginLeft: "auto", display: "inline-flex", alignItems: "center", gap: 4, fontSize: "var(--text-xs)" }}
      >
        Vendor docs <ExternalLink size={13}/>
      </a>
    </div>

    <p>{connector.summary}</p>

    <section>
      <h3>Setup guide <small>{connector.setup_steps.length} steps</small></h3>
      <ol
        style={{
          margin: 0,
          padding: "12px 14px 12px 30px",
          border: "1px solid var(--line)",
          borderRadius: "var(--radius-md)",
          background: "var(--subtle)",
          display: "flex",
          flexDirection: "column",
          gap: 8,
          fontSize: "var(--text-sm)",
          color: "var(--ink-2)",
          lineHeight: 1.5,
        }}
      >
        {connector.setup_steps.map((step, idx) => <li key={idx}>{step}</li>)}
      </ol>
    </section>

    <section>
      <h3>Required read-only scopes <small>{connector.required_scopes.length}</small></h3>
      <div className="chip-stack" style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
        {connector.required_scopes.map(scope => (
          <Badge key={scope} tone="blue">
            <code style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-2xs)" }}>{scope}</code>
          </Badge>
        ))}
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6, marginTop: 2 }}>
        <span style={{ fontSize: "var(--text-xs)", color: "var(--muted)" }}>Registered checks:</span>
        {connector.check_modules.map(module => (
          <code
            key={module}
            style={{
              padding: "1px 6px",
              borderRadius: "var(--radius-xs)",
              background: "var(--subtle-2)",
              fontSize: "var(--text-2xs)",
              color: "var(--ink-2)",
            }}
          >
            {module}
          </code>
        ))}
      </div>
    </section>

    <section>
      <h3>Configuration and credentials</h3>
      {!canManage && (
        <div className="prg-banner prg-banner--info" style={{ margin: 0 }}>
          <span className="prg-banner__icon"><LockKeyhole size={16}/></span>
          <span className="prg-banner__copy">
            <strong>Read-only view</strong>
            <small>An administrator with connector permissions can enter credentials, test the connection, and run live syncs.</small>
          </span>
        </div>
      )}

      <div className="prg-form" style={{ gridTemplateColumns: "1fr" }}>
        {connector.config_fields.map(field => {
          const inputId = `setup-${connector.provider_id}-${field.name}`;
          return (
            <div className="prg-field" key={field.name}>
              <label htmlFor={inputId}>
                {field.label}{field.required ? " *" : ""}
              </label>
              <input
                id={inputId}
                value={configDraft[field.name] ?? ""}
                placeholder={field.placeholder}
                disabled={!canManage}
                onChange={event => setConfigDraft(prev => ({ ...prev, [field.name]: event.target.value }))}
              />
              <small>{field.help_text}</small>
            </div>
          );
        })}

        {connector.secret_fields.map(field => {
          const inputId = `setup-${connector.provider_id}-${field.name}`;
          return (
            <div className="prg-field" key={field.name}>
              <label htmlFor={inputId}>{field.label}</label>
              {!replacingSecret && connector.secret_set ? (
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 10,
                    minHeight: 40,
                    padding: "0 6px 0 12px",
                    border: "1px dashed var(--line-strong)",
                    borderRadius: "var(--radius-sm)",
                    background: "var(--subtle)",
                  }}
                >
                  <LockKeyhole size={15} aria-hidden="true" style={{ color: "var(--muted)" }}/>
                  <span style={{ flex: 1, fontFamily: "var(--font-mono)", fontSize: "var(--text-sm)", color: "var(--ink-2)" }}>
                    {connector.secret_hint ? `••••••${connector.secret_hint}` : "Saved on server"}
                  </span>
                  {canManage && (
                    <Button size="sm" onClick={() => setReplacingSecret(true)}>Replace</Button>
                  )}
                </div>
              ) : (
                <>
                  <input
                    id={inputId}
                    type="password"
                    autoComplete="off"
                    value={secretDrafts[field.name] ?? ""}
                    placeholder={connector.secret_set ? "Enter a new secret to replace the saved value" : field.placeholder}
                    disabled={!canManage}
                    onChange={event => setSecretDrafts(prev => ({ ...prev, [field.name]: event.target.value }))}
                  />
                  {connector.secret_set && canManage && (
                    <button
                      type="button"
                      className="text-action"
                      style={{ alignSelf: "flex-start", fontSize: "var(--text-xs)", padding: 0 }}
                      onClick={() => { setReplacingSecret(false); setSecretDrafts({}); }}
                    >
                      Keep the saved secret
                    </button>
                  )}
                </>
              )}
              <small>{field.help_text}</small>
            </div>
          );
        })}
      </div>
    </section>

    <section>
      <h3>
        Sync schedule
        <small>
          {schedule?.enabled && schedule.next_run_at
            ? `Next run ${formatConnectorTimestamp(schedule.next_run_at)}`
            : "Manual runs only"}
        </small>
      </h3>
      <div
        style={{
          padding: 12,
          border: "1px solid var(--line)",
          borderRadius: "var(--radius-md)",
          background: "var(--subtle)",
          display: "grid",
          gap: 12,
        }}
      >
        <div className="prg-field" style={{ margin: 0 }}>
          <label htmlFor={`schedule-cadence-${connector.provider_id}`}>Sync cadence</label>
          <select
            id={`schedule-cadence-${connector.provider_id}`}
            value={cadence}
            disabled={!canManage}
            onChange={event => setCadence(event.target.value as SyncCadence)}
          >
            {SYNC_CADENCE_OPTIONS.map(option => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
        </div>
        <Switch
          checked={alertOnFailure}
          onChange={setAlertOnFailure}
          disabled={!canManage}
          label="Alert on failure"
          description="Send a compliance drift notification when a scheduled sync fails."
        />
        {canManage && (
          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <Button size="sm" loading={scheduleMutation.isPending} onClick={() => scheduleMutation.mutate()}>
              <Clock size={14}/> Update schedule
            </Button>
          </div>
        )}
      </div>
    </section>

    <section aria-live="polite">
      <h3>Connection diagnostics</h3>
      {probeOutcome ? (
        <div
          style={{
            padding: "12px 14px",
            borderRadius: "var(--radius-md)",
            border: `1px solid ${probeOutcome.test.ok ? "color-mix(in srgb, var(--green) 32%, var(--line))" : "color-mix(in srgb, var(--red) 32%, var(--line))"}`,
            background: probeOutcome.test.ok
              ? "color-mix(in srgb, var(--green-soft) 55%, var(--surface))"
              : "color-mix(in srgb, var(--red-soft) 55%, var(--surface))",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6 }}>
            <Badge tone={probeOutcome.test.ok ? "green" : "red"}>
              {probeOutcome.test.ok ? "Probe passed" : "Probe failed"}
            </Badge>
            <Badge>{probeOutcome.test.latency_ms} ms</Badge>
            <Badge tone="neutral">
              {probeOutcome.tested_saved_credentials ? "Saved credentials" : "Unsaved draft"}
            </Badge>
          </div>
          <p style={{ margin: 0, fontSize: "var(--text-sm)", color: "var(--ink)", fontWeight: 560 }}>
            {probeOutcome.test.message}
          </p>
          {probeDetails.length > 0 && (
            <dl className="prg-facts" style={{ marginTop: 2 }}>
              {probeDetails.map(([key, value]) => (
                <div key={key} style={{ padding: "6px 0" }}>
                  <dt>{formatDetailKey(key)}</dt>
                  <dd style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-xs)" }}>
                    {typeof value === "boolean" ? (value ? "Yes" : "No") : String(value)}
                  </dd>
                </div>
              ))}
            </dl>
          )}
          <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
            Read-only scope probe only. No evidence snapshots were written.
          </small>
        </div>
      ) : (
        <dl className="prg-facts" style={{ padding: "2px 12px", border: "1px solid var(--line)", borderRadius: "var(--radius-md)" }}>
          <div>
            <dt>Last test</dt>
            <dd>
              {connector.last_tested_at
                ? `${connector.last_test_ok ? "Passed" : "Failed"} (${formatConnectorTimestamp(connector.last_tested_at)})`
                : "Not tested yet"}
            </dd>
          </div>
          {connector.last_test_ok === false && connector.last_test_error && (
            <div>
              <dt>Last test error</dt>
              <dd style={{ color: "var(--red-ink)", fontWeight: 500 }}>{connector.last_test_error}</dd>
            </div>
          )}
          <div>
            <dt>Last live sync</dt>
            <dd>{formatConnectorTimestamp(connector.last_sync_at)}</dd>
          </div>
          <div>
            <dt>Check status</dt>
            <dd>
              {connector.check_counts.monitored > 0
                ? `${connector.check_counts.passing} passing, ${connector.check_counts.failing} failing, ${connector.check_counts.errored} errored of ${connector.check_counts.total}`
                : `0 of ${connector.check_counts.total} monitored (no real run recorded yet)`}
            </dd>
          </div>
        </dl>
      )}
    </section>

    {syncOutcome && (
      <section aria-live="polite">
        <h3>
          Latest sync results
          <small>
            {syncOutcome.is_demo ? "Demo sample run" : "Live evidence run"} · {syncOutcome.snapshots_recorded} snapshot{syncOutcome.snapshots_recorded === 1 ? "" : "s"}
          </small>
        </h3>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          {syncOutcome.is_demo && <Badge tone="purple">Demo sample (not audit proof)</Badge>}
          <Badge tone="green">{syncOutcome.counts.pass} pass</Badge>
          <Badge tone={syncOutcome.counts.fail > 0 ? "amber" : "neutral"}>{syncOutcome.counts.fail} fail</Badge>
          <Badge tone={syncOutcome.counts.check_failed > 0 ? "red" : "neutral"}>{syncOutcome.counts.check_failed} check failed</Badge>
        </div>
        {syncOutcome.results.length > 0 && (
          <div className="prg-rows">
            {syncOutcome.results.map((row, idx) => (
              <div className="simple-row" key={`${row.control_id}-${row.check_module}-${idx}`}>
                <ListChecks size={15}/>
                <span>
                  <strong style={{ color: "var(--ink)" }}>{row.control_id}</strong>{" "}
                  <code style={{ fontSize: "var(--text-2xs)" }}>{row.check_module}</code>
                  <br/>
                  <small style={{ color: row.status === "check_failed" ? "var(--red-ink)" : "var(--muted)" }}>
                    {row.error ?? row.summary}
                  </small>
                </span>
                <Badge tone={row.status === "pass" ? "green" : row.status === "fail" ? "amber" : "red"}>
                  {row.status === "pass" ? "Pass" : row.status === "fail" ? "Fail" : "Check failed"}
                </Badge>
              </div>
            ))}
          </div>
        )}
      </section>
    )}

    <div className="sticky-drawer-actions">
      {canManage && connector.secret_set && (
        <Button
          variant="ghost"
          className="ws-danger-ghost"
          loading={clearMutation.isPending}
          onClick={() => {
            if (window.confirm(`Clear ${connector.name} credentials? Automated checks for this provider will fail until reconfigured.`)) {
              clearMutation.mutate();
            }
          }}
        >
          <Trash2 size={15}/> Clear credentials
        </Button>
      )}
      <Button
        onClick={() => testMutation.mutate()}
        loading={testMutation.isPending}
        disabled={!canManage}
      >
        <Zap size={15}/> Test Connection
      </Button>
      <Button
        onClick={() => saveMutation.mutate()}
        loading={saveMutation.isPending}
        disabled={!canManage}
      >
        <Save size={15}/> Save credentials
      </Button>
      <Button
        variant="primary"
        onClick={() => syncMutation.mutate()}
        loading={syncMutation.isPending}
        disabled={!canManage || !connector.configured}
      >
        <RefreshCcw size={15}/> Sync Now
      </Button>
    </div>
  </div>;
}

function WebhooksAndAlertsPanel({
  canManage,
  canAlert,
  providerOptions,
  onOpenSlackConfig,
}: {
  canManage: boolean;
  canAlert: boolean;
  providerOptions: Array<{ id: string; label: string }>;
  onOpenSlackConfig: () => void;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [providerId, setProviderId] = useState("github");
  const [label, setLabel] = useState("");
  const [createdHook, setCreatedHook] = useState<CreateWebhookResponse | null>(null);
  const [alertTitle, setAlertTitle] = useState(`${PRODUCT_NAME} compliance drift test alert`);
  const [alertSummary, setAlertSummary] = useState(
    `Manual test alert sent from ${PRODUCT_NAME} Integrations to verify Slack alert channel delivery.`,
  );
  const [alertSeverity, setAlertSeverity] = useState<AlertSeverity>("info");
  const [alertResult, setAlertResult] = useState<SlackAlertResult | null>(null);

  useEffect(() => {
    if (providerOptions.length === 0) return;
    if (!providerOptions.some(item => item.id === providerId)) {
      const preferred = providerOptions.find(item => item.id === "github") ?? providerOptions[0]!;
      setProviderId(preferred.id);
    }
  }, [providerId, providerOptions]);

  const webhooksQuery = useQuery({
    queryKey: integrationOpsQueryKeys.webhooks,
    queryFn: fetchIntegrationWebhooks,
    enabled: canManage,
    retry: false,
  });

  const deliveriesQuery = useQuery({
    queryKey: integrationOpsQueryKeys.deliveries(50),
    queryFn: () => fetchWebhookDeliveries(50),
    enabled: canManage,
    retry: false,
  });

  const createMutation = useMutation({
    mutationFn: () => createIntegrationWebhook({ provider_id: providerId, label: label.trim() }),
    onSuccess: result => {
      setCreatedHook(result);
      setLabel("");
      void queryClient.invalidateQueries({ queryKey: integrationOpsQueryKeys.webhooks });
      toast.push({
        title: "Inbound webhook created",
        body: "Copy the signing secret now. It is never displayed again.",
        tone: "success",
      });
    },
    onError: error => toast.push({
      title: "Could not create webhook",
      body: error instanceof AppApiError ? error.message : "The webhook request failed.",
      tone: "error",
    }),
  });

  const revokeMutation = useMutation({
    mutationFn: (webhookId: string) => revokeIntegrationWebhook(webhookId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: integrationOpsQueryKeys.webhooks });
      toast.push({ title: "Webhook revoked", body: "Future deliveries to this endpoint will be rejected.", tone: "success" });
    },
    onError: error => toast.push({
      title: "Could not revoke webhook",
      body: error instanceof AppApiError ? error.message : "The revoke request failed.",
      tone: "error",
    }),
  });

  const slackMutation = useMutation({
    mutationFn: () => sendSlackAlert({ title: alertTitle.trim(), summary: alertSummary.trim(), severity: alertSeverity }),
    onSuccess: result => {
      setAlertResult(result.alert);
      toast.push({
        title: result.alert.delivered ? "Slack test alert delivered" : "Slack alert not delivered",
        body: result.alert.delivered
          ? `Delivered to channel ${result.alert.channel_id ?? "configured channel"}.`
          : result.alert.reason || "Slack connector is not configured.",
        tone: result.alert.delivered ? "success" : "warning",
      });
    },
    onError: error => toast.push({
      title: "Could not dispatch Slack alert",
      body: error instanceof AppApiError ? error.message : "The alert request failed.",
      tone: "error",
    }),
  });

  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const webhooks = webhooksQuery.data?.webhooks ?? [];
  const deliveries = deliveriesQuery.data?.deliveries ?? [];

  return <section aria-label="Webhooks and Alerts" style={{ display: "grid", gap: 16 }}>
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 14 }}>
      <Card className="prg-card">
        <header className="prg-card__header">
          <div>
            <h2>Inbound HMAC webhooks</h2>
            <p>Receive signed real-time drift and change events from your connected providers.</p>
          </div>
          <Badge tone="blue"><Webhook size={13}/> HMAC-SHA256</Badge>
        </header>
        <div className="prg-card__body" style={{ display: "grid", gap: 12 }}>
          {!canManage ? (
            <div className="prg-banner prg-banner--info" style={{ margin: 0 }}>
              <span className="prg-banner__icon"><LockKeyhole size={16}/></span>
              <span className="prg-banner__copy">
                <strong>Administrator permission required</strong>
                <small>Only workspace administrators can create, revoke, or inspect inbound webhook endpoints.</small>
              </span>
            </div>
          ) : (
            <form
              onSubmit={event => {
                event.preventDefault();
                if (label.trim()) createMutation.mutate();
              }}
              style={{ display: "grid", gap: 10 }}
            >
              <div style={{ display: "grid", gridTemplateColumns: "minmax(140px, 1fr) minmax(180px, 2fr)", gap: 10 }}>
                <div className="prg-field" style={{ margin: 0 }}>
                  <label htmlFor="webhook-provider">Provider</label>
                  <select
                    id="webhook-provider"
                    value={providerId}
                    onChange={event => setProviderId(event.target.value)}
                  >
                    {providerOptions.map(item => (
                      <option key={item.id} value={item.id}>{item.label}</option>
                    ))}
                  </select>
                </div>
                <div className="prg-field" style={{ margin: 0 }}>
                  <label htmlFor="webhook-label">Endpoint label</label>
                  <input
                    id="webhook-label"
                    value={label}
                    onChange={event => setLabel(event.target.value)}
                    placeholder="Production branch protection events"
                  />
                </div>
              </div>
              <div style={{ display: "flex", justifyContent: "flex-end" }}>
                <Button
                  type="submit"
                  variant="primary"
                  size="sm"
                  loading={createMutation.isPending}
                  disabled={!label.trim()}
                >
                  <Webhook size={14}/> Create webhook
                </Button>
              </div>
            </form>
          )}

          {createdHook && (
            <div className="trust-share-link-box" role="status" style={{ display: "grid", gap: 8 }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                <strong style={{ fontSize: "var(--text-sm)" }}>One-time webhook secret for {createdHook.webhook.label}</strong>
                <Button size="sm" variant="ghost" onClick={() => setCreatedHook(null)}>Dismiss</Button>
              </div>
              <small>
                Shown once only. {PRODUCT_NAME} stores only a SHA-256 digest. Copy this secret into your provider now.
              </small>
              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                <code style={{ flex: 1, minWidth: 200 }}>POST {origin}{createdHook.ingest_path}</code>
                <CopyButton value={`${origin}${createdHook.ingest_path}`} label="Copy URL"/>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                <code style={{ flex: 1, minWidth: 200 }}>{createdHook.secret}</code>
                <CopyButton value={createdHook.secret} label="Copy secret"/>
              </div>
              <small style={{ color: "var(--muted)" }}>
                Authenticate with <code>{createdHook.verification.signature_header}</code> ({createdHook.verification.signature_format}) or <code>{createdHook.verification.secret_header}</code>.
              </small>
            </div>
          )}

          {canManage && webhooks.length > 0 && (
            <div className="prg-rows">
              {webhooks.map(hook => (
                <div className="simple-row" key={hook.id} style={{ alignItems: "flex-start", gap: 10 }}>
                  <Webhook size={16} style={{ marginTop: 2 }}/>
                  <span style={{ flex: 1, minWidth: 0 }}>
                    <strong style={{ color: "var(--ink)" }}>{hook.label}</strong>{" "}
                    <Badge tone="neutral">{hook.provider_id}</Badge>{" "}
                    <Badge tone={hook.active ? "green" : "red"}>{hook.active ? "Active" : "Revoked"}</Badge>
                    <br/>
                    <code style={{ fontSize: "var(--text-2xs)", color: "var(--ink-2)" }}>
                      POST {hook.ingest_path}
                    </code>
                    <br/>
                    <small style={{ color: "var(--muted)" }}>
                      Secret ••••••{hook.secret_hint} · {hook.event_count} event{hook.event_count === 1 ? "" : "s"} · Last delivery: {formatConnectorTimestamp(hook.last_received_at)}
                    </small>
                  </span>
                  <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                    <CopyButton value={`${origin}${hook.ingest_path}`} label="Copy URL"/>
                    {hook.active && (
                      <Button
                        size="sm"
                        variant="ghost"
                        loading={revokeMutation.isPending}
                        onClick={() => revokeMutation.mutate(hook.id)}
                      >
                        <Trash2 size={14}/> Revoke
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {canManage && !webhooksQuery.isPending && webhooks.length === 0 && (
            <p className="quiet-empty" style={{ margin: 0 }}>
              No inbound webhooks configured yet. Create one above to receive signed events at <code>POST /api/v1/webhooks/ingest/&#123;id&#125;</code>.
            </p>
          )}
        </div>
      </Card>

      <Card className="prg-card">
        <header className="prg-card__header">
          <div>
            <h2>Outbound Slack drift alerts</h2>
            <p>Verify that {PRODUCT_NAME} can post compliance alerts to your configured Slack channel.</p>
          </div>
          <Badge tone="neutral"><BellRing size={13}/> Slack</Badge>
        </header>
        <div className="prg-card__body" style={{ display: "grid", gap: 10 }}>
          <div className="prg-field" style={{ margin: 0 }}>
            <label htmlFor="slack-alert-title">Alert title</label>
            <input
              id="slack-alert-title"
              value={alertTitle}
              disabled={!canAlert}
              onChange={event => setAlertTitle(event.target.value)}
            />
          </div>
          <div className="prg-field" style={{ margin: 0 }}>
            <label htmlFor="slack-alert-summary">Summary</label>
            <textarea
              id="slack-alert-summary"
              rows={2}
              value={alertSummary}
              disabled={!canAlert}
              onChange={event => setAlertSummary(event.target.value)}
            />
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-end", justifyContent: "space-between", gap: 10 }}>
            <div className="prg-field" style={{ margin: 0, minWidth: 150 }}>
              <label htmlFor="slack-alert-severity">Severity</label>
              <select
                id="slack-alert-severity"
                value={alertSeverity}
                disabled={!canAlert}
                onChange={event => setAlertSeverity(event.target.value as AlertSeverity)}
              >
                <option value="info">Info</option>
                <option value="warning">Warning</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <Button
              variant="primary"
              size="sm"
              loading={slackMutation.isPending}
              disabled={!canAlert || !alertTitle.trim() || !alertSummary.trim()}
              onClick={() => slackMutation.mutate()}
            >
              <Send size={14}/> Send test Slack alert
            </Button>
          </div>

          {alertResult && (
            <div
              className={`connector-diag-strip ${alertResult.delivered ? "is-ok" : "is-error"}`}
              aria-live="polite"
            >
              <span>
                <strong>{alertResult.delivered ? "Delivered to Slack" : "Not delivered"}</strong>:{" "}
                {alertResult.delivered
                  ? `Posted to ${alertResult.channel_id ?? "configured channel"}.`
                  : alertResult.reason || "Slack connector is not configured."}
              </span>
              {!alertResult.delivered && canManage && (
                <Button size="sm" onClick={onOpenSlackConfig}>Configure Slack</Button>
              )}
            </div>
          )}
        </div>
      </Card>
    </div>

    {canManage && (
      <Card className="prg-card">
        <header className="prg-card__header">
          <div>
            <h2>Webhook delivery log</h2>
            <p>Append-only audit trail of accepted and rejected inbound webhook deliveries.</p>
          </div>
          <Button
            size="sm"
            loading={deliveriesQuery.isFetching}
            onClick={() => void deliveriesQuery.refetch()}
          >
            <RefreshCcw size={14}/> Refresh
          </Button>
        </header>
        <div className="prg-card__body">
          {deliveries.length === 0 ? (
            <p className="quiet-empty" style={{ margin: 0 }}>
              No webhook deliveries recorded yet. Accepted and rejected HMAC deliveries appear here in reverse chronological order.
            </p>
          ) : (
            <div className="prg-rows">
              {deliveries.map(item => (
                <div className="simple-row" key={item.id}>
                  <Activity size={15}/>
                  <span style={{ flex: 1, minWidth: 0 }}>
                    <strong style={{ color: "var(--ink)" }}>{item.event_type}</strong>{" "}
                    <Badge tone="neutral">{item.provider_id}</Badge>{" "}
                    <code style={{ fontSize: "var(--text-2xs)", color: "var(--muted)" }}>{item.webhook_id}</code>
                    <br/>
                    <small style={{ color: "var(--muted)" }}>
                      {item.summary} · {formatConnectorTimestamp(item.received_at)}
                    </small>
                  </span>
                  <Badge tone={item.signature_valid ? "green" : "red"}>
                    {item.signature_valid ? "Valid HMAC" : "Rejected"}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>
    )}
  </section>;
}

function IntegrationIndex() {
  const navigate = useNavigate();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [view, setView] = useState<IntegrationView>("live");
  const [liveCategory, setLiveCategory] = useState<string>("all");
  const [liveStatus, setLiveStatus] = useState<LiveStatusFilter>("all");
  const [liveSearch, setLiveSearch] = useState("");
  const [tab, setTab] = useState<IntegrationTab>("all");
  const [query, setQuery] = useState("");
  const [group, setGroup] = useState<IntegrationGroup | "all">("all");
  const [descriptionOpen, setDescriptionOpen] = useState(false);
  const [activeProviderId, setActiveProviderId] = useState<string | null>(null);
  const [syncingProviderId, setSyncingProviderId] = useState<string | null>(null);

  const providers = useProviders();
  const catalog = useConnectorsCatalog();
  const schedules = useSchedules();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const bookmarks = useQuery({ queryKey: programQueryKeys.bookmarks, queryFn: fetchBookmarks });
  const saved = useMemo(() => new Set(bookmarks.data?.bookmarks ?? []), [bookmarks.data]);
  const canManage = actorCan(session.data, "connectors:manage");
  const canAlert = actorCan(session.data, "evidence:write");

  const integrationById = useMemo(
    () => new Map(integrations.map(item => [item.id, item])),
    [],
  );

  const scheduleByProvider = useMemo(
    () => new Map((schedules.data?.schedules ?? []).map(item => [item.provider_id, item])),
    [schedules.data],
  );

  const liveConnectors = catalog.data?.connectors ?? [];
  const hasLiveCatalog = liveConnectors.length > 0;
  const liveProviderIds = useMemo(
    () => new Set(liveConnectors.map(item => item.provider_id)),
    [liveConnectors],
  );
  const activeConnector = useMemo(
    () => liveConnectors.find(item => item.provider_id === activeProviderId) ?? null,
    [activeProviderId, liveConnectors],
  );

  const liveCategories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const connector of liveConnectors) {
      counts.set(connector.category, (counts.get(connector.category) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [liveConnectors]);

  const webhookProviderOptions = useMemo(() => {
    if (liveConnectors.length > 0) {
      return [...liveConnectors]
        .map(item => ({ id: item.provider_id, label: item.name }))
        .sort((a, b) => a.label.localeCompare(b.label));
    }
    return [...(providers.data?.providers ?? [])]
      .map(item => ({ id: item.id, label: item.name }))
      .sort((a, b) => a.label.localeCompare(b.label));
  }, [liveConnectors, providers.data]);

  const liveStatusCounts = useMemo(() => {
    const base = liveCategory === "all"
      ? liveConnectors
      : liveConnectors.filter(connector => connector.category === liveCategory);
    return {
      all: base.length,
      configured: base.filter(c => matchesLiveStatus(c, "configured")).length,
      verified: base.filter(c => matchesLiveStatus(c, "verified")).length,
      attention: base.filter(c => matchesLiveStatus(c, "attention")).length,
      unconfigured: base.filter(c => matchesLiveStatus(c, "unconfigured")).length,
    };
  }, [liveCategory, liveConnectors]);

  const filteredLiveConnectors = useMemo(() => {
    const needle = liveSearch.trim().toLowerCase();
    return liveConnectors.filter(connector => {
      if (liveCategory !== "all" && connector.category !== liveCategory) return false;
      if (!matchesLiveStatus(connector, liveStatus)) return false;
      if (!needle) return true;
      const searchable = `${connector.name} ${connector.provider_id} ${connector.category} ${connector.summary} ${connector.check_modules.join(" ")}`.toLowerCase();
      return searchable.includes(needle);
    });
  }, [liveCategory, liveConnectors, liveSearch, liveStatus]);

  const clearLiveFilters = () => {
    setLiveCategory("all");
    setLiveStatus("all");
    setLiveSearch("");
  };

  const quickSync = useMutation({
    mutationFn: (providerId: string) => {
      setSyncingProviderId(providerId);
      return syncConnectorNow(providerId, "live");
    },
    onSuccess: (result, providerId) => {
      const name = liveConnectors.find(c => c.provider_id === providerId)?.name ?? providerId;
      void queryClient.invalidateQueries({ queryKey: connectorsV2QueryKeys.catalog });
      void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
      void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.integrations });
      void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.dashboard });
      toast.push({
        title: `${name} sync finished`,
        body: `${result.counts.pass} pass, ${result.counts.fail} fail, ${result.counts.check_failed} check failed (${result.snapshots_recorded} snapshot${result.snapshots_recorded === 1 ? "" : "s"}).`,
        tone: result.has_errors ? "warning" : "success",
      });
    },
    onError: (error, providerId) => {
      const name = liveConnectors.find(c => c.provider_id === providerId)?.name ?? providerId;
      toast.push({
        title: `Could not sync ${name}`,
        body: error instanceof AppApiError ? error.message : "The sync request failed.",
        tone: "error",
      });
    },
    onSettled: () => setSyncingProviderId(null),
  });

  const toggle = useMutation({
    mutationFn: (input: { id: string; save: boolean }) => setBookmark(input.id, input.save),
    onSuccess: result => queryClient.setQueryData(programQueryKeys.bookmarks, result),
    onError: error => toast.push({
      title: "Could not update saved integrations",
      body: error instanceof AppApiError ? error.message : "The API did not respond.",
      tone: "error",
    }),
  });

  const stateOf = (item: Integration) =>
    connectorState(toServerProviderId(item.id), providers.data?.providers).state;
  const directorySource = useMemo(
    () => (hasLiveCatalog
      ? integrations.filter(item => !liveProviderIds.has(toServerProviderId(item.id)))
      : integrations),
    [hasLiveCatalog, liveProviderIds],
  );
  const directoryWithConnector = directorySource.filter(item =>
    providers.data?.providers.some(provider => provider.id === toServerProviderId(item.id)),
  );
  const directoryAttention = directorySource.filter(item => stateOf(item) === "check_failed");
  const directorySavedCount = directorySource.filter(item => saved.has(item.id)).length;

  const connectorCount = hasLiveCatalog
    ? liveConnectors.length
    : (providers.data?.providers.length ?? 0);
  const collectingCount = hasLiveCatalog
    ? liveConnectors.filter(item => item.state === "verified").length
    : (providers.data?.providers ?? []).filter(item => item.state === "verified").length;
  const attentionCount = hasLiveCatalog
    ? liveConnectors.filter(item => item.state === "check_failed" || item.last_test_ok === false).length
    : (providers.data?.providers ?? []).filter(item => item.state === "check_failed").length;
  const totalListedCount = hasLiveCatalog
    ? liveConnectors.length + directorySource.length
    : integrations.length;
  const statsPending = catalog.isPending && providers.isPending;

  const groups = useMemo(() => {
    const tally = new Map<IntegrationGroup, number>();
    for (const item of directorySource) tally.set(item.group, (tally.get(item.group) ?? 0) + 1);
    return [...tally.entries()];
  }, [directorySource]);

  const visible = directorySource.filter(item => {
    const state = stateOf(item);
    const matchesTab = tab === "all"
      || (tab === "saved" && saved.has(item.id))
      || (tab === "connector" && state !== "directory" && state !== "checking")
      || (tab === "attention" && state === "check_failed");
    const searchable = `${item.name} ${item.group} ${item.categories.join(" ")}`.toLowerCase();
    return matchesTab && searchable.includes(query.trim().toLowerCase()) && (group === "all" || item.group === group);
  });

  const browsing = tab === "all" && group === "all" && !query.trim();
  const sections = groups
    .map(([name]) => ({ name, items: visible.filter(item => item.group === name) }))
    .filter(section => section.items.length > 0);

  const clearFilters = () => { setQuery(""); setGroup("all"); setTab("all"); };

  const card = (integration: Integration, index: number) => {
    const isSaved = saved.has(integration.id);
    const state = stateOf(integration);
    const hasConnector = state !== "directory" && state !== "checking";
    const hasCheck = hasConnector && state !== "declared_only";
    return <Card className={`integration-card is-${state}${hasConnector ? " has-connector" : ""}`} key={integration.id}
      style={{ ...markStyle(integration), "--card-index": index } as CSSProperties} onPointerMove={trackSpotlight}>
      <header>
        <span className="integration-mark" aria-hidden="true">{integration.mark}</span>
        <IconButton className="integration-card__save" label={isSaved ? `Remove ${integration.name} from saved` : `Save ${integration.name}`} aria-pressed={isSaved}
          disabled={toggle.isPending || bookmarks.isPending} onClick={() => toggle.mutate({ id: integration.id, save: !isSaved })}>
          <Bookmark size={16} fill={isSaved ? "currentColor" : "none"}/>
        </IconButton>
      </header>
      <div className="integration-card__identity">
        <strong>{integration.name}</strong>
        {!browsing && <small>{integration.group}</small>}
      </div>
      <div className="integration-card__state"><IntegrationStatus state={state}/>{hasCheck && <span className="integration-card__connector"><PlugZap size={13}/> Registered check</span>}</div>
      <div className="chip-stack">{integration.categories.slice(0, 3).map(item => <Badge key={item}>{item}</Badge>)}
        {integration.categories.length > 3 && <Badge>+{integration.categories.length - 3}</Badge>}</div>
      <footer>
        <button type="button" className="integration-card__open" onClick={() => navigate(`/integrations/${integration.id}`)}>
          View details<ChevronRight size={15} aria-hidden="true"/>
        </button>
      </footer>
    </Card>;
  };

  const stat = (value: number, pending: boolean) => pending ? <Skeleton width={30} height={26} radius={6}/> : value;
  const showLive = view === "live" && hasLiveCatalog;
  const showDirectory = view === "directory" || (view === "live" && !hasLiveCatalog);
  const liveFiltered = liveCategory !== "all" || liveStatus !== "all" || liveSearch.trim() !== "";

  return <Page className="integrations-page">
    <PageHeader
      eyebrow="Workspace"
      title="Integrations"
      description={`Configure ${PRODUCT_NAME}'s live server-managed connectors, sync schedules, inbound webhooks, and browse the planned directory.`}
    >
      <button className="inline-link integration-how" onClick={() => setDescriptionOpen(open => !open)} aria-expanded={descriptionOpen}>
        <Info size={15}/> {descriptionOpen ? "Hide description" : "How integrations work"}
      </button>
      {descriptionOpen && <p className="integration-description-note">
        {PRODUCT_NAME} collects configuration evidence through server-managed connectors, and credentials are encrypted server-side and never returned to the browser.
        Every entry in the directory can be browsed; {connectorCount} {connectorCount === 1 ? "has" : "have"} a server-side connector behind {connectorCount === 1 ? "it" : "them"} today. The rest are planned directory entries and collect nothing.
        {" "}<Link to="/knowledge" className="inline-link">Read the connector framework reference<ChevronRight size={14}/></Link>
      </p>}
    </PageHeader>

    {providers.isError && !hasLiveCatalog && <div className="prg-banner prg-banner--error" role="alert">
      <span className="prg-banner__icon"><CircleAlert size={17}/></span>
      <span className="prg-banner__copy"><strong>Connector state unavailable</strong><small>The {PRODUCT_NAME} API did not report connector state, so every entry shows as unchecked.</small></span>
      <Button size="sm" loading={providers.isFetching} onClick={() => providers.refetch()}>Retry</Button>
    </div>}

    <section className="integration-status-strip" aria-label="Integration status summary">
      <div className="integration-stat integration-stat--feature" onPointerMove={trackSpotlight}>
        <i aria-hidden="true"><PlugZap size={15}/></i><span>Have a connector</span><strong>{stat(connectorCount, statsPending)}</strong><small>Server-side, of {totalListedCount} listed</small>
      </div>
      <div className="integration-stat" onPointerMove={trackSpotlight}>
        <i aria-hidden="true"><ShieldCheck size={15}/></i><span>Collecting evidence</span><strong>{stat(collectingCount, statsPending)}</strong><small>Last real run recorded evidence</small>
      </div>
      <div className={`integration-stat${attentionCount ? " has-attention" : ""}`} onPointerMove={trackSpotlight}>
        <i aria-hidden="true"><CircleAlert size={15}/></i><span>Needs attention</span><strong>{stat(attentionCount, statsPending)}</strong><small>{attentionCount ? "Last real run or test failed" : "No failed real runs"}</small>
      </div>
      <div className="integration-stat" onPointerMove={trackSpotlight}>
        <i aria-hidden="true"><Bookmark size={15}/></i><span>Saved</span><strong>{stat(saved.size, bookmarks.isPending)}</strong><small>Your saved integrations</small>
      </div>
    </section>

    <Card
      aria-label="MCP Integrations"
      style={{
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 14,
        padding: "14px 18px",
        marginBottom: 20,
        borderColor: "color-mix(in srgb, var(--accent) 26%, var(--line))",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: "1 1 280px" }}>
        <span
          aria-hidden="true"
          style={{
            display: "grid",
            placeItems: "center",
            width: 38,
            height: 38,
            flexShrink: 0,
            borderRadius: "var(--radius-md)",
            background: "var(--accent-soft)",
            color: "var(--accent)",
          }}
        >
          <Cpu size={18}/>
        </span>
        <div style={{ minWidth: 0 }}>
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
            <strong style={{ fontSize: "var(--text-base)", color: "var(--ink)" }}>MCP Studio</strong>
            <Badge tone="blue">Model Context Protocol</Badge>
          </div>
          <p style={{ margin: "2px 0 0", fontSize: "var(--text-sm)", color: "var(--muted)" }}>
            Connect Claude, Cursor, VS Code, Antigravity, or federate external read-only MCP servers over MCP 2025-03-26.
          </p>
        </div>
      </div>
      <Link to="/integrations/mcp" className="button button--primary button--sm" style={{ textDecoration: "none" }}>
        Open MCP Hub <ChevronRight size={14}/>
      </Link>
    </Card>

    <div style={{ marginBottom: 18 }}>
      <Tabs
        active={view}
        onChange={next => setView(next as IntegrationView)}
        items={[
          { id: "live", label: "Live Connectors", ...(hasLiveCatalog ? { count: liveConnectors.length } : {}) },
          { id: "webhooks", label: "Webhooks & Alerts" },
          { id: "directory", label: "Planned Directory", count: directorySource.length },
        ]}
      />
    </div>

    {view === "live" && catalog.isPending && (
      <Card style={{ padding: 20, marginBottom: 20 }}>
        <SkeletonText lines={4}/>
      </Card>
    )}

    {showLive && (
      <section aria-label="Live Connectors" style={{ marginBottom: 26 }}>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "baseline",
            justifyContent: "space-between",
            gap: 10,
            marginBottom: 12,
          }}
        >
          <div>
            <h2 style={{ margin: 0, fontSize: "var(--text-lg)", fontWeight: 700, letterSpacing: "-0.02em" }}>
              Live Connectors
            </h2>
            <p style={{ margin: "2px 0 0", color: "var(--muted)", fontSize: "var(--text-sm)" }}>
              {catalog.data?.total_live_providers ?? liveConnectors.length} server-backed providers powering{" "}
              {catalog.data?.total_registered_checks ?? 0} registered automated checks. Credentials stay encrypted on the server.
            </p>
          </div>
          {canManage && (
            <Link to="/admin/connectors" className="inline-link" style={{ fontSize: "var(--text-sm)" }}>
              Admin credentials view <ChevronRight size={14}/>
            </Link>
          )}
        </div>

        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            gap: 10,
            marginBottom: 12,
          }}
        >
          <SearchField
            value={liveSearch}
            onChange={setLiveSearch}
            placeholder="Search live connectors, categories, or checks"
          />
          <SegmentedControl<LiveStatusFilter>
            label="Filter live connectors by status"
            value={liveStatus}
            onChange={setLiveStatus}
            options={[
              { id: "all", label: "All", count: liveStatusCounts.all },
              { id: "configured", label: "Configured", count: liveStatusCounts.configured },
              { id: "verified", label: "Verified", count: liveStatusCounts.verified },
              { id: "attention", label: "Needs attention", count: liveStatusCounts.attention },
              { id: "unconfigured", label: "Unconfigured", count: liveStatusCounts.unconfigured },
            ]}
          />
          <span className="integration-result-count" aria-live="polite" style={{ marginLeft: "auto" }}>
            <b>{filteredLiveConnectors.length}</b> of {liveConnectors.length}
          </span>
          {liveFiltered && (
            <Button variant="ghost" size="sm" onClick={clearLiveFilters}>
              Clear filters
            </Button>
          )}
        </div>

        <div
          role="group"
          aria-label="Filter live connectors by category"
          style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 14 }}
        >
          <FilterButton
            toggle
            active={liveCategory === "all"}
            onClick={() => setLiveCategory("all")}
          >
            All live ({liveConnectors.length})
          </FilterButton>
          {liveCategories.map(([category, count]) => (
            <FilterButton
              key={category}
              toggle
              active={liveCategory === category}
              onClick={() => setLiveCategory(category)}
            >
              {category} ({count})
            </FilterButton>
          ))}
        </div>

        {filteredLiveConnectors.length === 0 ? (
          <Card className="integration-empty">
            <EmptyState
              icon={<PlugZap size={24}/>}
              title="No live connectors match"
              copy="Adjust your category, status, or search filters to inspect every server-backed connector."
              action={<Button onClick={clearLiveFilters}>Show all live connectors</Button>}
            />
          </Card>
        ) : (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
              gap: 14,
            }}
          >
            {filteredLiveConnectors.map(connector => {
              const directoryId = toDirectoryId(connector.provider_id);
              const directoryMeta = integrationById.get(directoryId);
              const accentStyle = directoryMeta ? markStyle(directoryMeta) : undefined;
              const isSyncing = syncingProviderId === connector.provider_id && quickSync.isPending;
              const schedule = scheduleByProvider.get(connector.provider_id);
              const cadenceLabel = schedule && schedule.enabled
                ? SYNC_CADENCE_LABELS[schedule.cadence]
                : "Manual";
              const detailPath = connector.provider_id === "mcp"
                ? "/integrations/mcp"
                : `/integrations/${directoryId}`;
              return (
                <Card
                  key={connector.provider_id}
                  style={{
                    ...accentStyle,
                    display: "flex",
                    flexDirection: "column",
                    gap: 12,
                    padding: 18,
                    borderColor: connector.state === "check_failed"
                      ? "color-mix(in srgb, var(--red) 32%, var(--line))"
                      : connector.state === "verified"
                        ? "color-mix(in srgb, var(--green) 24%, var(--line))"
                        : undefined,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                    <span className="integration-mark" aria-hidden="true">
                      {directoryMeta?.mark ?? connector.name.slice(0, 2).toUpperCase()}
                    </span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <h3 style={{ margin: 0, fontSize: "var(--text-md)", fontWeight: 680 }}>
                          {connector.name}
                        </h3>
                        <Badge tone={LIVE_CONNECTOR_STATE_TONE[connector.state]}>
                          {LIVE_CONNECTOR_STATE_LABEL[connector.state]}
                        </Badge>
                      </div>
                      <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>{connector.category}</small>
                    </div>
                  </div>

                  <p style={{ margin: 0, color: "var(--ink-2)", fontSize: "var(--text-sm)", lineHeight: 1.5 }}>
                    {connector.summary}
                  </p>

                  <dl
                    style={{
                      margin: 0,
                      display: "grid",
                      gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
                      gap: 8,
                      padding: "10px 12px",
                      borderRadius: "var(--radius-md)",
                      border: "1px solid var(--line)",
                      background: "var(--subtle)",
                    }}
                  >
                    <div>
                      <dt style={{ color: "var(--muted)", fontSize: "var(--text-2xs)", fontWeight: 600 }}>Checks</dt>
                      <dd style={{ margin: "2px 0 0", color: "var(--ink)", fontSize: "var(--text-xs)", fontWeight: 680 }}>
                        {connector.check_counts.passing}/{connector.check_counts.total} passing
                      </dd>
                    </div>
                    <div>
                      <dt style={{ color: "var(--muted)", fontSize: "var(--text-2xs)", fontWeight: 600 }}>Last test</dt>
                      <dd
                        style={{
                          margin: "2px 0 0",
                          fontSize: "var(--text-xs)",
                          fontWeight: 650,
                          color: connector.last_test_ok === true
                            ? "var(--green-ink)"
                            : connector.last_test_ok === false
                              ? "var(--red-ink)"
                              : "var(--muted)",
                        }}
                      >
                        {connector.last_tested_at
                          ? `${connector.last_test_ok ? "OK" : "Failed"} · ${formatConnectorTimestamp(connector.last_tested_at)}`
                          : "Not tested"}
                      </dd>
                    </div>
                    <div>
                      <dt style={{ color: "var(--muted)", fontSize: "var(--text-2xs)", fontWeight: 600 }}>Last sync</dt>
                      <dd style={{ margin: "2px 0 0", color: "var(--ink)", fontSize: "var(--text-xs)", fontWeight: 650 }}>
                        {formatConnectorTimestamp(connector.last_sync_at)}
                      </dd>
                    </div>
                  </dl>

                  <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6 }}>
                    <Badge tone={schedule?.enabled ? "blue" : "neutral"}>
                      <Clock size={12}/> Schedule: {cadenceLabel}
                    </Badge>
                    {schedule?.enabled && schedule.alert_on_failure && (
                      <Badge tone="amber"><BellRing size={12}/> Failure alerts on</Badge>
                    )}
                  </div>

                  {connector.last_test_ok === false && connector.last_test_error && (
                    <p
                      style={{
                        margin: 0,
                        padding: "8px 10px",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--red-soft)",
                        color: "var(--red-ink)",
                        fontSize: "var(--text-xs)",
                        lineHeight: 1.45,
                      }}
                    >
                      Last probe error: {connector.last_test_error}
                    </p>
                  )}

                  <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8, marginTop: "auto", paddingTop: 4 }}>
                    <Button
                      size="sm"
                      variant={connector.configured ? "default" : "primary"}
                      onClick={() => setActiveProviderId(connector.provider_id)}
                    >
                      <Settings2 size={14}/> Configure & Test
                    </Button>
                    {canManage && connector.configured && (
                      <Button
                        size="sm"
                        variant="primary"
                        loading={isSyncing}
                        onClick={() => quickSync.mutate(connector.provider_id)}
                      >
                        <RefreshCcw size={14}/> Sync Now
                      </Button>
                    )}
                    <Link
                      to={detailPath}
                      className="inline-link"
                      style={{ marginLeft: "auto", fontSize: "var(--text-xs)", display: "inline-flex", alignItems: "center", gap: 2 }}
                    >
                      {connector.provider_id === "mcp" ? "MCP Studio" : "Details"} <ChevronRight size={13}/>
                    </Link>
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </section>
    )}

    {view === "webhooks" && (
      <WebhooksAndAlertsPanel
        canManage={canManage}
        canAlert={canAlert}
        providerOptions={webhookProviderOptions}
        onOpenSlackConfig={() => {
          setView("live");
          setActiveProviderId("slack");
        }}
      />
    )}

    {showDirectory && (
      <section aria-label="Planned Integration Directory">
        {hasLiveCatalog && (
          <div style={{ marginBottom: 12 }}>
            <h2 style={{ margin: 0, fontSize: "var(--text-lg)", fontWeight: 700, letterSpacing: "-0.02em" }}>
              Planned Integration Directory
            </h2>
            <p style={{ margin: "2px 0 0", color: "var(--muted)", fontSize: "var(--text-sm)" }}>
              {directorySource.length} planned directory entries without a live server-side connector yet. These collect no evidence.
            </p>
          </div>
        )}

        <Tabs
          active={tab}
          onChange={value => setTab(value as IntegrationTab)}
          items={hasLiveCatalog
            ? [
                { id: "all", label: "All planned", count: directorySource.length },
                { id: "saved", label: "Saved", count: directorySavedCount },
              ]
            : [
                { id: "all", label: "All", count: directorySource.length },
                { id: "connector", label: "Has a connector", count: directoryWithConnector.length },
                { id: "attention", label: "Needs attention", count: directoryAttention.length },
                { id: "saved", label: "Saved", count: directorySavedCount },
              ]}
        />

        <div className="integration-browse">
          <aside className="integration-groups" aria-label="Integration categories">
            <button className={group === "all" ? "is-active" : ""} aria-pressed={group === "all"} onClick={() => setGroup("all")}>
              <LayoutGrid size={15} aria-hidden="true"/><span>All categories</span><i>{directorySource.length}</i>
            </button>
            {groups.map(([name, total]) => (
              <button key={name} className={group === name ? "is-active" : ""} aria-pressed={group === name} onClick={() => setGroup(name)}>
                {GROUP_ICONS[name] ?? <Blocks size={15}/>}<span>{name}</span><i>{total}</i>
              </button>
            ))}
          </aside>

          <div className="integration-browse__main">
            <div className="integration-toolbar">
              <SearchField value={query} onChange={setQuery} placeholder="Search the directory"/>
              <span className="integration-result-count" aria-live="polite"><b>{visible.length}</b> of {directorySource.length}</span>
              {(query || group !== "all" || tab !== "all") && <Button variant="ghost" size="sm" onClick={clearFilters}>Clear filters</Button>}
            </div>

            {!visible.length ? <Card className="integration-empty"><EmptyState
              icon={<Link2 size={25}/>}
              title={tab === "saved" && directorySavedCount === 0 ? "Nothing saved yet" : "No integrations match"}
              copy={tab === "saved" && directorySavedCount === 0 ? "Save an integration from its card to keep it here." : "Nothing in the directory matches the current search and category."}
              action={<Button onClick={clearFilters}>Browse the whole directory</Button>}
            /></Card> : browsing ? sections.map(section => (
              <section className="integration-group-section" key={section.name}>
                <header className="integration-group-heading">
                  <span className="integration-group-heading__icon" aria-hidden="true">{GROUP_ICONS[section.name]}</span>
                  <h2>{section.name}</h2><span>{section.items.length}</span>
                </header>
                <div className="integration-grid">{section.items.map(card)}</div>
              </section>
            )) : <div className="integration-grid">{visible.map(card)}</div>}
          </div>
        </div>
      </section>
    )}

    <Drawer
      open={Boolean(activeConnector)}
      onClose={() => setActiveProviderId(null)}
      title={activeConnector ? `Configure ${activeConnector.name}` : "Configure connector"}
      width={560}
    >
      {activeConnector && (
        <ConnectorSetupDrawerBody
          key={activeConnector.provider_id}
          connector={activeConnector}
          schedule={scheduleByProvider.get(activeConnector.provider_id)}
          canManage={canManage}
        />
      )}
    </Drawer>
  </Page>;
}

function IntegrationDetail({ id }: { id: string }) {
  const navigate = useNavigate();
  const serverProviderId = toServerProviderId(id);
  const normalizedDirId = toDirectoryId(serverProviderId);
  const directoryEntry = integrations.find(item => item.id === normalizedDirId || item.id === id);
  const providers = useProviders();
  const catalog = useConnectorsCatalog();
  const schedules = useSchedules();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const [apiState, setApiState] = useState<ApiTestState>("idle");
  const [apiMessage, setApiMessage] = useState(
    `Check that this browser can reach the ${PRODUCT_NAME} API. This does not test vendor credentials.`,
  );
  const [setupOpen, setSetupOpen] = useState(false);

  const { state, provider } = connectorState(serverProviderId, providers.data?.providers);
  const catalogEntry = catalog.data?.connectors.find(item => item.provider_id === serverProviderId) ?? null;
  const schedule = schedules.data?.schedules.find(item => item.provider_id === serverProviderId);
  const isAdmin = actorCan(session.data, "connectors:manage");

  if (!directoryEntry && !catalogEntry && !provider) {
    if (catalog.isPending || providers.isPending) {
      return <Page className="integration-detail-page">
        <button className="back-link" onClick={() => navigate("/integrations")}><ArrowLeft size={16}/> Back to integrations</button>
        <Card style={{ padding: 22 }}><SkeletonText lines={5}/></Card>
      </Page>;
    }
    return <Page className="integration-detail-page">
      <button className="back-link" onClick={() => navigate("/integrations")}><ArrowLeft size={16}/> Back to integrations</button>
      <Card className="integration-empty"><EmptyState icon={<CircleAlert size={28}/>} title="Integration not found" copy="This integration is not in the directory."
        action={<Button onClick={() => navigate("/integrations")}>Open the directory</Button>}/></Card>
    </Page>;
  }

  const displayName = directoryEntry?.name ?? catalogEntry?.name ?? provider?.name ?? serverProviderId;
  const displayMark = directoryEntry?.mark ?? displayName.slice(0, 2).toUpperCase();
  const displayColor = directoryEntry?.color ?? "#4f46e5";
  const displayGroupLabel = directoryEntry?.group ?? catalogEntry?.category ?? "Server-managed connector";
  const displayGroupIcon = directoryEntry ? GROUP_ICONS[directoryEntry.group] : <PlugZap size={15}/>;
  const displayCategories = directoryEntry?.categories
    ?? (catalogEntry ? [catalogEntry.category] : (provider?.capabilities ?? []));
  const effectiveState: ConnectorState = provider
    ? state
    : (catalogEntry ? catalogEntry.state : state);

  const testApi = async () => {
    setApiState("pending");
    setApiMessage(`Checking the ${PRODUCT_NAME} API endpoint.`);
    const started = performance.now();
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 5_000);
    try {
      await fetchComplianceHealth({ signal: controller.signal });
      setApiState("success");
      setApiMessage(`${PRODUCT_NAME} API responded in ${Math.max(1, Math.round(performance.now() - started))} ms.`);
    } catch (error) {
      const detail = error instanceof DOMException && error.name === "AbortError"
        ? "Health request timed out after 5 seconds"
        : error instanceof Error ? error.message : "Unknown connection error";
      setApiState("error");
      setApiMessage(`${PRODUCT_NAME} API could not be reached: ${detail}.`);
    } finally {
      window.clearTimeout(timeout);
    }
  };

  return <Page className="integration-detail-page">
    <button className="back-link" onClick={() => navigate("/integrations")}><ArrowLeft size={16}/> Back to integrations</button>
    <div className="integration-hero" style={markStyle({ color: displayColor })}>
      <span className="integration-mark integration-mark--lg" aria-hidden="true">{displayMark}</span>
      <PageHeader
        title={displayName}
        description={catalogEntry?.summary ?? STATE_COPY[effectiveState]}
        actions={<>
          <Button onClick={testApi} loading={apiState === "pending"}><RefreshCcw size={16}/> Test API</Button>
          {catalogEntry && (
            <Button onClick={() => setSetupOpen(true)}><Settings2 size={16}/> Configure & Test</Button>
          )}
          {(provider || catalogEntry) && (isAdmin
            ? <Button variant="primary" onClick={() => navigate("/admin/connectors")}><KeyRound size={16}/> Manage credentials</Button>
            : <Tooltip label="An admin manages connector credentials"><Button variant="primary" disabled><KeyRound size={16}/> Manage credentials</Button></Tooltip>)}
        </>}
      >
        <div className="integration-detail-status"><IntegrationStatus state={effectiveState}/><span>{displayGroupIcon}{displayGroupLabel}</span></div>
      </PageHeader>
    </div>

    {effectiveState === "check_failed" && <div className="prg-banner prg-banner--error" role="alert">
      <span className="prg-banner__icon"><CircleAlert size={17}/></span>
      <span className="prg-banner__copy"><strong>The last real run could not collect evidence</strong><small>The failure is recorded as evidence. Review the stored credentials, then run the checks again.</small></span>
    </div>}

    <section className="integration-detail-grid"><div className="integration-detail-main">
      {provider ? <ProviderCard provider={provider}/> : catalogEntry ? <Card className="prg-card integration-provider">
        <header className="prg-card__header"><div><h2>Connector</h2><p>{catalogEntry.category}</p></div><IntegrationStatus state={catalogEntry.state}/></header>
        <div className="prg-card__body">
          <dl className="detail-list">
            <div><dt>Authentication</dt><dd>{formatAuthKind(catalogEntry.auth_kind)}</dd></div>
            <div><dt>Read-only scopes</dt><dd>{catalogEntry.required_scopes.length ? catalogEntry.required_scopes.join(", ") : "None"}</dd></div>
          </dl>
          <h3>Registered checks</h3>
          <div className="prg-rows">{catalogEntry.check_modules.map(module => <div className="simple-row" key={module}>
            <ListChecks size={17}/><span><code>{module}</code></span>
            <Link to="/monitoring" className="text-action">View recorded runs<ChevronRight size={14}/></Link>
          </div>)}</div>
          <a className="inline-link" href={catalogEntry.docs_url} target="_blank" rel="noreferrer">Vendor API documentation <ExternalLink size={14}/></a>
        </div>
      </Card> : <Card className="prg-card integration-none">
        <header className="prg-card__header"><div><h2>No connector yet</h2><p>Listed in the directory only</p></div><IntegrationStatus state={effectiveState}/></header>
        <div className="prg-card__body">
          <p>{effectiveState === "checking" ? STATE_COPY.checking : `${displayName} is listed so the directory can be browsed. ${PRODUCT_NAME} has no server-side connector for it, so no evidence is collected and no setup is possible yet.`}</p>
          <Link to="/knowledge" className="inline-link">See which providers have a connector<ChevronRight size={14}/></Link>
        </div>
      </Card>}
      <Card className={`prg-card integration-api-check integration-api-check--${apiState}`}>
        <header className="prg-card__header">
          <span className="integration-api-check__icon" aria-hidden="true">{apiState === "success" ? <CheckCircle2 size={18}/> : apiState === "error" ? <CircleAlert size={18}/> : <ServerCog size={18}/>}</span>
          <div><h2>{PRODUCT_NAME} API diagnostics</h2><p>This checks the platform API, not third-party credentials.</p></div>
        </header>
        <div className="prg-card__body">
          <p className="integration-api-check__message" aria-live="polite">{apiMessage}</p>
          <Button onClick={testApi} loading={apiState === "pending"}><RefreshCcw size={16}/> Test /api/health</Button>
        </div>
      </Card>
    </div>
    <aside><Card className="prg-card connection-card">
      <header className="prg-card__header"><div><h2>What it collects</h2><p>{catalogEntry || provider ? "Server-side connector metadata" : "From the directory entry"}</p></div></header>
      <div className="prg-card__body">
        <div className="chip-stack">{displayCategories.map(item => <Badge key={item}>{item}</Badge>)}</div>
        <dl className="prg-facts">
          <div><dt>Categories</dt><dd>{displayCategories.length ? displayCategories.join(", ") : "General"}</dd></div>
          <div><dt>Credential handling</dt><dd>{provider || catalogEntry ? "Stored server side, encrypted per workspace" : "Not applicable"}</dd></div>
          <div><dt>Connector</dt><dd>{provider ? `${provider.registered_check_modules.length} registered check${provider.registered_check_modules.length === 1 ? "" : "s"}` : catalogEntry ? `${catalogEntry.check_modules.length} registered check${catalogEntry.check_modules.length === 1 ? "" : "s"}` : "None"}</dd></div>
        </dl>
      </div>
    </Card></aside></section>

    <Drawer
      open={setupOpen && Boolean(catalogEntry)}
      onClose={() => setSetupOpen(false)}
      title={catalogEntry ? `Configure ${catalogEntry.name}` : "Configure connector"}
      width={560}
    >
      {catalogEntry && (
        <ConnectorSetupDrawerBody
          key={catalogEntry.provider_id}
          connector={catalogEntry}
          schedule={schedule}
          canManage={isAdmin}
        />
      )}
    </Drawer>
  </Page>;
}

function ProviderCard({ provider }: { provider: IntegrationProvider }) {
  return <Card className="prg-card integration-provider">
    <header className="prg-card__header"><div><h2>Connector</h2><p>Server-side, read-only access to {provider.vendor}</p></div><IntegrationStatus state={provider.state}/></header>
    <div className="prg-card__body">
      <dl className="detail-list">
        <div><dt>Vendor</dt><dd>{provider.vendor}</dd></div>
        <div><dt>Authentication</dt><dd>{formatAuthKind(provider.auth)}</dd></div>
        <div><dt>Configuration needed</dt><dd>{provider.required_config.length ? provider.required_config.join(", ") : "None"}</dd></div>
        <div><dt>Read-only scopes</dt><dd>{provider.required_scopes.length ? provider.required_scopes.join(", ") : "None"}</dd></div>
      </dl>
      <h3>Registered checks</h3>
      {provider.registered_check_modules.length === 0
        ? <p className="quiet-empty">No check module is registered for this provider.</p>
        : <div className="prg-rows">{provider.registered_check_modules.map(module => <div className="simple-row" key={module}>
            <ListChecks size={17}/><span><code>{module}</code></span>
            <Link to="/monitoring" className="text-action">View recorded runs<ChevronRight size={14}/></Link>
          </div>)}</div>}
      <a className="inline-link" href={provider.docs_url} target="_blank" rel="noreferrer">Vendor API documentation <ExternalLink size={14}/></a>
    </div>
  </Card>;
}
