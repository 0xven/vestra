import { actorCan } from "../../lib/permissions";
import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Clock, LockKeyhole, PlugZap, RefreshCcw, Save, Trash2, Zap } from "lucide-react";
import {
  AppApiError, appQueryKeys, connectorQueryKeys, ConnectorStatus,
  clearConnectorCredentials, fetchConnectorStatus, fetchSession, setConnectorCredentials,
} from "../../lib/appApi";
import { complianceQueryKeys } from "../../lib/complianceApi";
import {
  connectorsV2QueryKeys, fetchConnectorsCatalog, formatConnectorTimestamp,
  syncConnectorNow, testConnectorConnection,
} from "../../lib/connectorsV2Api";
import type {
  ConnectorCatalogItem, ConnectorSyncResponse, ConnectorTestResponse,
} from "../../lib/connectorsV2Api";
import {
  SYNC_CADENCE_LABELS, SYNC_CADENCE_OPTIONS, fetchIntegrationSchedules,
  integrationOpsQueryKeys, saveIntegrationSchedule,
} from "../../lib/integrationOpsApi";
import type { IntegrationSchedule, SyncCadence } from "../../lib/integrationOpsApi";
import {
  Badge, Button, Card, EmptyState, KpiTile, Page, PageHeader, SearchField, SegmentedControl, SkeletonText, Switch, useToast,
} from "../../components/ui";
import { PRODUCT_NAME } from "../../lib/brand";
import { AdminRefusal } from "./AdminRefusal";

interface FallbackField {
  name: string;
  label: string;
  placeholder: string;
  required: boolean;
}

const PROVIDER_LABELS: Record<string, string> = {
  entra: "Microsoft Entra ID",
  github: "GitHub",
  cloudflare: "Cloudflare",
  aws: "Amazon Web Services",
  okta: "Okta",
  gws: "Google Workspace",
  jira: "Jira",
  slack: "Slack",
};

const PROVIDER_CONFIG_FIELDS: Record<string, FallbackField[]> = {
  entra: [
    { name: "tenant_id", label: "Directory (tenant) ID", placeholder: "00000000-0000-0000-0000-000000000000", required: true },
    { name: "client_id", label: "Application (client) ID", placeholder: "11111111-1111-1111-1111-111111111111", required: true },
  ],
  github: [
    { name: "organization", label: "GitHub organization", placeholder: "acme-corp", required: true },
  ],
  cloudflare: [],
  aws: [
    { name: "region", label: "AWS region", placeholder: "us-east-1", required: true },
    { name: "access_key_id", label: "Access key ID", placeholder: "AKIAIOSFODNN7EXAMPLE", required: true },
    { name: "account_id", label: "AWS account ID (optional)", placeholder: "123456789012", required: false },
  ],
  okta: [
    { name: "domain", label: "Okta domain", placeholder: "acme.okta.com", required: true },
  ],
  gws: [
    { name: "customer_id", label: "Customer ID", placeholder: "my_customer", required: true },
  ],
  jira: [
    { name: "site_url", label: "Jira site URL", placeholder: "https://acme.atlassian.net", required: true },
    { name: "email", label: "Atlassian account email", placeholder: "compliance-bot@acme.com", required: true },
    { name: "project_key", label: "Project key", placeholder: "CHG", required: true },
  ],
  slack: [
    { name: "channel_id", label: "Alert channel ID", placeholder: "C0123456789", required: true },
  ],
};

const SECRET_LABELS: Record<string, string> = {
  entra: "Client secret",
  github: "GitHub token",
  cloudflare: "Cloudflare API token",
  aws: "Secret access key",
  okta: "Okta API token",
  gws: "OAuth 2.0 access token",
  jira: "Jira API token",
  slack: "Bot user OAuth token",
  mcp: "External MCP server token",
};

type AdminStatusFilter = "all" | "configured" | "unconfigured" | "attention";

function humanizeProviderId(providerId: string): string {
  return providerId
    .split(/[_-]+/)
    .filter(Boolean)
    .map(part => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function ProviderCard({
  status,
  catalogItem,
  schedule,
}: {
  status: ConnectorStatus;
  catalogItem: ConnectorCatalogItem | undefined;
  schedule: IntegrationSchedule | undefined;
}) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [config, setConfig] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(status.config).map(([key, value]) => [key, String(value ?? "")])),
  );
  const [secretDraft, setSecretDraft] = useState("");
  const [replacing, setReplacing] = useState(!status.secret_set);
  const [liveProbe, setLiveProbe] = useState<ConnectorTestResponse | null>(null);
  const [liveSync, setLiveSync] = useState<ConnectorSyncResponse | null>(null);
  const [cadence, setCadence] = useState<SyncCadence>(schedule?.cadence ?? "manual");
  const [alertOnFailure, setAlertOnFailure] = useState<boolean>(schedule?.alert_on_failure ?? true);

  useEffect(() => {
    setCadence(schedule?.cadence ?? "manual");
    setAlertOnFailure(schedule?.alert_on_failure ?? true);
  }, [schedule?.cadence, schedule?.alert_on_failure]);

  const fields = catalogItem
    ? catalogItem.config_fields.map(field => ({
        name: field.name,
        label: field.label,
        placeholder: field.placeholder,
        required: field.required,
      }))
    : (PROVIDER_CONFIG_FIELDS[status.provider_id] ?? []);

  const label = catalogItem?.name ?? PROVIDER_LABELS[status.provider_id] ?? humanizeProviderId(status.provider_id);
  const secretLabel = SECRET_LABELS[status.provider_id] ?? catalogItem?.secret_fields[0]?.label ?? "Secret credential";

  const hasUnsavedConfig = fields.some(
    field => (config[field.name] ?? "").trim() !== String(status.config[field.name] ?? "").trim(),
  );
  const hasUnsavedSecret = replacing && secretDraft.trim().length > 0;
  const requiredConfigFilled = fields
    .filter(field => field.required)
    .every(field => Boolean(String(status.config[field.name] ?? "").trim()));
  const canSyncSaved = status.secret_set && requiredConfigFilled;

  const invalidateAll = () => {
    void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
    void queryClient.invalidateQueries({ queryKey: connectorsV2QueryKeys.catalog });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.integrations });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeys.dashboard });
  };

  const save = useMutation({
    // Deliberately only ever sends "omit secret" (leave alone) or a real
    // value (set), never the empty-string clear path. Clearing a secret goes
    // through the Clear button below instead.
    mutationFn: () => setConnectorCredentials(status.provider_id, {
      config: Object.fromEntries(Object.entries(config).map(([key, value]) => [key, value.trim()])),
      ...(replacing && secretDraft.trim() ? { secret: secretDraft.trim() } : {}),
    }),
    onSuccess: () => {
      invalidateAll();
      setSecretDraft("");
      setReplacing(false);
      setLiveProbe(null);
      toast.push({
        title: `${label} credentials saved`,
        body: "Saved on server. Run Test Connection or Sync Now to verify access.",
        tone: "success",
      });
    },
    onError: error => toast.push({
      title: "Could not save", body: error instanceof AppApiError ? error.message : "The change was refused", tone: "error",
    }),
  });

  const clear = useMutation({
    mutationFn: () => clearConnectorCredentials(status.provider_id),
    onSuccess: () => {
      invalidateAll();
      setConfig({});
      setSecretDraft("");
      setLiveProbe(null);
      setLiveSync(null);
      setReplacing(true);
      toast.push({ title: `${label} credentials cleared`, tone: "success" });
    },
    onError: error => toast.push({
      title: "Could not clear", body: error instanceof AppApiError ? error.message : "The change was refused", tone: "error",
    }),
  });

  const testConn = useMutation({
    mutationFn: () => {
      const body: { config?: Record<string, string>; secret?: string } = {};
      if (hasUnsavedConfig || hasUnsavedSecret || !status.secret_set) {
        if (fields.length > 0) {
          body.config = Object.fromEntries(
            Object.entries(config).map(([key, value]) => [key, value.trim()]),
          );
        }
        if (hasUnsavedSecret) {
          body.secret = secretDraft.trim();
        }
      }
      return testConnectorConnection(status.provider_id, body);
    },
    onSuccess: result => {
      setLiveProbe(result);
      if (result.tested_saved_credentials) {
        void queryClient.invalidateQueries({ queryKey: connectorsV2QueryKeys.catalog });
        void queryClient.invalidateQueries({ queryKey: connectorQueryKeys.status });
      }
      toast.push({
        title: result.test.ok ? `${label} connection verified` : `${label} connection test failed`,
        body: result.test.message,
        tone: result.test.ok ? "success" : "error",
      });
    },
    onError: error => toast.push({
      title: `Could not test ${label}`,
      body: error instanceof AppApiError ? error.message : "The connection probe failed.",
      tone: "error",
    }),
  });

  const syncNow = useMutation({
    mutationFn: () => syncConnectorNow(status.provider_id, "live"),
    onSuccess: result => {
      setLiveSync(result);
      invalidateAll();
      toast.push({
        title: `${label} sync finished`,
        body: `${result.counts.pass} pass, ${result.counts.fail} fail, ${result.counts.check_failed} check failed (${result.snapshots_recorded} snapshot${result.snapshots_recorded === 1 ? "" : "s"}).`,
        tone: result.has_errors ? "warning" : "success",
      });
    },
    onError: error => toast.push({
      title: `Could not sync ${label}`,
      body: error instanceof AppApiError ? error.message : "The sync request failed.",
      tone: "error",
    }),
  });

  const updateSchedule = useMutation({
    mutationFn: () => saveIntegrationSchedule(status.provider_id, {
      cadence,
      enabled: cadence !== "manual",
      alert_on_failure: alertOnFailure,
    }),
    onSuccess: result => {
      void queryClient.invalidateQueries({ queryKey: integrationOpsQueryKeys.schedules });
      toast.push({
        title: `${label} schedule updated`,
        body: result.schedule.enabled
          ? `Scheduled ${SYNC_CADENCE_LABELS[result.schedule.cadence].toLowerCase()}.`
          : "Manual runs only.",
        tone: "success",
      });
    },
    onError: error => toast.push({
      title: "Could not update schedule",
      body: error instanceof AppApiError ? error.message : "The schedule request failed.",
      tone: "error",
    }),
  });

  const lastTestedAt = liveProbe?.test.checked_at ?? catalogItem?.last_tested_at ?? null;
  const lastTestOk = liveProbe ? liveProbe.test.ok : (catalogItem?.last_test_ok ?? null);
  const lastTestError = liveProbe ? liveProbe.test.error : (catalogItem?.last_test_error ?? null);
  const lastSyncAt = liveSync?.run?.started_at ?? catalogItem?.last_sync_at ?? null;

  let badgeLabel = "Not configured";
  let badgeTone: "neutral" | "amber" | "green" | "red" | "blue" = "neutral";
  if (!status.secret_set) {
    badgeLabel = "Not configured";
    badgeTone = "neutral";
  } else if (catalogItem?.state === "check_failed") {
    badgeLabel = "Check failed";
    badgeTone = "red";
  } else if (catalogItem?.state === "verified") {
    badgeLabel = "Verified";
    badgeTone = "green";
  } else if (lastTestOk === true) {
    badgeLabel = "Test passed";
    badgeTone = "blue";
  } else if (lastTestOk === false) {
    badgeLabel = "Test failed";
    badgeTone = "red";
  } else {
    badgeLabel = "Saved (unverified)";
    badgeTone = "amber";
  }

  const secretFieldId = `${status.provider_id}-secret`;
  const cadenceFieldId = `${status.provider_id}-cadence`;

  return <Card className={`admin-connector-card${status.secret_set ? " is-configured" : ""}`}>
    <header className="admin-connector-card__head">
      <span className="admin-connector-card__icon" aria-hidden="true"><PlugZap size={18}/></span>
      <div>
        <h3>{label}</h3>
        <p>
          {catalogItem?.category
            ? `${catalogItem.category} (${catalogItem.check_modules.length} check${catalogItem.check_modules.length === 1 ? "" : "s"})`
            : `${secretLabel}${fields.length ? ` and ${fields.length} setting${fields.length === 1 ? "" : "s"}` : ""}`}
        </p>
      </div>
      <Badge tone={badgeTone}>{badgeLabel}</Badge>
    </header>
    <div className="form-grid ws-form admin-connector-card__body">
      {fields.map(field => <label key={field.name} className="span-2">
        {field.label}{field.required ? "" : " (optional)"}
        <input
          value={config[field.name] ?? ""}
          placeholder={field.placeholder}
          onChange={event => setConfig({ ...config, [field.name]: event.target.value })}
        />
      </label>)}
      <label htmlFor={secretFieldId} className="span-2">{secretLabel}
        {replacing
          ? <input id={secretFieldId} type="password" autoComplete="off" value={secretDraft} onChange={event => setSecretDraft(event.target.value)}
              placeholder={status.secret_set ? "Enter a new value to replace the saved one" : "Stored server-side after you save"}/>
          : <div className="admin-connector-masked">
              <LockKeyhole size={15} aria-hidden="true"/>
              <span>{status.secret_hint ? `••••••${status.secret_hint}` : "Not set"}</span>
              <Button variant="default" size="sm" onClick={() => setReplacing(true)}>Replace</Button>
            </div>}
      </label>
      {replacing && status.secret_set && <button type="button" className="text-action admin-connector-keep span-2" onClick={() => { setReplacing(false); setSecretDraft(""); }}>
        Keep the saved value
      </button>}

      <div
        className="span-2"
        style={{
          padding: "10px 12px",
          borderRadius: "var(--radius-md)",
          border: "1px solid var(--line)",
          background: "var(--subtle)",
          display: "grid",
          gap: 8,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
          <label htmlFor={cadenceFieldId} style={{ margin: 0, fontSize: "var(--text-xs)", fontWeight: 620, color: "var(--ink)" }}>
            Sync schedule
          </label>
          <span style={{ fontSize: "var(--text-2xs)", color: "var(--muted)" }}>
            {schedule?.enabled && schedule.next_run_at
              ? `Next: ${formatConnectorTimestamp(schedule.next_run_at)}`
              : "Manual only"}
          </span>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
          <select
            id={cadenceFieldId}
            value={cadence}
            onChange={event => setCadence(event.target.value as SyncCadence)}
            style={{ flex: "1 1 130px", minHeight: 34 }}
          >
            {SYNC_CADENCE_OPTIONS.map(option => (
              <option key={option.value} value={option.value}>{option.label}</option>
            ))}
          </select>
          <Button size="sm" loading={updateSchedule.isPending} onClick={() => updateSchedule.mutate()}>
            <Clock size={14}/> Update schedule
          </Button>
        </div>
        <Switch
          checked={alertOnFailure}
          onChange={setAlertOnFailure}
          label="Alert on failure"
        />
      </div>

      <div
        className="span-2"
        aria-live="polite"
        style={{
          padding: "10px 12px",
          borderRadius: "var(--radius-md)",
          border: "1px solid var(--line)",
          background: "var(--subtle)",
          display: "grid",
          gap: 6,
          fontSize: "var(--text-xs)",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
          <span style={{ color: "var(--muted)", fontWeight: 600 }}>Last test</span>
          <span
            style={{
              fontWeight: 620,
              color: lastTestOk === true
                ? "var(--green-ink)"
                : lastTestOk === false
                  ? "var(--red-ink)"
                  : "var(--muted)",
            }}
          >
            {lastTestedAt
              ? `${lastTestOk ? "Passed" : "Failed"} · ${formatConnectorTimestamp(lastTestedAt)}${liveProbe ? ` (${liveProbe.test.latency_ms} ms)` : ""}`
              : "Not tested yet"}
          </span>
        </div>

        <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
          <span style={{ color: "var(--muted)", fontWeight: 600 }}>Last live sync</span>
          <span style={{ color: "var(--ink)", fontWeight: 620 }}>
            {formatConnectorTimestamp(lastSyncAt)}
          </span>
        </div>

        {liveProbe && (
          <p
            style={{
              margin: "2px 0 0",
              color: liveProbe.test.ok ? "var(--green-ink)" : "var(--red-ink)",
              lineHeight: 1.45,
            }}
          >
            {liveProbe.test.message}{" "}
            <span style={{ color: "var(--muted)" }}>
              ({liveProbe.tested_saved_credentials ? "saved credentials" : "unsaved draft"})
            </span>
          </p>
        )}

        {!liveProbe && lastTestOk === false && lastTestError && (
          <p style={{ margin: "2px 0 0", color: "var(--red-ink)", lineHeight: 1.45 }}>
            Error: {lastTestError}
          </p>
        )}

        {liveSync && (
          <p style={{ margin: "2px 0 0", color: "var(--ink-2)", lineHeight: 1.45 }}>
            {liveSync.is_demo ? "Demo sample sync" : "Live sync"}: {liveSync.counts.pass} pass, {liveSync.counts.fail} fail, {liveSync.counts.check_failed} check failed ({liveSync.snapshots_recorded} snapshot{liveSync.snapshots_recorded === 1 ? "" : "s"}).
          </p>
        )}
      </div>
    </div>
    <footer className="admin-connector-actions" style={{ flexWrap: "wrap" }}>
      {status.secret_set && <Button variant="ghost" size="sm" className="ws-danger-ghost" loading={clear.isPending} onClick={() => {
        if (window.confirm(`Clear ${label} credentials? Checks for this provider will fail until reconfigured.`)) clear.mutate();
      }}><Trash2 size={15}/> Clear</Button>}
      <Button
        variant="default"
        size="sm"
        loading={testConn.isPending}
        onClick={() => testConn.mutate()}
        style={{ marginRight: "auto" }}
      >
        <Zap size={15}/> Test Connection
      </Button>
      <Button
        variant="default"
        size="sm"
        loading={syncNow.isPending}
        disabled={!canSyncSaved}
        onClick={() => syncNow.mutate()}
      >
        <RefreshCcw size={15}/> Sync Now
      </Button>
      <Button variant="primary" size="sm" loading={save.isPending} onClick={() => save.mutate()}>
        <Save size={15}/> Save
      </Button>
    </footer>
  </Card>;
}

export function AdminConnectorsPage() {
  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState<AdminStatusFilter>("all");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const isAdmin = actorCan(session.data, "connectors:manage");
  const status = useQuery({ queryKey: connectorQueryKeys.status, queryFn: fetchConnectorStatus });
  const catalog = useQuery({
    queryKey: connectorsV2QueryKeys.catalog,
    queryFn: fetchConnectorsCatalog,
    retry: false,
  });
  const schedules = useQuery({
    queryKey: integrationOpsQueryKeys.schedules,
    queryFn: fetchIntegrationSchedules,
    retry: false,
  });

  const catalogById = useMemo(
    () => new Map((catalog.data?.connectors ?? []).map(item => [item.provider_id, item])),
    [catalog.data],
  );
  const scheduleById = useMemo(
    () => new Map((schedules.data?.schedules ?? []).map(item => [item.provider_id, item])),
    [schedules.data],
  );

  // Prefer the dynamic server catalog when available, with graceful fallback
  // to `/api/v1/admin/connectors` when the catalog endpoint is unavailable.
  const connectors = useMemo<ConnectorStatus[]>(() => {
    const statusRows = status.data?.connectors ?? [];
    const statusById = new Map(statusRows.map(row => [row.provider_id, row]));
    const catalogItems = catalog.data?.connectors ?? [];
    if (catalogItems.length === 0) return statusRows;
    return catalogItems.map(item => statusById.get(item.provider_id) ?? {
      provider_id: item.provider_id,
      config: item.config,
      secret_set: item.secret_set,
      secret_hint: item.secret_hint ? item.secret_hint.slice(-4) : null,
    });
  }, [catalog.data, status.data]);

  const categories = useMemo(() => {
    const seen = new Set<string>();
    for (const row of connectors) {
      const cat = catalogById.get(row.provider_id)?.category;
      if (cat) seen.add(cat);
    }
    return [...seen].sort((a, b) => a.localeCompare(b));
  }, [catalogById, connectors]);

  const statusCounts = useMemo(() => {
    const categoryFiltered = categoryFilter === "all"
      ? connectors
      : connectors.filter(row => catalogById.get(row.provider_id)?.category === categoryFilter);
    return {
      all: categoryFiltered.length,
      configured: categoryFiltered.filter(row => row.secret_set).length,
      unconfigured: categoryFiltered.filter(row => !row.secret_set).length,
      attention: categoryFiltered.filter(row => {
        const item = catalogById.get(row.provider_id);
        return item?.state === "check_failed" || item?.last_test_ok === false;
      }).length,
    };
  }, [catalogById, categoryFilter, connectors]);

  const filteredConnectors = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return connectors.filter(row => {
      const item = catalogById.get(row.provider_id);
      if (categoryFilter !== "all" && item?.category !== categoryFilter) return false;
      if (statusFilter === "configured" && !row.secret_set) return false;
      if (statusFilter === "unconfigured" && row.secret_set) return false;
      if (statusFilter === "attention" && item?.state !== "check_failed" && item?.last_test_ok !== false) return false;
      if (!needle) return true;
      const displayName = item?.name ?? PROVIDER_LABELS[row.provider_id] ?? humanizeProviderId(row.provider_id);
      const haystack = `${displayName} ${row.provider_id} ${item?.category ?? ""} ${(item?.check_modules ?? []).join(" ")}`.toLowerCase();
      return haystack.includes(needle);
    });
  }, [catalogById, categoryFilter, connectors, search, statusFilter]);

  if (!session.isPending && !isAdmin) {
    return <AdminRefusal title="Connectors"/>;
  }

  const configured = connectors.filter(row => row.secret_set).length;
  const verifiedOrTested = connectors.filter(row => {
    const item = catalogById.get(row.provider_id);
    return item?.state === "verified" || item?.last_test_ok === true;
  }).length;
  const scheduledCount = connectors.filter(row => scheduleById.get(row.provider_id)?.enabled).length;
  const totalLiveProviders = catalog.data?.total_live_providers ?? connectors.length;
  const loading = status.isPending && catalog.isPending;
  const hasFilters = search.trim() !== "" || categoryFilter !== "all" || statusFilter !== "all";

  return <Page className="admin-page ws-page admin-connectors-page">
    <PageHeader
      eyebrow="Administration"
      title="Connectors"
      description={
        totalLiveProviders > 0
          ? `Credentials, live connection probes, and sync schedules for all ${totalLiveProviders} server-backed ${PRODUCT_NAME} connectors.`
          : `Credentials, live connection probes, and sync schedules for server-backed ${PRODUCT_NAME} connectors.`
      }
    />
    {status.isError && !catalog.data && <Card className="policy-error ws-error" role="alert">
      <span><strong>Could not load connector credentials</strong><small>{status.error instanceof AppApiError ? status.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => status.refetch()}>Retry</Button>
    </Card>}
    {loading
      ? <div className="admin-connector-grid">{[0, 1, 2, 3].map(index => <Card key={index} className="admin-connector-card is-skeleton"><SkeletonText lines={5}/></Card>)}</div>
      : <>
          <div className="kpi-grid kpi-grid--3">
            <KpiTile label="Providers with credentials" value={`${configured} of ${connectors.length}`} icon={<PlugZap size={15}/>}
              hint="Saved credentials only. Run Test Connection or Sync Now to verify." tone={configured ? "amber" : "neutral"}/>
            <KpiTile label="Live verified or tested" value={`${verifiedOrTested} of ${connectors.length}`} icon={<CheckCircle2 size={15}/>}
              hint="Passed a live connection test or real check run" tone={verifiedOrTested ? "green" : "neutral"}/>
            <KpiTile label="Scheduled or unconfigured" value={`${scheduledCount} scheduled · ${connectors.length - configured} unconfigured`} icon={<LockKeyhole size={15}/>}
              hint="Configure credentials and cadence per provider below" tone={connectors.length - configured ? "amber" : "green"}/>
          </div>

          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 10,
              marginBottom: 16,
            }}
          >
            <SearchField
              value={search}
              onChange={setSearch}
              placeholder="Search connectors, categories, or checks"
            />
            {categories.length > 0 && (
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <span className="visually-hidden">Filter connectors by category</span>
                <select
                  aria-label="Filter connectors by category"
                  value={categoryFilter}
                  onChange={event => setCategoryFilter(event.target.value)}
                  style={{
                    height: 36,
                    padding: "0 10px",
                    border: "1px solid var(--line-strong)",
                    borderRadius: "var(--radius-sm)",
                    background: "var(--surface)",
                    color: "var(--ink)",
                    font: "inherit",
                    fontSize: "var(--text-sm)",
                  }}
                >
                  <option value="all">All categories</option>
                  {categories.map(category => (
                    <option key={category} value={category}>{category}</option>
                  ))}
                </select>
              </label>
            )}
            <SegmentedControl<AdminStatusFilter>
              label="Filter connectors by status"
              value={statusFilter}
              onChange={setStatusFilter}
              options={[
                { id: "all", label: "All", count: statusCounts.all },
                { id: "configured", label: "Configured", count: statusCounts.configured },
                { id: "unconfigured", label: "Unconfigured", count: statusCounts.unconfigured },
                { id: "attention", label: "Needs attention", count: statusCounts.attention },
              ]}
            />
            <span className="integration-result-count" aria-live="polite" style={{ marginLeft: "auto" }}>
              <b>{filteredConnectors.length}</b> of {connectors.length}
            </span>
            {hasFilters && (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setSearch("");
                  setCategoryFilter("all");
                  setStatusFilter("all");
                }}
              >
                Clear filters
              </Button>
            )}
          </div>

          {filteredConnectors.length === 0 ? (
            <Card style={{ padding: 24 }}>
              <EmptyState
                icon={<PlugZap size={24}/>}
                title="No connectors match"
                copy="Clear your search, category, or status filter to view all server-backed connectors."
                action={
                  <Button
                    onClick={() => {
                      setSearch("");
                      setCategoryFilter("all");
                      setStatusFilter("all");
                    }}
                  >
                    Show all connectors
                  </Button>
                }
              />
            </Card>
          ) : (
            <div className="admin-connector-grid">
              {filteredConnectors.map(row => (
                <ProviderCard
                  key={row.provider_id}
                  status={row}
                  catalogItem={catalogById.get(row.provider_id)}
                  schedule={scheduleById.get(row.provider_id)}
                />
              ))}
            </div>
          )}
        </>}
  </Page>;
}
