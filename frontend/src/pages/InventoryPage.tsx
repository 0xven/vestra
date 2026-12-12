import { actorCan } from "../lib/permissions";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  Bug, CircleAlert, CircleCheck, Cloud, Database, Download, Eye, Globe2, History, Laptop, LockKeyhole,
  Network, Pencil, Plus, Server, ShieldAlert, ShieldCheck, Trash2, X,
} from "lucide-react";
import { AppApiError, appQueryKeys, complianceQueryKeysV2, fetchControls, fetchSession } from "../lib/appApi";
import {
  ASSET_KIND_LABELS, ASSET_STATE_LABELS, createAsset, deleteAsset, ENVIRONMENT_LABELS, fetchAssets,
  linkAssetControl, programQueryKeys, reviewAsset, RISK_LEVEL_LABELS, setAssetScope, unlinkAssetControl, updateAsset,
} from "../lib/programApi";
import type { Asset, AssetEnvironment, AssetKind, AssetState, RiskLevel } from "../lib/programApi";
import {
  Badge, Button, Card, DataTable, Drawer, EmptyState, EventTimeline, FilterButton, KpiTile, Modal, Page,
  PageHeader, Pagination, SearchField, SkeletonText, Status, Tabs, Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const RISK_TONE: Record<RiskLevel, "red" | "amber" | "blue" | "neutral"> = {
  critical: "red", high: "amber", medium: "blue", low: "neutral",
};
const STATE_STATE: Record<AssetState, "passing" | "failing" | "draft"> = {
  healthy: "passing", needs_attention: "failing", out_of_scope: "draft",
};

interface Draft {
  name: string; kind: AssetKind; environment: AssetEnvironment; source: string; description: string;
  owner_user_id: string; criticality: RiskLevel; internet_facing: boolean; encryption_confirmed: boolean;
}
const emptyDraft: Draft = {
  name: "", kind: "application", environment: "production", source: "", description: "", owner_user_id: "",
  criticality: "medium", internet_facing: false, encryption_confirmed: false,
};

function shortDate(value: string | null) {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function AssetGlyph({ kind }: { kind: AssetKind }) {
  if (kind === "cloud_account") return <Cloud size={16}/>;
  if (kind === "database") return <Database size={16}/>;
  if (kind === "endpoint") return <Laptop size={16}/>;
  if (kind === "domain") return <Globe2 size={16}/>;
  if (kind === "network") return <Network size={16}/>;
  return <Server size={16}/>;
}

function exportRows(filename: string, rows: string[][]) {
  const csv = rows.map(row => row.map(cell => `"${cell.replaceAll('"', '""')}"`).join(",")).join("\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function InventoryPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState("all");
  const [productionOnly, setProductionOnly] = useState(false);
  const [highRiskOnly, setHighRiskOnly] = useState(false);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [form, setForm] = useState<{ mode: "create" | "edit"; draft: Draft } | null>(null);
  const [scoping, setScoping] = useState<Asset | null>(null);
  const [note, setNote] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const data = useQuery({ queryKey: programQueryKeys.assets, queryFn: fetchAssets });
  const controls = useQuery({ queryKey: complianceQueryKeysV2.controls, queryFn: () => fetchControls() });

  const assets = data.data?.assets ?? [];
  const selected = assets.find(asset => asset.id === selectedId) ?? null;
  const mayAuthor = actorCan(session.data, "assets:write");

  const refresh = () => void queryClient.invalidateQueries({ queryKey: programQueryKeys.assets });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const save = useMutation({
    mutationFn: (input: { mode: "create" | "edit"; draft: Draft }) => {
      const payload = { ...input.draft, name: input.draft.name.trim(), owner_user_id: input.draft.owner_user_id || null };
      return input.mode === "create" ? createAsset(payload) : updateAsset(selected!.id, payload);
    },
    onSuccess: (result, input) => {
      refresh();
      setForm(null);
      setSelectedId(result.asset.id);
      toast.push({ title: input.mode === "create" ? `${result.asset.name} added to the inventory` : "Asset saved", tone: "success" });
    },
    onError: failed,
  });

  const review = useMutation({
    mutationFn: (asset: Asset) => reviewAsset(asset.id),
    onSuccess: result => { refresh(); toast.push({ title: `Review recorded for ${result.asset.name}`, tone: "success" }); },
    onError: failed,
  });

  const scope = useMutation({
    mutationFn: (input: { asset: Asset; inScope: boolean; note?: string }) => setAssetScope(input.asset.id, input.inScope, input.note ?? ""),
    onSuccess: (result) => {
      refresh();
      setScoping(null);
      setNote("");
      toast.push({ title: result.asset.in_scope ? `${result.asset.name} returned to scope` : `${result.asset.name} taken out of scope`, tone: "success" });
    },
    onError: failed,
  });

  const link = useMutation({
    mutationFn: (input: { id: number; control: string; unlink?: boolean }) => input.unlink
      ? unlinkAssetControl(input.id, input.control) : linkAssetControl(input.id, input.control),
    onSuccess: refresh,
    onError: failed,
  });

  const remove = useMutation({
    mutationFn: (asset: Asset) => deleteAsset(asset.id),
    onSuccess: (_result, asset) => { refresh(); setSelectedId(null); toast.push({ title: `${asset.name} deleted`, tone: "success" }); },
    onError: failed,
  });

  const inScope = assets.filter(asset => asset.in_scope);
  const attention = assets.filter(asset => asset.state === "needs_attention");
  const exposed = inScope.filter(asset => asset.internet_facing);
  const outOfScope = assets.filter(asset => !asset.in_scope);
  const withControls = inScope.filter(asset => asset.controls.length > 0).length;
  const findingCount = inScope.reduce((sum, asset) => sum + asset.open_findings.length, 0);

  const visible = useMemo(() => assets.filter(asset => {
    if (tab === "attention" && asset.state !== "needs_attention") return false;
    if (tab === "public" && !(asset.in_scope && asset.internet_facing)) return false;
    if (tab === "out" && asset.in_scope) return false;
    if (productionOnly && asset.environment !== "production") return false;
    if (highRiskOnly && !["critical", "high"].includes(asset.criticality)) return false;
    return `${asset.name} ${asset.owner_name ?? ""} ${asset.source} ${asset.description}`.toLowerCase().includes(query.toLowerCase());
  }), [assets, highRiskOnly, productionOnly, query, tab]);
  const paged = usePaged(visible, 12, `${query}|${tab}|${productionOnly}|${highRiskOnly}`);

  const columns: Array<DataColumn<Asset>> = [
    {
      id: "name", header: "Asset", sortValue: asset => asset.name,
      cell: asset => <div className="vendor-name asset-name">
        <span className={`asset-glyph asset-glyph--${asset.kind}`}><AssetGlyph kind={asset.kind}/></span>
        <span><strong>{asset.name}</strong><small>{ASSET_KIND_LABELS[asset.kind]}{asset.source ? ` · ${asset.source}` : ""}</small></span>
      </div>,
    },
    {
      id: "environment", header: "Environment", sortValue: asset => asset.environment, hideBelow: "sm",
      cell: asset => <Badge tone={asset.environment === "production" ? "purple" : "neutral"}>{ENVIRONMENT_LABELS[asset.environment]}</Badge>,
    },
    { id: "owner", header: "Owner", sortValue: asset => asset.owner_name ?? "", hideBelow: "md",
      cell: asset => asset.owner_name ?? <Badge tone="red">Unassigned</Badge> },
    { id: "criticality", header: "Criticality", sortValue: asset => ["low", "medium", "high", "critical"].indexOf(asset.criticality),
      cell: asset => <Badge tone={RISK_TONE[asset.criticality]}>{RISK_LEVEL_LABELS[asset.criticality]}</Badge> },
    {
      id: "state", header: "State", sortValue: asset => asset.state,
      cell: asset => <span className="asset-state">
        <Status state={STATE_STATE[asset.state]}>{ASSET_STATE_LABELS[asset.state]}</Status>
        {asset.attention_reasons[0] && <small>{asset.attention_reasons[0]}{asset.attention_reasons.length > 1 ? ` and ${asset.attention_reasons.length - 1} more` : ""}</small>}
      </span>,
    },
    { id: "controls", header: "Controls", sortValue: asset => asset.controls.length, hideBelow: "md",
      cell: asset => asset.controls.length === 0 ? <span className="quiet-inline">None linked</span>
        : `${asset.controls.filter(control => control.implementation_status === "implemented").length} of ${asset.controls.length} implemented` },
    { id: "findings", header: "Open findings", sortValue: asset => asset.open_findings.length, hideBelow: "md",
      cell: asset => asset.open_findings.length === 0 ? <span className="quiet-inline">None</span> : <Badge tone="red">{asset.open_findings.length}</Badge> },
    { id: "reviewed", header: "Last review", sortValue: asset => asset.last_reviewed_at ?? "", hideBelow: "sm",
      cell: asset => shortDate(asset.last_reviewed_at) },
  ];

  const setDraft = (patch: Partial<Draft>) => setForm(current => current ? { ...current, draft: { ...current.draft, ...patch } } : current);

  return <Page className="assets-page ws-page">
    <PageHeader
      eyebrow="Inventory"
      title="Assets"
      description="Record the systems in scope, who owns them, and the controls that cover them. Entries are kept by people; no connector syncs this list yet."
      actions={<>
        <Button disabled={assets.length === 0} onClick={() => exportRows("vestra-assets.csv", [
          ["Name", "Kind", "Environment", "Source", "Owner", "Criticality", "State", "In scope", "Internet facing", "Encryption confirmed", "Last review"],
          ...assets.map(asset => [
            asset.name, ASSET_KIND_LABELS[asset.kind], ENVIRONMENT_LABELS[asset.environment], asset.source,
            asset.owner_name ?? "", RISK_LEVEL_LABELS[asset.criticality], ASSET_STATE_LABELS[asset.state],
            asset.in_scope ? "yes" : "no", asset.internet_facing ? "yes" : "no", asset.encryption_confirmed ? "yes" : "no",
            asset.last_reviewed_at ?? "",
          ]),
        ])}><Download size={16}/> Export</Button>
        <Button variant="primary" disabled={!mayAuthor} onClick={() => setForm({ mode: "create", draft: emptyDraft })}><Plus size={16}/> Add asset</Button>
      </>}
    />

    {data.isError && <Card className="policy-error ws-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load assets</strong><small>{data.error instanceof AppApiError ? data.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => data.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid">
      <KpiTile feature label="Assets in scope" value={inScope.length} icon={<Server size={15}/>} hint={`${outOfScope.length} out of scope`} tone="purple"/>
      <KpiTile label="Needs attention" value={attention.length} icon={<ShieldAlert size={15}/>} hint="Owner, encryption, or review outstanding" tone={attention.length ? "red" : "green"}/>
      <KpiTile label="Linked to a control" value={`${withControls} of ${inScope.length}`} icon={<ShieldCheck size={15}/>} hint="In-scope assets with a control" tone="blue"/>
      <KpiTile label="Open findings" value={findingCount} icon={<Bug size={15}/>} hint="Vulnerabilities naming these assets" tone={findingCount ? "amber" : "green"}/>
    </div>

    <Card className="table-card">
      <div className="ws-card-tabs">
        <Tabs active={tab} onChange={setTab} items={[
          { id: "all", label: "All assets", count: assets.length },
          { id: "attention", label: "Needs attention", count: attention.length },
          { id: "public", label: "Internet facing", count: exposed.length },
          { id: "out", label: "Out of scope", count: outOfScope.length },
        ]}/>
      </div>
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search assets, owners, or sources"/>
        <FilterButton active={productionOnly} onClick={() => setProductionOnly(value => !value)}>Production</FilterButton>
        <FilterButton active={highRiskOnly} onClick={() => setHighRiskOnly(value => !value)}>High criticality</FilterButton>
      </div>
      {data.isPending
        ? <div className="policy-loading"><SkeletonText lines={6}/></div>
        : <DataTable
            caption="Asset inventory"
            columns={columns}
            rows={paged.pageItems}
            rowKey={asset => String(asset.id)}
            onRowClick={asset => setSelectedId(asset.id)}
            empty={assets.length === 0
              ? <EmptyState icon={<Server size={25}/>} title="No assets recorded" copy="Add the systems that store, process, or protect in-scope data."/>
              : <EmptyState icon={<Server size={25}/>} title="No assets match" copy="Clear the filters to see the full inventory."
                  action={<Button onClick={() => { setQuery(""); setTab("all"); setProductionOnly(false); setHighRiskOnly(false); }}>Reset filters</Button>}/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="assets" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.name ?? "Asset"} width={650}>
      {selected && <div className="asset-detail ws-detail">
        <div className="drawer-meta">
          <Status state={STATE_STATE[selected.state]}>{ASSET_STATE_LABELS[selected.state]}</Status>
          <Badge tone={RISK_TONE[selected.criticality]}>{RISK_LEVEL_LABELS[selected.criticality]}</Badge>
          <span>{ASSET_KIND_LABELS[selected.kind]}</span>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>
        <p>{selected.description || "No description recorded."}</p>

        {!selected.in_scope && <Card className="monitoring-detail-note">
          <Eye size={18}/>
          <span><strong>Out of scope, decided by {selected.scope_decided_by_name ?? "an approver"}</strong><small>{selected.scope_note}</small></span>
        </Card>}

        {selected.attention_reasons.length > 0 && <section className="ws-section ws-section--attention">
          <h3>Needs attention</h3>
          {selected.attention_reasons.map(reason => <div className="simple-row" key={reason}><CircleAlert size={17}/><span>{reason}</span></div>)}
        </section>}

        <dl className="detail-list">
          <div><dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}</dd></div>
          <div><dt>Recorded from</dt><dd>{selected.source || "Not recorded"}</dd></div>
          <div><dt>Environment</dt><dd>{ENVIRONMENT_LABELS[selected.environment]}</dd></div>
          <div><dt>Internet exposure</dt><dd>{selected.internet_facing ? "Internet facing" : "Private"}</dd></div>
          <div><dt>Encryption</dt><dd>{selected.encryption_confirmed ? "Confirmed by the owner" : "Not confirmed"}</dd></div>
          <div><dt>Last review</dt><dd>{shortDate(selected.last_reviewed_at)}{selected.reviewed_by_name ? ` by ${selected.reviewed_by_name}` : ""}</dd></div>
        </dl>

        <section className="ws-section">
          <h3>Controls covering this asset</h3>
          {selected.controls.length === 0
            ? <p className="quiet-empty">No controls are linked yet.</p>
            : selected.controls.map(control => <div className="simple-row" key={control.id}>
                {control.implementation_status === "implemented" ? <LockKeyhole size={17}/> : <ShieldAlert size={17}/>}
                <span>{control.code} {control.title}</span>
                <Badge tone={control.implementation_status === "implemented" ? "green" : "amber"}>{control.implementation_status.replace(/_/g, " ")}</Badge>
                <Button size="sm" variant="ghost" aria-label={`Unlink ${control.code}`} disabled={!selected.can.edit.allowed}
                  onClick={() => link.mutate({ id: selected.id, control: control.id, unlink: true })}><X size={14}/></Button>
              </div>)}
          <select className="control-link-select" defaultValue="" aria-label="Link a control" disabled={!selected.can.edit.allowed || link.isPending}
            onChange={event => {
              if (!event.target.value) return;
              link.mutate({ id: selected.id, control: event.target.value });
              event.target.value = "";
            }}>
            <option value="">Link a control</option>
            {(controls.data?.controls ?? [])
              .filter(control => !selected.controls.some(item => item.id === control.id))
              .map(control => <option key={control.id} value={control.id}>{control.code} {control.title.slice(0, 60)}</option>)}
          </select>
        </section>

        <section className="ws-section">
          <h3>Open findings</h3>
          {selected.open_findings.length === 0
            ? <p className="quiet-empty">No open vulnerability names this asset.</p>
            : selected.open_findings.map(finding => <div className="simple-row" key={finding.id}>
                <Bug size={17}/><span>{finding.identifier} {finding.title}</span>
                <Badge tone={RISK_TONE[finding.severity]}>{RISK_LEVEL_LABELS[finding.severity]}</Badge>
              </div>)}
          {selected.open_findings.length > 0 && <Link to="/vulnerabilities" className="text-action">Open the vulnerability register</Link>}
        </section>

        <section className="ws-section">
          <h3>History</h3>
          {selected.history.length === 0
            ? <p className="quiet-empty">No recorded changes.</p>
            : <EventTimeline items={selected.history.map((event, index) => ({
                id: `${event.at}-${index}`, time: shortDate(event.at), title: event.summary || event.action,
                meta: event.actor_name, tone: "blue" as const, icon: <History size={14}/>,
              }))}/>}
        </section>

        <div className="sticky-drawer-actions">
          <Tooltip label={selected.can.delete.allowed ? "Delete this asset" : selected.can.delete.reason}>
            <Button variant="ghost" className="ws-danger-ghost" disabled={!selected.can.delete.allowed} loading={remove.isPending} onClick={() => remove.mutate(selected)}><Trash2 size={15}/> Delete</Button>
          </Tooltip>
          <Button disabled={!selected.can.edit.allowed} onClick={() => setForm({ mode: "edit", draft: {
            name: selected.name, kind: selected.kind, environment: selected.environment, source: selected.source,
            description: selected.description, owner_user_id: selected.owner_user_id ?? "", criticality: selected.criticality,
            internet_facing: selected.internet_facing, encryption_confirmed: selected.encryption_confirmed,
          } })}><Pencil size={15}/> Edit</Button>
          {selected.in_scope
            ? <Tooltip label={selected.can.remove_from_scope.allowed ? "Record why it leaves scope" : selected.can.remove_from_scope.reason}>
                <Button disabled={!selected.can.remove_from_scope.allowed} onClick={() => { setScoping(selected); setNote(""); }}>Move out of scope</Button>
              </Tooltip>
            : <Button disabled={!selected.can.add_to_scope.allowed} loading={scope.isPending} onClick={() => scope.mutate({ asset: selected, inScope: true })}>Return to scope</Button>}
          <Tooltip label={selected.can.review.allowed ? "Record that you reviewed this asset" : selected.can.review.reason}>
            <Button variant="primary" disabled={!selected.can.review.allowed} loading={review.isPending} onClick={() => review.mutate(selected)}>
              <CircleCheck size={15}/> Record review
            </Button>
          </Tooltip>
        </div>
      </div>}
    </Drawer>

    <Modal
      open={Boolean(form)}
      onClose={() => setForm(null)}
      title={form?.mode === "edit" ? "Edit asset" : "Add asset"}
      description="Record what a person has confirmed. Anything unconfirmed stays flagged."
      footer={<>
        <Button onClick={() => setForm(null)}>Cancel</Button>
        <Button variant="primary" disabled={!form?.draft.name.trim()} loading={save.isPending} onClick={() => form && save.mutate(form)}>
          {form?.mode === "edit" ? "Save asset" : "Add asset"}
        </Button>
      </>}
    >
      {form && <div className="form-grid ws-form">
        <label className="span-2">Name<input value={form.draft.name} onChange={event => setDraft({ name: event.target.value })} placeholder="e.g. payments-api"/></label>
        <label>Kind<select value={form.draft.kind} onChange={event => setDraft({ kind: event.target.value as AssetKind })}>
          {(Object.keys(ASSET_KIND_LABELS) as AssetKind[]).map(kind => <option key={kind} value={kind}>{ASSET_KIND_LABELS[kind]}</option>)}
        </select></label>
        <label>Environment<select value={form.draft.environment} onChange={event => setDraft({ environment: event.target.value as AssetEnvironment })}>
          {(Object.keys(ENVIRONMENT_LABELS) as AssetEnvironment[]).map(value => <option key={value} value={value}>{ENVIRONMENT_LABELS[value]}</option>)}
        </select></label>
        <label>Criticality<select value={form.draft.criticality} onChange={event => setDraft({ criticality: event.target.value as RiskLevel })}>
          {(Object.keys(RISK_LEVEL_LABELS) as RiskLevel[]).map(level => <option key={level} value={level}>{RISK_LEVEL_LABELS[level]}</option>)}
        </select></label>
        <label>Owner<select value={form.draft.owner_user_id} onChange={event => setDraft({ owner_user_id: event.target.value })}>
          <option value="">Unassigned</option>
          {(session.data?.users ?? []).map(person => <option key={person.id} value={person.id}>{person.name}</option>)}
        </select></label>
        <label>Recorded from<input value={form.draft.source} onChange={event => setDraft({ source: event.target.value })} placeholder="e.g. AWS, GitHub"/></label>
        <label className="span-2">Description<textarea value={form.draft.description} onChange={event => setDraft({ description: event.target.value })}/></label>
        <label className="checkbox-field"><input type="checkbox" checked={form.draft.internet_facing} onChange={event => setDraft({ internet_facing: event.target.checked })}/> Reachable from the internet</label>
        <label className="checkbox-field"><input type="checkbox" checked={form.draft.encryption_confirmed} onChange={event => setDraft({ encryption_confirmed: event.target.checked })}/> The owner confirmed encryption at rest and in transit</label>
      </div>}
    </Modal>

    <Modal
      open={Boolean(scoping)}
      onClose={() => setScoping(null)}
      title={scoping ? `Move ${scoping.name} out of scope` : "Move out of scope"}
      description="Shrinking scope changes what an audit covers. Record the reason."
      footer={<>
        <Button onClick={() => setScoping(null)}>Cancel</Button>
        <Button variant="primary" disabled={!note.trim()} loading={scope.isPending}
          onClick={() => scoping && scope.mutate({ asset: scoping, inScope: false, note })}>Move out of scope</Button>
      </>}
    >
      <div className="form-grid ws-form"><label className="span-2">Reason<textarea value={note} onChange={event => setNote(event.target.value)} placeholder="e.g. Holds no customer or cardholder data"/></label></div>
    </Modal>
  </Page>;
}
