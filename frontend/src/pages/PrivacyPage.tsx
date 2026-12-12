import { actorCan } from "../lib/permissions";
import { useMemo, useState } from "react";
import type { CSSProperties } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  Archive, ChevronRight, CircleAlert, CircleCheck, Database, FileCheck2, Link2, MapPin, Pencil, Plus, RotateCcw, Scale,
  Server, ShieldCheck, Truck, X,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, complianceQueryKeysV2, fetchDocuments, fetchSession, fetchVendors, riskQueryKeys,
} from "../lib/appApi";
import {
  createProcessingActivity, fetchAssets, fetchProcessingActivities, LAWFUL_BASES, LAWFUL_BASIS_LABELS, linkProcessing,
  PROCESSING_STATUS_LABELS, processingAction, programQueryKeys, updateProcessingActivity,
} from "../lib/programApi";
import type { LawfulBasis, ProcessingActivity, ProcessingStatus } from "../lib/programApi";
import {
  Badge, Button, Card, Drawer, EmptyState, KpiTile, Modal, MultiSelectFilter, Page, PageHeader, SearchField,
  SkeletonText, Status, Tabs, Tooltip, useToast,
} from "../components/ui";

const STATUS_STATE: Record<ProcessingStatus, "passing" | "draft" | "review"> = {
  active: "passing", draft: "review", archived: "draft",
};

interface Draft {
  name: string; description: string; purpose: string; lawful_basis: LawfulBasis | ""; data_subjects: string;
  data_categories: string; special_categories: boolean; locations: string; retention: string;
  responsible_group: string; owner_user_id: string;
}
const emptyDraft: Draft = {
  name: "", description: "", purpose: "", lawful_basis: "", data_subjects: "", data_categories: "",
  special_categories: false, locations: "", retention: "", responsible_group: "", owner_user_id: "",
};

const split = (value: string) => value.split(",").map(item => item.trim()).filter(Boolean);

function shortDate(value: string | null) {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function PrivacyPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState("inventory");
  const [query, setQuery] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [locations, setLocations] = useState<string[]>([]);
  const [bases, setBases] = useState<string[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [form, setForm] = useState<{ mode: "create" | "edit"; draft: Draft } | null>(null);
  const [archiving, setArchiving] = useState<ProcessingActivity | null>(null);
  const [reason, setReason] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const data = useQuery({ queryKey: programQueryKeys.processing, queryFn: fetchProcessingActivities });
  const assets = useQuery({ queryKey: programQueryKeys.assets, queryFn: fetchAssets });
  const vendors = useQuery({ queryKey: [...riskQueryKeys.vendors, "privacy-picker"], queryFn: () => fetchVendors() });
  const documents = useQuery({ queryKey: [...complianceQueryKeysV2.documents, "privacy-picker"], queryFn: () => fetchDocuments() });

  const activities = data.data?.activities ?? [];
  const selected = activities.find(activity => activity.id === selectedId) ?? null;
  const mayAuthor = actorCan(session.data, "privacy:write");

  const refresh = () => void queryClient.invalidateQueries({ queryKey: programQueryKeys.processing });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const save = useMutation({
    mutationFn: (input: { mode: "create" | "edit"; draft: Draft }) => {
      const payload = {
        name: input.draft.name.trim(), description: input.draft.description.trim(), purpose: input.draft.purpose.trim(),
        lawful_basis: input.draft.lawful_basis || null, data_subjects: split(input.draft.data_subjects),
        data_categories: split(input.draft.data_categories), special_categories: input.draft.special_categories,
        locations: split(input.draft.locations), retention: input.draft.retention.trim(),
        responsible_group: input.draft.responsible_group.trim(), owner_user_id: input.draft.owner_user_id || null,
      };
      return input.mode === "create" ? createProcessingActivity(payload) : updateProcessingActivity(selected!.id, payload);
    },
    onSuccess: (result, input) => {
      refresh();
      setForm(null);
      setSelectedId(result.activity.id);
      if (input.mode === "edit" && selected?.status === "active" && result.activity.status === "draft") {
        toast.push({ title: "Returned to draft", body: "The edit removed a fact the activation depended on.", tone: "warning" });
      } else {
        toast.push({ title: input.mode === "create" ? `${result.activity.name} recorded` : "Processing record saved", tone: "success" });
      }
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: number; action: "activate" | "review" | "archive" | "restore"; body?: Record<string, unknown> }) =>
      processingAction(input.id, input.action, input.body ?? {}),
    onSuccess: (result, input) => {
      refresh();
      setArchiving(null);
      setReason("");
      const messages = { activate: "activated", review: "reviewed", archive: "archived", restore: "restored to draft" };
      toast.push({ title: `${result.activity.name} ${messages[input.action]}`, tone: "success" });
    },
    onError: failed,
  });

  const relate = useMutation({
    mutationFn: (input: { id: number; kind: "assets" | "vendors"; ref: string | number; remove?: boolean }) =>
      linkProcessing(input.id, input.kind, input.ref, input.remove),
    onSuccess: refresh,
    onError: failed,
  });

  const assessment = useMutation({
    mutationFn: (input: { id: number; documentId: string | null }) =>
      updateProcessingActivity(input.id, { assessment_document_id: input.documentId }),
    onSuccess: refresh,
    onError: failed,
  });

  const unique = (values: string[]) => Array.from(new Set(values)).sort();
  const categoryOptions = useMemo(() => unique(activities.flatMap(item => item.data_categories)), [activities]);
  const locationOptions = useMemo(() => unique(activities.flatMap(item => item.locations)), [activities]);

  const inventory = activities.filter(activity => activity.status !== "archived");
  const archived = activities.filter(activity => activity.status === "archived");
  const visible = (tab === "archive" ? archived : inventory).filter(activity => {
    if (categories.length && !activity.data_categories.some(item => categories.includes(item))) return false;
    if (locations.length && !activity.locations.some(item => locations.includes(item))) return false;
    if (bases.length && !(activity.lawful_basis && bases.includes(LAWFUL_BASIS_LABELS[activity.lawful_basis]))) return false;
    return `${activity.name} ${activity.purpose} ${activity.responsible_group} ${activity.data_subjects.join(" ")}`
      .toLowerCase().includes(query.toLowerCase());
  });

  const drafts = inventory.filter(activity => activity.status === "draft").length;
  const special = inventory.filter(activity => activity.special_categories).length;
  const reviewDue = inventory.filter(activity => activity.review_due).length;
  const setDraft = (patch: Partial<Draft>) => setForm(current => current ? { ...current, draft: { ...current.draft, ...patch } } : current);

  const open = (activity: ProcessingActivity) => setSelectedId(activity.id);

  return <Page className="privacy-page ws-page">
    <PageHeader
      eyebrow="Privacy"
      title="Data inventory"
      description="Document each processing activity: what personal data, whose, why, on what lawful basis, where it lives, and for how long."
      actions={<Button variant="primary" disabled={!mayAuthor} onClick={() => setForm({ mode: "create", draft: emptyDraft })}>
        <Plus size={16}/> Create processing activity
      </Button>}
    />

    {data.isError && <Card className="policy-error ws-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load processing activities</strong><small>{data.error instanceof AppApiError ? data.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => data.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid">
      <KpiTile feature label="Active records" value={inventory.length - drafts} icon={<ShieldCheck size={15}/>} hint="Every required fact recorded" tone="green"/>
      <KpiTile label="Drafts" value={drafts} icon={<CircleAlert size={15}/>} hint="Missing facts or an assessment" tone={drafts ? "amber" : "green"}/>
      <KpiTile label="Special category data" value={special} icon={<Database size={15}/>} hint="Each needs a current assessment" tone="purple"/>
      <KpiTile label="Review due" value={reviewDue} icon={<FileCheck2 size={15}/>} hint="Not reviewed in the last year" tone={reviewDue ? "red" : "green"}/>
    </div>

    <div className="ws-bar">
      <Tabs active={tab} onChange={setTab} items={[
        { id: "inventory", label: "Data inventory", count: inventory.length },
        { id: "archive", label: "Data processing archive", count: archived.length },
      ]}/>
      <div className="ws-bar__filters">
        <SearchField value={query} onChange={setQuery} placeholder="Search activities"/>
        <MultiSelectFilter label="Data category" options={categoryOptions} selected={categories} onChange={setCategories}/>
        <MultiSelectFilter label="Data location" options={locationOptions} selected={locations} onChange={setLocations}/>
        <MultiSelectFilter label="Lawful basis" options={LAWFUL_BASES.map(basis => LAWFUL_BASIS_LABELS[basis])} selected={bases} onChange={setBases}/>
      </div>
    </div>

    {data.isPending
      ? <section className="processing-grid" aria-label="Loading processing activities">
          {[0, 1, 2].map(index => <Card key={index} className="processing-card is-skeleton"><SkeletonText lines={4}/></Card>)}
        </section>
      : visible.length === 0
        ? <Card><EmptyState icon={<Database size={25}/>}
            title={tab === "archive" ? "Nothing archived" : activities.length ? "No activities match" : "No processing activities yet"}
            copy={tab === "archive" ? "Archived records appear here with the reason processing stopped." : activities.length ? "Clear the filters to see every activity." : "Record the first activity your organization performs with personal data."}
            action={activities.length ? <Button onClick={() => { setQuery(""); setCategories([]); setLocations([]); setBases([]); }}>Reset filters</Button> : undefined}/></Card>
        : <section className="processing-grid" aria-label={tab === "archive" ? "Archived processing activities" : "Processing activities"}>
          {visible.map((activity, index) => <Card key={activity.id} className="processing-card" role="button" tabIndex={0} aria-label={`Open ${activity.name}`}
            style={{ "--card-index": index } as CSSProperties}
            onClick={() => open(activity)} onKeyDown={event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); open(activity); } }}>
            <header className="processing-card__head">
              <span className="processing-icon"><Database size={18}/></span>
              <Status state={STATUS_STATE[activity.status]}>{PROCESSING_STATUS_LABELS[activity.status]}</Status>
            </header>
            <h3>{activity.name}</h3>
            <p>{activity.purpose || "No purpose documented"}</p>
            <span className="processing-card__basis">
              <Scale size={14} aria-hidden="true"/>
              {activity.lawful_basis ? LAWFUL_BASIS_LABELS[activity.lawful_basis] : "No lawful basis chosen"}
            </span>
            <div className="processing-card__meta">
              <Badge>{activity.assets.length} system{activity.assets.length === 1 ? "" : "s"}</Badge>
              <Badge>{activity.locations.length} location{activity.locations.length === 1 ? "" : "s"}</Badge>
              {activity.special_categories && <Badge tone="purple">Special category</Badge>}
              {activity.review_due && <Badge tone="red">Review due</Badge>}
            </div>
            <ChevronRight size={17} className="processing-card__chevron" aria-hidden="true"/>
          </Card>)}
        </section>}

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.name ?? "Processing activity"} width={640}>
      {selected && <div className="privacy-detail ws-detail">
        <div className="drawer-meta">
          <Status state={STATUS_STATE[selected.status]}>{PROCESSING_STATUS_LABELS[selected.status]}</Status>
          <span>{selected.last_reviewed_at ? `Last reviewed ${shortDate(selected.last_reviewed_at)}` : "Never reviewed"}</span>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>

        {selected.status === "archived" && <Card className="monitoring-detail-note">
          <Archive size={18}/><span><strong>Archived</strong><small>{selected.archive_reason}</small></span>
        </Card>}

        {selected.status === "draft" && <section className="ws-section ws-section--gaps">
          <h3>Before this can be activated</h3>
          {selected.activation_gaps.length === 0
            ? <div className="simple-row"><CircleCheck size={17}/><span>Every required fact is recorded. An approver can activate it.</span></div>
            : selected.activation_gaps.map(gap => <div className="simple-row" key={gap}><CircleAlert size={17}/><span>{gap}</span><Badge tone="amber">Gap</Badge></div>)}
        </section>}

        <section className="ws-section">
        <h3>Processing purpose</h3>
        <p>{selected.purpose || "Not documented."}</p>
        <dl className="detail-list">
          <div><dt>Types of individuals</dt><dd>{selected.data_subjects.join(", ") || "Not recorded"}</dd></div>
          <div><dt>Lawful basis</dt><dd>{selected.lawful_basis ? LAWFUL_BASIS_LABELS[selected.lawful_basis] : "Not chosen"}</dd></div>
          <div><dt>Data categories</dt><dd>{selected.data_categories.join(", ") || "Not recorded"}</dd></div>
          <div><dt>Special data</dt><dd>{selected.special_categories ? "Includes special category data" : "No special categories"}</dd></div>
          <div><dt>Retention</dt><dd>{selected.retention || "Not stated"}</dd></div>
          <div><dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}{selected.responsible_group ? ` · ${selected.responsible_group}` : ""}</dd></div>
        </dl>
        </section>

        <section className="ws-section">
        <h3>Data locations</h3>
        {selected.locations.length === 0
          ? <p className="quiet-empty">No storage location recorded.</p>
          : selected.locations.map(location => <div className="simple-row" key={location}><MapPin size={17}/><span>{location}</span></div>)}
        </section>

        <section className="ws-section">
        <h3>Assessment</h3>
        {selected.assessment
          ? <div className="simple-row"><FileCheck2 size={17}/><span>{selected.assessment.title}</span>
              <Badge tone={selected.assessment.is_current ? "green" : "red"}>{selected.assessment.is_current ? "Current" : "Not current"}</Badge></div>
          : <p className="quiet-empty">{selected.assessment_required ? "Required for this activity and not linked yet." : "Not required for this lawful basis and data."}</p>}
        <select className="control-link-select" aria-label="Assessment document" value={selected.assessment_document_id ?? ""}
          disabled={!selected.can.edit.allowed || assessment.isPending}
          onChange={event => assessment.mutate({ id: selected.id, documentId: event.target.value || null })}>
          <option value="">No assessment linked</option>
          {(documents.data?.documents ?? []).map(document => <option key={document.id} value={document.id}>{document.title}</option>)}
        </select>
        <Link to="/documents" className="text-action"><Link2 size={14} aria-hidden="true"/> Manage evidence documents</Link>
        </section>

        <section className="ws-section">
        <h3>Systems</h3>
        {selected.assets.length === 0
          ? <p className="quiet-empty">No systems from the asset inventory are linked.</p>
          : selected.assets.map(asset => <div className="simple-row" key={asset.id}><Server size={17}/><span>{asset.name}</span>
              {!asset.in_scope && <Badge>Out of scope</Badge>}
              <Button size="sm" variant="ghost" aria-label={`Unlink ${asset.name}`} disabled={!selected.can.edit.allowed}
                onClick={() => relate.mutate({ id: selected.id, kind: "assets", ref: asset.id, remove: true })}><X size={14}/></Button></div>)}
        <select className="control-link-select" defaultValue="" aria-label="Link a system" disabled={!selected.can.edit.allowed || relate.isPending}
          onChange={event => { if (event.target.value) { relate.mutate({ id: selected.id, kind: "assets", ref: Number(event.target.value) }); event.target.value = ""; } }}>
          <option value="">Link a system</option>
          {(assets.data?.assets ?? []).filter(asset => !selected.assets.some(item => item.id === asset.id))
            .map(asset => <option key={asset.id} value={asset.id}>{asset.name}</option>)}
        </select>
        </section>

        <section className="ws-section">
        <h3>Processors</h3>
        {selected.vendors.length === 0
          ? <p className="quiet-empty">No vendors are recorded as processing this data.</p>
          : selected.vendors.map(vendor => <div className="simple-row" key={vendor.id}><Truck size={17}/><span>{vendor.name}</span>
              {vendor.is_subprocessor && <Badge tone="purple">Subprocessor</Badge>}
              <Button size="sm" variant="ghost" aria-label={`Unlink ${vendor.name}`} disabled={!selected.can.edit.allowed}
                onClick={() => relate.mutate({ id: selected.id, kind: "vendors", ref: vendor.id, remove: true })}><X size={14}/></Button></div>)}
        <select className="control-link-select" defaultValue="" aria-label="Link a vendor" disabled={!selected.can.edit.allowed || relate.isPending}
          onChange={event => { if (event.target.value) { relate.mutate({ id: selected.id, kind: "vendors", ref: event.target.value }); event.target.value = ""; } }}>
          <option value="">Link a vendor</option>
          {(vendors.data?.vendors ?? []).filter(vendor => !selected.vendors.some(item => item.id === vendor.id))
            .map(vendor => <option key={vendor.id} value={vendor.id}>{vendor.name}</option>)}
        </select>
        </section>

        <div className="sticky-drawer-actions">
          {selected.status === "archived"
            ? <Button disabled={!selected.can.restore.allowed} loading={act.isPending && act.variables?.action === "restore"} onClick={() => act.mutate({ id: selected.id, action: "restore" })}><RotateCcw size={15}/> Restore</Button>
            : <Tooltip label={selected.can.archive.allowed ? "Record why processing stopped" : selected.can.archive.reason}>
                <Button disabled={!selected.can.archive.allowed} onClick={() => { setArchiving(selected); setReason(""); }}><Archive size={15}/> Archive</Button>
              </Tooltip>}
          <Button disabled={!selected.can.edit.allowed} onClick={() => setForm({ mode: "edit", draft: {
            name: selected.name, description: selected.description, purpose: selected.purpose, lawful_basis: selected.lawful_basis ?? "",
            data_subjects: selected.data_subjects.join(", "), data_categories: selected.data_categories.join(", "),
            special_categories: selected.special_categories, locations: selected.locations.join(", "), retention: selected.retention,
            responsible_group: selected.responsible_group, owner_user_id: selected.owner_user_id ?? "",
          } })}><Pencil size={15}/> Edit</Button>
          {selected.status === "draft" && <Tooltip label={selected.can.activate.allowed ? "Activate this record" : selected.can.activate.reason}>
            <Button variant="primary" disabled={!selected.can.activate.allowed || act.isPending} loading={act.isPending && act.variables?.action === "activate"}
              onClick={() => act.mutate({ id: selected.id, action: "activate" })}><ShieldCheck size={15}/> Activate</Button>
          </Tooltip>}
          {selected.status === "active" && <Button variant="primary" disabled={!selected.can.review.allowed || act.isPending} loading={act.isPending && act.variables?.action === "review"}
            onClick={() => act.mutate({ id: selected.id, action: "review" })}><CircleCheck size={15}/> Record review</Button>}
        </div>
      </div>}
    </Drawer>

    <Modal
      open={Boolean(form)}
      onClose={() => setForm(null)}
      title={form?.mode === "edit" ? "Edit processing activity" : "New processing activity"}
      description="Record what is known now. Missing facts stay listed until the record can be activated."
      footer={<>
        <Button onClick={() => setForm(null)}>Cancel</Button>
        <Button variant="primary" disabled={!form?.draft.name.trim()} loading={save.isPending} onClick={() => form && save.mutate(form)}>
          {form?.mode === "edit" ? "Save record" : "Create"}
        </Button>
      </>}
    >
      {form && <div className="form-grid ws-form">
        <label className="span-2">Processing activity name<input value={form.draft.name} onChange={event => setDraft({ name: event.target.value })} placeholder="e.g. Employee onboarding"/></label>
        <label className="span-2">Purpose<textarea value={form.draft.purpose} onChange={event => setDraft({ purpose: event.target.value })} placeholder="Why the data is processed"/></label>
        <label>Lawful basis<select value={form.draft.lawful_basis} onChange={event => setDraft({ lawful_basis: event.target.value as LawfulBasis | "" })}>
          <option value="">Not chosen</option>
          {LAWFUL_BASES.map(basis => <option key={basis} value={basis}>{LAWFUL_BASIS_LABELS[basis]}</option>)}
        </select></label>
        <label>Owner<select value={form.draft.owner_user_id} onChange={event => setDraft({ owner_user_id: event.target.value })}>
          <option value="">Unassigned</option>
          {(session.data?.users ?? []).map(person => <option key={person.id} value={person.id}>{person.name}</option>)}
        </select></label>
        <label>Types of individuals<input value={form.draft.data_subjects} onChange={event => setDraft({ data_subjects: event.target.value })} placeholder="Comma separated, e.g. Employees, Customers"/></label>
        <label>Data categories<input value={form.draft.data_categories} onChange={event => setDraft({ data_categories: event.target.value })} placeholder="Comma separated, e.g. Contact, Billing"/></label>
        <label>Data locations<input value={form.draft.locations} onChange={event => setDraft({ locations: event.target.value })} placeholder="Comma separated, e.g. United States"/></label>
        <label>Retention<input value={form.draft.retention} onChange={event => setDraft({ retention: event.target.value })} placeholder="e.g. Seven years after the contract ends"/></label>
        <label>Responsible group<input value={form.draft.responsible_group} onChange={event => setDraft({ responsible_group: event.target.value })} placeholder="e.g. People"/></label>
        <label className="checkbox-field ws-check"><input type="checkbox" checked={form.draft.special_categories} onChange={event => setDraft({ special_categories: event.target.checked })}/> Includes special category data such as health</label>
        <label className="span-2">Description<textarea value={form.draft.description} onChange={event => setDraft({ description: event.target.value })}/></label>
      </div>}
    </Modal>

    <Modal
      open={Boolean(archiving)}
      onClose={() => setArchiving(null)}
      title={archiving ? `Archive ${archiving.name}` : "Archive"}
      description="Archived records stay in the processing archive with the reason."
      footer={<>
        <Button onClick={() => setArchiving(null)}>Cancel</Button>
        <Button variant="primary" disabled={!reason.trim()} loading={act.isPending}
          onClick={() => archiving && act.mutate({ id: archiving.id, action: "archive", body: { reason } })}>Archive</Button>
      </>}
    >
      <div className="form-grid ws-form"><label className="span-2">Reason<textarea value={reason} onChange={event => setReason(event.target.value)} placeholder="e.g. The survey ended and responses were deleted"/></label></div>
    </Modal>
  </Page>;
}
