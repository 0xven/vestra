import { actorCan } from "../lib/permissions";
import { useId, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  Ban, BrainCircuit, CircleAlert, CircleCheck, Database, Eye, Pencil, Plus, ShieldCheck, Trash2,
  TriangleAlert, UserRoundCheck, X,
} from "lucide-react";
import { AppApiError, appQueryKeys, complianceQueryKeysV2, fetchControls, fetchSession } from "../lib/appApi";
import {
  AI_STATUS_LABELS, aiSystemAction, createAiSystem, deleteAiSystem, fetchAiSystems, HOSTING_LABELS,
  linkAiControl, programQueryKeys, RISK_LEVEL_LABELS, unlinkAiControl, updateAiSystem,
} from "../lib/programApi";
import type { AiStatus, AiSystem, RiskLevel } from "../lib/programApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter, Page,
  PageHeader, Pagination, SearchField, SegmentedControl, Skeleton, SkeletonText, Status, Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const RISK_TONE: Record<RiskLevel, "red" | "amber" | "blue" | "neutral"> = {
  critical: "red", high: "amber", medium: "blue", low: "neutral",
};
const STATUS_STATE: Record<AiStatus, "passing" | "failing" | "review" | "draft"> = {
  approved: "passing", restricted: "failing", in_review: "review", not_reviewed: "draft",
};

interface Draft {
  name: string;
  vendor: string;
  purpose: string;
  hosting: AiSystem["hosting"];
  risk: RiskLevel;
  owner_user_id: string;
  data_classes: string;
  human_review: boolean;
  trains_on_customer_data: boolean;
  training_justification: string;
}

const emptyDraft: Draft = {
  name: "", vendor: "", purpose: "", hosting: "vendor_hosted", risk: "medium", owner_user_id: "",
  data_classes: "", human_review: false, trains_on_customer_data: false, training_justification: "",
};

function draftFrom(system: AiSystem): Draft {
  return {
    name: system.name, vendor: system.vendor, purpose: system.purpose, hosting: system.hosting, risk: system.risk,
    owner_user_id: system.owner_user_id ?? "", data_classes: system.data_classes.join(", "),
    human_review: system.human_review, trains_on_customer_data: system.trains_on_customer_data,
    training_justification: system.training_justification,
  };
}

function payloadFrom(draft: Draft) {
  return {
    name: draft.name.trim(),
    vendor: draft.vendor.trim(),
    purpose: draft.purpose.trim(),
    hosting: draft.hosting,
    risk: draft.risk,
    owner_user_id: draft.owner_user_id || null,
    data_classes: draft.data_classes.split(",").map(item => item.trim()).filter(Boolean),
    human_review: draft.human_review,
    trains_on_customer_data: draft.trains_on_customer_data,
    training_justification: draft.training_justification.trim(),
  };
}

function shortDate(value: string | null) {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function AiInventoryPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<"all" | AiStatus>("all");
  const [risks, setRisks] = useState<string[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [form, setForm] = useState<{ mode: "create" | "edit"; draft: Draft } | null>(null);
  const [restricting, setRestricting] = useState<AiSystem | null>(null);
  const [reason, setReason] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const data = useQuery({ queryKey: programQueryKeys.aiSystems, queryFn: fetchAiSystems });
  const controls = useQuery({ queryKey: complianceQueryKeysV2.controls, queryFn: () => fetchControls() });

  const systems = data.data?.systems ?? [];
  const selected = systems.find(system => system.id === selectedId) ?? null;
  const people = session.data?.users ?? [];
  const mayAuthor = actorCan(session.data, "ai_systems:write");

  const refresh = () => void queryClient.invalidateQueries({ queryKey: programQueryKeys.aiSystems });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const save = useMutation({
    mutationFn: (input: { mode: "create" | "edit"; draft: Draft }) => input.mode === "create"
      ? createAiSystem(payloadFrom(input.draft))
      : updateAiSystem(selected!.id, payloadFrom(input.draft)),
    onSuccess: (result, input) => {
      refresh();
      setForm(null);
      setSelectedId(result.system.id);
      if (input.mode === "create") {
        toast.push({ title: `${result.system.name} added to the inventory`, body: "Start a review before anyone approves its use.", tone: "success" });
      } else if (selected?.status === "approved" && result.system.status === "in_review") {
        toast.push({ title: "Approval withdrawn", body: "How this system handles data changed, so it needs a fresh review.", tone: "warning" });
      } else {
        toast.push({ title: "Changes saved", tone: "success" });
      }
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: number; action: "start-review" | "approve" | "restrict"; body?: Record<string, unknown> }) =>
      aiSystemAction(input.id, input.action, input.body ?? {}),
    onSuccess: (result, input) => {
      refresh();
      setRestricting(null);
      setReason("");
      const messages = {
        "start-review": `Review started for ${result.system.name}`,
        approve: `${result.system.name} approved for use`,
        restrict: `Use of ${result.system.name} restricted`,
      };
      toast.push({ title: messages[input.action], tone: input.action === "restrict" ? "warning" : "success" });
    },
    onError: failed,
  });

  const remove = useMutation({
    mutationFn: (system: AiSystem) => deleteAiSystem(system.id),
    onSuccess: (_result, system) => { refresh(); setSelectedId(null); toast.push({ title: `${system.name} deleted`, tone: "success" }); },
    onError: failed,
  });

  const link = useMutation({
    mutationFn: (input: { id: number; control: string; unlink?: boolean }) => input.unlink
      ? unlinkAiControl(input.id, input.control)
      : linkAiControl(input.id, input.control),
    onSuccess: refresh,
    onError: failed,
  });

  const visible = useMemo(() => systems.filter(system => {
    if (status !== "all" && system.status !== status) return false;
    if (risks.length > 0 && !risks.includes(RISK_LEVEL_LABELS[system.risk])) return false;
    return `${system.name} ${system.vendor} ${system.purpose} ${system.owner_name ?? ""}`.toLowerCase().includes(query.toLowerCase());
  }), [query, risks, status, systems]);

  const paged = usePaged(visible, 10, `${query}|${status}|${risks.join()}`);
  const count = (value: AiStatus) => systems.filter(system => system.status === value).length;
  const awaiting = count("not_reviewed") + count("in_review");

  const columns: Array<DataColumn<AiSystem>> = [
    {
      id: "name",
      header: "AI system",
      sortValue: system => system.name,
      cell: system => <span className="prg-cell-title">
        <span className={`prg-tile ai-tile ai-tile--${system.risk}`} aria-hidden="true"><BrainCircuit size={16}/></span>
        <span><strong>{system.name}</strong><small>{system.vendor || "Vendor not recorded"} · {HOSTING_LABELS[system.hosting]}</small></span>
      </span>,
    },
    { id: "purpose", header: "Purpose", cell: system => system.purpose || <span className="quiet-inline">Not documented</span>, hideBelow: "md" },
    {
      id: "owner", header: "Owner", sortValue: system => system.owner_name ?? "", hideBelow: "sm",
      cell: system => system.owner_name
        ? <span className="policy-owner"><Avatar name={system.owner_name} size={22}/>{system.owner_name}</span>
        : <Badge tone="red">Unassigned</Badge>,
    },
    {
      id: "risk", header: "Risk", sortValue: system => ["low", "medium", "high", "critical"].indexOf(system.risk),
      cell: system => <Badge tone={RISK_TONE[system.risk]}>{RISK_LEVEL_LABELS[system.risk]}</Badge>,
    },
    {
      id: "status", header: "Approval", sortValue: system => system.status,
      cell: system => <>
        <Status state={STATUS_STATE[system.status]}>{AI_STATUS_LABELS[system.status]}</Status>
        {system.review_overdue && <small className="ai-rereview">Re-review due</small>}
      </>,
    },
    {
      id: "guardrails", header: "Guardrails", hideBelow: "md",
      cell: system => <span className="ai-guardrails">
        {system.human_review ? <Badge tone="green">Human review</Badge> : <Badge tone="red">No human review</Badge>}
        {system.trains_on_customer_data && <Badge tone="amber">Trains on customer data</Badge>}
      </span>,
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: system => <Menu label={`Actions for ${system.name}`} actions={[
        { id: "open", label: "Open governance record", onSelect: () => setSelectedId(system.id) },
        { id: "review", label: system.can.start_review.allowed ? "Start a review" : `Review: ${system.can.start_review.reason}`,
          icon: <Eye size={15}/>, disabled: !system.can.start_review.allowed,
          onSelect: () => act.mutate({ id: system.id, action: "start-review" }) },
        { id: "restrict", label: system.can.restrict.allowed ? "Restrict use" : `Restrict: ${system.can.restrict.reason}`,
          icon: <Ban size={15}/>, tone: "danger", disabled: !system.can.restrict.allowed,
          onSelect: () => { setRestricting(system); setReason(""); } },
      ]}/>,
    },
  ];

  const setDraft = (patch: Partial<Draft>) => setForm(current => current ? { ...current, draft: { ...current.draft, ...patch } } : current);

  const mix: Array<{ id: AiStatus; tone: string }> = [
    { id: "approved", tone: "green" }, { id: "in_review", tone: "amber" },
    { id: "not_reviewed", tone: "neutral" }, { id: "restricted", tone: "red" },
  ];
  const actionPending = (action: "start-review" | "approve" | "restrict") => act.isPending && act.variables?.action === action;

  return <Page className="ai-inventory-page">
    <PageHeader
      eyebrow="Governance"
      title="AI inventory"
      description="Record every AI system in use, who owns it, what data it touches, and whether a person reviews its output."
      actions={<Button variant="primary" disabled={!mayAuthor} title={mayAuthor || session.isPending ? undefined : "Your role cannot add AI systems"}
        onClick={() => setForm({ mode: "create", draft: emptyDraft })}>
        <Plus size={16}/> Add AI system
      </Button>}
    />

    {data.isError && <div className="prg-banner prg-banner--error" role="alert">
      <span className="prg-banner__icon"><CircleAlert size={17}/></span>
      <span className="prg-banner__copy"><strong>Could not load the AI inventory</strong><small>{data.error instanceof AppApiError ? data.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={data.isFetching} onClick={() => data.refetch()}>Retry</Button>
    </div>}

    <div className="kpi-grid">
      <KpiTile feature label="Awaiting a decision" value={awaiting} icon={<Eye size={15}/>} hint={`Not reviewed or in review, of ${systems.length} recorded`}/>
      <KpiTile label="AI systems" value={systems.length} icon={<BrainCircuit size={15}/>} hint="Recorded in the inventory" tone="purple"/>
      <KpiTile label="Restricted" value={count("restricted")} icon={<CircleAlert size={15}/>} hint="Use is not permitted" tone={count("restricted") > 0 ? "red" : "green"}/>
      <KpiTile label="Trains on customer data" value={systems.filter(system => system.trains_on_customer_data).length} icon={<Database size={15}/>} hint="Needs a written justification" tone="amber"/>
    </div>

    <Card className="table-card ai-table-card">
      <header className="ai-table-card__head">
        <div><h2>Inventory</h2><p>Approval state across every recorded system</p></div>
        {systems.length > 0 && <div className="ai-mix" aria-label="Approval mix">
          <div className="ai-mix__bar" aria-hidden="true">
            {mix.map(item => count(item.id) > 0 && <i key={item.id} className={`ai-mix__seg ai-mix__seg--${item.tone}`} style={{ flexGrow: count(item.id) }}/>)}
          </div>
          <ul className="ai-mix__legend">
            {mix.map(item => <li key={item.id}><i className={`ai-mix__dot ai-mix__seg--${item.tone}`} aria-hidden="true"/>{AI_STATUS_LABELS[item.id]} <b>{count(item.id)}</b></li>)}
          </ul>
        </div>}
      </header>
      <div className="table-toolbar ai-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search AI systems"/>
        <MultiSelectFilter label="Risk" options={Object.values(RISK_LEVEL_LABELS)} selected={risks} onChange={setRisks}/>
        <span className="toolbar-spacer"/>
        <SegmentedControl label="Approval" value={status} onChange={setStatus} options={[
          { id: "all", label: "All", count: systems.length },
          { id: "not_reviewed", label: "Not reviewed", count: count("not_reviewed") },
          { id: "in_review", label: "In review", count: count("in_review") },
          { id: "approved", label: "Approved", count: count("approved") },
          { id: "restricted", label: "Restricted", count: count("restricted") },
        ]}/>
      </div>
      {data.isPending
        ? <div className="prg-skeleton-rows" aria-hidden="true">{[0, 1, 2, 3, 4].map(key => <div key={key} className="prg-skeleton-row">
            <Skeleton width={32} height={32} radius={9}/><SkeletonText lines={2}/><Skeleton width={70} height={22}/><Skeleton width={56} height={22}/>
          </div>)}</div>
        : <DataTable
            caption="AI system inventory"
            columns={columns}
            rows={paged.pageItems}
            rowKey={system => String(system.id)}
            onRowClick={system => setSelectedId(system.id)}
            empty={systems.length === 0
              ? <EmptyState icon={<BrainCircuit size={25}/>} title="No AI systems recorded" copy="Add the first system your teams use, then review it before approving its use."/>
              : <EmptyState icon={<BrainCircuit size={25}/>} title="No AI systems match" copy="Clear the filters to see the full inventory."
                  action={<Button onClick={() => { setQuery(""); setRisks([]); setStatus("all"); }}>Reset filters</Button>}/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="systems" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.name ?? "AI system"} width={640}>
      {selected && <div className="ai-detail prg-drawer">
        <div className="drawer-meta">
          <Status state={STATUS_STATE[selected.status]}>{AI_STATUS_LABELS[selected.status]}</Status>
          <Badge tone={RISK_TONE[selected.risk]}>{RISK_LEVEL_LABELS[selected.risk]} risk</Badge>
          <Badge>{HOSTING_LABELS[selected.hosting]}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>
        <p>{selected.purpose || "No purpose documented yet."}</p>

        {selected.status !== "approved" && selected.status !== "restricted" && <section className="ai-gaps">
          <h3>Before this can be approved<small>{selected.approval_gaps.length === 0 ? "Ready" : `${selected.approval_gaps.length} gap${selected.approval_gaps.length === 1 ? "" : "s"}`}</small></h3>
          <div className="prg-rows">
            {selected.approval_gaps.length === 0
              ? <div className="simple-row ai-gap is-clear"><CircleCheck size={17}/><span>Every required fact is recorded. An approver who does not own this system can approve it.</span></div>
              : selected.approval_gaps.map(gap => <div className="simple-row ai-gap" key={gap}><TriangleAlert size={17}/><span>{gap}</span><Badge tone="amber">Gap</Badge></div>)}
          </div>
        </section>}

        {selected.decided_by_name && <div className={`prg-banner ${selected.status === "restricted" ? "prg-banner--error" : "prg-banner--success"}`}>
          <span className="prg-banner__icon">{selected.status === "restricted" ? <Ban size={17}/> : <UserRoundCheck size={17}/>}</span>
          <span className="prg-banner__copy">
            <strong>{selected.status === "restricted" ? "Restricted" : "Decision"} by {selected.decided_by_name ?? "an approver"}</strong>
            <small>{selected.decision_reason || `Recorded ${shortDate(selected.reviewed_at)} with no note.`}</small>
          </span>
        </div>}

        <section>
          <h3>Ownership</h3>
          <dl className="detail-list">
            <div><dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}</dd></div>
            <div><dt>Vendor</dt><dd>{selected.vendor || "Not recorded"}</dd></div>
            <div><dt>Last decision</dt><dd>{shortDate(selected.reviewed_at)}{selected.review_overdue ? ", re-review due" : ""}</dd></div>
            <div><dt>Decided by</dt><dd>{selected.decided_by_name ?? "No one yet"}</dd></div>
          </dl>
        </section>

        <section>
          <h3>Data handling</h3>
          <div className="prg-rows">
            {selected.data_classes.length === 0
              ? <div className="simple-row"><Database size={17}/><span>No data classes documented. Record them before approving use.</span></div>
              : selected.data_classes.map(item => <div className="simple-row" key={item}><Database size={17}/><span>{item}</span></div>)}
            <div className={`simple-row ${selected.human_review ? "is-good" : "is-gap"}`}>
              {selected.human_review ? <CircleCheck size={17}/> : <CircleAlert size={17}/>}
              <span>{selected.human_review ? "A person reviews output before it is used" : "No human review step is recorded"}</span>
              <Badge tone={selected.human_review ? "green" : "red"}>{selected.human_review ? "Guardrail" : "Gap"}</Badge>
            </div>
            <div className={`simple-row ${selected.trains_on_customer_data ? "is-warn" : "is-good"}`}>
              {selected.trains_on_customer_data ? <TriangleAlert size={17}/> : <CircleCheck size={17}/>}
              <span>{selected.trains_on_customer_data
                ? selected.training_justification || "Customer data may be used for training, with no justification recorded"
                : "Customer data is not used for training"}</span>
              <Badge tone={selected.trains_on_customer_data ? "amber" : "green"}>{selected.trains_on_customer_data ? "Justify" : "Acceptable"}</Badge>
            </div>
          </div>
        </section>

        <section>
          <h3>Mapped controls<small>{selected.controls.length}</small></h3>
          {selected.controls.length === 0
            ? <p className="quiet-empty">No controls are mapped to this system yet.</p>
            : <div className="prg-rows">{selected.controls.map(control => <div className="simple-row" key={control.id}>
                <ShieldCheck size={17}/>
                <span>{control.code} {control.title}</span>
                <Badge tone={control.implementation_status === "implemented" ? "green" : "amber"}>{control.implementation_status.replace(/_/g, " ")}</Badge>
                <Button size="sm" variant="ghost" aria-label={`Unlink ${control.code}`} disabled={!selected.can.edit.allowed || link.isPending}
                  onClick={() => link.mutate({ id: selected.id, control: control.id, unlink: true })}><X size={14}/></Button>
              </div>)}</div>}
          <select className="control-link-select" defaultValue="" aria-label="Link a control"
            disabled={!selected.can.edit.allowed || link.isPending}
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
          {selected.controls.length > 0 && <Link to="/controls" className="text-action">Open the control register</Link>}
        </section>

        <div className="sticky-drawer-actions">
          <Tooltip label={selected.can.delete.allowed ? "Delete this record" : selected.can.delete.reason}>
            <Button variant="ghost" disabled={!selected.can.delete.allowed} loading={remove.isPending} onClick={() => remove.mutate(selected)}>
              <Trash2 size={15}/> Delete
            </Button>
          </Tooltip>
          <Button disabled={!selected.can.edit.allowed} onClick={() => setForm({ mode: "edit", draft: draftFrom(selected) })}>
            <Pencil size={15}/> Edit
          </Button>
          <Tooltip label={selected.can.restrict.allowed ? "Record why use is not permitted" : selected.can.restrict.reason}>
            <Button disabled={!selected.can.restrict.allowed} onClick={() => { setRestricting(selected); setReason(""); }}>
              <Ban size={15}/> Restrict
            </Button>
          </Tooltip>
          {selected.status === "in_review"
            ? <Tooltip label={selected.can.approve.allowed ? "Approve use" : selected.can.approve.reason}>
                <Button variant="primary" disabled={!selected.can.approve.allowed || act.isPending} loading={actionPending("approve")}
                  onClick={() => act.mutate({ id: selected.id, action: "approve" })}>
                  <UserRoundCheck size={15}/> Approve use
                </Button>
              </Tooltip>
            : <Tooltip label={selected.can.start_review.allowed ? "Open a review" : selected.can.start_review.reason}>
                <Button variant="primary" disabled={!selected.can.start_review.allowed || act.isPending} loading={actionPending("start-review")}
                  onClick={() => act.mutate({ id: selected.id, action: "start-review" })}>
                  <Eye size={15}/> {selected.status === "not_reviewed" ? "Start review" : "Re-review"}
                </Button>
              </Tooltip>}
        </div>
      </div>}
    </Drawer>

    <Modal
      open={Boolean(form)}
      onClose={() => setForm(null)}
      title={form?.mode === "edit" ? `Edit ${selected?.name ?? "AI system"}` : "Add AI system"}
      description={form?.mode === "edit" && selected?.status === "approved"
        ? "Changing purpose, hosting, data, risk, owner, or guardrails withdraws the approval."
        : "Record what you know now. Gaps stay visible until they are filled."}
      footer={<>
        <Button onClick={() => setForm(null)}>Cancel</Button>
        <Button variant="primary" disabled={!form?.draft.name.trim()} loading={save.isPending} onClick={() => form && save.mutate(form)}>
          {form?.mode === "edit" ? "Save changes" : "Add to inventory"}
        </Button>
      </>}
    >
      {form && <div className="form-grid prg-form">
        <Field label="System name" hint={form.draft.name.trim() ? undefined : "A name is required to save."}>
          {props => <input {...props} value={form.draft.name} onChange={event => setDraft({ name: event.target.value })} placeholder="e.g. Support reply assistant"/>}
        </Field>
        <Field label="Vendor">
          {props => <input {...props} value={form.draft.vendor} onChange={event => setDraft({ vendor: event.target.value })} placeholder="e.g. Zendesk"/>}
        </Field>
        <Field label="Purpose" wide hint="What it does and who relies on its output.">
          {props => <textarea {...props} value={form.draft.purpose} onChange={event => setDraft({ purpose: event.target.value })} placeholder="What it does and who relies on its output"/>}
        </Field>
        <Field label="Hosting">
          {props => <select {...props} value={form.draft.hosting} onChange={event => setDraft({ hosting: event.target.value as Draft["hosting"] })}>
            <option value="vendor_hosted">Vendor hosted</option>
            <option value="self_hosted">Self hosted</option>
          </select>}
        </Field>
        <Field label="Risk">
          {props => <select {...props} value={form.draft.risk} onChange={event => setDraft({ risk: event.target.value as RiskLevel })}>
            {(Object.keys(RISK_LEVEL_LABELS) as RiskLevel[]).map(level => <option key={level} value={level}>{RISK_LEVEL_LABELS[level]}</option>)}
          </select>}
        </Field>
        <Field label="Owner">
          {props => <select {...props} value={form.draft.owner_user_id} onChange={event => setDraft({ owner_user_id: event.target.value })}>
            <option value="">Unassigned</option>
            {people.map(person => <option key={person.id} value={person.id}>{person.name}</option>)}
          </select>}
        </Field>
        <Field label="Data classes" hint="Comma separated.">
          {props => <input {...props} value={form.draft.data_classes} onChange={event => setDraft({ data_classes: event.target.value })} placeholder="e.g. Support content, Contact data"/>}
        </Field>
        <label className="checkbox-field prg-check"><input type="checkbox" checked={form.draft.human_review} onChange={event => setDraft({ human_review: event.target.checked })}/> A person reviews output before it is used</label>
        <label className="checkbox-field prg-check"><input type="checkbox" checked={form.draft.trains_on_customer_data} onChange={event => setDraft({ trains_on_customer_data: event.target.checked })}/> Customer data may be used for training</label>
        {form.draft.trains_on_customer_data && <Field label="Training justification" wide hint="Needed before this system can be approved.">
          {props => <textarea {...props} value={form.draft.training_justification}
            onChange={event => setDraft({ training_justification: event.target.value })} placeholder="The contract term or lawful basis that permits it"/>}
        </Field>}
      </div>}
    </Modal>

    <Modal
      open={Boolean(restricting)}
      onClose={() => setRestricting(null)}
      title={restricting ? `Restrict ${restricting.name}` : "Restrict use"}
      description="Restricting is a recorded decision. Say why so the owner knows what would change it."
      footer={<>
        <Button onClick={() => setRestricting(null)}>Cancel</Button>
        <Button variant="danger" disabled={!reason.trim()} loading={actionPending("restrict")}
          onClick={() => restricting && act.mutate({ id: restricting.id, action: "restrict", body: { reason } })}>
          <Ban size={15}/> Restrict use
        </Button>
      </>}
    >
      <div className="form-grid prg-form">
        <Field label="Reason" wide hint="A reason is required. The owner sees it on the record.">
          {props => <textarea {...props} value={reason} onChange={event => setReason(event.target.value)} placeholder="e.g. Vendor terms allow training on recordings"/>}
        </Field>
      </div>
    </Modal>
  </Page>;
}

/** A labelled field whose hint sits outside the label, so the accessible name stays exactly the label. */
function Field({ label, hint, wide, children }: {
  label: string; hint?: string | undefined; wide?: boolean;
  children: (props: { id: string; "aria-describedby"?: string }) => ReactNode;
}) {
  const id = useId();
  return <div className={`prg-field${wide ? " prg-field--wide" : ""}`}>
    <label htmlFor={id}>{label}</label>
    {children({ id, ...(hint ? { "aria-describedby": `${id}-hint` } : {}) })}
    {hint && <small id={`${id}-hint`}>{hint}</small>}
  </div>;
}
