import { actorCan } from "../lib/permissions";
import { cloneElement, useId, useMemo, useState } from "react";
import type { ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity, ArrowRight, BadgeCheck, CircleAlert, CircleCheck, Grid3x3, Link2, Plus, Send, ShieldCheck,
  TrendingDown, TriangleAlert,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, createRisk, fetchSession, fetchVendors,
  fetchRisks, linkRiskControl, riskAction, riskQueryKeys, RISK_STATUS_LABELS, updateRisk,
} from "../lib/appApi";
import { useAllControls } from "../lib/frameworks";
import type { Risk } from "../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter,
  Page, PageHeader, Pagination, Progress, SearchField, SegmentedControl, Skeleton, SkeletonText, Status, Stepper,
  Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";
import { ControlOptions } from "../components/ControlOptions";

const STAGES: Array<Risk["status"]> = ["draft", "in_review", "approved", "closed"];
const BAND_TONE = { critical: "red", high: "amber", medium: "blue", low: "green", unscored: "neutral" } as const;
const TREATMENTS = ["mitigate", "avoid", "accept", "transfer"] as const;
const SCALE = [1, 2, 3, 4, 5];

const TREATMENT_LABELS: Record<(typeof TREATMENTS)[number], string> = {
  mitigate: "Mitigate", avoid: "Avoid", accept: "Accept", transfer: "Transfer",
};

/** A labelled field whose hint is announced as a description, not as part of the name. */
function Field({ label, hint, span, children }: {
  label: string; hint?: string; span?: boolean;
  children: ReactElement<{ id?: string; "aria-describedby"?: string }>;
}) {
  const id = useId();
  return <div className={clsx("tr-field", span && "span-2")}>
    <label htmlFor={id}>{label}</label>
    {cloneElement(children, { id, ...(hint ? { "aria-describedby": `${id}-hint` } : {}) })}
    {hint && <small id={`${id}-hint`}>{hint}</small>}
  </div>;
}

/**
 * Residual likelihood by impact, counted from the rows in view. An occupied cell
 * takes the band the API returned for its scenarios; an empty cell only shades
 * by position, so the chart never restates a threshold the server owns.
 */
function RiskHeatMap({ rows }: { rows: Risk[] }) {
  const scored = rows.filter(risk => risk.residual_likelihood !== null && risk.residual_impact !== null);
  const cell = (likelihood: number, impact: number) =>
    scored.filter(risk => risk.residual_likelihood === likelihood && risk.residual_impact === impact);
  return <div className="tr-heat">
    <div className="tr-heat__y" aria-hidden="true"><span>Likelihood</span></div>
    <div className="tr-heat__grid" role="group" aria-label="Residual heat map by likelihood and impact">
      {[...SCALE].reverse().map(likelihood => <div className="tr-heat__row" key={likelihood}>
        <span className="tr-heat__tick" aria-hidden="true">{likelihood}</span>
        {SCALE.map(impact => {
          const here = cell(likelihood, impact);
          const band = here[0]?.residual_band ?? null;
          return <span key={impact} role="img"
            className={clsx("tr-heat__cell", band ? `is-${band}` : "is-empty")}
            style={{ "--heat": (likelihood * impact) / 25 } as React.CSSProperties}
            aria-label={`Likelihood ${likelihood}, impact ${impact}: ${here.length} scenario${here.length === 1 ? "" : "s"}`}
            title={here.length ? here.map(risk => risk.code).join(", ") : undefined}>
            {here.length > 0 ? here.length : ""}
          </span>;
        })}
      </div>)}
      <div className="tr-heat__row tr-heat__row--axis" aria-hidden="true">
        <span className="tr-heat__tick"/>
        {SCALE.map(impact => <span key={impact} className="tr-heat__tick">{impact}</span>)}
      </div>
      <p className="tr-heat__x" aria-hidden="true">Impact</p>
    </div>
  </div>;
}

function shortDate(value: string | null) {
  if (!value) return "Not set";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function RisksPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [statuses, setStatuses] = useState<string[]>([]);
  const [scope, setScope] = useState<"open" | "all">("open");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [planDraft, setPlanDraft] = useState("");
  const [acceptanceDraft, setAcceptanceDraft] = useState("");
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState({ scenario: "", description: "", category: "Security" });

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const risks = useQuery({
    queryKey: [...riskQueryKeys.risks, scope],
    queryFn: () => fetchRisks(scope === "all"),
  });
  // Controls of every framework, grouped by framework in the picker.
  const { groups: controlGroups } = useAllControls();
  const vendors = useQuery({ queryKey: [...riskQueryKeys.vendors, "current"], queryFn: () => fetchVendors() });

  const rows = risks.data?.risks ?? [];
  const selected = rows.find(risk => risk.id === selectedId) ?? null;

  const refresh = () => void queryClient.invalidateQueries({ queryKey: riskQueryKeys.risks });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createRisk(draft),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ scenario: "", description: "", category: "Security" });
      setSelectedId(result.risk.id);
      toast.push({ title: `${result.risk.code} recorded`, body: "Score it and choose a treatment to submit.", tone: "success" });
    },
    onError: failed,
  });

  const patch = useMutation({
    mutationFn: (input: { id: string; patch: Record<string, unknown>; label: string }) =>
      updateRisk(input.id, input.patch),
    onSuccess: (result, input) => {
      refresh();
      const risk = result.risk;
      const scored = risk.inherent_score !== null && risk.residual_score !== null;
      toast.push({
        title: input.label,
        tone: "success",
        ...(scored ? { body: `Inherent ${risk.inherent_score}, residual ${risk.residual_score}.` } : {}),
      });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: string; action: "submit" | "approve" | "close" | "reopen" }) =>
      riskAction(input.id, input.action),
    onSuccess: (result, input) => {
      refresh();
      const risk = result.risk;
      const messages: Record<string, string> = {
        submit: `${risk.code} submitted for approval`,
        approve: `${risk.code} approved by ${risk.approved_by_name ?? "an approver"}`,
        close: `${risk.code} closed`,
        reopen: `${risk.code} reopened as a draft`,
      };
      toast.push({ title: messages[input.action] ?? "Updated", tone: "success" });
    },
    onError: failed,
  });

  const link = useMutation({
    mutationFn: (input: { id: string; controlId: string }) => linkRiskControl(input.id, input.controlId),
    onSuccess: result => {
      refresh();
      toast.push({ title: "Control linked", body: `${result.risk.control_count} mitigating control(s).`, tone: "success" });
    },
    onError: failed,
  });

  const categoryOptions = useMemo(() => Array.from(new Set(rows.map(risk => risk.category))).sort(), [rows]);

  const visible = useMemo(() => rows.filter(risk => {
    if (categories.length > 0 && !categories.includes(risk.category)) return false;
    if (statuses.length > 0 && !statuses.includes(RISK_STATUS_LABELS[risk.status])) return false;
    return `${risk.code} ${risk.scenario} ${risk.description}`.toLowerCase().includes(query.toLowerCase());
  }), [categories, query, rows, statuses]);

  const paged = usePaged(visible, 12, `${query}|${scope}|${categories.join()}|${statuses.join()}`);

  const awaiting = rows.filter(risk => risk.status === "in_review");
  const highResidual = rows.filter(risk => risk.residual_band === "critical" || risk.residual_band === "high");
  const unscored = rows.filter(risk => risk.inherent_score === null);
  const acceptedHigh = rows.filter(risk => risk.treatment === "accept" && risk.needs_written_acceptance);

  const openDrawer = (risk: Risk) => {
    setSelectedId(risk.id);
    setPlanDraft(risk.treatment_plan);
    setAcceptanceDraft(risk.acceptance_note);
  };

  const columns: Array<DataColumn<Risk>> = [
    { id: "code", header: "ID", nowrap: true, width: "76px", sortValue: risk => risk.code, cell: risk => <strong className="control-code">{risk.code}</strong> },
    {
      id: "scenario",
      header: "Risk scenario",
      width: "32%",
      sortValue: risk => risk.scenario,
      cell: risk => <><strong>{risk.scenario}</strong><small>{risk.origin === "sample" && <Badge tone="amber">Sample</Badge>} {risk.category}</small></>,
    },
    { id: "owner", header: "Owner", nowrap: true, sortValue: risk => risk.owner_name ?? "", cell: risk => risk.owner_name
        ? <span className="policy-owner"><Avatar name={risk.owner_name}/> {risk.owner_name}</span>
        : <Badge tone="red">Unassigned</Badge>, hideBelow: "sm" },
    {
      id: "inherent",
      header: "Inherent",
      nowrap: true,
      sortValue: risk => risk.inherent_score ?? -1,
      cell: risk => <span className={`risk-score risk-score--${risk.inherent_band}`}>{risk.inherent_score ?? "?"}</span>,
    },
    {
      id: "residual",
      header: "Residual",
      nowrap: true,
      sortValue: risk => risk.residual_score ?? -1,
      cell: risk => <span className="risk-residual">
        <ArrowRight size={12} className="risk-residual__arrow" aria-hidden="true"/>
        <span className={`risk-score risk-score--${risk.residual_band}`}>{risk.residual_score ?? "?"}</span>
        {risk.reduction !== null && risk.reduction > 0 && <small title={`Reduced by ${risk.reduction}`}><TrendingDown size={11}/> {risk.reduction}</small>}
      </span>,
    },
    { id: "treatment", header: "Treatment", nowrap: true, sortValue: risk => risk.treatment ?? "", cell: risk => risk.treatment
        ? <Badge tone={risk.treatment === "accept" ? "amber" : "neutral"}>{TREATMENT_LABELS[risk.treatment]}</Badge>
        : <span className="quiet-inline">Not chosen</span>, hideBelow: "md" },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: risk => STAGES.indexOf(risk.status),
      cell: risk => <Badge tone={risk.status === "approved" ? "green" : risk.status === "in_review" ? "amber" : "neutral"}>
        {RISK_STATUS_LABELS[risk.status]}
      </Badge>,
    },
    {
      id: "controls",
      header: "Controls",
      nowrap: true,
      sortValue: risk => risk.control_count,
      cell: risk => risk.control_count === 0
        ? <span className="quiet-inline">None</span>
        : <Badge tone="blue"><Link2 size={12}/> {risk.control_count}</Badge>,
      hideBelow: "md",
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: risk => <Menu label={`Actions for ${risk.code}`} actions={[
        { id: "open", label: "Open risk", onSelect: () => openDrawer(risk) },
        { id: "submit", label: risk.can.submit.allowed ? "Submit for approval" : `Submit: ${risk.can.submit.reason}`,
          icon: <Send size={15}/>, disabled: !risk.can.submit.allowed,
          onSelect: () => act.mutate({ id: risk.id, action: "submit" }) },
        { id: "approve", label: risk.can.approve.allowed ? "Approve treatment" : `Approve: ${risk.can.approve.reason}`,
          icon: <BadgeCheck size={15}/>, disabled: !risk.can.approve.allowed,
          onSelect: () => act.mutate({ id: risk.id, action: "approve" }) },
        { id: "close", label: risk.can.close.allowed ? "Close" : `Close: ${risk.can.close.reason}`,
          icon: <CircleCheck size={15}/>, disabled: !risk.can.close.allowed,
          onSelect: () => act.mutate({ id: risk.id, action: "close" }) },
        { id: "reopen", label: risk.can.reopen.allowed ? "Reopen" : `Reopen: ${risk.can.reopen.reason}`,
          tone: "danger", disabled: !risk.can.reopen.allowed,
          onSelect: () => act.mutate({ id: risk.id, action: "reopen" }) },
      ]}/>,
    },
  ];

  const scoreSelect = (label: string, field: string, value: number | null) => <label className="control-field">{label}
    <select value={value ?? ""} disabled={!selected?.can.edit.allowed}
      onChange={event => selected && patch.mutate({
        id: selected.id,
        patch: { [field]: event.target.value ? Number(event.target.value) : null },
        label: "Score updated",
      })}>
      <option value="">Not scored</option>
      {SCALE.map(number => <option key={number} value={number}>{number}</option>)}
    </select>
  </label>;

  const pendingAction = act.isPending ? act.variables?.action : null;
  const pendingPatch = patch.isPending ? patch.variables?.label : null;
  const treatmentMix = [
    ...TREATMENTS.map(value => ({ id: value, label: TREATMENT_LABELS[value], count: rows.filter(risk => risk.treatment === value).length })),
    { id: "none", label: "Not chosen", count: rows.filter(risk => risk.treatment === null).length },
  ];
  const bandMix = (["critical", "high", "medium", "low", "unscored"] as const).map(band => ({
    id: band,
    label: band === "unscored" ? "Unscored" : `${band.charAt(0).toUpperCase()}${band.slice(1)}`,
    count: rows.filter(risk => risk.residual_band === band).length,
  }));
  const approvedCount = rows.filter(risk => risk.status === "approved").length;

  return <Page className="risks-page tr-page">
    <PageHeader
      eyebrow="Risk"
      title="Risk register"
      description="Scores are likelihood times impact, computed on read. Treatment approval follows the same segregation of duties as policy approval."
      actions={<Button variant="primary" disabled={!actorCan(session.data, "risks:write")} onClick={() => setCreating(true)}>
        <Plus size={16}/> Add scenario
      </Button>}
    />

    {risks.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load the register</strong><small>{risks.error instanceof AppApiError ? risks.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={risks.isFetching} onClick={() => risks.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid tr-kpis">
      <KpiTile feature label="High residual" value={risks.isPending ? <Skeleton width={54} height={30}/> : risks.isError ? "–" : highResidual.length} icon={<TriangleAlert size={15}/>} hint="Residual score 12 or above"/>
      <KpiTile label="Scenarios" value={risks.isPending ? <Skeleton width={54} height={30}/> : risks.isError ? "–" : rows.length} icon={<Activity size={15}/>} hint={`${approvedCount} approved`} tone={risks.isError ? "neutral" : "purple"}/>
      <KpiTile label="Awaiting approval" value={risks.isPending ? <Skeleton width={54} height={30}/> : risks.isError ? "–" : awaiting.length} icon={<Send size={15}/>} hint="Submitted for review" tone={risks.isError ? "neutral" : awaiting.length ? "amber" : "green"}/>
      <KpiTile label="Unscored" value={risks.isPending ? <Skeleton width={54} height={30}/> : risks.isError ? "–" : unscored.length} icon={<CircleAlert size={15}/>} hint="Cannot be submitted yet" tone={risks.isError ? "neutral" : unscored.length ? "amber" : "green"}/>
    </div>

    {acceptedHigh.length > 0 && <Card className="control-note tr-note">
      <TriangleAlert size={17}/>
      <span>
        <strong>{acceptedHigh.length} accepted risk(s) sit at or above the acceptance threshold</strong>
        <small>Approving an accepted risk with a residual score of 12 or more requires a written acceptance on the record.</small>
      </span>
    </Card>}

    <div className="tr-insights">
      <Card className="tr-panel tr-heat-card">
        <header className="tr-panel__head">
          <span className="tr-panel__icon"><Grid3x3 size={15}/></span>
          <div><h2>Residual heat map</h2><p>Scenarios in this view by residual likelihood and impact</p></div>
        </header>
        {risks.isPending ? <SkeletonText lines={5}/> : <RiskHeatMap rows={rows}/>}
      </Card>
      <Card className="tr-panel">
        <header className="tr-panel__head">
          <span className="tr-panel__icon"><ShieldCheck size={15}/></span>
          <div><h2>Treatment mix</h2><p>How each scenario in this view is being handled</p></div>
        </header>
        {risks.isPending ? <SkeletonText lines={5}/> : <ul className="tr-mix">
          {treatmentMix.map(item => <li key={item.id}>
            <span className="tr-mix__label">{item.label}</span>
            <Progress value={rows.length ? Math.round((item.count / rows.length) * 100) : 0}
              tone={item.id === "accept" ? "amber" : item.id === "none" ? "neutral" : "purple"}
              label={`${item.label}: ${item.count} of ${rows.length}`}/>
            <strong>{item.count}</strong>
          </li>)}
        </ul>}
        {!risks.isPending && <div className="tr-bands">
          <h3>Residual bands</h3>
          <div className="tr-bands__bar" aria-hidden="true">
            {bandMix.filter(item => item.count > 0).map(item => <i key={item.id} className={`is-${item.id}`} style={{ flexGrow: item.count }}/>)}
          </div>
          <ul className="tr-bands__legend">
            {bandMix.map(item => <li key={item.id} className={`is-${item.id}`}>{item.label} <strong>{item.count}</strong></li>)}
          </ul>
        </div>}
      </Card>
    </div>

    <Card className="table-card tr-table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search scenarios"/>
        <MultiSelectFilter label="Category" options={categoryOptions} selected={categories} onChange={setCategories}/>
        <MultiSelectFilter label="Status" options={Object.values(RISK_STATUS_LABELS)} selected={statuses} onChange={setStatuses}/>
        <span className="toolbar-spacer"/>
        <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[
          { id: "open", label: "Open" }, { id: "all", label: "Include closed" },
        ]}/>
      </div>
      {risks.isPending
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : <DataTable
            caption="Risk register"
            columns={columns}
            rows={paged.pageItems}
            rowKey={risk => risk.id}
            onRowClick={openDrawer}
            defaultSort={{ columnId: "inherent", direction: "desc" }}
            empty={<EmptyState icon={<Activity size={26}/>} title="No scenarios match" copy="Clear the filters to see the full register."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="scenarios" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected ? `${selected.code} ${selected.scenario}`.slice(0, 80) : "Risk"} width={720}>
      {selected && <div className="risk-detail-v2 tr-detail">
        <div className="drawer-meta">
          <Status state={selected.status === "approved" ? "passing" : selected.status === "in_review" ? "review" : "draft"}>
            {RISK_STATUS_LABELS[selected.status]}
          </Status>
          <Badge tone={BAND_TONE[selected.residual_band]}>Residual {selected.residual_score ?? "?"}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
          <span>{selected.category}</span>
        </div>
        <p className="tr-detail__lede">{selected.description || "No description recorded."}</p>

        <Stepper current={STAGES.indexOf(selected.status)}
          steps={STAGES.map(stage => ({ id: stage, label: RISK_STATUS_LABELS[stage] }))}/>

        <section className="tr-section">
          <header><h3>Scoring</h3><p>Each score is likelihood times impact, on a 1 to 5 scale.</p></header>
          <div className="risk-score-grid">
            {scoreSelect("Inherent likelihood", "inherent_likelihood", selected.inherent_likelihood)}
            {scoreSelect("Inherent impact", "inherent_impact", selected.inherent_impact)}
            {scoreSelect("Residual likelihood", "residual_likelihood", selected.residual_likelihood)}
            {scoreSelect("Residual impact", "residual_impact", selected.residual_impact)}
          </div>
          {!selected.can.edit.allowed && <p className="quiet-line">{selected.can.edit.reason}</p>}

          <div className="risk-score-summary">
            <div><span>Inherent</span><strong className={`risk-score risk-score--${selected.inherent_band}`}>{selected.inherent_score ?? "?"}</strong></div>
            <div><span>Residual</span><strong className={`risk-score risk-score--${selected.residual_band}`}>{selected.residual_score ?? "?"}</strong></div>
            <div><span>Reduction</span><strong className="tr-reduction">{selected.reduction ?? "?"}</strong></div>
          </div>
          {selected.inherent_score !== null && <div className="roadmap-progress-row">
            <Progress
              value={selected.residual_score !== null ? Math.round((selected.residual_score / 25) * 100) : 0}
              tone={selected.residual_band === "critical" || selected.residual_band === "high" ? "red" : "green"}
              label="Residual exposure"/>
            <small>{selected.residual_score ?? "?"} of 25 residual</small>
          </div>}
        </section>

        <section className="tr-section">
          <header><h3>Treatment decision</h3><p>Choose how the scenario is handled and describe the plan.</p></header>
          <label className="control-field">Treatment
            <select value={selected.treatment ?? ""} disabled={!selected.can.edit.allowed}
              onChange={event => patch.mutate({
                id: selected.id, patch: { treatment: event.target.value || null }, label: "Treatment updated",
              })}>
              <option value="">Not chosen</option>
              {TREATMENTS.map(value => <option key={value} value={value}>{value}</option>)}
            </select>
          </label>

          <label className="control-field">Treatment plan
            <textarea value={planDraft} rows={4} disabled={!selected.can.edit.allowed}
              onChange={event => setPlanDraft(event.target.value)}
              placeholder="What is being done, by whom, and by when"/>
          </label>
          <div className="tr-inline-actions">
            <Button size="sm" disabled={planDraft === selected.treatment_plan || patch.isPending}
              loading={pendingPatch === "Treatment plan saved"}
              onClick={() => patch.mutate({ id: selected.id, patch: { treatment_plan: planDraft }, label: "Treatment plan saved" })}>
              Save plan
            </Button>
            {planDraft !== selected.treatment_plan && <small className="quiet-inline">Unsaved changes</small>}
          </div>

          {selected.needs_written_acceptance && <>
            <Card className="control-note">
              <TriangleAlert size={17}/>
              <span>
                <strong>A written acceptance is required</strong>
                <small>This risk is being accepted with a residual score of {selected.residual_score}. Record who accepted it and on what basis.</small>
              </span>
            </Card>
            <label className="control-field">Written acceptance
              <textarea value={acceptanceDraft} rows={3} disabled={!selected.can.edit.allowed}
                onChange={event => setAcceptanceDraft(event.target.value)}
                placeholder="Who accepted this, on what basis, and when it will be revisited"/>
            </label>
            <div className="tr-inline-actions">
              <Button size="sm" disabled={acceptanceDraft === selected.acceptance_note || patch.isPending}
                loading={pendingPatch === "Acceptance recorded"}
                onClick={() => patch.mutate({ id: selected.id, patch: { acceptance_note: acceptanceDraft }, label: "Acceptance recorded" })}>
                Save acceptance
              </Button>
            </div>
          </>}
        </section>

        <dl className="detail-list">
          <div><dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}</dd></div>
          <div><dt>Identified</dt><dd>{shortDate(selected.identified_at)}</dd></div>
          <div><dt>Approved by</dt><dd>{selected.approved_by_name ?? "Not approved"}</dd></div>
          <div><dt>Next review</dt><dd>{shortDate(selected.next_review_at)}</dd></div>
        </dl>

        <section className="tr-section">
          <header><h3>Mitigating controls</h3><p>{selected.controls.length === 0 ? "None linked yet" : `${selected.controls.length} linked`}</p></header>
          {selected.controls.length === 0
            ? <p className="quiet-empty">No controls are linked to this scenario.</p>
            : <div className="tr-rows">{selected.controls.map(control => <div className="simple-row" key={control.id}>
                <ShieldCheck size={16}/>
                <span>{control.code} {control.title}</span>
                <Badge tone={control.implementation_status === "implemented" ? "green" : "amber"}>
                  {control.implementation_status.replace(/_/g, " ")}
                </Badge>
              </div>)}</div>}
          <select className="control-link-select" defaultValue="" aria-label="Link a mitigating control"
            disabled={!selected.can.edit.allowed || link.isPending}
            onChange={event => {
              if (!event.target.value) return;
              link.mutate({ id: selected.id, controlId: event.target.value });
              event.target.value = "";
            }}>
            <option value="">Link a mitigating control</option>
            <ControlOptions groups={controlGroups} exclude={selected.controls.map(item => item.id)}/>
          </select>
        </section>

        {selected.vendors.length > 0 && <section className="tr-section">
          <header><h3>Related vendors</h3></header>
          <div className="tr-rows">{selected.vendors.map(vendor => <div className="simple-row" key={vendor.id}>
            <Link2 size={16}/><span>{vendor.name}</span><Badge tone={BAND_TONE[vendor.criticality]}>{vendor.criticality}</Badge>
          </div>)}</div>
        </section>}

        <div className="sticky-drawer-actions">
          <Tooltip label={selected.can.submit.allowed ? "Send for approval" : selected.can.submit.reason}>
            <Button disabled={!selected.can.submit.allowed} loading={pendingAction === "submit"}
              onClick={() => act.mutate({ id: selected.id, action: "submit" })}>
              <Send size={15}/> Submit
            </Button>
          </Tooltip>
          <Tooltip label={selected.can.approve.allowed ? "Approve the treatment" : selected.can.approve.reason}>
            <Button variant="primary" disabled={!selected.can.approve.allowed} loading={pendingAction === "approve"}
              onClick={() => act.mutate({ id: selected.id, action: "approve" })}>
              <BadgeCheck size={15}/> Approve
            </Button>
          </Tooltip>
        </div>
      </div>}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="Add risk scenario"
      description="Describe what could happen and what it would cost. Scoring and treatment come next."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.scenario.trim()} loading={create.isPending} onClick={() => create.mutate()}>
          Add scenario
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label="Scenario" hint="A short statement of what could go wrong. Required.">
          <input value={draft.scenario} onChange={event => setDraft({ ...draft, scenario: event.target.value })} placeholder="e.g. Unauthorized access to the cardholder data environment"/>
        </Field>
        <Field span label="Description" hint="How it could happen and what it would cost.">
          <textarea value={draft.description} rows={3} onChange={event => setDraft({ ...draft, description: event.target.value })} placeholder="How it could happen and what the impact would be"/>
        </Field>
        <Field span label="Category" hint="Used to group and filter the register.">
          <input value={draft.category} onChange={event => setDraft({ ...draft, category: event.target.value })} placeholder="e.g. Security, Operational, Third party"/>
        </Field>
      </div>
    </Modal>
  </Page>;
}
