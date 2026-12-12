import { useEffect, useId, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, Download } from "lucide-react";
import { AppApiError } from "../lib/appApi";
import {
  fetchSoc2Criteria, fetchSoc2Matrix, fetchSoc2Program, fetchSoc2Readiness, saveSoc2Program, SOC2_READINESS_LABELS,
  soc2QueryKeys,
} from "../lib/soc2ProgramApi";
import type {
  Soc2CategoryId, Soc2Criterion, Soc2Program, Soc2ProgramInput, Soc2ProgramResponse, Soc2ReadinessState,
  Soc2ReportType, Soc2Status,
} from "../lib/soc2ProgramApi";
import {
  Badge, Button, Card, EmptyState, KpiTile, Page, PageHeader, Progress, SkeletonText, Tabs, useToast,
} from "../components/ui";

const READINESS_TONE: Record<Soc2ReadinessState, "green" | "blue" | "amber" | "red" | "neutral"> = {
  ready: "green", partial: "blue", unproven: "amber", gap: "red", excluded: "neutral",
};

/** What each status means, in the product's wording: an engagement stage, never a certification. */
const STATUS_HINT: Record<Soc2Status, string> = {
  planning: "Scope and report type are being decided.",
  readiness: "Getting ready for the observation period or the auditor.",
  observation: "The Type 2 observation period is running.",
  fieldwork: "The auditor is testing controls.",
  report_issued: "The auditor has issued the report.",
};

interface Draft {
  report_type: Soc2ReportType; as_of_date: string; period_start: string; period_end: string;
  categories: Soc2CategoryId[]; system_name: string; auditor_firm: string; status: Soc2Status; notes: string;
}

function draftFrom(data: Soc2ProgramResponse): Draft {
  const program = data.program;
  return {
    report_type: program?.report_type ?? data.defaults.report_type,
    as_of_date: program?.as_of_date ?? "", period_start: program?.period_start ?? "", period_end: program?.period_end ?? "",
    categories: program?.categories ?? data.defaults.categories, system_name: program?.system_name ?? "",
    auditor_firm: program?.auditor_firm ?? "", status: program?.status ?? data.defaults.status, notes: program?.notes ?? "",
  };
}

function payloadFrom(draft: Draft): Soc2ProgramInput {
  const base = {
    report_type: draft.report_type, categories: draft.categories, system_name: draft.system_name.trim(),
    auditor_firm: draft.auditor_firm.trim(), status: draft.status, notes: draft.notes.trim(),
  };
  return draft.report_type === "type_1"
    ? { ...base, as_of_date: draft.as_of_date || null, period_start: null, period_end: null }
    : { ...base, as_of_date: null, period_start: draft.period_start || null, period_end: draft.period_end || null };
}

function dayCount(start: string, end: string): number | null {
  if (!start || !end) return null;
  return Math.round((new Date(`${end}T00:00:00Z`).getTime() - new Date(`${start}T00:00:00Z`).getTime()) / 86_400_000);
}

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

function saveError(error: unknown): string {
  return error instanceof AppApiError ? error.message : "The program could not be saved.";
}

function download(content: string, filename: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function ProgramForm({ data, program }: { data: Soc2ProgramResponse; program: Soc2Program | null }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<Draft>(() => draftFrom(data));
  const [error, setError] = useState("");
  const serverKey = program ? `${program.updated_at}:${program.status}` : "none";
  useEffect(() => { setDraft(draftFrom(data)); setError(""); }, [serverKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = useMutation({
    mutationFn: () => saveSoc2Program(payloadFrom(draft)),
    onSuccess: () => {
      setError("");
      void queryClient.invalidateQueries({ queryKey: ["app", "soc2"] });
      toast.push({ title: "Program saved", body: "Readiness is recalculated from your records." });
    },
    onError: failure => setError(saveError(failure)),
  });

  const patch = (change: Partial<Draft>) => setDraft(current => ({ ...current, ...change }));
  const editable = data.can.edit.allowed;
  const days = draft.report_type === "type_2" ? dayCount(draft.period_start, draft.period_end) : null;
  const { min_period_days: min, max_period_days: max } = data.limits;
  const periodProblem = days !== null && (days < min || days > max)
    ? `This period covers ${days} days. A Type 2 report covers ${min} to ${max}.` : "";
  const typeHint = data.report_types.find(item => item.id === draft.report_type)?.description;
  const toggleCategory = (id: Soc2CategoryId, on: boolean) =>
    patch({ categories: on ? [...draft.categories, id] : draft.categories.filter(item => item !== id) });

  return <Card className="prg-card">
    <header className="prg-card__header">
      <div><h2>Report scope</h2><p>What the SOC 2 report is about. Readiness below follows this scope.</p></div>
      {program?.origin === "sample" && <Badge tone="amber">Sample program</Badge>}
    </header>
    {!editable && <p className="prg-note" role="note"><CircleAlert size={14}/> {data.can.edit.reason}</p>}
    <form className="form-grid prg-form" onSubmit={event => { event.preventDefault(); setError(""); save.mutate(); }}>
      <Field label="Report type" hint={typeHint}>
        {props => <select {...props} value={draft.report_type} disabled={!editable}
          onChange={event => patch({ report_type: event.target.value as Soc2ReportType })}>
          {data.report_types.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}
        </select>}
      </Field>
      <Field label="Status" hint={STATUS_HINT[draft.status]}>
        {props => <select {...props} value={draft.status} disabled={!editable}
          onChange={event => patch({ status: event.target.value as Soc2Status })}>
          {data.statuses.map(item => <option key={item.id} value={item.id}
            disabled={item.id === "report_issued" && !data.can.set_report_issued.allowed && draft.status !== "report_issued"}>
            {item.label}
          </option>)}
        </select>}
      </Field>
      {draft.report_type === "type_1"
        ? <Field label="As of date" hint="The single date the auditor describes the design of controls on.">
          {props => <input {...props} type="date" value={draft.as_of_date} disabled={!editable}
            onChange={event => patch({ as_of_date: event.target.value })}/>}
        </Field>
        : <>
          <Field label="Period start">
            {props => <input {...props} type="date" value={draft.period_start} disabled={!editable}
              onChange={event => patch({ period_start: event.target.value })}/>}
          </Field>
          <Field label="Period end" hint={periodProblem || (days !== null ? `${days} days` : `${min} to ${max} days after the start`)}>
            {props => <input {...props} type="date" value={draft.period_end} disabled={!editable}
              aria-invalid={periodProblem ? true : undefined} onChange={event => patch({ period_end: event.target.value })}/>}
          </Field>
        </>}
      <Field label="System name">
        {props => <input {...props} type="text" maxLength={200} value={draft.system_name} disabled={!editable}
          onChange={event => patch({ system_name: event.target.value })}/>}
      </Field>
      <Field label="Auditor firm">
        {props => <input {...props} type="text" maxLength={200} value={draft.auditor_firm} disabled={!editable}
          onChange={event => patch({ auditor_firm: event.target.value })}/>}
      </Field>
      <fieldset className="prg-field prg-field--wide soc2-scope">
        <legend>Categories in scope</legend>
        {data.categories.map(category => <label key={category.id} className="checkbox-field prg-check">
          <input type="checkbox" checked={category.required || draft.categories.includes(category.id)}
            disabled={!editable || category.required}
            onChange={event => toggleCategory(category.id, event.target.checked)}/>
          <span><strong>{category.title}</strong>{category.required ? " (always included)" : ""}<br/><small>{category.description}</small></span>
        </label>)}
      </fieldset>
      <Field label="Notes" wide>
        {props => <textarea {...props} rows={3} maxLength={4000} value={draft.notes} disabled={!editable}
          onChange={event => patch({ notes: event.target.value })}/>}
      </Field>
      {error && <p className="prg-error prg-field--wide" role="alert">{error}</p>}
      <div className="prg-field--wide">
        <Button type="submit" variant="primary" loading={save.isPending} disabled={!editable || Boolean(periodProblem)}>
          {program ? "Save program" : "Create program"}
        </Button>
      </div>
    </form>
  </Card>;
}

function ReadinessSection() {
  const readiness = useQuery({ queryKey: soc2QueryKeys.readiness, queryFn: fetchSoc2Readiness });
  if (readiness.isLoading) return <Card className="prg-card"><SkeletonText lines={4}/></Card>;
  if (!readiness.data) return <EmptyState icon={<CircleAlert size={18}/>} title="Readiness is unavailable" copy="The readiness figures could not be loaded." action={<Button onClick={() => readiness.refetch()}>Retry</Button>}/>;
  const data = readiness.data;
  const observation = data.observation;
  const inScope = data.categories.filter(category => category.in_scope);
  return <section aria-labelledby="soc2-readiness-title" className="soc2-readiness">
    <h2 id="soc2-readiness-title" className="soc2-heading">Readiness by category</h2>
    <div className="soc2-kpis">
      <KpiTile label="Ready for the report" value={`${data.overall.percent}%`} tone="green"
        hint={`${data.overall.ready} of ${data.overall.applicable} in-scope criteria`}/>
      <KpiTile label="Gaps" value={data.overall.gap} tone={data.overall.gap ? "red" : "neutral"} hint="In-scope criteria with no proof yet"/>
      {observation && <KpiTile label="In observation"
        value={observation.state === "not_started" ? `Starts in ${observation.starts_in_days} days` : `${observation.percent_elapsed}%`}
        tone="blue" hint={`${observation.start} to ${observation.end}, ${observation.remaining_days} days remaining`}/>}
    </div>
    {!data.program_configured && <p className="prg-note" role="note">No program is set up yet, so only Security is counted.</p>}
    <ul className="soc2-categories">
      {data.categories.map(category => <li key={category.category} className={category.in_scope ? "" : "soc2-categories__out"}>
        <div className="soc2-categories__head">
          <strong>{category.title}</strong>
          {category.in_scope ? <span>{category.ready} of {category.applicable} ready</span> : <Badge tone="neutral">Out of scope</Badge>}
        </div>
        {category.in_scope && <Progress value={category.percent} tone={category.gap ? "amber" : "green"} label={`${category.title} readiness`}/>}
        {category.in_scope && <small>{category.partial} partial, {category.unproven} unproven, {category.gap} gaps, {category.excluded} excluded</small>}
      </li>)}
    </ul>
    {inScope.length === 0 && <p className="prg-note">No category is in scope.</p>}
    <p className="soc2-disclaimer">{data.note}</p>
  </section>;
}

function CriterionRow({ criterion }: { criterion: Soc2Criterion }) {
  const control = criterion.control;
  return <li className="soc2-criterion">
    <details>
      <summary>
        <span className="soc2-criterion__code">{criterion.code}</span>
        <span className="soc2-criterion__summary">{criterion.summary}</span>
        {control
          ? <Badge tone={READINESS_TONE[control.readiness]}>{SOC2_READINESS_LABELS[control.readiness]}</Badge>
          : <Badge tone="neutral">Not tracked</Badge>}
      </summary>
      <dl className="soc2-criterion__detail">
        <dt>COSO principle</dt><dd>{criterion.coso_principle === null ? "Not specified" : `Principle ${criterion.coso_principle}`}</dd>
        <dt>Points of focus</dt>
        <dd>{criterion.points_of_focus.length
          ? <ul>{criterion.points_of_focus.map(point => <li key={point}>{point}</li>)}</ul> : "None listed"}</dd>
        <dt>Automated checks</dt><dd>{criterion.check_modules.length ? criterion.check_modules.join(", ") : "None mapped"}</dd>
        {control?.exception_note && <><dt>Exception note</dt><dd>{control.exception_note}</dd></>}
      </dl>
    </details>
  </li>;
}

function CriteriaSection() {
  const criteria = useQuery({ queryKey: soc2QueryKeys.criteria, queryFn: fetchSoc2Criteria });
  const [category, setCategory] = useState<string>("security");
  const data = criteria.data;
  const families = useMemo(() => (data?.families ?? []).filter(family => family.category === category), [data, category]);
  if (criteria.isLoading) return <Card className="prg-card"><SkeletonText lines={5}/></Card>;
  if (!data) return <EmptyState icon={<CircleAlert size={18}/>} title="Criteria are unavailable" copy="The SOC 2 criteria could not be loaded." action={<Button onClick={() => criteria.refetch()}>Retry</Button>}/>;
  const items = data.categories.map(item => ({
    id: item.id, label: item.in_scope ? item.title : `${item.title} (out of scope)`,
    count: data.families.filter(family => family.category === item.id).reduce((sum, family) => sum + family.criteria.length, 0),
  }));
  return <section aria-labelledby="soc2-criteria-title" className="soc2-criteria">
    <h2 id="soc2-criteria-title" className="soc2-heading">Criteria browser</h2>
    <Tabs items={items} active={category} onChange={setCategory}/>
    {families.length === 0
      ? <EmptyState icon={<CircleAlert size={18}/>} title="No criteria in this category" copy="This category has no criteria in the catalog yet."/>
      : families.map(family => <div key={family.id} className="soc2-family">
        <h3>{family.title || family.id.toUpperCase()}</h3>
        <ul>{family.criteria.map(criterion => <CriterionRow key={criterion.code} criterion={criterion}/>)}</ul>
      </div>)}
  </section>;
}

export function Soc2Page() {
  const toast = useToast();
  const program = useQuery({ queryKey: soc2QueryKeys.program, queryFn: fetchSoc2Program });
  const exporting = useMutation({
    mutationFn: fetchSoc2Matrix,
    onSuccess: file => download(file.content, file.filename, file.type),
    onError: failure => toast.push({ title: "Export failed", body: saveError(failure), tone: "error" }),
  });
  const data = program.data;
  const status = data?.program?.status;
  return <Page>
    <PageHeader eyebrow="Compliance" title="SOC 2"
      description={status === "report_issued" ? "Report issued. Readiness continues to track your records."
        : status === "observation" ? "In observation. Readiness shows what your records prove today."
        : "Plan the report, then see how ready your records are for it."}
      actions={<>
        <Button onClick={() => exporting.mutate("csv")} loading={exporting.isPending && exporting.variables === "csv"}><Download size={14}/> Export matrix (CSV)</Button>
        <Button onClick={() => exporting.mutate("json")} loading={exporting.isPending && exporting.variables === "json"}><Download size={14}/> Export matrix (JSON)</Button>
      </>}/>
    {program.isLoading && <Card className="prg-card"><SkeletonText lines={6}/></Card>}
    {program.isError && <EmptyState icon={<CircleAlert size={18}/>} title="The SOC 2 program could not be loaded" copy="Check your connection and try again." action={<Button onClick={() => program.refetch()}>Retry</Button>}/>}
    {data && <ProgramForm data={data} program={data.program}/>}
    <ReadinessSection/>
    <CriteriaSection/>
  </Page>;
}
