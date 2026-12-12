import { actorCan } from "../lib/permissions";
import { useId, useMemo, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  CalendarClock, Check, CircleAlert, CircleCheck, Flag, GitBranch, Layers, ListChecks, Pencil, Play,
  RotateCcw, ShieldCheck, Trash2, TriangleAlert, Unlock, X,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, complianceQueryKeysV2, fetchAudits, fetchControls, fetchFrameworks, fetchSession,
} from "../lib/appApi";
import {
  addMilestoneDependency, createMilestone, deleteMilestone, fetchMilestones, linkMilestoneControl,
  MILESTONE_STATUS_LABELS, milestoneAction, PHASE_LABELS, PHASES, programQueryKeys, removeMilestoneDependency,
  SCHEDULE_LABELS, unlinkMilestoneControl, updateMilestone,
} from "../lib/programApi";
import type { Milestone, Phase, ScheduleState } from "../lib/programApi";
import {
  Avatar, Badge, Button, Card, Drawer, EmptyState, KpiTile, Modal, MultiSelectFilter, Page, PageHeader,
  Progress, SearchField, SegmentedControl, Skeleton, SkeletonText, Status, Stepper, Tooltip, trackSpotlight, useToast,
} from "../components/ui";

const SCHEDULE_TONE: Record<ScheduleState, "green" | "amber" | "red" | "purple" | "neutral" | "blue"> = {
  complete: "purple", blocked: "red", overdue: "red", due_soon: "amber", waiting: "blue",
  on_track: "green", unscheduled: "neutral",
};
const PROGRESS_TONE: Partial<Record<ScheduleState, "red" | "amber" | "purple">> = {
  blocked: "red", overdue: "red", due_soon: "amber", complete: "purple",
};

interface Draft { title: string; detail: string; framework_id: string; phase: Phase; owner_user_id: string; due_date: string }
const emptyDraft: Draft = { title: "", detail: "", framework_id: "", phase: "scope", owner_user_id: "", due_date: "" };

function shortDate(value: string | null) {
  if (!value) return "No due date";
  const parsed = new Date(value.length === 10 ? `${value}T00:00:00` : value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function dueHint(milestone: Milestone) {
  if (milestone.days_until_due === null) return shortDate(milestone.due_date);
  if (milestone.days_until_due < 0) return `${Math.abs(milestone.days_until_due)}d overdue`;
  if (milestone.days_until_due === 0) return "Due today";
  return `Due in ${milestone.days_until_due}d`;
}

export function RoadmapPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [framework, setFramework] = useState("all");
  const [owners, setOwners] = useState<string[]>([]);
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [form, setForm] = useState<{ mode: "create" | "edit"; draft: Draft } | null>(null);
  const [blocking, setBlocking] = useState<Milestone | null>(null);
  const [note, setNote] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const data = useQuery({ queryKey: programQueryKeys.roadmap, queryFn: fetchMilestones });
  const frameworks = useQuery({ queryKey: complianceQueryKeysV2.frameworks, queryFn: fetchFrameworks });
  const audits = useQuery({ queryKey: complianceQueryKeysV2.audits, queryFn: fetchAudits });
  const controls = useQuery({ queryKey: complianceQueryKeysV2.controls, queryFn: () => fetchControls() });

  const milestones = data.data?.milestones ?? [];
  const selected = milestones.find(item => item.id === selectedId) ?? null;
  const mayAuthor = actorCan(session.data, "roadmap:write");

  const refresh = () => void queryClient.invalidateQueries({ queryKey: programQueryKeys.roadmap });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const save = useMutation({
    mutationFn: (input: { mode: "create" | "edit"; draft: Draft }) => {
      const payload = {
        title: input.draft.title.trim(), detail: input.draft.detail.trim(), phase: input.draft.phase,
        framework_id: input.draft.framework_id || null, owner_user_id: input.draft.owner_user_id || null,
        due_date: input.draft.due_date || null,
      };
      return input.mode === "create" ? createMilestone(payload) : updateMilestone(selected!.id, payload);
    },
    onSuccess: (result, input) => {
      refresh();
      setForm(null);
      setSelectedId(result.milestone.id);
      toast.push({ title: input.mode === "create" ? `${result.milestone.title} added` : "Milestone saved", tone: "success" });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: number; action: "start" | "block" | "unblock" | "complete" | "reopen"; body?: Record<string, unknown> }) =>
      milestoneAction(input.id, input.action, input.body ?? {}),
    onSuccess: (result, input) => {
      refresh();
      setBlocking(null);
      setNote("");
      const messages = {
        start: "started", block: "marked blocked", unblock: "unblocked", complete: "completed", reopen: "reopened",
      };
      toast.push({ title: `${result.milestone.title} ${messages[input.action]}`, tone: input.action === "block" ? "warning" : "success" });
    },
    onError: failed,
  });

  const relate = useMutation({
    mutationFn: (input: { id: number; kind: "control" | "dependency"; ref: string; remove?: boolean }) => {
      if (input.kind === "control") {
        return input.remove ? unlinkMilestoneControl(input.id, input.ref) : linkMilestoneControl(input.id, input.ref);
      }
      return input.remove
        ? removeMilestoneDependency(input.id, Number(input.ref))
        : addMilestoneDependency(input.id, Number(input.ref));
    },
    onSuccess: refresh,
    onError: failed,
  });

  const remove = useMutation({
    mutationFn: (milestone: Milestone) => deleteMilestone(milestone.id),
    onSuccess: (_result, milestone) => { refresh(); setSelectedId(null); toast.push({ title: `${milestone.title} deleted`, tone: "success" }); },
    onError: failed,
  });

  const frameworkOptions = useMemo(() => {
    const names = Array.from(new Set(milestones.map(item => item.framework_name ?? "Program wide"))).sort();
    return [{ id: "all", label: "All frameworks" }, ...names.map(name => ({ id: name, label: name }))];
  }, [milestones]);
  const ownerOptions = useMemo(
    () => Array.from(new Set(milestones.map(item => item.owner_name ?? "Unassigned"))).sort(),
    [milestones],
  );

  const visible = useMemo(() => milestones.filter(item => {
    if (framework !== "all" && (item.framework_name ?? "Program wide") !== framework) return false;
    if (owners.length > 0 && !owners.includes(item.owner_name ?? "Unassigned")) return false;
    return `${item.title} ${item.detail} ${item.framework_name ?? ""}`.toLowerCase().includes(query.toLowerCase());
  }), [framework, milestones, owners, query]);

  const measured = visible.filter(item => item.progress !== null);
  const averageProgress = measured.length === 0 ? null
    : Math.round(measured.reduce((sum, item) => sum + (item.progress ?? 0), 0) / measured.length);
  const attention = visible.filter(item => item.schedule_state === "overdue" || item.schedule_state === "blocked").length;
  const complete = visible.filter(item => item.status === "complete").length;
  const currentPhase = (() => {
    const index = PHASES.findIndex(phase => visible.some(item => item.phase === phase && item.status !== "complete"));
    return index === -1 ? PHASES.length - 1 : index;
  })();

  const today = new Date().toISOString().slice(0, 10);
  const nextAudit = (audits.data?.audits ?? [])
    .filter(audit => audit.status !== "complete" && audit.period_start && audit.period_start.slice(0, 10) >= today)
    .sort((a, b) => (a.period_start ?? "").localeCompare(b.period_start ?? ""))[0];
  const activeAudit = (audits.data?.audits ?? []).find(audit => audit.status === "fieldwork" || audit.status === "remediation");

  const setDraft = (patch: Partial<Draft>) => setForm(current => current ? { ...current, draft: { ...current.draft, ...patch } } : current);

  const pendingAction = (action: "start" | "block" | "unblock" | "complete" | "reopen") => act.isPending && act.variables?.action === action;

  return <Page className="roadmap-page">
    <PageHeader
      eyebrow="Program"
      title="Roadmap"
      description="Sequence the work that moves each framework from scoping to an audit ready state. Progress comes from the controls each milestone links."
      actions={<>
        <Link to="/reports" className="button button--default button--md"><ListChecks size={16}/> Program reports</Link>
        <Button variant="primary" disabled={!mayAuthor} title={mayAuthor || session.isPending ? undefined : "Your role cannot add milestones"}
          onClick={() => setForm({ mode: "create", draft: emptyDraft })}><Flag size={16}/> Add milestone</Button>
      </>}
    />

    {data.isError && <div className="prg-banner prg-banner--error" role="alert">
      <span className="prg-banner__icon"><CircleAlert size={17}/></span>
      <span className="prg-banner__copy"><strong>Could not load the roadmap</strong><small>{data.error instanceof AppApiError ? data.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={data.isFetching} onClick={() => data.refetch()}>Retry</Button>
    </div>}

    <div className="kpi-grid">
      <KpiTile feature label="Average progress" value={averageProgress === null ? "None" : `${averageProgress}%`} icon={<CircleCheck size={15}/>}
        hint={`${complete} complete · from linked controls`}/>
      <KpiTile label="Milestones in view" value={visible.length} icon={<Layers size={15}/>} hint={framework === "all" ? "Across every framework" : framework} tone="purple"/>
      <KpiTile label="Needs attention" value={attention} icon={<TriangleAlert size={15}/>} hint="Overdue or blocked" tone={attention > 0 ? "red" : "green"}/>
      <KpiTile label="Next audit window" icon={<CalendarClock size={15}/>} tone="blue"
        value={activeAudit ? "Open now" : nextAudit ? shortDate(nextAudit.period_start) : "None planned"}
        hint={activeAudit ? activeAudit.name : nextAudit ? nextAudit.name : "No upcoming audit in the audit register"}/>
    </div>

    <Card className="roadmap-phase-card">
      <header className="roadmap-phase-card__head">
        <div><h2>Program phase</h2><p>The earliest phase that still has open milestones.</p></div>
        <SegmentedControl label="Framework" value={framework} onChange={setFramework} options={frameworkOptions}/>
      </header>
      <Stepper current={currentPhase} steps={PHASES.map(phase => ({
        id: phase,
        label: PHASE_LABELS[phase],
        hint: (count => `${count} milestone${count === 1 ? "" : "s"}`)(visible.filter(item => item.phase === phase).length),
      }))}/>
    </Card>

    <div className="roadmap-toolbar">
      <SearchField value={query} onChange={setQuery} placeholder="Search milestones"/>
      <MultiSelectFilter label="Owner" options={ownerOptions} selected={owners} onChange={setOwners}/>
      <span className="toolbar-spacer"/>
      <span className="prg-toolbar-count" aria-live="polite"><b>{visible.length}</b> of {milestones.length} milestones</span>
    </div>

    {data.isPending
      ? <div className="roadmap-timeline roadmap-timeline--loading" aria-hidden="true">
          {PHASES.slice(0, 3).map(phase => <div key={phase} className="roadmap-phase">
            <div className="roadmap-phase__rail"><span className="roadmap-phase__marker"/></div>
            <div className="roadmap-phase__body"><Skeleton width={160} height={16}/>
              <div className="roadmap-phase__cards">{[0, 1].map(key => <Card key={key} className="roadmap-card-skeleton"><SkeletonText lines={3}/></Card>)}</div>
            </div>
          </div>)}
        </div>
      : visible.length === 0
        ? <Card>{milestones.length === 0
            ? <EmptyState icon={<Flag size={25}/>} title="No milestones yet" copy="Add the first milestone and link the controls it delivers, so its progress can be measured."/>
            : <EmptyState icon={<Flag size={25}/>} title="No milestones match" copy="Clear the search or owner filter to see the full roadmap."
                action={<Button onClick={() => { setQuery(""); setOwners([]); setFramework("all"); }}>Reset filters</Button>}/>}</Card>
        : <ol className="roadmap-timeline">
          {PHASES.map((phase, phaseIndex) => {
            const items = visible.filter(item => item.phase === phase);
            const done = items.filter(item => item.status === "complete").length;
            const measuredItems = items.filter(item => item.progress !== null);
            const phaseProgress = measuredItems.length === 0 ? null
              : Math.round(measuredItems.reduce((sum, item) => sum + (item.progress ?? 0), 0) / measuredItems.length);
            const state = phaseIndex < currentPhase ? "done" : phaseIndex === currentPhase ? "current" : "upcoming";
            return <li key={phase} className={`roadmap-phase is-${state}`} style={{ "--phase-index": phaseIndex } as CSSProperties}>
              <div className="roadmap-phase__rail" aria-hidden="true">
                <span className="roadmap-phase__marker">{state === "done" ? <Check size={13} strokeWidth={3}/> : <i/>}</span>
              </div>
              <section className="roadmap-phase__body roadmap-column" aria-label={PHASE_LABELS[phase]}>
                <header className="roadmap-phase__head">
                  <h3>{PHASE_LABELS[phase]}</h3>
                  <Badge>{items.length}</Badge>
                  {state === "current" && <Badge tone="purple">Current phase</Badge>}
                  <span className="roadmap-phase__summary">
                    {items.length > 0 && <span>{done} of {items.length} complete</span>}
                    {phaseProgress !== null && <span className="roadmap-phase__meter">
                      <Progress value={phaseProgress} tone={state === "done" ? "purple" : "green"} label={`${PHASE_LABELS[phase]} average progress`}/>
                      <b>{phaseProgress}% avg</b>
                    </span>}
                  </span>
                </header>
                {items.length === 0
                  ? <p className="roadmap-column__empty">Nothing in this phase</p>
                  : <div className="roadmap-phase__cards">{items.map((item, index) => <button key={item.id} type="button"
                      className={`roadmap-card is-${item.schedule_state}`} style={{ "--card-index": index } as CSSProperties}
                      onClick={() => setSelectedId(item.id)} onPointerMove={trackSpotlight}>
                      <span className="roadmap-card__top">
                        <span className="roadmap-card__framework">{item.framework_name ?? "Program wide"}</span>
                        <Badge tone={SCHEDULE_TONE[item.schedule_state]}>{SCHEDULE_LABELS[item.schedule_state]}</Badge>
                      </span>
                      <strong className="roadmap-card__title">{item.title}</strong>
                      {item.progress === null
                        ? <small className="roadmap-card__unmeasured">No controls linked</small>
                        : <span className="roadmap-progress-row">
                            <Progress value={item.progress} tone={PROGRESS_TONE[item.schedule_state] ?? "green"} label={`${item.title} progress`}/>
                            <small>{item.progress}%</small>
                          </span>}
                      <footer>
                        {item.owner_name
                          ? <span className="policy-owner"><Avatar name={item.owner_name} size={22}/> {item.owner_name}</span>
                          : <span className="roadmap-card__nobody">No owner</span>}
                        <span className="roadmap-card__due"><CalendarClock size={13} aria-hidden="true"/>{dueHint(item)}</span>
                      </footer>
                    </button>)}</div>}
              </section>
            </li>;
          })}
        </ol>}

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.title ?? "Milestone"} width={640}>
      {selected && <div className="roadmap-detail prg-drawer">
        <div className="drawer-meta">
          <Status state={selected.status === "complete" ? "passing" : selected.status === "blocked" ? "failing" : selected.status === "in_progress" ? "connected" : "draft"}>
            {MILESTONE_STATUS_LABELS[selected.status]}
          </Status>
          <Badge tone={SCHEDULE_TONE[selected.schedule_state]}>{SCHEDULE_LABELS[selected.schedule_state]}</Badge>
          <Badge tone="purple">{selected.framework_name ?? "Program wide"}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>
        <p>{selected.detail || "No description yet."}</p>

        {selected.status === "blocked" && <div className="prg-banner prg-banner--error">
          <span className="prg-banner__icon"><CircleAlert size={17}/></span>
          <span className="prg-banner__copy"><strong>Blocked</strong><small>{selected.blocker_note}</small></span>
        </div>}

        <section className="roadmap-detail__progress">
          <h3>Progress</h3>
          {selected.progress === null
            ? <p className="quiet-empty">Link the controls this milestone delivers. Progress is measured from their implementation state.</p>
            : <div className="roadmap-detail__meter">
                <strong>{selected.progress}%</strong>
                <div className="roadmap-progress-row"><Progress value={selected.progress} tone={PROGRESS_TONE[selected.schedule_state] ?? "green"} label="Milestone progress"/></div>
                <small>{selected.controls_done} of {selected.controls.length} linked controls done</small>
              </div>}
          <dl className="detail-list">
            <div><dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}</dd></div>
            <div><dt>Target date</dt><dd>{shortDate(selected.due_date)}</dd></div>
            <div><dt>Phase</dt><dd>{PHASE_LABELS[selected.phase]}</dd></div>
            <div><dt>Controls done</dt><dd>{selected.controls_done} of {selected.controls.length}</dd></div>
          </dl>
        </section>

        <section>
          <h3>Depends on<small>{selected.dependencies.length}</small></h3>
          {selected.dependencies.length === 0
            ? <p className="quiet-empty">No dependencies.</p>
            : <div className="prg-rows">{selected.dependencies.map(dependency => <div key={dependency.id} className="simple-row">
                <GitBranch size={17}/>
                <button type="button" className="text-action" onClick={() => setSelectedId(dependency.id)}>{dependency.title}</button>
                <Badge tone={dependency.status === "complete" ? "purple" : dependency.status === "blocked" ? "red" : "neutral"}>{MILESTONE_STATUS_LABELS[dependency.status]}</Badge>
                <Button size="sm" variant="ghost" aria-label={`Remove dependency on ${dependency.title}`} disabled={!selected.can.edit.allowed}
                  onClick={() => relate.mutate({ id: selected.id, kind: "dependency", ref: String(dependency.id), remove: true })}><X size={14}/></Button>
              </div>)}</div>}
          <select className="control-link-select" defaultValue="" aria-label="Add a dependency" disabled={!selected.can.edit.allowed || relate.isPending}
            onChange={event => {
              if (!event.target.value) return;
              relate.mutate({ id: selected.id, kind: "dependency", ref: event.target.value });
              event.target.value = "";
            }}>
            <option value="">Add a dependency</option>
            {milestones.filter(item => item.id !== selected.id && !selected.dependencies.some(dep => dep.id === item.id))
              .map(item => <option key={item.id} value={item.id}>{item.title}</option>)}
          </select>
        </section>

        <section>
          <h3>Controls delivered<small>{selected.controls_done} of {selected.controls.length} done</small></h3>
          {selected.controls.length === 0
            ? <p className="quiet-empty">No controls are linked to this milestone yet.</p>
            : <div className="prg-rows">{selected.controls.map(control => <div className="simple-row" key={control.id}>
                <ShieldCheck size={17}/><span>{control.code} {control.title}</span>
                <Badge tone={control.implementation_status === "implemented" || control.implementation_status === "not_applicable" ? "green" : "amber"}>
                  {control.implementation_status.replace(/_/g, " ")}
                </Badge>
                <Button size="sm" variant="ghost" aria-label={`Unlink ${control.code}`} disabled={!selected.can.edit.allowed}
                  onClick={() => relate.mutate({ id: selected.id, kind: "control", ref: control.id, remove: true })}><X size={14}/></Button>
              </div>)}</div>}
          <select className="control-link-select" defaultValue="" aria-label="Link a control" disabled={!selected.can.edit.allowed || relate.isPending}
            onChange={event => {
              if (!event.target.value) return;
              relate.mutate({ id: selected.id, kind: "control", ref: event.target.value });
              event.target.value = "";
            }}>
            <option value="">Link a control</option>
            {(controls.data?.controls ?? [])
              .filter(control => !selected.controls.some(item => item.id === control.id))
              .map(control => <option key={control.id} value={control.id}>{control.code} {control.title.slice(0, 60)}</option>)}
          </select>
        </section>

        <div className="sticky-drawer-actions">
          <Tooltip label={selected.can.delete.allowed ? "Delete this milestone" : selected.can.delete.reason}>
            <Button variant="ghost" disabled={!selected.can.delete.allowed} loading={remove.isPending} onClick={() => remove.mutate(selected)}><Trash2 size={15}/> Delete</Button>
          </Tooltip>
          <Button disabled={!selected.can.edit.allowed} onClick={() => setForm({ mode: "edit", draft: {
            title: selected.title, detail: selected.detail, framework_id: selected.framework_id ?? "", phase: selected.phase,
            owner_user_id: selected.owner_user_id ?? "", due_date: selected.due_date ?? "",
          } })}><Pencil size={15}/> Edit</Button>
          {selected.status === "blocked"
            ? <Button disabled={!selected.can.unblock.allowed} loading={pendingAction("unblock")} onClick={() => act.mutate({ id: selected.id, action: "unblock" })}><Unlock size={15}/> Unblock</Button>
            : <Tooltip label={selected.can.block.allowed ? "Record what is in the way" : selected.can.block.reason}>
                <Button disabled={!selected.can.block.allowed} onClick={() => { setBlocking(selected); setNote(""); }}><CircleAlert size={15}/> Block</Button>
              </Tooltip>}
          {selected.status === "planned" && <Button variant="primary" disabled={!selected.can.start.allowed} loading={pendingAction("start")}
            onClick={() => act.mutate({ id: selected.id, action: "start" })}><Play size={15}/> Start</Button>}
          {selected.status === "in_progress" && <Tooltip label={selected.can.complete.allowed ? "Mark complete" : selected.can.complete.reason}>
            <Button variant="primary" disabled={!selected.can.complete.allowed || act.isPending} loading={pendingAction("complete")}
              onClick={() => act.mutate({ id: selected.id, action: "complete" })}><CircleCheck size={15}/> Complete</Button>
          </Tooltip>}
          {selected.status === "complete" && <Button disabled={!selected.can.reopen.allowed} loading={pendingAction("reopen")}
            onClick={() => act.mutate({ id: selected.id, action: "reopen" })}><RotateCcw size={15}/> Reopen</Button>}
        </div>
      </div>}
    </Drawer>

    <Modal
      open={Boolean(form)}
      onClose={() => setForm(null)}
      title={form?.mode === "edit" ? "Edit milestone" : "Add milestone"}
      description="Link controls after saving so progress can be measured."
      footer={<>
        <Button onClick={() => setForm(null)}>Cancel</Button>
        <Button variant="primary" disabled={!form?.draft.title.trim()} loading={save.isPending} onClick={() => form && save.mutate(form)}>
          {form?.mode === "edit" ? "Save milestone" : "Add milestone"}
        </Button>
      </>}
    >
      {form && <div className="form-grid prg-form">
        <Field label="Title" wide hint={form.draft.title.trim() ? undefined : "A title is required to save."}>
          {props => <input {...props} value={form.draft.title} onChange={event => setDraft({ title: event.target.value })} placeholder="e.g. Enforce MFA on administrative access"/>}
        </Field>
        <Field label="Description" wide hint="What done looks like, in a sentence or two.">
          {props => <textarea {...props} value={form.draft.detail} onChange={event => setDraft({ detail: event.target.value })}/>}
        </Field>
        <Field label="Framework">
          {props => <select {...props} value={form.draft.framework_id} onChange={event => setDraft({ framework_id: event.target.value })}>
            <option value="">Program wide</option>
            {(frameworks.data?.frameworks ?? []).map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>}
        </Field>
        <Field label="Phase">
          {props => <select {...props} value={form.draft.phase} onChange={event => setDraft({ phase: event.target.value as Phase })}>
            {PHASES.map(phase => <option key={phase} value={phase}>{PHASE_LABELS[phase]}</option>)}
          </select>}
        </Field>
        <Field label="Owner">
          {props => <select {...props} value={form.draft.owner_user_id} onChange={event => setDraft({ owner_user_id: event.target.value })}>
            <option value="">Unassigned</option>
            {(session.data?.users ?? []).map(person => <option key={person.id} value={person.id}>{person.name}</option>)}
          </select>}
        </Field>
        <Field label="Target date">
          {props => <input {...props} type="date" value={form.draft.due_date} onChange={event => setDraft({ due_date: event.target.value })}/>}
        </Field>
      </div>}
    </Modal>

    <Modal
      open={Boolean(blocking)}
      onClose={() => setBlocking(null)}
      title={blocking ? `Block ${blocking.title}` : "Block milestone"}
      description="Say what is in the way so the owner and the program view both know."
      footer={<>
        <Button onClick={() => setBlocking(null)}>Cancel</Button>
        <Button variant="primary" disabled={!note.trim()} loading={pendingAction("block")}
          onClick={() => blocking && act.mutate({ id: blocking.id, action: "block", body: { note } })}>Mark blocked</Button>
      </>}
    >
      <div className="form-grid prg-form">
        <Field label="What is blocking it" wide hint="A note is required. It is shown on the milestone until it is unblocked.">
          {props => <textarea {...props} value={note} onChange={event => setNote(event.target.value)}/>}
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
