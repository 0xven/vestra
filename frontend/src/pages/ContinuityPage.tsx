import { cloneElement, useId, useState } from "react";
import type { ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, ClipboardCheck, Plus } from "lucide-react";
import { AppApiError, appQueryKeys, fetchDocuments, fetchRisks, fetchSession } from "../lib/appApi";
import {
  cancelExercise, completeExercise, continuityQueryKeys, EXERCISE_KINDS, EXERCISE_OUTCOMES, fetchCoverage,
  fetchExercises, formatMinutes, linkExerciseDocument, linkExerciseRisk, OUTCOME_LABELS, planExercise,
} from "../lib/continuityApi";
import type { Coverage, Exercise, ExerciseKind } from "../lib/continuityApi";
import { actorCan } from "../lib/permissions";
import {
  Badge, Button, Card, DataTable, Drawer, EmptyState, Modal, Page, PageHeader, SegmentedControl, SkeletonText, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

type CoverageEntry = Coverage["kinds"][number];
const STATE_LABEL: Record<CoverageEntry["state"], string> = {
  never_performed: "Never performed", overdue: "Overdue", due_soon: "Due soon", current: "Current",
  retest_needed: "Failed, retest needed",
};
const STATE_TONE = { never_performed: "red", overdue: "red", due_soon: "amber", current: "green", retest_needed: "red" } as const;
const OUTCOME_TONE = { passed: "green", passed_with_findings: "amber", failed: "red" } as const;
const STATUS_LABEL = { planned: "Planned", completed: "Completed", cancelled: "Cancelled" } as const;
const KIND_TITLES: Record<ExerciseKind, string> = {
  incident_response_tabletop: "Incident response tabletop", disaster_recovery_test: "Disaster recovery test",
  backup_restore_test: "Backup restore test", business_continuity_walkthrough: "Business continuity walkthrough",
};

function Field({ label, hint, span, children }: {
  label: string; hint?: string | undefined; span?: boolean;
  children: ReactElement<{ id?: string; "aria-describedby"?: string }>;
}) {
  const id = useId();
  return <div className={clsx("tr-field", span && "span-2")}>
    <label htmlFor={id}>{label}</label>
    {cloneElement(children, { id, ...(hint ? { "aria-describedby": `${id}-hint` } : {}) })}
    {hint && <small id={`${id}-hint`}>{hint}</small>}
  </div>;
}

function shortDate(value: string | null | undefined) {
  if (!value) return "Not set";
  const [year, month, day] = value.split("-").map(Number);
  if (!year || !month || !day) return value;
  return new Date(Date.UTC(year, month - 1, day)).toLocaleDateString(undefined, {
    year: "numeric", month: "short", day: "numeric", timeZone: "UTC",
  });
}

function dueText(entry: CoverageEntry) {
  if (entry.state === "retest_needed") return "The last exercise failed. Record a passing retest to meet the annual cadence.";
  if (entry.next_due === null || entry.days_until_due === null) return "No completed exercise yet";
  const days = entry.days_until_due;
  if (days < 0) return `Was due ${shortDate(entry.next_due)} (${-days} d ago)`;
  return `Due ${shortDate(entry.next_due)} (in ${days} d)`;
}

/** Today's date in UTC, the latest date the server accepts for a performed exercise. */
const utcToday = () => new Date().toISOString().slice(0, 10);

function minutesOrNull(text: string): number | null {
  const trimmed = text.trim();
  return trimmed === "" ? null : Number(trimmed);
}

const errorText = (error: unknown) => error instanceof AppApiError ? error.message : "The action could not be completed";

/** One objective: target against actual, with a derived met or missed label. */
function Objective({ label, target, actual, met }: { label: string; target: number | null; actual: number | null; met: boolean | null }) {
  if (target === null && actual === null) return null;
  return <div className="continuity-objective">
    <dt>{label}</dt>
    <dd>
      Target {formatMinutes(target)}, actual {formatMinutes(actual)}
      {met !== null && <> <Badge tone={met ? "green" : "red"}>{met ? "Met" : "Missed"}</Badge></>}
    </dd>
  </div>;
}

export function ContinuityPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [kind, setKind] = useState<"all" | ExerciseKind>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [planning, setPlanning] = useState<ExerciseKind | "any" | null>(null);
  const [recording, setRecording] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [reason, setReason] = useState("");
  const [formError, setFormError] = useState("");
  const [plan, setPlan] = useState({ title: "", kind: EXERCISE_KINDS[0] as ExerciseKind, scheduled_for: "", scope: "", scenario: "", rto: "", rpo: "" });
  const [result, setResult] = useState({
    performed_at: "", outcome: "passed", summary: "", findings: "", follow_up: "", rto: "", rpo: "", document: "", risk: "",
  });

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const exercises = useQuery({ queryKey: continuityQueryKeys.exercises, queryFn: fetchExercises });
  const coverage = useQuery({ queryKey: continuityQueryKeys.summary, queryFn: fetchCoverage });
  const documents = useQuery({ queryKey: ["continuity", "documents"], queryFn: () => fetchDocuments(), enabled: selectedId !== null || recording });
  const risks = useQuery({ queryKey: ["continuity", "risks"], queryFn: () => fetchRisks(), enabled: selectedId !== null || recording });

  const rows = exercises.data?.exercises ?? [];
  const visible = kind === "all" ? rows : rows.filter(row => row.kind === kind);
  const selected = rows.find(row => row.id === selectedId) ?? null;
  const canRead = actorCan(session.data, "continuity:read");
  const canWrite = actorCan(session.data, "continuity:write");
  const planReason = canWrite ? undefined : "Your role cannot plan exercises";
  const summary = coverage.data?.summary;

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: continuityQueryKeys.exercises });
    void queryClient.invalidateQueries({ queryKey: continuityQueryKeys.summary });
  };
  const failed = (error: unknown) => { setFormError(errorText(error)); toast.push({ title: "Action refused", body: errorText(error), tone: "error" }); };

  const create = useMutation({
    mutationFn: () => planExercise({
      title: plan.title, kind: plan.kind, scheduled_for: plan.scheduled_for, scope: plan.scope, scenario: plan.scenario,
      rto_target_minutes: minutesOrNull(plan.rto), rpo_target_minutes: minutesOrNull(plan.rpo),
    }),
    onSuccess: data => {
      refresh(); setPlanning(null); setFormError("");
      setPlan({ title: "", kind: EXERCISE_KINDS[0], scheduled_for: "", scope: "", scenario: "", rto: "", rpo: "" });
      setSelectedId(data.exercise.id);
      toast.push({ title: "Exercise planned", tone: "success" });
    },
    onError: failed,
  });
  const complete = useMutation({
    mutationFn: (id: string) => completeExercise(id, {
      performed_at: result.performed_at, outcome: result.outcome, summary: result.summary, findings: result.findings,
      follow_up: result.follow_up, rto_actual_minutes: minutesOrNull(result.rto), rpo_actual_minutes: minutesOrNull(result.rpo),
      report_document_id: result.document || null, follow_up_risk_id: result.risk || null,
    }),
    onSuccess: () => {
      refresh(); setRecording(false); setFormError("");
      toast.push({ title: "Result recorded", body: "The exercise is now a record and cannot be edited.", tone: "success" });
    },
    onError: failed,
  });
  const cancel = useMutation({
    mutationFn: (id: string) => cancelExercise(id, reason),
    onSuccess: () => { refresh(); setCancelling(false); setReason(""); setFormError(""); toast.push({ title: "Exercise cancelled", tone: "success" }); },
    onError: failed,
  });
  const relink = useMutation({
    mutationFn: (input: { id: string; type: "document" | "risk"; value: string | null }) =>
      input.type === "document" ? linkExerciseDocument(input.id, input.value) : linkExerciseRisk(input.id, input.value),
    onSuccess: () => { refresh(); toast.push({ title: "Link updated", tone: "success" }); },
    onError: failed,
  });

  const openPlan = (preset: ExerciseKind | "any") => {
    setFormError("");
    if (preset !== "any") setPlan(current => ({ ...current, kind: preset }));
    setPlanning(preset);
  };

  const columns: Array<DataColumn<Exercise>> = [
    { id: "title", header: "Exercise", sortValue: row => row.title, cell: row => <><strong>{row.title}</strong><small>{row.kind_title}</small></> },
    { id: "status", header: "Status", cell: row => row.status === "completed" && row.outcome
      ? <Badge tone={OUTCOME_TONE[row.outcome]}>{OUTCOME_LABELS[row.outcome]}</Badge>
      : <Badge tone={row.status === "cancelled" ? "neutral" : "blue"}>{STATUS_LABEL[row.status]}</Badge> },
    { id: "when", header: "Date", nowrap: true, sortValue: row => row.performed_at ?? row.scheduled_for ?? "", cell: row => row.status === "completed"
      ? shortDate(row.performed_at)
      : <>{shortDate(row.scheduled_for)}{row.schedule_state === "overdue" && <> <Badge tone="red">Date passed</Badge></>}</> },
    { id: "origin", header: "Source", hideBelow: "md", cell: row => row.origin === "sample" ? <Badge tone="neutral">Sample</Badge> : "Recorded" },
  ];

  return <Page className="continuity-page tr-page">
    <PageHeader
      eyebrow="Risk & vendors"
      title="Business continuity"
      description="Exercises that test incident response, disaster recovery, backups, and continuity plans. Each kind is expected every 12 months; due dates are computed from the last completed exercise."
      actions={<Button variant="primary" disabled={!canWrite} title={planReason} onClick={() => openPlan("any")}><Plus size={16}/> Plan exercise</Button>}
    />

    {(exercises.isError || coverage.isError) && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load exercises</strong><small>{errorText(exercises.error ?? coverage.error)}</small></span>
      <Button size="sm" onClick={() => { void exercises.refetch(); void coverage.refetch(); }}>Retry</Button>
    </Card>}

    <section aria-label="Coverage by exercise type" className="continuity-coverage">
      {summary ? summary.kinds.map(entry => <Card key={entry.kind} className="continuity-kind">
        <header>
          <h2>{entry.title}</h2>
          <Badge tone={STATE_TONE[entry.state]}>{STATE_LABEL[entry.state]}</Badge>
        </header>
        <p>{dueText(entry)}</p>
        <p className="quiet-inline">
          {entry.last_completed
            ? <>Last: {shortDate(entry.last_completed.performed_at)}{entry.last_completed.outcome ? `, ${OUTCOME_LABELS[entry.last_completed.outcome].toLowerCase()}` : ""}</>
            : "Nothing completed"}
          {entry.sample_based && <> <Badge tone="neutral">Sample data, proves nothing</Badge></>}
        </p>
        <p className="quiet-inline">Criteria {entry.criteria.join(", ")}{entry.next_planned ? `. Next planned ${shortDate(entry.next_planned.scheduled_for)}` : ""}</p>
        <Button size="sm" disabled={!canWrite} title={planReason} onClick={() => openPlan(entry.kind)}>Plan {entry.title.toLowerCase()}</Button>
      </Card>) : <SkeletonText lines={4}/>}
    </section>

    <Card className="table-card">
      <div className="table-toolbar">
        <SegmentedControl label="Filter by exercise type" value={kind} onChange={setKind}
          options={[{ id: "all" as const, label: "All" }, ...EXERCISE_KINDS.map(value => ({ id: value, label: KIND_TITLES[value] }))]}/>
      </div>
      {exercises.isLoading ? <SkeletonText lines={5}/> : visible.length === 0
        ? <EmptyState icon={<ClipboardCheck size={22}/>} title="No exercises here" copy={canRead ? "Plan an exercise to start the record." : "You cannot view exercises."}/>
        : <DataTable caption="Continuity exercises" columns={columns} rows={visible} rowKey={row => row.id} onRowClick={row => { setFormError(""); setSelectedId(row.id); }}/>}
    </Card>

    <Drawer open={selected !== null} onClose={() => setSelectedId(null)} title={selected?.title ?? "Exercise"} width={520}>
      {selected && <div className="continuity-detail">
        <p>
          <Badge tone={selected.status === "completed" && selected.outcome ? OUTCOME_TONE[selected.outcome] : "blue"}>
            {selected.status === "completed" && selected.outcome ? OUTCOME_LABELS[selected.outcome] : STATUS_LABEL[selected.status]}
          </Badge>{" "}
          {selected.origin === "sample" && <Badge tone="neutral">Sample data, proves nothing</Badge>}
        </p>
        <dl className="continuity-facts">
          <div><dt>Type</dt><dd>{selected.kind_title}</dd></div>
          <div><dt>Criteria</dt><dd>{selected.criteria.join(", ")}</dd></div>
          <div><dt>{selected.status === "completed" ? "Performed" : "Planned for"}</dt>
            <dd>{shortDate(selected.status === "completed" ? selected.performed_at : selected.scheduled_for)}</dd></div>
          {selected.scope && <div><dt>Scope</dt><dd>{selected.scope}</dd></div>}
          {selected.scenario && <div><dt>Scenario</dt><dd>{selected.scenario}</dd></div>}
          <Objective label="RTO" target={selected.rto_target_minutes} actual={selected.rto_actual_minutes} met={selected.met_rto}/>
          <Objective label="RPO" target={selected.rpo_target_minutes} actual={selected.rpo_actual_minutes} met={selected.met_rpo}/>
          {selected.summary && <div><dt>Summary</dt><dd>{selected.summary}</dd></div>}
          {selected.findings && <div><dt>Findings</dt><dd>{selected.findings}</dd></div>}
          {selected.follow_up && <div><dt>Follow-up</dt><dd>{selected.follow_up}</dd></div>}
          {selected.cancelled_reason && <div><dt>Cancelled because</dt><dd>{selected.cancelled_reason}</dd></div>}
        </dl>

        {selected.status !== "cancelled" && <div className="tr-form form-grid">
          <Field span label="Report document" hint="Evidence of the exercise. Can be linked after completion.">
            <select value={selected.report_document_id ?? ""} disabled={!selected.can.link_document.allowed}
              onChange={event => relink.mutate({ id: selected.id, type: "document", value: event.target.value || null })}>
              <option value="">None</option>
              {(documents.data?.documents ?? []).filter(doc => doc.status !== "archived").map(doc => <option key={doc.id} value={doc.id}>{doc.title}</option>)}
            </select>
          </Field>
          <Field span label="Follow-up risk" hint="The register entry that tracks remediation.">
            <select value={selected.follow_up_risk_id ?? ""} disabled={!selected.can.link_risk.allowed}
              onChange={event => relink.mutate({ id: selected.id, type: "risk", value: event.target.value || null })}>
              <option value="">None</option>
              {(risks.data?.risks ?? []).map(risk => <option key={risk.id} value={risk.id}>{risk.code}: {risk.scenario}</option>)}
            </select>
          </Field>
        </div>}

        {selected.status === "planned" && <div className="continuity-actions">
          <Button variant="primary" disabled={!selected.can.complete.allowed} title={selected.can.complete.reason || undefined}
            onClick={() => { setFormError(""); setRecording(true); }}>Record result</Button>
          <Button disabled={!selected.can.cancel.allowed} title={selected.can.cancel.reason || undefined}
            onClick={() => { setFormError(""); setCancelling(true); }}>Cancel exercise</Button>
        </div>}
        {selected.status === "completed" && <p className="quiet-inline">A completed exercise is a record. Only its links can change.</p>}
      </div>}
    </Drawer>

    <Modal open={planning !== null} onClose={() => setPlanning(null)} title="Plan exercise"
      description="Choose the type and a date. Targets are optional and are compared with actuals when you record the result."
      footer={<>
        <Button onClick={() => setPlanning(null)}>Cancel</Button>
        <Button variant="primary" loading={create.isPending} disabled={!plan.title.trim() || !plan.scheduled_for} onClick={() => create.mutate()}>Plan exercise</Button>
      </>}>
      <div className="form-grid tr-form">
        <Field span label="Type">
          <select value={plan.kind} onChange={event => setPlan({ ...plan, kind: event.target.value as ExerciseKind })}>
            {EXERCISE_KINDS.map(value => <option key={value} value={value}>{KIND_TITLES[value]}</option>)}
          </select>
        </Field>
        <Field span label="Title"><input value={plan.title} onChange={event => setPlan({ ...plan, title: event.target.value })}/></Field>
        <Field label="Planned date"><input type="date" value={plan.scheduled_for} onChange={event => setPlan({ ...plan, scheduled_for: event.target.value })}/></Field>
        <Field label="Scope"><input value={plan.scope} onChange={event => setPlan({ ...plan, scope: event.target.value })}/></Field>
        <Field span label="Scenario"><textarea rows={2} value={plan.scenario} onChange={event => setPlan({ ...plan, scenario: event.target.value })}/></Field>
        <Field label="RTO target (minutes)" hint="Longest acceptable recovery time."><input inputMode="numeric" value={plan.rto} onChange={event => setPlan({ ...plan, rto: event.target.value })}/></Field>
        <Field label="RPO target (minutes)" hint="Longest acceptable data loss window."><input inputMode="numeric" value={plan.rpo} onChange={event => setPlan({ ...plan, rpo: event.target.value })}/></Field>
        {formError && <p className="tr-field-error" role="alert">{formError}</p>}
      </div>
    </Modal>

    <Modal open={recording && selected !== null} onClose={() => setRecording(false)} title="Record result"
      description="A completed exercise is a record and cannot be edited afterwards."
      footer={<>
        <Button onClick={() => setRecording(false)}>Cancel</Button>
        <Button variant="primary" loading={complete.isPending} disabled={!result.performed_at || !result.summary.trim()}
          onClick={() => selected && complete.mutate(selected.id)}>Record result</Button>
      </>}>
      <div className="form-grid tr-form">
        <Field label="Date performed"><input type="date" max={utcToday()} value={result.performed_at} onChange={event => setResult({ ...result, performed_at: event.target.value })}/></Field>
        <Field label="Outcome">
          <select value={result.outcome} onChange={event => setResult({ ...result, outcome: event.target.value })}>
            {EXERCISE_OUTCOMES.map(value => <option key={value} value={value}>{OUTCOME_LABELS[value]}</option>)}
          </select>
        </Field>
        <Field span label="Summary"><textarea rows={2} value={result.summary} onChange={event => setResult({ ...result, summary: event.target.value })}/></Field>
        <Field label={`Actual RTO (minutes)${selected?.requires_actuals.rto ? ", required" : ""}`} hint={selected?.rto_target_minutes != null ? `Target ${selected.rto_target_minutes} minutes` : undefined}>
          <input inputMode="numeric" value={result.rto} onChange={event => setResult({ ...result, rto: event.target.value })}/>
        </Field>
        <Field label={`Actual RPO (minutes)${selected?.requires_actuals.rpo ? ", required" : ""}`} hint={selected?.rpo_target_minutes != null ? `Target ${selected.rpo_target_minutes} minutes` : undefined}>
          <input inputMode="numeric" value={result.rpo} onChange={event => setResult({ ...result, rpo: event.target.value })}/>
        </Field>
        <Field span label="Findings" hint="Required unless the outcome is passed.">
          <textarea rows={2} value={result.findings} onChange={event => setResult({ ...result, findings: event.target.value })}/>
        </Field>
        <Field span label="Follow-up" hint="Required unless the outcome is passed.">
          <textarea rows={2} value={result.follow_up} onChange={event => setResult({ ...result, follow_up: event.target.value })}/>
        </Field>
        {formError && <p className="tr-field-error" role="alert">{formError}</p>}
      </div>
    </Modal>

    <Modal open={cancelling && selected !== null} onClose={() => setCancelling(false)} title="Cancel exercise"
      description="A cancelled exercise stays in the list with its reason."
      footer={<>
        <Button onClick={() => setCancelling(false)}>Keep exercise</Button>
        <Button variant="primary" loading={cancel.isPending} disabled={!reason.trim()} onClick={() => selected && cancel.mutate(selected.id)}>Cancel exercise</Button>
      </>}>
      <div className="form-grid tr-form">
        <Field span label="Reason"><textarea rows={2} value={reason} onChange={event => setReason(event.target.value)}/></Field>
        {formError && <p className="tr-field-error" role="alert">{formError}</p>}
      </div>
    </Modal>
  </Page>;
}
