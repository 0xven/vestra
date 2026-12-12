import { cloneElement, useId, useMemo, useState } from "react";
import type { ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router";
import { CircleAlert, ClipboardCheck, Clock, Flag, Plus, ShieldAlert, Siren } from "lucide-react";
import type { z } from "zod";
import { AppApiError, appQueryKeys, fetchSession } from "../lib/appApi";
import {
  addIncidentNote, containFormSchema, fetchIncident, fetchIncidents, fetchIncidentSummary, INCIDENT_CATEGORIES,
  INCIDENT_CATEGORY_LABELS, INCIDENT_CLASSIFICATION_LABELS, INCIDENT_CLASSIFICATIONS, INCIDENT_SEVERITIES,
  INCIDENT_SEVERITY_LABELS, INCIDENT_STATUS_LABELS, INCIDENT_STATUSES, incidentAction, incidentQueryKeys, noteFormSchema,
  reopenFormSchema, reportFormSchema, reportIncident, resolveFormSchema, triageFormSchema, updateIncident,
} from "../lib/incidentsApi";
import type { FullIncident, Incident, IncidentAction, IncidentSeverity, IncidentStatus } from "../lib/incidentsApi";
import { actorCan } from "../lib/permissions";
import {
  Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Modal, MultiSelectFilter, Page, PageHeader,
  Pagination, SearchField, SegmentedControl, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";
import { RegulatorClocksPanel } from "../components/RegulatorClocks";

const SEVERITY_TONE: Record<IncidentSeverity, "red" | "amber" | "blue" | "neutral"> = {
  critical: "red", high: "amber", medium: "blue", low: "neutral",
};
const STATUS_TONE: Record<IncidentStatus, "neutral" | "amber" | "blue" | "green"> = {
  reported: "amber", triaged: "blue", contained: "blue", resolved: "green", closed: "neutral",
};

/** A labelled field whose hint is announced as a description, not as part of the name. */
function Field({ label, hint, error, span, children }: {
  label: string; hint?: string; error?: string | undefined; span?: boolean;
  children: ReactElement<{ id?: string; "aria-describedby"?: string; "aria-invalid"?: boolean }>;
}) {
  const id = useId();
  const described = [hint ? `${id}-hint` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ");
  return <div className={clsx("tr-field", span && "span-2")}>
    <label htmlFor={id}>{label}</label>
    {cloneElement(children, { id, ...(described ? { "aria-describedby": described } : {}), ...(error ? { "aria-invalid": true } : {}) })}
    {hint && <small id={`${id}-hint`}>{hint}</small>}
    {error && <small id={`${id}-error`} className="tr-field-error" role="alert">{error}</small>}
  </div>;
}

function stamp(value: string | null) {
  if (!value) return "Not recorded";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value
    : parsed.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** "26.5" hours reads as "1d 2h" once it passes a day. */
function duration(hours: number | null) {
  if (hours === null) return "Not yet";
  if (hours < 1) return "under 1h";
  if (hours < 24) return `${Math.round(hours)}h`;
  const days = Math.floor(hours / 24);
  const rest = Math.round(hours - days * 24);
  return rest ? `${days}d ${rest}h` : `${days}d`;
}

/** The first problem in a zod result, keyed by field, for inline messages. */
function problems(result: { success: boolean; error?: z.ZodError }): Record<string, string> {
  const found: Record<string, string> = {};
  for (const issue of result.error?.issues ?? []) {
    const key = String(issue.path[0] ?? "form");
    if (!(key in found)) found[key] = issue.message;
  }
  return found;
}

/** `datetime-local` value (local wall time) to a UTC ISO string, or "" when blank. */
function toIso(local: string) {
  if (!local) return "";
  const parsed = new Date(local);
  return Number.isNaN(parsed.getTime()) ? "" : parsed.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** A stored UTC stamp as a `datetime-local` value in the viewer's local wall time (the inverse of `toIso`). */
function toLocalInput(value: string | null) {
  if (!value) return "";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${parsed.getFullYear()}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())}T${pad(parsed.getHours())}:${pad(parsed.getMinutes())}`;
}

/** Only the fields the person changed, so untouched notification times are never re-sent. */
function changedEdits(incident: FullIncident, edit: {
  post_incident_review: string; customer_impact: string; affected_systems: string; significant: boolean;
  customer_notification_required: boolean; customers_notified_at: string;
  regulators_notification_required: boolean; regulators_notified_at: string;
}) {
  const patch: Record<string, unknown> = {};
  for (const key of ["post_incident_review", "customer_impact", "affected_systems", "significant",
    "customer_notification_required", "regulators_notification_required"] as const) {
    if (edit[key] !== incident[key]) patch[key] = edit[key];
  }
  for (const [flag, field] of [["customer_notification_required", "customers_notified_at"],
    ["regulators_notification_required", "regulators_notified_at"]] as const) {
    if (!edit[flag]) {
      if (incident[field]) patch[field] = null;
    } else if (edit[field] !== toLocalInput(incident[field])) {
      patch[field] = edit[field] ? toIso(edit[field]) : null;
    }
  }
  return patch;
}

function SeverityBadge({ value }: { value: IncidentSeverity | null }) {
  return value ? <Badge tone={SEVERITY_TONE[value]}>{INCIDENT_SEVERITY_LABELS[value]}</Badge> : <span className="quiet-inline">Not rated</span>;
}

const EMPTY_REPORT = { title: "", description: "", detected_at: "", suggested_severity: "" };
const EMPTY_TRIAGE = { severity: "", classification: "", classification_rationale: "", owner_user_id: "", category: "security" };

type Dialog = null | "report" | "triage" | "contain" | "resolve" | "close" | "reopen" | "edit";

export function IncidentsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [statuses, setStatuses] = useState<string[]>([]);
  const [severities, setSeverities] = useState<string[]>([]);
  const [scope, setScope] = useState<"open" | "all">("open");
  // The clock board links here with ?incident=<id> to open that incident.
  const [searchParams] = useSearchParams();
  const [selectedId, setSelectedId] = useState<number | null>(() => Number(searchParams.get("incident")) || null);
  const [dialog, setDialog] = useState<Dialog>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [report, setReport] = useState(EMPTY_REPORT);
  const [triage, setTriage] = useState(EMPTY_TRIAGE);
  const [containment, setContainment] = useState("");
  const [resolution, setResolution] = useState({ root_cause: "", resolution_summary: "" });
  const [reason, setReason] = useState("");
  const [note, setNote] = useState("");
  const [edit, setEdit] = useState({
    post_incident_review: "", customer_impact: "", affected_systems: "", significant: false,
    customer_notification_required: false, customers_notified_at: "", regulators_notification_required: false, regulators_notified_at: "",
  });

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const mayRead = actorCan(session.data, "incidents:read");
  const mayReport = actorCan(session.data, "incidents:report");
  const list = useQuery({ queryKey: incidentQueryKeys.list, queryFn: fetchIncidents });
  const summary = useQuery({ queryKey: incidentQueryKeys.summary, queryFn: fetchIncidentSummary, enabled: mayRead });
  const detail = useQuery({
    queryKey: incidentQueryKeys.one(selectedId ?? 0), queryFn: () => fetchIncident(selectedId!), enabled: selectedId !== null,
  });

  const rows: Incident[] = list.data?.incidents ?? [];
  const reporterOnly = list.data?.view === "reporter";
  const selected: FullIncident | null = detail.data?.incident.view === "full" ? detail.data.incident : null;
  const selectedReport = detail.data?.incident.view === "reporter" ? detail.data.incident : null;
  const people = session.data?.users.filter(person => person.active) ?? [];

  const refresh = () => void queryClient.invalidateQueries({ queryKey: incidentQueryKeys.all });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });
  const close = () => { setDialog(null); setErrors({}); };

  const submitReport = useMutation({
    mutationFn: () => reportIncident({
      title: report.title.trim(), description: report.description.trim(),
      ...(report.detected_at ? { detected_at: toIso(report.detected_at) } : {}),
      ...(report.suggested_severity ? { suggested_severity: report.suggested_severity } : {}),
    }),
    onSuccess: result => {
      refresh();
      close();
      setReport(EMPTY_REPORT);
      toast.push({
        title: `${result.incident.reference} reported`,
        body: reporterOnly ? "Your report has been sent to the people who triage incidents." : "It is waiting for triage.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: number; action: IncidentAction; body?: Record<string, unknown> }) =>
      incidentAction(input.id, input.action, input.body ?? {}),
    onSuccess: (result, input) => {
      refresh();
      close();
      toast.push({ title: `${result.incident.reference} ${input.action === "reopen" ? "reopened" : INCIDENT_STATUS_LABELS[result.incident.status].toLowerCase()}`, tone: "success" });
    },
    onError: error => { failed(error); refresh(); },
  });

  const save = useMutation({
    mutationFn: (input: { id: number; patch: Record<string, unknown> }) => updateIncident(input.id, input.patch),
    onSuccess: () => { refresh(); close(); toast.push({ title: "Incident updated", tone: "success" }); },
    onError: failed,
  });

  const addNote = useMutation({
    mutationFn: (input: { id: number; note: string }) => addIncidentNote(input.id, input.note),
    onSuccess: () => { refresh(); setNote(""); setErrors({}); toast.push({ title: "Note added", tone: "success" }); },
    onError: failed,
  });

  const visible = useMemo(() => rows.filter(row => {
    if (row.view === "reporter") return `${row.reference} ${row.title}`.toLowerCase().includes(query.toLowerCase());
    if (scope === "open" && !row.is_open) return false;
    if (statuses.length > 0 && !statuses.includes(INCIDENT_STATUS_LABELS[row.status])) return false;
    if (severities.length > 0 && !(row.severity && severities.includes(INCIDENT_SEVERITY_LABELS[row.severity]))) return false;
    return `${row.reference} ${row.title} ${row.affected_systems} ${row.owner_name ?? ""}`.toLowerCase().includes(query.toLowerCase());
  }), [query, rows, scope, severities, statuses]);
  const paged = usePaged(visible, 12, `${query}|${scope}|${statuses.join()}|${severities.join()}`);

  const openDialog = (next: Exclude<Dialog, null>) => {
    setErrors({});
    if (next === "triage" && selected) {
      setTriage({
        severity: selected.severity ?? selected.suggested_severity ?? "", classification: selected.classification ?? "",
        classification_rationale: selected.classification_rationale, owner_user_id: selected.owner_user_id ?? "", category: selected.category,
      });
    }
    if (next === "contain" && selected) setContainment(selected.containment_summary);
    if (next === "resolve" && selected) setResolution({ root_cause: selected.root_cause, resolution_summary: selected.resolution_summary });
    if (next === "reopen") setReason("");
    if (next === "edit" && selected) {
      const local = toLocalInput;
      setEdit({
        post_incident_review: selected.post_incident_review, customer_impact: selected.customer_impact,
        affected_systems: selected.affected_systems, significant: selected.significant,
        customer_notification_required: selected.customer_notification_required, customers_notified_at: local(selected.customers_notified_at),
        regulators_notification_required: selected.regulators_notification_required, regulators_notified_at: local(selected.regulators_notified_at),
      });
    }
    setDialog(next);
  };

  const submit = (schema: z.ZodType, values: unknown, run: () => void) => {
    const result = schema.safeParse(values);
    setErrors(problems(result));
    if (result.success) run();
  };

  const columns: Array<DataColumn<Incident>> = [
    {
      id: "title", header: "Incident", width: "34%", sortValue: row => row.seq,
      cell: row => <span className="tr-entity"><span><strong>{row.title}</strong><small>{row.reference}{row.origin === "sample" ? " · sample" : ""}</small></span></span>,
    },
    {
      id: "status", header: "Status", nowrap: true, sortValue: row => INCIDENT_STATUSES.indexOf(row.status),
      cell: row => <Badge tone={STATUS_TONE[row.status]}>{INCIDENT_STATUS_LABELS[row.status]}</Badge>,
    },
    ...(reporterOnly ? [{
      id: "reported", header: "Reported", nowrap: true, sortValue: (row: Incident) => row.reported_at,
      cell: (row: Incident) => <span className="tr-days">{stamp(row.reported_at)}</span>,
    }] : [
      {
        id: "severity", header: "Severity", nowrap: true,
        sortValue: (row: Incident) => row.view === "full" && row.severity ? INCIDENT_SEVERITIES.indexOf(row.severity) : 9,
        cell: (row: Incident) => row.view === "full" ? <SeverityBadge value={row.severity}/> : null,
      },
      {
        id: "classification", header: "Classification", nowrap: true, hideBelow: "md" as const,
        cell: (row: Incident) => row.view === "full" && row.classification
          ? <span>{INCIDENT_CLASSIFICATION_LABELS[row.classification]}</span> : <span className="quiet-inline">Not decided</span>,
      },
      {
        id: "owner", header: "Owner", nowrap: true, hideBelow: "sm" as const,
        cell: (row: Incident) => row.view === "full" && row.owner_name ? row.owner_name : <span className="quiet-inline">Unassigned</span>,
      },
      {
        id: "age", header: "Open for", nowrap: true,
        sortValue: (row: Incident) => row.view === "full" ? row.open_age_hours ?? -1 : -1,
        cell: (row: Incident) => row.view !== "full" ? null : row.triage_overdue
          ? <span className="expiry-late">Triage overdue</span>
          : <span className="tr-days">{row.is_open ? duration(row.open_age_hours) : "Closed out"}</span>,
      },
    ] as Array<DataColumn<Incident>>),
  ];

  const s = summary.data?.summary;
  const gate = selected?.can;

  return <Page className="incidents-page tr-page">
    <PageHeader
      eyebrow="Risk & vendors"
      title="Incidents"
      description={reporterOnly
        ? "Report a security or availability problem. You can follow the status of what you reported here."
        : "Reported, triaged, contained, resolved, and closed. Closing a security incident needs its post-incident review."}
      actions={<>
        <Button variant="primary" disabled={!mayReport} onClick={() => { setReport(EMPTY_REPORT); openDialog("report"); }}>
          <Plus size={16}/> Report an incident
        </Button>
        {!mayReport && session.isSuccess && <small className="quiet-inline" role="note">Your role cannot report incidents. Ask an administrator for the incident reporting permission.</small>}
      </>}
    />

    {list.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load incidents</strong><small>{list.error instanceof AppApiError ? list.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={list.isFetching} onClick={() => list.refetch()}>Retry</Button>
    </Card>}

    {mayRead && s && <div className="kpi-grid tr-kpis">
      <KpiTile feature label="Open incidents" value={s.open} icon={<Siren size={15}/>} hint={`${s.total} on the register`}/>
      <KpiTile label="Critical or high open" value={s.critical_high_open} icon={<ShieldAlert size={15}/>} tone={s.critical_high_open ? "red" : "green"}
        hint={s.open_unrated ? `${s.open_unrated} not yet rated` : "Closing these needs an approver"}/>
      <KpiTile label="Awaiting triage" value={s.awaiting_triage} icon={<Clock size={15}/>} tone={s.triage_overdue ? "red" : s.awaiting_triage ? "amber" : "green"}
        hint={s.triage_overdue ? `${s.triage_overdue} past the ${s.triage_target_hours}h target` : `Target ${s.triage_target_hours}h`}/>
      <KpiTile label="Awaiting closure" value={s.awaiting_closure} icon={<ClipboardCheck size={15}/>} tone={s.awaiting_closure ? "amber" : "green"} hint="Resolved, not yet closed"/>
      <KpiTile label="Significant" value={s.significant} icon={<Flag size={15}/>} hint="Flagged for the system description"/>
    </div>}
    {s?.includes_sample && <p className="quiet-inline" role="note">Sample incidents are labeled and are not evidence.</p>}

    <Card className="table-card tr-table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search incidents"/>
        {!reporterOnly && <>
          <MultiSelectFilter label="Status" options={Object.values(INCIDENT_STATUS_LABELS)} selected={statuses} onChange={setStatuses}/>
          <MultiSelectFilter label="Severity" options={Object.values(INCIDENT_SEVERITY_LABELS)} selected={severities} onChange={setSeverities}/>
          <span className="toolbar-spacer"/>
          <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[{ id: "open", label: "Open" }, { id: "all", label: "All" }]}/>
        </>}
      </div>
      <DataTable
        caption={reporterOnly ? "Your incident reports" : "Incident register"}
        columns={columns} rows={paged.pageItems} rowKey={row => String(row.id)}
        onRowClick={row => setSelectedId(row.id)}
        empty={<EmptyState icon={<Siren size={20}/>} title={rows.length ? "No incidents match" : "No incidents yet"}
          copy={rows.length ? "Clear a filter to see more." : reporterOnly ? "When you report something it appears here." : "Reports appear here as people raise them."}/>}
        footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} onPageChange={paged.setPage} unit="incidents"/>}
      />
    </Card>

    <Drawer open={selectedId !== null} onClose={() => setSelectedId(null)} title={detail.data?.incident.reference ?? "Incident"} width={600}>
      {detail.isError && <p className="tr-field-error" role="alert">{detail.error instanceof AppApiError ? detail.error.message : "The incident could not be loaded."}</p>}
      {selectedReport && <div className="tr-detail">
        <h3>{selectedReport.title}</h3>
        <div className="drawer-meta"><Badge tone={STATUS_TONE[selectedReport.status]}>{INCIDENT_STATUS_LABELS[selectedReport.status]}</Badge></div>
        <p>{selectedReport.description}</p>
        <p className="quiet-inline">Reported {stamp(selectedReport.reported_at)}. The team handling it will triage it and keep the record.</p>
      </div>}
      {selected && gate && <div className="tr-detail">
        <h3>{selected.title}</h3>
        <div className="drawer-meta">
          <Badge tone={STATUS_TONE[selected.status]}>{INCIDENT_STATUS_LABELS[selected.status]}</Badge>
          <SeverityBadge value={selected.severity}/>
          {selected.classification && <Badge tone="purple">{INCIDENT_CLASSIFICATION_LABELS[selected.classification]}</Badge>}
          {selected.significant && <Badge tone="amber">Significant</Badge>}
          {selected.origin === "sample" && <Badge>Sample</Badge>}
        </div>
        <p>{selected.description}</p>

        <section className="tr-section" aria-label="Next step">
          <header><h3>Next step</h3></header>
          <div className="incident-actions">
            {([
              ["triage", "Triage", gate.triage], ["contain", "Mark contained", gate.contain],
              ["resolve", "Mark resolved", gate.resolve], ["close", "Close incident", gate.close],
            ] as const).filter(([key]) => ({ reported: "triage", triaged: "contain", contained: "resolve", resolved: "close", closed: "" })[selected.status] === key)
              .map(([key, label, can]) => <div key={key} className="incident-action">
                <Button variant="primary" disabled={!can.allowed} onClick={() => openDialog(key)}>{label}</Button>
                {!can.allowed && <small>{can.reason}</small>}
              </div>)}
            {(selected.status === "resolved" || selected.status === "closed") && <div className="incident-action">
              <Button disabled={!gate.reopen.allowed} onClick={() => openDialog("reopen")}>Reopen</Button>
              {!gate.reopen.allowed && <small>{gate.reopen.reason}</small>}
            </div>}
            <div className="incident-action">
              <Button disabled={!gate.edit.allowed} onClick={() => openDialog("edit")}>Edit review and notifications</Button>
              {!gate.edit.allowed && <small>{gate.edit.reason}</small>}
            </div>
          </div>
        </section>

        <section className="tr-section" aria-label="Closure checklist">
          <header><h3>Before it can close</h3>{selected.approval_required_to_close && <p>A {selected.severity} severity incident needs an approver to close it.</p>}</header>
          <ul className="incident-checklist">
            {selected.closure_checklist.map(item => <li key={item.id} className={clsx(item.done && "is-done")}>
              <strong>{item.label}</strong>
              <span>{!item.required ? "Not required" : item.done ? `Done ${stamp(item.at)}` : "Still needed"}</span>
            </li>)}
          </ul>
        </section>

        <RegulatorClocksPanel incidentId={selected.id}/>

        <section className="tr-section" aria-label="Investigation">
          <header><h3>Investigation</h3></header>
          <dl className="incident-facts">
            <dt>Reported by</dt><dd>{selected.reported_by_name ?? selected.reported_by}</dd>
            <dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}</dd>
            <dt>Category</dt><dd>{INCIDENT_CATEGORY_LABELS[selected.category]}</dd>
            <dt>Detected</dt><dd>{stamp(selected.detected_at)}</dd>
            <dt>Time to triage</dt><dd>{duration(selected.hours_to_triage)}{selected.triaged_late ? " (past target)" : ""}</dd>
            <dt>Time to contain</dt><dd>{duration(selected.hours_to_contain)}</dd>
            <dt>Time to resolve</dt><dd>{duration(selected.hours_to_resolve)}</dd>
            {selected.classification_rationale && <><dt>Classification reason</dt><dd>{selected.classification_rationale}</dd></>}
            {selected.containment_summary && <><dt>Containment</dt><dd>{selected.containment_summary}</dd></>}
            {selected.root_cause && <><dt>Root cause</dt><dd>{selected.root_cause}</dd></>}
            {selected.resolution_summary && <><dt>Resolution</dt><dd>{selected.resolution_summary}</dd></>}
            {selected.customer_impact && <><dt>Customer impact</dt><dd>{selected.customer_impact}</dd></>}
            {selected.affected_systems && <><dt>Affected systems</dt><dd>{selected.affected_systems}</dd></>}
            {selected.post_incident_review && <><dt>Post-incident review</dt><dd>{selected.post_incident_review}</dd></>}
          </dl>
        </section>

        <section className="tr-section" aria-label="Timeline">
          <header><h3>Timeline</h3></header>
          <ol className="incident-timeline">
            {[
              { at: selected.reported_at, text: `Reported by ${selected.reported_by_name ?? selected.reported_by}`, key: "reported" },
              ...(selected.triaged_at ? [{ at: selected.triaged_at, text: "Triaged", key: "triaged" }] : []),
              ...(selected.contained_at ? [{ at: selected.contained_at, text: "Contained", key: "contained" }] : []),
              ...(selected.resolved_at ? [{ at: selected.resolved_at, text: "Resolved", key: "resolved" }] : []),
              ...(selected.closed_at ? [{ at: selected.closed_at, text: `Closed by ${selected.closed_by_name ?? selected.closed_by ?? "unknown"}`, key: "closed" }] : []),
              ...(selected.updates ?? []).map(update => ({
                at: update.created_at, key: `note-${update.id}`,
                text: `${update.kind === "reopened" ? "Reopened" : "Note"} by ${update.author_name ?? "unknown"}: ${update.note}`,
              })),
            ].sort((a, b) => a.at.localeCompare(b.at)).map(event => <li key={event.key}>
              <time dateTime={event.at}>{stamp(event.at)}</time><span>{event.text}</span>
            </li>)}
          </ol>
          {gate.add_update.allowed && <div className="tr-form form-grid">
            <Field span label="Add a note" error={errors.note}>
              <textarea rows={2} value={note} onChange={event => setNote(event.target.value)}/>
            </Field>
            <Button loading={addNote.isPending} onClick={() => submit(noteFormSchema, { note }, () => addNote.mutate({ id: selected.id, note }))}>Add note</Button>
          </div>}
        </section>
      </div>}
    </Drawer>

    <Modal open={dialog === "report"} onClose={close} title="Report an incident"
      description="Say what you saw and when. The team will decide how serious it is."
      footer={<><Button onClick={close}>Cancel</Button>
        <Button variant="primary" loading={submitReport.isPending}
          onClick={() => submit(reportFormSchema, report, () => submitReport.mutate())}>Send report</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="Title" hint="One line." error={errors.title}>
          <input value={report.title} onChange={event => setReport({ ...report, title: event.target.value })}/>
        </Field>
        <Field span label="What happened" error={errors.description}>
          <textarea rows={4} value={report.description} onChange={event => setReport({ ...report, description: event.target.value })}/>
        </Field>
        <Field label="When you noticed it" hint="Leave blank for now.">
          <input type="datetime-local" value={report.detected_at} onChange={event => setReport({ ...report, detected_at: event.target.value })}/>
        </Field>
        <Field label="How serious it seems" hint="A suggestion. The team sets the real severity.">
          <select value={report.suggested_severity} onChange={event => setReport({ ...report, suggested_severity: event.target.value })}>
            <option value="">Not sure</option>
            {INCIDENT_SEVERITIES.map(value => <option key={value} value={value}>{INCIDENT_SEVERITY_LABELS[value]}</option>)}
          </select>
        </Field>
      </div>
    </Modal>

    <Modal open={dialog === "triage"} onClose={close} title="Triage incident"
      description="Decide how serious it is, what kind of event it is, and who owns it."
      footer={<><Button onClick={close}>Cancel</Button>
        <Button variant="primary" loading={act.isPending}
          onClick={() => submit(triageFormSchema, triage, () => selected && act.mutate({ id: selected.id, action: "triage", body: triage }))}>Save triage</Button></>}>
      <div className="form-grid tr-form">
        <Field label="Severity" error={errors.severity}>
          <select value={triage.severity} onChange={event => setTriage({ ...triage, severity: event.target.value })}>
            <option value="">Choose</option>
            {INCIDENT_SEVERITIES.map(value => <option key={value} value={value}>{INCIDENT_SEVERITY_LABELS[value]}</option>)}
          </select>
        </Field>
        <Field label="Classification" error={errors.classification}>
          <select value={triage.classification} onChange={event => setTriage({ ...triage, classification: event.target.value })}>
            <option value="">Choose</option>
            {INCIDENT_CLASSIFICATIONS.map(value => <option key={value} value={value}>{INCIDENT_CLASSIFICATION_LABELS[value]}</option>)}
          </select>
        </Field>
        <Field span label="Why this classification" error={errors.classification_rationale}>
          <textarea rows={3} value={triage.classification_rationale} onChange={event => setTriage({ ...triage, classification_rationale: event.target.value })}/>
        </Field>
        <Field label="Owner" error={errors.owner_user_id}>
          <select value={triage.owner_user_id} onChange={event => setTriage({ ...triage, owner_user_id: event.target.value })}>
            <option value="">Choose</option>
            {people.map(person => <option key={person.id} value={person.id}>{person.name}</option>)}
          </select>
        </Field>
        <Field label="Category">
          <select value={triage.category} onChange={event => setTriage({ ...triage, category: event.target.value })}>
            {INCIDENT_CATEGORIES.map(value => <option key={value} value={value}>{INCIDENT_CATEGORY_LABELS[value]}</option>)}
          </select>
        </Field>
      </div>
    </Modal>

    <Modal open={dialog === "contain"} onClose={close} title="Mark contained"
      description="Say what was done to stop it spreading or happening again."
      footer={<><Button onClick={close}>Cancel</Button>
        <Button variant="primary" loading={act.isPending}
          onClick={() => submit(containFormSchema, { containment_summary: containment }, () => selected && act.mutate({ id: selected.id, action: "contain", body: { containment_summary: containment } }))}>Mark contained</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="How it was contained" error={errors.containment_summary}>
          <textarea rows={4} value={containment} onChange={event => setContainment(event.target.value)}/>
        </Field>
      </div>
    </Modal>

    <Modal open={dialog === "resolve"} onClose={close} title="Mark resolved"
      description="Record the root cause and how it was fixed."
      footer={<><Button onClick={close}>Cancel</Button>
        <Button variant="primary" loading={act.isPending}
          onClick={() => submit(resolveFormSchema, resolution, () => selected && act.mutate({ id: selected.id, action: "resolve", body: resolution }))}>Mark resolved</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="Root cause" error={errors.root_cause}>
          <textarea rows={3} value={resolution.root_cause} onChange={event => setResolution({ ...resolution, root_cause: event.target.value })}/>
        </Field>
        <Field span label="How it was resolved" error={errors.resolution_summary}>
          <textarea rows={3} value={resolution.resolution_summary} onChange={event => setResolution({ ...resolution, resolution_summary: event.target.value })}/>
        </Field>
      </div>
    </Modal>

    <Modal open={dialog === "close"} onClose={close} title={`Close ${selected?.reference ?? "incident"}?`}
      description={selected?.approval_required_to_close ? `Closing a ${selected.severity} severity incident accepts its outcome. It is recorded against your name.` : "Closing records the outcome against your name."}
      footer={<><Button onClick={close}>Cancel</Button>
        <Button variant="primary" loading={act.isPending} onClick={() => selected && act.mutate({ id: selected.id, action: "close" })}>Close incident</Button></>}>
      <ul className="incident-checklist">
        {selected?.closure_checklist.map(item => <li key={item.id} className={clsx(item.done && "is-done")}>
          <strong>{item.label}</strong><span>{!item.required ? "Not required" : item.done ? "Done" : "Still needed"}</span>
        </li>)}
      </ul>
    </Modal>

    <Modal open={dialog === "reopen"} onClose={close} title={`Reopen ${selected?.reference ?? "incident"}`}
      description="It returns to triaged and has to be contained, resolved, and closed again."
      footer={<><Button onClick={close}>Cancel</Button>
        <Button variant="primary" loading={act.isPending}
          onClick={() => submit(reopenFormSchema, { reason }, () => selected && act.mutate({ id: selected.id, action: "reopen", body: { reason } }))}>Reopen</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="Why it is being reopened" error={errors.reason}>
          <textarea rows={3} value={reason} onChange={event => setReason(event.target.value)}/>
        </Field>
      </div>
    </Modal>

    <Modal open={dialog === "edit"} onClose={close} title="Review and notifications"
      description="A security incident cannot close until its post-incident review is written. Every notification marked required needs the time it was sent."
      footer={<><Button onClick={close}>Cancel</Button>
        <Button variant="primary" loading={save.isPending} onClick={() => selected && save.mutate({
          id: selected.id,
          patch: changedEdits(selected, edit),
        })}>Save</Button></>}>
      <div className="form-grid tr-form">
        <Field span label="Post-incident review" hint="Root cause, lessons learned, and follow-up actions.">
          <textarea rows={5} value={edit.post_incident_review} onChange={event => setEdit({ ...edit, post_incident_review: event.target.value })}/>
        </Field>
        <Field span label="Customer impact">
          <textarea rows={2} value={edit.customer_impact} onChange={event => setEdit({ ...edit, customer_impact: event.target.value })}/>
        </Field>
        <Field span label="Affected systems">
          <input value={edit.affected_systems} onChange={event => setEdit({ ...edit, affected_systems: event.target.value })}/>
        </Field>
        <label className="checkbox-field span-2">
          <input type="checkbox" checked={edit.significant} onChange={event => setEdit({ ...edit, significant: event.target.checked })}/>
          <span>Significant failure to meet service commitments</span>
        </label>
        <label className="checkbox-field span-2">
          <input type="checkbox" checked={edit.customer_notification_required} onChange={event => setEdit({ ...edit, customer_notification_required: event.target.checked })}/>
          <span>Customers must be notified</span>
        </label>
        {edit.customer_notification_required && <Field span label="Customers notified at">
          <input type="datetime-local" value={edit.customers_notified_at} onChange={event => setEdit({ ...edit, customers_notified_at: event.target.value })}/>
        </Field>}
        <label className="checkbox-field span-2">
          <input type="checkbox" checked={edit.regulators_notification_required} onChange={event => setEdit({ ...edit, regulators_notification_required: event.target.checked })}/>
          <span>Regulators must be notified</span>
        </label>
        {edit.regulators_notification_required && <Field span label="Regulators notified at">
          <input type="datetime-local" value={edit.regulators_notified_at} onChange={event => setEdit({ ...edit, regulators_notified_at: event.target.value })}/>
        </Field>}
      </div>
    </Modal>
  </Page>;
}

