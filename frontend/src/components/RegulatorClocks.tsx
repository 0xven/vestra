import { cloneElement, useEffect, useId, useState } from "react";
import type { ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AppApiError, appQueryKeys, fetchSession } from "../lib/appApi";
import { actorCan } from "../lib/permissions";
import {
  CERT_IN_CATEGORIES, CLOCK_STATE_LABELS, CLOCK_STATE_TONES, FILING_KIND_LABELS, FILING_KINDS, fetchIncidentClocks,
  formatCountdown, formatDeadline, recordFiling, regulatoryQueryKeys, saveRegulatoryFacts,
} from "../lib/regulatoryApi";
import type { Clock, ClockFacts, ClockState, FilingInput, FilingKind, IncidentClocks } from "../lib/regulatoryApi";
import { Badge, Button, Modal, useToast } from "./ui";

/** A labelled field whose hint and error are announced as the description. */
export function RegField({ label, hint, error, span, children }: {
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

export function stampText(value: string | null) {
  if (!value) return "Not recorded";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value
    : parsed.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

/** `datetime-local` value (local wall time) to a UTC ISO string, or "" when blank. */
export function localToIso(local: string) {
  if (!local) return "";
  const parsed = new Date(local);
  return Number.isNaN(parsed.getTime()) ? "" : parsed.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** A stored UTC stamp as a `datetime-local` value in the viewer's local wall time. */
export function isoToLocal(value: string | null) {
  if (!value) return "";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${parsed.getFullYear()}-${pad(parsed.getMonth() + 1)}-${pad(parsed.getDate())}T${pad(parsed.getHours())}:${pad(parsed.getMinutes())}`;
}

/**
 * The current time, refreshed once a minute. Countdown text is whole minutes,
 * so a slower tick would show stale text and a faster one would only repaint
 * the same words. Nothing animates, so reduced motion needs no special case.
 */
export function useMinuteClock(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);
  return now;
}

const AUDIENCE_LABELS: Record<string, string> = {
  regulator: "regulator", data_principal: "affected people", board: "board", exchange: "exchange",
};
export const audienceLabel = (audience: string) => AUDIENCE_LABELS[audience] ?? audience.replace(/_/g, " ");
const TRIGGER_LABELS: Record<string, string> = { noticed_at: "noticed", aware_at: "aware", detected_at: "detected" };
export const triggerLabel = (basis: string) => TRIGGER_LABELS[basis] ?? basis.replace(/_/g, " ");

export function ClockStateChip({ state }: { state: ClockState }) {
  return <Badge tone={CLOCK_STATE_TONES[state]} className="clock-state">{CLOCK_STATE_LABELS[state]}</Badge>;
}

/** Research-grade and placeholder flags. An unverified rule always carries its badge. */
export function RuleBadges({ verified, placeholder }: { verified: boolean; placeholder: boolean }) {
  return <>
    {!verified && <Badge tone="amber">Unverified rule</Badge>}
    {placeholder && <Badge tone="purple">Placeholder</Badge>}
  </>;
}

/** The line that says where a clock stands in words. */
export function clockTimeText(clock: Pick<Clock, "state" | "due_at" | "trigger_basis" | "filings">, now: number): string {
  switch (clock.state) {
    case "running": case "file_now": case "overdue": return formatCountdown(clock.due_at, now);
    case "filed_on_time": case "filed_late": {
      const filed = [...clock.filings].reverse().find(entry => entry.kind === "filed");
      return filed?.filed_at ? `Filed ${stampText(filed.filed_at)}` : "Filed";
    }
    case "not_required": return "Marked not required";
    case "without_delay": return "No fixed deadline, act without delay";
    case "waiting_for_trigger": return `Starts once the ${triggerLabel(clock.trigger_basis)} time is recorded`;
    case "not_in_force": return "This rule is not in force yet";
  }
}

export function ClockCountdown({ clock, now }: { clock: Clock; now: number }) {
  const live = clock.state === "running" || clock.state === "file_now" || clock.state === "overdue";
  const text = clockTimeText(clock, now);
  return live && clock.due_at
    ? <time className={clsx("clock-countdown", `is-${clock.state}`)} dateTime={clock.due_at}>{text}</time>
    : <span className="clock-countdown">{text}</span>;
}

function ClockProgress({ clock }: { clock: Clock }) {
  if (clock.elapsed_fraction === null || !(clock.state === "running" || clock.state === "file_now" || clock.state === "overdue")) return null;
  const percent = Math.min(100, Math.max(0, Math.round(clock.elapsed_fraction * 100)));
  return <progress className={clsx("clock-progress", `is-${clock.state}`)} max={100} value={percent}
    aria-label={`Time used for ${clock.rule_code}`}>{percent}%</progress>;
}

interface FactsForm { noticed_at: string; aware_at: string; cert_in_category: string; personal_data_involved: boolean }
const toFactsForm = (facts: ClockFacts): FactsForm => ({
  noticed_at: isoToLocal(facts.noticed_at), aware_at: isoToLocal(facts.aware_at),
  cert_in_category: facts.cert_in_category ?? "", personal_data_involved: facts.personal_data_involved,
});

interface FilingForm { kind: FilingKind; filed_at: string; reference: string; note: string; extended_due_at: string }
const EMPTY_FILING: FilingForm = { kind: "filed", filed_at: "", reference: "", note: "", extended_due_at: "" };

const failureText = (error: unknown) => error instanceof AppApiError ? error.message : "The change could not be saved";

/** Regulator clocks for one incident: facts (managers only), a row per clock, and filings. */
export function RegulatorClocksPanel({ incidentId }: { incidentId: number }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const now = useMinuteClock();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const mayRead = actorCan(session.data, "regulatory:read");
  const mayManage = actorCan(session.data, "regulatory:manage");
  const clocks = useQuery({
    queryKey: regulatoryQueryKeys.incident(incidentId), queryFn: () => fetchIncidentClocks(incidentId), enabled: mayRead,
  });
  const [facts, setFacts] = useState<FactsForm | null>(null);
  const [factsError, setFactsError] = useState("");
  const [filing, setFiling] = useState<Clock | null>(null);
  const [filingForm, setFilingForm] = useState<FilingForm>(EMPTY_FILING);
  const [filingError, setFilingError] = useState("");

  const data = clocks.data;
  const serverFacts = data ? JSON.stringify(data.facts) : "";
  useEffect(() => {
    if (data) setFacts(toFactsForm(data.facts));
    setFactsError("");
    // Reset only when the server's facts change, not on every refetch of the same values.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serverFacts, incidentId]);

  const accept = (next: IncidentClocks) => {
    queryClient.setQueryData(regulatoryQueryKeys.incident(incidentId), next);
    void queryClient.invalidateQueries({ queryKey: regulatoryQueryKeys.board });
  };
  const saveFacts = useMutation({
    mutationFn: (form: FactsForm) => saveRegulatoryFacts(incidentId, {
      noticed_at: form.noticed_at ? localToIso(form.noticed_at) : null,
      aware_at: form.aware_at ? localToIso(form.aware_at) : null,
      cert_in_category: form.cert_in_category || null,
      personal_data_involved: form.personal_data_involved,
    }),
    onSuccess: next => { accept(next); setFactsError(""); toast.push({ title: "Regulatory facts saved", tone: "success" }); },
    onError: error => setFactsError(failureText(error)),
  });
  const saveFiling = useMutation({
    mutationFn: (input: { ruleCode: string; body: FilingInput }) => recordFiling(incidentId, input.ruleCode, input.body),
    onSuccess: next => { accept(next); setFiling(null); toast.push({ title: "Recorded", tone: "success" }); },
    onError: error => setFilingError(failureText(error)),
  });

  if (!mayRead) return null;

  const openFiling = (clock: Clock, kind: FilingKind) => {
    setFiling(clock); setFilingForm({ ...EMPTY_FILING, kind }); setFilingError("");
  };
  const submitFiling = () => {
    if (!filing) return;
    if (filingForm.kind === "extension" && !filingForm.extended_due_at) { setFilingError("Choose the new due time"); return; }
    const body: FilingInput = { kind: filingForm.kind };
    if (filingForm.kind === "filed" && filingForm.filed_at) body.filed_at = localToIso(filingForm.filed_at);
    if (filingForm.kind === "extension") body.extended_due_at = localToIso(filingForm.extended_due_at);
    if (filingForm.reference.trim()) body.reference = filingForm.reference.trim();
    if (filingForm.note.trim()) body.note = filingForm.note.trim();
    setFilingError("");
    saveFiling.mutate({ ruleCode: filing.rule_code, body });
  };

  return <section className="tr-section regclock" aria-label="Regulator clocks">
    <header>
      <h3>Regulator clocks</h3>
      <p>Filing deadlines this incident may trigger. Rules are research grade until counsel confirms them.</p>
    </header>

    {clocks.isError && <p className="tr-field-error" role="alert">{failureText(clocks.error)}</p>}
    {clocks.isPending && <p className="quiet-inline">Loading clocks</p>}

    {data && mayManage && facts && <form className="tr-form form-grid regclock-facts" aria-label="Regulatory facts"
      onSubmit={event => { event.preventDefault(); saveFacts.mutate(facts); }}>
      <RegField label="Noticed at" hint={`Detected ${stampText(data.facts.detected_at)}. Cannot be earlier.`}>
        <input type="datetime-local" value={facts.noticed_at} onChange={event => setFacts({ ...facts, noticed_at: event.target.value })}/>
      </RegField>
      <RegField label="Aware at" hint="When you became aware of a personal data breach.">
        <input type="datetime-local" value={facts.aware_at} onChange={event => setFacts({ ...facts, aware_at: event.target.value })}/>
      </RegField>
      <RegField span label="CERT-In category">
        <select value={facts.cert_in_category} onChange={event => setFacts({ ...facts, cert_in_category: event.target.value })}>
          <option value="">Not a listed CERT-In incident</option>
          {CERT_IN_CATEGORIES.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
        </select>
      </RegField>
      <label className="checkbox-field span-2">
        <input type="checkbox" checked={facts.personal_data_involved}
          onChange={event => setFacts({ ...facts, personal_data_involved: event.target.checked })}/>
        <span>Personal data involved</span>
      </label>
      {factsError && <p className="tr-field-error" role="alert">{factsError}</p>}
      <div className="span-2"><Button type="submit" variant="primary" loading={saveFacts.isPending}>Save facts</Button></div>
    </form>}

    {data && !mayManage && <dl className="incident-facts regclock-facts-read">
      <dt>Noticed</dt><dd>{stampText(data.facts.noticed_at)}</dd>
      <dt>Aware</dt><dd>{stampText(data.facts.aware_at)}</dd>
      <dt>CERT-In category</dt><dd>{data.facts.cert_in_category
        ? CERT_IN_CATEGORIES.find(([code]) => code === data.facts.cert_in_category)?.[1] ?? data.facts.cert_in_category : "None"}</dd>
      <dt>Personal data</dt><dd>{data.facts.personal_data_involved ? "Involved" : "Not involved"}</dd>
    </dl>}

    {data && data.clocks.length === 0 && <p className="quiet-inline">
      No clocks apply yet. Record a CERT-In category or personal data involvement to start them.
    </p>}

    {data && data.clocks.length > 0 && <ul className="clock-list" aria-label="Clocks for this incident">
      {data.clocks.map(clock => <li key={clock.rule_code} className="clock-row" aria-label={clock.rule_code}>
        <div className="clock-row__head">
          <strong>{clock.regulator}, {audienceLabel(clock.audience)}</strong>
          <span className="clock-row__badges">
            <ClockStateChip state={clock.state}/>
            <RuleBadges verified={clock.rule_verified} placeholder={clock.placeholder}/>
          </span>
        </div>
        <p className="clock-row__time"><ClockCountdown clock={clock} now={now}/></p>
        <ClockProgress clock={clock}/>
        <dl className="clock-row__facts">
          <dt>Window</dt><dd>{formatDeadline(clock.deadline_hours)} from {triggerLabel(clock.trigger_basis)}</dd>
          <dt>Starts</dt><dd>{stampText(clock.starts_at)}</dd>
          <dt>Due</dt><dd>{clock.due_at ? stampText(clock.due_at) : "No fixed time"}</dd>
        </dl>
        {clock.filings.length > 0 && <div className="clock-row__filings">
          <h4>Filings</h4>
          <ul aria-label={`Filings for ${clock.rule_code}`}>
            {clock.filings.map(entry => <li key={entry.id}>
              <strong>{FILING_KIND_LABELS[entry.kind]}</strong>
              <span>
                {entry.kind === "extension" && entry.extended_due_at ? `New due time ${stampText(entry.extended_due_at)}` : stampText(entry.filed_at ?? entry.created_at)}
                {entry.reference ? `, ref ${entry.reference}` : ""}{entry.note ? `. ${entry.note}` : ""}
              </span>
              <small>Recorded by {entry.recorded_by}</small>
            </li>)}
          </ul>
        </div>}
        {mayManage && <div className="clock-row__actions">
          <Button size="sm" aria-label={`Record filing for ${clock.rule_code}`} onClick={() => openFiling(clock, "filed")}>Record filing</Button>
          <Button size="sm" aria-label={`Record extension for ${clock.rule_code}`} onClick={() => openFiling(clock, "extension")}>Record extension</Button>
          <Button size="sm" aria-label={`Mark ${clock.rule_code} not required`} onClick={() => openFiling(clock, "not_required")}>Mark not required</Button>
        </div>}
      </li>)}
    </ul>}

    <Modal open={filing !== null} onClose={() => setFiling(null)} title="Record against clock"
      description={filing ? `${filing.regulator}, ${audienceLabel(filing.audience)}. Entries are permanent and cannot be edited.` : undefined}
      footer={<><Button onClick={() => setFiling(null)}>Cancel</Button>
        <Button variant="primary" loading={saveFiling.isPending} onClick={submitFiling}>Save entry</Button></>}>
      <div className="form-grid tr-form">
        <RegField span label="Entry type">
          <select value={filingForm.kind} onChange={event => setFilingForm({ ...filingForm, kind: event.target.value as FilingKind })}>
            {FILING_KINDS.map(kind => <option key={kind} value={kind}>{FILING_KIND_LABELS[kind]}</option>)}
          </select>
        </RegField>
        {filingForm.kind === "filed" && <RegField span label="Filed at" hint="Leave blank to use the current time.">
          <input type="datetime-local" value={filingForm.filed_at} onChange={event => setFilingForm({ ...filingForm, filed_at: event.target.value })}/>
        </RegField>}
        {filingForm.kind === "extension" && <RegField span label="New due time">
          <input type="datetime-local" value={filingForm.extended_due_at} onChange={event => setFilingForm({ ...filingForm, extended_due_at: event.target.value })}/>
        </RegField>}
        <RegField span label="Reference" hint="An acknowledgement number, if you have one.">
          <input value={filingForm.reference} onChange={event => setFilingForm({ ...filingForm, reference: event.target.value })}/>
        </RegField>
        <RegField span label="Note">
          <textarea rows={3} value={filingForm.note} onChange={event => setFilingForm({ ...filingForm, note: event.target.value })}/>
        </RegField>
        {filingError && <p className="tr-field-error" role="alert">{filingError}</p>}
      </div>
    </Modal>
  </section>;
}
