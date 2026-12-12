import { useMemo, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft, CalendarClock, CheckCheck, CircleAlert, Download, FileUp, Play, Plus, ShieldAlert, UserCheck, UserX, Wrench,
} from "lucide-react";
import { AppApiError, appQueryKeys, fetchSession } from "../lib/appApi";
import { PRODUCT_NAME } from "../lib/brand";
import {
  DECISION_LABELS, IMPORT_MAX_BYTES, REVIEW_SOURCES, SOURCE_LABELS, STATUS_LABELS, accessReviewKeys,
  cancelAccessReview, commitAccessImport, completeAccessReview, confirmAccessRemediation, createAccessReview,
  createReviewSchema, decideAccessItem, decisionSchema, exportAccessReview, fetchAccessReview, fetchAccessReviews,
  populateAccessReview, previewAccessImport, startAccessReview,
} from "../lib/accessReviewsApi";
import type {
  AccessReview, AccessReviewItem, ImportResult, ReviewDecision, ReviewSource, ReviewStatus,
} from "../lib/accessReviewsApi";
import { actorCan } from "../lib/permissions";
import {
  Badge, Button, Card, DataTable, EmptyState, KpiTile, Modal, MultiSelectFilter, Page, PageHeader, Pagination,
  SearchField, Skeleton, SkeletonText, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const STATUS_TONE: Record<ReviewStatus, "neutral" | "blue" | "green" | "red" | "amber"> = {
  draft: "neutral", in_progress: "blue", completed: "green", cancelled: "neutral",
};
const DECISION_TONE = { pending: "neutral", keep: "green", revoke: "red", modify: "amber" } as const;
const TEMPLATE = "account,name,email,access_level\r\nalex@example.com,Alex Example,alex@example.com,Administrator\r\n";

function shortDate(value: string | null) {
  if (!value) return "Not set";
  const parsed = new Date(value.length === 10 ? `${value}T00:00:00` : value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function dueText(review: AccessReview) {
  if (review.days_until_due === null) return shortDate(review.due_on);
  if (review.days_until_due < 0) return `${shortDate(review.due_on)} (${-review.days_until_due}d overdue)`;
  return `${shortDate(review.due_on)} (${review.days_until_due}d left)`;
}

function saveFile(name: string, content: string, type = "text/csv;charset=utf-8") {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function useFailure() {
  const toast = useToast();
  return (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });
}

type FieldErrors = Record<string, string>;

function issuesOf(error: { issues: Array<{ path: PropertyKey[]; message: string }> }): FieldErrors {
  const errors: FieldErrors = {};
  for (const issue of error.issues) errors[String(issue.path[0] ?? "form")] ??= issue.message;
  return errors;
}

/* ------------------------------------------------------------------ create */

function CreateReviewModal({ open, onClose, onCreated, reviewers, grantSystems, defaultReviewer }: {
  open: boolean; onClose: () => void; onCreated: (review: AccessReview) => void;
  reviewers: Array<{ user_id: string; name: string; role_name: string }>;
  grantSystems: Array<{ name: string; grants: number }>; defaultReviewer: string;
}) {
  const fail = useFailure();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [form, setForm] = useState({
    title: "", system_name: "", source: "nullexpert_users" as ReviewSource, reviewer_user_id: "", due_on: "", notes: "",
  });
  const [errors, setErrors] = useState<FieldErrors>({});
  const reviewer = form.reviewer_user_id || defaultReviewer;
  const set = (patch: Partial<typeof form>) => setForm(current => ({ ...current, ...patch }));

  const create = useMutation({
    mutationFn: createAccessReview,
    onSuccess: result => {
      void queryClient.invalidateQueries({ queryKey: accessReviewKeys.list });
      toast.push({ title: "Review created", body: "Add the accounts to review, then start it.", tone: "success" });
      setForm({ title: "", system_name: "", source: "nullexpert_users", reviewer_user_id: "", due_on: "", notes: "" });
      onCreated(result.review);
    },
    onError: fail,
  });

  const submit = () => {
    const parsed = createReviewSchema.safeParse({ ...form, reviewer_user_id: reviewer });
    if (!parsed.success) { setErrors(issuesOf(parsed.error)); return; }
    setErrors({});
    create.mutate(parsed.data);
  };

  return <Modal open={open} onClose={onClose} title="New access review"
    description="A review decides, for one system, who keeps access. Choose where the list of accounts comes from."
    footer={<>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant="primary" loading={create.isPending} onClick={submit}>Create review</Button>
    </>}>
    <div className="form-grid">
      <label>Title
        <input value={form.title} onChange={event => set({ title: event.target.value })} aria-invalid={Boolean(errors.title)}
          aria-describedby={errors.title ? "ar-title-error" : undefined} placeholder="e.g. Q4 access review: billing system"/>
        {errors.title && <small id="ar-title-error" className="field-error" role="alert">{errors.title}</small>}
      </label>
      <label>Where do the accounts come from?
        <select value={form.source} onChange={event => set({ source: event.target.value as ReviewSource })}>
          {REVIEW_SOURCES.map(source => <option key={source} value={source}>{SOURCE_LABELS[source]}</option>)}
        </select>
      </label>
      <label>System under review
        <input value={form.system_name} onChange={event => set({ system_name: event.target.value })} aria-invalid={Boolean(errors.system_name)}
          aria-describedby={errors.system_name ? "ar-system-error" : undefined} list="ar-grant-systems"
          placeholder={form.source === "nullexpert_users" ? `${PRODUCT_NAME} (default)` : "e.g. Production AWS account"}/>
        <datalist id="ar-grant-systems">{grantSystems.map(system => <option key={system.name} value={system.name}>{system.grants} active grants</option>)}</datalist>
        {errors.system_name && <small id="ar-system-error" className="field-error" role="alert">{errors.system_name}</small>}
      </label>
      <label>Reviewer
        <select value={reviewer} onChange={event => set({ reviewer_user_id: event.target.value })} aria-invalid={Boolean(errors.reviewer_user_id)}>
          <option value="">Choose a reviewer</option>
          {reviewers.map(person => <option key={person.user_id} value={person.user_id}>{person.name} ({person.role_name})</option>)}
        </select>
        <small className="home-field-hint">A reviewer never decides their own account. An approver or admin decides that one.</small>
        {errors.reviewer_user_id && <small className="field-error" role="alert">{errors.reviewer_user_id}</small>}
      </label>
      <label>Due date
        <input type="date" value={form.due_on} onChange={event => set({ due_on: event.target.value })} aria-invalid={Boolean(errors.due_on)}/>
        {errors.due_on && <small className="field-error" role="alert">{errors.due_on}</small>}
      </label>
      <label>Notes (optional)
        <textarea rows={3} value={form.notes} onChange={event => set({ notes: event.target.value })}/>
        {errors.notes && <small className="field-error" role="alert">{errors.notes}</small>}
      </label>
    </div>
  </Modal>;
}

/* ------------------------------------------------------------------ import */

function ImportModal({ review, open, onClose }: { review: AccessReview; open: boolean; onClose: () => void }) {
  const fail = useFailure();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [text, setText] = useState("");
  const [problem, setProblem] = useState("");
  const [preview, setPreview] = useState<ImportResult | null>(null);

  const reset = () => { setText(""); setProblem(""); setPreview(null); };
  const close = () => { reset(); onClose(); };

  const check = useMutation({ mutationFn: () => previewAccessImport(review.id, text), onSuccess: setPreview, onError: error => { setPreview(null); fail(error); } });
  const commit = useMutation({
    mutationFn: () => commitAccessImport(review.id, text),
    onSuccess: result => {
      void queryClient.invalidateQueries({ queryKey: accessReviewKeys.list });
      void queryClient.invalidateQueries({ queryKey: accessReviewKeys.detail(review.id) });
      toast.push({ title: "Accounts imported", body: `${result.import.totals.add} accounts are ready for review.`, tone: "success" });
      close();
    },
    onError: fail,
  });

  const load = async (file: File | undefined) => {
    setPreview(null);
    if (!file) return;
    if (file.size > IMPORT_MAX_BYTES) { setProblem("The file is larger than 1 MB. Split it into smaller files."); setText(""); return; }
    if (file.type && !/csv|text|excel/.test(file.type)) { setProblem("Choose a CSV file."); setText(""); return; }
    setProblem("");
    setText(await file.text());
  };

  const errors = preview?.results.filter(row => row.action === "error") ?? [];
  const canCommit = preview !== null && preview.totals.error === 0 && preview.totals.add > 0;

  return <Modal open={open} onClose={close} title="Import accounts from a CSV file"
    description="Export the user list from the system under review and import it here. The file is read as plain text and checked before anything is saved."
    footer={<>
      <Button onClick={close}>Cancel</Button>
      <Button disabled={!text.trim() || Boolean(problem)} loading={check.isPending} onClick={() => check.mutate()}>Check file</Button>
      <Button variant="primary" disabled={!canCommit} loading={commit.isPending} onClick={() => commit.mutate()}>
        Import {preview ? preview.totals.add : ""} accounts
      </Button>
    </>}>
    <div className="form-grid">
      <label>CSV file
        <input type="file" accept=".csv,text/csv" onChange={event => void load(event.target.files?.[0])}/>
        <small className="home-field-hint">Columns: account (required), name, email, access_level. Up to 1 MB and 5000 accounts. Importing replaces the accounts already in this draft.</small>
      </label>
      <label>Or paste the file
        <textarea rows={5} value={text} onChange={event => { setText(event.target.value); setPreview(null); setProblem(""); }} spellCheck={false}/>
      </label>
      <Button size="sm" onClick={() => saveFile("vestra-access-review-template.csv", TEMPLATE)}><Download size={14}/> Download template</Button>
      {problem && <p className="field-error" role="alert">{problem}</p>}
      {preview && <div className="import-preview" role="status">
        <p><strong>{preview.totals.add} ready, {preview.totals.error} with errors.</strong>{" "}
          {preview.totals.matched} match people in Personnel{preview.totals.leavers ? `, ${preview.totals.leavers} of them have left` : ""}.
          {preview.ignored_columns.length > 0 && ` Ignored columns: ${preview.ignored_columns.join(", ")}.`}</p>
        {errors.length > 0 && <ul className="import-errors">
          {errors.slice(0, 20).map(row => <li key={row.row}>Row {row.row}: {row.messages.join(" ")}</li>)}
          {errors.length > 20 && <li>And {errors.length - 20} more rows with errors.</li>}
        </ul>}
        {errors.length > 0 && <p className="home-field-hint">Fix these rows and check the file again. A file with any error imports nothing.</p>}
      </div>}
    </div>
  </Modal>;
}

/* ------------------------------------------------------------ item rows */

type Pending = { item: AccessReviewItem; kind: "decision"; decision: ReviewDecision } | { item: AccessReviewItem; kind: "remediation" };

function ItemsTable({ review, onAct }: { review: AccessReview; onAct: (pending: Pending) => void }) {
  const items = review.items ?? [];
  const paged = usePaged(items, 25, String(review.id));
  const rows = useRef<Record<number, HTMLTableRowElement | null>>({});
  const decisions = useMutation({
    mutationFn: (input: { item: AccessReviewItem; decision: ReviewDecision }) =>
      decideAccessItem(review.id, input.item.id, input.decision, input.decision === "keep" ? "" : input.item.decision_reason),
  });
  const queryClient = useQueryClient();
  const fail = useFailure();

  const keep = (item: AccessReviewItem) => decisions.mutate({ item, decision: "keep" }, {
    onSuccess: () => { void queryClient.invalidateQueries({ queryKey: accessReviewKeys.list }); void queryClient.invalidateQueries({ queryKey: accessReviewKeys.detail(review.id) }); },
    onError: fail,
  });
  const choose = (item: AccessReviewItem, decision: ReviewDecision, fromKeyboard = false) => {
    if (!item.can.decide.allowed || decisions.isPending) return;
    // A keystroke is easy to hit by accident: changing a decision clears a confirmed remediation, so ask first.
    if (fromKeyboard && item.remediation_confirmed_at && decision !== item.decision
      && !window.confirm(`Changing this decision clears the confirmed remediation for ${item.subject_name}. Continue?`)) return;
    if (decision === "keep") keep(item); else onAct({ item, kind: "decision", decision });
  };

  const onKey = (event: KeyboardEvent<HTMLTableRowElement>, item: AccessReviewItem, index: number) => {
    if (event.target !== event.currentTarget || event.altKey || event.ctrlKey || event.metaKey) return;
    // Holding a key repeats it; a decision is one deliberate press, and never while one is being saved.
    if (event.repeat || decisions.isPending) return;
    const key = event.key.toLowerCase();
    const next = key === "arrowdown" ? paged.pageItems[index + 1] : key === "arrowup" ? paged.pageItems[index - 1] : undefined;
    if (key === "arrowdown" || key === "arrowup") {
      event.preventDefault();
      if (next) rows.current[next.id]?.focus();
    } else if (key === "k") choose(item, "keep", true);
    else if (key === "r") choose(item, "revoke", true);
    else if (key === "m") choose(item, "modify", true);
    else if (key === "c" && item.can.confirm_remediation.allowed) onAct({ item, kind: "remediation" });
  };

  if (items.length === 0) {
    return <EmptyState icon={<UserCheck size={26}/>} title="No accounts to review yet"
      copy={review.status === "draft" ? "Populate the review or import a CSV file, then start it." : "This review has no accounts."}/>;
  }

  return <>
    <p className="home-field-hint" id="ar-keys">
      Keyboard: focus a row, then press K to keep, R to revoke, M to modify{review.status === "in_progress" ? ", C to confirm a change was made" : ""}. Arrow keys move between rows.
    </p>
    <div className="data-table-wrap">
      <table className="data-table access-items" aria-describedby="ar-keys">
        <caption className="visually-hidden">Accounts under review</caption>
        <thead><tr>
          <th scope="col">Account</th><th scope="col">Access</th><th scope="col">Person now</th>
          <th scope="col">Decision</th><th scope="col">Reason and remediation</th>
        </tr></thead>
        <tbody>
          {paged.pageItems.map((item, index) => <tr key={item.id} tabIndex={0} aria-keyshortcuts="K R M C"
            ref={node => { rows.current[item.id] = node; }} onKeyDown={event => onKey(event, item, index)}
            className={item.flagged ? "is-flagged" : undefined}
            aria-label={`${item.subject_name}, ${item.account_identifier}, ${DECISION_LABELS[item.decision]}`}>
            <td><strong>{item.subject_name}</strong><small>{item.account_identifier}</small>
              {item.is_self && <Badge tone="purple">Your account</Badge>}</td>
            <td>{item.access_level || "Not recorded"}</td>
            <td>{item.leaver_status
              ? <Badge tone="red"><ShieldAlert size={12}/> {item.leaver_status === "terminated" ? "Left the company" : "Offboarding"}</Badge>
              : item.person_status ? <span className="quiet-inline">{item.person_status}</span> : <span className="quiet-inline">Not in Personnel</span>}
              {item.flagged && <small className="expiry-late">Marked keep for someone who left</small>}</td>
            <td>
              <div className="decision-group" role="group" aria-label={`Decision for ${item.subject_name}`}>
                {(["keep", "revoke", "modify"] as const).map(decision => <button key={decision} type="button"
                  className={`decision-button is-${decision}`} aria-pressed={item.decision === decision}
                  disabled={!item.can.decide.allowed || decisions.isPending}
                  title={item.can.decide.allowed ? undefined : item.can.decide.reason}
                  onClick={() => choose(item, decision)}>{DECISION_LABELS[decision]}</button>)}
              </div>
              {!item.can.decide.allowed && review.status === "in_progress" && <small className="home-field-hint">{item.can.decide.reason}</small>}
            </td>
            <td>
              {item.decision === "pending" ? <span className="quiet-inline">Undecided</span> : <>
                <Badge tone={DECISION_TONE[item.decision]}>{DECISION_LABELS[item.decision]}</Badge>
                {item.decision_reason && <small>{item.decision_reason}</small>}
                {item.decided_by_name && <small>By {item.decided_by_name}</small>}
              </>}
              {item.remediation_required && (item.awaiting_remediation
                ? <div><Badge tone="amber">Awaiting confirmation</Badge>
                  <Button size="sm" disabled={!item.can.confirm_remediation.allowed} title={item.can.confirm_remediation.allowed ? undefined : item.can.confirm_remediation.reason}
                    onClick={() => onAct({ item, kind: "remediation" })}><Wrench size={13}/> Confirm change made</Button></div>
                : <small>Change confirmed{item.remediation_confirmed_by_name ? ` by ${item.remediation_confirmed_by_name}` : ""}: {item.remediation_note}</small>)}
            </td>
          </tr>)}
        </tbody>
      </table>
    </div>
    <Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="accounts" onPageChange={paged.setPage}/>
  </>;
}

/* ------------------------------------------------------------------ detail */

function ReviewDetail({ id, onBack }: { id: number; onBack: () => void }) {
  const toast = useToast();
  const fail = useFailure();
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: accessReviewKeys.detail(id), queryFn: () => fetchAccessReview(id) });
  const review = query.data?.review;
  const [pending, setPending] = useState<Pending | null>(null);
  const [reason, setReason] = useState("");
  const [reasonError, setReasonError] = useState("");
  const [importing, setImporting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [cancelReason, setCancelReason] = useState("");

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: accessReviewKeys.list });
    void queryClient.invalidateQueries({ queryKey: accessReviewKeys.detail(id) });
  };
  const lifecycle = useMutation({
    mutationFn: (action: "populate" | "start" | "complete") =>
      action === "populate" ? populateAccessReview(id) : action === "start" ? startAccessReview(id) : completeAccessReview(id),
    onSuccess: (_result, action) => {
      refresh();
      toast.push({
        title: { populate: "Accounts added", start: "Review started", complete: "Review completed" }[action],
        body: { populate: "The population is ready. Start the review when it looks right.", start: "The accounts are now frozen for decisions.", complete: "The review is now read-only evidence." }[action],
        tone: "success",
      });
    },
    onError: fail,
  });
  const decide = useMutation({
    mutationFn: (input: { itemId: number; decision: ReviewDecision; reason: string }) => decideAccessItem(id, input.itemId, input.decision, input.reason),
    onSuccess: () => { refresh(); setPending(null); setReason(""); },
    onError: fail,
  });
  const remediate = useMutation({
    mutationFn: (input: { itemId: number; note: string }) => confirmAccessRemediation(id, input.itemId, input.note),
    onSuccess: () => { refresh(); setPending(null); setReason(""); },
    onError: fail,
  });
  const cancel = useMutation({
    mutationFn: () => cancelAccessReview(id, cancelReason),
    onSuccess: () => { refresh(); setCancelling(false); setCancelReason(""); },
    onError: fail,
  });
  const exportCsv = useMutation({
    mutationFn: () => exportAccessReview(id),
    onSuccess: file => { saveFile(file.filename, file.content); toast.push({ title: "Export ready", body: file.meta.note, tone: "info" }); },
    onError: fail,
  });

  const openPending = (next: Pending) => { setPending(next); setReason(next.item.decision_reason && next.kind === "decision" ? next.item.decision_reason : ""); setReasonError(""); };
  const submitPending = () => {
    if (!pending) return;
    if (pending.kind === "decision") {
      const parsed = decisionSchema.safeParse({ decision: pending.decision, reason });
      if (!parsed.success) { setReasonError(issuesOf(parsed.error).reason ?? "Check the reason"); return; }
      decide.mutate({ itemId: pending.item.id, decision: parsed.data.decision, reason: parsed.data.reason.trim() });
    } else {
      if (!reason.trim()) { setReasonError("Say what was done, for example the ticket or console change"); return; }
      remediate.mutate({ itemId: pending.item.id, note: reason.trim() });
    }
  };

  if (query.isError) return <Card className="policy-error"><CircleAlert size={18}/>
    <span><strong>Could not load this review</strong><small>{query.error instanceof AppApiError ? query.error.message : "The API did not respond."}</small></span>
    <Button size="sm" onClick={onBack}>Back to reviews</Button></Card>;
  if (!review) return <Card><SkeletonText lines={6}/></Card>;

  const busy = lifecycle.isPending;
  return <section className="access-detail" aria-label={`Review: ${review.title}`}>
    <Button size="sm" onClick={onBack}><ArrowLeft size={14}/> All reviews</Button>
    <Card className="access-detail__head">
      <div>
        <h2>{review.title}</h2>
        <div className="drawer-meta">
          <Badge tone={STATUS_TONE[review.status]}>{STATUS_LABELS[review.status]}</Badge>
          <Badge tone="purple">{SOURCE_LABELS[review.source]}</Badge>
          {review.overdue && <Badge tone="red">Overdue</Badge>}
          {review.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>
        <dl className="detail-list">
          <div><dt>System</dt><dd>{review.system_name}</dd></div>
          <div><dt>Reviewer</dt><dd>{review.reviewer_name}</dd></div>
          <div><dt>Due</dt><dd>{dueText(review)}</dd></div>
          <div><dt>Progress</dt><dd>{review.progress.decided} of {review.progress.total} decided
            ({review.progress.keep} keep, {review.progress.revoke} revoke, {review.progress.modify} modify)</dd></div>
          {review.completed_at && <div><dt>Completed</dt><dd>{shortDate(review.completed_at)}{review.completed_by_name ? ` by ${review.completed_by_name}` : ""}</dd></div>}
          {review.status === "cancelled" && <div><dt>Cancelled because</dt><dd>{review.cancelled_reason}</dd></div>}
        </dl>
        <progress className="access-progress" max={Math.max(review.progress.total, 1)} value={review.progress.decided}
          aria-label={`${review.progress.percent} percent decided`}/>
      </div>
      <div className="access-detail__actions">
        {review.status === "draft" && <>
          {review.source === "csv_import"
            ? <Button disabled={!review.can.import.allowed} title={review.can.import.reason || undefined} onClick={() => setImporting(true)}><FileUp size={14}/> Import accounts</Button>
            : <Button disabled={!review.can.populate.allowed || busy} loading={lifecycle.isPending && lifecycle.variables === "populate"}
              title={review.can.populate.reason || undefined} onClick={() => lifecycle.mutate("populate")}>Populate accounts</Button>}
          <Button variant="primary" disabled={!review.can.start.allowed || busy} title={review.can.start.reason || undefined}
            loading={lifecycle.isPending && lifecycle.variables === "start"} onClick={() => lifecycle.mutate("start")}><Play size={14}/> Start review</Button>
        </>}
        {review.status === "in_progress" && <Button variant="primary" disabled={!review.can.complete.allowed || busy}
          title={review.can.complete.reason || undefined} loading={lifecycle.isPending && lifecycle.variables === "complete"}
          onClick={() => lifecycle.mutate("complete")}><CheckCheck size={14}/> Complete review</Button>}
        {(review.status === "draft" || review.status === "in_progress") && <Button variant="danger" disabled={!review.can.cancel.allowed}
          title={review.can.cancel.reason || undefined} onClick={() => { setCancelling(true); setCancelReason(""); }}>Cancel review</Button>}
        <Button loading={exportCsv.isPending} onClick={() => exportCsv.mutate()}><Download size={14}/> Export CSV</Button>
      </div>
    </Card>

    {review.status === "in_progress" && review.blockers.length > 0 && <Card className="control-note" role="status">
      <CircleAlert size={17}/>
      <span><strong>Before this review can be completed</strong>
        {review.blockers.map(item => <small key={item}>{item}</small>)}</span>
    </Card>}
    {review.flagged_count > 0 && <Card className="control-note" role="status">
      <ShieldAlert size={17}/>
      <span><strong>{review.flagged_count} {review.flagged_count === 1 ? "account is" : "accounts are"} marked keep for someone who has left</strong>
        <small>Personnel says these people are no longer with the company. Revoke the access or record why it stays.</small></span>
    </Card>}
    {review.status === "in_progress" && !review.can.decide.allowed && <p className="quiet-empty">{review.can.decide.reason}</p>}

    <Card className="table-card"><ItemsTable review={review} onAct={openPending}/></Card>

    <ImportModal review={review} open={importing} onClose={() => setImporting(false)}/>

    <Modal open={Boolean(pending)} onClose={() => setPending(null)}
      title={pending?.kind === "remediation" ? `Confirm the change for ${pending.item.subject_name}`
        : pending ? `${DECISION_LABELS[pending.decision]} access for ${pending.item.subject_name}` : "Decision"}
      description={pending?.kind === "remediation"
        ? "Record what was done in the system, such as a ticket number or the console change, so the evidence stands up to review."
        : "A revoke or modify decision must say why. It also needs the change confirmed before the review can be completed."}
      footer={<>
        <Button onClick={() => setPending(null)}>Cancel</Button>
        <Button variant={pending?.kind === "decision" && pending.decision === "revoke" ? "danger" : "primary"}
          loading={decide.isPending || remediate.isPending} onClick={submitPending}>
          {pending?.kind === "remediation" ? "Confirm change" : "Record decision"}
        </Button>
      </>}>
      <div className="form-grid">
        <label>{pending?.kind === "remediation" ? "What was done?" : "Reason"}
          <textarea rows={4} value={reason} aria-invalid={Boolean(reasonError)} onChange={event => { setReason(event.target.value); setReasonError(""); }}/>
          {reasonError && <small className="field-error" role="alert">{reasonError}</small>}
        </label>
      </div>
    </Modal>

    <Modal open={cancelling} onClose={() => setCancelling(false)} title="Cancel this review?"
      description="A cancelled review is read-only and keeps its decisions. Say why it is being cancelled."
      footer={<>
        <Button onClick={() => setCancelling(false)}>Keep review</Button>
        <Button variant="danger" disabled={!cancelReason.trim()} loading={cancel.isPending} onClick={() => cancel.mutate()}>Cancel review</Button>
      </>}>
      <div className="form-grid">
        <label>Reason<textarea rows={3} value={cancelReason} onChange={event => setCancelReason(event.target.value)}/></label>
      </div>
    </Modal>
  </section>;
}

/* -------------------------------------------------------------------- page */

export function AccessReviewsPage() {
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const list = useQuery({ queryKey: accessReviewKeys.list, queryFn: fetchAccessReviews });
  const [query, setQuery] = useState("");
  const [statuses, setStatuses] = useState<string[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [creating, setCreating] = useState(false);

  const reviews = list.data?.reviews ?? [];
  const canWrite = actorCan(session.data, "access_reviews:write");
  const statusByLabel = useMemo(() => Object.fromEntries(Object.entries(STATUS_LABELS).map(([key, label]) => [label, key])), []);
  const visible = useMemo(() => reviews.filter(review => {
    if (statuses.length > 0 && !statuses.some(label => statusByLabel[label] === review.status)) return false;
    return `${review.title} ${review.system_name} ${review.reviewer_name}`.toLowerCase().includes(query.toLowerCase());
  }), [query, reviews, statusByLabel, statuses]);
  const paged = usePaged(visible, 12, `${query}|${statuses.join()}`);

  const open = reviews.filter(review => review.status === "draft" || review.status === "in_progress");
  const overdue = open.filter(review => review.overdue);
  const awaiting = open.reduce((sum, review) => sum + review.awaiting_remediation, 0);
  const flagged = open.reduce((sum, review) => sum + review.flagged_count, 0);

  const columns: Array<DataColumn<AccessReview>> = [
    { id: "title", header: "Review", sortValue: review => review.title, width: "30%",
      cell: review => <><strong>{review.title}</strong><small>{review.system_name} · {SOURCE_LABELS[review.source]}</small></> },
    { id: "status", header: "Status", nowrap: true, sortValue: review => review.status,
      cell: review => <><Badge tone={STATUS_TONE[review.status]}>{STATUS_LABELS[review.status]}</Badge>{review.origin === "sample" && <Badge tone="amber">Sample</Badge>}</> },
    { id: "reviewer", header: "Reviewer", sortValue: review => review.reviewer_name, cell: review => review.reviewer_name, hideBelow: "sm" },
    { id: "progress", header: "Progress", nowrap: true, sortValue: review => review.progress.percent,
      cell: review => `${review.progress.decided} of ${review.progress.total} decided` },
    { id: "due", header: "Due", nowrap: true, sortValue: review => review.due_on,
      cell: review => <span className={review.overdue ? "expiry-late" : ""}>{dueText(review)}</span>, hideBelow: "md" },
  ];

  if (selectedId !== null) {
    return <Page className="access-reviews-page">
      <PageHeader eyebrow="Workspace" title="Access reviews"
        description="Decide who keeps access to each system, with a reason for every change and proof it was made."/>
      <ReviewDetail id={selectedId} onBack={() => setSelectedId(null)}/>
    </Page>;
  }

  return <Page className="access-reviews-page">
    <PageHeader eyebrow="Workspace" title="Access reviews"
      description="Decide who keeps access to each system, with a reason for every change and proof it was made."
      actions={canWrite ? <Button variant="primary" onClick={() => setCreating(true)}><Plus size={15}/> New review</Button> : undefined}/>

    {list.isError && <Card className="policy-error"><CircleAlert size={18}/>
      <span><strong>Could not load access reviews</strong><small>{list.error instanceof AppApiError ? list.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => list.refetch()} loading={list.isFetching}>Retry</Button></Card>}

    <div className="kpi-grid">
      <KpiTile feature label="Open reviews" value={list.isPending ? <Skeleton width={54} height={30}/> : list.isError ? "–" : open.length} icon={<UserCheck size={15}/>}
        hint={open.length ? "Draft or in progress" : "Nothing open"}/>
      <KpiTile label="Overdue" value={list.isPending ? <Skeleton width={54} height={30}/> : list.isError ? "–" : overdue.length} icon={<CalendarClock size={15}/>} hint="Past the due date" tone={list.isError ? "neutral" : overdue.length ? "red" : "green"}/>
      <KpiTile label="Changes to confirm" value={list.isPending ? <Skeleton width={54} height={30}/> : list.isError ? "–" : awaiting} icon={<Wrench size={15}/>} hint="Revokes and modifications" tone={list.isError ? "neutral" : awaiting ? "amber" : "green"}/>
      <KpiTile label="Left but kept" value={list.isPending ? <Skeleton width={54} height={30}/> : list.isError ? "–" : flagged} icon={<UserX size={15}/>} hint="Leavers marked keep" tone={list.isError ? "neutral" : flagged ? "red" : "green"}/>
    </div>

    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search title, system, or reviewer"/>
        <MultiSelectFilter label="Status" options={Object.values(STATUS_LABELS)} selected={statuses} onChange={setStatuses}/>
      </div>
      {list.isPending ? <div className="policy-loading"><SkeletonText lines={5}/></div>
        : <DataTable caption="Access review campaigns" columns={columns} rows={paged.pageItems} rowKey={review => String(review.id)}
          onRowClick={review => setSelectedId(review.id)}
          empty={<EmptyState icon={<UserCheck size={26}/>} title={reviews.length ? "No reviews match" : "No access reviews yet"}
            copy={reviews.length ? "Clear the filters to see every review." : "Create a review to decide who keeps access to a system."}/>}
          footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="reviews" onPageChange={paged.setPage}/>}/>}
    </Card>

    <CreateReviewModal open={creating} onClose={() => setCreating(false)}
      onCreated={review => { setCreating(false); setSelectedId(review.id); }}
      reviewers={list.data?.reviewers ?? []} grantSystems={list.data?.grant_systems ?? []}
      defaultReviewer={(list.data?.reviewers ?? []).find(person => person.user_id === session.data?.actor.user_id)?.user_id ?? ""}/>
  </Page>;
}
