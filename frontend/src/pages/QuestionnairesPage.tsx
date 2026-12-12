import { actorCan } from "../lib/permissions";
import { cloneElement, useEffect, useId, useMemo, useRef, useState } from "react";
import type { ChangeEvent, ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BadgeCheck, Check, ChevronDown, CircleAlert, ClipboardList, Download, FileQuestion, Library, Link2, Plus, Send,
  TriangleAlert, Upload,
} from "lucide-react";
import {
  addQuestionnaireItem, answerQuestionnaireItem, AppApiError, appQueryKeys, approveQuestionnaireItem,
  createQuestionnaire, deleteQuestionnaire, exportQuestionnaire, fetchQuestionnaires, fetchSession, fetchSuggestions,
  importQuestionnaireCsv, ITEM_STATUS_LABELS, promoteQuestionnaireItem, questionnaireAction, QUESTIONNAIRE_KIND_LABELS,
  QUESTIONNAIRE_STATUS_LABELS, trustQueryKeys,
} from "../lib/appApi";
import type {
  LibraryAnswer, Questionnaire, QuestionnaireExport, QuestionnaireExportFormat, QuestionnaireImport, QuestionnaireItem,
} from "../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter,
  Page, PageHeader, Pagination, Progress, Ring, SearchField, SkeletonText, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const ITEM_TONE = { approved: "green", drafted: "amber", unanswered: "neutral" } as const;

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

function shortDate(value: string | null) {
  if (!value) return "No due date";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** The API refuses a request body larger than this, so a bigger file is refused here first. */
const MAX_REQUEST_BYTES = 512 * 1024;

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;

/** What an import did, counted by the server, never guessed from the file here. */
function importToast(result: QuestionnaireImport) {
  const notes: string[] = [];
  if (result.skipped_duplicates) notes.push(`${plural(result.skipped_duplicates, "question was", "questions were")} already in the questionnaire.`);
  if (result.skipped_blank) notes.push(`${plural(result.skipped_blank, "blank row", "blank rows")} skipped.`);
  if (result.skipped_over_limit) {
    notes.push(`${plural(result.skipped_over_limit, "question was", "questions were")} not added: one import adds at most 500, and a questionnaire holds at most 2000.`);
  }
  return {
    title: result.added ? `${plural(result.added, "question", "questions")} imported` : "No new questions imported",
    ...(notes.length ? { body: notes.join(" ") } : {}),
    tone: result.skipped_over_limit ? "warning" as const : result.added ? "success" as const : "info" as const,
  };
}

function download(result: QuestionnaireExport) {
  const blob = new Blob([result.content], { type: result.format === "csv" ? "text/csv;charset=utf-8" : "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = result.filename;
  link.click();
  URL.revokeObjectURL(url);
}

export function QuestionnairesPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [statuses, setStatuses] = useState<string[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [openItemId, setOpenItemId] = useState<number | null>(null);
  const [responseDraft, setResponseDraft] = useState("");
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState({ title: "", requester: "", kind: "document", prompts: "" });
  const [newPrompt, setNewPrompt] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<Questionnaire | null>(null);
  const importHintId = useId();

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const questionnaires = useQuery({
    queryKey: trustQueryKeys.questionnaires,
    queryFn: fetchQuestionnaires,
  });

  const rows = questionnaires.data?.questionnaires ?? [];
  const selected = rows.find(record => record.id === selectedId) ?? null;
  const openItem = selected?.items.find(item => item.id === openItemId) ?? null;

  // Library matches are fetched for the question being worked on, not up front.
  const suggestions = useQuery({
    queryKey: trustQueryKeys.suggestions(openItemId ?? 0),
    queryFn: () => fetchSuggestions(openItemId as number),
    enabled: openItemId !== null,
  });

  useEffect(() => { setResponseDraft(openItem?.response ?? ""); }, [openItemId, openItem?.response]);

  const refresh = () => void queryClient.invalidateQueries({ queryKey: trustQueryKeys.questionnaires });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createQuestionnaire({
      title: draft.title,
      requester: draft.requester,
      kind: draft.kind,
      prompts: draft.prompts.split("\n").map(line => line.trim()).filter(Boolean),
    }),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ title: "", requester: "", kind: "document", prompts: "" });
      setSelectedId(result.questionnaire.id);
      toast.push({
        title: `${result.questionnaire.title} created`,
        body: `${result.questionnaire.item_total} question(s) to answer.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const answer = useMutation({
    mutationFn: (input: { itemId: number; response: string; answerId?: string | null }) =>
      answerQuestionnaireItem(input.itemId, input.response, input.answerId ?? null),
    onSuccess: (_result, input) => {
      refresh();
      void queryClient.invalidateQueries({ queryKey: trustQueryKeys.suggestions(input.itemId) });
      toast.push({
        title: "Answer saved",
        body: input.answerId ? "Pulled from the library. It still needs approval." : "It still needs approval.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const approve = useMutation({
    mutationFn: (itemId: number) => approveQuestionnaireItem(itemId),
    onSuccess: result => {
      refresh();
      const record = result.questionnaire;
      toast.push({
        title: "Answer approved",
        body: `${record.item_approved} of ${record.item_total} approved.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const promote = useMutation({
    mutationFn: (input: { itemId: number; category: string }) =>
      promoteQuestionnaireItem(input.itemId, input.category),
    onSuccess: () => {
      refresh();
      void queryClient.invalidateQueries({ queryKey: trustQueryKeys.answers });
      toast.push({
        title: "Added to the answer library",
        body: "It arrives as a draft with no sources, so it still has to earn approval.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: string; action: "submit" | "reopen" }) =>
      questionnaireAction(input.id, input.action),
    onSuccess: (result, input) => {
      refresh();
      const record = result.questionnaire;
      toast.push({
        title: input.action === "submit" ? `${record.title} sent` : `${record.title} reopened`,
        body: input.action === "submit"
          ? `${record.item_total} approved answers, sent by ${record.submitted_by_name ?? "an approver"}.`
          : "Answer approvals were kept.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const addItem = useMutation({
    mutationFn: (input: { id: string; prompt: string }) => addQuestionnaireItem(input.id, input.prompt),
    onSuccess: () => { refresh(); setNewPrompt(""); toast.push({ title: "Question added", tone: "success" }); },
    onError: failed,
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteQuestionnaire(id),
    onSuccess: () => {
      refresh();
      setConfirmDelete(null);
      setSelectedId(null);
      toast.push({ title: "Questionnaire deleted", tone: "success" });
    },
    onError: failed,
  });

  const importFile = useRef<HTMLInputElement>(null);
  const importCsv = useMutation({
    mutationFn: (input: { id: string; csv: string }) => importQuestionnaireCsv(input.id, input.csv),
    onSuccess: result => { refresh(); toast.push(importToast(result)); },
    onError: (error: unknown) => toast.push({
      title: "Import refused",
      body: error instanceof AppApiError ? error.message : "The API did not respond.",
      tone: "error",
    }),
  });

  const exportFile = useMutation({
    mutationFn: (input: { id: string; format: QuestionnaireExportFormat }) => exportQuestionnaire(input.id, input.format),
    onSuccess: result => {
      download(result);
      toast.push({
        title: `${result.meta.title} exported`,
        body: `${plural(result.meta.row_count, "question", "questions")}, ${result.meta.approved_count} approved, downloaded as ${result.format.toUpperCase()}.`,
        tone: "success",
      });
    },
    onError: (error: unknown) => toast.push({
      title: "Export failed",
      body: error instanceof AppApiError ? error.message : "The API did not respond.",
      tone: "error",
    }),
  });

  const onImportFile = async (event: ChangeEvent<HTMLInputElement>, questionnaireId: string) => {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = ""; // so choosing the same file again still imports it
    if (!file) return;
    const tooLarge = { title: "File too large to import", body: "Import files up to 512 KB. Split a larger file and import each part.", tone: "error" as const };
    if (file.size > MAX_REQUEST_BYTES) { toast.push(tooLarge); return; }
    let text: string;
    try {
      text = await file.text();
    } catch {
      toast.push({ title: "File not read", body: "The browser could not read that file.", tone: "error" });
      return;
    }
    if (new TextEncoder().encode(JSON.stringify({ csv: text })).length > MAX_REQUEST_BYTES) { toast.push(tooLarge); return; }
    importCsv.mutate({ id: questionnaireId, csv: text });
  };

  const visible = useMemo(() => rows.filter(record => {
    if (statuses.length > 0 && !statuses.includes(QUESTIONNAIRE_STATUS_LABELS[record.status])) return false;
    return `${record.title} ${record.requester}`.toLowerCase().includes(query.toLowerCase());
  }), [query, rows, statuses]);

  const paged = usePaged(visible, 10, `${query}|${statuses.join()}`);

  // Importing adds questions, so it follows the same rule as adding one.
  const mayImport = Boolean(selected) && actorCan(session.data, "questionnaires:write") && selected?.status !== "submitted";

  const awaitingApproval = rows.reduce((total, record) => total + record.item_drafted, 0);
  const unanswered = rows.reduce((total, record) => total + record.item_unanswered, 0);
  const overdue = rows.filter(record => record.is_overdue);
  const reuse = rows.reduce((total, record) => total + record.from_library_count, 0);
  const answeredTotal = rows.reduce((total, record) => total + record.item_approved + record.item_drafted, 0);
  const promptCount = draft.prompts.split("\n").map(line => line.trim()).filter(Boolean).length;

  const openDrawer = (record: Questionnaire) => {
    setSelectedId(record.id);
    setOpenItemId(record.items.find(item => item.status !== "approved")?.id ?? record.items[0]?.id ?? null);
    setNewPrompt("");
  };

  const columns: Array<DataColumn<Questionnaire>> = [
    {
      id: "title",
      header: "Questionnaire",
      width: "32%",
      sortValue: record => record.title,
      cell: record => <span className="tr-entity tr-entity--icon">
        <span className="tr-entity__glyph" aria-hidden="true"><ClipboardList size={15}/></span>
        <span><strong>{record.title}</strong><small>
          {record.requester || "No requester recorded"} · {QUESTIONNAIRE_KIND_LABELS[record.kind]}
        </small></span>
      </span>,
    },
    {
      id: "progress",
      header: "Approved answers",
      width: "18%",
      sortValue: record => record.progress_percent,
      cell: record => <span className="tr-progress-cell">
        <span className="tr-progress-cell__top">
          <small>{record.item_approved} of {record.item_total}</small>
          <b>{record.progress_percent}%</b>
        </span>
        <Progress value={record.progress_percent}
          tone={record.progress_percent === 100 ? "green" : record.progress_percent > 0 ? "amber" : "neutral"}
          label={`${record.title}: ${record.progress_percent}% approved`}/>
      </span>,
    },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: record => record.status,
      cell: record => <Badge tone={record.status === "submitted" ? "green" : record.status === "in_progress" ? "amber" : "neutral"}>
        {QUESTIONNAIRE_STATUS_LABELS[record.status]}
      </Badge>,
    },
    {
      id: "due",
      header: "Due",
      nowrap: true,
      hideBelow: "sm",
      sortValue: record => record.days_until_due ?? 9999,
      cell: record => record.is_overdue
        ? <Badge tone="red"><TriangleAlert size={12}/> Overdue</Badge>
        : <span className="quiet-inline">{shortDate(record.due_at)}</span>,
    },
    {
      id: "owner",
      header: "Owner",
      nowrap: true,
      hideBelow: "md",
      sortValue: record => record.owner_name ?? "",
      cell: record => record.owner_name
        ? <span className="policy-owner"><Avatar name={record.owner_name}/> {record.owner_name}</span>
        : <Badge tone="red">Unassigned</Badge>,
    },
    {
      id: "library",
      header: "From library",
      nowrap: true,
      hideBelow: "md",
      sortValue: record => record.from_library_count,
      cell: record => record.from_library_count === 0
        ? <span className="quiet-inline">None</span>
        : <Badge tone="blue"><Library size={12}/> {record.from_library_count}</Badge>,
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: record => <Menu label={`Actions for ${record.title}`} actions={[
        { id: "open", label: "Open questionnaire", onSelect: () => openDrawer(record) },
        {
          id: "submit",
          label: record.can.submit.allowed ? "Send to the customer" : `Send: ${record.can.submit.reason}`,
          icon: <Send size={15}/>,
          disabled: !record.can.submit.allowed,
          onSelect: () => act.mutate({ id: record.id, action: "submit" }),
        },
        {
          id: "reopen",
          label: record.can.reopen.allowed ? "Reopen" : `Reopen: ${record.can.reopen.reason}`,
          disabled: !record.can.reopen.allowed,
          onSelect: () => act.mutate({ id: record.id, action: "reopen" }),
        },
        {
          id: "delete",
          label: record.can.delete.allowed ? "Delete" : `Delete: ${record.can.delete.reason}`,
          tone: "danger",
          disabled: !record.can.delete.allowed,
          onSelect: () => setConfirmDelete(record),
        },
      ]}/>,
    },
  ];

  const pendingAct = act.isPending ? act.variables : null;

  return <Page className="questionnaires-page tr-page">
    <PageHeader
      eyebrow="Customer trust"
      title="Questionnaires"
      description="Progress counts approved answers only, and a questionnaire cannot be sent while any answer is still unapproved."
      actions={<Button variant="primary" disabled={!actorCan(session.data, "questionnaires:write")} onClick={() => setCreating(true)}>
        <Plus size={16}/> Add questionnaire
      </Button>}
    />

    {questionnaires.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load questionnaires</strong><small>
        {questionnaires.error instanceof AppApiError ? questionnaires.error.message : "The API did not respond."}
      </small></span>
      <Button size="sm" loading={questionnaires.isFetching} onClick={() => questionnaires.refetch()}>Retry</Button>
    </Card>}

    <section className="kpi-row tr-kpis">
      <KpiTile feature label="Awaiting approval" value={awaitingApproval} hint="answers written, not approved"
        icon={<BadgeCheck size={15}/>}/>
      <KpiTile label="Still unanswered" value={unanswered} hint="questions with no response"
        icon={<FileQuestion size={15}/>} tone={unanswered ? "purple" : "green"}/>
      <KpiTile label="Past due" value={overdue.length} hint="derived from the due date"
        icon={<TriangleAlert size={15}/>} tone={overdue.length ? "red" : "green"}/>
      <KpiTile label="Reused from the library" value={reuse}
        hint={answeredTotal ? `of ${answeredTotal} answers written` : "no answers yet"}
        icon={<Library size={15}/>} tone="blue"/>
    </section>

    <Card className="table-card tr-table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search questionnaires"/>
        <MultiSelectFilter label="Status" options={["Not started", "In progress", "Sent"]}
          selected={statuses} onChange={setStatuses}/>
      </div>
      {questionnaires.isLoading
        ? <div className="policy-loading"><SkeletonText lines={6}/></div>
        : visible.length === 0
          ? <EmptyState icon={<ClipboardList size={22}/>} title="No questionnaires match"
            copy="Change the filters, or add the questionnaire a customer sent you."/>
          : <>
            <DataTable caption="Questionnaires" rows={paged.pageItems} columns={columns}
              onRowClick={openDrawer} rowKey={record => record.id}/>
            <Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to}
              total={visible.length} onPageChange={paged.setPage} unit="questionnaires"/>
          </>}
    </Card>

    <Drawer open={!!selected} onClose={() => { setSelectedId(null); setOpenItemId(null); }}
      title={selected?.title ?? "Questionnaire"} width={860}>
      {selected && <div className="questionnaire-detail tr-detail">
        <div className="drawer-meta">
          <Badge tone={selected.status === "submitted" ? "green" : "amber"}>
            {QUESTIONNAIRE_STATUS_LABELS[selected.status]}
          </Badge>
          <Badge>{QUESTIONNAIRE_KIND_LABELS[selected.kind]}</Badge>
          {selected.origin === "sample" && <Badge tone="purple">Sample</Badge>}
          {selected.is_overdue && <Badge tone="red"><TriangleAlert size={12}/> Overdue</Badge>}
          <span>{selected.requester || "No requester recorded"}</span>
        </div>

        <section className="tr-qsummary">
          <Ring value={selected.progress_percent} size={104} label="approved"
            tone={selected.progress_percent === 100 ? "green" : "purple"}/>
          <div className="tr-qsummary__body">
            <strong className="tr-qsummary__count">{selected.item_approved} of {selected.item_total} approved</strong>
            <Progress value={selected.progress_percent}
              tone={selected.progress_percent === 100 ? "green" : "amber"}
              label={`${selected.progress_percent}% approved`}/>
            <ul className="tr-qsummary__legend">
              <li className="is-green"><span>Approved</span><b>{selected.item_approved}</b></li>
              <li className="is-amber"><span>Written, awaiting approval</span><b>{selected.item_drafted}</b></li>
              <li className="is-neutral"><span>Unanswered</span><b>{selected.item_unanswered}</b></li>
            </ul>
            <small className="quiet-inline">Due {shortDate(selected.due_at)}</small>
          </div>
        </section>

        {selected.submitted_at && <p className="quiet-line">
          Sent {shortDate(selected.submitted_at)} by {selected.submitted_by_name ?? "an approver"}.
        </p>}

        <section className="tr-section">
          <header className="tr-section__head--action">
            <div><h3>Questions</h3><p>Open a question to answer it, approve it, or reuse library wording.</p></div>
            <div className="tr-qtools">
              {mayImport && <>
                <input ref={importFile} type="file" accept=".csv,text/csv" hidden tabIndex={-1}
                  aria-label="CSV file of questions to import"
                  onChange={event => void onImportFile(event, selected.id)}/>
                <Button size="sm" loading={importCsv.isPending} aria-describedby={importHintId}
                  onClick={() => importFile.current?.click()}>
                  <Upload size={15}/> Import CSV
                </Button>
              </>}
              <Menu label="Export questionnaire" trigger={<><Download size={15}/> Export <ChevronDown size={14}/></>}
                actions={(["csv", "json"] as const).map(format => ({
                  id: format,
                  label: `Export as ${format.toUpperCase()}`,
                  disabled: exportFile.isPending,
                  onSelect: () => exportFile.mutate({ id: selected.id, format }),
                }))}/>
            </div>
          </header>
          {mayImport && <p className="tr-qtools__hint" id={importHintId}>
            Import reads the column headed Question, or the first column when there is no header. Blank rows and
            questions already here are skipped.
          </p>}
          <div className="question-list">
            {selected.items.map((item, index) => <QuestionRow
              key={item.id}
              item={item}
              index={index + 1}
              expanded={item.id === openItemId}
              onExpand={() => setOpenItemId(item.id === openItemId ? null : item.id)}
              responseDraft={item.id === openItemId ? responseDraft : item.response}
              onResponseChange={setResponseDraft}
              onSave={() => answer.mutate({ itemId: item.id, response: responseDraft })}
              onApprove={() => approve.mutate(item.id)}
              onPromote={() => promote.mutate({ itemId: item.id, category: "General" })}
              matches={item.id === openItemId ? (suggestions.data?.matches ?? []) : []}
              matchesLoading={item.id === openItemId && suggestions.isLoading}
              onUseMatch={(text, answerId) => answer.mutate({ itemId: item.id, response: text, answerId })}
              saving={answer.isPending && answer.variables?.itemId === item.id}
              approving={approve.isPending && approve.variables === item.id}
              promoting={promote.isPending && promote.variables?.itemId === item.id}
            />)}
          </div>

          {selected.can.add_item.allowed && <div className="add-question">
            <label className="control-field">Add a question
              <input value={newPrompt} placeholder="Paste the next question from the customer"
                onChange={event => setNewPrompt(event.target.value)}/>
            </label>
            <Button disabled={!newPrompt.trim()} loading={addItem.isPending}
              onClick={() => addItem.mutate({ id: selected.id, prompt: newPrompt })}>
              <Plus size={15}/> Add
            </Button>
          </div>}
        </section>

        <div className="sticky-drawer-actions">
          {!selected.can.submit.allowed && <small className="quiet-inline tr-reason">{selected.can.submit.reason}</small>}
          <Button variant="primary" disabled={!selected.can.submit.allowed}
            loading={pendingAct?.id === selected.id && pendingAct.action === "submit"}
            onClick={() => act.mutate({ id: selected.id, action: "submit" })}>
            <Send size={15}/> Send to the customer
          </Button>
        </div>
      </div>}
    </Drawer>

    <Modal open={creating} onClose={() => setCreating(false)} title="Add a questionnaire"
      description="Paste the customer's questions, one per line. Each one is answered and approved separately."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.title.trim()} loading={create.isPending}
          onClick={() => create.mutate()}>Create</Button>
      </>}>
      <div className="form-grid tr-form">
        <Field span label="Title" hint="How the team will recognise it. Required.">
          <input value={draft.title} placeholder="Enterprise customer security review"
            onChange={event => setDraft({ ...draft, title: event.target.value })}/>
        </Field>
        <Field label="Requester">
          <input value={draft.requester} placeholder="Customer or broker name"
            onChange={event => setDraft({ ...draft, requester: event.target.value })}/>
        </Field>
        <Field label="Format">
          <select value={draft.kind} onChange={event => setDraft({ ...draft, kind: event.target.value })}>
            <option value="document">Document</option>
            <option value="spreadsheet">Spreadsheet</option>
            <option value="portal">Customer portal</option>
          </select>
        </Field>
        <Field span label="Questions, one per line"
          hint={promptCount === 0 ? "Each line becomes a question to answer." : `${promptCount} question${promptCount === 1 ? "" : "s"} will be created.`}>
          <textarea rows={6} value={draft.prompts}
            placeholder={"Do you encrypt data at rest?\nIs MFA required for administrators?"}
            onChange={event => setDraft({ ...draft, prompts: event.target.value })}/>
        </Field>
      </div>
    </Modal>

    <Modal open={!!confirmDelete} onClose={() => setConfirmDelete(null)} title="Delete this questionnaire"
      description="A questionnaire that was sent to a customer is kept as a record and cannot be deleted."
      footer={<>
        <Button onClick={() => setConfirmDelete(null)}>Cancel</Button>
        <Button variant="danger" loading={remove.isPending}
          onClick={() => confirmDelete && remove.mutate(confirmDelete.id)}>Delete</Button>
      </>}>
      <p className="tr-confirm">{confirmDelete?.title}</p>
    </Modal>
  </Page>;
}

function QuestionRow({
  item, index, expanded, onExpand, responseDraft, onResponseChange, onSave, onApprove, onPromote,
  matches, matchesLoading, onUseMatch, saving, approving, promoting,
}: {
  item: QuestionnaireItem;
  index: number;
  expanded: boolean;
  onExpand: () => void;
  responseDraft: string;
  onResponseChange: (value: string) => void;
  onSave: () => void;
  onApprove: () => void;
  onPromote: () => void;
  matches: LibraryAnswer[];
  matchesLoading: boolean;
  onUseMatch: (text: string, answerId: string) => void;
  saving: boolean;
  approving: boolean;
  promoting: boolean;
}) {
  return <div className={clsx("question-card", `is-${item.status}`, expanded && "is-selected")}>
    <span className="question-index" aria-hidden="true">
      {item.status === "approved" ? <Check size={13}/> : index}
    </span>
    <div className="question-card__body">
      <button className="question-prompt" onClick={onExpand} aria-expanded={expanded}>
        <h3>{item.prompt}</h3>
        <ChevronDown size={16} className="question-prompt__chevron" aria-hidden="true"/>
      </button>
      <div className="question-meta">
        <Badge tone={ITEM_TONE[item.status]}>{ITEM_STATUS_LABELS[item.status]}</Badge>
        {item.from_library && <Badge tone="blue"><Library size={12}/> From library</Badge>}
        {item.library?.diverged && <Badge tone="amber">Edited since</Badge>}
        {item.approved_by_name && <small>Approved by {item.approved_by_name}</small>}
        {!item.approved_by_name && item.drafted_by_name && <small>Written by {item.drafted_by_name}</small>}
      </div>

      {!expanded && item.response && <p className="question-answer">{item.response}</p>}

      {expanded && <div className="question-card__editor">
        <textarea rows={5} value={responseDraft} disabled={!item.can.answer.allowed}
          aria-label={`Answer to: ${item.prompt}`}
          onChange={event => onResponseChange(event.target.value)}
          placeholder="Write the answer, or reuse approved wording from the library below."/>
        {!item.can.answer.allowed && <p className="quiet-line">{item.can.answer.reason}</p>}
        <div className="answer-actions">
          <Button size="sm" variant="primary"
            disabled={!item.can.answer.allowed || !responseDraft.trim() || responseDraft === item.response}
            loading={saving}
            onClick={onSave}>Save answer</Button>
          <Button size="sm" disabled={!item.can.approve.allowed} loading={approving} onClick={onApprove}>
            <BadgeCheck size={14}/> Approve
          </Button>
          <Button size="sm" disabled={!item.can.promote.allowed} loading={promoting} onClick={onPromote}>
            <Library size={14}/> Add to library
          </Button>
        </div>
        <ul className="action-reasons">
          {!item.can.approve.allowed && <li>Approve: {item.can.approve.reason}</li>}
          {!item.can.promote.allowed && item.can.answer.allowed && <li>Add to library: {item.can.promote.reason}</li>}
        </ul>

        <aside className="suggested-answer">
          <header>
            <span className="tr-panel__icon"><Library size={15}/></span>
            <h3>Library matches</h3>
          </header>
          <p className="quiet-line">
            Ranked by how many words this question shares with an approved library question. Term overlap, not a
            language model, so read before reusing.
          </p>
          {matchesLoading && <SkeletonText lines={2}/>}
          {!matchesLoading && matches.length === 0 && <p className="quiet-line">
            No approved library answer overlaps this question. Write it here, then add it to the library.
          </p>}
          {matches.map(match => <div className="library-match" key={match.id}>
            <div className="library-match__head">
              <strong>{match.question}</strong>
              <Badge tone="blue">{match.match_score ?? 0}% overlap</Badge>
            </div>
            <p>{match.answer}</p>
            <div className="library-match__foot">
              <small>Matched on {(match.matched_terms ?? []).join(", ") || "no terms"}</small>
              <Button size="sm" disabled={!item.can.answer.allowed || saving}
                onClick={() => onUseMatch(match.answer, match.id)}>
                <Link2 size={14}/> Use this
              </Button>
            </div>
          </div>)}
        </aside>
      </div>}
    </div>
  </div>;
}
