import { actorCan } from "../lib/permissions";
import { cloneElement, useId, useMemo, useState } from "react";
import type { ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Archive, BadgeCheck, CircleAlert, FileCheck2, Files, Library, Link2, Plus, RotateCcw, ShieldCheck,
  Trash2, TriangleAlert, Unlink,
} from "lucide-react";
import {
  ANSWER_STATE_LABELS, AppApiError, answerAction, appQueryKeys, complianceQueryKeysV2, createAnswer,
  deleteAnswer, fetchAnswers, fetchDocuments, fetchPolicies, fetchSession, linkAnswerSource,
  trustQueryKeys, unlinkAnswerSource, updateAnswer,
} from "../lib/appApi";
import { useAllControls } from "../lib/frameworks";
import type { AnswerSource, LibraryAnswer } from "../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter,
  Page, PageHeader, Pagination, SearchField, SegmentedControl, SkeletonText, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";
import { ControlOptions } from "../components/ControlOptions";

const STATE_TONE = {
  approved: "green", review_due: "amber", unbacked: "red", draft: "neutral", archived: "neutral",
} as const;
const SOURCE_ICON = {
  policy: <FileCheck2 size={14}/>,
  document: <Files size={14}/>,
  control: <ShieldCheck size={14}/>,
} as const;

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
  if (!value) return "Not set";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function AnswerLibraryPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [states, setStates] = useState<string[]>([]);
  const [scope, setScope] = useState<"current" | "all">("current");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [wording, setWording] = useState("");
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState({ question: "", answer: "", category: "General" });
  const [sourceKind, setSourceKind] = useState<AnswerSource["kind"]>("policy");
  const [sourceRef, setSourceRef] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<LibraryAnswer | null>(null);

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const answers = useQuery({
    queryKey: [...trustQueryKeys.answers, scope],
    queryFn: () => fetchAnswers(scope === "all"),
  });
  const policies = useQuery({ queryKey: appQueryKeys.policies, queryFn: () => fetchPolicies() });
  const documents = useQuery({ queryKey: complianceQueryKeysV2.documents, queryFn: () => fetchDocuments() });
  // Controls of every framework, grouped by framework in the picker.
  const { groups: controlGroups } = useAllControls();

  const rows = answers.data?.answers ?? [];
  const selected = rows.find(answer => answer.id === selectedId) ?? null;

  const refresh = () => void queryClient.invalidateQueries({ queryKey: trustQueryKeys.answers });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createAnswer(draft),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ question: "", answer: "", category: "General" });
      setSelectedId(result.answer.id);
      setWording(result.answer.answer);
      toast.push({
        title: "Added to the library",
        body: "Link a policy, document, or control before it can be approved.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const patch = useMutation({
    mutationFn: (input: { id: string; patch: Record<string, unknown> }) => updateAnswer(input.id, input.patch),
    onSuccess: result => {
      refresh();
      const answer = result.answer;
      toast.push({
        title: "Answer saved",
        tone: "success",
        // Rewording withdraws approval, so say so rather than leaving it to be noticed.
        ...(answer.status === "draft" && answer.can.approve.allowed === false && answer.source_count > 0
          ? { body: "The wording changed, so the approval was withdrawn." }
          : {}),
      });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: string; action: "approve" | "archive" | "restore" }) =>
      answerAction(input.id, input.action),
    onSuccess: (result, input) => {
      refresh();
      const messages: Record<string, string> = {
        approve: `Approved by ${result.answer.approved_by_name ?? "an approver"}`,
        archive: "Archived",
        restore: "Restored as a draft",
      };
      toast.push({ title: messages[input.action] ?? "Updated", tone: "success" });
    },
    onError: failed,
  });

  const link = useMutation({
    mutationFn: (input: { id: string; kind: AnswerSource["kind"]; refId: string }) =>
      linkAnswerSource(input.id, input.kind, input.refId),
    onSuccess: result => {
      refresh();
      setSourceRef("");
      toast.push({
        title: "Source linked",
        body: `${result.answer.source_count} record(s) back this answer.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const unlink = useMutation({
    mutationFn: (input: { id: string; kind: AnswerSource["kind"]; refId: string }) =>
      unlinkAnswerSource(input.id, input.kind, input.refId),
    onSuccess: result => {
      refresh();
      toast.push({
        title: "Source removed",
        tone: result.answer.source_count === 0 ? "info" : "success",
        ...(result.answer.source_count === 0
          ? { body: "That was the last source, so the answer went back to draft." }
          : {}),
      });
    },
    onError: failed,
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteAnswer(id),
    onSuccess: () => {
      refresh();
      setConfirmDelete(null);
      setSelectedId(null);
      toast.push({ title: "Answer deleted", tone: "success" });
    },
    onError: failed,
  });

  const categoryOptions = useMemo(
    () => Array.from(new Set(rows.map(answer => answer.category))).sort(), [rows],
  );

  const visible = useMemo(() => rows.filter(answer => {
    if (categories.length > 0 && !categories.includes(answer.category)) return false;
    if (states.length > 0 && !states.includes(ANSWER_STATE_LABELS[answer.library_state])) return false;
    return `${answer.question} ${answer.answer} ${answer.category}`.toLowerCase().includes(query.toLowerCase());
  }), [answers, categories, query, rows, states]);

  const paged = usePaged(visible, 12, `${query}|${scope}|${categories.join()}|${states.join()}`);

  const approved = rows.filter(answer => answer.status === "approved");
  const needsReview = rows.filter(answer => answer.needs_review);
  // Nothing live behind it, whether it was never linked or the record was deleted.
  const unproven = rows.filter(answer => answer.live_source_count === 0 && answer.status !== "archived");
  const reused = rows.reduce((total, answer) => total + answer.used_count, 0);

  const openDrawer = (answer: LibraryAnswer) => {
    setSelectedId(answer.id);
    setWording(answer.answer);
    setSourceRef("");
  };

  // Policies and documents are flat lists; controls are grouped by framework.
  const sourceOptions = sourceKind === "policy"
    ? (policies.data?.policies ?? []).map(item => ({ id: item.id, label: item.title }))
    : sourceKind === "document"
      ? (documents.data?.documents ?? []).map(item => ({ id: item.id, label: item.title }))
      : [];

  const columns: Array<DataColumn<LibraryAnswer>> = [
    {
      id: "question",
      header: "Question",
      width: "38%",
      sortValue: answer => answer.question,
      cell: answer => <span className="tr-entity tr-entity--icon">
        <span className="tr-entity__glyph" aria-hidden="true"><Library size={15}/></span>
        <span><strong>{answer.question}</strong><small>{answer.category}</small></span>
      </span>,
    },
    {
      id: "state",
      header: "State",
      nowrap: true,
      sortValue: answer => answer.library_state,
      cell: answer => <Badge tone={STATE_TONE[answer.library_state]}>
        {ANSWER_STATE_LABELS[answer.library_state]}
      </Badge>,
    },
    {
      id: "sources",
      header: "Backed by",
      nowrap: true,
      sortValue: answer => answer.source_count,
      cell: answer => answer.source_count === 0
        ? <Badge tone="red">Nothing</Badge>
        : <span className="answer-sources">
          {answer.sources.slice(0, 3).map(source => <span key={`${source.kind}-${source.ref_id}`}
            className={source.missing ? "answer-source is-missing" : "answer-source"}
            title={source.missing ? "The record no longer exists" : `${source.kind}: ${source.title ?? source.ref_id}`}>
            {SOURCE_ICON[source.kind]}
          </span>)}
          {answer.source_count > 3 && <small>+{answer.source_count - 3}</small>}
        </span>,
    },
    {
      id: "owner",
      header: "Owner",
      nowrap: true,
      hideBelow: "sm",
      sortValue: answer => answer.owner_name ?? "",
      cell: answer => answer.owner_name
        ? <span className="policy-owner"><Avatar name={answer.owner_name}/> {answer.owner_name}</span>
        : <Badge tone="red">Unassigned</Badge>,
    },
    {
      id: "used",
      header: "Reused",
      nowrap: true,
      hideBelow: "md",
      sortValue: answer => answer.used_count,
      cell: answer => answer.used_count === 0
        ? <span className="quiet-inline">Never</span>
        : <Badge tone="blue">{answer.used_count}</Badge>,
    },
    {
      id: "review",
      header: "Review",
      nowrap: true,
      hideBelow: "md",
      sortValue: answer => answer.days_until_review ?? 9999,
      cell: answer => answer.status !== "approved"
        ? <span className="quiet-inline">Not approved</span>
        : answer.needs_review
          ? <Badge tone="amber"><TriangleAlert size={12}/> Overdue</Badge>
          : <span className="quiet-inline">{shortDate(answer.next_review_at)}</span>,
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: answer => <Menu label={`Actions for ${answer.question}`} actions={[
        { id: "open", label: "Open answer", onSelect: () => openDrawer(answer) },
        {
          id: "approve",
          label: answer.can.approve.allowed ? "Approve wording" : `Approve: ${answer.can.approve.reason}`,
          icon: <BadgeCheck size={15}/>,
          disabled: !answer.can.approve.allowed,
          onSelect: () => act.mutate({ id: answer.id, action: "approve" }),
        },
        {
          id: "archive",
          label: answer.can.archive.allowed ? "Archive" : `Archive: ${answer.can.archive.reason}`,
          icon: <Archive size={15}/>,
          disabled: !answer.can.archive.allowed,
          onSelect: () => act.mutate({ id: answer.id, action: "archive" }),
        },
        {
          id: "restore",
          label: answer.can.restore.allowed ? "Restore as draft" : `Restore: ${answer.can.restore.reason}`,
          icon: <RotateCcw size={15}/>,
          disabled: !answer.can.restore.allowed,
          onSelect: () => act.mutate({ id: answer.id, action: "restore" }),
        },
        {
          id: "delete",
          label: answer.can.delete.allowed ? "Delete" : `Delete: ${answer.can.delete.reason}`,
          icon: <Trash2 size={15}/>,
          tone: "danger",
          disabled: !answer.can.delete.allowed,
          onSelect: () => setConfirmDelete(answer),
        },
      ]}/>,
    },
  ];

  const pendingAct = act.isPending ? act.variables : null;

  return <Page className="answers-page tr-page">
    <PageHeader
      eyebrow="Customer trust"
      title="Answer library"
      description="Vetted wording for customer questions. An answer cannot be approved without a record that backs it, and changing the wording withdraws the approval."
      actions={<Button variant="primary" disabled={!actorCan(session.data, "answers:write")} onClick={() => setCreating(true)}>
        <Plus size={16}/> Add answer
      </Button>}
    />

    {answers.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load the library</strong><small>
        {answers.error instanceof AppApiError ? answers.error.message : "The API did not respond."}
      </small></span>
      <Button size="sm" loading={answers.isFetching} onClick={() => answers.refetch()}>Retry</Button>
    </Card>}

    <section className="kpi-row tr-kpis">
      <KpiTile feature label="Approved wording" value={approved.length} hint={`of ${rows.length} in the library`}
        icon={<BadgeCheck size={15}/>}/>
      <KpiTile label="Backed by nothing" value={unproven.length} hint="no record behind the wording"
        icon={<Unlink size={15}/>} tone={unproven.length ? "red" : "green"}/>
      <KpiTile label="Review overdue" value={needsReview.length} hint="derived from the review date"
        icon={<TriangleAlert size={15}/>} tone={needsReview.length ? "amber" : "green"}/>
      <KpiTile label="Reuses in questionnaires" value={reused} hint="answers pulled from the library"
        icon={<Library size={15}/>} tone="purple"/>
    </section>

    <Card className="table-card tr-table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search questions and answers"/>
        <MultiSelectFilter label="Category" options={categoryOptions} selected={categories} onChange={setCategories}/>
        <MultiSelectFilter label="State" options={["Approved", "Review due", "Backing gone", "Draft", "Archived"]}
          selected={states} onChange={setStates}/>
        <span className="toolbar-spacer"/>
        <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[
          { id: "current", label: "Current" },
          { id: "all", label: "With archived" },
        ]}/>
      </div>
      {answers.isLoading
        ? <div className="policy-loading"><SkeletonText lines={8}/></div>
        : visible.length === 0
          ? <EmptyState icon={<Library size={22}/>} title="No answers match"
            copy="Change the filters, or add the wording for a question a customer keeps asking."/>
          : <>
            <DataTable caption="Answer library" rows={paged.pageItems} columns={columns}
              onRowClick={openDrawer} rowKey={answer => answer.id}/>
            <Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to}
              total={visible.length} onPageChange={paged.setPage} unit="answers"/>
          </>}
    </Card>

    <Drawer open={!!selected} onClose={() => setSelectedId(null)}
      title={selected?.question ?? "Answer"} width={720}>
      {selected && <div className="answer-detail tr-detail">
        <div className="drawer-meta">
          <Badge tone={STATE_TONE[selected.library_state]}>{ANSWER_STATE_LABELS[selected.library_state]}</Badge>
          <Badge>{selected.category}</Badge>
          {selected.origin === "sample" && <Badge tone="purple">Sample</Badge>}
          <span>Reused {selected.used_count} time(s)</span>
        </div>

        {selected.approved_by_name && <p className={selected.needs_review ? "tr-approval is-due" : "tr-approval"}>
          {selected.needs_review ? <TriangleAlert size={15} aria-hidden="true"/> : <BadgeCheck size={15} aria-hidden="true"/>}
          <span>Approved by {selected.approved_by_name} on {shortDate(selected.approved_at)}. Next review {shortDate(selected.next_review_at)}.</span>
        </p>}

        <section className="tr-section">
          <header><h3>Wording</h3><p>{wording.trim() ? `${wording.trim().split(/\s+/).length} words` : "Empty"}</p></header>
          <label className="control-field">Answer given to customers
            <textarea rows={7} value={wording} disabled={!selected.can.edit.allowed}
              onChange={event => setWording(event.target.value)}/>
          </label>
          {!selected.can.edit.allowed && <p className="quiet-line">{selected.can.edit.reason}</p>}
          {selected.status === "approved" && wording !== selected.answer && <p className="inline-warning">
            <TriangleAlert size={14}/> Saving this changes approved wording, which returns the answer to draft.
          </p>}
          <div className="drawer-actions">
            <Button variant="primary" disabled={!selected.can.edit.allowed || wording === selected.answer}
              loading={patch.isPending}
              onClick={() => patch.mutate({ id: selected.id, patch: { answer: wording } })}>Save wording</Button>
            <Button disabled={!selected.can.approve.allowed}
              loading={pendingAct?.id === selected.id && pendingAct.action === "approve"}
              onClick={() => act.mutate({ id: selected.id, action: "approve" })}>
              <BadgeCheck size={15}/> Approve
            </Button>
            {!selected.can.approve.allowed && <small className="quiet-inline tr-reason">{selected.can.approve.reason}</small>}
          </div>
        </section>

        <section className="tr-section">
          <header><h3>What backs this answer</h3><p>{selected.sources.length === 0 ? "No sources" : `${selected.sources.length} source(s)`}</p></header>
          {selected.sources.length === 0
            ? <EmptyState icon={<Unlink size={20}/>} title="Nothing backs this answer yet"
              copy="Link the policy, document, or control that makes this true. Approval needs at least one."/>
            : <div className="tr-rows">{selected.sources.map(source => <div className="simple-row" key={`${source.kind}-${source.ref_id}`}>
              <span className={source.missing ? "answer-source is-missing" : "answer-source"} aria-hidden="true">{SOURCE_ICON[source.kind]}</span>
              <span>
                <strong>{source.title ?? source.ref_id}</strong>
                <small>{source.missing ? "The record no longer exists" : `${source.kind} · ${source.detail ?? ""}`}</small>
              </span>
              {source.missing && <Badge tone="red">Broken</Badge>}
              <Button size="sm" variant="ghost" disabled={!selected.can.link_source.allowed}
                loading={unlink.isPending && unlink.variables?.refId === source.ref_id && unlink.variables.kind === source.kind}
                onClick={() => unlink.mutate({ id: selected.id, kind: source.kind, refId: source.ref_id })}>
                Remove
              </Button>
            </div>)}</div>}

          <div className="source-picker">
            <SegmentedControl label="Source type" value={sourceKind}
              onChange={value => { setSourceKind(value); setSourceRef(""); }} options={[
                { id: "policy", label: "Policy" },
                { id: "document", label: "Document" },
                { id: "control", label: "Control" },
              ]}/>
            <label className="control-field">Record
              <select value={sourceRef} disabled={!selected.can.link_source.allowed}
                onChange={event => setSourceRef(event.target.value)}>
                <option value="">Choose a record</option>
                {sourceKind === "control"
                  ? <ControlOptions groups={controlGroups}/>
                  : sourceOptions.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}
              </select>
            </label>
            <Button disabled={!selected.can.link_source.allowed || !sourceRef} loading={link.isPending}
              onClick={() => link.mutate({ id: selected.id, kind: sourceKind, refId: sourceRef })}>
              <Link2 size={15}/> Link source
            </Button>
          </div>
        </section>
      </div>}
    </Drawer>

    <Modal open={creating} onClose={() => setCreating(false)} title="Add a library answer"
      description="Wording starts as a draft. It needs a source and a separate approver before it can be reused."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.question.trim()} loading={create.isPending}
          onClick={() => create.mutate()}>Add answer</Button>
      </>}>
      <div className="form-grid tr-form">
        <Field label="Question a customer asks" hint="Required.">
          <input value={draft.question} placeholder="Do you encrypt data at rest?"
            onChange={event => setDraft({ ...draft, question: event.target.value })}/>
        </Field>
        <Field label="Category" hint="Groups related answers.">
          <input value={draft.category} placeholder="Data protection"
            onChange={event => setDraft({ ...draft, category: event.target.value })}/>
        </Field>
        <Field span label="Answer" hint="Link a source after saving so it can be approved.">
          <textarea rows={5} value={draft.answer} placeholder="State what is true and what proves it."
            onChange={event => setDraft({ ...draft, answer: event.target.value })}/>
        </Field>
      </div>
    </Modal>

    <Modal open={!!confirmDelete} onClose={() => setConfirmDelete(null)} title="Delete this answer"
      description="Only a draft that was never approved and never reused can be deleted. Anything else is archived so the history survives."
      footer={<>
        <Button onClick={() => setConfirmDelete(null)}>Cancel</Button>
        <Button variant="danger" loading={remove.isPending}
          onClick={() => confirmDelete && remove.mutate(confirmDelete.id)}>Delete answer</Button>
      </>}>
      <p className="tr-confirm">{confirmDelete?.question}</p>
    </Modal>
  </Page>;
}
