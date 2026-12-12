import { actorCan } from "../lib/permissions";
import { useId, useMemo, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Archive, CalendarClock, CircleAlert, CircleCheck, FileText, FileUp, Link2, Paperclip, Plus, RefreshCw,
  Trash2, TriangleAlert, Upload,
} from "lucide-react";
import {
  activateDocument, AppApiError, archiveDocument, complianceQueryKeysV2, createDocument, restoreDocument,
  deleteDocument, deleteDocumentFile, documentFileUrl, fetchDocuments, fetchSession,
  renewDocument, updateDocument, uploadDocumentFile,
} from "../lib/appApi";
import type { DocumentFile, EvidenceDocument } from "../lib/appApi";
import { ACCEPTED_FILES, ACCEPTED_FILES_COPY, checkUpload, FILE_TYPE_LABEL, fileSize, readAsBase64 } from "../lib/fileUpload";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter,
  Page, PageHeader, Pagination, SearchField, SegmentedControl, Skeleton, SkeletonText, Status, Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const STATUS_TONE = { current: "green", expired: "red", draft: "neutral", archived: "neutral" } as const;
const STATUS_LABEL = { current: "Current", expired: "Expired", draft: "Draft", archived: "Archived" } as const;

function shortDate(value: string | null) {
  if (!value) return "Not set";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function DocumentsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [statuses, setStatuses] = useState<string[]>([]);
  const [scope, setScope] = useState<"active" | "archived">("active");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState({ title: "", category: "Evidence", content: "", source_name: "" });
  const [contentDraft, setContentDraft] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<EvidenceDocument | null>(null);
  const [confirmRemoveFile, setConfirmRemoveFile] = useState<{ documentId: string; file: DocumentFile } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const filesHeadingId = useId();
  const filesHintId = useId();

  const session = useQuery({ queryKey: ["app", "session"], queryFn: fetchSession });
  const documents = useQuery({
    queryKey: [...complianceQueryKeysV2.documents, scope],
    queryFn: () => fetchDocuments(scope === "archived"),
  });

  const rows = documents.data?.documents ?? [];
  const selected = rows.find(document => document.id === selectedId) ?? null;

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.documents });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.controls });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.frameworks });
  };
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createDocument(draft),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ title: "", category: "Evidence", content: "", source_name: "" });
      setSelectedId(result.document.id);
      toast.push({ title: `${result.document.title} created`, body: "Saved as a draft. Make it current to start its expiry clock.", tone: "success" });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: string; action: "activate" | "renew" | "archive" | "restore" }) =>
      input.action === "activate" ? activateDocument(input.id)
        : input.action === "renew" ? renewDocument(input.id)
          : input.action === "restore" ? restoreDocument(input.id)
            : archiveDocument(input.id),
    onSuccess: (result, input) => {
      refresh();
      const document_ = result.document;
      const messages = {
        activate: { title: `${document_.title} is current`, body: `Expires ${shortDate(document_.expires_at)}.` },
        renew: { title: `${document_.title} renewed`, body: `New expiry ${shortDate(document_.expires_at)}.` },
        archive: { title: `${document_.title} archived`, body: "It stays linked for the audit trail." },
        restore: { title: `${document_.title} restored as a draft`, body: "Make it current again before it counts as evidence." },
      };
      toast.push({ ...messages[input.action], tone: "success" });
    },
    onError: failed,
  });

  const saveContent = useMutation({
    mutationFn: () => updateDocument(selected!.id, { content: contentDraft }),
    onSuccess: () => { refresh(); toast.push({ title: "Content saved", tone: "success" }); },
    onError: failed,
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteDocument(id),
    onSuccess: result => {
      refresh();
      setConfirmDelete(null);
      if (selectedId === result.deleted) setSelectedId(null);
      toast.push({ title: "Draft deleted", body: `${result.deleted} was removed permanently.`, tone: "info" });
    },
    onError: error => { setConfirmDelete(null); failed(error); },
  });

  const attachFile = useMutation({
    mutationFn: (input: { id: string; filename: string; content_type: string; data_base64: string }) =>
      uploadDocumentFile(input.id, { filename: input.filename, content_type: input.content_type, data_base64: input.data_base64 }),
    onSuccess: result => {
      refresh();
      toast.push({ title: `${result.file.filename} attached`, body: `${fileSize(result.file.size_bytes)}, stored with its checksum.`, tone: "success" });
    },
    onError: (error: unknown) => toast.push({
      title: "File not attached",
      body: error instanceof AppApiError ? error.message : "The API did not respond.",
      tone: "error",
    }),
  });

  const removeFile = useMutation({
    mutationFn: (input: { documentId: string; file: DocumentFile }) => deleteDocumentFile(input.documentId, input.file.id),
    onSuccess: (_result, input) => {
      refresh();
      setConfirmRemoveFile(null);
      toast.push({ title: `${input.file.filename} removed`, body: "The audit trail still records that it was attached.", tone: "info" });
    },
    onError: error => { setConfirmRemoveFile(null); failed(error); },
  });

  const onChooseFile = async (event: ChangeEvent<HTMLInputElement>, documentId: string) => {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = ""; // so choosing the same file again still attaches it
    if (!file) return;
    const checked = checkUpload(file, "Choose the file that holds the evidence.");
    if (!checked.ok) {
      toast.push({ title: checked.title, body: checked.body, tone: "error" });
      return;
    }
    const contentType = checked.contentType;
    let data: string;
    try {
      data = await readAsBase64(file);
    } catch {
      toast.push({ title: "File not read", body: "The browser could not read that file.", tone: "error" });
      return;
    }
    attachFile.mutate({ id: documentId, filename: file.name, content_type: contentType, data_base64: data });
  };

  const mayWriteDocuments = actorCan(session.data, "documents:write");

  const categoryOptions = useMemo(() => Array.from(new Set(rows.map(document => document.category))).sort(), [rows]);

  const visible = useMemo(() => rows.filter(document => {
    if (categories.length > 0 && !categories.includes(document.category)) return false;
    if (statuses.length > 0 && !statuses.includes(STATUS_LABEL[document.effective_status])) return false;
    return `${document.title} ${document.description} ${document.source_name}`.toLowerCase().includes(query.toLowerCase());
  }), [categories, query, rows, statuses]);

  const paged = usePaged(visible, 12, `${query}|${scope}|${categories.join()}|${statuses.join()}`);

  const expiring = rows.filter(document => document.is_expiring).length;
  const expired = rows.filter(document => document.effective_status === "expired").length;
  const unlinked = rows.filter(document => document.control_count === 0 && document.status !== "archived").length;

  const columns: Array<DataColumn<EvidenceDocument>> = [
    {
      id: "title",
      header: "Document",
      width: "34%",
      sortValue: document => document.title,
      cell: document => <>
        <strong>{document.title}</strong>
        <small>{document.origin === "sample" && <Badge tone="amber">Sample</Badge>} {document.file_count > 0
          ? `${document.file_count} ${document.file_count === 1 ? "file" : "files"} attached`
          : document.has_file ? document.source_name : "No file recorded"}</small>
      </>,
    },
    { id: "category", header: "Category", nowrap: true, sortValue: document => document.category, cell: document => <Badge>{document.category}</Badge> },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: document => document.effective_status,
      cell: document => <Badge tone={STATUS_TONE[document.effective_status]}>{STATUS_LABEL[document.effective_status]}</Badge>,
    },
    {
      id: "expiry",
      header: "Expiry",
      nowrap: true,
      sortValue: document => document.days_until_expiry ?? 99999,
      cell: document => document.days_until_expiry === null
        ? <span className="quiet-inline">No clock</span>
        : document.days_until_expiry < 0
          ? <span className="expiry-cell expiry-late">{Math.abs(document.days_until_expiry)}d overdue</span>
          : <span className={`expiry-cell${document.is_expiring ? " expiry-soon" : ""}`}>{document.days_until_expiry}d left</span>,
    },
    {
      id: "links",
      header: "Linked to",
      nowrap: true,
      sortValue: document => document.control_count + document.request_count,
      cell: document => document.control_count + document.request_count === 0
        ? <span className="quiet-inline">Nothing</span>
        : <span className="evidence-chips">
            {document.control_count > 0 && <Badge tone="blue"><Link2 size={12}/> {document.control_count} control</Badge>}
            {document.request_count > 0 && <Badge tone="purple">{document.request_count} request</Badge>}
          </span>,
      hideBelow: "md",
    },
    { id: "owner", header: "Owner", nowrap: true, sortValue: document => document.owner_name ?? "", cell: document => document.owner_name
        ? <span className="policy-owner"><Avatar name={document.owner_name}/> {document.owner_name}</span> : <Badge tone="red">Unassigned</Badge>, hideBelow: "sm" },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: document => <Menu label={`Actions for ${document.title}`} actions={[
        { id: "open", label: "Open", icon: <FileText size={15}/>, onSelect: () => { setSelectedId(document.id); setContentDraft(document.content); } },
        { id: "activate", label: document.can.activate.allowed ? "Make current" : `Make current: ${document.can.activate.reason}`,
          icon: <CircleCheck size={15}/>, disabled: !document.can.activate.allowed,
          onSelect: () => act.mutate({ id: document.id, action: "activate" }) },
        { id: "renew", label: document.can.renew.allowed ? "Renew evidence" : `Renew: ${document.can.renew.reason}`,
          icon: <RefreshCw size={15}/>, disabled: !document.can.renew.allowed,
          onSelect: () => act.mutate({ id: document.id, action: "renew" }) },
        { id: "archive", label: document.can.archive.allowed ? "Archive" : `Archive: ${document.can.archive.reason}`,
          icon: <Archive size={15}/>, disabled: !document.can.archive.allowed,
          onSelect: () => act.mutate({ id: document.id, action: "archive" }) },
        { id: "restore", label: document.can.restore.allowed ? "Restore as draft" : `Restore: ${document.can.restore.reason}`,
          icon: <Archive size={15}/>, disabled: !document.can.restore.allowed,
          onSelect: () => act.mutate({ id: document.id, action: "restore" }) },
        { id: "delete", label: document.can.delete.allowed ? "Delete" : `Delete: ${document.can.delete.reason}`,
          icon: <Trash2 size={15}/>, tone: "danger", disabled: !document.can.delete.allowed,
          onSelect: () => setConfirmDelete(document) },
      ]}/>,
    },
  ];

  return <Page className="documents-page compliance-surface">
    <PageHeader
      eyebrow="Compliance"
      title="Documents"
      description="Evidence with an owner, an effective date, and an expiry that is derived rather than asserted."
      actions={<Button variant="primary" onClick={() => setCreating(true)} disabled={!actorCan(session.data, "documents:write")}>
        <Plus size={16}/> Add document
      </Button>}
    />

    {documents.isError && <Card className="policy-error compliance-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load documents</strong><small>{documents.error instanceof AppApiError ? documents.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => documents.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid compliance-kpis">
      <KpiTile feature label="Documents" value={documents.isPending ? <Skeleton width={54} height={30}/> : documents.isError ? "–" : rows.length} icon={<FileText size={15}/>} hint={`${rows.filter(item => item.effective_status === "current").length} current`} tone={documents.isError ? "neutral" : "purple"}/>
      <KpiTile label="Expiring soon" value={documents.isPending ? <Skeleton width={54} height={30}/> : documents.isError ? "–" : expiring} icon={<CalendarClock size={15}/>} hint="Within 30 days" tone={documents.isError ? "neutral" : expiring ? "amber" : "green"}/>
      <KpiTile label="Expired" value={documents.isPending ? <Skeleton width={54} height={30}/> : documents.isError ? "–" : expired} icon={<TriangleAlert size={15}/>} hint="Past the review date" tone={documents.isError ? "neutral" : expired ? "red" : "green"}/>
      <KpiTile label="Not linked" value={documents.isPending ? <Skeleton width={54} height={30}/> : documents.isError ? "–" : unlinked} icon={<Link2 size={15}/>} hint="Proving no control" tone={documents.isError ? "neutral" : unlinked ? "amber" : "green"}/>
    </div>

    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search documents"/>
        <MultiSelectFilter label="Category" options={categoryOptions} selected={categories} onChange={setCategories}/>
        <MultiSelectFilter label="Status" options={Object.values(STATUS_LABEL)} selected={statuses} onChange={setStatuses}/>
        <span className="toolbar-spacer"/>
        {!documents.isPending && <span className="toolbar-count">{visible.length} of {rows.length} documents</span>}
        <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[
          { id: "active", label: "Active" }, { id: "archived", label: "Include archived" },
        ]}/>
      </div>
      {documents.isPending
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : <DataTable
            caption="Evidence documents"
            columns={columns}
            rows={paged.pageItems}
            rowKey={document => document.id}
            onRowClick={document => { setSelectedId(document.id); setContentDraft(document.content); }}
            defaultSort={{ columnId: "expiry", direction: "asc" }}
            empty={<EmptyState icon={<FileUp size={26}/>} title="No documents match" copy="Clear the filters, or add the first piece of evidence."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="documents" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.title ?? "Document"} width={680}>
      {selected && <div className="document-detail compliance-drawer">
        <div className="drawer-meta">
          <Badge tone={STATUS_TONE[selected.effective_status]}>{STATUS_LABEL[selected.effective_status]}</Badge>
          <Badge>{selected.category}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>
        <p className="document-detail__lede">{selected.description || "No description."}</p>

        <dl className="detail-list">
          <div><dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}</dd></div>
          <div><dt>Effective</dt><dd>{shortDate(selected.effective_at)}</dd></div>
          <div><dt>Expires</dt><dd>{shortDate(selected.expires_at)}</dd></div>
          <div><dt>Review cadence</dt><dd>Every {selected.review_cadence_months} months</dd></div>
          <div><dt>Source file name</dt><dd>{selected.has_file ? selected.source_name : "None recorded"}</dd></div>
          <div><dt>Linked controls</dt><dd>{selected.controls.length ? selected.controls.map(control => control.code).join(", ") : "None"}</dd></div>
        </dl>

        {!selected.has_file && selected.file_count === 0 && <Card className="control-note">
          <CircleAlert size={17}/>
          <span>
            <strong>No file is attached</strong>
            <small>Attach the evidence itself under Files, or record the source file name so an auditor knows where it lives.</small>
          </span>
        </Card>}

        <section className="compliance-drawer__section document-files" aria-labelledby={filesHeadingId}>
          <header>
            <span className="document-files__title">
              <h3 id={filesHeadingId}>Files</h3><span className="compliance-count">{selected.file_count}</span>
            </span>
            {mayWriteDocuments && <>
              <input ref={fileInput} type="file" accept={ACCEPTED_FILES} hidden tabIndex={-1}
                aria-label="File to attach to this document"
                onChange={event => void onChooseFile(event, selected.id)}/>
              <Tooltip label={selected.can.attach_file.allowed ? "Up to 10 MB" : selected.can.attach_file.reason}>
                <Button size="sm" disabled={!selected.can.attach_file.allowed} loading={attachFile.isPending}
                  aria-describedby={filesHintId} onClick={() => fileInput.current?.click()}>
                  <Upload size={15}/> Attach file
                </Button>
              </Tooltip>
            </>}
            <p id={filesHintId}>The evidence itself: a PDF, screenshot, or export. {ACCEPTED_FILES_COPY}, up to 10 MB each.</p>
          </header>
          {selected.files.length === 0
            ? <p className="quiet-empty">No file is attached yet.</p>
            : <ul className="compliance-rows document-files__list" aria-label="Attached files">
              {selected.files.map(file => <li className="simple-row" key={file.id}>
                <Paperclip size={16} aria-hidden="true"/>
                <span className="document-files__name">
                  <a href={documentFileUrl(selected.id, file.id)} download={file.filename} aria-label={`Download ${file.filename}`}>
                    {file.filename}
                  </a>
                  <small>
                    {FILE_TYPE_LABEL[file.content_type] ?? file.content_type}, {fileSize(file.size_bytes)}.
                    Added {shortDate(file.uploaded_at)}{file.uploaded_by_name ? ` by ${file.uploaded_by_name}` : ""}.
                  </small>
                </span>
                {selected.can.delete_file.allowed && <Button size="sm" variant="ghost"
                  aria-label={`Remove ${file.filename}`} onClick={() => setConfirmRemoveFile({ documentId: selected.id, file })}>
                  <Trash2 size={14}/> Remove
                </Button>}
              </li>)}
            </ul>}
          {mayWriteDocuments && selected.files.length > 0 && !selected.can.delete_file.allowed
            && <p className="quiet-line">{selected.can.delete_file.reason}, so its files stay attached.</p>}
        </section>

        <section className="compliance-drawer__section">
          <header><h3>Evidence content</h3><p>What an auditor reads when this document is cited.</p></header>
          <label className="control-field">Evidence content
            <textarea value={contentDraft} rows={8} onChange={event => setContentDraft(event.target.value)}
              placeholder="What this evidence shows, and how it was collected"/>
          </label>
        </section>

        <div className="sticky-drawer-actions document-actions">
          <Button size="sm" disabled={contentDraft === selected.content} loading={saveContent.isPending}
            onClick={() => saveContent.mutate()}>Save content</Button>
          <span className="toolbar-spacer"/>
          <Tooltip label={selected.can.archive.allowed ? "Keeps links and history" : selected.can.archive.reason}>
            <Button size="sm" disabled={!selected.can.archive.allowed || (act.isPending && act.variables?.action !== "archive")}
              loading={act.isPending && act.variables?.action === "archive"}
              onClick={() => act.mutate({ id: selected.id, action: "archive" })}>
              <Archive size={15}/> Archive
            </Button>
          </Tooltip>
          {selected.can.activate.allowed && <Button size="sm" variant="primary" disabled={act.isPending && act.variables?.action !== "activate"}
            loading={act.isPending && act.variables?.action === "activate"}
            onClick={() => act.mutate({ id: selected.id, action: "activate" })}>
            <CircleCheck size={15}/> Make current
          </Button>}
          {selected.can.renew.allowed && <Button size="sm" variant="primary" disabled={act.isPending && act.variables?.action !== "renew"}
            loading={act.isPending && act.variables?.action === "renew"}
            onClick={() => act.mutate({ id: selected.id, action: "renew" })}>
            <RefreshCw size={15}/> Renew
          </Button>}
        </div>
      </div>}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="Add document"
      description="Records a piece of evidence. It starts as a draft until you make it current."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.title.trim()} loading={create.isPending} onClick={() => create.mutate()}>
          Create draft
        </Button>
      </>}
    >
      <div className="form-grid compliance-form compliance-form--two">
        <label className="compliance-form__wide">Title<input value={draft.title} onChange={event => setDraft({ ...draft, title: event.target.value })} placeholder="e.g. Quarterly access review Q3 2026"/>
          <small>Required. Name the period it covers so renewals are obvious.</small>
        </label>
        <label>Category<input value={draft.category} onChange={event => setDraft({ ...draft, category: event.target.value })} placeholder="Access, Assessment, Procedure"/></label>
        <label>Source file name<input value={draft.source_name} onChange={event => setDraft({ ...draft, source_name: event.target.value })} placeholder="access-review-q3-2026.csv"/></label>
        <label className="compliance-form__wide">What this evidence shows<textarea value={draft.content} rows={4} onChange={event => setDraft({ ...draft, content: event.target.value })}/>
          <small>A draft needs content, a source file name, or a link before it can be made current.</small>
        </label>
      </div>
    </Modal>

    <Modal
      open={Boolean(confirmRemoveFile)}
      onClose={() => setConfirmRemoveFile(null)}
      title={`Remove ${confirmRemoveFile?.file.filename ?? "file"}?`}
      description="The file comes off this draft. The audit trail still records that it was attached."
      footer={<>
        <Button onClick={() => setConfirmRemoveFile(null)}>Cancel</Button>
        <Button variant="danger" loading={removeFile.isPending} onClick={() => confirmRemoveFile && removeFile.mutate(confirmRemoveFile)}>
          Remove file
        </Button>
      </>}
    >
      <Card className="delete-note">
        <TriangleAlert size={17}/>
        <span><strong>Only a draft's files can be removed</strong><small>Once a document is made current, its files are evidence and stay attached.</small></span>
      </Card>
    </Modal>

    <Modal
      open={Boolean(confirmDelete)}
      onClose={() => setConfirmDelete(null)}
      title={`Delete ${confirmDelete?.title ?? "document"}?`}
      description="This removes the draft permanently."
      footer={<>
        <Button onClick={() => setConfirmDelete(null)}>Cancel</Button>
        <Button variant="danger" loading={remove.isPending} onClick={() => confirmDelete && remove.mutate(confirmDelete.id)}>
          Delete permanently
        </Button>
      </>}
    >
      <Card className="delete-note">
        <TriangleAlert size={17}/>
        <span><strong>Only an unlinked draft can be deleted</strong><small>Anything referenced by a control or an audit request must be archived so the evidence trail survives.</small></span>
      </Card>
    </Modal>
  </Page>;
}
