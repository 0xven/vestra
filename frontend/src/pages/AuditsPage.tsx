import { actorCan } from "../lib/permissions";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BriefcaseBusiness, CalendarClock, CircleAlert, CircleCheck, Download, FileText, ListPlus, Paperclip, Plus, Send,
  ThumbsDown, ThumbsUp, TriangleAlert,
} from "lucide-react";
import {
  addAuditRequest, advanceAudit, appQueryKeys, assignAuditReviewer, fetchAuditSamples, AppApiError, attachRequestDocument,
  complianceQueryKeysV2, createAudit, decideRequest, fetchAudits, fetchControls, fetchDocuments, fetchFrameworks,
  fetchSession, submitRequest,
} from "../lib/appApi";
import type { Audit, InformationRequest } from "../lib/appApi";
import {
  auditRequestFileDownloadUrl, downloadAuditPackage, seedAuditPbcRequests,
} from "../lib/auditPackageApi";
import {
  Badge, Button, Card, Drawer, EmptyState, KpiTile, Modal, Page, PageHeader, Progress, SearchField,
  SegmentedControl, Skeleton, SkeletonText, Status, Stepper, Tooltip, trackSpotlight, useToast,
} from "../components/ui";

const STAGES = ["planned", "fieldwork", "remediation", "complete"] as const;
const STAGE_LABEL = { planned: "Planned", fieldwork: "Fieldwork", remediation: "Remediation", complete: "Complete" } as const;
const REQUEST_TONE = { open: "neutral", submitted: "blue", accepted: "green", rejected: "red", not_required: "neutral" } as const;
const REQUEST_LABEL = { open: "Open", submitted: "Submitted", accepted: "Accepted", rejected: "Rejected", not_required: "Not required" } as const;

function shortDate(value: string | null) {
  if (!value) return "Not set";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function AuditsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<"all" | "open" | "submitted" | "accepted" | "rejected" | "not_required">("all");
  const [sampleDay, setSampleDay] = useState("");
  const [reviewerEmail, setReviewerEmail] = useState("");
  const [sampleIds, setSampleIds] = useState<Record<number, number | undefined>>({});
  const [query, setQuery] = useState("");
  const [creating, setCreating] = useState(false);
  const [addingRequest, setAddingRequest] = useState(false);
  const [rejecting, setRejecting] = useState<InformationRequest | null>(null);
  const [notRequired, setNotRequired] = useState(false);
  const [rejectNote, setRejectNote] = useState("");
  const [draft, setDraft] = useState({ name: "", framework_id: "", auditor_org: "", period_start: "", period_end: "" });
  const [requestDraft, setRequestDraft] = useState({ title: "", description: "", control_id: "" });

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const audits = useQuery({ queryKey: complianceQueryKeysV2.audits, queryFn: fetchAudits });
  const frameworks = useQuery({ queryKey: complianceQueryKeysV2.frameworks, queryFn: fetchFrameworks, enabled: actorCan(session.data, "frameworks:read") });
  const documents = useQuery({ queryKey: complianceQueryKeysV2.documents, queryFn: () => fetchDocuments(), enabled: actorCan(session.data, "documents:read") });
  const sampled = useQuery({
    queryKey: [...complianceQueryKeysV2.audits, selectedId, sampleDay],
    queryFn: () => fetchAuditSamples(selectedId!, sampleDay),
    enabled: Boolean(selectedId && sampleDay),
  });
  const selected = audits.data?.audits.find(audit => audit.id === selectedId) ?? null;
  const controls = useQuery({
    queryKey: [...complianceQueryKeysV2.controls, selected?.framework_id ?? "none"],
    queryFn: () => fetchControls(selected?.framework_id),
    enabled: Boolean(selected) && actorCan(session.data, "controls:read"),
  });

  const refresh = () => void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.audits });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const assignReviewer = useMutation({
    mutationFn: (email: string) => assignAuditReviewer(selected!.id, email),
    onSuccess: () => { refresh(); setReviewerEmail(""); toast.push({ title: "Reviewer access updated", tone: "success" }); },
    onError: failed,
  });

  const create = useMutation({
    mutationFn: () => createAudit({
      ...draft,
      period_start: draft.period_start ? `${draft.period_start}T00:00:00Z` : null,
      period_end: draft.period_end ? `${draft.period_end}T00:00:00Z` : null,
    }),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setSelectedId(result.audit.id);
      toast.push({ title: `${result.audit.name} created`, body: "Add information requests, then start fieldwork.", tone: "success" });
    },
    onError: failed,
  });

  const advance = useMutation({
    mutationFn: (id: string) => advanceAudit(id),
    onSuccess: result => {
      refresh();
      toast.push({ title: `Moved to ${STAGE_LABEL[result.audit.status]}`, body: result.audit.name, tone: "success" });
    },
    onError: failed,
  });

  const seedRequests = useMutation({
    mutationFn: (id: string) => seedAuditPbcRequests(id),
    onSuccess: result => {
      refresh();
      toast.push({
        title: result.created_count === 0
          ? "PBC requests are already up to date"
          : `${result.created_count} PBC ${result.created_count === 1 ? "request" : "requests"} added`,
        body: result.skipped_count > 0
          ? `${result.skipped_count} applicable ${result.skipped_count === 1 ? "control" : "controls"} already had requests.`
          : `${result.audit.request_total} total requests on this audit.`,
        tone: result.created_count > 0 ? "success" : "info",
      });
    },
    onError: failed,
  });

  const exportPackage = useMutation({
    mutationFn: (id: string) => downloadAuditPackage(id),
    onSuccess: result => {
      toast.push({
        title: "Evidence package downloaded",
        body: `${result.filename} includes verified non-demo observations, attached files, MANIFEST.json, and SHA-256 checksums.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const addRequest = useMutation({
    mutationFn: () => addAuditRequest(selected!.id, {
      title: requestDraft.title,
      description: requestDraft.description,
      control_id: requestDraft.control_id || null,
    }),
    onSuccess: result => {
      refresh();
      setAddingRequest(false);
      setRequestDraft({ title: "", description: "", control_id: "" });
      toast.push({ title: "Request added", body: `${result.audit.request_total} requests on this audit.`, tone: "success" });
    },
    onError: failed,
  });

  const attach = useMutation({
    mutationFn: (input: { requestId: number; documentId: string; exclude?: boolean }) =>
      attachRequestDocument(input.requestId, input.documentId, input.exclude),
    onSuccess: (_result, input) => { refresh(); toast.push({ title: input.exclude ? "Evidence excluded" : "Evidence attached", tone: "success" }); },
    onError: failed,
  });

  const submit = useMutation({
    mutationFn: (requestId: number) => submitRequest(requestId, sampleIds[requestId]),
    onSuccess: () => { refresh(); toast.push({ title: "Submitted to the auditor", tone: "success" }); },
    onError: failed,
  });

  const decide = useMutation({
    mutationFn: (input: { requestId: number; accept: boolean; note: string; notRequired?: boolean }) =>
      decideRequest(input.requestId, input.accept, input.note, input.notRequired),
    onSuccess: (_result, input) => {
      refresh();
      setRejecting(null);
      setRejectNote("");
      toast.push({ title: input.notRequired ? "Request marked not required" : input.accept ? "Evidence accepted" : "Evidence rejected", tone: input.accept ? "success" : "info" });
    },
    onError: failed,
  });

  const rows = audits.data?.audits ?? [];
  const documentFilesById = useMemo(() => {
    const map = new Map<string, Array<{ id: number; filename: string }>>();
    for (const doc of documents.data?.documents ?? []) {
      if (doc.files.length > 0) {
        map.set(doc.id, doc.files.map(file => ({ id: file.id, filename: file.filename })));
      }
    }
    return map;
  }, [documents.data]);
  const filesForRequestDocument = (doc: { id: string; files?: Array<{ id: number; filename: string }> | undefined }) =>
    (doc.files && doc.files.length > 0 ? doc.files : null) ?? documentFilesById.get(doc.id) ?? [];
  const visibleRequests = useMemo(() => (selected?.requests ?? []).filter(request => {
    if (filter !== "all" && request.status !== filter) return false;
    return `${request.code} ${request.title} ${request.description}`.toLowerCase().includes(query.toLowerCase());
  }), [filter, query, selected]);

  const openAudit = (audit: Audit) => { setSelectedId(audit.id); setFilter("all"); setQuery(""); };

  return <Page className="audits-page compliance-surface">
    <PageHeader
      eyebrow="Compliance"
      title="Audits"
      description="Observation windows and the evidence request list, with the same rules an auditor would hold you to."
      actions={<Button variant="primary" disabled={!actorCan(session.data, "audits:write")}
        onClick={() => { setDraft({ ...draft, framework_id: frameworks.data?.frameworks[0]?.id ?? "" }); setCreating(true); }}>
        <Plus size={16}/> New audit
      </Button>}
    />

    {audits.isError && <Card className="policy-error compliance-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load audits</strong><small>{audits.error instanceof AppApiError ? audits.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => audits.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid compliance-kpis">
      <KpiTile feature label="Requests open" value={audits.isPending ? <Skeleton width={54} height={30}/> : audits.isError ? "–" : rows.reduce((sum, item) => sum + item.request_open, 0)} icon={<FileText size={15}/>} hint="Awaiting evidence" tone={audits.isError ? "neutral" : "amber"}/>
      <KpiTile label="Audits" value={audits.isPending ? <Skeleton width={54} height={30}/> : audits.isError ? "–" : rows.length} icon={<BriefcaseBusiness size={15}/>} hint={`${rows.filter(item => item.status !== "complete").length} active`} tone={audits.isError ? "neutral" : "purple"}/>
      <KpiTile label="Awaiting the auditor" value={audits.isPending ? <Skeleton width={54} height={30}/> : audits.isError ? "–" : rows.reduce((sum, item) => sum + item.request_submitted, 0)} icon={<Send size={15}/>} hint="Submitted, not yet decided" tone={audits.isError ? "neutral" : "blue"}/>
      <KpiTile label="Rejected" value={audits.isPending ? <Skeleton width={54} height={30}/> : audits.isError ? "–" : rows.reduce((sum, item) => sum + item.request_rejected, 0)} icon={<TriangleAlert size={15}/>} hint="Needs rework" tone={audits.isError ? "neutral" : rows.some(item => item.request_rejected) ? "red" : "green"}/>
    </div>

    {audits.isPending
      ? <div className="audit-grid" aria-busy="true">{[0, 1].map(index => <Card key={index} className="audit-card is-skeleton"><SkeletonText lines={5}/></Card>)}</div>
      : rows.length === 0
        ? <Card className="compliance-empty-card"><EmptyState icon={<BriefcaseBusiness size={26}/>} title="No audits yet" copy="Create an audit to track an observation window and its evidence requests."/></Card>
        : <div className="audit-grid">
          {rows.map(audit => <Card key={audit.id} className="audit-card" onClick={() => openAudit(audit)} onPointerMove={trackSpotlight}>
            <header>
              <div>
                <span className="section-kicker">{audit.framework_name ?? audit.framework_id}</span>
                {/* The button carries keyboard access; its click bubbles to the card's handler. */}
                <h2><button type="button" className="audit-card__open">{audit.name}</button></h2>
                <p>{audit.auditor_org || "No auditor recorded"}</p>
              </div>
              <Status state={audit.status === "complete" ? "passing" : audit.status === "planned" ? "draft" : "review"}>
                {STAGE_LABEL[audit.status]}
              </Status>
            </header>
            <Stepper current={STAGES.indexOf(audit.status)} steps={STAGES.map(stage => ({ id: stage, label: STAGE_LABEL[stage] }))}/>
            <div className="audit-stats">
              <div><span>Accepted</span><strong>{audit.request_accepted}</strong></div>
              <div><span>Submitted</span><strong>{audit.request_submitted}</strong></div>
              <div><span>Open</span><strong className={audit.request_open ? "is-warn" : ""}>{audit.request_open}</strong></div>
              <div><span>Rejected</span><strong className={audit.request_rejected ? "is-bad" : ""}>{audit.request_rejected}</strong></div>
            </div>
            <Progress value={audit.completion_percent} tone={audit.completion_percent === 100 ? "green" : "purple"} label={`${audit.name} requests accepted`}/>
            <footer>
              <span><CalendarClock size={13}/> {shortDate(audit.period_start)} to {shortDate(audit.period_end)}</span>
              <span>{audit.completion_percent}% accepted</span>
            </footer>
          </Card>)}
        </div>}

    <Drawer open={Boolean(selected)} onClose={() => {setSelectedId(null); setSampleDay(""); setSampleIds({}); setReviewerEmail("");}} title={selected?.name ?? "Audit"} width={780}>
      {selected && <div className="audit-detail compliance-drawer">
        <div className="drawer-meta">
          <Status state={selected.status === "complete" ? "passing" : "review"}>{STAGE_LABEL[selected.status]}</Status>
          <Badge tone="purple">{selected.framework_name ?? selected.framework_id}</Badge>
          <span>{selected.auditor_org || "No auditor recorded"}</span>
        </div>

        <div className="audit-detail__track">
          <Stepper current={STAGES.indexOf(selected.status)} steps={STAGES.map(stage => ({ id: stage, label: STAGE_LABEL[stage] }))}/>
        </div>

        <dl className="detail-list">
          <div><dt>Observation period</dt><dd>{shortDate(selected.period_start)} to {shortDate(selected.period_end)}</dd></div>
          <div><dt>Lead</dt><dd>{selected.lead_name ?? "Unassigned"}</dd></div>
          <div><dt>Auditor contact</dt><dd>{selected.auditor_contact || "Not recorded"}</dd></div>
          <div><dt>Accepted</dt><dd>{selected.request_accepted} of {selected.request_total} requests</dd></div>
        </dl>

        {actorCan(session.data, "audits:write") && <details>
          <summary>Assigned reviewer access</summary>
          <p>Create a workspace user with a custom role containing only the assigned audit review permission. This user can review submitted manifests for this audit.</p>
          <p>{selected.assigned_reviewer_id ? "Assigned reviewer: " + selected.assigned_reviewer_id : "No scoped reviewer assigned"}</p>
          <label>Reviewer email <input type="email" value={reviewerEmail} onChange={e => setReviewerEmail(e.target.value)}/></label>
          <Button size="sm" disabled={!reviewerEmail.trim() || assignReviewer.isPending} onClick={() => assignReviewer.mutate(reviewerEmail)}>Assign reviewer</Button>
          {selected.assigned_reviewer_id && <Button size="sm" disabled={assignReviewer.isPending} onClick={() => assignReviewer.mutate("")}>Revoke access</Button>}
        </details>}
        {actorCan(session.data, "requests:write") && <label>Sample observations from date
          <input type="date" value={sampleDay} min={selected.period_start?.slice(0,10)} max={selected.period_end?.slice(0,10)}
            onChange={e => {setSampleDay(e.target.value); setSampleIds({});}}/>
          {sampleDay && sampled.isError && <span role="alert">Could not load observations for this date.</span>}
        </label>}
        <div className="audit-advance">
          <Tooltip label={selected.can.advance.allowed
            ? `Move to ${selected.next_status ? STAGE_LABEL[selected.next_status] : "the next stage"}`
            : selected.can.advance.reason}>
            <Button variant="primary" disabled={!selected.can.advance.allowed} loading={advance.isPending}
              onClick={() => advance.mutate(selected.id)}>
              <CircleCheck size={15}/> {selected.next_status ? `Move to ${STAGE_LABEL[selected.next_status]}` : "Complete"}
            </Button>
          </Tooltip>
          {actorCan(session.data, "audits:write") && (
            <Tooltip label={selected.status === "complete"
              ? "Audit is complete"
              : "Create open PBC requests for each applicable control in this framework that does not have one yet"}>
              <Button size="sm" disabled={selected.status === "complete" || seedRequests.isPending} loading={seedRequests.isPending}
                onClick={() => seedRequests.mutate(selected.id)}>
                <ListPlus size={15}/> Seed PBC requests
              </Button>
            </Tooltip>
          )}
          {actorCan(session.data, "audits:read", "audits:review_assigned") && (
            <Tooltip label="Packages verified non-demo observations, attached document files, control matrix, MANIFEST.json, and SHA-256 checksums. Demo runs and sample records are excluded.">
              <Button size="sm" disabled={exportPackage.isPending} loading={exportPackage.isPending}
                onClick={() => exportPackage.mutate(selected.id)}>
                <Download size={15}/> Export Evidence Package (ZIP)
              </Button>
            </Tooltip>
          )}
          {!selected.can.advance.allowed && <small className="audit-block-reason">{selected.can.advance.reason}</small>}
        </div>

        <header className="card-heading audit-request-head">
          <div><h3>Information requests</h3><p>{selected.request_total} requests, {selected.completion_percent}% accepted.</p></div>
          <Tooltip label={selected.can.add_request.allowed ? "Add a request" : selected.can.add_request.reason}>
            <Button size="sm" disabled={!selected.can.add_request.allowed} onClick={() => setAddingRequest(true)}>
              <Plus size={15}/> Add request
            </Button>
          </Tooltip>
        </header>

        <div className="table-toolbar floating-toolbar">
          <SearchField value={query} onChange={setQuery} placeholder="Search requests"/>
          <span className="toolbar-spacer"/>
          <SegmentedControl label="Request filter" value={filter} onChange={setFilter} options={[
            { id: "all", label: "All", count: selected.request_total },
            { id: "open", label: "Open", count: selected.request_open },
            { id: "submitted", label: "Submitted", count: selected.request_submitted },
            { id: "accepted", label: "Accepted", count: selected.request_accepted },
            { id: "rejected", label: "Rejected", count: selected.request_rejected },
            { id: "not_required", label: "Not required", count: selected.request_not_required ?? 0 },
          ]}/>
        </div>

        {visibleRequests.length === 0
          ? <EmptyState icon={<FileText size={24}/>} title="No requests match" copy="Clear the filter to see the full request list."/>
          : visibleRequests.map(baseRequest => {
            const request = sampleDay ? { ...baseRequest, sample_options: sampled.data?.audit.requests.find(r => r.id === baseRequest.id)?.sample_options ?? [] } : baseRequest;
            return <Card className="request-card" key={request.id}>
            <header>
              <span className="request-card__code">{request.code}</span>
              <strong>{request.title}</strong>
              <Badge tone={REQUEST_TONE[request.status]}>{REQUEST_LABEL[request.status]}</Badge>
            </header>
            {request.description && <p>{request.description}</p>}

            {request.documents.length > 0 && <div className="request-documents">
              {request.documents.map(document => {
                const attachedFiles = filesForRequestDocument(document);
                return <span className="request-document" key={document.id}>
                  <Paperclip size={13}/> {document.title}
                  {attachedFiles.map(file => (
                    <a
                      key={file.id}
                      className="text-action"
                      href={auditRequestFileDownloadUrl(selected.id, request.id, file.id)}
                      download={file.filename}
                      aria-label={`Download ${file.filename}`}
                    >
                      <Download size={12}/> {file.filename}
                    </a>
                  ))}
                  {request.can.attach.allowed && <Button size="sm" disabled={attach.isPending}
                    onClick={() => attach.mutate({ requestId: request.id, documentId: document.id, exclude: true })}>
                    Exclude
                  </Button>}
                  <Badge tone={document.status === "current" ? "green" : document.status === "expired" ? "red" : "neutral"}>{document.status}</Badge>
                </span>;
              })}
            </div>}

            {request.status === "rejected" && request.decision_note && <div className="request-rejection">
              <TriangleAlert size={15}/>
              <span><strong>Rejected by {request.decided_by_name ?? "the auditor"}</strong><small>{request.decision_note}</small></span>
            </div>}

            {request.prepared_manifest && <details>
              <summary>Review submitted manifest</summary>
              <p>Prepared by {request.prepared_manifest.submitted_by} on {shortDate(request.prepared_manifest.submitted_at)}.</p>
              <p>Observation period: {shortDate(request.prepared_manifest.period_start)} to {shortDate(request.prepared_manifest.period_end)}</p>
              {request.prepared_manifest.documents.map(doc => {
                const manifestFiles = filesForRequestDocument(doc);
                return <p key={doc.id}>
                  {doc.title} · {doc.status} · {doc.origin}
                  {manifestFiles.map(file => (
                    <span key={file.id}>
                      {" · "}
                      <a
                        className="text-action"
                        href={auditRequestFileDownloadUrl(selected.id, request.id, file.id)}
                        download={file.filename}
                        aria-label={`Download ${file.filename}`}
                      >
                        <Download size={12}/> {file.filename}
                      </a>
                    </span>
                  ))}
                </p>;
              })}
              <Button size="sm" onClick={() => {
                const url = URL.createObjectURL(new Blob([JSON.stringify(request.prepared_manifest, null, 2)], { type: "application/json" }));
                const link = document.createElement("a");
                link.href = url;
                link.download = `audit-request-${request.id}.json`;
                link.click();
                window.setTimeout(() => URL.revokeObjectURL(url), 1000);
              }}>Download submitted manifest</Button>
            </details>}
            {request.submitted_sample && <p>Submitted observation · {shortDate(request.submitted_sample.checked_at)} · {request.submitted_sample.check_module} · {request.submitted_sample.status}<br/><code>{request.submitted_sample.evidence_sha256}</code></p>}
            {Boolean(request.sample_options?.length) && <label>Observation for this request
              <select value={sampleIds[request.id] ?? ""} onChange={e => setSampleIds(previous => ({
                ...previous, [request.id]: e.target.value ? Number(e.target.value) : undefined,
              }))}>
                <option value="">Submit attached documents only</option>
                {request.sample_options?.map(sample => <option key={sample.id} value={sample.id}>
                  {sample.checked_at} · {sample.check_module} · {sample.status} · #{sample.id}
                </option>)}
              </select>
            </label>}
            <footer>
              {request.can.attach.allowed && <select defaultValue="" className="control-link-select" aria-label={`Attach evidence to ${request.code}`}
                disabled={attach.isPending && attach.variables?.requestId === request.id}
                onChange={event => {
                  if (!event.target.value) return;
                  attach.mutate({ requestId: request.id, documentId: event.target.value });
                  event.target.value = "";
                }}>
                <option value="">Attach evidence</option>
                {(documents.data?.documents ?? [])
                  .filter(document => !request.documents.some(item => item.id === document.id))
                  .map(document => <option key={document.id} value={document.id}>{document.title}</option>)}
              </select>}

              <Tooltip label={request.can.submit.allowed || request.sample_options?.some(s => s.id === sampleIds[request.id]) ? "Send to the auditor" : request.can.submit.reason}>
                <Button size="sm" disabled={(!request.can.submit.allowed && !request.sample_options?.some(s => s.id === sampleIds[request.id])) || (submit.isPending && submit.variables !== request.id)}
                  loading={submit.isPending && submit.variables === request.id}
                  onClick={() => submit.mutate(request.id)}><Send size={14}/> Submit</Button>
              </Tooltip>

              {request.can.decide.allowed && <>
                <Button size="sm" variant="primary" disabled={decide.isPending && !(decide.variables?.requestId === request.id && decide.variables.accept)}
                  loading={decide.isPending && decide.variables?.requestId === request.id && decide.variables.accept}
                  onClick={() => decide.mutate({ requestId: request.id, accept: true, note: "" })}>
                  <ThumbsUp size={14}/> Accept
                </Button>
                <Button size="sm" variant="danger" onClick={() => { setNotRequired(false); setRejecting(request); setRejectNote(""); }}>
                  <ThumbsDown size={14}/> Reject
                </Button>
              </>}
              {request.can.decide.allowed && <Button size="sm" onClick={() => {
                setNotRequired(true); setRejecting(request); setRejectNote("");
              }}>Mark not required</Button>}
              {request.status === "not_required" && <span>{request.decided_by_name} · {request.decision_note}</span>}
              {request.status === "accepted" && <span className="request-decided"><CircleCheck size={14}/> Accepted by {request.decided_by_name ?? "the auditor"}</span>}
            </footer>
          </Card>; })}
      </div>}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="New audit"
      description="An audit needs an observation period before fieldwork can start."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.name.trim() || !draft.framework_id} loading={create.isPending} onClick={() => create.mutate()}>
          Create audit
        </Button>
      </>}
    >
      <div className="form-grid compliance-form compliance-form--two">
        <label className="compliance-form__wide">Audit name<input value={draft.name} onChange={event => setDraft({ ...draft, name: event.target.value })} placeholder="e.g. PCI DSS 4.0 annual assessment"/></label>
        <label>Framework
          <select value={draft.framework_id} onChange={event => setDraft({ ...draft, framework_id: event.target.value })}>
            {(frameworks.data?.frameworks ?? []).map(framework => <option key={framework.id} value={framework.id}>{framework.name} {framework.version}</option>)}
          </select>
        </label>
        <label>Audit firm<input value={draft.auditor_org} onChange={event => setDraft({ ...draft, auditor_org: event.target.value })} placeholder="e.g. Ridgeline Audit"/></label>
        <label>Period start<input type="date" value={draft.period_start} onChange={event => setDraft({ ...draft, period_start: event.target.value })}/></label>
        <label>Period end<input type="date" value={draft.period_end} onChange={event => setDraft({ ...draft, period_end: event.target.value })}/></label>
        <p className="compliance-form__note compliance-form__wide"><CalendarClock size={14}/> Fieldwork cannot start until both period dates are set.</p>
      </div>
    </Modal>

    <Modal
      open={addingRequest}
      onClose={() => setAddingRequest(false)}
      title="Add information request"
      description="What the auditor is asking for, and which control it evidences."
      footer={<>
        <Button onClick={() => setAddingRequest(false)}>Cancel</Button>
        <Button variant="primary" disabled={!requestDraft.title.trim()} loading={addRequest.isPending} onClick={() => addRequest.mutate()}>
          Add request
        </Button>
      </>}
    >
      <div className="form-grid compliance-form">
        <label>Request<input value={requestDraft.title} onChange={event => setRequestDraft({ ...requestDraft, title: event.target.value })} placeholder="e.g. Evidence of quarterly access review"/></label>
        <label>Detail<textarea value={requestDraft.description} rows={3} onChange={event => setRequestDraft({ ...requestDraft, description: event.target.value })}/></label>
        <label>Related control
          <select value={requestDraft.control_id} onChange={event => setRequestDraft({ ...requestDraft, control_id: event.target.value })}>
            <option value="">Not linked</option>
            {(controls.data?.controls ?? []).map(control => <option key={control.id} value={control.id}>{control.code} {control.title.slice(0, 60)}</option>)}
          </select>
        </label>
      </div>
    </Modal>

    <Modal
      open={Boolean(rejecting)}
      onClose={() => setRejecting(null)}
      title={notRequired ? "Mark request not required" : `Reject ${rejecting?.code ?? "request"}?`}
      description={notRequired ? "Record why this request falls outside the audit scope." : "A rejection must say what is wrong so the owner can fix it."}
      footer={<>
        <Button onClick={() => setRejecting(null)}>Cancel</Button>
        <Button variant="danger" disabled={!rejectNote.trim()} loading={decide.isPending}
          onClick={() => rejecting && decide.mutate({ requestId: rejecting.id, accept: false, note: rejectNote, notRequired })}>
          {notRequired ? "Confirm scope decision" : "Reject with reason"}
        </Button>
      </>}
    >
      <div className="form-grid compliance-form">
        <label>{notRequired ? "Reason for exclusion" : "Why is the evidence insufficient?"}<textarea value={rejectNote} rows={4} onChange={event => setRejectNote(event.target.value)} placeholder="e.g. The export covers 2025. Provide records for the observation period."/></label>
      </div>
    </Modal>
  </Page>;
}
