import { actorCan } from "../lib/permissions";
import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  Archive, ArchiveRestore, CheckCircle2, CircleAlert, ClipboardCheck, FileText, History,
  PenLine, Plus, Rocket, Send, ShieldCheck, Trash2, TriangleAlert, UserRoundCheck, Users, Wand2,
} from "lucide-react";
import {
  acknowledgeAssignment, appQueryKeys, assignPolicy, createPolicy, deletePolicy, fetchAssignments,
  fetchPolicies, fetchPolicyAudit, fetchSession, fetchVersions, saveVersion, transitionPolicy,
  updatePolicy, AppApiError, POLICY_STATUS_LABELS,
} from "../lib/appApi";
import type { Policy, PolicyStatus } from "../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, EventTimeline, KpiTile, Menu, Modal,
  MultiSelectFilter, Page, PageHeader, Pagination, Progress, SearchField, SegmentedControl,
  Skeleton, SkeletonText, Status, Tabs, Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn, MenuAction } from "../components/ui";

const STATE_MAP: Record<PolicyStatus, "passing" | "failing" | "review" | "draft"> = {
  published: "passing",
  approved: "passing",
  needs_review: "failing",
  in_review: "review",
  draft: "draft",
  archived: "draft",
};

function statusTone(status: PolicyStatus) {
  return status === "published" ? "green" : status === "needs_review" ? "red" : status === "in_review" ? "amber" : "neutral";
}

function shortDate(value: string | null) {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function PoliciesPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [statuses, setStatuses] = useState<string[]>([]);
  const [owners, setOwners] = useState<string[]>([]);
  const [scope, setScope] = useState<"active" | "archived">("active");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState("content");
  const [editing, setEditing] = useState(false);
  const [draftBody, setDraftBody] = useState("");
  const [changeNote, setChangeNote] = useState("");
  const [creating, setCreating] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newOwner, setNewOwner] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<Policy | null>(null);
  const [assignOpen, setAssignOpen] = useState(false);
  const [assignPicks, setAssignPicks] = useState<string[]>([]);
  const [publishResult, setPublishResult] = useState<Policy | null>(null);

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const policies = useQuery({
    queryKey: [...appQueryKeys.policies, scope],
    queryFn: () => fetchPolicies(scope === "archived"),
  });

  const rows = policies.data?.policies ?? [];
  const selected = rows.find(policy => policy.id === selectedId) ?? null;

  const versions = useQuery({
    queryKey: appQueryKeys.versions(selectedId ?? "none"),
    queryFn: () => fetchVersions(selectedId as string),
    enabled: Boolean(selectedId) && drawerTab === "versions",
  });
  const assignments = useQuery({
    queryKey: appQueryKeys.assignments(selectedId ?? "none"),
    queryFn: () => fetchAssignments(selectedId as string),
    enabled: Boolean(selectedId) && (drawerTab === "assignments" || assignOpen),
  });
  const audit = useQuery({
    queryKey: appQueryKeys.audit(selectedId ?? "none"),
    queryFn: () => fetchPolicyAudit(selectedId as string),
    enabled: Boolean(selectedId) && drawerTab === "audit",
  });

  /** Every mutation invalidates its reads and surfaces the server's own reason on failure. */
  const refresh = (policyId?: string) => {
    void queryClient.invalidateQueries({ queryKey: appQueryKeys.policies });
    if (policyId) {
      void queryClient.invalidateQueries({ queryKey: appQueryKeys.versions(policyId) });
      void queryClient.invalidateQueries({ queryKey: appQueryKeys.assignments(policyId) });
      void queryClient.invalidateQueries({ queryKey: appQueryKeys.audit(policyId) });
    }
  };

  const failed = (error: unknown) => {
    const detail = error instanceof AppApiError ? error.message : "The action could not be completed";
    toast.push({ title: "Action refused", body: detail, tone: "error" });
  };

  const create = useMutation({
    mutationFn: () => createPolicy({ title: newTitle.trim(), ...(newOwner ? { owner_user_id: newOwner } : {}) }),
    onSuccess: result => {
      refresh(result.policy.id);
      setCreating(false);
      setNewTitle("");
      setSelectedId(result.policy.id);
      setDrawerTab("content");
      toast.push({ title: `${result.policy.title} created`, body: `Saved as ${result.policy.version} draft.`, tone: "success" });
    },
    onError: failed,
  });

  const save = useMutation({
    mutationFn: () => saveVersion(selected!.id, draftBody, changeNote),
    onSuccess: result => {
      refresh(result.policy.id);
      setEditing(false);
      setChangeNote("");
      toast.push({ title: `Saved ${result.policy.version}`, body: "Earlier revisions are kept in version history.", tone: "success" });
    },
    onError: failed,
  });

  const transition = useMutation({
    mutationFn: (input: { id: string; action: "submit" | "approve" | "publish" | "archive" | "restore" }) =>
      transitionPolicy(input.id, input.action),
    onSuccess: (result, input) => {
      refresh(result.policy.id);
      const policy = result.policy;
      if (input.action === "publish") {
        setPublishResult(policy);
        toast.push({
          title: `${policy.title} published as ${policy.version}`,
          body: `Approved by ${policy.approved_by_name ?? "unknown"}. Assigned to ${policy.assignment_total} people.`,
          tone: "success",
        });
        return;
      }
      const labels: Record<string, string> = {
        submit: "Submitted for review",
        approve: `Approved by ${policy.approved_by_name ?? "unknown"}`,
        archive: "Archived",
        restore: "Restored",
      };
      toast.push({ title: labels[input.action] ?? "Updated", body: policy.title, tone: "success" });
    },
    onError: failed,
  });

  const remove = useMutation({
    mutationFn: (id: string) => deletePolicy(id),
    onSuccess: result => {
      refresh();
      setConfirmDelete(null);
      if (selectedId === result.deleted) setSelectedId(null);
      toast.push({ title: "Draft deleted", body: `${result.deleted} was removed permanently.`, tone: "info" });
    },
    onError: error => {
      setConfirmDelete(null);
      failed(error);
    },
  });

  const assign = useMutation({
    mutationFn: () => assignPolicy(selected!.id, assignPicks),
    onSuccess: result => {
      refresh(result.policy.id);
      setAssignOpen(false);
      setAssignPicks([]);
      toast.push({ title: "Assignment updated", body: `${result.policy.assignment_total} people are assigned.`, tone: "success" });
    },
    onError: failed,
  });

  const acknowledge = useMutation({
    mutationFn: (assignmentId: number) => acknowledgeAssignment(assignmentId),
    onSuccess: result => {
      refresh(result.policy.id);
      toast.push({ title: "Acknowledged", body: `${result.policy.acceptance_percent}% of assignees have accepted.`, tone: "success" });
    },
    onError: failed,
  });

  const ownerOptions = useMemo(() => Array.from(new Set(rows.map(policy => policy.owner_name))).sort(), [rows]);

  const visible = useMemo(() => rows.filter(policy => {
    if (statuses.length > 0 && !statuses.includes(POLICY_STATUS_LABELS[policy.status])) return false;
    if (owners.length > 0 && !owners.includes(policy.owner_name)) return false;
    return `${policy.title} ${policy.summary} ${policy.owner_name}`.toLowerCase().includes(query.toLowerCase());
  }), [owners, query, rows, statuses]);

  const paged = usePaged(visible, 10, `${query}|${scope}|${statuses.join()}|${owners.join()}`);

  const published = rows.filter(policy => policy.status === "published").length;
  const reviewDue = rows.filter(policy => policy.status === "needs_review").length;
  const inFlight = rows.filter(policy => policy.status === "in_review" || policy.status === "approved").length;
  const averageAcceptance = rows.length
    ? Math.round(rows.reduce((sum, policy) => sum + policy.acceptance_percent, 0) / rows.length)
    : 0;

  const openPolicy = (policy: Policy) => {
    setSelectedId(policy.id);
    setDrawerTab("content");
    setEditing(false);
    setPublishResult(null);
  };

  const beginEdit = (policy: Policy) => {
    setSelectedId(policy.id);
    setDraftBody(policy.body);
    setChangeNote("");
    setEditing(true);
    setDrawerTab("content");
  };

  /** Turns the server's permission payload into menu items that explain themselves. */
  const actionsFor = (policy: Policy): MenuAction[] => {
    const gated = (
      id: string,
      label: string,
      icon: ReactNode,
      permission: { allowed: boolean; reason: string },
      run: () => void,
      tone?: "danger",
    ): MenuAction => ({
      id,
      label: permission.allowed ? label : `${label}: ${permission.reason}`,
      icon,
      disabled: !permission.allowed,
      ...(tone ? { tone } : {}),
      onSelect: run,
    });

    return [
      { id: "open", label: "Open", icon: <FileText size={15}/>, onSelect: () => openPolicy(policy) },
      gated("edit", "Edit content", <PenLine size={15}/>, policy.can.edit, () => beginEdit(policy)),
      gated("submit", "Submit for review", <Send size={15}/>, policy.can.submit,
        () => transition.mutate({ id: policy.id, action: "submit" })),
      gated("approve", "Approve", <CheckCircle2 size={15}/>, policy.can.approve,
        () => transition.mutate({ id: policy.id, action: "approve" })),
      gated("publish", "Publish", <Rocket size={15}/>, policy.can.publish,
        () => transition.mutate({ id: policy.id, action: "publish" })),
      { id: "assign", label: "Assign people", icon: <Users size={15}/>, onSelect: () => { setSelectedId(policy.id); setAssignOpen(true); } },
      policy.status === "archived"
        ? { id: "restore", label: "Restore", icon: <ArchiveRestore size={15}/>, onSelect: () => transition.mutate({ id: policy.id, action: "restore" }) }
        : gated("archive", "Archive", <Archive size={15}/>, policy.can.archive,
            () => transition.mutate({ id: policy.id, action: "archive" })),
      gated("delete", "Delete", <Trash2 size={15}/>, policy.can.delete, () => setConfirmDelete(policy), "danger"),
    ];
  };

  const columns: Array<DataColumn<Policy>> = [
    {
      id: "title",
      header: "Policy",
      width: "32%",
      sortValue: policy => policy.title,
      cell: policy => <>
        <strong>{policy.title}</strong>
        <small>{policy.origin === "sample" && <Badge tone="amber">Sample</Badge>} {policy.summary || "No summary"}</small>
      </>,
    },
    { id: "version", header: "Revision", nowrap: true, sortValue: policy => policy.version, cell: policy => <><strong>{policy.version}</strong>{policy.published_version && policy.published_version !== policy.version && <small>{policy.published_version} live</small>}</> },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: policy => policy.status,
      cell: policy => <Status state={STATE_MAP[policy.status]}>{POLICY_STATUS_LABELS[policy.status]}</Status>,
    },
    { id: "owner", header: "Owner", nowrap: true, sortValue: policy => policy.owner_name, cell: policy => <span className="policy-owner"><Avatar name={policy.owner_name}/> {policy.owner_name}</span>, hideBelow: "sm" },
    {
      id: "acceptance",
      header: "Attestation",
      width: "140px",
      sortValue: policy => policy.acceptance_percent,
      cell: policy => policy.assignment_total === 0
        ? <span className="quiet-inline">Not assigned</span>
        : <span className="acceptance"><Progress value={policy.acceptance_percent} tone={policy.acceptance_percent === 100 ? "green" : "purple"}/><small>{policy.assignment_acknowledged} of {policy.assignment_total}</small></span>,
    },
    { id: "review", header: "Next review", nowrap: true, sortValue: policy => policy.next_review_at ?? "", cell: policy => shortDate(policy.next_review_at), hideBelow: "md" },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: policy => <Menu label={`Actions for ${policy.title}`} actions={actionsFor(policy)}/>,
    },
  ];

  const users = session.data?.users ?? [];
  const busy = transition.isPending || save.isPending || create.isPending || remove.isPending || assign.isPending;
  const transitioning = (action: "submit" | "approve" | "publish") =>
    transition.isPending && transition.variables?.action === action;

  return <Page className="policies-page compliance-surface">
    <PageHeader
      eyebrow="Compliance"
      title="Policies"
      description="Draft, review, approve, publish, and attest. Every action is recorded against the person who took it."
      actions={<>
        <Link to="/policy-builder" className="button button--default button--md"><Wand2 size={16}/> Policy builder</Link>
        <Button variant="primary" onClick={() => { setNewOwner(session.data?.actor.user_id ?? ""); setCreating(true); }} disabled={!actorCan(session.data, "policies:write")}>
          <Plus size={16}/> Add policy
        </Button>
      </>}
    />

    {policies.isError && <Card className="policy-error compliance-error" role="alert">
      <CircleAlert size={18}/>
      <span>
        <strong>Could not load policies</strong>
        <small>{policies.error instanceof AppApiError ? policies.error.message : "The API did not respond."}</small>
      </span>
      <Button size="sm" onClick={() => policies.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid compliance-kpis">
      <KpiTile feature label="Average attestation" value={policies.isPending ? <Skeleton width={64} height={26}/> : `${averageAcceptance}%`} icon={<ClipboardCheck size={15}/>} hint="Derived from assignment rows" tone="purple"/>
      <KpiTile label="Published" value={policies.isPending ? <Skeleton width={48} height={26}/> : published} icon={<ShieldCheck size={15}/>} hint={`${rows.length} in this view`} tone="green"/>
      <KpiTile label="In flight" value={policies.isPending ? <Skeleton width={48} height={26}/> : inFlight} icon={<Send size={15}/>} hint="Awaiting review or publication" tone="blue"/>
      <KpiTile label="Review due" value={policies.isPending ? <Skeleton width={48} height={26}/> : reviewDue} icon={<TriangleAlert size={15}/>} hint={reviewDue ? "Past the review cadence" : "All reviews current"} tone={reviewDue ? "red" : "green"}/>
    </div>

    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search policies"/>
        <MultiSelectFilter label="Status" options={Object.values(POLICY_STATUS_LABELS)} selected={statuses} onChange={setStatuses}/>
        <MultiSelectFilter label="Owner" options={ownerOptions} selected={owners} onChange={setOwners}/>
        <span className="toolbar-spacer"/>
        {!policies.isPending && <span className="toolbar-count">{visible.length} of {rows.length} policies</span>}
        <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[
          { id: "active", label: "Active" },
          { id: "archived", label: "Include archived" },
        ]}/>
      </div>

      {policies.isPending
        ? <div className="policy-loading"><SkeletonText lines={6}/></div>
        : <DataTable
            caption="Policy library"
            columns={columns}
            rows={paged.pageItems}
            rowKey={policy => policy.id}
            onRowClick={openPolicy}
            defaultSort={{ columnId: "title", direction: "asc" }}
            empty={<EmptyState icon={<FileText size={26}/>} title="No policies match" copy="Clear the filters, or create a policy from a prebuilt template." action={<Link to="/policy-builder" className="button button--primary button--sm">Open policy builder</Link>}/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="policies" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => { setSelectedId(null); setEditing(false); setPublishResult(null); }} title={selected?.title ?? "Policy"} width={720}>
      {selected && <div className="policy-detail compliance-drawer">
        <div className="drawer-meta">
          <Status state={STATE_MAP[selected.status]}>{POLICY_STATUS_LABELS[selected.status]}</Status>
          <Badge tone={statusTone(selected.status)}>{selected.version}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
          <span>Owner {selected.owner_name}</span>
        </div>

        {publishResult && publishResult.id === selected.id && <Card className="publish-result">
          <Rocket size={18}/>
          <div>
            <strong>Published {publishResult.version}</strong>
            <ul>
              <li>Approved by {publishResult.approved_by_name ?? "unknown"} on {shortDate(publishResult.approved_at)}</li>
              <li>Published {shortDate(publishResult.published_at)}</li>
              <li>Assigned to {publishResult.assignment_total} people, acknowledgement due in 14 days</li>
              <li>Next review {shortDate(publishResult.next_review_at)}</li>
            </ul>
          </div>
        </Card>}

        <Tabs active={drawerTab} onChange={setDrawerTab} items={[
          { id: "content", label: "Content" },
          { id: "assignments", label: "Assignments", count: selected.assignment_total },
          { id: "versions", label: "History" },
          { id: "audit", label: "Audit trail" },
        ]}/>

        {drawerTab === "content" && (editing
          ? <div className="policy-editor compliance-tab-panel">
            <label className="control-field">Policy content<textarea value={draftBody} onChange={event => setDraftBody(event.target.value)} rows={18}/></label>
            <label className="control-field">Change note<input value={changeNote} onChange={event => setChangeNote(event.target.value)} placeholder="What changed and why"/>
              <small className="control-field__hint">Saved with the revision so reviewers and auditors see why it changed.</small>
            </label>
            <div className="sticky-drawer-actions">
              <Button onClick={() => setEditing(false)} disabled={save.isPending}>Cancel</Button>
              <Button variant="primary" onClick={() => save.mutate()} loading={save.isPending}>
                Save as new revision
              </Button>
            </div>
          </div>
          : <div className="policy-body compliance-tab-panel">
            {selected.body.trim()
              ? selected.body.split("\n\n").map((paragraph, index) => <p key={index}>{paragraph}</p>)
              : <EmptyState icon={<PenLine size={24}/>} title="No content yet" copy="Add the policy text before submitting it for review."/>}
            <dl className="detail-list">
              <div><dt>Author of this revision</dt><dd>{selected.author_name ?? "Unknown"}</dd></div>
              <div><dt>Approved by</dt><dd>{selected.approved_by_name ?? "Not approved"}</dd></div>
              <div><dt>Published</dt><dd>{shortDate(selected.published_at)}</dd></div>
              <div><dt>Review cadence</dt><dd>Every {selected.review_cadence_months} months</dd></div>
              <div><dt>Next review</dt><dd>{shortDate(selected.next_review_at)}</dd></div>
              <div><dt>Mapped controls</dt><dd>{selected.controls.length ? selected.controls.join(", ") : "None"}</dd></div>
            </dl>
            <div className="sticky-drawer-actions">
              <Tooltip label={selected.can.edit.allowed ? "Creates a new revision" : selected.can.edit.reason}>
                <Button onClick={() => beginEdit(selected)} disabled={!selected.can.edit.allowed}><PenLine size={15}/> Edit</Button>
              </Tooltip>
              {selected.can.submit.allowed && <Button onClick={() => transition.mutate({ id: selected.id, action: "submit" })} disabled={busy} loading={transitioning("submit")}><Send size={15}/> Submit for review</Button>}
              {selected.can.approve.allowed && <Button onClick={() => transition.mutate({ id: selected.id, action: "approve" })} disabled={busy} loading={transitioning("approve")}><CheckCircle2 size={15}/> Approve</Button>}
              {selected.can.publish.allowed && <Button variant="primary" onClick={() => transition.mutate({ id: selected.id, action: "publish" })} disabled={busy} loading={transitioning("publish")}><Rocket size={15}/> Publish</Button>}
            </div>
          </div>)}

        {drawerTab === "assignments" && <div className="policy-assignments compliance-tab-panel">
          <header className="card-heading">
            <div><h3>Attestation</h3><p>{selected.assignment_acknowledged} of {selected.assignment_total} people have accepted {selected.published_version ?? selected.version}.</p></div>
            <Button size="sm" onClick={() => setAssignOpen(true)}><Users size={15}/> Assign people</Button>
          </header>
          <Progress value={selected.acceptance_percent} tone={selected.acceptance_percent === 100 ? "green" : "purple"}/>
          {assignments.isPending && <SkeletonText lines={4}/>}
          {(assignments.data?.assignments ?? []).length === 0 && !assignments.isPending && <EmptyState icon={<Users size={24}/>} title="Nobody assigned yet" copy="Publishing assigns the policy to everyone, or assign specific people here."/>}
          {(assignments.data?.assignments ?? []).map(row => <div className="assignment-row" key={row.id}>
            <Avatar name={row.user_name}/>
            <span><strong>{row.user_name}</strong><small>{row.user_role} · {row.user_email}</small></span>
            {row.acknowledged_at
              ? <Status state="passing">Accepted {shortDate(row.acknowledged_at)}</Status>
              // An attestation is the assignee's own; nobody accepts for someone else.
              : row.user_id === session.data?.actor.user_id
                ? <Button size="sm" onClick={() => acknowledge.mutate(row.id)}
                    loading={acknowledge.isPending && acknowledge.variables === row.id}>Accept</Button>
                : <Status state="draft">Awaiting acceptance</Status>}
          </div>)}
        </div>}

        {drawerTab === "versions" && <div className="policy-versions compliance-tab-panel">
          {versions.isPending && <SkeletonText lines={4}/>}
          {(versions.data?.versions ?? []).map(version => <div className="version-row" key={version.id}>
            <span className="version-row__tag">v{version.version}</span>
            <span>
              <strong>{version.change_note || "No change note"}</strong>
              <small>
                {version.author_name ?? "Unknown"} on {shortDate(version.created_at)}
                {version.published_at ? ` · published ${shortDate(version.published_at)}` : version.approved_at ? ` · approved by ${version.approver_name ?? "unknown"}` : " · not approved"}
              </small>
            </span>
            {version.published_at && <Badge tone="green">Published</Badge>}
          </div>)}
        </div>}

        {drawerTab === "audit" && <div className="policy-audit compliance-tab-panel">
          {audit.isPending && <SkeletonText lines={4}/>}
          {(audit.data?.events ?? []).length === 0 && !audit.isPending && <EmptyState icon={<History size={24}/>} title="No events yet" copy="Actions on this policy will appear here."/>}
          <EventTimeline items={(audit.data?.events ?? []).map(event => ({
            id: String(event.id),
            time: new Date(event.at).toLocaleString(),
            title: event.action.replace("policy.", "").replace(/[._]/g, " "),
            meta: `${event.summary || "No summary"} · ${event.actor_name}`,
            tone: event.action.includes("publish") ? ("green" as const) : event.action.includes("delete") || event.action.includes("archive") ? ("red" as const) : ("blue" as const),
            icon: <History size={14}/>,
          }))}/>
        </div>}
      </div>}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="Add policy"
      description="Creates a draft revision. Content, review, and publication come next."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" onClick={() => create.mutate()} disabled={!newTitle.trim()} loading={create.isPending}>
          Create draft
        </Button>
      </>}
    >
      <div className="form-grid compliance-form">
        <label>Policy title<input value={newTitle} onChange={event => setNewTitle(event.target.value)} placeholder="e.g. Remote Access Policy"/>
          <small>Name it the way people will search for it.</small>
        </label>
        <label>Owner
          <select value={newOwner} onChange={event => setNewOwner(event.target.value)}>
            {users.map(user => <option key={user.id} value={user.id}>{user.name} ({user.role})</option>)}
          </select>
          <small>The owner routes it for review and answers for it in an audit.</small>
        </label>
        <p className="quiet-empty compliance-form__aside">Prefer a prebuilt template? The <Link to="/policy-builder" className="text-action">policy builder</Link> generates full content from your company profile.</p>
      </div>
    </Modal>

    <Modal
      open={Boolean(confirmDelete)}
      onClose={() => setConfirmDelete(null)}
      title={`Delete ${confirmDelete?.title ?? "policy"}?`}
      description="Deleting removes the draft and its revision history permanently."
      footer={<>
        <Button onClick={() => setConfirmDelete(null)}>Cancel</Button>
        <Button variant="danger" onClick={() => confirmDelete && remove.mutate(confirmDelete.id)} loading={remove.isPending}>
          Delete permanently
        </Button>
      </>}
    >
      <Card className="delete-note">
        <TriangleAlert size={17}/>
        <span>
          <strong>Only unpublished drafts can be deleted</strong>
          <small>A policy that was ever published must be archived instead, so its revision history and attestation record survive for the audit.</small>
        </span>
      </Card>
    </Modal>

    <Modal
      open={assignOpen}
      onClose={() => { setAssignOpen(false); setAssignPicks([]); }}
      title="Assign people"
      description="Assigned people are asked to read and accept the published revision."
      footer={<>
        <Button onClick={() => { setAssignOpen(false); setAssignPicks([]); }}>Cancel</Button>
        <Button variant="primary" onClick={() => assign.mutate()} disabled={assignPicks.length === 0} loading={assign.isPending}>
          {`Assign ${assignPicks.length || ""}`.trim()}
        </Button>
      </>}
    >
      <div className="assign-picker compliance-picker">
        {users.map(user => {
          const already = (assignments.data?.assignments ?? []).some(row => row.user_id === user.id);
          const checked = assignPicks.includes(user.id);
          return <label key={user.id} className={`assign-option${already ? " is-assigned" : ""}`}>
            <input type="checkbox" checked={checked} disabled={already}
              onChange={() => setAssignPicks(current => checked ? current.filter(id => id !== user.id) : [...current, user.id])}/>
            <Avatar name={user.name}/>
            <span><strong>{user.name}</strong><small>{user.role} · {user.title || user.email}</small></span>
            {already && <Badge tone="green"><UserRoundCheck size={13}/> Assigned</Badge>}
          </label>;
        })}
      </div>
    </Modal>
  </Page>;
}
