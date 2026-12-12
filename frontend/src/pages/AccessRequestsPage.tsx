import { actorCan } from "../lib/permissions";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CalendarClock, CircleAlert, Inbox, LockKeyhole, Mail, ShieldAlert, ThumbsDown, ThumbsUp, Undo2,
} from "lucide-react";
import {
  ACCESS_KIND_LABELS, AppApiError, appQueryKeys, decideAccessRequest, fetchAccessRequests, fetchSession,
  peopleQueryKeys,
} from "../lib/appApi";
import type { AccessRequest } from "../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter,
  Page, PageHeader, Pagination, SearchField, SegmentedControl, Skeleton, SkeletonText, Tooltip,
  usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const STATUS_LABEL = {
  pending: "Pending review", approved: "Approved", denied: "Denied", revoked: "Revoked", expired: "Expired",
} as const;
const STATUS_TONE = {
  pending: "amber", approved: "green", denied: "red", revoked: "neutral", expired: "neutral",
} as const;
const GRANT_OPTIONS = [
  { id: "7", label: "7 days" },
  { id: "30", label: "30 days" },
  { id: "90", label: "90 days" },
];

function shortDate(value: string | null) {
  if (!value) return "Not set";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function AccessRequestsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [kinds, setKinds] = useState<string[]>([]);
  const [statuses, setStatuses] = useState<string[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [grantDays, setGrantDays] = useState("30");
  const [denying, setDenying] = useState<AccessRequest | null>(null);
  const [denyNote, setDenyNote] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const requests = useQuery({ queryKey: peopleQueryKeys.accessRequests, queryFn: fetchAccessRequests });
  const rows = requests.data?.requests ?? [];
  const selected = rows.find(request => request.id === selectedId) ?? null;

  const refresh = () => void queryClient.invalidateQueries({ queryKey: peopleQueryKeys.accessRequests });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const decide = useMutation({
    mutationFn: (input: { id: number; action: "approve" | "deny" | "revoke"; body?: Record<string, unknown> }) =>
      decideAccessRequest(input.id, input.action, input.body ?? {}),
    onSuccess: (result, input) => {
      refresh();
      setDenying(null);
      setDenyNote("");
      const request = result.request;
      const messages = {
        approve: { title: `${request.requester_name} approved`, body: `Access expires ${shortDate(request.expires_at)}.`, tone: "success" as const },
        deny: { title: `${request.requester_name} denied`, body: "The reason is recorded on the request.", tone: "info" as const },
        revoke: { title: `${request.requester_name} revoked`, body: "The grant is no longer valid.", tone: "info" as const },
      };
      toast.push(messages[input.action]);
    },
    onError: failed,
  });

  const visible = useMemo(() => rows.filter(request => {
    if (kinds.length > 0 && !kinds.includes(ACCESS_KIND_LABELS[request.kind])) return false;
    if (statuses.length > 0 && !statuses.includes(STATUS_LABEL[request.effective_status])) return false;
    const haystack = `${request.requester_name} ${request.organization} ${request.resource} ${request.email}`;
    return haystack.toLowerCase().includes(query.toLowerCase());
  }), [kinds, query, rows, statuses]);

  const paged = usePaged(visible, 12, `${query}|${kinds.join()}|${statuses.join()}`);

  const pending = rows.filter(request => request.effective_status === "pending");
  const active = rows.filter(request => request.effective_status === "approved");
  const expiring = active.filter(request => request.is_expiring);
  const needsVerification = pending.filter(request => request.unverified_domain).length;
  const pendingAction = decide.isPending ? decide.variables?.action : undefined;

  const columns: Array<DataColumn<AccessRequest>> = [
    {
      id: "requester",
      header: "Requester",
      width: "26%",
      sortValue: request => request.requester_name,
      cell: request => <div className="request-identity">
        <Avatar name={request.requester_name}/>
        <span>
          <strong>{request.requester_name}</strong>
          <small>{request.organization || "No organization"}{request.unverified_domain ? " · unverified domain" : ""}</small>
        </span>
      </div>,
    },
    {
      id: "resource",
      header: "Requested access",
      sortValue: request => request.resource,
      cell: request => <><strong>{request.resource}</strong><small>{request.scope_list.join(" · ") || "No scope recorded"}</small></>,
    },
    { id: "kind", header: "Type", nowrap: true, sortValue: request => request.kind, cell: request => <Badge tone={request.kind === "trust_center" ? "purple" : request.kind === "evidence_package" ? "blue" : "neutral"}>{ACCESS_KIND_LABELS[request.kind]}</Badge>, hideBelow: "sm" },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: request => request.effective_status,
      cell: request => <span className="access-status">
        <Badge tone={STATUS_TONE[request.effective_status]}>{STATUS_LABEL[request.effective_status]}</Badge>
        {request.unverified_domain && request.effective_status === "pending"
          && <Tooltip label="Free mail domain with no verified business relationship">
            <Badge tone="red"><ShieldAlert size={12}/> Verify</Badge>
          </Tooltip>}
      </span>,
    },
    {
      id: "expiry",
      header: "Grant",
      nowrap: true,
      sortValue: request => request.days_until_expiry ?? 99999,
      cell: request => request.days_until_expiry === null
        ? <span className="quiet-inline">No grant</span>
        : request.days_until_expiry < 0
          ? <span className="expiry-late">expired</span>
          : <span className={request.is_expiring ? "expiry-soon" : ""}>{request.days_until_expiry}d left</span>,
    },
    { id: "requested", header: "Requested", nowrap: true, sortValue: request => request.requested_at, cell: request => shortDate(request.requested_at), hideBelow: "md" },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: request => <Menu label={`Actions for ${request.requester_name}`} actions={[
        { id: "open", label: "Open request", onSelect: () => setSelectedId(request.id) },
        { id: "approve", label: request.can.approve.allowed ? "Approve for 30 days" : `Approve: ${request.can.approve.reason}`,
          icon: <ThumbsUp size={15}/>, disabled: !request.can.approve.allowed,
          onSelect: () => decide.mutate({ id: request.id, action: "approve", body: { days: 30 } }) },
        { id: "deny", label: request.can.deny.allowed ? "Deny with reason" : `Deny: ${request.can.deny.reason}`,
          icon: <ThumbsDown size={15}/>, tone: "danger", disabled: !request.can.deny.allowed,
          onSelect: () => { setDenying(request); setDenyNote(""); } },
        { id: "revoke", label: request.can.revoke.allowed ? "Revoke access" : `Revoke: ${request.can.revoke.reason}`,
          icon: <Undo2 size={15}/>, disabled: !request.can.revoke.allowed,
          onSelect: () => decide.mutate({ id: request.id, action: "revoke" }) },
      ]}/>,
    },
  ];

  return <Page className="access-page">
    <PageHeader
      eyebrow="Customer trust"
      title="Access requests"
      description="Who is asking for private documents, and what they were granted. Every approval is scoped and time limited."
    />

    {requests.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load access requests</strong><small>{requests.error instanceof AppApiError ? requests.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => requests.refetch()} loading={requests.isFetching}>Retry</Button>
    </Card>}

    <div className="kpi-grid">
      <KpiTile feature label="Pending review" value={requests.isPending ? <Skeleton width={54} height={34}/> : pending.length} icon={<Inbox size={15}/>}
        hint={needsVerification ? `${needsVerification} need${needsVerification === 1 ? "s" : ""} identity verification` : pending.length ? "Awaiting a decision" : "Nothing waiting"}/>
      <KpiTile label="Active grants" value={active.length} icon={<LockKeyhole size={15}/>} hint="Currently valid" tone="green"/>
      <KpiTile label="Expiring soon" value={expiring.length} icon={<CalendarClock size={15}/>} hint="Within 7 days" tone={expiring.length ? "amber" : "green"}/>
      <KpiTile label="Denied or revoked" value={rows.filter(item => item.effective_status === "denied" || item.effective_status === "revoked").length} icon={<ThumbsDown size={15}/>} hint="Decision on record" tone="neutral"/>
    </div>

    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search requester, company, or resource"/>
        <MultiSelectFilter label="Type" options={Object.values(ACCESS_KIND_LABELS)} selected={kinds} onChange={setKinds}/>
        <MultiSelectFilter label="Status" options={Object.values(STATUS_LABEL)} selected={statuses} onChange={setStatuses}/>
      </div>
      {requests.isPending
        ? <div className="policy-loading"><SkeletonText lines={6}/></div>
        : <DataTable
            caption="Access requests"
            columns={columns}
            rows={paged.pageItems}
            rowKey={request => String(request.id)}
            onRowClick={request => setSelectedId(request.id)}
            empty={<EmptyState icon={<Inbox size={26}/>} title="No requests match" copy="Clear the filters to see every access request."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="requests" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.requester_name ?? "Access request"} width={620}>
      {selected && <div className="request-detail home-drawer">
        <div className="drawer-meta">
          <Badge tone={STATUS_TONE[selected.effective_status]}>{STATUS_LABEL[selected.effective_status]}</Badge>
          <Badge tone="purple">{ACCESS_KIND_LABELS[selected.kind]}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>

        {selected.unverified_domain && <Card className="control-note">
          <ShieldAlert size={17}/>
          <span>
            <strong>The contact address is on a free mail domain</strong>
            <small>Confirm the business relationship out of band before approving. Approvals are scoped and expire, but they still hand over real documents.</small>
          </span>
        </Card>}

        <section className="request-section" aria-label="Request details">
        <dl className="detail-list">
          <div><dt>Organization</dt><dd>{selected.organization || "Not recorded"}</dd></div>
          <div><dt>Contact</dt><dd><span className="request-email"><Mail size={13}/> {selected.email}</span></dd></div>
          <div><dt>Requested</dt><dd>{shortDate(selected.requested_at)}</dd></div>
          <div><dt>Decision</dt><dd>{selected.decided_by_name ? `${selected.decided_by_name} on ${shortDate(selected.decided_at)}` : "Not decided"}</dd></div>
          <div><dt>Grant expires</dt><dd>{shortDate(selected.expires_at)}</dd></div>
        </dl>
        </section>

        <section className="request-section">
        <h3>Requested scope</h3>
        {selected.scope_list.length === 0
          ? <p className="quiet-empty">No scope was recorded with this request.</p>
          : selected.scope_list.map(item => <div className="simple-row" key={item}><LockKeyhole size={16}/><span>{item}</span></div>)}
        </section>

        <section className="request-section">
        <h3>Requester note</h3>
        <p className="request-quote">{selected.note || "No note provided."}</p>
        </section>

        {selected.decision_note && <section className="request-section">
          <h3>Decision note</h3>
          <p className="request-quote">{selected.decision_note}</p>
        </section>}

        {selected.can.approve.allowed && <div className="access-decision">
          <div className="control-field"><span className="control-field__label">Grant length</span>
            <SegmentedControl label="Grant length" value={grantDays} onChange={setGrantDays} options={GRANT_OPTIONS}/>
            <small className="home-field-hint">The grant expires on its own after this many days.</small>
          </div>
          <div className="sticky-drawer-actions">
            <Button variant="danger" disabled={decide.isPending} onClick={() => { setDenying(selected); setDenyNote(""); }}>
              <ThumbsDown size={15}/> Deny
            </Button>
            <Button variant="primary" disabled={decide.isPending} loading={pendingAction === "approve"}
              onClick={() => decide.mutate({ id: selected.id, action: "approve", body: { days: Number(grantDays) } })}>
              <ThumbsUp size={15}/> Approve for {grantDays} days
            </Button>
          </div>
        </div>}

        {selected.can.revoke.allowed && <div className="sticky-drawer-actions">
          <Button variant="danger" disabled={decide.isPending} loading={pendingAction === "revoke"}
            onClick={() => decide.mutate({ id: selected.id, action: "revoke" })}>
            <Undo2 size={15}/> Revoke access
          </Button>
        </div>}

        {!actorCan(session.data, "access:approve") && <p className="quiet-empty">
          Your role can view requests but not decide them. An approver or admin must review.
        </p>}
      </div>}
    </Drawer>

    <Modal
      open={Boolean(denying)}
      onClose={() => setDenying(null)}
      title={`Deny ${denying?.requester_name ?? "request"}?`}
      description="A denial must say why, so the decision stands up to review later."
      footer={<>
        <Button onClick={() => setDenying(null)}>Cancel</Button>
        <Button variant="danger" disabled={!denyNote.trim() || decide.isPending} loading={pendingAction === "deny"}
          onClick={() => denying && decide.mutate({ id: denying.id, action: "deny", body: { note: denyNote } })}>
          Deny with reason
        </Button>
      </>}
    >
      <div className="form-grid">
        <label>Why is this being denied?<textarea value={denyNote} rows={4}
          onChange={event => setDenyNote(event.target.value)}
          placeholder="e.g. Unverified requester on a free mail domain with no business relationship."/>
          <small className="home-field-hint">Required. The reason is recorded on the request and shown to later reviewers.</small></label>
      </div>
    </Modal>
  </Page>;
}
