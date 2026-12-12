import { cloneElement, useEffect, useId, useMemo, useState } from "react";
import type { ReactElement } from "react";
import { actorCan } from "../lib/permissions";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BadgeCheck, Ban, CheckCircle2, CircleAlert, Clock, EyeOff, FileCheck2, Files, FileSignature, Globe2, Info,
  KeyRound, Library, Link2, PenLine, Plus, ShieldCheck, Trash2, TriangleAlert, Undo2, UserCheck, X, XCircle,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, deselectTrustItem, fetchSession, fetchTrustCandidates, fetchTrustCenter,
  fetchTrustPublic, selectTrustItem, TRUST_KIND_LABELS, TRUST_SLUG_MAX, trustAction, trustQueryKeys,
  trustSlugProblem, updateTrustCenter,
} from "../lib/appApi";
import type { TrustItem } from "../lib/appApi";
import {
  approveTrustAccessRequest,
  denyTrustAccessRequest,
  fetchTrustAccessRequests,
  fetchTrustNda,
  revokeTrustAccessRequest,
  TRUST_ACCESS_STATUS_LABELS,
  trustAccessQueryKeys,
  updateTrustNda,
} from "../lib/trustAccessApi";
import type {
  ApproveAccessRequestResult,
  TrustAccessRequest,
  TrustAccessRequestStatus,
} from "../lib/trustAccessApi";
import {
  Badge, Button, Card, CopyButton, Drawer, EmptyState, KpiTile, Modal, Page, PageHeader, SegmentedControl,
  Skeleton, SkeletonText, Switch, Tabs, useToast,
} from "../components/ui";
import { TrustHero, TrustSections } from "../components/TrustPublicContent";
import { PRODUCT_NAME } from "../lib/brand";

const KIND_ICON = {
  framework: <ShieldCheck size={16}/>,
  document: <Files size={16}/>,
  answer: <Library size={16}/>,
  subprocessor: <FileCheck2 size={16}/>,
} as const;

const KIND_ORDER: Array<TrustItem["kind"]> = ["framework", "document", "answer", "subprocessor"];

const REQUEST_STATUS_TONE: Record<TrustAccessRequestStatus, "amber" | "green" | "red" | "neutral"> = {
  pending: "amber",
  approved: "green",
  denied: "red",
  revoked: "neutral",
};

const EXPIRY_DAY_OPTIONS = [7, 14, 30, 60, 90] as const;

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

function shortDate(value: string | null | undefined) {
  if (!value) return "Not set";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function TrustCenterPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState("preview");
  const [editing, setEditing] = useState(false);
  const [adding, setAdding] = useState(false);
  const [addKind, setAddKind] = useState<TrustItem["kind"]>("answer");
  const [addRef, setAddRef] = useState("");
  const [copy, setCopy] = useState({ headline: "", intro: "", contact_email: "", request_access_note: "" });
  const [addressing, setAddressing] = useState(false);
  const [slugDraft, setSlugDraft] = useState("");
  const [slugError, setSlugError] = useState("");
  const [confirming, setConfirming] = useState<"unpublish" | "address" | null>(null);
  const [requestStatusFilter, setRequestStatusFilter] = useState<"all" | TrustAccessRequestStatus>("all");
  const [ndaDraft, setNdaDraft] = useState({ title: "", body: "", require_nda: true });
  const [ndaInitialized, setNdaInitialized] = useState(false);
  const [approvingRequest, setApprovingRequest] = useState<TrustAccessRequest | null>(null);
  const [approveExpiresDays, setApproveExpiresDays] = useState(14);
  const [approveMaxDownloads, setApproveMaxDownloads] = useState(25);
  const [approveNote, setApproveNote] = useState("");
  const [denyingRequest, setDenyingRequest] = useState<TrustAccessRequest | null>(null);
  const [denyNote, setDenyNote] = useState("");
  const [revokingRequest, setRevokingRequest] = useState<TrustAccessRequest | null>(null);
  const [revokeNote, setRevokeNote] = useState("");
  const [issuedShare, setIssuedShare] = useState<{
    result: ApproveAccessRequestResult;
    requesterName: string;
    company: string;
  } | null>(null);

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const config = useQuery({ queryKey: trustQueryKeys.trustCenter, queryFn: fetchTrustCenter });
  const page = useQuery({ queryKey: trustQueryKeys.trustPublic, queryFn: fetchTrustPublic });
  const candidates = useQuery({ queryKey: trustQueryKeys.trustCandidates, queryFn: fetchTrustCandidates });

  const canReadAccess = actorCan(session.data, "trust_center:read");
  const canWriteAccess = actorCan(session.data, "trust_center:write");
  const accessTabActive = tab === "access" && canReadAccess;
  const activeStatusParam = requestStatusFilter === "all" ? undefined : requestStatusFilter;

  const ndaQuery = useQuery({
    queryKey: trustAccessQueryKeys.nda,
    queryFn: fetchTrustNda,
    enabled: accessTabActive,
  });
  const requestsQuery = useQuery({
    queryKey: trustAccessQueryKeys.requests(activeStatusParam),
    queryFn: () => fetchTrustAccessRequests(activeStatusParam),
    enabled: canReadAccess,
    retry: false,
  });

  const record = config.data?.trust_center ?? null;
  const publicPage = page.data?.page ?? null;
  const nda = ndaQuery.data?.nda ?? null;
  const accessRequests = requestsQuery.data?.requests ?? [];

  useEffect(() => {
    if (record) {
      setCopy({
        headline: record.headline,
        intro: record.intro,
        contact_email: record.contact_email,
        request_access_note: record.request_access_note,
      });
    }
  }, [record?.revision, record?.headline, record?.intro]);

  useEffect(() => {
    if (nda) {
      setNdaDraft({
        title: nda.title,
        body: nda.body,
        require_nda: nda.require_nda,
      });
      setNdaInitialized(true);
    }
  }, [nda?.version, nda?.body_sha256, nda?.require_nda, nda?.title]);

  const docTitleById = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of record?.items ?? []) {
      if (item.kind === "document") map.set(item.ref_id, item.title);
    }
    for (const doc of candidates.data?.documents ?? []) {
      if (!map.has(doc.id)) map.set(doc.id, doc.title);
    }
    return map;
  }, [record?.items, candidates.data?.documents]);

  const refreshAccess = () => {
    void queryClient.invalidateQueries({ queryKey: trustAccessQueryKeys.nda });
    void queryClient.invalidateQueries({ queryKey: ["app", "trust-center", "access-requests"] });
  };

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: trustQueryKeys.trustCenter });
    void queryClient.invalidateQueries({ queryKey: trustQueryKeys.trustPublic });
    void queryClient.invalidateQueries({ queryKey: trustQueryKeys.trustCandidates });
  };
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const save = useMutation({
    mutationFn: () => updateTrustCenter(copy),
    onSuccess: () => {
      refresh();
      setEditing(false);
      toast.push({
        title: "Page copy saved",
        body: "Publish again to put the change in front of customers.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const select = useMutation({
    mutationFn: () => selectTrustItem(addKind, addRef),
    onSuccess: result => {
      refresh();
      setAdding(false);
      setAddRef("");
      toast.push({
        title: "Added to the page",
        body: `${result.trust_center.item_count} item(s) selected.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const deselect = useMutation({
    mutationFn: (itemId: number) => deselectTrustItem(itemId),
    onSuccess: () => { refresh(); toast.push({ title: "Removed from the page", tone: "success" }); },
    onError: failed,
  });

  const saveSlug = useMutation({
    mutationFn: (slug: string | null) => updateTrustCenter({ slug }),
    onSuccess: result => {
      refresh();
      setAddressing(false);
      const updated = result.trust_center;
      toast.push(updated.slug
        ? {
          title: "Public address saved",
          body: updated.is_published
            ? `Customers can open /trust/${updated.slug} without signing in.`
            : `/trust/${updated.slug} answers once the Trust Center is published.`,
          tone: "success",
        }
        : { title: "Public address removed", body: "The page has no public link until a new address is set.", tone: "success" });
    },
    // Shown beside the field rather than as a toast: the fix is in the field.
    onError: error => setSlugError(error instanceof AppApiError ? error.message : "The address could not be saved"),
  });

  const act = useMutation({
    mutationFn: (action: "publish" | "unpublish") => trustAction(action),
    onSuccess: (result, action) => {
      refresh();
      const updated = result.trust_center;
      toast.push({
        title: action === "publish" ? `Published revision ${updated.revision}` : "Trust Center taken down",
        body: action === "publish"
          ? `${updated.item_count - updated.withheld_count} item(s) live, ${updated.withheld_count} withheld.`
          : "Nothing is public until it is published again.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const saveNda = useMutation({
    mutationFn: () => updateTrustNda({
      title: ndaDraft.title.trim(),
      body: ndaDraft.body.trim(),
      require_nda: ndaDraft.require_nda,
    }),
    onSuccess: result => {
      refreshAccess();
      toast.push({
        title: `Clickwrap NDA saved (version ${result.nda.version})`,
        body: result.nda.require_nda
          ? "Buyers must accept this agreement before submitting document requests."
          : "NDA acceptance is currently optional for public document requests.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const approveRequestMutation = useMutation({
    mutationFn: (req: TrustAccessRequest) => approveTrustAccessRequest(req.id, {
      expires_days: approveExpiresDays,
      max_downloads: approveMaxDownloads,
      note: approveNote.trim(),
    }),
    onSuccess: (result, req) => {
      refreshAccess();
      setApprovingRequest(null);
      setApproveNote("");
      setIssuedShare({
        result,
        requesterName: req.requester_name,
        company: req.company,
      });
      toast.push({
        title: "Access request approved",
        body: "Copy the one-time share link below and send it to the buyer.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const denyRequestMutation = useMutation({
    mutationFn: (req: TrustAccessRequest) => denyTrustAccessRequest(req.id, denyNote.trim()),
    onSuccess: () => {
      refreshAccess();
      setDenyingRequest(null);
      setDenyNote("");
      toast.push({
        title: "Access request denied",
        tone: "success",
      });
    },
    onError: failed,
  });

  const revokeRequestMutation = useMutation({
    mutationFn: (req: TrustAccessRequest) => revokeTrustAccessRequest(req.id, revokeNote.trim()),
    onSuccess: () => {
      refreshAccess();
      setRevokingRequest(null);
      setRevokeNote("");
      toast.push({
        title: "Document access revoked",
        body: "All active share links for this request have been invalidated immediately.",
        tone: "success",
      });
    },
    onError: failed,
  });

  if (config.isError) {
    return <Page className="trust-page tr-page"><PageHeader eyebrow="Customer trust" title="Trust Center"/>
      <Card className="policy-error">
        <CircleAlert size={18}/>
        <span><strong>Could not load the Trust Center</strong><small>
          {config.error instanceof AppApiError ? config.error.message : "The API did not respond."}
        </small></span>
        <Button size="sm" loading={config.isFetching} onClick={() => config.refetch()}>Retry</Button>
      </Card>
    </Page>;
  }

  const withheld = (record?.items ?? []).filter(item => item.withheld);
  const live = (record?.items ?? []).filter(item => !item.withheld);
  const candidateOptions = addKind === "framework"
    ? (candidates.data?.frameworks ?? []).map(item => ({ id: item.id, label: `${item.name} ${item.version}`.trim() }))
    : addKind === "document"
      ? (candidates.data?.documents ?? []).map(item => ({ id: item.id, label: `${item.title} · ${item.category}` }))
      : addKind === "answer"
        ? (candidates.data?.answers ?? []).map(item => ({ id: item.id, label: item.question }))
        : (candidates.data?.subprocessors ?? []).map(item => ({ id: item.id, label: item.name }));

  const pendingAct = act.isPending ? act.variables : null;
  const readyCount = (candidates.data?.frameworks.length ?? 0) + (candidates.data?.documents.length ?? 0)
    + (candidates.data?.answers.length ?? 0) + (candidates.data?.subprocessors.length ?? 0);

  const publicPath = record?.slug ? `/trust/${record.slug}` : null;
  const publicUrl = publicPath ? `${window.location.origin}${publicPath}` : null;
  const slugProblem = slugDraft ? trustSlugProblem(slugDraft) : "";
  const slugMessage = slugError || slugProblem;
  const openAddress = () => {
    setSlugDraft(record?.slug ?? "");
    setSlugError("");
    setAddressing(true);
  };

  return <Page className="trust-page tr-page">
    <PageHeader
      eyebrow="Customer trust"
      title="Trust Center"
      description="The public page is recomputed from live records on every request. An item whose record stops holding up is withheld automatically."
      actions={<>
        <Button disabled={!record?.can.edit.allowed} onClick={() => setEditing(true)}><PenLine size={16}/> Edit copy</Button>
        {record?.is_published
          ? <Button disabled={!record.can.unpublish.allowed} loading={pendingAct === "unpublish"} onClick={() => setConfirming("unpublish")}>
            <Undo2 size={16}/> Take down
          </Button>
          : null}
        <Button variant="primary" disabled={!record?.can.publish.allowed} loading={pendingAct === "publish"} onClick={() => act.mutate("publish")}>
          <Globe2 size={16}/> {record?.is_published ? "Publish changes" : "Publish"}
        </Button>
      </>}
    />

    {record && !record.can.publish.allowed && <p className="tr-gate"><Info size={14} aria-hidden="true"/><span>{record.can.publish.reason}</span></p>}

    {config.isLoading && <div className="kpi-row tr-kpis" aria-hidden="true">
      {[0, 1, 2, 3].map(index => <Card key={index} className="tr-skeleton-tile"><Skeleton width="45%"/><Skeleton width="60%" height={28}/><Skeleton width="70%"/></Card>)}
    </div>}

    {record && <>
      <section className="kpi-row tr-kpis">
        <KpiTile label="Published" value={record.is_published ? `Revision ${record.revision}` : "Not published"}
          hint={record.published_at
            ? `by ${record.published_by_name ?? "an approver"} on ${shortDate(record.published_at)}`
            : "nothing is public yet"}
          icon={<Globe2 size={15}/>} tone={record.is_published ? "green" : "neutral"}/>
        <KpiTile label="Live on the page" value={live.length} hint={`of ${record.item_count} selected`}
          icon={<BadgeCheck size={15}/>} tone="blue"/>
        <KpiTile label="Withheld" value={withheld.length} hint="record no longer supports the claim"
          icon={<EyeOff size={15}/>} tone={withheld.length ? "amber" : "green"}/>
        <KpiTile label="Ready to select" value={readyCount} hint="records fit to publish" icon={<Plus size={15}/>} tone="purple"/>
      </section>

      {withheld.length > 0 && <Card className="withheld-notice">
        <span className="withheld-notice__icon"><TriangleAlert size={17}/></span>
        <div>
          <strong>{withheld.length} selected item(s) are not being shown to customers</strong>
          <ul>
            {withheld.map(item => <li key={item.id}>
              <span>{TRUST_KIND_LABELS[item.kind]} · {item.title}</span>
              <small>{item.withheld_reason}</small>
            </li>)}
          </ul>
        </div>
      </Card>}

      <Card className="tr-address">
        <span className="tr-address__icon" aria-hidden="true"><Link2 size={17}/></span>
        <div className="tr-address__copy">
          <strong>Public address</strong>
          {publicUrl && publicPath
            ? <>
              <a className="tr-address__url" href={publicPath} target="_blank" rel="noopener noreferrer">{publicUrl}</a>
              <small>{record.is_published
                ? "Anyone with this link can read the published page without signing in."
                : "The link shows a not found page until the Trust Center is published."}</small>
            </>
            : <small>No address yet. Choose one to share the page with customers, who open it without signing in.</small>}
        </div>
        <div className="tr-address__actions">
          {publicUrl && <CopyButton value={publicUrl} label="Copy link"/>}
          <Button size="sm" disabled={!record.can.edit.allowed} onClick={openAddress}>
            {record.slug ? "Change address" : "Set address"}
          </Button>
        </div>
      </Card>

      <Tabs active={tab} onChange={setTab} items={[
        { id: "preview", label: "Public preview" },
        { id: "selection", label: "What is published", count: record.item_count },
        ...(canReadAccess ? [{
          id: "access",
          label: "Access requests & NDA",
          ...(requestsQuery.data && requestStatusFilter === "all"
            ? { count: accessRequests.filter(item => item.status === "pending").length }
            : {}),
        }] : []),
      ]}/>

      {tab === "selection" && <div className="trust-selection">
        <div className="tr-selection-bar">
          <p>Only records that are fit to publish can be selected. Anything that stops holding up is withheld on the next request.</p>
          <Button variant="primary" disabled={!record.can.select.allowed} onClick={() => setAdding(true)}>
            <Plus size={16}/> Add to the page
          </Button>
        </div>
        <div className="tr-selection-grid">
          {KIND_ORDER.map(kind => {
            const items = record.items.filter(item => item.kind === kind);
            return <Card key={kind} className="tr-panel tr-selection-card">
              <header className="tr-panel__head">
                <span className="tr-panel__icon">{KIND_ICON[kind]}</span>
                <div><h3>{TRUST_KIND_LABELS[kind]}s <Badge>{items.length}</Badge></h3></div>
              </header>
              {items.length === 0
                ? <p className="quiet-line">Nothing selected.</p>
                : <div className="tr-rows">{items.map(item => <div className={item.withheld ? "simple-row is-withheld" : "simple-row"} key={item.id}>
                  <span>
                    <strong>{item.title}</strong>
                    <small>{item.withheld ? item.withheld_reason : item.detail || item.subtitle}</small>
                  </span>
                  {item.withheld && <Badge tone="amber"><EyeOff size={12}/> Withheld</Badge>}
                  <Button size="sm" variant="ghost" disabled={!record.can.select.allowed}
                    loading={deselect.isPending && deselect.variables === item.id}
                    onClick={() => deselect.mutate(item.id)}>
                    <Trash2 size={14}/> Remove
                  </Button>
                </div>)}</div>}
            </Card>;
          })}
        </div>
      </div>}

      {tab === "preview" && <section className="trust-preview" aria-label="Public page preview">
        <div className="trust-preview__chrome" aria-hidden="true">
          <span className="trust-preview__dots"><i/><i/><i/></span>
          <span className="trust-preview__label">Public page preview</span>
          <span className={publicPage?.published ? "trust-preview__state is-live" : "trust-preview__state"}>
            {publicPage?.published ? "Live" : "Offline"}
          </span>
        </div>
        {page.isLoading && <div className="trust-content"><SkeletonText lines={6}/></div>}
        {publicPage && !publicPage.published
          ? <EmptyState icon={<Globe2 size={22}/>} title="Nothing is public yet"
            copy="Select what to show, then publish. Until then a visitor sees no claims at all."/>
          : publicPage && <>
            <TrustHero brand={PRODUCT_NAME} page={publicPage}/>
            <TrustSections page={publicPage}/>
          </>}
      </section>}

      {tab === "access" && canReadAccess && <div style={{ display: "grid", gap: 18 }}>
        {issuedShare && <Card
          role="status"
          style={{
            display: "grid",
            gap: 12,
            padding: "18px 20px",
            borderRadius: "var(--radius-lg)",
            borderColor: "color-mix(in srgb, var(--green) 40%, var(--line))",
            background: "var(--green-soft)",
          }}
        >
          <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <KeyRound size={18} style={{ color: "var(--green-ink)", flex: "none" }} aria-hidden="true"/>
              <div>
                <strong style={{ display: "block", fontSize: "var(--text-base)", color: "var(--ink)" }}>
                  One-time buyer share link for {issuedShare.requesterName} ({issuedShare.company})
                </strong>
                <small style={{ color: "var(--ink-2)", fontSize: "var(--text-xs)" }}>
                  Expires {shortDate(issuedShare.result.expires_at)}. Copy and share this link now: the raw token is shown only once and cannot be retrieved after you close this notice.
                </small>
              </div>
            </div>
            <Button size="sm" variant="ghost" aria-label="Dismiss share link" onClick={() => setIssuedShare(null)}>
              <X size={15}/>
            </Button>
          </div>
          {issuedShare.result.share_path
            ? <div style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              flexWrap: "wrap",
              padding: "10px 12px",
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--line)",
              background: "var(--surface)",
            }}>
              <code style={{ fontSize: "var(--text-xs)", wordBreak: "break-all", color: "var(--ink)", flex: 1 }}>
                {`${window.location.origin}${issuedShare.result.share_path}`}
              </code>
              <CopyButton
                value={`${window.location.origin}${issuedShare.result.share_path}`}
                label="Copy share link"
              />
            </div>
            : <div style={{
              display: "grid",
              gap: 8,
              padding: "10px 12px",
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--line)",
              background: "var(--surface)",
            }}>
              <small style={{ color: "var(--amber-ink)", fontWeight: 600 }}>
                Set a public Trust Center address above so buyers can redeem this link at /trust/your-slug?share=TOKEN.
              </small>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                <code style={{ fontSize: "var(--text-xs)", wordBreak: "break-all", color: "var(--ink)", flex: 1 }}>
                  {issuedShare.result.share_token}
                </code>
                <CopyButton value={issuedShare.result.share_token} label="Copy token"/>
              </div>
            </div>}
        </Card>}

        <Card className="tr-panel" style={{ display: "grid", gap: 16, padding: "20px 22px", borderRadius: "var(--radius-lg)" }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <span className="tr-panel__icon"><UserCheck size={16}/></span>
              <div>
                <h2 style={{ margin: 0, fontSize: "var(--text-lg)", fontWeight: 700, letterSpacing: "-0.02em" }}>
                  Buyer access requests
                </h2>
                <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                  Review requests submitted from the public Trust Center, issue expiring share links, or revoke active tokens.
                </small>
              </div>
            </div>
            <SegmentedControl
              label="Filter access requests by status"
              value={requestStatusFilter}
              onChange={setRequestStatusFilter}
              options={[
                { id: "all", label: "All" },
                { id: "pending", label: "Pending" },
                { id: "approved", label: "Approved" },
                { id: "denied", label: "Denied" },
                { id: "revoked", label: "Revoked" },
              ]}
            />
          </div>

          {requestsQuery.isLoading && <SkeletonText lines={4}/>}
          {requestsQuery.isError && <div className="policy-error" role="alert">
            <CircleAlert size={18}/>
            <span>
              <strong>Could not load access requests</strong>
              <small>{requestsQuery.error instanceof AppApiError ? requestsQuery.error.message : "The API did not respond."}</small>
            </span>
            <Button size="sm" loading={requestsQuery.isFetching} onClick={() => requestsQuery.refetch()}>Retry</Button>
          </div>}
          {!requestsQuery.isLoading && !requestsQuery.isError && accessRequests.length === 0 && <EmptyState
            icon={<UserCheck size={22}/>}
            title={requestStatusFilter === "all" ? "No buyer access requests yet" : `No ${requestStatusFilter} requests`}
            copy={requestStatusFilter === "all"
              ? "When a buyer requests private documents on your public Trust Center, their request and NDA acceptance record appear here."
              : "Switch the filter above to view requests in other states."}
          />}
          {!requestsQuery.isLoading && !requestsQuery.isError && accessRequests.length > 0 && <div style={{ display: "grid", gap: 10 }}>
            {accessRequests.map(req => {
              const latestActiveToken = req.tokens.find(tok => tok.revoked_at === null);
              return <div
                key={req.id}
                style={{
                  display: "grid",
                  gap: 10,
                  padding: "14px 16px",
                  border: "1px solid var(--line)",
                  borderRadius: "var(--radius-md)",
                  background: "var(--surface)",
                }}
              >
                <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
                  <div style={{ display: "grid", gap: 3, minWidth: 0 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <strong style={{ fontSize: "var(--text-base)", color: "var(--ink)" }}>
                        {req.company}
                      </strong>
                      <Badge tone={REQUEST_STATUS_TONE[req.status]}>
                        {TRUST_ACCESS_STATUS_LABELS[req.status]}
                      </Badge>
                      {req.nda_accepted_at
                        ? <Badge tone="green">
                          <CheckCircle2 size={12} aria-hidden="true"/> NDA accepted{req.nda_version !== null ? ` (v${req.nda_version})` : ""}
                        </Badge>
                        : <Badge tone="neutral">No NDA accepted</Badge>}
                    </div>
                    <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                      {req.requester_name} ({req.requester_email}) · Requested {shortDate(req.created_at)}
                    </small>
                  </div>

                  {canWriteAccess && <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    {req.status === "pending" && <>
                      <Button
                        size="sm"
                        variant="primary"
                        onClick={() => {
                          setApproveExpiresDays(14);
                          setApproveMaxDownloads(25);
                          setApproveNote("");
                          setApprovingRequest(req);
                        }}
                      >
                        <CheckCircle2 size={14} aria-hidden="true"/> Approve
                      </Button>
                      <Button
                        size="sm"
                        onClick={() => {
                          setDenyNote("");
                          setDenyingRequest(req);
                        }}
                      >
                        <XCircle size={14} aria-hidden="true"/> Deny
                      </Button>
                    </>}
                    {req.status === "approved" && <Button
                      size="sm"
                      variant="danger"
                      onClick={() => {
                        setRevokeNote("");
                        setRevokingRequest(req);
                      }}
                    >
                      <Ban size={14} aria-hidden="true"/> Revoke access
                    </Button>}
                  </div>}
                </div>

                {req.reason && <p style={{ margin: 0, color: "var(--ink-2)", fontSize: "var(--text-sm)", lineHeight: 1.5 }}>
                  {req.reason}
                </p>}

                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)", fontWeight: 600 }}>
                    Requested documents:
                  </small>
                  {req.requested_document_ids.map(docId => <Badge key={docId} tone="blue">
                    <Files size={11} aria-hidden="true"/> {docTitleById.get(docId) ?? docId}
                  </Badge>)}
                </div>

                {(req.decided_at || latestActiveToken) && <div style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 12,
                  flexWrap: "wrap",
                  paddingTop: 8,
                  borderTop: "1px solid var(--line)",
                  fontSize: "var(--text-xs)",
                  color: "var(--muted)",
                }}>
                  {req.decided_at && <span>
                    {TRUST_ACCESS_STATUS_LABELS[req.status]} by {req.decided_by_name ?? "an operator"} on {shortDate(req.decided_at)}
                    {req.decision_note ? `: ${req.decision_note}` : ""}
                  </span>}
                  {req.status === "approved" && latestActiveToken && <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                    <Clock size={12} aria-hidden="true"/>
                    Active link expires {shortDate(latestActiveToken.expires_at)} ({latestActiveToken.download_count}/{latestActiveToken.max_downloads} downloads)
                  </span>}
                </div>}
              </div>;
            })}
          </div>}
        </Card>

        <Card className="tr-panel" style={{ display: "grid", gap: 16, padding: "20px 22px", borderRadius: "var(--radius-lg)" }}>
          <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <span className="tr-panel__icon"><FileSignature size={16}/></span>
              <div>
                <h2 style={{ margin: 0, fontSize: "var(--text-lg)", fontWeight: 700, letterSpacing: "-0.02em" }}>
                  Clickwrap NDA settings
                </h2>
                <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                  Configure the confidentiality agreement buyers review and accept before requesting private documents.
                </small>
              </div>
            </div>
            {nda && <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <Badge tone={nda.is_default ? "neutral" : "blue"}>
                {nda.is_default ? "Default template (v0)" : `Version ${nda.version}`}
              </Badge>
              <Badge tone="neutral">
                <span title={`SHA-256: ${nda.body_sha256}`}>SHA-256: {nda.body_sha256.slice(0, 12)}...</span>
              </Badge>
            </div>}
          </div>

          {ndaQuery.isLoading && <SkeletonText lines={5}/>}
          {ndaQuery.isError && <div className="policy-error" role="alert">
            <CircleAlert size={18}/>
            <span>
              <strong>Could not load clickwrap NDA</strong>
              <small>{ndaQuery.error instanceof AppApiError ? ndaQuery.error.message : "The API did not respond."}</small>
            </span>
            <Button size="sm" loading={ndaQuery.isFetching} onClick={() => ndaQuery.refetch()}>Retry</Button>
          </div>}
          {nda && ndaInitialized && <form
            className="form-grid tr-form"
            onSubmit={event => {
              event.preventDefault();
              if (canWriteAccess && ndaDraft.title.trim() && ndaDraft.body.trim()) saveNda.mutate();
            }}
          >
            <div className="tr-field span-2">
              <Switch
                checked={ndaDraft.require_nda}
                onChange={checked => setNdaDraft(current => ({ ...current, require_nda: checked }))}
                disabled={!canWriteAccess}
                label="Require clickwrap NDA acceptance"
                description="When enabled, buyers must accept this agreement before submitting a document access request."
              />
            </div>
            <Field span label="NDA title" hint="Displayed at the top of the buyer confidentiality dialog.">
              <input
                value={ndaDraft.title}
                maxLength={200}
                disabled={!canWriteAccess}
                onChange={event => setNdaDraft(current => ({ ...current, title: event.target.value }))}
              />
            </Field>
            <Field
              span
              label="NDA body"
              hint="Each save creates a new immutable version and updates the SHA-256 fingerprint. Prior buyer acceptances keep the version and hash they signed."
            >
              <textarea
                rows={9}
                disabled={!canWriteAccess}
                value={ndaDraft.body}
                onChange={event => setNdaDraft(current => ({ ...current, body: event.target.value }))}
              />
            </Field>
            <div
              className="span-2"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 12,
                flexWrap: "wrap",
              }}
            >
              <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                {nda.updated_at
                  ? `Last updated ${shortDate(nda.updated_at)} · Full SHA-256: ${nda.body_sha256}`
                  : `Using ${PRODUCT_NAME} default template · SHA-256: ${nda.body_sha256}`}
              </small>
              {canWriteAccess
                ? <Button
                  variant="primary"
                  type="submit"
                  disabled={!ndaDraft.title.trim() || !ndaDraft.body.trim()}
                  loading={saveNda.isPending}
                >
                  Save NDA
                </Button>
                : <small style={{ color: "var(--muted)" }}>Your role cannot edit the Trust Center NDA.</small>}
            </div>
          </form>}
        </Card>
      </div>}
    </>}

    <Drawer open={editing} onClose={() => setEditing(false)} title="Trust Center copy" width={640}>
      <div className="tr-detail trust-copy">
        <p className="tr-detail__lede">This copy frames the public page. The claims under it are always recomputed from live records.</p>
        <div className="form-grid tr-form">
          <Field span label="Headline" hint="Required. Shown as the page title.">
            <input value={copy.headline} onChange={event => setCopy({ ...copy, headline: event.target.value })}/>
          </Field>
          <Field span label="Introduction">
            <textarea rows={4} value={copy.intro}
              onChange={event => setCopy({ ...copy, intro: event.target.value })}/>
          </Field>
          <Field span label="Contact address" hint="Where customers send security questions.">
            <input value={copy.contact_email}
              onChange={event => setCopy({ ...copy, contact_email: event.target.value })}/>
          </Field>
          <Field span label="Note about requesting private documents">
            <textarea rows={3} value={copy.request_access_note}
              onChange={event => setCopy({ ...copy, request_access_note: event.target.value })}/>
          </Field>
        </div>
        <div className="sticky-drawer-actions">
          <small className="quiet-inline tr-reason">Saving does not publish. Publish again to update the public page.</small>
          <Button onClick={() => setEditing(false)}>Cancel</Button>
          <Button variant="primary" disabled={!copy.headline.trim()} loading={save.isPending}
            onClick={() => save.mutate()}>Save copy</Button>
        </div>
      </div>
    </Drawer>

    <Modal
      open={confirming === "unpublish"}
      onClose={() => setConfirming(null)}
      title="Take the Trust Center offline?"
      description="Customers will no longer see anything at the public address until you publish again."
      footer={<>
        <Button onClick={() => setConfirming(null)}>Cancel</Button>
        <Button variant="danger" loading={act.isPending && act.variables === "unpublish"}
          onClick={() => act.mutate("unpublish", { onSettled: () => setConfirming(null) })}>Unpublish</Button>
      </>}
    ><p>Your selected items and copy are kept. Only the public page goes offline.</p></Modal>

    <Modal
      open={confirming === "address"}
      onClose={() => setConfirming(null)}
      title="Remove the public address?"
      description="The current link stops working, so anyone who has it will no longer reach the Trust Center."
      footer={<>
        <Button onClick={() => setConfirming(null)}>Cancel</Button>
        <Button variant="danger" loading={saveSlug.isPending && saveSlug.variables === null}
          onClick={() => saveSlug.mutate(null, { onSettled: () => setConfirming(null) })}>Remove address</Button>
      </>}
    ><p>You can choose a new address later.</p></Modal>

    <Modal open={addressing} onClose={() => setAddressing(false)} title="Public address"
      description="Customers open the Trust Center at this address without signing in. It shows only what is published."
      footer={<>
        {record?.slug && <Button variant="ghost" loading={saveSlug.isPending && saveSlug.variables === null}
          disabled={saveSlug.isPending} onClick={() => setConfirming("address")}>Remove address</Button>}
        <Button onClick={() => setAddressing(false)}>Cancel</Button>
        <Button variant="primary" disabled={!slugDraft || Boolean(slugProblem) || slugDraft === record?.slug}
          loading={saveSlug.isPending && saveSlug.variables !== null}
          onClick={() => saveSlug.mutate(slugDraft)}>Save address</Button>
      </>}>
      <form className="tr-add" onSubmit={event => {
        event.preventDefault();
        if (slugDraft && !slugProblem && slugDraft !== record?.slug) saveSlug.mutate(slugDraft);
      }}>
        <Field label="Address" hint={`3 to ${TRUST_SLUG_MAX} characters: lowercase letters, digits, and hyphens, starting and ending with a letter or digit.`}>
          <input value={slugDraft} placeholder="your-company" maxLength={TRUST_SLUG_MAX} autoComplete="off"
            spellCheck={false} aria-invalid={slugMessage ? true : undefined}
            onChange={event => { setSlugDraft(event.target.value.toLowerCase()); setSlugError(""); }}/>
        </Field>
        <p className="tr-address__preview">
          {window.location.origin}/trust/<strong>{slugDraft || "your-company"}</strong>
        </p>
        <p className="tr-address__problem" aria-live="polite">
          {slugMessage && <><CircleAlert size={15} aria-hidden="true"/><span>{slugMessage}</span></>}
        </p>
        {record?.slug && <p className="tr-form-note">
          <Info size={15} aria-hidden="true"/>
          <span>Changing or removing the address breaks any link already shared with customers.</span>
        </p>}
      </form>
    </Modal>

    <Modal open={adding} onClose={() => setAdding(false)} title="Add to the Trust Center"
      description="Only records that are already fit to publish appear here. A draft document or unapproved answer is not offered."
      footer={<>
        <Button onClick={() => setAdding(false)}>Cancel</Button>
        <Button variant="primary" disabled={!addRef} loading={select.isPending}
          onClick={() => select.mutate()}>Add to the page</Button>
      </>}>
      <div className="tr-add">
        <SegmentedControl label="What to add" value={addKind}
          onChange={value => { setAddKind(value); setAddRef(""); }} options={[
            { id: "framework", label: "Framework" },
            { id: "document", label: "Document" },
            { id: "answer", label: "Answer" },
            { id: "subprocessor", label: "Subprocessor" },
          ]}/>
        <label className="control-field">Record
          <select value={addRef} onChange={event => setAddRef(event.target.value)}>
            <option value="">Choose a record</option>
            {candidateOptions.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}
          </select>
        </label>
        {candidateOptions.length === 0 && <p className="tr-form-note">
          <Info size={15} aria-hidden="true"/>
          <span>
            Nothing of this type is fit to publish yet.
            {addKind === "answer" && " Approve the wording in the answer library first."}
            {addKind === "document" && " Only a current document can be offered to a customer."}
            {addKind === "subprocessor" && " Mark the vendor a subprocessor in the third party register."}
          </span>
        </p>}
        {!actorCan(session.data, "trust_center:write") && <p className="quiet-line">Your role cannot change what is published.</p>}
      </div>
    </Modal>

    <Modal
      open={Boolean(approvingRequest)}
      onClose={() => setApprovingRequest(null)}
      title="Approve document access request"
      description={approvingRequest
        ? `Mint a one-time expiring share link for ${approvingRequest.requester_name} at ${approvingRequest.company}.`
        : undefined}
      footer={<>
        <Button onClick={() => setApprovingRequest(null)}>Cancel</Button>
        <Button
          variant="primary"
          loading={approveRequestMutation.isPending}
          onClick={() => approvingRequest && approveRequestMutation.mutate(approvingRequest)}
        >
          Approve and generate link
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field label="Link expires in">
          <select
            value={approveExpiresDays}
            onChange={event => setApproveExpiresDays(Number(event.target.value))}
          >
            {EXPIRY_DAY_OPTIONS.map(days => <option key={days} value={days}>{days} days</option>)}
          </select>
        </Field>
        <Field label="Max downloads" hint="Total file downloads allowed before the link locks.">
          <input
            type="number"
            min={1}
            max={1000}
            value={approveMaxDownloads}
            onChange={event => setApproveMaxDownloads(Math.max(1, Math.min(1000, Number(event.target.value) || 25)))}
          />
        </Field>
        <Field span label="Decision note (optional)" hint="Recorded in the audit log for this request.">
          <textarea
            rows={2}
            maxLength={2000}
            placeholder="Approved for annual security assessment"
            value={approveNote}
            onChange={event => setApproveNote(event.target.value)}
          />
        </Field>
        <p className="tr-form-note">
          <Info size={15} aria-hidden="true"/>
          <span>The generated share link is displayed once immediately after approval. {PRODUCT_NAME} stores only its SHA-256 hash.</span>
        </p>
      </div>
    </Modal>

    <Modal
      open={Boolean(denyingRequest)}
      onClose={() => setDenyingRequest(null)}
      title="Deny access request?"
      description={denyingRequest
        ? `Decline the document request from ${denyingRequest.requester_name} (${denyingRequest.company}).`
        : undefined}
      footer={<>
        <Button onClick={() => setDenyingRequest(null)}>Cancel</Button>
        <Button
          variant="danger"
          loading={denyRequestMutation.isPending}
          onClick={() => denyingRequest && denyRequestMutation.mutate(denyingRequest)}
        >
          Deny request
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label="Reason / note (optional)" hint="Stored in the internal audit trail.">
          <textarea
            rows={3}
            maxLength={2000}
            placeholder="Unverified requester domain"
            value={denyNote}
            onChange={event => setDenyNote(event.target.value)}
          />
        </Field>
      </div>
    </Modal>

    <Modal
      open={Boolean(revokingRequest)}
      onClose={() => setRevokingRequest(null)}
      title="Revoke document access?"
      description={revokingRequest
        ? `Immediately invalidate all active share links issued to ${revokingRequest.requester_name} (${revokingRequest.company}).`
        : undefined}
      footer={<>
        <Button onClick={() => setRevokingRequest(null)}>Cancel</Button>
        <Button
          variant="danger"
          loading={revokeRequestMutation.isPending}
          onClick={() => revokingRequest && revokeRequestMutation.mutate(revokingRequest)}
        >
          Revoke access
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label="Revocation note (optional)" hint="Recorded in the audit trail.">
          <textarea
            rows={3}
            maxLength={2000}
            placeholder="Evaluation concluded"
            value={revokeNote}
            onChange={event => setRevokeNote(event.target.value)}
          />
        </Field>
      </div>
    </Modal>
  </Page>;
}
