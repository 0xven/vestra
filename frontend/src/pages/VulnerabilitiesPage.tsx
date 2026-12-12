import { actorCan } from "../lib/permissions";
import { cloneElement, useId, useMemo, useState } from "react";
import type { ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  Ban, Bug, CircleAlert, CircleCheck, Clock, PauseCircle, Play, Plus, RotateCcw, ShieldCheck,
  Timer, TriangleAlert, Wrench,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, createFinding, fetchFindings,
  fetchSession, FINDING_STATUS_LABELS, findingAction, riskQueryKeys, SEVERITY_LABELS, SLA_LABELS,
  updateFinding,
} from "../lib/appApi";
import { useAllControls } from "../lib/frameworks";
import type { Finding, Severity, SlaState } from "../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, EventTimeline, InfoHint, KpiTile, Menu,
  Modal, MultiSelectFilter, Page, PageHeader, Pagination, Progress, SearchField, SegmentedControl,
  SkeletonText, Status, Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";
import { ControlOptions } from "../components/ControlOptions";

const SEVERITY_TONE: Record<Severity, "red" | "amber" | "blue" | "neutral"> = {
  critical: "red", high: "amber", medium: "blue", low: "neutral",
};
const SLA_TONE: Record<SlaState, "green" | "amber" | "red" | "neutral"> = {
  on_track: "green", due_soon: "amber", breached: "red", closed: "neutral", unknown: "neutral",
};

/** Share of the remediation window already used, from the derived days remaining. */
function elapsed(finding: Finding) {
  if (finding.days_remaining === null || finding.sla_days <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round(((finding.sla_days - finding.days_remaining) / finding.sla_days) * 100)));
}

function slaTone(finding: Finding) {
  return finding.sla_state === "breached" ? "red" : finding.sla_state === "due_soon" ? "amber" : "green";
}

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
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function VulnerabilitiesPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [severities, setSeverities] = useState<string[]>([]);
  const [sources, setSources] = useState<string[]>([]);
  const [owners, setOwners] = useState<string[]>([]);
  const [scope, setScope] = useState<"open" | "all">("open");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [remediationDraft, setRemediationDraft] = useState("");
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState({ identifier: "", title: "", severity: "high", asset: "", component: "", source: "" });
  const [deciding, setDeciding] = useState<{ finding: Finding; action: "defer" | "dismiss" } | null>(null);
  const [reason, setReason] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const data = useQuery({ queryKey: riskQueryKeys.findings, queryFn: fetchFindings });
  // Controls of every framework, grouped by framework in the picker.
  const { groups: controlGroups } = useAllControls();

  const rows = data.data?.findings ?? [];
  const selected = rows.find(finding => finding.id === selectedId) ?? null;

  const refresh = () => void queryClient.invalidateQueries({ queryKey: riskQueryKeys.findings });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createFinding(draft),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ identifier: "", title: "", severity: "high", asset: "", component: "", source: "" });
      setSelectedId(result.finding.id);
      toast.push({
        title: `${result.finding.identifier} recorded`,
        body: `${SEVERITY_LABELS[result.finding.severity]} severity, ${result.finding.sla_days} day window.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: number; action: "start" | "resolve" | "verify" | "reopen" | "defer" | "dismiss"; body?: Record<string, unknown> }) =>
      findingAction(input.id, input.action, input.body ?? {}),
    onSuccess: (result, input) => {
      refresh();
      setDeciding(null);
      setReason("");
      const finding = result.finding;
      const messages: Record<string, string> = {
        start: `${finding.identifier} moved to in progress`,
        resolve: `${finding.identifier} resolved. Verify the fix to close it out.`,
        verify: `${finding.identifier} verified`,
        reopen: `${finding.identifier} reopened. The SLA clock never restarted.`,
        defer: `${finding.identifier} deferred by ${finding.decided_by_name ?? "an approver"}`,
        dismiss: `${finding.identifier} marked a false positive`,
      };
      toast.push({ title: messages[input.action] ?? "Updated", tone: input.action === "reopen" ? "warning" : "success" });
    },
    onError: failed,
  });

  const mapControl = useMutation({
    mutationFn: (input: { id: number; controlId: string | null }) => updateFinding(input.id, { control_id: input.controlId }),
    onSuccess: (_result, input) => {
      refresh();
      toast.push({ title: input.controlId ? "Control mapped" : "Control mapping removed", tone: "success" });
    },
    onError: failed,
  });

  const saveRemediation = useMutation({
    mutationFn: () => updateFinding(selected!.id, { remediation: remediationDraft }),
    onSuccess: () => { refresh(); toast.push({ title: "Remediation saved", tone: "success" }); },
    onError: failed,
  });

  const sourceOptions = useMemo(() => Array.from(new Set(rows.map(item => item.source).filter(Boolean))).sort(), [rows]);
  const ownerOptions = useMemo(
    () => Array.from(new Set(rows.map(item => item.owner_name).filter((name): name is string => Boolean(name)))).sort(),
    [rows],
  );

  const visible = useMemo(() => rows.filter(finding => {
    if (scope === "open" && !["open", "in_progress"].includes(finding.status)) return false;
    if (severities.length > 0 && !severities.includes(SEVERITY_LABELS[finding.severity])) return false;
    if (sources.length > 0 && !sources.includes(finding.source)) return false;
    if (owners.length > 0 && !owners.includes(finding.owner_name ?? "")) return false;
    const haystack = `${finding.identifier} ${finding.title} ${finding.component} ${finding.asset}`;
    return haystack.toLowerCase().includes(query.toLowerCase());
  }), [owners, query, rows, scope, severities, sources]);

  const paged = usePaged(visible, 12, `${query}|${scope}|${severities.join()}|${sources.join()}|${owners.join()}`);

  const openFindings = rows.filter(finding => ["open", "in_progress"].includes(finding.status));
  const breached = openFindings.filter(finding => finding.is_breached);
  const critical = openFindings.filter(finding => finding.severity === "critical");
  const unverified = rows.filter(finding => finding.status === "resolved");

  const openDrawer = (finding: Finding) => {
    setSelectedId(finding.id);
    setRemediationDraft(finding.remediation);
  };

  const columns: Array<DataColumn<Finding>> = [
    {
      id: "finding",
      header: "Finding",
      width: "30%",
      sortValue: finding => finding.title,
      cell: finding => <>
        <strong>{finding.title}</strong>
        <small>{finding.identifier} · {finding.component || "no component"}</small>
      </>,
    },
    {
      id: "severity",
      header: "Severity",
      nowrap: true,
      sortValue: finding => ["low", "medium", "high", "critical"].indexOf(finding.severity),
      cell: finding => <Badge tone={SEVERITY_TONE[finding.severity]}>{SEVERITY_LABELS[finding.severity]}</Badge>,
    },
    { id: "asset", header: "Asset", nowrap: true, sortValue: finding => finding.asset, cell: finding => finding.asset || <span className="quiet-inline">None</span>, hideBelow: "md" },
    { id: "source", header: "Source", nowrap: true, sortValue: finding => finding.source, cell: finding => finding.source, hideBelow: "md" },
    { id: "owner", header: "Owner", nowrap: true, sortValue: finding => finding.owner_name ?? "", cell: finding => finding.owner_name
        ? <span className="policy-owner"><Avatar name={finding.owner_name}/> {finding.owner_name}</span>
        : <Badge tone="red">Unassigned</Badge>, hideBelow: "sm" },
    {
      id: "sla",
      header: <>SLA <InfoHint label="The window comes from severity and is measured from discovery. It is never stored."/></>,
      width: "148px",
      sortValue: finding => finding.days_remaining ?? 99999,
      cell: finding => finding.sla_state === "closed"
        ? <span className="quiet-inline">Closed</span>
        : <span className="sla-cell">
            <Progress value={elapsed(finding)} tone={slaTone(finding)} label={`Remediation window used for ${finding.identifier}`}/>
            <small className={`sla-cell__label is-${SLA_TONE[finding.sla_state]}`}>
              {finding.days_remaining === null ? "unknown"
                : finding.days_remaining < 0 ? `${Math.abs(finding.days_remaining)}d over`
                : `${finding.days_remaining}d left`}
            </small>
          </span>,
    },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: finding => finding.status,
      cell: finding => <Badge tone={finding.status === "verified" ? "green" : finding.status === "resolved" ? "blue"
        : finding.status === "open" || finding.status === "in_progress" ? SLA_TONE[finding.sla_state] : "neutral"}>
        {FINDING_STATUS_LABELS[finding.status]}
      </Badge>,
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: finding => <Menu label={`Actions for ${finding.identifier}`} actions={[
        { id: "open", label: "Open finding", onSelect: () => openDrawer(finding) },
        { id: "start", label: finding.can.start.allowed ? "Start remediation" : `Start: ${finding.can.start.reason}`,
          icon: <Play size={15}/>, disabled: !finding.can.start.allowed,
          onSelect: () => act.mutate({ id: finding.id, action: "start" }) },
        { id: "resolve", label: finding.can.resolve.allowed ? "Mark resolved" : `Resolve: ${finding.can.resolve.reason}`,
          icon: <Wrench size={15}/>, disabled: !finding.can.resolve.allowed,
          onSelect: () => act.mutate({ id: finding.id, action: "resolve" }) },
        { id: "verify", label: finding.can.verify.allowed ? "Verify the fix" : `Verify: ${finding.can.verify.reason}`,
          icon: <CircleCheck size={15}/>, disabled: !finding.can.verify.allowed,
          onSelect: () => act.mutate({ id: finding.id, action: "verify" }) },
        { id: "defer", label: finding.can.defer.allowed ? "Defer with justification" : `Defer: ${finding.can.defer.reason}`,
          icon: <PauseCircle size={15}/>, disabled: !finding.can.defer.allowed,
          onSelect: () => { setDeciding({ finding, action: "defer" }); setReason(""); } },
        { id: "dismiss", label: finding.can.dismiss.allowed ? "Mark false positive" : `False positive: ${finding.can.dismiss.reason}`,
          icon: <Ban size={15}/>, disabled: !finding.can.dismiss.allowed,
          onSelect: () => { setDeciding({ finding, action: "dismiss" }); setReason(""); } },
        { id: "reopen", label: finding.can.reopen.allowed ? "Reopen" : `Reopen: ${finding.can.reopen.reason}`,
          icon: <RotateCcw size={15}/>, tone: "danger", disabled: !finding.can.reopen.allowed,
          onSelect: () => act.mutate({ id: finding.id, action: "reopen" }) },
      ]}/>,
    },
  ];

  const pendingAction = act.isPending ? act.variables?.action : null;
  const policy = data.data?.sla_policy ?? [];
  const busiestSeverity = Math.max(1, ...policy.map(rule => rule.open_count));

  return <Page className="vulnerabilities-page tr-page">
    <PageHeader
      eyebrow="Risk"
      title="Vulnerabilities"
      description="Findings measured against remediation windows that come from severity, not from a stored field."
      actions={<>
        <Link to="/integrations" className="button button--default button--md"><ShieldCheck size={16}/> Scanning sources</Link>
        <Button variant="primary" disabled={!actorCan(session.data, "vulnerabilities:write")} onClick={() => setCreating(true)}>
          <Plus size={16}/> Record finding
        </Button>
      </>}
    />

    {data.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load findings</strong><small>{data.error instanceof AppApiError ? data.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={data.isFetching} onClick={() => data.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid tr-kpis">
      <KpiTile feature label="Past SLA" value={breached.length} icon={<Timer size={15}/>} hint={breached.length ? "Needs an owner decision" : "All inside window"}/>
      <KpiTile label="Open findings" value={openFindings.length} icon={<Bug size={15}/>} hint="Open and in progress" tone={openFindings.length ? "purple" : "green"}/>
      <KpiTile label="Critical open" value={critical.length} icon={<CircleAlert size={15}/>} hint="Seven day window" tone={critical.length ? "red" : "green"}/>
      <KpiTile label="Awaiting verification" value={unverified.length} icon={<CircleCheck size={15}/>} hint="Resolved but not confirmed" tone={unverified.length ? "amber" : "green"}/>
    </div>

    <div className="tr-insights tr-insights--even">
      <Card className="tr-panel sla-policy-card">
        <header className="tr-panel__head">
          <span className="tr-panel__icon"><Clock size={15}/></span>
          <div><h2>Remediation policy</h2><p>Windows measured from discovery</p></div>
        </header>
        {data.isPending && <SkeletonText lines={4}/>}
        {policy.map(rule => <div className="sla-policy-row" key={rule.severity}>
          <Badge tone={SEVERITY_TONE[rule.severity]}>{SEVERITY_LABELS[rule.severity]}</Badge>
          <span className="sla-policy-row__window"><Clock size={13}/> {rule.days} days</span>
          <span className={`sla-policy-row__meter is-${SEVERITY_TONE[rule.severity]}`} aria-hidden="true">
            <i style={{ width: rule.open_count === 0 ? 0 : `max(6px, ${Math.round((rule.open_count / busiestSeverity) * 100)}%)` }}/>
          </span>
          <strong>{rule.open_count} open</strong>
        </div>)}
        <p className="tr-panel__foot">Confirm these windows with the GRC owner before relying on them for an audit.</p>
      </Card>

      <Card className="tr-panel sla-breach-card">
        <header className="tr-panel__head">
          <span className="tr-panel__icon tr-panel__icon--red"><TriangleAlert size={15}/></span>
          <div><h2>Past SLA</h2><p>Most overdue first</p></div>
          <Badge tone={breached.length ? "red" : "green"}>{breached.length}</Badge>
        </header>
        {data.isPending
          ? <SkeletonText lines={3}/>
          : breached.length === 0
            ? <EmptyState icon={<CircleCheck size={22}/>} title="Nothing past due" copy="Every open finding is inside its window."/>
            : <EventTimeline items={[...breached]
                .sort((a, b) => (a.days_remaining ?? 0) - (b.days_remaining ?? 0))
                .map(finding => ({
                  id: String(finding.id),
                  time: `${Math.abs(finding.days_remaining ?? 0)}d over`,
                  title: finding.identifier,
                  meta: `${SEVERITY_LABELS[finding.severity]} · ${finding.owner_name ?? "unassigned"}`,
                  tone: "red" as const,
                  icon: <TriangleAlert size={14}/>,
                }))}/>}
      </Card>
    </div>

    <Card className="table-card tr-table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search findings, CVEs, or assets"/>
        <MultiSelectFilter label="Severity" options={Object.values(SEVERITY_LABELS)} selected={severities} onChange={setSeverities}/>
        <MultiSelectFilter label="Source" options={sourceOptions} selected={sources} onChange={setSources}/>
        <MultiSelectFilter label="Owner" options={ownerOptions} selected={owners} onChange={setOwners}/>
        <span className="toolbar-spacer"/>
        <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[
          { id: "open", label: "Open", count: openFindings.length },
          { id: "all", label: "All", count: rows.length },
        ]}/>
      </div>
      {data.isPending
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : <DataTable
            caption="Vulnerability register"
            columns={columns}
            rows={paged.pageItems}
            rowKey={finding => String(finding.id)}
            onRowClick={openDrawer}
            defaultSort={{ columnId: "sla", direction: "asc" }}
            empty={<EmptyState icon={<Bug size={26}/>} title="No findings match" copy="Clear the filters to see the full register."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="findings" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.identifier ?? "Finding"} width={680}>
      {selected && <div className="vulnerability-detail tr-detail">
        <div className="drawer-meta">
          <Badge tone={SEVERITY_TONE[selected.severity]}>{SEVERITY_LABELS[selected.severity]}</Badge>
          <Badge tone={SLA_TONE[selected.sla_state]}>{SLA_LABELS[selected.sla_state]}</Badge>
          <Status state={selected.status === "verified" ? "passing" : selected.status === "open" ? "review" : "draft"}>
            {FINDING_STATUS_LABELS[selected.status]}
          </Status>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>
        <h3 className="tr-detail__title">{selected.title}</h3>

        <section className={`tr-window is-${SLA_TONE[selected.sla_state]}`}>
          <header>
            <h3>Remediation window</h3>
            <strong className={`sla-cell__label is-${SLA_TONE[selected.sla_state]}`}>
              {selected.days_remaining === null ? "unknown"
                : selected.days_remaining < 0 ? `${Math.abs(selected.days_remaining)}d over`
                : `${selected.days_remaining}d left`}
            </strong>
          </header>
          <div className="sla-detail">
            <Progress value={elapsed(selected)} tone={slaTone(selected)} label="Share of the remediation window used"/>
          </div>
          <p>{selected.sla_days} day window from discovery, due {shortDate(selected.sla_due_at)}.</p>
        </section>

        <dl className="detail-list">
          <div><dt>Identifier</dt><dd>{selected.identifier}</dd></div>
          <div><dt>Component</dt><dd>{selected.component || "Not recorded"}</dd></div>
          <div><dt>Asset</dt><dd>{selected.asset || "Not recorded"}</dd></div>
          <div><dt>Detected by</dt><dd>{selected.source || "Not recorded"}</dd></div>
          <div><dt>Discovered</dt><dd>{shortDate(selected.discovered_at)} ({selected.age_days} days ago)</dd></div>
          <div><dt>Window</dt><dd>{selected.sla_days} days, due {shortDate(selected.sla_due_at)}</dd></div>
          <div><dt>Owner</dt><dd>{selected.owner_name ?? "Unassigned"}</dd></div>
        </dl>

        {selected.decision_reason && <Card className="control-note">
          <PauseCircle size={17}/>
          <span>
            <strong>{FINDING_STATUS_LABELS[selected.status]} by {selected.decided_by_name ?? "an approver"}</strong>
            <small>{selected.decision_reason}</small>
          </span>
        </Card>}

        <section className="tr-section">
          <header><h3>Mapped control</h3><p>The control this weakness bears on, in any framework</p></header>
          <label className="control-field">Control
            <select value={selected.control_id ?? ""} disabled={!selected.can.edit.allowed || mapControl.isPending}
              onChange={event => mapControl.mutate({ id: selected.id, controlId: event.target.value || null })}>
              <option value="">None</option>
              {/* A mapped control the list did not return still shows as the current value. */}
              {selected.control_id && !controlGroups.some(group => group.controls.some(control => control.id === selected.control_id)) &&
                <option value={selected.control_id}>{selected.control_code} {selected.control_title ?? ""}</option>}
              <ControlOptions groups={controlGroups}/>
            </select>
          </label>
          {!selected.can.edit.allowed && <p className="quiet-line">{selected.can.edit.reason}</p>}
        </section>

        <section className="tr-section">
          <header><h3>Remediation</h3><p>Required before the finding can be resolved</p></header>
          <label className="control-field">Remediation
            <textarea value={remediationDraft} rows={5} disabled={!selected.can.edit.allowed}
              onChange={event => setRemediationDraft(event.target.value)}
              placeholder="What the fix is, and how it will be verified"/>
          </label>
          {!selected.can.edit.allowed && <p className="quiet-line">{selected.can.edit.reason}</p>}
          <div className="tr-inline-actions">
            <Button size="sm" disabled={remediationDraft === selected.remediation} loading={saveRemediation.isPending}
              onClick={() => saveRemediation.mutate()}>Save remediation</Button>
            {remediationDraft !== selected.remediation && <small className="quiet-inline">Unsaved changes</small>}
          </div>
        </section>

        <section className="tr-section">
          <header><h3>Activity</h3></header>
          <EventTimeline items={[
            { id: "found", time: shortDate(selected.discovered_at), title: "Finding opened",
              meta: `Reported by ${selected.source || "unknown source"}`, tone: "amber" as const, icon: <Bug size={14}/> },
            ...(selected.resolved_at ? [{ id: "resolved", time: shortDate(selected.resolved_at), title: "Marked resolved",
              meta: "Awaiting verification", tone: "blue" as const, icon: <Wrench size={14}/> }] : []),
            ...(selected.verified_at ? [{ id: "verified", time: shortDate(selected.verified_at), title: "Fix verified",
              meta: "Confirmed closed", tone: "green" as const, icon: <CircleCheck size={14}/> }] : []),
          ]}/>
        </section>

        <div className="sticky-drawer-actions">
          {selected.can.start.allowed && <Button loading={pendingAction === "start"} disabled={act.isPending}
            onClick={() => act.mutate({ id: selected.id, action: "start" })}><Play size={15}/> Start</Button>}
          <Tooltip label={selected.can.resolve.allowed ? "Mark the fix shipped" : selected.can.resolve.reason}>
            <Button disabled={!selected.can.resolve.allowed} loading={pendingAction === "resolve"}
              onClick={() => act.mutate({ id: selected.id, action: "resolve" })}>
              <Wrench size={15}/> Resolve
            </Button>
          </Tooltip>
          {selected.can.verify.allowed && <Button variant="primary" loading={pendingAction === "verify"}
            onClick={() => act.mutate({ id: selected.id, action: "verify" })}>
            <CircleCheck size={15}/> Verify
          </Button>}
        </div>
      </div>}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="Record finding"
      description="Severity sets the remediation window, so pick it carefully."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.identifier.trim() || !draft.title.trim()} loading={create.isPending}
          onClick={() => create.mutate()}>Record finding</Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field label="Identifier" hint="CVE or internal reference. Required.">
          <input value={draft.identifier} onChange={event => setDraft({ ...draft, identifier: event.target.value })} placeholder="e.g. CVE-2026-12345"/>
        </Field>
        <Field label="Severity" hint="Sets the remediation window.">
          <select value={draft.severity} onChange={event => setDraft({ ...draft, severity: event.target.value })}>
            {Object.entries(SEVERITY_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </Field>
        <Field span label="Title" hint="What the weakness is. Required.">
          <input value={draft.title} onChange={event => setDraft({ ...draft, title: event.target.value })} placeholder="What the weakness is"/>
        </Field>
        <Field label="Affected asset">
          <input value={draft.asset} onChange={event => setDraft({ ...draft, asset: event.target.value })} placeholder="e.g. payments-api (prod)"/>
        </Field>
        <Field label="Component">
          <input value={draft.component} onChange={event => setDraft({ ...draft, component: event.target.value })} placeholder="e.g. openssl 3.0.11"/>
        </Field>
        <Field span label="Source" hint="The scanner or person that reported it.">
          <input value={draft.source} onChange={event => setDraft({ ...draft, source: event.target.value })} placeholder="e.g. Amazon Web Services"/>
        </Field>
        <p className="tr-form-note"><Clock size={15} aria-hidden="true"/><span>
          A {draft.severity} finding gets a {draft.severity === "critical" ? 7 : draft.severity === "high" ? 30 : draft.severity === "medium" ? 90 : 180} day window from discovery.
        </span></p>
      </div>
    </Modal>

    <Modal
      open={Boolean(deciding)}
      onClose={() => setDeciding(null)}
      title={deciding?.action === "defer" ? `Defer ${deciding.finding.identifier}?` : `Dismiss ${deciding?.finding.identifier ?? "finding"}?`}
      description={deciding?.action === "defer"
        ? "Deferring accepts the risk for now, so the justification is recorded against your name."
        : "Marking a false positive closes the finding without remediation. Say why."}
      footer={<>
        <Button onClick={() => setDeciding(null)}>Cancel</Button>
        <Button variant="danger" disabled={!reason.trim()} loading={act.isPending}
          onClick={() => deciding && act.mutate({ id: deciding.finding.id, action: deciding.action, body: { reason } })}>
          {deciding?.action === "defer" ? "Defer with justification" : "Mark false positive"}
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label="Justification" hint="Recorded against your name with the decision. Required.">
          <textarea value={reason} rows={4} onChange={event => setReason(event.target.value)}
            placeholder="e.g. The parser is not exposed to untrusted input. Compensating control recorded."/>
        </Field>
      </div>
    </Modal>
  </Page>;
}
