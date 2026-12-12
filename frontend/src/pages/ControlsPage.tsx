import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  ArrowRight, BadgeCheck, Ban, CircleAlert, CircleCheck, FileText, Gauge, Layers, Link2, ListChecks, ShieldCheck,
  TriangleAlert, Unlink, UserRoundCheck,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, complianceQueryKeysV2, fetchControls, fetchDocuments,
  fetchPolicies, fetchSession, IMPLEMENTATION_LABELS, linkControlDocument, linkControlPolicy,
  MONITORING_LABELS, READINESS_LABELS, unlinkControlDocument, unlinkControlPolicy, updateControl,
} from "../lib/appApi";
import type { Control, Framework, ImplementationStatus, MonitoringState } from "../lib/appApi";
import { checkStateLabel, checkStateTone, controlModules, effectiveChecks } from "../lib/controlChecks";
import type { ControlMonitor } from "../lib/controlSchemas";
import { PRODUCT_NAME } from "../lib/brand";
import { isSoc2, SOC2_CATEGORIES, soc2Category, useFrameworkSelection } from "../lib/frameworks";
import { usePermissions } from "../lib/permissions";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, MultiSelectFilter, Page,
  PageHeader, Pagination, Progress, Ring, SearchField, SkeletonText, Tabs, Tooltip, trackSpotlight,
  usePaged, useToast,
} from "../components/ui";
import type { DataColumn, MenuAction } from "../components/ui";
import { FrameworkSwitcher } from "../components/FrameworkSwitcher";

const MONITOR_TONE: Record<MonitoringState, "green" | "red" | "amber" | "blue" | "neutral"> = {
  passing: "green", failing: "red", check_failed: "red", stale: "amber",
  declared_only: "amber", awaiting_first_run: "blue", manual: "neutral", unknown: "neutral",
};

const READINESS_TONE = {
  ready: "green", unproven: "amber", partial: "blue", gap: "red", excluded: "neutral",
} as const;

const MONITOR_STATUS: Record<ControlMonitor["status"], { label: string; tone: "green" | "red" | "neutral" }> = {
  passing: { label: "Passing", tone: "green" },
  failing: { label: "Failing", tone: "red" },
  no_data: { label: "No data", tone: "neutral" },
};

/** A timestamp for a person, falling back to the raw text when it does not parse. */
function checkedAt(value: string) {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

export function ControlsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const [query, setQuery] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [readiness, setReadiness] = useState<string[]>([]);
  const [monitoring, setMonitoring] = useState<string[]>([]);
  const [owners, setOwners] = useState<string[]>([]);
  const [drawerTab, setDrawerTab] = useState("state");
  // A draft belongs to the control it was typed for, so opening another
  // control (or following a deep link) starts from that control's saved text.
  const [edits, setEdits] = useState<{ id: string; exception?: string; notes?: string }>({ id: "" });

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  // The framework and the open control live in the URL (`?framework=soc2&control=CC6.1`)
  // so a view can be linked to. The requested framework, else the first with
  // controls, else the first listed, so a workspace whose frameworks are all
  // empty still names the one it is showing.
  const selection = useFrameworkSelection();
  const frameworks = selection.query;
  const framework: Framework | null = selection.framework ?? selection.frameworks[0] ?? null;
  const frameworkId = framework?.id ?? null;
  const controls = useQuery({
    queryKey: [...complianceQueryKeysV2.controls, frameworkId ?? "none"],
    queryFn: () => fetchControls(frameworkId as string),
    enabled: frameworkId !== null,
  });
  const documents = useQuery({ queryKey: complianceQueryKeysV2.documents, queryFn: () => fetchDocuments() });
  const policies = useQuery({ queryKey: appQueryKeys.policies, queryFn: () => fetchPolicies() });

  const rows = controls.data?.controls ?? [];
  const controlCode = selection.params.get("control");
  const selected = controlCode ? rows.find(control => control.code === controlCode) ?? null : null;
  const soc2 = isSoc2(framework);
  const exceptionDraft = selected && edits.id === selected.id && edits.exception !== undefined ? edits.exception : selected?.exception_note ?? "";
  const notesDraft = selected && edits.id === selected.id && edits.notes !== undefined ? edits.notes : selected?.notes ?? "";
  const setDraft = (field: "exception" | "notes", value: string) => {
    if (!selected) return;
    setEdits(current => ({ ...(current.id === selected.id ? current : { id: selected.id }), [field]: value }));
  };

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.controls });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.frameworks });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.documents });
  };
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const patch = useMutation({
    mutationFn: (input: { id: string; patch: Record<string, unknown>; label: string }) =>
      updateControl(input.id, input.patch),
    onSuccess: (result, input) => {
      refresh();
      toast.push({ title: input.label, body: `${result.control.code} is now ${READINESS_LABELS[result.control.readiness]}.`, tone: "success" });
    },
    onError: failed,
  });

  const link = useMutation({
    mutationFn: (input: { controlId: string; documentId: string }) =>
      linkControlDocument(input.controlId, input.documentId),
    onSuccess: result => {
      refresh();
      toast.push({ title: "Evidence linked", body: `${result.control.code} now has ${result.control.evidence_count} document(s).`, tone: "success" });
    },
    onError: failed,
  });

  const unlink = useMutation({
    mutationFn: (input: { controlId: string; documentId: string }) =>
      unlinkControlDocument(input.controlId, input.documentId),
    onSuccess: result => {
      refresh();
      toast.push({
        title: "Evidence unlinked",
        body: result.control.implementation_status === "in_progress"
          ? `${result.control.code} lost its last proof and moved back to in progress.`
          : `${result.control.code} now has ${result.control.evidence_count} document(s).`,
        tone: result.control.implementation_status === "in_progress" ? "warning" : "info",
      });
    },
    onError: failed,
  });

  const linkPolicy = useMutation({
    mutationFn: (input: { controlId: string; policyId: string }) =>
      linkControlPolicy(input.controlId, input.policyId),
    onSuccess: result => {
      refresh();
      toast.push({ title: "Policy linked", body: `${result.control.code} references ${result.control.policy_count} policy document(s).`, tone: "success" });
    },
    onError: failed,
  });

  const unlinkPolicy = useMutation({
    mutationFn: (input: { controlId: string; policyId: string }) =>
      unlinkControlPolicy(input.controlId, input.policyId),
    onSuccess: result => {
      refresh();
      toast.push({
        title: "Policy unmapped",
        body: result.control.implementation_status === "in_progress"
          ? `${result.control.code} lost its last proof and moved back to in progress.`
          : `${result.control.code} now references ${result.control.policy_count} policy document(s).`,
        tone: result.control.implementation_status === "in_progress" ? "warning" : "info",
      });
    },
    onError: failed,
  });

  const ownerOptions = useMemo(
    () => Array.from(new Set(rows.map(control => control.owner_name).filter((name): name is string => Boolean(name)))).sort(),
    [rows],
  );

  const visible = useMemo(() => rows.filter(control => {
    if (soc2 && categories.length > 0 && !categories.includes(soc2Category(control.code) ?? "")) return false;
    if (readiness.length > 0 && !readiness.includes(READINESS_LABELS[control.readiness])) return false;
    if (monitoring.length > 0 && !monitoring.includes(MONITORING_LABELS[control.monitoring_state])) return false;
    if (owners.length > 0 && !owners.includes(control.owner_name ?? "")) return false;
    const haystack = `${control.code} ${control.title} ${control.requirement_title ?? ""} ${controlModules(control).join(" ")}`;
    return haystack.toLowerCase().includes(query.toLowerCase());
  }), [categories, monitoring, owners, query, readiness, rows, soc2]);

  const paged = usePaged(visible, 12, `${query}|${frameworkId}|${categories.join()}|${readiness.join()}|${monitoring.join()}|${owners.join()}`);

  const users = session.data?.users ?? [];

  const setControlParam = (code: string | null) => selection.setParams(current => {
    const updated = new URLSearchParams(current);
    if (code) updated.set("control", code);
    else updated.delete("control");
    return updated;
  }, { replace: true });
  const openControl = (control: Control) => {
    setDrawerTab("state");
    setControlParam(control.code);
  };
  const closeControl = () => {
    setDrawerTab("state");
    setControlParam(null);
  };
  const switchFramework = (next: Framework) => {
    setCategories([]);
    setDrawerTab("state");
    selection.select(next);
  };

  const statusActions = (control: Control): MenuAction[] => {
    const options: Array<[ImplementationStatus, string]> = [
      ["not_started", "Mark not started"],
      ["in_progress", "Mark in progress"],
      ["implemented", "Mark implemented"],
      ["not_applicable", "Exclude from scope"],
    ];
    return options.map(([status, label]) => {
      const gate = status === "implemented" ? control.can.mark_implemented
        : status === "not_applicable" ? control.can.mark_not_applicable
        : control.can.edit;
      return {
        id: status,
        label: gate.allowed ? label : `${label}: ${gate.reason}`,
        disabled: !gate.allowed || control.implementation_status === status,
        onSelect: () => patch.mutate({ id: control.id, patch: { implementation_status: status }, label }),
      };
    });
  };

  const columns: Array<DataColumn<Control>> = [
    { id: "code", header: "Control", nowrap: true, width: "92px", sortValue: control => control.code, cell: control => <strong className="control-code">{control.code}</strong> },
    {
      id: "title",
      header: "Requirement",
      width: "34%",
      sortValue: control => control.title,
      cell: control => <><strong>{control.title || "Untitled control"}</strong><small>{control.requirement_title ?? "No requirement family"}</small></>,
    },
    {
      id: "readiness",
      header: "Readiness",
      nowrap: true,
      sortValue: control => control.readiness,
      cell: control => <Badge tone={READINESS_TONE[control.readiness]}>{READINESS_LABELS[control.readiness]}</Badge>,
    },
    {
      id: "status",
      header: "Implementation",
      nowrap: true,
      sortValue: control => control.implementation_status,
      cell: control => IMPLEMENTATION_LABELS[control.implementation_status],
      hideBelow: "sm",
    },
    {
      id: "monitoring",
      header: "Monitoring",
      nowrap: true,
      sortValue: control => control.monitoring_state,
      cell: control => <Tooltip label={controlModules(control).length > 0
        ? `${controlModules(control).length > 1 ? "Modules" : "Module"} ${controlModules(control).join(", ")}`
        : "No automated check declared"}>
        <Badge tone={MONITOR_TONE[control.monitoring_state]}>{MONITORING_LABELS[control.monitoring_state]}</Badge>
      </Tooltip>,
    },
    {
      id: "evidence",
      header: "Evidence",
      nowrap: true,
      sortValue: control => control.evidence_count + control.policy_count,
      cell: control => control.evidence_count + control.policy_count === 0
        ? <span className="quiet-inline">None</span>
        : <span className="evidence-chips">
            {control.evidence_count > 0 && <Badge tone="blue"><FileText size={12}/> {control.evidence_count}</Badge>}
            {control.policy_count > 0 && <Badge tone="purple"><ShieldCheck size={12}/> {control.policy_count}</Badge>}
          </span>,
      hideBelow: "md",
    },
    {
      id: "owner",
      header: "Owner",
      nowrap: true,
      sortValue: control => control.owner_name ?? "zzz",
      cell: control => control.owner_name
        ? <span className="policy-owner"><Avatar name={control.owner_name}/> {control.owner_name}</span>
        : <Badge tone="red">Unassigned</Badge>,
      hideBelow: "sm",
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: control => <Menu label={`Actions for ${control.code}`} actions={[
        { id: "open", label: "Open control", onSelect: () => openControl(control) },
        ...statusActions(control),
      ]}/>,
    },
  ];

  // The table is loading until the frameworks are known and, once a framework
  // is chosen, until its controls arrive. With no framework to show it is not
  // loading, it is empty, and says so.
  const loadingTable = frameworks.isPending || (frameworkId !== null && controls.isPending);
  const checks = selected ? effectiveChecks(selected) : [];

  const counts = useMemo(() => ({
    ready: rows.filter(control => control.readiness === "ready").length,
    gaps: rows.filter(control => control.readiness === "gap").length,
    unproven: rows.filter(control => control.readiness === "unproven").length,
    unowned: rows.filter(control => !control.owner_user_id).length,
  }), [rows]);

  // Readiness per requirement family, derived from the same control rows the
  // table renders rather than a second query, so the hero can never disagree
  // with the table beneath it.
  const familyBreakdown = useMemo(() => (framework?.requirements ?? []).map(requirement => {
    const applicable = rows.filter(control => control.requirement_code === requirement.code && control.readiness !== "excluded");
    const ready = applicable.filter(control => control.readiness === "ready").length;
    const gaps = applicable.filter(control => control.readiness === "gap").length;
    return {
      code: requirement.code, title: requirement.title, ready, gaps, total: applicable.length,
      percent: applicable.length ? Math.round((ready / applicable.length) * 100) : 100,
    };
  }).filter(family => family.total > 0), [framework, rows]);
  const attentionFamilies = useMemo(
    () => [...familyBreakdown].filter(family => family.percent < 100).sort((a, b) => a.percent - b.percent),
    [familyBreakdown],
  );
  const focusFamily = attentionFamilies[0] ?? null;

  const patching = (key: string, value: unknown) =>
    patch.isPending && patch.variables !== undefined && patch.variables.patch[key] === value;
  const patchingKey = (key: string) =>
    patch.isPending && patch.variables !== undefined && key in patch.variables.patch;

  return <Page className="controls-page compliance-surface">
    <PageHeader
      eyebrow="Compliance"
      title="Controls"
      description="Ownership, implementation state, and the evidence that proves each control actually operates."
      actions={<>
        {can("controls:read") && (
          <Link to="/common-controls" className="button button--default button--md">
            <Layers size={16}/> Common controls
          </Link>
        )}
        <Link to="/frameworks" className="button button--default button--md"><ListChecks size={16}/> Frameworks</Link>
      </>}
    >
      {frameworks.data && <div className="controls-framework-switch">
        <FrameworkSwitcher frameworks={selection.frameworks} value={framework} onChange={switchFramework}/>
      </div>}
    </PageHeader>

    {frameworks.isError && <Card className="policy-error compliance-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load frameworks</strong><small>{frameworks.error instanceof AppApiError ? frameworks.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => frameworks.refetch()}>Retry</Button>
    </Card>}

    {controls.isError && <Card className="policy-error compliance-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load controls</strong><small>{controls.error instanceof AppApiError ? controls.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => controls.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid compliance-kpis">
      <KpiTile label="Ready" value={counts.ready} icon={<CircleCheck size={15}/>} hint={framework ? `${framework.readiness_percent}% of applicable controls` : ""} tone="green"/>
      <KpiTile label="Gaps" value={counts.gaps} icon={<TriangleAlert size={15}/>} hint="Not started" tone={counts.gaps ? "red" : "green"}/>
      <KpiTile label="Implemented without proof" value={counts.unproven} icon={<CircleAlert size={15}/>} hint="No evidence, policy, or check" tone={counts.unproven ? "amber" : "green"}/>
      <KpiTile label="Unassigned" value={counts.unowned} icon={<UserRoundCheck size={15}/>} hint="No accountable owner" tone={counts.unowned ? "amber" : "green"}/>
    </div>

    {framework && <Card className="program-overview controls-hero">
      <div className="program-overview__grid">
        <div className="controls-hero__ring">
          <Ring value={framework.readiness_percent} label="ready" tone={counts.gaps === 0 ? "green" : "purple"} size={128}/>
          <span>{framework.control_ready} of {framework.control_applicable} applicable controls have proof</span>
        </div>
        <div className="program-measures">
          <header className="controls-hero__head">
            <h2>Requirement families</h2>
            <small>{attentionFamilies.length === 0 ? "All clear" : `${attentionFamilies.length} need attention, lowest first`}</small>
          </header>
          {attentionFamilies.length === 0
            ? <div className="controls-hero__clear"><CircleCheck size={20}/><span>All {familyBreakdown.length} requirement families are fully ready.</span></div>
            : attentionFamilies.slice(0, 5).map(family => (
              <div key={family.code}>
                <span>{family.code} · {family.title}</span>
                <strong>{family.ready}/{family.total}</strong>
                <Progress value={family.percent} tone={family.percent === 0 ? "red" : "amber"} label={`${family.title} readiness`}/>
              </div>
            ))}
          {attentionFamilies.length > 5 && <small className="controls-hero__more">+{attentionFamilies.length - 5} more famil{attentionFamilies.length - 5 === 1 ? "y" : "ies"} need attention.</small>}
        </div>
        <div className="program-next" onPointerMove={trackSpotlight}>
          {focusFamily ? <>
            <TriangleAlert size={22}/>
            <span>Focus next</span>
            <strong>{focusFamily.code} · {focusFamily.title}</strong>
            <small>{focusFamily.gaps} gap{focusFamily.gaps === 1 ? "" : "s"} open of {focusFamily.total} applicable</small>
            <button type="button" onClick={() => { setReadiness(["Gap"]); setQuery(focusFamily.title); }}>Review gaps <ArrowRight size={15}/></button>
          </> : <>
            <CircleCheck size={22}/>
            <span>Focus next</span>
            <strong>Nothing waiting on you</strong>
            <small>Every applicable control in this framework has proof</small>
          </>}
        </div>
      </div>
    </Card>}

    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search controls"/>
        {soc2 && <MultiSelectFilter label="Category" options={[...SOC2_CATEGORIES]} selected={categories} onChange={setCategories}/>}
        <MultiSelectFilter label="Readiness" options={Object.values(READINESS_LABELS)} selected={readiness} onChange={setReadiness}/>
        <MultiSelectFilter label="Monitoring" options={Object.values(MONITORING_LABELS)} selected={monitoring} onChange={setMonitoring}/>
        <MultiSelectFilter label="Owner" options={ownerOptions} selected={owners} onChange={setOwners}/>
        <span className="toolbar-spacer"/>
        {!loadingTable && <span className="toolbar-count">{visible.length} of {rows.length} controls</span>}
      </div>
      {loadingTable
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : <DataTable
            caption="Control library"
            columns={columns}
            rows={paged.pageItems}
            rowKey={control => control.id}
            onRowClick={openControl}
            defaultSort={{ columnId: "code", direction: "asc" }}
            empty={<EmptyState icon={<BadgeCheck size={26}/>} title="No controls match" copy={
              framework === null ? "No framework is loaded in this workspace yet."
                : framework.control_total === 0 ? "This framework has no controls mapped in this workspace yet."
                : "Clear the filters to see the full control library."}/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="controls" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={closeControl} title={selected ? `${selected.code} ${selected.title}`.slice(0, 90) : "Control"} width={700}>
      {selected && <div className="control-detail compliance-drawer">
        <div className="drawer-meta">
          <Badge tone={READINESS_TONE[selected.readiness]}>{READINESS_LABELS[selected.readiness]}</Badge>
          <Badge tone={MONITOR_TONE[selected.monitoring_state]}>{MONITORING_LABELS[selected.monitoring_state]}</Badge>
          {soc2 && soc2Category(selected.code) && <Badge tone="purple">{soc2Category(selected.code)}</Badge>}
          <span>{selected.requirement_title ?? "No requirement family"}</span>
        </div>
        <p className="control-summary">{selected.title}</p>

        <Tabs active={drawerTab} onChange={setDrawerTab} items={[
          { id: "state", label: "State" },
          { id: "evidence", label: "Evidence", count: selected.evidence_count + selected.policy_count },
          { id: "notes", label: "Notes" },
        ]}/>

        {drawerTab === "state" && <div className="control-state compliance-tab-panel">
          <dl className="detail-list">
            <div><dt>Implementation</dt><dd>{IMPLEMENTATION_LABELS[selected.implementation_status]}</dd></div>
            <div><dt>Automation declared</dt><dd>{selected.automation}</dd></div>
            {soc2 && soc2Category(selected.code) && <div><dt>Category</dt><dd>{soc2Category(selected.code)}</dd></div>}
            <div><dt>Monitoring</dt><dd>{MONITORING_LABELS[selected.monitoring_state]}</dd></div>
          </dl>

          {selected.monitoring_state === "declared_only" && <Card className="control-note">
            <CircleAlert size={17}/>
            <span>
              <strong>This control declares an automated check that is not registered</strong>
              <small>The catalog names <code>{controlModules(selected).join(", ")}</code>, but no such module runs on the server. Treat this control as manual until it is implemented.</small>
            </span>
          </Card>}

          <section className="compliance-drawer__section" aria-labelledby="control-checks-heading">
            <header>
              <h3 id="control-checks-heading">Checks</h3>
              <span className="compliance-count">{checks.length}</span>
              <p>Automated checks mapped to this control. A module the server does not run, and any demo result, is not proof.</p>
            </header>
            {checks.length === 0
              ? <p className="quiet-empty">No automated check is mapped to this control. It is evidenced by documents, policies, or monitors.</p>
              : <div className="compliance-rows">
                {checks.map(check => <div className="simple-row control-check" key={check.module}>
                  <ListChecks size={16}/>
                  <span>
                    <code>{check.module}</code>
                    <small>{!check.registered
                      ? "Declared in the catalog, but no server code runs it."
                      : check.summary || (check.checked_at ? "No summary recorded." : "No result recorded yet.")}</small>
                    {check.registered && check.checked_at && <small>Last checked {checkedAt(check.checked_at)}</small>}
                  </span>
                  <span className="control-check__badges">
                    <Badge tone={check.registered ? "blue" : "amber"}>{check.registered ? "Registered" : "Declared only"}</Badge>
                    {check.registered && (check.demo
                      ? <Tooltip label="A demo run is sample data and proves nothing about the vendor."><Badge tone="amber">Demo run</Badge></Tooltip>
                      : <Badge tone={checkStateTone(check.state)}>{checkStateLabel(check.state)}</Badge>)}
                  </span>
                </div>)}
              </div>}
          </section>

          <section className="compliance-drawer__section" aria-labelledby="control-monitors-heading">
            <header>
              <h3 id="control-monitors-heading">Control monitors</h3>
              <span className="compliance-count">{selected.monitors.length}</span>
              <p>Rules checked against {PRODUCT_NAME}'s own records. A monitor with no records, or built on sample records, is not proof.</p>
            </header>
            {selected.monitors.length === 0
              ? <p className="quiet-empty">No monitor covers this control yet.</p>
              : <div className="compliance-rows">
                {selected.monitors.map(monitor => <div className="simple-row control-check" key={monitor.id}>
                  <Gauge size={16}/>
                  <span><strong>{monitor.title}</strong></span>
                  <span className="control-check__badges">
                    <Badge tone={MONITOR_STATUS[monitor.status].tone}>{MONITOR_STATUS[monitor.status].label}</Badge>
                    {monitor.sample_based && <Tooltip label="Built on sample records, so it does not count as proof."><Badge tone="purple">Sample records</Badge></Tooltip>}
                  </span>
                </div>)}
              </div>}
            {can("monitors:read")
              ? <Link to="/monitors" className="inline-link">Open monitors <ArrowRight size={14}/></Link>
              : <small className="quiet-inline">Your role cannot open the monitors page.</small>}
          </section>

          <section className="compliance-drawer__section">
            <header><h3>Ownership</h3><p>The accountable owner answers for this control in an audit.</p></header>
            <label className="control-field">Owner
              <select value={selected.owner_user_id ?? ""} disabled={!selected.can.assign_owner.allowed || patchingKey("owner_user_id")}
                onChange={event => patch.mutate({
                  id: selected.id,
                  patch: { owner_user_id: event.target.value || null },
                  label: "Owner updated",
                })}>
                <option value="">Unassigned</option>
                {users.map(user => <option key={user.id} value={user.id}>{user.name} ({user.role})</option>)}
              </select>
              {!selected.can.assign_owner.allowed && selected.can.assign_owner.reason && <small className="control-field__reason">{selected.can.assign_owner.reason}</small>}
            </label>
          </section>

          <section className="compliance-drawer__section">
            <header><h3>Implementation status</h3><p>Readiness is derived from linked proof, never set by hand. Hover a disabled option to see why.</p></header>
            <div className="control-status-buttons">
              {(["not_started", "in_progress", "implemented", "not_applicable"] as ImplementationStatus[]).map(status => {
                const gate = status === "implemented" ? selected.can.mark_implemented
                  : status === "not_applicable" ? selected.can.mark_not_applicable : selected.can.edit;
                const active = selected.implementation_status === status;
                return <Tooltip key={status} label={gate.allowed ? IMPLEMENTATION_LABELS[status] : gate.reason}>
                  <Button size="sm" variant={active ? "primary" : "default"} disabled={!gate.allowed || active}
                    loading={patching("implementation_status", status)} aria-pressed={active}
                    onClick={() => patch.mutate({ id: selected.id, patch: { implementation_status: status }, label: IMPLEMENTATION_LABELS[status] })}>
                    {status === "not_applicable" ? <Ban size={14}/> : <CircleCheck size={14}/>} {IMPLEMENTATION_LABELS[status]}
                  </Button>
                </Tooltip>;
              })}
            </div>
          </section>

          <section className="compliance-drawer__section">
            <header><h3>Exception</h3><p>Required before a control can be excluded from scope.</p></header>
            <label className="control-field">Exception note
              <textarea value={exceptionDraft} rows={3} placeholder="Required before excluding a control from scope"
                onChange={event => setDraft("exception", event.target.value)}/>
            </label>
            <div className="compliance-inline-actions">
              <small>{exceptionDraft === selected.exception_note ? "No unsaved changes" : "Unsaved changes"}</small>
              <Button size="sm" disabled={exceptionDraft === selected.exception_note} loading={patchingKey("exception_note")}
                onClick={() => patch.mutate({ id: selected.id, patch: { exception_note: exceptionDraft }, label: "Exception note saved" })}>
                Save exception note
              </Button>
            </div>
          </section>
        </div>}

        {drawerTab === "evidence" && <div className="control-evidence compliance-tab-panel">
          {!selected.can.link_evidence.allowed && selected.can.link_evidence.reason && <p className="compliance-reason"><CircleAlert size={14}/> {selected.can.link_evidence.reason}</p>}
          <section className="compliance-drawer__section">
            <header><h3>Linked documents</h3><span className="compliance-count">{selected.documents.length}</span></header>
            {selected.documents.length === 0
              ? <EmptyState icon={<FileText size={24}/>} title="No evidence linked" copy="Link a document so this control can be marked implemented."/>
              : <div className="compliance-rows">
                {selected.documents.map(document => <div className="simple-row" key={document.id}>
                  <FileText size={16}/>
                  <span>{document.title}</span>
                  <Badge tone={document.status === "current" ? "green" : document.status === "expired" ? "red" : "neutral"}>{document.status}</Badge>
                  <Button size="sm" variant="ghost" disabled={!selected.can.link_evidence.allowed || (unlink.isPending && unlink.variables?.documentId !== document.id)}
                    loading={unlink.isPending && unlink.variables?.documentId === document.id}
                    onClick={() => unlink.mutate({ controlId: selected.id, documentId: document.id })}>
                    <Unlink size={14}/> Unlink
                  </Button>
                </div>)}
              </div>}
            <label className="control-field compliance-link-field">
              <span className="control-field__label"><Link2 size={14}/> Link more evidence</span>
              <select className="control-link-select" defaultValue=""
                disabled={!selected.can.link_evidence.allowed || link.isPending}
                onChange={event => {
                  if (!event.target.value) return;
                  link.mutate({ controlId: selected.id, documentId: event.target.value });
                  event.target.value = "";
                }}>
                <option value="">Choose a document</option>
                {(documents.data?.documents ?? [])
                  .filter(document => !selected.documents.some(item => item.id === document.id))
                  .map(document => <option key={document.id} value={document.id}>{document.title}</option>)}
              </select>
            </label>
          </section>

          <section className="compliance-drawer__section">
            <header><h3>Linked policies</h3><span className="compliance-count">{selected.policies.length}</span></header>
            {selected.policies.length === 0
              ? <p className="quiet-empty">No policy is mapped to this control.</p>
              : <div className="compliance-rows">
                {selected.policies.map(policy => <div className="simple-row" key={policy.id}>
                  <ShieldCheck size={16}/><span>{policy.title}</span><Badge tone="purple">{policy.status}</Badge>
                  <Button size="sm" variant="ghost" disabled={!selected.can.link_evidence.allowed || (unlinkPolicy.isPending && unlinkPolicy.variables?.policyId !== policy.id)}
                    loading={unlinkPolicy.isPending && unlinkPolicy.variables?.policyId === policy.id}
                    onClick={() => unlinkPolicy.mutate({ controlId: selected.id, policyId: policy.id })}>
                    <Unlink size={14}/> Unmap
                  </Button>
                </div>)}
              </div>}
            <label className="control-field compliance-link-field">
              <span className="control-field__label"><Link2 size={14}/> Link a policy</span>
              <select className="control-link-select" defaultValue=""
                disabled={!selected.can.link_evidence.allowed || linkPolicy.isPending}
                onChange={event => {
                  if (!event.target.value) return;
                  linkPolicy.mutate({ controlId: selected.id, policyId: event.target.value });
                  event.target.value = "";
                }}>
                <option value="">Link a policy</option>
                {(policies.data?.policies ?? [])
                  .filter(policy => !selected.policies.some(item => item.id === policy.id))
                  .map(policy => <option key={policy.id} value={policy.id}>{policy.title}</option>)}
              </select>
            </label>
          </section>
        </div>}

        {drawerTab === "notes" && <div className="control-notes compliance-tab-panel">
          <label className="control-field">Implementation notes
            <textarea value={notesDraft} rows={10} onChange={event => setDraft("notes", event.target.value)}
              placeholder="How this control operates, who runs it, and where the evidence comes from"/>
            <small className="control-field__hint">Auditors read these alongside the evidence. Describe the process, not the outcome.</small>
          </label>
          <div className="sticky-drawer-actions">
            <Button onClick={() => setDraft("notes", selected.notes)} disabled={notesDraft === selected.notes}>Revert</Button>
            <Button variant="primary" disabled={notesDraft === selected.notes} loading={patchingKey("notes")}
              onClick={() => patch.mutate({ id: selected.id, patch: { notes: notesDraft }, label: "Notes saved" })}>
              Save notes
            </Button>
          </div>
        </div>}
      </div>}
    </Drawer>
  </Page>;
}
