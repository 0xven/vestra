import { useMemo } from "react";
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import {
  ArrowRight, Blocks, Bug, CircleAlert, FileCheck2, Gauge, Layers, LockKeyhole, PlugZap, ShieldCheck, UserRoundCheck,
} from "lucide-react";
import { Link } from "react-router";
import {
  Badge, Button, Card, EmptyState, KpiTile, Page, PageHeader, Panel, Progress, Skeleton, SkeletonText, Status, TrendArea, trackSpotlight,
} from "../components/ui";
import { FrameworkSwitcher } from "../components/FrameworkSwitcher";
import { OnboardingChecklist } from "../components/OnboardingChecklist";
import { complianceQueryKeys, fetchComplianceDashboard, fetchIntegrationFramework } from "../lib/complianceApi";
import {
  complianceQueryKeysV2, fetchAccessRequests, fetchAudits, fetchFindings,
  fetchReadinessHistory, fetchRisks, peopleQueryKeys, riskQueryKeys, type ReadinessHistory,
} from "../lib/appApi";
import { fetchOnboardingStatus, onboardingQueryKeys } from "../lib/onboardingApi";
import { frameworkKey, hasApplicableControls, useFrameworkSelection } from "../lib/frameworks";
import { usePermissions } from "../lib/permissions";

/**
 * Program posture, derived on every read.
 *
 * Every number here comes from an API: framework readiness from control state,
 * monitoring coverage and evidence from the check catalog, the open-work tiles
 * from the registers that own those records, and the 30 day trend from the
 * readiness recorded after each check run and by the daily snapshot. Days
 * nothing recorded stay gaps; nothing is filled in.
 * "My work" is the personal counterpart to this page.
 */
export function DashboardPage() {
  const { can, canVisit } = usePermissions();

  // The headline framework is the one chosen in the switcher (the `framework`
  // URL param), else the one with the most applicable controls. Readiness is a
  // share of applicable controls, so a placeholder with no controls and a
  // framework whose controls are all excluded are never the headline, and
  // nothing is hardcoded to one standard.
  const selection = useFrameworkSelection({ onlyApplicable: true, fallback: "largest" });
  const frameworks = selection.query;
  const lead = selection.framework;
  // True only once the frameworks request succeeded and none has an applicable
  // control: the workspace truly has nothing to lead with. A failed request is
  // not that.
  const noFramework = frameworks.isSuccess && lead === null;

  // Appstore framework ids are org-namespaced ("soc2::<org-id>"); the catalog
  // framework id `/api/dashboard` expects is the prefix before "::". With no
  // framework to name, the request omits it and the API answers with its default.
  const leadFrameworkId = lead ? frameworkKey(lead.id) : undefined;
  // Where a link into the lead framework's controls goes.
  const controlsLink = `/controls${leadFrameworkId ? `?framework=${encodeURIComponent(leadFrameworkId)}` : ""}`;

  // Readiness history is framework data, so it needs the same access the
  // readiness headline does, and it waits for the lead framework to be known.
  const canReadReadiness = can("frameworks:read");
  const dashboard = useQuery({
    queryKey: [...complianceQueryKeys.dashboard, leadFrameworkId ?? "default"],
    queryFn: ({ signal }) => fetchComplianceDashboard({ signal, ...(leadFrameworkId ? { framework: leadFrameworkId } : {}) }),
    // A role that can read frameworks waits for them to settle (success or
    // failure), so the dashboard is asked for once, for the right framework.
    // One that cannot would only wait on a request that is refused.
    enabled: !canReadReadiness || !frameworks.isPending,
  });
  const history = useQuery({
    queryKey: complianceQueryKeysV2.readinessHistory(leadFrameworkId ?? "none"),
    queryFn: () => fetchReadinessHistory(leadFrameworkId as string),
    enabled: canReadReadiness && leadFrameworkId !== undefined,
  });
  // Each open-work register is asked for only when the role may read it. A
  // refused, failed, or loading register is never shown as zero: "Clear" is
  // claimed only once every register the role can read has answered.
  const mayReadFindings = can("vulnerabilities:read");
  const mayReadRisks = can("risks:read");
  const mayReadAudits = can("audits:read");
  const mayReadRequests = can("access:read");
  const findings = useQuery({ queryKey: riskQueryKeys.findings, queryFn: () => fetchFindings(), enabled: mayReadFindings });
  const risks = useQuery({ queryKey: riskQueryKeys.risks, queryFn: () => fetchRisks(), enabled: mayReadRisks });
  const audits = useQuery({ queryKey: complianceQueryKeysV2.audits, queryFn: fetchAudits, enabled: mayReadAudits });
  const requests = useQuery({ queryKey: peopleQueryKeys.accessRequests, queryFn: fetchAccessRequests, enabled: mayReadRequests });
  const providers = useQuery({
    queryKey: complianceQueryKeys.integrations,
    queryFn: ({ signal }) => fetchIntegrationFramework({ signal }),
  });
  const onboarding = useQuery({
    queryKey: onboardingQueryKeys.status,
    queryFn: fetchOnboardingStatus,
    retry: false,
  });
  const onboardingActive = onboarding.isSuccess && !onboarding.data.dismissed && !onboarding.data.all_complete;

  const isError = dashboard.isError;
  // The control figures belong to a framework. With none loaded, the API's
  // default answer is not about this workspace, so none of it is shown.
  const metrics = noFramework ? undefined : dashboard.data?.metrics;
  const standard = noFramework ? undefined : dashboard.data?.meta;

  const open = useMemo(() => ({
    breached: (findings.data?.findings ?? []).filter((item) => item.is_breached && item.status !== "resolved" && item.status !== "verified").length,
    risksInReview: (risks.data?.risks ?? []).filter((item) => item.status === "in_review").length,
    auditRequests: (audits.data?.audits ?? []).reduce((total, audit) => total + audit.request_open, 0),
    accessPending: (requests.data?.requests ?? []).filter((item) => item.effective_status === "pending").length,
  }), [audits.data, findings.data, requests.data, risks.data]);

  const openSources = {
    controls: { allowed: true, query: dashboard, value: metrics?.attention_controls ?? 0 },
    breached: { allowed: mayReadFindings, query: findings, value: open.breached },
    risks: { allowed: mayReadRisks, query: risks, value: open.risksInReview },
    audits: { allowed: mayReadAudits, query: audits, value: open.auditRequests },
    access: { allowed: mayReadRequests, query: requests, value: open.accessPending },
  } satisfies Record<string, OpenSource>;
  const sources: OpenSource[] = Object.values(openSources);
  const readable = sources.filter((source) => source.allowed);
  const openPending = readable.some((source) => source.query.isPending);
  const openFailed = readable.some((source) => source.query.isError);
  const openComplete = !openPending && !openFailed;
  const openTotal = readable.filter((source) => source.query.isSuccess).reduce((total, source) => total + source.value, 0);
  const hiddenRegisters = sources.length - readable.length;
  const openTone = open.breached || (metrics?.attention_controls ?? 0) ? "red" : openTotal ? "amber" : openComplete ? "green" : "neutral";
  const openHint = openFailed
    ? "Some registers could not be read, so this may be incomplete"
    : openTotal ? "Waiting across controls and registers"
    : hiddenRegisters ? "Nothing waiting in the registers your role can read"
    : "Nothing waiting";
  // "Mapped" means the same thing as the headline's rule: at least one applicable control.
  const mappedFrameworks = (frameworks.data?.frameworks ?? []).filter(hasApplicableControls).length;
  // Only a real (non-demo) run that recorded evidence counts as collecting.
  const connectorCount = providers.data?.providers.length ?? 0;
  const connected = (providers.data?.providers ?? []).filter((item) => item.state === "verified").length;
  // A run counts only when it is not a demo run: demo runs prove nothing about a vendor.
  const hasRealRun = (dashboard.data?.recent_runs ?? []).some((run) => run.trigger !== "demo") ||
    (dashboard.data?.demo_evidence_count !== undefined && dashboard.data.evidence_count > dashboard.data.demo_evidence_count);
  const loadingMetrics = dashboard.isPending;
  const demoSnapshots = dashboard.data?.demo_evidence_count ?? 0;
  const readiness = lead?.readiness_percent ?? 0;

  const latest = dashboard.data?.recent_snapshots[0];
  const quickLinks = [
    canVisit("/integrations") && {
      to: "/integrations",
      icon: <PlugZap size={16} aria-hidden="true"/>,
      title: "Integrations Hub",
      badge: connectorCount > 0 ? `${connectorCount} live connector${connectorCount === 1 ? "" : "s"}` : "Live connectors",
      detail: connectorCount > 0 && connected > 0
        ? `${connected} of ${connectorCount} collecting evidence`
        : "Live read-only connectors for cloud, identity, code, and security",
    },
    canVisit("/integrations/mcp") && {
      to: "/integrations/mcp",
      icon: <Blocks size={16} aria-hidden="true"/>,
      title: "MCP Integrations Studio",
      badge: "MCP",
      detail: "Configure MCP servers and agent-ready evidence tools",
    },
    canVisit("/common-controls") && canVisit("/controls") && {
      to: "/common-controls",
      icon: <Layers size={16} aria-hidden="true"/>,
      title: "Common Controls Matrix",
      badge: "Cross-framework",
      detail: "Map shared controls once across active compliance frameworks",
    },
  ].filter((item): item is Exclude<typeof item, false> => Boolean(item));

  return <Page className="dash-page">
    <section className="program-brief" aria-label="Program overview">
    <PageHeader
      title="Dashboard"
      description="Review your program, investigate a reading, and prepare evidence for the next audit."
      actions={canVisit("/frameworks") && <Link to="/frameworks" className="button button--primary button--md"><Gauge size={16}/> Open frameworks</Link>}
    >
      <div className="overview-api-state">
        <Status state={isError ? "attention" : dashboard.data ? "connected" : "draft"}>
          {isError ? "API offline" : dashboard.data ? "Monitoring API connected" : "Connecting"}
        </Status>
        <span>{dashboard.data
          ? metrics
            ? `${metrics.monitored_controls} monitored control${metrics.monitored_controls === 1 ? "" : "s"} · ${dashboard.data.evidence_count} evidence snapshots`
            : `${dashboard.data.evidence_count} evidence snapshots`
          : isError ? "The local catalog remains available while the API reconnects." : "Loading the latest monitor state."}</span>
        {isError && <Button variant="ghost" size="sm" onClick={() => dashboard.refetch()} loading={dashboard.isFetching}>
          Retry
        </Button>}
      </div>
      {frameworks.data && <div className="dash-framework-switch">
        <FrameworkSwitcher frameworks={selection.frameworks} value={lead} onChange={selection.select}/>
      </div>}
    </PageHeader>
    <aside className="program-brief__record">
      <span className="program-brief__label"><ShieldCheck size={16}/> Latest observation</span>
      {latest ? <>
        <strong>{latest.control_id}</strong>
        <span>{latest.check_module}</span>
        <small>{latest.is_demo === true ? "Demo · " : ""}{latest.status} · {new Date(latest.checked_at).toLocaleDateString()}</small>
      </> : <strong>{isError ? "Evidence unavailable" : loadingMetrics ? "Loading records" : "Awaiting first observation"}</strong>}
      {canVisit("/monitoring") && <Link to="/monitoring">Inspect recent evidence <ArrowRight size={16}/></Link>}
    </aside>
    </section>
    <nav className="program-entry" aria-label="Workspace workflows">
      {canVisit("/controls") && <Link to={controlsLink}><FileCheck2/><span>Scope controls</span><ArrowRight/></Link>}
      {canVisit("/integrations") && <Link to="/integrations"><PlugZap/><span>Manage collection</span><ArrowRight/></Link>}
      {canVisit("/audits") && <Link to="/audits"><Layers/><span>Prepare audit requests</span><ArrowRight/></Link>}
    </nav>

    {quickLinks.length > 0 && <nav
      aria-label="Platform integrations and cross-framework quick links"
      style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 12 }}
    >
      {quickLinks.map(item => (
        <Link
          key={item.to}
          to={item.to}
          className="dash-gap"
          style={{ marginTop: 0, background: "var(--surface)" }}
          onPointerMove={trackSpotlight}
        >
          <span className="dash-gap__icon" style={{ background: "var(--accent-soft)", color: "var(--accent-dark)" }}>
            {item.icon}
          </span>
          <span className="dash-gap__copy">
            <span style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <strong style={{ fontSize: "var(--text-sm)", color: "var(--ink)" }}>{item.title}</strong>
              <Badge tone="blue">{item.badge}</Badge>
            </span>
            <span>{item.detail}</span>
          </span>
        </Link>
      ))}
    </nav>}

    <OnboardingChecklist />

    {dashboard.data && !hasRealRun && !onboardingActive && <section className="empty-state" role="status" aria-label="First run">
      <h2>No vendor check has run yet</h2>
      <p>{dashboard.data.recent_runs.length
        ? "The recent runs are demo runs, which prove nothing about a vendor. Figures here are not audit evidence until a connected provider's check runs."
        : "No check run is recorded. Connect a provider and run its check to start collecting evidence; until then nothing here is evidence."}</p>
      <p>Sample records, where a workspace has them, carry a Sample badge and never prove a control. To start on real data:</p>
      <ol className="dash-first-run-steps">
        {canVisit("/frameworks") && <li><Link to="/frameworks" className="inline-link">Check the frameworks in scope</Link> and assign control owners.</li>}
        {can("connectors:manage")
          ? <li><Link to="/admin/connectors" className="inline-link">Add connector credentials</Link> for your cloud, identity, code, and security providers, then run their checks.</li>
          : canVisit("/integrations") && <li><Link to="/integrations" className="inline-link">See which providers have automated checks</Link>; an admin adds their credentials.</li>}
        {can("documents:write") && <li><Link to="/documents" className="inline-link">Upload evidence documents</Link> and publish policies for controls no check covers.</li>}
        {can("users:manage") && <li><Link to="/admin/users" className="inline-link">Invite the people</Link> who own and approve controls.</li>}
      </ol>
    </section>}

    {/* One headline figure on the dark surface, then three supporting ones.
        Every value is read from an API. */}
    <section className="dash-kpis" aria-label="Program summary">
      <KpiTile
        feature
        label={lead ? `${lead.name} readiness` : "Program readiness"}
        value={frameworks.isPending ? <Skeleton width={96} height={34}/> : lead ? `${readiness}%` : "None"}
        icon={<Gauge size={15}/>}
        hint={lead ? `${lead.control_ready} of ${lead.control_applicable} applicable controls ready` : frameworks.isPending ? "Loading frameworks" : "No framework has controls mapped yet"}
      />
      <KpiTile
        label="Open work"
        value={openPending ? <Skeleton width={54} height={30}/> : openTotal}
        icon={<CircleAlert size={15}/>}
        tone={openPending ? "neutral" : openTone}
        hint={openPending ? "Loading the registers" : openHint}
      />
      <KpiTile
        label="Frameworks mapped"
        value={frameworks.isPending ? <Skeleton width={54} height={30}/> : mappedFrameworks}
        icon={<FileCheck2 size={15}/>}
        tone={mappedFrameworks ? "purple" : "neutral"}
        hint={frameworks.data ? `Of ${frameworks.data.frameworks.length} loaded in this workspace` : "Loading frameworks"}
      />
      <KpiTile
        label="Evidence snapshots"
        value={loadingMetrics ? <Skeleton width={54} height={30}/> : (dashboard.data?.evidence_count ?? 0)}
        icon={<ShieldCheck size={15}/>}
        tone="blue"
        hint={demoSnapshots
          ? `${demoSnapshots} from demo runs, which prove nothing`
          : "Timestamped, hashed, and retained"}
      />
    </section>

    <div className="dash-hero">
      <ReadinessTrend
        name={lead?.name ?? null}
        allowed={canReadReadiness}
        frameworksPending={frameworks.isPending}
        frameworksFailed={frameworks.isError}
        history={history}
        retry={() => { void (frameworks.isError ? frameworks.refetch() : history.refetch()); }}
        retrying={frameworks.isFetching || history.isFetching}
      />

      <Card className="dash-program">
        <header className="dash-card-head">
          <div>
            <span className="section-kicker">{standard ? `${standard.framework} v${standard.version}` : "Framework"}</span>
            <h2>Program overview</h2>
            <p>Readiness is recomputed from control state on every read, so it cannot drift from what the controls say.</p>
          </div>
          {dashboard.data && (
            hasRealRun
              ? <Badge tone="green">Live posture</Badge>
              : demoSnapshots > 0 || dashboard.data.recent_runs.length > 0
                ? <Badge tone="amber">Demo runs only</Badge>
                : <Badge tone="neutral">Awaiting live checks</Badge>
          )}
        </header>
        {noFramework
          ? <EmptyState icon={<Layers size={24}/>} title="No framework has controls mapped yet"
              copy={`${frameworks.data?.frameworks.length === 0
                ? "This workspace has no framework loaded, so there is no readiness to report."
                : "Frameworks are loaded, but none has an applicable control, so there is no readiness to report."} Readiness, the trend, and the figures here fill in as controls are mapped and proven.`}
              action={<Link to="/frameworks" className="button button--default button--md">Open frameworks</Link>}/>
          : <>
            <div className="dash-measures">
              <Measure label="Controls ready" value={lead ? `${lead.control_ready} of ${lead.control_applicable}` : frameworks.isPending ? "Loading" : "Unavailable"}
                percent={readiness} tone="green"/>
              <Measure label="Automated coverage" value={metrics ? `${metrics.monitored_controls} of ${metrics.total_controls} controls` : "Loading"}
                percent={metrics?.automated_coverage_percent ?? 0} tone="purple"/>
              {/* The bar and the number are the same quantity. Pairing the
                  evidence count with a health percentage read as "14 snapshots
                  is 0 percent", which is two different things. */}
              <Measure label="Monitor health" value={metrics ? `${metrics.monitor_health_percent}% of ${metrics.monitored_controls} passing` : "Loading"}
                percent={metrics?.monitor_health_percent ?? 0} tone="neutral"/>
            </div>
            <Link to={controlsLink} className="dash-gap" onPointerMove={trackSpotlight}>
              <span className="dash-gap__icon"><CircleAlert size={17}/></span>
              <span className="dash-gap__copy">
                <small>Biggest gap</small>
                <strong>{lead ? `${lead.unowned_controls} controls unowned` : frameworks.isPending ? "Loading frameworks" : "Frameworks unavailable"}</strong>
                <span>{lead ? `of ${lead.control_applicable} applicable in ${lead.name}` : frameworks.isPending ? "Readiness is computed from control state" : "Framework readiness could not be read"}</span>
              </span>
              <span className="dash-gap__go">{lead && lead.unowned_controls === 0 ? "Open controls" : "Assign owners"} <ArrowRight size={15}/></span>
            </Link>
          </>}
      </Card>
    </div>

    {/* Grouped by question: what needs doing, how ready are we, what is
        automated. Each panel summary carries its own live figure, so
        collapsing one loses the detail, never the number. */}
    <div className="dash-split">
      <Panel
        title="Open work"
        summary={openPending ? "Loading" : `${openTotal === 1 ? "1 item waiting" : `${openTotal} items waiting`}${openFailed ? ", some registers unavailable" : ""}`}
        badge={openPending ? undefined : <Badge tone={openTone === "neutral" ? "amber" : openTone}>
          {openTotal ? "Needs action" : openComplete ? "Clear" : "Incomplete"}
        </Badge>}
      >
        <div className="dashboard-open-grid">
          <OpenRow icon={<CircleAlert size={16}/>} tone="red" label="Controls needing attention" source={openSources.controls} to={controlsLink}/>
          {mayReadFindings && <OpenRow icon={<Bug size={16}/>} tone="red" label="Vulnerabilities past their window" source={openSources.breached} to="/vulnerabilities"/>}
          {mayReadRisks && <OpenRow icon={<Gauge size={16}/>} tone="amber" label="Risks awaiting approval" source={openSources.risks} to="/risks"/>}
          {mayReadAudits && <OpenRow icon={<FileCheck2 size={16}/>} tone="amber" label="Open audit requests" source={openSources.audits} to="/audits"/>}
          {mayReadRequests && <OpenRow icon={<LockKeyhole size={16}/>} tone="blue" label="Access requests pending" source={openSources.access} to="/access-requests"/>}
        </div>
        {hiddenRegisters > 0 && <p className="dashboard-empty">Registers your role cannot read are not shown or counted.</p>}
        <Link to="/overview" className="inline-link dash-panel-link"><UserRoundCheck size={14}/> See what is assigned to you <ArrowRight size={14}/></Link>
      </Panel>

      <Panel
        title="Readiness by framework"
        summary={frameworks.data
          ? `${frameworks.data.frameworks.length} framework${frameworks.data.frameworks.length === 1 ? "" : "s"}, ${mappedFrameworks} with controls mapped`
          : "Loading"}
      >
        {frameworks.isPending ? <div className="dash-skeleton"><SkeletonText lines={3}/></div>
          : !frameworks.data?.frameworks.length ? <p className="dashboard-empty">No framework is loaded in this workspace.</p>
          : <div className="dashboard-framework-list">
            {frameworks.data.frameworks.map((framework) => (
              <Link className="dashboard-framework-row" to={`/controls?framework=${encodeURIComponent(frameworkKey(framework.id))}`} key={framework.id}>
                <span className="dash-framework-badge" aria-hidden="true">{framework.name.slice(0, 1)}</span>
                <span className="dash-framework-copy">
                  <strong>{framework.name} {framework.version}</strong>
                  <small>{framework.control_applicable ? `${framework.control_ready} of ${framework.control_applicable} controls ready` : "No controls mapped in this workspace yet"}</small>
                </span>
                <span className="dashboard-framework-meter">
                  <Progress value={framework.readiness_percent} label={`${framework.name} readiness`} tone={framework.readiness_percent >= 80 ? "green" : framework.readiness_percent >= 40 ? "amber" : framework.readiness_percent > 0 ? "purple" : "neutral"}/>
                  <b>{framework.readiness_percent}%</b>
                </span>
              </Link>
            ))}
          </div>}
      </Panel>
    </div>

    <Panel
      title="Automation and evidence"
      defaultOpen={false}
      summary={metrics
        ? `${metrics.monitored_controls} monitored control${metrics.monitored_controls === 1 ? "" : "s"}, ${dashboard.data?.evidence_count ?? 0} snapshots, ${connected} of ${connectorCount} connectors collecting`
        : "Loading"}
    >
      <div className="dash-evidence">
        <Card className="dash-evidence__card">
          <header>
            <span className="dash-evidence__icon"><PlugZap size={17}/></span>
            <h2>Integration health</h2>
            <Status state={connected ? "connected" : "draft"}>{connected ? "Collecting" : "None collecting"}</Status>
          </header>
          <div className="dash-evidence__figure"><strong>{connected}</strong><span>of {connectorCount} connectors collecting evidence</span></div>
          <Progress value={connectorCount ? Math.round((connected / connectorCount) * 100) : 0} tone="purple" label="Connectors collecting evidence"/>
          <p>Only a provider with a registered server-side check can collect evidence, and only a real run counts. Demo runs never do.</p>
          <Link to="/integrations" className="inline-link">Browse integrations <ArrowRight size={14}/></Link>
        </Card>

        <Card className="dash-evidence__card">
          <header>
            <span className="dash-evidence__icon"><ShieldCheck size={17}/></span>
            <h2>Evidence integrity</h2>
            <Badge tone="blue">Immutable by design</Badge>
          </header>
          <div className="dash-evidence__figure"><strong>{dashboard.data?.evidence_count ?? 0}</strong><span>stored snapshots</span></div>
          <p>Every collection attempt is timestamped, hashed, and retained, even when a check cannot run.</p>
          <Link to="/monitoring" className="inline-link">Open monitoring <ArrowRight size={14}/></Link>
        </Card>
      </div>
    </Panel>

  </Page>;
}

const dayLabel = (date: string) =>
  new Date(`${date}T00:00:00Z`).toLocaleDateString("en-US", { month: "short", day: "2-digit", timeZone: "UTC" });
const dayNumber = (date: string) => Date.parse(`${date}T00:00:00Z`) / 86_400_000;

/**
 * The recorded readiness trend for the lead framework. Every point is a day a
 * check run or the daily `snapshot-readiness` command recorded, so a day with
 * no recording is a gap on the time axis rather than an invented value. Fewer
 * than two days is not a trend, and the card says so instead of drawing one.
 */
function ReadinessTrend({ name, allowed, frameworksPending, frameworksFailed, history, retry, retrying }: {
  name: string | null;
  allowed: boolean;
  frameworksPending: boolean;
  frameworksFailed: boolean;
  history: UseQueryResult<ReadinessHistory>;
  retry: () => void;
  retrying: boolean;
}) {
  const points = history.data?.history ?? [];
  const first = points[0];
  const last = points[points.length - 1];
  const fromDemo = points.some(point => point.trigger === "demo_check_run");

  let body: React.ReactNode;
  if (!allowed) {
    body = <div className="dash-trend__empty"><p>Your role cannot read framework readiness, so its history is not shown.</p></div>;
  } else if (frameworksFailed || history.isError) {
    body = <div className="dash-trend__empty">
      <p>Readiness history could not be loaded.</p>
      <Button variant="ghost" size="sm" onClick={retry} loading={retrying}>Retry</Button>
    </div>;
  } else if (frameworksPending || (name !== null && history.isPending)) {
    body = <div className="dash-trend__chart"><Skeleton height={190}/></div>;
  } else if (name === null) {
    body = <div className="dash-trend__empty"><p>No framework has controls mapped yet, so there is no readiness to record.</p></div>;
  } else if (!first || !last || points.length < 2) {
    body = <div className="dash-trend__empty">
      <p><strong>History starts with the first check run.</strong> Run checks or schedule <code>snapshot-readiness</code> daily.</p>
      {last && <p>One day recorded so far: {last.percent}% on {dayLabel(last.date)}. A trend needs at least two.</p>}
    </div>;
  } else {
    const change = last.percent - first.percent;
    body = <>
      <div className="dash-trend__figure">
        <strong>{last.percent}%</strong>
        <span>ready on {dayLabel(last.date)}, {last.passing} of {last.total} applicable controls</span>
        {/* Computed from the recorded series, in percentage points. */}
        <Badge tone={change > 0 ? "green" : change < 0 ? "red" : "neutral"}>
          {change > 0 ? "+" : ""}{change} {Math.abs(change) === 1 ? "point" : "points"} since {dayLabel(first.date)}
        </Badge>
      </div>
      <div className="dash-trend__chart">
        <TrendArea
          points={points.map(point => ({ label: dayLabel(point.date), value: point.percent, at: dayNumber(point.date) }))}
          valueLabel="Readiness"
          caption={`${name} readiness over the last 30 days`}
          ceiling={100}
          formatValue={value => `${value}%`}
        />
      </div>
    </>;
  }

  return <Card className="dash-trend">
    <header className="dash-card-head">
      <div>
        <h2>Continuous readiness</h2>
        <p>{name ?? "Framework"} readiness as recorded after each check run and by the daily snapshot, one point per recorded day.</p>
      </div>
      {/* A day recorded after a demo run proves nothing about a real vendor, so the card says so. */}
      {fromDemo && <Badge tone="amber">Includes demo runs</Badge>}
    </header>
    {body}
  </Card>;
}

function Measure({ label, value, percent, tone }: {
  label: string; value: string; percent: number; tone: "green" | "purple" | "neutral";
}) {
  return <div className="dash-measure">
    <span>{label}</span>
    <strong>{value}</strong>
    <Progress value={percent} tone={tone} label={`${label}: ${percent}%`}/>
  </div>;
}

/** One register feeding "Open work": whether the role may read it, its query, and its count once loaded. */
type OpenSource = { allowed: boolean; query: Pick<UseQueryResult<unknown>, "isPending" | "isError" | "isSuccess">; value: number };

function OpenRow({ icon, tone, label, source, to }: {
  icon: React.ReactNode;
  tone: "red" | "amber" | "blue";
  label: string;
  source: OpenSource;
  to: string;
}) {
  const known = source.query.isSuccess;
  return <Link to={to} className={`dashboard-open-row dashboard-open-row--${known && source.value ? tone : "clear"}`} onPointerMove={trackSpotlight}>
    <span className="dashboard-open-icon">{icon}</span>
    <span>{label}</span>
    <strong>{known ? source.value : source.query.isError ? "Unavailable" : <Skeleton width={24} height={16}/>}</strong>
    <ArrowRight size={15}/>
  </Link>;
}
