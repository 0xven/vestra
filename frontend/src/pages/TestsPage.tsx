import { actorCan } from "../lib/permissions";
import { PRODUCT_NAME } from "../lib/brand";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router";
import {
  ArrowLeft,
  Bot,
  CheckCircle2,
  ChevronRight,
  Clock3,
  Code2,
  ExternalLink,
  FileCheck2,
  Filter,
  History,
  ListChecks,
  MoreHorizontal,
  Plus,
  RefreshCcw,
  ShieldAlert,
  SlidersHorizontal,
  UsersRound,
  WandSparkles,
  X,
} from "lucide-react";
import { automatedTests } from "../data";
import type { AutomatedTest } from "../types";
import {
  complianceMutationKeys,
  complianceQueryKeys,
  fetchComplianceDashboard,
  runDemoComplianceChecks,
} from "../lib/complianceApi";
import { AppApiError, appQueryKeys, complianceQueryKeysV2, fetchControls, fetchFrameworks, fetchSession } from "../lib/appApi";
import {
  createCustomTest, CUSTOM_TEST_CATEGORIES, deleteCustomTest, fetchCustomTests, programQueryKeys, updateCustomTest,
} from "../lib/programApi";
import type { CustomTest } from "../lib/programApi";
import {
  Avatar,
  Badge,
  Button,
  Card,
  Drawer,
  EmptyState,
  IconButton,
  Modal,
  Page,
  PageHeader,
  Progress,
  Ring,
  SearchField,
  SegmentedControl,
  Skeleton,
  SkeletonText,
  Status,
  Tabs,
  trackSpotlight,
} from "../components/ui";

type TestStatusFilter = "all" | AutomatedTest["state"];
type RunPhase = "idle" | "running" | "complete";

interface MonitoringEvent {
  id: string;
  title: string;
  detail: string;
  kind: "Evidence refreshed" | "Change detected" | "Drift detected" | "Blocked";
  state: AutomatedTest["state"];
  testId: string;
  source: string;
  control: string;
  occurred: string;
}

interface NewTestDraft {
  name: string;
  description: string;
  category: CustomTest["category"];
  source: string;
  owner_user_id: string;
  framework_id: string;
  control_id: string;
}

interface TestTask {
  id: string;
  title: string;
  owner: string;
  due: string;
  status: "Open" | "In progress";
}

interface ResourceResult {
  name: string;
  context: string;
}

const monitoringEvents: MonitoringEvent[] = [
  {
    id: "event-public-ssh",
    title: "Public SSH exposure remains unresolved",
    detail: "Three EC2 security groups still permit inbound SSH traffic from the public internet.",
    kind: "Drift detected",
    state: "overdue",
    testId: "public-ssh",
    source: "Amazon Web Services",
    control: "PCI DSS 1.2.1",
    occurred: "15m ago",
  },
  {
    id: "event-mfa",
    title: "Privileged account lost MFA coverage",
    detail: "One active administrator no longer satisfies the enforced authentication policy.",
    kind: "Change detected",
    state: "failing",
    testId: "mfa",
    source: "Microsoft Entra ID",
    control: "PCI DSS 8.4.2",
    occurred: "24m ago",
  },
  {
    id: "event-audit-logs",
    title: "Audit log evidence refreshed",
    detail: "Cloud activity log evidence was recollected across all in-scope subscriptions.",
    kind: "Evidence refreshed",
    state: "passing",
    testId: "audit-logs",
    source: "AWS + Azure",
    control: "PCI DSS 10.2.1",
    occurred: "42m ago",
  },
  {
    id: "event-endpoint",
    title: "Endpoint agent health changed",
    detail: "Twelve enrolled devices stopped reporting a healthy endpoint protection agent.",
    kind: "Change detected",
    state: "failing",
    testId: "endpoint",
    source: "CrowdStrike",
    control: "PCI DSS 5.2.1",
    occurred: "2h ago",
  },
  {
    id: "event-root-mfa",
    title: "Root account evidence verified",
    detail: "The root account MFA device remains enabled and available for recovery.",
    kind: "Evidence refreshed",
    state: "passing",
    testId: "root-mfa",
    source: "Amazon Web Services",
    control: "SOC 2 CC6.1",
    occurred: "3h ago",
  },
  {
    id: "event-storage",
    title: "Anonymous storage access blocked",
    detail: "A public access policy was prevented before it could affect an in-scope bucket.",
    kind: "Blocked",
    state: "passing",
    testId: "storage-public",
    source: "Amazon Web Services",
    control: "ISO 27001 A.8.3",
    occurred: "5h ago",
  },
];

const initialDraft: NewTestDraft = {
  name: "",
  description: "",
  category: "Access",
  source: "",
  owner_user_id: "",
  framework_id: "",
  control_id: "",
};

export function TestsPage() {
  const { testId } = useParams();
  return testId ? <TestDetail testId={testId} /> : <TestsIndex />;
}

function TestsIndex() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState("catalog");
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<TestStatusFilter>("all");
  const [lastRunById, setLastRunById] = useState<Record<string, string>>({});
  const [runningTestId, setRunningTestId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<NewTestDraft>(initialDraft);
  const [notice, setNotice] = useState("");
  const runAll = useRunSimulation();
  const runSingle = useRunSimulation();
  const dashboardQuery = useQuery({
    queryKey: complianceQueryKeys.dashboard,
    queryFn: ({ signal }) => fetchComplianceDashboard({ signal }),
  });
  const backendRun = useMutation({
    mutationKey: complianceMutationKeys.runDemoChecks,
    mutationFn: () => runDemoComplianceChecks(),
  });
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const customTests = useQuery({ queryKey: programQueryKeys.customTests, queryFn: fetchCustomTests });
  const frameworks = useQuery({ queryKey: complianceQueryKeysV2.frameworks, queryFn: fetchFrameworks });
  const controls = useQuery({ queryKey: complianceQueryKeysV2.controls, queryFn: () => fetchControls() });
  const definitions = customTests.data?.tests ?? [];
  const mayAuthor = actorCan(session.data, "custom_tests:write");
  const createDefinition = useMutation({
    mutationFn: (input: NewTestDraft) => createCustomTest({
      name: input.name.trim(), description: input.description.trim(), category: input.category,
      source: input.source.trim(), owner_user_id: input.owner_user_id || null,
      framework_id: input.framework_id || null, control_id: input.control_id || null,
    }),
    onSuccess: (result) => {
      void queryClient.invalidateQueries({ queryKey: programQueryKeys.customTests });
      setDraft(initialDraft);
      setCreateOpen(false);
      setQuery("");
      setTab("custom");
      setNotice(result.test.name + " was saved as a definition. Nothing runs it until a check module is registered.");
    },
    onError: (error) => setNotice(error instanceof AppApiError ? error.message : "The test could not be saved."),
  });

  const allTests = useMemo(
    () =>
      automatedTests.map((test) => {
        const lastRun = lastRunById[test.id];
        return lastRun ? { ...test, lastRun } : test;
      }),
    [lastRunById],
  );

  const visibleTests = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return allTests.filter((test) => {
      const matchesStatus = statusFilter === "all" || test.state === statusFilter;
      const searchable = [
        test.name,
        test.description,
        test.category,
        test.source,
        test.owner,
        ...test.frameworks,
      ]
        .join(" ")
        .toLowerCase();
      return matchesStatus && (!normalizedQuery || searchable.includes(normalizedQuery));
    });
  }, [allTests, query, statusFilter]);

  const visibleEvents = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return monitoringEvents.filter((event) => {
      const matchesStatus = statusFilter === "all" || event.state === statusFilter;
      const searchable = [
        event.title,
        event.detail,
        event.kind,
        event.source,
        event.control,
      ]
        .join(" ")
        .toLowerCase();
      return matchesStatus && (!normalizedQuery || searchable.includes(normalizedQuery));
    });
  }, [query, statusFilter]);

  const frameworkGroups = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    const frameworkNames = Array.from(new Set(allTests.flatMap((test) => test.frameworks))).sort();
    return frameworkNames
      .map((framework) => {
        const tests = allTests.filter((test) => {
          const matchesFramework = test.frameworks.includes(framework);
          const matchesStatus = statusFilter === "all" || test.state === statusFilter;
          const matchesQuery =
            !normalizedQuery ||
            framework.toLowerCase().includes(normalizedQuery) ||
            test.name.toLowerCase().includes(normalizedQuery);
          return matchesFramework && matchesStatus && matchesQuery;
        });
        return {
          framework,
          tests,
          passing: tests.filter((test) => test.state === "passing").length,
        };
      })
      .filter((group) => group.tests.length > 0);
  }, [allTests, query, statusFilter]);

  const counts = {
    all: allTests.length,
    passing: allTests.filter((test) => test.state === "passing").length,
    failing: allTests.filter((test) => test.state === "failing").length,
    overdue: allTests.filter((test) => test.state === "overdue").length,
  };
  const totalResources = allTests.reduce((sum, test) => sum + test.resources, 0);
  const failingResources = allTests.reduce((sum, test) => sum + test.failing, 0);
  const passingResources = Math.max(0, totalResources - failingResources);
  const resourcePassRate = totalResources
    ? Math.round((passingResources / totalResources) * 100)
    : 100;
  const connectedSources = new Set(allTests.map((test) => test.source)).size;

  const handleRunAll = () => {
    backendRun.mutate(undefined, {
      onSuccess: (response) => {
        queryClient.setQueryData(complianceQueryKeys.dashboard, response.dashboard);
        const completed = response.outcome.results.length;
        setNotice(
          "Backend demo run completed " + completed +
          (completed === 1 ? " registered check. " : " registered checks. ") +
          "The static catalog simulations were refreshed separately.",
        );
      },
      onError: (error) => {
        setNotice(
          error instanceof Error
            ? error.message
            : "The backend demo run could not be completed. The browser preview was still refreshed.",
        );
      },
    });
    runAll.start(() => {
      setLastRunById(
        Object.fromEntries(allTests.map((test) => [test.id, "Just now"])),
      );
    });
  };

  const handleRunSingle = (testId: string) => {
    setRunningTestId(testId);
    runSingle.start(() => {
      setLastRunById((current) => ({ ...current, [testId]: "Just now" }));
      const test = allTests.find((item) => item.id === testId);
      setNotice(
        "Demo run finished for " +
          (test?.name ?? "this test") +
          ". No connected provider was called.",
      );
    });
  };

  const visibleDefinitions = definitions.filter((test) =>
    `${test.name} ${test.description} ${test.source} ${test.category} ${test.framework_name ?? ""}`
      .toLowerCase().includes(query.trim().toLowerCase()));

  const handleCreateTest = () => {
    if (!draft.name.trim()) return;
    createDefinition.mutate(draft);
  };

  const resultCount =
    tab === "activity"
      ? visibleEvents.length
      : tab === "custom"
        ? visibleDefinitions.length
      : tab === "frameworks"
        ? frameworkGroups.length
        : visibleTests.length;
  const noticeIsError = /unable|could not|failed|unexpected/i.test(notice);

  const runningAll = runAll.phase === "running" || backendRun.isPending;
  const needAttention = counts.failing + counts.overdue;

  return (
    <Page className="tests-page">
      <PageHeader
        eyebrow="Monitoring"
        title="Tests"
        description="Continuous checks, current evidence, and control drift across every connected system."
        actions={
          <div className="tests-header-actions">
            <Button onClick={handleRunAll} loading={runningAll} className="tests-run-all">
              {runAll.phase === "complete" ? <CheckCircle2 size={16} /> : <RefreshCcw size={16} />}
              {backendRun.isPending ? "Running backend check" : runActionLabel(runAll.phase, "Run all", "Refreshing " + allTests.length + " previews")}
            </Button>
            <Button variant="primary" disabled={!mayAuthor} title={mayAuthor || session.isPending ? undefined : "Your role cannot define tests"} onClick={() => setCreateOpen(true)}>
              <Plus size={16} /> Create test
            </Button>
          </div>
        }
      />

      <div className="prg-banner prg-banner--demo tests-preview-mode">
        <span className="prg-banner__icon"><WandSparkles size={17}/></span>
        <span className="prg-banner__copy">
          <strong>Local demo</strong>
          <small>Catalog runs and monitoring events are simulated in this browser. Custom test definitions are saved to your workspace but nothing runs them. Only registered checks execute.</small>
        </span>
        <Badge tone="purple">Demo state</Badge>
      </div>

      <div className={"tests-api-status " + (dashboardQuery.isSuccess ? "is-connected" : dashboardQuery.isError ? "is-offline" : "is-loading")}>
        <span className="tests-api-status__icon">{dashboardQuery.isSuccess ? <CheckCircle2 size={17}/> : <ShieldAlert size={17}/>}</span>
        <span className="tests-api-status__copy">
          <strong>{dashboardQuery.isSuccess ? `${PRODUCT_NAME} monitoring API connected` : dashboardQuery.isError ? `${PRODUCT_NAME} monitoring API unavailable` : `Connecting to ${PRODUCT_NAME} monitoring API`}</strong>
          <small>{dashboardQuery.data
            ? dashboardQuery.data.metrics.monitored_controls + (dashboardQuery.data.metrics.monitored_controls === 1 ? " monitored control with " : " monitored controls with ") + dashboardQuery.data.evidence_count + " recorded evidence snapshots. The remaining catalog tests are clearly marked demo data."
            : dashboardQuery.isError
              ? "Start the local API on port 5001 to run the registered monitor. Catalog simulations remain available."
              : "Loading registered checks and evidence history from the local API."}</small>
        </span>
        <Badge tone={dashboardQuery.isSuccess ? "green" : dashboardQuery.isError ? "red" : "purple"}>{dashboardQuery.isSuccess ? "Live API" : dashboardQuery.isError ? "Offline" : "Checking"}</Badge>
        <Button size="sm" onClick={() => dashboardQuery.refetch()} loading={dashboardQuery.isFetching}>Refresh</Button>
      </div>

      {notice && (
        <div className={"prg-banner tests-inline-notice " + (noticeIsError ? "prg-banner--error is-error" : "prg-banner--success")} role="status" aria-live="polite">
          <span className="prg-banner__icon">{noticeIsError ? <ShieldAlert size={17}/> : <CheckCircle2 size={17} />}</span>
          <span className="prg-banner__copy"><small>{notice}</small></span>
          <IconButton label="Dismiss notification" onClick={() => setNotice("")}>
            <X size={16} />
          </IconButton>
        </div>
      )}

      <section className="tests-summary" aria-label="Test health summary">
        <Card className="tests-pulse">
          <Ring value={resourcePassRate} size={128} label="passing" tone={resourcePassRate >= 95 ? "green" : "purple"}/>
          <div className="tests-pulse__copy">
            <span className="tests-pulse__kicker">Evidence pulse <Badge tone="purple">Demo data</Badge></span>
            <h2>{passingResources.toLocaleString()} of {totalResources.toLocaleString()} demo resources satisfy their tests</h2>
            <Progress value={resourcePassRate} tone={resourcePassRate >= 95 ? "green" : "amber"} label="Demo resource evidence passing"/>
            <div className="tests-pulse__legend">
              <span><i className="tests-dot tests-dot--green" /> Passing <strong>{counts.passing}</strong></span>
              <span><i className="tests-dot tests-dot--red" /> Failing <strong>{counts.failing}</strong></span>
              <span><i className="tests-dot tests-dot--amber" /> Overdue <strong>{counts.overdue}</strong></span>
              <Badge tone={failingResources ? "amber" : "green"}>{failingResources ? failingResources + " exceptions" : "All clear"}</Badge>
            </div>
          </div>
        </Card>

        <div className="tests-signals">
          <div className={"tests-signal" + (needAttention ? " is-attention" : "")} onPointerMove={trackSpotlight}>
            <span><SlidersHorizontal size={14}/> Need attention</span><strong>{needAttention}</strong><small>Failing or overdue demo tests</small>
          </div>
          <div className="tests-signal" onPointerMove={trackSpotlight}>
            <span><ListChecks size={14}/> Automated tests</span><strong>{counts.all}</strong><small>In the demo catalog</small>
          </div>
          <div className="tests-signal" onPointerMove={trackSpotlight}>
            <span><ShieldAlert size={14}/> Failing resources</span><strong>{failingResources}</strong><small>Across demo scope</small>
          </div>
          <div className="tests-signal" onPointerMove={trackSpotlight}>
            <span><History size={14}/> Sample sources</span><strong>{connectedSources}</strong><small>{monitoringEvents.length} sample events</small>
          </div>
        </div>
      </section>

      <Tabs
        active={tab}
        onChange={setTab}
        items={[
          { id: "catalog", label: "Test catalog", count: allTests.length },
          { id: "custom", label: "Custom definitions", count: definitions.length },
          { id: "activity", label: "Monitoring activity", count: monitoringEvents.length },
          { id: "frameworks", label: "By framework" },
        ]}
      />

      <div className="tests-operations-bar">
        <SearchField
          value={query}
          onChange={setQuery}
          className="tests-catalog-search"
          placeholder={tab === "activity" ? "Search monitoring events" : "Search tests, sources, or frameworks"}
        />
        <SegmentedControl<TestStatusFilter>
          label="Filter tests by status"
          value={statusFilter}
          onChange={setStatusFilter}
          options={(["all", "passing", "failing", "overdue"] as TestStatusFilter[]).map((filter) => ({
            id: filter, label: filter === "all" ? "All" : formatTestState(filter), count: counts[filter],
          }))}
        />
        {(query || statusFilter !== "all") && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setQuery("");
              setStatusFilter("all");
            }}
          >
            <Filter size={15} /> Clear filters
          </Button>
        )}
        <span className="prg-toolbar-count tests-result-count" aria-live="polite"><b>{resultCount}</b> results</span>
      </div>

      {tab === "catalog" && (
        <Card className="table-card tests-catalog-card">
          <div className="data-table-wrap">
            <table className="data-table tests-table">
              <thead>
                <tr>
                  <th>Test</th>
                  <th>Source</th>
                  <th>State</th>
                  <th>Resource coverage</th>
                  <th>Last run</th>
                  <th>Frameworks</th>
                  <th><span className="visually-hidden">Action</span></th>
                  <th><span className="visually-hidden">Open</span></th>
                </tr>
              </thead>
              <tbody>
                {visibleTests.length > 0 ? (
                  visibleTests.map((test, index) => {
                    const isCurrentRun = runningTestId === test.id;
                    const phase = isCurrentRun ? runSingle.phase : "idle";
                    const covered = test.resources ? Math.round(((test.resources - test.failing) / test.resources) * 100) : 0;
                    return (
                      <tr
                        key={test.id}
                        className="is-clickable"
                        style={{ "--row-index": index } as CSSProperties}
                        onClick={() => navigate("/tests/" + test.id)}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") navigate("/tests/" + test.id);
                        }}
                        tabIndex={0}
                      >
                        <td>
                          <span className="prg-cell-title">
                            <span className={"prg-tile tests-tile tests-tile--" + test.state} aria-hidden="true"><ListChecks size={16}/></span>
                            <span><strong>{test.name}</strong><small>{test.description}</small></span>
                          </span>
                        </td>
                        <td>
                          <strong>{test.source}</strong>
                          <small>{test.category} · {test.owner}</small>
                          {test.id === "mfa" && <Badge tone="green">Backend monitored</Badge>}
                        </td>
                        <td>
                          <Status state={test.state}>{formatTestState(test.state)}</Status>
                        </td>
                        <td>
                          <strong>
                            {test.resources
                              ? (test.resources - test.failing).toLocaleString() + " of " + test.resources.toLocaleString()
                              : "Scope pending"}
                          </strong>
                          {test.resources > 0 && <span className="tests-coverage"><Progress value={covered} tone={test.failing ? (test.state === "overdue" ? "amber" : "red") : "green"} label={test.name + " resource coverage"}/></span>}
                          <small>{test.failing ? test.failing + " need attention" : "No failing resources"}</small>
                        </td>
                        <td className="tests-last-run">{lastRunById[test.id] ?? test.lastRun}</td>
                        <td>
                          <div className="chip-stack">
                            {test.frameworks.slice(0, 2).map((item) => (
                              <Badge key={item}>{item}</Badge>
                            ))}
                          </div>
                        </td>
                        <td>
                          <Button
                            size="sm"
                            className="test-row-run"
                            loading={phase === "running"}
                            onClick={(event) => {
                              event.stopPropagation();
                              handleRunSingle(test.id);
                            }}
                          >
                            {phase === "complete" ? <CheckCircle2 size={15} /> : <RefreshCcw size={15} />}
                            {runActionLabel(phase, "Run now", "Running")}
                          </Button>
                        </td>
                        <td className="tests-row-chevron"><ChevronRight size={17} /></td>
                      </tr>
                    );
                  })
                ) : (
                  <tr className="data-table__empty-row">
                    <td colSpan={8}>
                      <EmptyState icon={<ListChecks size={23} />} title="No tests match these filters" copy="Clear the search or choose another status."/>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <footer className="tests-table-footer">
            <span>{visibleTests.length} tests</span>
            <Badge tone="purple">Demo catalog data</Badge>
          </footer>
        </Card>
      )}

      {tab === "custom" && (
        <Card className="table-card tests-catalog-card">
          <div className="data-table-wrap">
            <table className="data-table tests-table" aria-label="Custom test definitions">
              <thead>
                <tr><th>Test</th><th>Source</th><th>State</th><th>Maps to</th><th>Owner</th><th><span className="visually-hidden">Action</span></th><th><span className="visually-hidden">Open</span></th></tr>
              </thead>
              <tbody>
                {customTests.isPending ? (
                  [0, 1, 2].map((key) => <tr key={key} aria-hidden="true"><td colSpan={7}><div className="prg-skeleton-row">
                    <Skeleton width={32} height={32} radius={9}/><SkeletonText lines={2}/><Skeleton width={70} height={22}/><Skeleton width={60} height={14}/>
                  </div></td></tr>)
                ) : visibleDefinitions.length > 0 ? visibleDefinitions.map((test, index) => (
                  <tr key={test.id} tabIndex={0} className="is-clickable" style={{ "--row-index": index } as CSSProperties}
                    onClick={() => navigate("/tests/custom-" + test.id)}
                    onKeyDown={(event) => { if (event.key === "Enter") navigate("/tests/custom-" + test.id); }}>
                    <td><span className="prg-cell-title">
                      <span className="prg-tile" aria-hidden="true"><Code2 size={16}/></span>
                      <span><strong>{test.name}</strong><small>{test.description || "No description"}</small></span>
                    </span></td>
                    <td><strong>{test.source || "Not recorded"}</strong><small>{test.category}</small></td>
                    <td><Status state="draft">Not run</Status></td>
                    <td>{test.control_code
                      ? <><strong>{test.control_code}</strong><small>{test.framework_name ?? ""}</small></>
                      : test.framework_name ?? <span className="quiet-inline">Nothing mapped</span>}</td>
                    <td>{test.owner_name ? <span className="policy-owner"><Avatar name={test.owner_name} size={22}/>{test.owner_name}</span> : "Unassigned"}</td>
                    <td><Button size="sm" disabled title={test.can.run.reason} onClick={(event) => event.stopPropagation()}>
                      <RefreshCcw size={15}/> Run now</Button></td>
                    <td className="tests-row-chevron"><ChevronRight size={17} /></td>
                  </tr>
                )) : (
                  <tr className="data-table__empty-row"><td colSpan={7}>
                    <EmptyState icon={<ListChecks size={23} />}
                      title={definitions.length ? "No definitions match" : "No custom tests yet"}
                      copy={definitions.length ? "Clear the search to see every definition." : "Create a test to record a condition you want evaluated."}/>
                  </td></tr>
                )}
              </tbody>
            </table>
          </div>
          <footer className="tests-table-footer">
            <span>{visibleDefinitions.length} definitions</span>
            <span>Saved to this workspace. None are executed.</span>
          </footer>
        </Card>
      )}

      {tab === "activity" && (
        <Card className="tests-monitoring-stream">
          <header className="prg-card__header monitoring-stream-header">
            <div>
              <h2>Monitoring activity</h2>
              <p>Sample evidence refreshes, configuration drift, and enforcement events.</p>
            </div>
            <Badge tone="purple">Demo events</Badge>
          </header>
          <div className="monitoring-stream-columns" aria-hidden="true">
            <span>Description</span>
            <span>Test</span>
            <span>Event</span>
            <span>When</span>
          </div>
          <div className="monitoring-event-list">
            {visibleEvents.length > 0 ? visibleEvents.map((event, index) => (
              <button
                type="button"
                className={"monitoring-event-row is-" + event.state}
                key={event.id}
                style={{ "--row-index": index } as CSSProperties}
                onClick={() => navigate("/tests/" + event.testId)}
              >
                <span className="monitoring-event-copy">
                  <strong>{event.title}</strong>
                  <small>{event.detail}</small>
                  <em>{event.source} · {event.control}</em>
                </span>
                <span className="monitoring-event-test">
                  {automatedTests.find((test) => test.id === event.testId)?.name ?? event.testId}
                </span>
                <Badge tone={stateTone(event.state)}>{event.kind}</Badge>
                <span className="monitoring-event-time">{event.occurred}</span>
                <ChevronRight size={17} />
              </button>
            )) : (
              <EmptyState icon={<History size={23} />} title="No monitoring events match" copy="Try a broader search or include more statuses."/>
            )}
          </div>
        </Card>
      )}

      {tab === "frameworks" && (
        <section className="tests-framework-grid" aria-label="Tests by framework">
          {frameworkGroups.length > 0 ? frameworkGroups.map((group, index) => {
            const coverage = Math.round((group.passing / group.tests.length) * 100);
            return (
              <button
                type="button"
                className="framework-monitor-card"
                key={group.framework}
                style={{ "--card-index": index } as CSSProperties}
                onPointerMove={trackSpotlight}
                onClick={() => {
                  setQuery(group.framework);
                  setTab("catalog");
                }}
              >
                <header>
                  <span className="framework-monitor-icon"><FileCheck2 size={18} /></span>
                  <Badge tone={coverage === 100 ? "green" : "amber"}>
                    {coverage}% passing
                  </Badge>
                </header>
                <h2>{group.framework}</h2>
                <p>{group.tests.length} monitored tests · {group.tests.length - group.passing} need attention</p>
                <Progress
                  value={coverage}
                  tone={coverage === 100 ? "green" : "amber"}
                  label={group.framework + " test coverage"}
                />
                <footer>
                  <span>Open test mapping</span>
                  <ChevronRight size={17} />
                </footer>
              </button>
            );
          }) : (
            <Card className="tests-framework-empty">
              <EmptyState icon={<FileCheck2 size={23} />} title="No frameworks match" copy="Clear the search or include another test status."/>
            </Card>
          )}
        </section>
      )}

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create automated test"
        description="Saves a definition to this workspace. Nothing executes it until a check module is registered, so it will show as not run."
        footer={
          <>
            <Button onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              onClick={handleCreateTest}
              disabled={!draft.name.trim()}
              loading={createDefinition.isPending}
            >
              <Plus size={16} /> Create test
            </Button>
          </>
        }
      >
        <div className="form-grid prg-form tests-create-form">
          <Field label="Test name" wide hint={draft.name.trim() ? undefined : "A name is required to save."}>
            {(props) => <input
              {...props}
              autoFocus
              value={draft.name}
              onChange={(event) => setDraft((current) => ({ ...current, name: event.target.value }))}
              placeholder="Example: Production databases are encrypted"
            />}
          </Field>
          <Field label="Category">
            {(props) => <select
              {...props}
              value={draft.category}
              onChange={(event) => setDraft((current) => ({ ...current, category: event.target.value as CustomTest["category"] }))}
            >
              {CUSTOM_TEST_CATEGORIES.map((category) => <option key={category}>{category}</option>)}
            </select>}
          </Field>
          <Field label="Evidence source" hint="The system the condition would be read from.">
            {(props) => <input
              {...props}
              value={draft.source}
              onChange={(event) => setDraft((current) => ({ ...current, source: event.target.value }))}
              placeholder="e.g. AWS"
            />}
          </Field>
          <Field label="Owner">
            {(props) => <select
              {...props}
              value={draft.owner_user_id}
              onChange={(event) => setDraft((current) => ({ ...current, owner_user_id: event.target.value }))}
            >
              <option value="">Unassigned</option>
              {(session.data?.users ?? []).map((person) => <option key={person.id} value={person.id}>{person.name}</option>)}
            </select>}
          </Field>
          <Field label="Framework">
            {(props) => <select
              {...props}
              value={draft.framework_id}
              onChange={(event) => setDraft((current) => ({ ...current, framework_id: event.target.value, control_id: "" }))}
            >
              <option value="">None</option>
              {(frameworks.data?.frameworks ?? []).map((framework) => <option key={framework.id} value={framework.id}>{framework.name}</option>)}
            </select>}
          </Field>
          <Field label="Control" hint={draft.framework_id ? "Limited to the chosen framework." : undefined}>
            {(props) => <select
              {...props}
              value={draft.control_id}
              onChange={(event) => setDraft((current) => ({ ...current, control_id: event.target.value }))}
            >
              <option value="">None</option>
              {(controls.data?.controls ?? [])
                .filter((control) => !draft.framework_id || control.framework_id === draft.framework_id)
                .map((control) => <option key={control.id} value={control.id}>{control.code} {control.title.slice(0, 60)}</option>)}
            </select>}
          </Field>
          <Field label="Description" wide>
            {(props) => <textarea
              {...props}
              value={draft.description}
              onChange={(event) => setDraft((current) => ({ ...current, description: event.target.value }))}
              placeholder="Describe the condition this test continuously evaluates."
            />}
          </Field>
        </div>
      </Modal>
    </Page>
  );
}

/** A labelled field whose hint sits outside the label, so the accessible name stays exactly the label. */
function Field({ label, hint, wide, children }: {
  label: string; hint?: string | undefined; wide?: boolean;
  children: (props: { id: string; "aria-describedby"?: string }) => ReactNode;
}) {
  const id = useId();
  return <div className={"prg-field" + (wide ? " prg-field--wide" : "")}>
    <label htmlFor={id}>{label}</label>
    {children({ id, ...(hint ? { "aria-describedby": id + "-hint" } : {}) })}
    {hint && <small id={id + "-hint"}>{hint}</small>}
  </div>;
}

function TestDetail({ testId }: { testId: string }) {
  const navigate = useNavigate();
  const test = useMemo(() => automatedTests.find((item) => item.id === testId), [testId]);
  const customId = /^custom-(\d+)$/.exec(testId)?.[1];
  if (customId) return <CustomTestDetail id={Number(customId)}/>;
  if (!test) {
    return <Page className="test-detail-page">
      <button className="back-link" onClick={() => navigate("/tests")}><ArrowLeft size={15}/> Back to tests</button>
      <Card className="tests-not-found"><EmptyState icon={<ShieldAlert size={28}/>} title="Test not found" copy="This test is not in the current catalog. It may have been renamed or removed."
        action={<Button onClick={() => navigate("/tests")}>Open test catalog</Button>}/></Card>
    </Page>;
  }
  return <TestDetailView test={test}/>;
}

// Split from TestDetail so every hook below runs unconditionally - the not-found
// early return above would otherwise skip them on some renders and not others.
function TestDetailView({ test }: { test: AutomatedTest }) {
  const [tab, setTab] = useState("results");
  const [drawer, setDrawer] = useState(false);
  const [manualRunCount, setManualRunCount] = useState(0);
  const [copied, setCopied] = useState(false);
  const [tasks, setTasks] = useState<TestTask[]>(() =>
    test.state === "passing"
      ? []
      : [
          {
            id: "task-initial",
            title: "Review failing resources and confirm remediation",
            owner: test.owner,
            due: test.state === "overdue" ? "Overdue by 3 days" : "Due in 3 days",
            status: "Open",
          },
        ],
  );
  const run = useRunSimulation();
  const resources = useMemo(() => resourceResultsForTest(test), [test]);
  const lastRun = manualRunCount ? "Just now" : test.lastRun;

  const handleRun = () => {
    run.start(() => setManualRunCount((count) => count + 1));
  };

  const createTask = () => {
    setTasks((current) => [
      ...current,
      {
        id: "task-" + Date.now(),
        title: "Investigate " + test.name.toLowerCase(),
        owner: test.owner,
        due: "Due in 3 days",
        status: "Open",
      },
    ]);
    setTab("tasks");
  };

  const copyRemediation = async () => {
    const command = "aws ec2 revoke-security-group-ingress --group-id sg-example --protocol tcp --port 22 --cidr 0.0.0.0/0";
    try {
      await navigator.clipboard?.writeText(command);
    } catch {
      // The visual confirmation still lets the user know the action was attempted.
    } finally {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <Page className="test-detail-page">
      <Link to="/tests" className="back-link">
        <ArrowLeft size={16} /> Back to tests
      </Link>
      <PageHeader
        title={test.name}
        description={test.description}
        actions={
          <>
            <Button
              variant="primary"
              className="test-detail-run"
              loading={run.phase === "running"}
              onClick={handleRun}
            >
              {run.phase === "complete" ? <CheckCircle2 size={16} /> : <RefreshCcw size={16} />}
              {runActionLabel(run.phase, "Run now", "Running test")}
            </Button>
            <IconButton label="No collaborators in local demo" disabled><UsersRound size={18} /></IconButton>
            <IconButton label="No additional test actions" disabled><MoreHorizontal size={18} /></IconButton>
          </>
        }
      />
      <div className="detail-meta test-detail-meta">
        <Status state={test.state}>{formatTestState(test.state)}</Status>
        <span><UsersRound size={14} /> {test.owner}</span>
        <span><RefreshCcw size={14} /> Ran {lastRun}</span>
        <span><WandSparkles size={14} /> Automated workflow</span>
        <span><Clock3 size={14} /> Every hour</span>
        <span><Bot size={14} /> {test.source}</span>
      </div>
      <div className="prg-banner prg-banner--demo tests-preview-mode">
        <span className="prg-banner__icon"><WandSparkles size={17}/></span>
        <span className="prg-banner__copy"><strong>Local demo</strong><small>Run actions update this preview only. They do not call {test.source} or write audit evidence.</small></span>
        <Badge tone="purple">Demo state</Badge>
      </div>
      {run.phase === "complete" && (
        <div className="prg-banner prg-banner--success test-run-complete" role="status" aria-live="polite">
          <span className="prg-banner__icon"><CheckCircle2 size={17} /></span>
          <span className="prg-banner__copy"><small>Demo run complete. Results changed in this preview only.</small></span>
        </div>
      )}
      <Tabs
        active={tab}
        onChange={setTab}
        items={[
          { id: "results", label: "Results", count: test.resources },
          { id: "evidence", label: "Evidence", count: 3 },
          { id: "history", label: "History", count: 3 + manualRunCount },
          { id: "tasks", label: "Tasks", count: tasks.length },
          { id: "controls", label: "Controls", count: test.frameworks.length },
        ]}
      />

      <div className="test-detail-layout">
        <section className="test-tab-panel" role="tabpanel">
          {tab === "results" && (
            <ResultsPanel
              test={test}
              resources={resources}
              onCreateTask={createTask}
              onOpenRemediation={() => setDrawer(true)}
            />
          )}
          {tab === "evidence" && <EvidencePanel test={test} lastRun={lastRun} />}
          {tab === "history" && (
            <HistoryPanel test={test} manualRunCount={manualRunCount} />
          )}
          {tab === "tasks" && (
            <TasksPanel tasks={tasks} onCreateTask={createTask} />
          )}
          {tab === "controls" && <ControlsPanel test={test} />}
        </section>

        <aside className="test-status-rail">
          <Card className="prg-card test-rail-card">
          <header className="prg-card__header"><div><h2>Status</h2></div><Status state={test.state}>{formatTestState(test.state)}</Status></header>
          <div className="prg-card__body">
          <p>
            {test.resources === 0
              ? "This local test is waiting for resource scope and its first backend run."
              : test.state === "passing"
              ? "Every scoped demo resource currently satisfies this test."
              : test.state === "overdue"
                ? "The sample remediation window has passed for one or more findings."
                : "The sample evaluation found resources that need remediation."}
          </p>

          <dl className="prg-facts">
            <div><dt>Evidence freshness</dt><dd>{manualRunCount ? "Preview refreshed" : test.state === "overdue" ? "Stale" : "Current"}</dd></div>
            <div><dt>Next scheduled run</dt><dd>Demo schedule</dd></div>
            <div><dt>Evidence source</dt><dd>{test.source}</dd></div>
            <div><dt>Owner</dt><dd>{test.owner}</dd></div>
          </dl>
          </div>
          </Card>

          <Card className="prg-card test-rail-card">
            <header className="prg-card__header"><div><h2>Frameworks</h2><p>Resources in scope per framework</p></div></header>
            <div className="prg-card__body">
              <div className="prg-rows">
                {test.frameworks.map((framework) => (
                  <div className="simple-row framework-line" key={framework}>
                    <FileCheck2 size={16}/>
                    <span>{framework}</span>
                    <Badge tone={test.state === "passing" ? "green" : "red"}>{test.resources}</Badge>
                  </div>
                ))}
              </div>
              <p className="test-rail-note"><Bot size={15} /> This preview evaluates the sample resources included in the framework scope.</p>
            </div>
          </Card>
        </aside>
      </div>

      <Drawer
        open={drawer}
        onClose={() => setDrawer(false)}
        title="How to remediate"
        width={520}
      >
        <div className="remediation prg-drawer">
          <div className="drawer-meta"><Badge tone="purple">{test.source}</Badge><Badge>Sample guidance</Badge></div>
          <p>Use this guidance to resolve the finding and return the control to a passing state.</p>
          <section className="remediation-step">
            <h3><span className="remediation-step__marker" aria-hidden="true"><ShieldAlert size={14}/></span>Step 1 · Restrict public access</h3>
            <ol>
              <li>Open the affected security group or identity policy.</li>
              <li>Remove rules that permit unrestricted public access.</li>
              <li>Limit access to approved administrative networks.</li>
            </ol>
            <div className="code-block">
              <header>
                <span>Command line</span>
                <button type="button" onClick={copyRemediation}>{copied ? <CheckCircle2 size={14} /> : <Code2 size={14} />} {copied ? "Copied" : "Copy"}</button>
              </header>
              <code>
                aws ec2 revoke-security-group-ingress<br />
                {" --group-id sg-example"}<br />
                {" --protocol tcp --port 22"}<br />
                {" --cidr 0.0.0.0/0"}
              </code>
            </div>
          </section>
          <section className="remediation-step">
            <h3><span className="remediation-step__marker" aria-hidden="true"><ListChecks size={14}/></span>Step 2 · Review scope</h3>
            <p>Confirm that each affected resource remains in scope, then rerun the automated test.</p>
          </section>
          <div className="sticky-drawer-actions">
            <Button onClick={() => setDrawer(false)}>Close</Button>
            <Button
              variant="primary"
              onClick={() => {
                setDrawer(false);
                handleRun();
              }}
            >
              <RefreshCcw size={16} /> Simulate rerun
            </Button>
          </div>
        </div>
      </Drawer>
    </Page>
  );
}

function ResultsPanel({
  test,
  resources,
  onCreateTask,
  onOpenRemediation,
}: {
  test: AutomatedTest;
  resources: ResourceResult[];
  onCreateTask: () => void;
  onOpenRemediation: () => void;
}) {
  const [selectedResources, setSelectedResources] = useState<Set<string>>(()=>new Set());
  const awaitingScope = test.resources === 0;
  const needsAttention = !awaitingScope && test.state !== "passing";
  const allSelected = resources.length > 0 && resources.every(resource=>selectedResources.has(resource.name));
  const toggleResource = (name: string) => setSelectedResources(current=>{
    const next = new Set(current);
    if (next.has(name)) next.delete(name); else next.add(name);
    return next;
  });
  return (
    <>
      <div className="section-heading test-results-heading">
        <div>
          <div>
            <h2>Resource results</h2>
            <p>{test.resources.toLocaleString()} demo resources evaluated by the latest sample run.</p>
          </div>
        </div>
        <div>
          {needsAttention && (
            <Button onClick={onCreateTask}><Plus size={16} /> Create task</Button>
          )}
          {needsAttention && (
            <Button variant="primary" onClick={onOpenRemediation}>
              How to remediate <ArrowRightIcon />
            </Button>
          )}
        </div>
      </div>
      <Card className={"resource-results " + (awaitingScope ? "is-pending" : needsAttention ? "has-findings" : "is-clear")}>
        <header>
          {awaitingScope ? <ListChecks size={20} /> : needsAttention ? <ShieldAlert size={20} /> : <CheckCircle2 size={20} />}
          <span>
            <strong>
              {awaitingScope
                ? "Waiting for resource scope"
                : needsAttention
                ? test.failing + " resources need remediation"
                : "All scoped resources are passing"}
            </strong>
            <small>
              {awaitingScope
                ? "Connect a backend source before this test can collect live evidence."
                : needsAttention
                ? "Findings remain open until a new evaluation confirms the fix."
                : "No exceptions were found in the latest sample evaluation."}
            </small>
          </span>
        </header>
        {resources.length === 0 ? (
          <div className="test-results-empty">
            <ListChecks size={23} />
            <strong>No resources are in scope yet</strong>
            <span>Connect a backend source or update the test scope before the first live run.</span>
          </div>
        ) : (
          <>
            {needsAttention && (
              <label className="select-row">
                <input type="checkbox" aria-label="Select all failing resources" checked={allSelected} onChange={()=>setSelectedResources(allSelected?new Set():new Set(resources.map(resource=>resource.name)))} /> Select all
              </label>
            )}
            {resources.map((resource, index) => (
              <div className="resource-row" key={resource.name}>
                {needsAttention && (
                  <input type="checkbox" aria-label={"Select " + resource.name} checked={selectedResources.has(resource.name)} onChange={()=>toggleResource(resource.name)} />
                )}
                <span>
                  <strong>{resource.name}</strong>
                  <small>{resource.context}</small>
                </span>
                <Status state={needsAttention ? test.state : "passing"}>
                  {needsAttention ? formatTestState(test.state) : "Passing"}
                </Status>
                <IconButton label={"Create task for " + resource.name} onClick={onCreateTask}>
                  <MoreHorizontal size={17} />
                </IconButton>
                {index === resources.length - 1 && resources.length < test.resources && (
                  <span className="resource-result-remainder">
                    +{test.resources - resources.length}
                  </span>
                )}
              </div>
            ))}
          </>
        )}
      </Card>
    </>
  );
}

function EvidencePanel({ test, lastRun }: { test: AutomatedTest; lastRun: string }) {
  const needsAttention = test.state !== "passing";
  const evidence = [
    {
      id: "snapshot",
      title: "Resource configuration snapshot",
      type: "Raw evidence",
      captured: lastRun,
      detail: "Sample normalized configuration for every resource included in this evaluation.",
      fingerprint: "sha256: 91a4...c02e",
    },
    {
      id: "evaluation",
      title: "Test evaluation output",
      type: "Automated evidence",
      captured: lastRun,
      detail: "Sample condition results, failed assertions, and the evaluation version.",
      fingerprint: "sha256: 720c...0aa1",
    },
    {
      id: "manifest",
      title: "Evidence integrity manifest",
      type: "Chain of custody",
      captured: lastRun,
      detail: "Sample source, collection time, retention policy, and immutable evidence hashes.",
      fingerprint: "sha256: e38b...4f19",
    },
  ];
  return (
    <>
      <div className="section-heading evidence-panel-heading">
        <div>
          <div>
            <h2>Evidence</h2>
            <p>Demo artifacts and integrity records for the latest sample evaluation.</p>
          </div>
        </div>
        <Badge tone={needsAttention ? "amber" : "green"}>
          {needsAttention ? "Review needed" : "Current"}
        </Badge>
      </div>
      <Card className="evidence-record-list">
        {evidence.map((item, index) => (
          <article className="evidence-record" key={item.id}>
            <span className="evidence-record-icon"><FileCheck2 size={20} /></span>
            <div>
              <strong>{item.title}</strong>
              <p>{item.detail}</p>
              <small>{item.type} · Captured {item.captured} · Demo retention 12 months</small>
            </div>
            <code>{item.fingerprint}</code>
            <Status state={index === 0 && needsAttention ? "attention" : "ready"}>
              {index === 0 && needsAttention ? "Needs refresh" : "Verified"}
            </Status>
          </article>
        ))}
      </Card>
    </>
  );
}

function HistoryPanel({
  test,
  manualRunCount,
}: {
  test: AutomatedTest;
  manualRunCount: number;
}) {
  const entries = [
    ...(manualRunCount
      ? [{
          id: "manual",
          title: "Demo run completed",
          detail: "Preview results were refreshed without calling " + test.source + ".",
          time: "Just now",
          state: test.state,
          actor: "Local browser",
        }]
      : []),
    {
      id: "latest",
      title: "Sample scheduled evaluation completed",
      detail: test.failing
        ? test.failing + " exceptions were confirmed across the demo scope."
        : "Every sample resource satisfied the evaluation condition.",
      time: test.lastRun,
      state: test.state,
      actor: `${PRODUCT_NAME} demo automation`,
    },
    {
      id: "evidence",
      title: "Sample evidence source synchronized",
      detail: "Source data was normalized and added to the preview evidence record.",
      time: "Yesterday",
      state: "passing" as const,
      actor: test.source,
    },
    {
      id: "scope",
      title: "Demo framework scope reviewed",
      detail: "Resource scope and control mappings were confirmed in the sample record.",
      time: "3 days ago",
      state: "passing" as const,
      actor: test.owner,
    },
  ];
  return (
    <>
      <div className="section-heading history-panel-heading">
        <div>
          <div>
            <h2>Run history</h2>
            <p>Sample evaluation, evidence, and scope changes for this test.</p>
          </div>
        </div>
      </div>
      <Card className="test-history-list">
        {entries.map((entry) => (
          <article className="test-history-entry" key={entry.id}>
            <span className="test-history-marker"><History size={17} /></span>
            <div>
              <strong>{entry.title}</strong>
              <p>{entry.detail}</p>
              <small>{entry.actor} · {entry.time}</small>
            </div>
            <Status state={entry.state}>{formatTestState(entry.state)}</Status>
          </article>
        ))}
      </Card>
    </>
  );
}

function TasksPanel({
  tasks,
  onCreateTask,
}: {
  tasks: TestTask[];
  onCreateTask: () => void;
}) {
  return (
    <>
      <div className="section-heading tasks-panel-heading">
        <div>
          <div>
            <h2>Remediation tasks</h2>
            <p>Local follow-up work connected to this demo test.</p>
          </div>
        </div>
        <div><Button variant="primary" onClick={onCreateTask}><Plus size={16} /> Create task</Button></div>
      </div>
      {tasks.length > 0 ? (
        <div className="test-task-board">
          {tasks.map((task) => (
            <Card className="test-task-card" key={task.id}>
              <header>
                <span className="test-task-icon"><ListChecks size={18} /></span>
                <Badge tone={task.due.startsWith("Overdue") ? "red" : "amber"}>{task.status}</Badge>
              </header>
              <h3>{task.title}</h3>
              <p>Confirm the finding, complete the remediation, and rerun the automated test.</p>
              <footer>
                <span>{task.owner}</span>
                <strong>{task.due}</strong>
              </footer>
            </Card>
          ))}
        </div>
      ) : (
        <Card className="test-results-empty test-tasks-empty">
          <CheckCircle2 size={25} />
          <strong>No open tasks</strong>
          <span>Create a local task when this test needs manual follow-up.</span>
          <Button onClick={onCreateTask}><Plus size={16} /> Create task</Button>
        </Card>
      )}
    </>
  );
}

function ControlsPanel({ test }: { test: AutomatedTest }) {
  return (
    <>
      <div className="section-heading controls-panel-heading">
        <div>
          <div>
            <h2>Mapped controls</h2>
            <p>This preview shows where the same test evidence can satisfy a control requirement.</p>
          </div>
        </div>
      </div>
      <Card className="test-control-map">
        {test.frameworks.map((framework, index) => (
          <article className="test-control-map-row" key={framework}>
            <span className="test-control-map-icon"><FileCheck2 size={20} /></span>
            <div>
              <strong>{controlReference(framework, index)}</strong>
              <p>{controlDescription(framework)}</p>
              <small>{framework} · Demo mapping · Sample evidence inherited</small>
            </div>
            <Status state={test.state === "passing" ? "passing" : "attention"}>
              {test.state === "passing" ? "Satisfied" : "Needs attention"}
            </Status>
          </article>
        ))}
      </Card>
    </>
  );
}

function useRunSimulation() {
  const [phase, setPhase] = useState<RunPhase>("idle");
  const timers = useRef<number[]>([]);

  useEffect(
    () => () => {
      timers.current.forEach((timer) => window.clearTimeout(timer));
    },
    [],
  );

  const start = (onComplete?: () => void) => {
    timers.current.forEach((timer) => window.clearTimeout(timer));
    timers.current = [];
    setPhase("running");
    const completeTimer = window.setTimeout(() => {
      setPhase("complete");
      onComplete?.();
      const resetTimer = window.setTimeout(() => setPhase("idle"), 1800);
      timers.current.push(resetTimer);
    }, 1100);
    timers.current.push(completeTimer);
  };

  return { phase, start };
}

function runActionLabel(phase: RunPhase, idleLabel: string, runningLabel: string) {
  if (phase === "running") return runningLabel;
  if (phase === "complete") return "Run complete";
  return idleLabel;
}

function formatTestState(state: AutomatedTest["state"] | "all") {
  if (state === "all") return "All";
  return state.charAt(0).toUpperCase() + state.slice(1);
}

function stateTone(state: AutomatedTest["state"]): "green" | "red" | "amber" {
  if (state === "passing") return "green";
  if (state === "overdue") return "amber";
  return "red";
}

function resourceResultsForTest(test: AutomatedTest): ResourceResult[] {
  if (test.resources === 0) return [];
  if (test.id === "public-ssh") {
    return [
      { name: "inTiger8 PrivateConnectors · i-0fea5e182f5ef814d", context: "Overdue by 4 days · us-east-1" },
      { name: "express-web-server · i-0a6f5a9768ef56485", context: "Overdue by 5 days · us-east-2" },
      { name: "tiger-app-react · i-0362df5288ee46e29", context: "Overdue by 6 days · us-east-3" },
    ];
  }
  if (test.category === "Access") {
    return [
      { name: "Rae Okafor · Security Administrator", context: test.state === "passing" ? "Verified in the latest sample evaluation" : "Policy requirement not satisfied" },
      { name: "Automation service account", context: test.state === "passing" ? "Verified in the latest sample evaluation" : "Authentication evidence needs review" },
      { name: "Legacy support account", context: test.state === "passing" ? "Verified in the latest sample evaluation" : "Access remains outside the approved policy" },
    ].slice(0, Math.min(3, test.resources));
  }
  return [
    { name: test.source + " · resource 01", context: test.state === "passing" ? "Sample configuration verified" : "Configuration needs remediation" },
    { name: test.source + " · resource 02", context: test.state === "passing" ? "Sample configuration verified" : "Evidence no longer matches policy" },
    { name: test.source + " · resource 03", context: test.state === "passing" ? "Sample configuration verified" : "Owner review requested" },
  ].slice(0, Math.min(3, test.resources));
}

function controlReference(framework: string, index: number) {
  if (framework.startsWith("PCI DSS")) return "Requirement " + (index ? "8.4.2" : "1.2.1");
  if (framework.startsWith("SOC 2")) return "Common Criteria CC6." + (index + 1);
  if (framework.startsWith("ISO 27001")) return "Annex A.8." + (index + 2);
  return framework + " control";
}

function controlDescription(framework: string) {
  if (framework.startsWith("PCI DSS")) {
    return "Security configurations are defined, enforced, and supported by current evidence.";
  }
  if (framework.startsWith("SOC 2")) {
    return "Logical and physical access safeguards operate consistently across the control period.";
  }
  return "Technical safeguards are monitored and exceptions are tracked through remediation.";
}

function CustomTestDetail({ id }: { id: number }) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const tests = useQuery({ queryKey: programQueryKeys.customTests, queryFn: fetchCustomTests });
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState({ name: "", description: "", source: "", owner_user_id: "" });
  const [error, setError] = useState("");
  const test = tests.data?.tests.find((item) => item.id === id);

  const refresh = () => void queryClient.invalidateQueries({ queryKey: programQueryKeys.customTests });
  const save = useMutation({
    mutationFn: () => updateCustomTest(id, { ...draft, owner_user_id: draft.owner_user_id || null }),
    onSuccess: () => { refresh(); setEditing(false); setError(""); },
    onError: (failure) => setError(failure instanceof AppApiError ? failure.message : "The test could not be saved."),
  });
  const remove = useMutation({
    mutationFn: () => deleteCustomTest(id),
    onSuccess: () => { refresh(); navigate("/tests"); },
    onError: (failure) => setError(failure instanceof AppApiError ? failure.message : "The test could not be deleted."),
  });

  if (tests.isPending) return <Page className="test-detail-page">
    <div className="tests-custom-loading" aria-busy="true"><span className="visually-hidden">Loading test definition</span>
      <Skeleton width={120} height={14}/><Skeleton width="40%" height={30}/><Card className="prg-card"><div className="prg-card__body"><SkeletonText lines={5}/></div></Card>
    </div>
  </Page>;
  if (!test) {
    return <Page className="test-detail-page">
      <button className="back-link" onClick={() => navigate("/tests")}><ArrowLeft size={15}/> Back to tests</button>
      <Card className="tests-not-found"><EmptyState icon={<ShieldAlert size={28}/>} title="Test not found" copy="This definition may have been deleted."
        action={<Button onClick={() => navigate("/tests")}>Open test catalog</Button>}/></Card>
    </Page>;
  }

  return <Page className="test-detail-page tests-custom-detail">
    <button className="back-link" onClick={() => navigate("/tests")}><ArrowLeft size={15}/> Back to tests</button>
    <PageHeader
      eyebrow="Custom definition"
      title={test.name}
      description={test.description || "No description recorded."}
      actions={<>
        <Button variant="ghost" disabled={!test.can.delete.allowed} loading={remove.isPending} title={test.can.delete.allowed ? undefined : test.can.delete.reason} onClick={() => remove.mutate()}>Delete</Button>
        <Button disabled={!test.can.edit.allowed} title={test.can.edit.allowed ? undefined : test.can.edit.reason} onClick={() => {
          setDraft({ name: test.name, description: test.description, source: test.source, owner_user_id: test.owner_user_id ?? "" });
          setEditing(true);
        }}>Edit definition</Button>
        <Button variant="primary" disabled title={test.can.run.reason}><RefreshCcw size={16}/> Run now</Button>
      </>}
    />
    {error && <div className="prg-banner prg-banner--error tests-inline-notice is-error" role="alert">
      <span className="prg-banner__icon"><ShieldAlert size={17}/></span><span className="prg-banner__copy"><small>{error}</small></span>
    </div>}
    <div className="tests-custom-grid">
      <Card className="prg-card connection-card">
        <header className="prg-card__header"><div><h2>Definition</h2><p>Saved to this workspace</p></div><Badge>{test.category}</Badge></header>
        <div className="prg-card__body">
          <dl className="detail-list">
            <div><dt>Category</dt><dd>{test.category}</dd></div>
            <div><dt>Evidence source</dt><dd>{test.source || "Not recorded"}</dd></div>
            <div><dt>Owner</dt><dd>{test.owner_name ?? "Unassigned"}</dd></div>
            <div><dt>Framework</dt><dd>{test.framework_name ?? "None"}</dd></div>
            <div><dt>Control</dt><dd>{test.control_code ? `${test.control_code} ${test.control_title ?? ""}` : "None"}</dd></div>
            <div><dt>Defined by</dt><dd>{test.created_by_name ?? "Unknown"}</dd></div>
          </dl>
        </div>
      </Card>
      <Card className="prg-card rail-note tests-not-run">
        <header className="prg-card__header"><span className="tests-not-run__icon" aria-hidden="true"><ShieldAlert size={18}/></span><div><h2>Result</h2><p>No evaluation has ever run</p></div><Status state="draft">Not run</Status></header>
        <div className="prg-card__body">
          <p><strong>Not run.</strong> {test.result_reason}</p>
        </div>
      </Card>
    </div>
    <Modal
      open={editing}
      onClose={() => setEditing(false)}
      title="Edit definition"
      footer={<>
        <Button onClick={() => setEditing(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.name.trim()} loading={save.isPending} onClick={() => save.mutate()}>Save definition</Button>
      </>}
    >
      <div className="form-grid prg-form">
        <Field label="Test name" wide hint={draft.name.trim() ? undefined : "A name is required to save."}>
          {(props) => <input {...props} value={draft.name} onChange={(event) => setDraft((current) => ({ ...current, name: event.target.value }))}/>}
        </Field>
        <Field label="Evidence source">
          {(props) => <input {...props} value={draft.source} onChange={(event) => setDraft((current) => ({ ...current, source: event.target.value }))}/>}
        </Field>
        <Field label="Owner">
          {(props) => <select {...props} value={draft.owner_user_id} onChange={(event) => setDraft((current) => ({ ...current, owner_user_id: event.target.value }))}>
            <option value="">Unassigned</option>
            {(session.data?.users ?? []).map((person) => <option key={person.id} value={person.id}>{person.name}</option>)}
          </select>}
        </Field>
        <Field label="Description" wide>
          {(props) => <textarea {...props} value={draft.description} onChange={(event) => setDraft((current) => ({ ...current, description: event.target.value }))}/>}
        </Field>
      </div>
    </Modal>
  </Page>;
}

function ArrowRightIcon() {
  return <ExternalLink size={15} />;
}
