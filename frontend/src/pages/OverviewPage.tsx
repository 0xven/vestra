import { usePermissions } from "../lib/permissions";
import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowRight, BookOpen, CircleAlert, FileCheck2, Gauge, ListChecks, LockKeyhole, RefreshCw, UserRoundCheck,
} from "lucide-react";
import { Link } from "react-router";
import {
  Badge, Button, Card, EmptyState, KpiTile, Page, PageHeader, Panel, Progress, Skeleton, SkeletonText, Status,
} from "../components/ui";
import { complianceQueryKeys, fetchComplianceDashboard } from "../lib/complianceApi";
import {
  appQueryKeys, fetchAccessRequests, fetchSession, fetchWorkload, peopleQueryKeys,
} from "../lib/appApi";
import type { SecurityTask } from "../lib/appApi";

type QueueEntry = {
  id: string;
  tone: "red" | "amber" | "blue" | "purple";
  icon: React.ReactNode;
  title: string;
  meta: string;
  due: string;
  href: string;
};

/**
 * My work: what this signed-in person owes, derived from their own records.
 *
 * Program-wide posture lives on the Dashboard. Everything here is scoped to the
 * session actor, and the queue is built from their workload and the access
 * requests. The shell's notification bell reads the server's wider list
 * (`GET /api/v1/notifications`), which derives those same records.
 */
export function OverviewPage() {
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const actorId = session.data?.actor.user_id ?? null;
  const firstName = session.data?.actor.name.split(/\s+/)[0] ?? "";

  // One request carries both halves of a person's obligations: their own
  // security tasks and their own unacknowledged policy assignments. Reading
  // the policy library instead would only give an org-wide acceptance rate,
  // which cannot say whether *this* person still owes an attestation.
  const workload = useQuery({
    queryKey: peopleQueryKeys.workload(actorId ?? ""),
    queryFn: () => fetchWorkload(actorId as string),
    enabled: !!actorId,
  });
  const { can } = usePermissions();
  const requests = useQuery({ queryKey: peopleQueryKeys.accessRequests, queryFn: fetchAccessRequests, enabled: can("access:read") });
  const dashboard = useQuery({
    queryKey: complianceQueryKeys.dashboard,
    queryFn: ({ signal }) => fetchComplianceDashboard({ signal }),
    enabled: can("evidence:read"),
  });

  const openTasks = useMemo(
    () => (workload.data?.tasks ?? []).filter((task) => task.status === "open"),
    [workload.data],
  );
  const pendingRequests = useMemo(
    () => (requests.data?.requests ?? []).filter((request) => request.effective_status === "pending"),
    [requests.data],
  );
  const awaitingAttestation = useMemo(
    () => (workload.data?.policy_assignments ?? []).filter((assignment) => !assignment.acknowledged_at),
    [workload.data],
  );

  const queue = useMemo<QueueEntry[]>(() => {
    const entries: QueueEntry[] = [];
    for (const task of [...openTasks].sort(sortTasks).slice(0, 5)) {
      entries.push({
        id: `task-${task.id}`,
        tone: task.is_overdue ? "red" : "amber",
        icon: <ListChecks/>,
        title: task.title,
        meta: `${task.category.replace(/_/g, " ")} · ${task.requires_evidence ? "evidence required" : "no evidence needed"}`,
        due: task.is_overdue ? "Overdue" : task.due_at ? `Due ${task.due_at.slice(0, 10)}` : "No due date",
        href: "/my-tasks",
      });
    }
    for (const request of pendingRequests.slice(0, 3)) {
      entries.push({
        id: `access-${request.id}`,
        tone: "blue",
        icon: <LockKeyhole/>,
        title: `Decide access for ${request.requester_name}`,
        meta: `${request.resource} · ${request.organization || "no organization given"}`,
        due: request.unverified_domain ? "Unverified domain" : "Awaiting decision",
        href: "/access-requests",
      });
    }
    for (const assignment of awaitingAttestation.slice(0, 3)) {
      entries.push({
        id: `assignment-${assignment.id}`,
        tone: "purple",
        icon: <FileCheck2/>,
        title: `Accept ${assignment.title}`,
        meta: `Version ${assignment.version} · assigned to you and not yet accepted`,
        due: assignment.due_at ? `Due ${assignment.due_at.slice(0, 10)}` : "No due date",
        href: "/my-tasks",
      });
    }
    return entries;
  }, [awaitingAttestation, openTasks, pendingRequests]);

  const overdue = openTasks.filter((task) => task.is_overdue).length;
  // A failed source must never read as "nothing outstanding".
  const failed = workload.isError || requests.isError || session.isError;
  const loading = !failed && (session.isPending || workload.isPending || (requests.isPending && requests.fetchStatus !== "idle"));
  const retry = () => {
    if (session.isError) void session.refetch();
    if (workload.isError) void workload.refetch();
    if (requests.isError) void requests.refetch();
  };
  const hour = new Date().getHours();
  const greeting = hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
  const count = (value: number) => loading ? <Skeleton width={54} height={30}/> : failed ? "–" : value;

  return <Page className="work-page">
    <PageHeader
      title={firstName ? `${greeting}, ${firstName}` : greeting}
      description="What you owe the compliance program. Every row is a stored task, policy assignment, or access request, and it leaves this page when the record closes."
      actions={<Link to="/knowledge" className="button button--primary button--md"><BookOpen size={16}/> Open knowledge base</Link>}
    >
      <div className="overview-api-state">
        {/* The tiles below carry the counts, so this line says only what they
            cannot: whether anything has gone late. */}
        <Status state={failed ? "attention" : overdue ? "attention" : queue.length ? "review" : "connected"}>
          {loading ? "Loading" : failed ? "Could not load" : overdue ? `${overdue} overdue` : queue.length ? "Nothing late" : "Nothing outstanding"}
        </Status>
        <Link to="/dashboard" className="inline-link"><Gauge size={14}/> See the whole program <ArrowRight size={14}/></Link>
      </div>
    </PageHeader>

    {/* A KPI strip, then the queue, then the program link. Three blocks
        instead of a queue card plus a three card rail, so the page reads in
        one column at any width. */}
    {failed && <Card className="policy-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load your work</strong><small>Part of your queue did not load, so the counts below are unavailable.</small></span>
      <Button size="sm" loading={workload.isFetching || requests.isFetching || session.isFetching} onClick={retry}>Retry</Button>
    </Card>}

    <section className="work-kpis" aria-label="Your summary">
      <KpiTile feature label="In your queue" value={loading ? <Skeleton width={54} height={34}/> : failed ? "–" : queue.length} icon={<UserRoundCheck size={15}/>}
        hint={loading ? "Loading your work" : failed ? "Unavailable" : queue.length ? "Ordered by what is late" : "Nothing outstanding"}/>
      <KpiTile label="Open tasks" value={count(openTasks.length)} icon={<ListChecks size={15}/>}
        hint={loading || failed ? "Not available yet" : overdue ? `${overdue} overdue` : "None overdue"} tone={loading || failed ? "neutral" : overdue ? "red" : openTasks.length ? "amber" : "green"}/>
      <KpiTile label="Policies to accept" value={count(awaitingAttestation.length)} icon={<FileCheck2 size={15}/>}
        hint="Assigned to you and not yet accepted" tone={loading || failed ? "neutral" : awaitingAttestation.length ? "amber" : "green"}/>
      <KpiTile label="Access decisions" value={count(pendingRequests.length)} icon={<LockKeyhole size={15}/>}
        hint="Waiting on someone to decide" tone={loading || failed ? "neutral" : pendingRequests.length ? "amber" : "green"}/>
    </section>

    <Panel
      title="Your work queue"
      summary={loading ? "Loading" : failed ? "Unavailable" : queue.length === 1 ? "1 item" : `${queue.length} items`}
      badge={<Button variant="ghost" size="sm" className="work-refresh" loading={workload.isFetching || requests.isFetching} onClick={(event) => {
        // The button lives inside the summary, which would otherwise toggle
        // the panel on the way up.
        event.preventDefault();
        void workload.refetch();
        void requests.refetch();
      }}><RefreshCw size={14}/> Refresh</Button>}
    >
      {loading ? <div className="work-skeleton" aria-label="Loading your work"><SkeletonText lines={4}/></div>
        : failed && !queue.length ? <p className="dashboard-empty">Your queue is unavailable until the failed load is retried.</p>
        : queue.length ? <div className="queue-list">{queue.map((entry) => (
          <Link to={entry.href} className="queue-item" key={entry.id}>
            <span className={`queue-icon queue-icon--${entry.tone}`}>{entry.icon}</span>
            <span className="queue-copy"><strong>{entry.title}</strong><small>{entry.meta}</small></span>
            <Badge tone={entry.tone === "red" ? "red" : entry.tone === "amber" ? "amber" : "neutral"}>{entry.due}</Badge>
            <ArrowRight size={16}/>
          </Link>
        ))}</div>
        : <EmptyState
          icon={<UserRoundCheck size={24}/>}
          title="Nothing is waiting on you"
          copy="No open security task, unaccepted policy, or access decision is waiting on you right now."
          action={<Link to="/dashboard" className="button button--md">Open the dashboard</Link>}
        />}
    </Panel>

    <Panel
      title="Program snapshot"
      defaultOpen={false}
      summary={dashboard.data
        ? `${dashboard.data.metrics.attention_controls} of ${dashboard.data.metrics.total_controls} controls need attention`
        : dashboard.isError ? "Monitoring API offline" : "Loading"}
    >
      <div className="work-snapshot">
        <p className="dashboard-empty">
          {dashboard.data
            ? `${dashboard.data.metrics.monitored_controls} controls have a registered check behind them, and ${dashboard.data.evidence_count} evidence snapshots are stored. The Dashboard breaks this down by framework and by register.`
            : dashboard.isError ? "The monitoring API is offline, so program numbers are unavailable here." : "Loading the program state."}
        </p>
        {dashboard.data && <div className="work-snapshot__meter">
          <span>Automated coverage</span>
          <strong>{dashboard.data.metrics.automated_coverage_percent}%</strong>
          <Progress value={dashboard.data.metrics.automated_coverage_percent} tone="purple" label={`${dashboard.data.metrics.automated_coverage_percent}% automated coverage`}/>
        </div>}
        <Link to="/dashboard" className="inline-link">Open the dashboard <ArrowRight size={14}/></Link>
      </div>
    </Panel>

  </Page>;
}

function sortTasks(a: SecurityTask, b: SecurityTask) {
  if (a.is_overdue !== b.is_overdue) return a.is_overdue ? -1 : 1;
  if (!a.due_at) return 1;
  if (!b.due_at) return -1;
  return a.due_at.localeCompare(b.due_at);
}
