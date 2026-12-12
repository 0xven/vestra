import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Radar } from "lucide-react";
import { AppApiError, appQueryKeys, fetchSession } from "../lib/appApi";
import { PRODUCT_NAME } from "../lib/brand";
import { actorCan } from "../lib/permissions";
import { fetchMonitors, FRAMEWORK_LABELS, monitorQueryKeys, STATUS_LABELS } from "../lib/monitorsApi";
import type { Monitor } from "../lib/monitorsApi";
import { Badge, Card, EmptyState, KpiTile, Page, PageHeader, SegmentedControl, SkeletonText, Status } from "../components/ui";

const FILTERS: Array<{ id: string; label: string }> = [
  { id: "all", label: "All" },
  { id: "failing", label: "Failing" },
  { id: "passing", label: "Passing" },
  { id: "no_data", label: "No data" },
];

function stamp(value: string | null) {
  if (!value) return "Not evaluated";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function StatusMark({ status }: { status: Monitor["status"] }) {
  return <Status state={status === "no_data" ? "draft" : status}>{STATUS_LABELS[status]}</Status>;
}

function MonitorCard({ monitor }: { monitor: Monitor }) {
  const hidden = monitor.failing_count - monitor.failing.length;
  return <Card className="monitor" aria-labelledby={`monitor-${monitor.id}`}>
    <div className="monitor__head">
      <h3 id={`monitor-${monitor.id}`}>{monitor.title}</h3>
      <StatusMark status={monitor.status} />
      {monitor.sample_based && <Badge tone="amber">Sample-based</Badge>}
    </div>
    <p className="monitor__meta">
      {monitor.population} {monitor.population === 1 ? "record" : "records"} checked
      {monitor.status !== "no_data" && `, ${monitor.failing_count} failing`}
    </p>
    <p>{monitor.description}</p>
    {monitor.sample_based && <p className="monitor__note">
      Some records behind this result are sample data, so it does not count as proof for any control.
    </p>}
    {monitor.status === "no_data" && <p className="monitor__note">
      There are no records to test yet, so this monitor proves nothing.
    </p>}
    <dl className="monitor__criteria">
      {Object.entries(monitor.criteria).map(([framework, codes]) => <div key={framework}>
        <dt>{FRAMEWORK_LABELS[framework] ?? framework}</dt>
        <dd>{codes.map(code => <Badge key={code}>{code}</Badge>)}</dd>
      </div>)}
    </dl>
    {monitor.failing.length > 0 && <details className="monitor__failing">
      <summary>{monitor.failing_count} failing {monitor.failing_count === 1 ? "record" : "records"}</summary>
      <ul aria-label={`Failing records for ${monitor.title}`}>
        {monitor.failing.map(item => <li key={`${item.kind}:${item.id}:${item.reason}`}>
          <strong>{item.label}</strong> <span>{item.reason}</span>
        </li>)}
      </ul>
      {hidden > 0 && <p className="monitor__note">Showing the first {monitor.failing.length}; {hidden} more not listed.</p>}
    </details>}
  </Card>;
}

export function MonitorsPage() {
  const [filter, setFilter] = useState("all");
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const allowed = actorCan(session.data, "monitors:read");
  const monitors = useQuery({ queryKey: monitorQueryKeys.list, queryFn: fetchMonitors, enabled: allowed });

  const list = monitors.data?.monitors ?? [];
  const shown = filter === "all" ? list : list.filter(item => item.status === filter);
  const count = (status: Monitor["status"]) => list.filter(item => item.status === status).length;

  return <Page>
    <PageHeader
      eyebrow="Compliance"
      title="Control monitors"
      description={`Tests run on read over the records in ${PRODUCT_NAME}. A monitor counts as proof for a control only when it is passing and no sample record is behind it.`}
    />
    {session.isSuccess && !allowed && <EmptyState icon={<Radar size={20} />} title="You cannot view control monitors"
      copy="Your role does not include monitors:read. Ask an administrator for access." />}
    {allowed && monitors.isError && <EmptyState icon={<Radar size={20} />} title="Monitors could not be loaded"
      copy={monitors.error instanceof AppApiError ? monitors.error.message : "Try again in a moment."} />}
    {allowed && monitors.isPending && <SkeletonText lines={4} />}
    {allowed && monitors.isSuccess && <>
      <div className="monitors__summary">
        <KpiTile label="Passing" value={count("passing")} tone="green" />
        <KpiTile label="Failing" value={count("failing")} tone="red" />
        <KpiTile label="No data" value={count("no_data")} />
      </div>
      <p className="monitors__stamp">Evaluated {stamp(monitors.data.evaluated_at)}</p>
      <SegmentedControl label="Filter monitors by status" value={filter} onChange={setFilter} options={FILTERS} />
      {shown.length === 0
        ? <EmptyState icon={<Radar size={20} />} title="No monitors match" copy="Choose another status filter." />
        : <div className="monitors__list">{shown.map(item => <MonitorCard key={item.id} monitor={item} />)}</div>}
    </>}
  </Page>;
}
