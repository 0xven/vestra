import { useMemo, useState } from "react";
import { CircleAlert, CircleCheck, Eye, Info, TriangleAlert } from "lucide-react";
import type { MonitoringEvent } from "../types";
import {
  Badge, Button, Card, CopyButton, DataTable, Drawer, EmptyState, KpiTile, MultiSelectFilter, Pagination,
  SearchField, usePaged,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

/**
 * The Monitoring page's local demo event stream: sample product activity shipped
 * with the interface, with no connection to the evidence database. Only a build
 * with demo surfaces (lib/edition.ts) renders either export, and a production
 * build leaves this file and the sample events out of its bundle.
 */

/** Sample activity, not read from anywhere. Kept in this file so a build without demo surfaces drops it with the stream. */
const monitoringEvents: MonitoringEvent[] = [
  { id: "me-01", at: "Aug 20, 09:12", actor: "Automation", action: "Test failed", target: "MFA enforced for privileged access", detail: "One privileged account has no registered MFA method.", severity: "critical", source: "Microsoft Entra ID" },
  { id: "me-02", at: "Aug 20, 08:54", actor: "Automation", action: "Resource scope changed", target: "Amazon Web Services", detail: "Twelve EC2 instances entered scope after a new account was linked.", severity: "info", source: "Amazon Web Services" },
  { id: "me-03", at: "Aug 20, 08:31", actor: "Alex Rivera", action: "Policy published", target: "Acceptable Use Policy v4.1", detail: "Published to all personnel with a seven day acceptance window.", severity: "success", source: "Policy library" },
  { id: "me-04", at: "Aug 20, 07:58", actor: "Automation", action: "Evidence stale", target: "Quarterly access review", detail: "Evidence passed its expected renewal interval and now reports stale.", severity: "warning", source: "Evidence pipeline" },
  { id: "me-05", at: "Aug 19, 22:04", actor: "Automation", action: "Integration error", target: "Okta", detail: "Token exchange failed with an authorization error. Collection was recorded as a visible failure.", severity: "critical", source: "Okta" },
  { id: "me-06", at: "Aug 19, 18:40", actor: "Alex Kennedy", action: "Vendor assessment accepted", target: "Ridgeline Audit", detail: "SOC 2 report verified and accepted with an expiry of May 2027.", severity: "success", source: "Vendors" },
  { id: "me-07", at: "Aug 19, 16:12", actor: "Automation", action: "Access request received", target: "Trust Center private resources", detail: "Northbridge Bank requested the SOC 2 report and penetration test summary.", severity: "info", source: "Trust Center" },
  { id: "me-08", at: "Aug 19, 14:35", actor: "Priya Raman", action: "Control owner changed", target: "PCI-10.2.1", detail: "Ownership moved from Security to Platform after the logging migration.", severity: "info", source: "Controls" },
  { id: "me-09", at: "Aug 19, 11:20", actor: "Automation", action: "Vulnerability opened", target: "openssl 3.0.11", detail: "A high severity advisory matched two production images.", severity: "warning", source: "Amazon Web Services" },
  { id: "me-10", at: "Aug 19, 09:02", actor: "Automation", action: "Test passed", target: "Root account MFA enabled (AWS)", detail: "One resource checked with no findings.", severity: "success", source: "Amazon Web Services" },
  { id: "me-11", at: "Aug 18, 20:47", actor: "Security", action: "Access request denied", target: "Trust Center private resources", detail: "Unverified requester on a free mail domain.", severity: "warning", source: "Trust Center" },
  { id: "me-12", at: "Aug 18, 17:15", actor: "Automation", action: "Personnel offboarded", target: "Contractor account", detail: "Account disabled and group membership removed within the required window.", severity: "success", source: "Microsoft Entra ID" },
];

const severityTone = { info: "blue", warning: "amber", critical: "red", success: "green" } as const;
const severityIcon = {
  info: <Info size={15}/>,
  warning: <TriangleAlert size={15}/>,
  critical: <CircleAlert size={15}/>,
  success: <CircleCheck size={15}/>,
} as const;

export function DemoStreamKpi() {
  return <KpiTile label="Demo stream events" value={monitoringEvents.length} icon={<Eye size={15}/>} hint="Local product activity" tone="amber"/>;
}

export function DemoStream() {
  const [query, setQuery] = useState("");
  const [severities, setSeverities] = useState<string[]>([]);
  const [sources, setSources] = useState<string[]>([]);
  const [selected, setSelected] = useState<MonitoringEvent | null>(null);

  const severityOptions = useMemo(() => Array.from(new Set(monitoringEvents.map(item => item.severity))).sort(), []);
  const sourceOptions = useMemo(() => Array.from(new Set(monitoringEvents.map(item => item.source))).sort(), []);

  const visible = useMemo(() => monitoringEvents.filter(event => {
    if (severities.length > 0 && !severities.includes(event.severity)) return false;
    if (sources.length > 0 && !sources.includes(event.source)) return false;
    return `${event.action} ${event.target} ${event.detail} ${event.actor}`.toLowerCase().includes(query.toLowerCase());
  }), [query, severities, sources]);

  const paged = usePaged(visible, 8, `${query}|${severities.join()}|${sources.join()}`);

  return <>
    <Card className="table-card monitoring-stream">
      <header className="card-heading monitoring-stream__head">
        <div>
          <h2>Product event stream</h2>
          <p>Sample product activity shipped with the interface. It is demo state, not evidence, and nothing here is read from the evidence database.</p>
        </div>
        <Badge tone="amber">Local demo stream</Badge>
      </header>
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search the event stream"/>
        <MultiSelectFilter label="Severity" options={severityOptions} selected={severities} onChange={setSeverities}/>
        <MultiSelectFilter label="Source" options={sourceOptions} selected={sources} onChange={setSources}/>
      </div>
      <DataTable
        caption="Product event stream"
        columns={[
          { id: "at", header: "When", sortValue: event => event.at, width: "134px", cell: event => <span className="monitoring-event-time">{event.at}</span> },
          {
            id: "event",
            header: "Event",
            sortValue: event => event.action,
            cell: event => <><strong>{event.action}</strong><small>{event.target}</small></>,
          },
          { id: "actor", header: "Actor", sortValue: event => event.actor, cell: event => event.actor, hideBelow: "sm" },
          { id: "source", header: "Source", sortValue: event => event.source, cell: event => event.source, hideBelow: "md" },
          {
            id: "severity",
            header: "Severity",
            sortValue: event => event.severity,
            cell: event => <Badge tone={severityTone[event.severity]}>{event.severity}</Badge>,
          },
        ] satisfies Array<DataColumn<MonitoringEvent>>}
        rows={paged.pageItems}
        rowKey={event => event.id}
        onRowClick={event => setSelected(event)}
        empty={<EmptyState icon={<Eye size={25}/>} title="No events match" copy="Clear the filters to see the full stream." action={<Button onClick={() => { setQuery(""); setSeverities([]); setSources([]); }}>Reset filters</Button>}/>}
        footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="events" onPageChange={paged.setPage}/>}
      />
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelected(null)} title={selected?.action ?? "Event"} width={520}>
      {selected && <div className="monitoring-detail home-drawer">
        <div className="drawer-meta">
          <Badge tone={severityTone[selected.severity]}>{severityIcon[selected.severity]} {selected.severity}</Badge>
          <span>{selected.at}</span>
        </div>
        <h3>{selected.target}</h3>
        <p>{selected.detail}</p>
        <dl className="detail-list">
          <div><dt>Actor</dt><dd>{selected.actor}</dd></div>
          <div><dt>Source</dt><dd>{selected.source}</dd></div>
          <div><dt>Event id</dt><dd>{selected.id}</dd></div>
        </dl>
        <Card className="monitoring-detail-note">
          <Info size={18}/>
          <span><strong>This event is local demo state</strong><small>Only the recorded backend activity panel reads the append only evidence database.</small></span>
        </Card>
        <div className="sticky-drawer-actions">
          <CopyButton value={`${selected.at} ${selected.action}: ${selected.target}`} label="Copy event"/>
          <Button variant="primary" onClick={() => setSelected(null)}>Close</Button>
        </div>
      </div>}
    </Drawer>
  </>;
}
