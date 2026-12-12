import { actorCan } from "../../lib/permissions";
import { PRODUCT_NAME } from "../../lib/brand";
import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { History, ScrollText, ShieldAlert, UsersRound } from "lucide-react";
import { adminQueryKeys, AppApiError, appQueryKeys, fetchAuditLog, fetchSession } from "../../lib/appApi";
import type { AuditEvent } from "../../lib/appApi";
import {
  Avatar, Badge, Button, Card, DataTable, EmptyState, KpiTile, MultiSelectFilter, Page, PageHeader, Pagination,
  SearchField, Skeleton, SkeletonText, usePaged,
} from "../../components/ui";
import type { DataColumn } from "../../components/ui";
import { AdminRefusal } from "./AdminRefusal";

function formatAt(value: string) {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

export function AdminAuditLogPage() {
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  // Admins and the auditor role read the log.
  const isAdmin = actorCan(session.data, "audit_log:read");
  const [query, setQuery] = useState("");
  const [entityTypes, setEntityTypes] = useState<string[]>([]);
  const auditLog = useQuery({ queryKey: adminQueryKeys.auditLog(), queryFn: () => fetchAuditLog(undefined, 200) });

  const rows = auditLog.data?.events ?? [];
  const entityTypeOptions = useMemo(
    () => Array.from(new Set(rows.map(event => event.entity_type))).sort(), [rows],
  );
  const visible = useMemo(() => rows.filter(event => {
    if (entityTypes.length > 0 && !entityTypes.includes(event.entity_type)) return false;
    return `${event.action} ${event.entity_type} ${event.entity_id} ${event.actor_name} ${event.summary}`
      .toLowerCase().includes(query.toLowerCase());
  }), [rows, query, entityTypes]);
  const paged = usePaged(visible, 20, `${query}|${entityTypes.join()}`);
  const securityEvents = useMemo(() => rows.filter(event => event.action.startsWith("security.")).length, [rows]);
  const pendingValue = <Skeleton width={56} height={30}/>;
  const kpi = (value: number) => auditLog.isPending ? pendingValue : auditLog.isError ? "–" : value;
  const actors = useMemo(() => new Set(rows.map(event => event.actor_name || "System")).size, [rows]);

  const columns: Array<DataColumn<AuditEvent>> = [
    { id: "at", header: "When", nowrap: true, sortValue: event => event.at, cell: event => <time dateTime={event.at} className="audit-when">{formatAt(event.at)}</time> },
    { id: "actor", header: "Who", sortValue: event => event.actor_name, cell: event => <span className="request-identity">
      <Avatar name={event.actor_name || "System"} size={24}/><strong>{event.actor_name || "System"}</strong>
    </span> },
    { id: "action", header: "Action", nowrap: true, sortValue: event => event.action, cell: event => <Badge tone={event.action.startsWith("security.") ? "red" : "neutral"}>{event.action}</Badge> },
    { id: "entity", header: "Record", cell: event => <span>{event.entity_type} <span className="quiet-inline">{event.entity_id}</span></span>, hideBelow: "sm" },
    { id: "summary", header: "Summary", cell: event => event.summary || <span className="quiet-inline">None</span>, hideBelow: "md" },
  ];

  if (!session.isPending && !isAdmin) {
    return <AdminRefusal title="Audit log"/>;
  }

  return <Page className="admin-page ws-page">
    <PageHeader
      eyebrow="Administration"
      title="Audit log"
      description={`Every mutation in ${PRODUCT_NAME} flows through one audited write path. This is that trail, newest first.`}
    />
    {auditLog.isError && <Card className="policy-error ws-error" role="alert">
      <span><strong>Could not load the audit log</strong><small>{auditLog.error instanceof AppApiError ? auditLog.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={auditLog.isFetching} onClick={() => auditLog.refetch()}>Retry</Button>
    </Card>}
    <div className="kpi-grid kpi-grid--3">
      <KpiTile feature label="Events loaded" value={kpi(rows.length)} icon={<History size={15}/>} hint="The most recent, up to 200"/>
      <KpiTile label="Security events" value={kpi(securityEvents)} icon={<ShieldAlert size={15}/>} hint="Actions in the security category" tone={securityEvents && !auditLog.isError ? "red" : "neutral"}/>
      <KpiTile label="People and systems" value={kpi(actors)} icon={<UsersRound size={15}/>} hint="Distinct actors in these events"/>
    </div>
    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search the audit log"/>
        <MultiSelectFilter label="Record type" options={entityTypeOptions} selected={entityTypes} onChange={setEntityTypes}/>
      </div>
      {auditLog.isPending
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : <DataTable
            caption="Audit events"
            columns={columns}
            rows={paged.pageItems}
            rowKey={event => String(event.id)}
            defaultSort={{ columnId: "at", direction: "desc" }}
            empty={<EmptyState icon={<History size={26}/>} title="No events match" copy="Clear the filters to see the full trail."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="events" onPageChange={paged.setPage}/>}
          />}
    </Card>
    {rows.length >= 200 && <Card className="admin-sso-note admin-note">
      <ScrollText size={17}/>
      <span><strong>Showing the most recent 200 events</strong><small>Narrow with the record type filter to see older activity for one kind of record.</small></span>
    </Card>}
  </Page>;
}
