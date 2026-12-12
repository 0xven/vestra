import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CalendarClock, CalendarRange, CircleAlert, Clock3, Download, FileBarChart, FileText, Files, History, Play, ShieldAlert } from "lucide-react";
import { AppApiError } from "../lib/appApi";
import { fetchReportRun, fetchReports, generateReport, programQueryKeys, REPORT_PERIOD_LABELS } from "../lib/programApi";
import type { ReportDefinition, ReportFormat, ReportPeriod, ReportRun } from "../lib/programApi";
import {
  Badge, Button, Card, DataTable, Drawer, EmptyState, EventTimeline, KpiTile, Menu, Modal, MultiSelectFilter, Page,
  PageHeader, Pagination, SearchField, SegmentedControl, Skeleton, SkeletonText, Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const PERIOD_CHOICES: ReportPeriod[] = ["last_30", "quarter", "year"];

function when(value: string | null | undefined) {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function download(name: string, format: ReportFormat, content: string, generatedAt: string) {
  const stamp = generatedAt.slice(0, 10);
  const blob = new Blob([content], { type: format === "csv" ? "text/csv;charset=utf-8" : "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `vestra-${name}-${stamp}.${format}`;
  link.click();
  URL.revokeObjectURL(url);
}

export function ReportsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [generating, setGenerating] = useState<ReportDefinition | null>(null);
  const [format, setFormat] = useState<ReportFormat>("csv");
  const [period, setPeriod] = useState<ReportPeriod>("last_30");

  const data = useQuery({ queryKey: programQueryKeys.reports, queryFn: fetchReports });
  const reports = data.data?.reports ?? [];
  const runs = data.data?.runs ?? [];
  const selected = reports.find(report => report.key === selectedKey) ?? null;

  const failed = (error: unknown) => toast.push({
    title: "Report not generated",
    body: error instanceof AppApiError ? error.message : "The API did not respond.",
    tone: "error",
  });

  const generate = useMutation({
    mutationFn: (input: { report: ReportDefinition; format: ReportFormat; period?: ReportPeriod }) =>
      generateReport(input.report.key, input.format, input.period),
    onSuccess: (result) => {
      void queryClient.invalidateQueries({ queryKey: programQueryKeys.reports });
      setGenerating(null);
      download(result.run.report_key, result.run.format, result.content, result.run.generated_at);
      toast.push({
        title: `${result.run.title} generated`,
        body: `${result.run.row_count} rows from live records, downloaded as ${result.run.format.toUpperCase()}.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const redownload = useMutation({
    mutationFn: (run: ReportRun) => fetchReportRun(run.id),
    onSuccess: ({ run }) => download(run.report_key, run.format, run.content, run.generated_at),
    onError: failed,
  });

  const openGenerate = (report: ReportDefinition) => {
    setGenerating(report);
    setFormat("csv");
    setPeriod("last_30");
  };

  const categoryOptions = useMemo(() => Array.from(new Set(reports.map(report => report.category))).sort(), [reports]);
  const visible = useMemo(() => reports.filter(report => {
    if (categories.length > 0 && !categories.includes(report.category)) return false;
    return `${report.name} ${report.description} ${report.audience}`.toLowerCase().includes(query.toLowerCase());
  }), [categories, query, reports]);
  const paged = usePaged(visible, 12, `${query}|${categories.join()}`);

  const neverRun = reports.filter(report => report.last_run === null).length;
  const runnable = reports.filter(report => report.can_run.allowed).length;

  const columns: Array<DataColumn<ReportDefinition>> = [
    { id: "name", header: "Report", sortValue: report => report.name,
      cell: report => <span className="prg-cell-title">
        <span className="prg-tile prg-tile--accent" aria-hidden="true"><FileBarChart size={16}/></span>
        <span><strong>{report.name}</strong><small>{report.description}</small></span>
      </span> },
    { id: "category", header: "Category", sortValue: report => report.category, cell: report => <Badge tone="purple">{report.category}</Badge> },
    { id: "scope", header: "Covers", hideBelow: "md", nowrap: true, cell: report => <span className="report-scope">{report.periodic ? <CalendarRange size={14} aria-hidden="true"/> : <Clock3 size={14} aria-hidden="true"/>}{report.periodic ? "Chosen period" : "Current state"}</span> },
    { id: "last", header: "Last generated", sortValue: report => report.last_run?.generated_at ?? "",
      cell: report => report.last_run
        ? <><strong>{when(report.last_run.generated_at)}</strong><small>{report.last_run.row_count} rows · {report.last_run.generated_by_name ?? "Unknown"}</small></>
        : <span className="report-never">Never</span> },
    { id: "audience", header: "Audience", hideBelow: "md", sortValue: report => report.audience, cell: report => report.audience },
    {
      id: "actions", header: <span className="visually-hidden">Actions</span>, align: "end", width: "52px",
      cell: report => <Menu label={`Actions for ${report.name}`} actions={[
        { id: "generate", label: report.can_run.allowed ? "Generate now" : `Generate: ${report.can_run.reason}`,
          icon: <Play size={15}/>, disabled: !report.can_run.allowed, onSelect: () => openGenerate(report) },
        { id: "open", label: "View definition", icon: <FileText size={15}/>, onSelect: () => setSelectedKey(report.key) },
      ]}/>,
    },
  ];

  return <Page className="reports-page">
    <PageHeader
      eyebrow="Program"
      title="Reports"
      description="Export readiness, evidence, access, and risk from live workspace records for leadership, owners, and auditors."
    />

    {data.isError && <div className="prg-banner prg-banner--error" role="alert">
      <span className="prg-banner__icon"><CircleAlert size={17}/></span>
      <span className="prg-banner__copy"><strong>Could not load reports</strong><small>{data.error instanceof AppApiError ? data.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={data.isFetching} onClick={() => data.refetch()}>Retry</Button>
    </div>}

    <div className="kpi-grid">
      <KpiTile feature label="Report definitions" value={reports.length} icon={<Files size={15}/>} hint={`${runnable} you can run`}/>
      <KpiTile label="Never generated" value={neverRun} icon={<CalendarClock size={15}/>} hint="No output recorded yet" tone={neverRun ? "amber" : "green"}/>
      <KpiTile label="Recent runs" value={runs.length} icon={<History size={15}/>} hint="Kept for download" tone="blue"/>
      <KpiTile label="Formats" value="CSV, JSON" icon={<Download size={15}/>} hint="Built from live records" tone="green"/>
    </div>

    <div className="prg-banner prg-banner--info reports-truth-note">
      <span className="prg-banner__icon"><ShieldAlert size={17}/></span>
      <span className="prg-banner__copy">
        <strong>Exports read the same records as the pages</strong>
        <small>Sample records are included and marked in an origin column. Nothing runs on a schedule; every run is generated when you ask. Do not present sample rows as audit evidence.</small>
      </span>
    </div>

    <div className="reports-layout">
      <Card className="table-card">
        <div className="table-toolbar reports-toolbar">
          <SearchField value={query} onChange={setQuery} placeholder="Search reports"/>
          <MultiSelectFilter label="Category" options={categoryOptions} selected={categories} onChange={setCategories}/>
          <span className="toolbar-spacer"/>
          {!data.isPending && <span className="prg-toolbar-count" aria-live="polite"><b>{visible.length}</b> of {reports.length} reports</span>}
        </div>
        {data.isPending
          ? <div className="prg-skeleton-rows" aria-hidden="true">{[0, 1, 2, 3, 4].map(key => <div key={key} className="prg-skeleton-row">
              <Skeleton width={32} height={32} radius={9}/><SkeletonText lines={2}/><Skeleton width={80} height={22}/><Skeleton width={60} height={14}/>
            </div>)}</div>
          : <DataTable
              caption="Report definitions"
              columns={columns}
              rows={paged.pageItems}
              rowKey={report => report.key}
              onRowClick={report => setSelectedKey(report.key)}
              defaultSort={{ columnId: "name", direction: "asc" }}
              empty={<EmptyState icon={<FileBarChart size={25}/>} title="No reports match" copy="Adjust the search or filters to see the report library."
                action={<Button onClick={() => { setQuery(""); setCategories([]); }}>Reset filters</Button>}/>}
              footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="reports" onPageChange={paged.setPage}/>}
            />}
      </Card>

      <aside className="reports-rail">
        <Card className="prg-card reports-recent">
          <header className="prg-card__header"><div><h2>Recent output</h2><p>Every run is kept and can be downloaded again</p></div>
            {runs.length > 0 && <Badge>{runs.length}</Badge>}</header>
          <div className="prg-card__body">
            {data.isPending
              ? <SkeletonText lines={4}/>
              : runs.length === 0
                ? <EmptyState icon={<Download size={23}/>} title="No runs yet" copy="Generate a report to see it listed here with its format, row count, and who ran it."/>
                : <EventTimeline items={runs.slice(0, 8).map(run => ({
                    id: String(run.id),
                    time: when(run.generated_at),
                    title: <button type="button" className="text-action" disabled={redownload.isPending && redownload.variables?.id === run.id}
                      aria-busy={redownload.isPending && redownload.variables?.id === run.id ? true : undefined}
                      onClick={() => redownload.mutate(run)}>{run.title}</button>,
                    meta: `${run.format.toUpperCase()} · ${run.row_count} rows · ${REPORT_PERIOD_LABELS[run.period]} · ${run.generated_by_name ?? "Unknown"}`,
                    tone: "green" as const,
                    icon: <Download size={15}/>,
                  }))}/>}
          </div>
        </Card>
      </aside>
    </div>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedKey(null)} title={selected?.name ?? "Report"} width={560}>
      {selected && <div className="report-detail prg-drawer">
        <div className="drawer-meta"><Badge tone="purple">{selected.category}</Badge><Badge>{selected.periodic ? "Covers a chosen period" : "Current state when generated"}</Badge></div>
        <p>{selected.description}</p>
        <section>
          <h3>Definition</h3>
          <dl className="detail-list">
            <div><dt>Audience</dt><dd>{selected.audience}</dd></div>
            <div><dt>Formats</dt><dd>CSV, JSON</dd></div>
            <div><dt>Last generated</dt><dd>{selected.last_run ? `${when(selected.last_run.generated_at)} by ${selected.last_run.generated_by_name ?? "Unknown"}` : "Never"}</dd></div>
          </dl>
        </section>
        <section>
          <h3>Columns<small>{selected.columns.length}</small></h3>
          <ul className="report-contents">{selected.columns.map(column => <li key={column}>{column}</li>)}</ul>
        </section>
        <div className="sticky-drawer-actions">
          <Button onClick={() => setSelectedKey(null)}>Close</Button>
          <Tooltip label={selected.can_run.allowed ? "Generate from live records" : selected.can_run.reason}>
            <Button variant="primary" disabled={!selected.can_run.allowed} onClick={() => { setSelectedKey(null); openGenerate(selected); }}>
              <Play size={15}/> Generate now
            </Button>
          </Tooltip>
        </div>
      </div>}
    </Drawer>

    <Modal
      open={Boolean(generating)}
      onClose={() => setGenerating(null)}
      title={generating ? `Generate ${generating.name}` : "Generate report"}
      description={generating?.periodic ? "Choose the period and format." : "This report captures the current state of the records. Choose a format."}
      footer={<>
        <Button onClick={() => setGenerating(null)}>Cancel</Button>
        <Button variant="primary" loading={generate.isPending}
          onClick={() => generating && generate.mutate({ report: generating, format, ...(generating.periodic ? { period } : {}) })}>
          <Download size={15}/> Generate and download
        </Button>
      </>}
    >
      <div className="form-grid report-generate">
        {generating?.periodic && <div className="control-field"><span className="control-field__label">Period</span>
          <SegmentedControl label="Period" value={period} onChange={setPeriod}
            options={PERIOD_CHOICES.map(item => ({ id: item, label: REPORT_PERIOD_LABELS[item] }))}/>
        </div>}
        <div className="control-field"><span className="control-field__label">Format</span>
          <SegmentedControl label="Format" value={format} onChange={setFormat}
            options={[{ id: "csv", label: "CSV" }, { id: "json", label: "JSON" }]}/>
          <small className="report-generate__hint">{format === "csv" ? "One row per record, opens in any spreadsheet." : "Structured records, for scripts and other tools."}</small>
        </div>
        <p className="prg-form-note">The file is built from live records at this moment and kept in the run history.</p>
      </div>
    </Modal>
  </Page>;
}
