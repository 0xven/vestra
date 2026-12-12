import { actorCan } from "../lib/permissions";
import { cloneElement, useId, useMemo, useState } from "react";
import type { ChangeEvent, ReactElement } from "react";
import clsx from "clsx";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BriefcaseBusiness, CalendarClock, CircleAlert, CircleCheck, FileCheck2, LogOut, Plus,
  ShieldCheck, Trash2, TriangleAlert, Upload,
} from "lucide-react";
import {
  addVendorFinding, AppApiError, appQueryKeys, complianceQueryKeysV2, createVendor, decideVendorFinding,
  deleteVendorFile, fetchDocuments, fetchSession, fetchVendors, linkVendorDocument, riskQueryKeys, SEVERITY_LABELS,
  updateVendorFileValidity, uploadVendorFile, VENDOR_ASSURANCE_KINDS, VENDOR_FILE_KIND_LABELS, VENDOR_FILE_KINDS,
  VENDOR_FILE_WARNING_DAYS, VENDOR_STATUS_LABELS, vendorAction, vendorFileUrl,
} from "../lib/appApi";
import type { Severity, Vendor, VendorAssurance, VendorFile, VendorFileKind, VendorFinding } from "../lib/appApi";
import { ACCEPTED_FILES, ACCEPTED_FILES_COPY, checkUpload, FILE_TYPE_LABEL, fileSize, readAsBase64 } from "../lib/fileUpload";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter,
  Page, PageHeader, Pagination, SearchField, SegmentedControl, Skeleton, SkeletonText, Stepper, Tooltip,
  usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const STAGES: Array<Vendor["status"]> = ["prospective", "active", "offboarding", "terminated"];
const CRIT_TONE: Record<Severity, "red" | "amber" | "blue" | "neutral"> = {
  critical: "red", high: "amber", medium: "blue", low: "neutral",
};
const ASSESSMENT_TONE = { complete: "green", in_progress: "amber", not_started: "neutral" } as const;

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

/** "not_started" reads as "Not started" in a badge. */
function sentence(value: string) {
  const text = value.replace(/_/g, " ");
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}`;
}

function shortDate(value: string | null) {
  if (!value) return "Not set";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** A `YYYY-MM-DD` calendar date, read as that local day rather than UTC midnight. */
function calendarDate(value: string | null) {
  if (!value) return "No expiry";
  const [year, month, day] = value.split("-").map(Number);
  const parsed = new Date(year ?? 0, (month ?? 1) - 1, day ?? 1);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

const inDays = (days: number | null) => (days === 0 ? "today" : `in ${days}d`);

type Tone = "green" | "amber" | "red" | "neutral";

/** A vendor document's state, as the server derived it. */
function validityBadge(file: VendorFile): { tone: Tone; text: string } {
  if (file.superseded) return { tone: "neutral", text: "Superseded" };
  if (file.validity === "current") return { tone: "green", text: `Valid until ${calendarDate(file.valid_until)}` };
  if (file.validity === "expiring") return { tone: "amber", text: `Expires ${inDays(file.days_until_expiry)}` };
  if (file.validity === "expired") return { tone: "red", text: `Expired ${calendarDate(file.valid_until)}` };
  return { tone: "neutral", text: "No expiry" };
}

const ASSURANCE_RANK: Record<VendorAssurance["status"], number> = { expired: 0, missing: 1, expiring: 2, current: 3 };

/** Missing assurance is red only where an assessment is required. */
function assuranceTone({ status }: VendorAssurance, required: boolean): Tone {
  return status === "current" ? "green" : status === "expiring" ? "amber"
    : status === "expired" || required ? "red" : "neutral";
}

/** The vendor's SOC 2 or ISO 27001 assurance. */
function AssuranceBadge({ assurance, required, long = false }: {
  assurance: VendorAssurance; required: boolean; long?: boolean;
}) {
  const { status } = assurance;
  const tone = assuranceTone(assurance, required);
  const text = status === "current" ? "Current"
    : status === "expiring" ? `Expires ${inDays(assurance.days_until_expiry)}`
    : status === "expired" ? "Expired" : "Missing";
  return <Badge tone={tone}>{long ? `Assurance ${text.toLowerCase()}` : text}</Badge>;
}

function assuranceDetail(assurance: VendorAssurance) {
  const kind = assurance.kind ? VENDOR_FILE_KIND_LABELS[assurance.kind] : "Report";
  if (assurance.status === "current") return `${kind} valid until ${calendarDate(assurance.valid_until)}.`;
  if (assurance.status === "expiring") {
    return `${kind} expires ${calendarDate(assurance.valid_until)}. Request the next one now.`;
  }
  if (assurance.status === "expired") return `${kind} expired ${calendarDate(assurance.valid_until)}. Request a current one.`;
  return "No SOC 2 or ISO 27001 report on file.";
}

const EMPTY_ATTACH = { kind: "soc2_type2" as VendorFileKind, title: "", valid_until: "", file: null as File | null };
const DATE_BOUNDS = { min: "2000-01-01", max: "2099-12-31" } as const;

export function VendorsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [criticalities, setCriticalities] = useState<string[]>([]);
  const [statuses, setStatuses] = useState<string[]>([]);
  const [scope, setScope] = useState<"current" | "all">("current");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [draft, setDraft] = useState({ name: "", category: "", criticality: "medium", is_subprocessor: false });
  const [addingFinding, setAddingFinding] = useState(false);
  const [findingDraft, setFindingDraft] = useState({ title: "", detail: "", severity: "medium" });
  const [accepting, setAccepting] = useState<VendorFinding | null>(null);
  const [acceptReason, setAcceptReason] = useState("");
  const [attaching, setAttaching] = useState(false);
  const [attachDraft, setAttachDraft] = useState(EMPTY_ATTACH);
  const [attachError, setAttachError] = useState("");
  const [reading, setReading] = useState(false);
  const [editing, setEditing] = useState<VendorFile | null>(null);
  const [editDate, setEditDate] = useState("");
  const [removing, setRemoving] = useState<VendorFile | null>(null);
  const filesHeadingId = useId();

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const vendors = useQuery({
    queryKey: [...riskQueryKeys.vendors, scope],
    queryFn: () => fetchVendors(scope === "all"),
  });
  const documents = useQuery({ queryKey: complianceQueryKeysV2.documents, queryFn: () => fetchDocuments() });

  const rows = vendors.data?.vendors ?? [];
  const selected = rows.find(vendor => vendor.id === selectedId) ?? null;

  const refresh = () => void queryClient.invalidateQueries({ queryKey: riskQueryKeys.vendors });
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createVendor(draft),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ name: "", category: "", criticality: "medium", is_subprocessor: false });
      setSelectedId(result.vendor.id);
      toast.push({
        title: `${result.vendor.name} added`,
        body: result.vendor.assessment_required
          ? "A completed assessment is required before this vendor can go live."
          : "Added as prospective.",
        tone: "success",
      });
    },
    onError: failed,
  });

  const act = useMutation({
    mutationFn: (input: { id: string; action: "assessment/start" | "assessment/complete" | "activate" | "offboard" | "terminate"; body?: Record<string, unknown> }) =>
      vendorAction(input.id, input.action, input.body ?? {}),
    onSuccess: (result, input) => {
      refresh();
      const vendor = result.vendor;
      const messages: Record<string, string> = {
        "assessment/start": `Assessment started for ${vendor.name}`,
        "assessment/complete": `Assessment complete. Next review ${shortDate(vendor.next_review_at)}.`,
        activate: `${vendor.name} is active`,
        offboard: `${vendor.name} is offboarding`,
        terminate: `${vendor.name} terminated`,
      };
      toast.push({ title: messages[input.action] ?? "Updated", tone: "success" });
    },
    onError: failed,
  });

  const link = useMutation({
    mutationFn: (input: { id: string; documentId: string }) => linkVendorDocument(input.id, input.documentId),
    onSuccess: result => {
      refresh();
      toast.push({
        title: "Evidence document linked",
        body: result.vendor.expired_document_count > 0
          ? `${result.vendor.expired_document_count} of the linked documents has expired.`
          : `${result.vendor.document_count} linked from the Documents register.`,
        tone: result.vendor.expired_document_count > 0 ? "warning" : "success",
      });
    },
    onError: failed,
  });

  const addFinding = useMutation({
    mutationFn: () => addVendorFinding(selected!.id, findingDraft),
    onSuccess: result => {
      refresh();
      setAddingFinding(false);
      setFindingDraft({ title: "", detail: "", severity: "medium" });
      toast.push({ title: "Finding recorded", body: `${result.vendor.finding_open} open on this vendor.`, tone: "success" });
    },
    onError: failed,
  });

  const decide = useMutation({
    mutationFn: (input: { id: number; outcome: "remediated" | "accepted"; reason?: string }) =>
      decideVendorFinding(input.id, input.outcome, input.reason ?? ""),
    onSuccess: (_result, input) => {
      refresh();
      setAccepting(null);
      setAcceptReason("");
      toast.push({ title: input.outcome === "accepted" ? "Finding accepted" : "Finding remediated", tone: "success" });
    },
    onError: failed,
  });

  const attachFile = useMutation({
    mutationFn: (input: { vendorId: string; body: Parameters<typeof uploadVendorFile>[1] }) =>
      uploadVendorFile(input.vendorId, input.body),
    onSuccess: result => {
      refresh();
      setAttaching(false);
      setAttachDraft(EMPTY_ATTACH);
      toast.push({
        title: `${result.file.title} attached`,
        body: VENDOR_ASSURANCE_KINDS.has(result.file.kind)
          ? `Assurance for ${result.vendor.name}: ${assuranceDetail(result.vendor.assurance)}`
          : `${fileSize(result.file.size_bytes)}, stored with its checksum.`,
        tone: "success",
      });
    },
    onError: (error: unknown) => setAttachError(
      error instanceof AppApiError ? error.message : "The API did not respond.",
    ),
  });

  const editValidity = useMutation({
    mutationFn: (input: { vendorId: string; file: VendorFile; validUntil: string | null }) =>
      updateVendorFileValidity(input.vendorId, input.file.id, input.validUntil),
    onSuccess: result => {
      refresh();
      setEditing(null);
      toast.push({
        title: "Date changed",
        body: `${result.file.title} is now ${result.file.valid_until ? `valid until ${calendarDate(result.file.valid_until)}` : "without an expiry date"}. The audit trail keeps the old date.`,
        tone: "success",
      });
    },
    onError: failed,
  });

  const removeFile = useMutation({
    mutationFn: (input: { vendorId: string; file: VendorFile }) => deleteVendorFile(input.vendorId, input.file.id),
    onSuccess: (_result, input) => {
      refresh();
      setRemoving(null);
      toast.push({ title: `${input.file.title} removed`, body: "The audit trail still records that it was attached.", tone: "info" });
    },
    onError: error => { setRemoving(null); failed(error); },
  });

  const openAttach = () => {
    setAttachDraft(EMPTY_ATTACH);
    setAttachError("");
    setAttaching(true);
  };

  const onPickFile = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.currentTarget.files?.[0] ?? null;
    setAttachError("");
    if (!file) {
      setAttachDraft(draft => ({ ...draft, file: null }));
      return;
    }
    const checked = checkUpload(file, "Choose the document itself.");
    if (!checked.ok) {
      event.currentTarget.value = "";
      setAttachDraft(draft => ({ ...draft, file: null }));
      setAttachError(`${checked.title}. ${checked.body}`);
      return;
    }
    setAttachDraft(draft => ({ ...draft, file }));
  };

  const needsDate = VENDOR_ASSURANCE_KINDS.has(attachDraft.kind);
  const attachReady = Boolean(attachDraft.file) && (!needsDate || Boolean(attachDraft.valid_until));

  const submitAttach = async () => {
    const file = attachDraft.file;
    if (!selected || !file) return;
    const checked = checkUpload(file, "Choose the document itself.");
    if (!checked.ok) {
      setAttachError(`${checked.title}. ${checked.body}`);
      return;
    }
    setReading(true);
    let data: string;
    try {
      data = await readAsBase64(file);
    } catch {
      setAttachError("File not read. The browser could not read that file.");
      return;
    } finally {
      setReading(false);
    }
    attachFile.mutate({
      vendorId: selected.id,
      body: {
        kind: attachDraft.kind, title: attachDraft.title.trim(), valid_until: attachDraft.valid_until || null,
        filename: file.name, content_type: checked.contentType, data_base64: data,
      },
    });
  };

  const openEdit = (file: VendorFile) => {
    setEditDate(file.valid_until ?? "");
    setEditing(file);
  };
  const editNeedsDate = editing ? VENDOR_ASSURANCE_KINDS.has(editing.kind) : false;
  const editReady = Boolean(editing) && (editDate || null) !== (editing?.valid_until ?? null)
    && (!editNeedsDate || Boolean(editDate));

  const visible = useMemo(() => rows.filter(vendor => {
    if (criticalities.length > 0 && !criticalities.includes(SEVERITY_LABELS[vendor.criticality])) return false;
    if (statuses.length > 0 && !statuses.includes(VENDOR_STATUS_LABELS[vendor.status])) return false;
    return `${vendor.name} ${vendor.category} ${vendor.data_access_list.join(" ")}`.toLowerCase().includes(query.toLowerCase());
  }), [criticalities, query, rows, statuses]);

  const paged = usePaged(visible, 12, `${query}|${scope}|${criticalities.join()}|${statuses.join()}`);

  const active = rows.filter(vendor => vendor.status === "active");
  const blocked = rows.filter(vendor => vendor.status === "prospective" && !vendor.can.activate.allowed);
  const expiredAssurance = rows.filter(vendor => vendor.assurance.status === "expired" || vendor.expired_document_count > 0);
  const expiringAssurance = rows.filter(vendor => vendor.assurance.status === "expiring");
  const openFindings = rows.reduce((sum, vendor) => sum + vendor.finding_open, 0);

  const columns: Array<DataColumn<Vendor>> = [
    {
      id: "name",
      header: "Vendor",
      width: "26%",
      sortValue: vendor => vendor.name,
      cell: vendor => <span className="tr-entity">
        <Avatar name={vendor.name} size={30}/>
        <span>
          <strong>{vendor.name}</strong>
          <small>{vendor.origin === "sample" && <Badge tone="amber">Sample</Badge>} {vendor.category || "No category"}{vendor.is_subprocessor ? " · subprocessor" : ""}</small>
        </span>
      </span>,
    },
    {
      id: "criticality",
      header: "Criticality",
      nowrap: true,
      sortValue: vendor => ["low", "medium", "high", "critical"].indexOf(vendor.criticality),
      cell: vendor => <Badge tone={CRIT_TONE[vendor.criticality]}>{SEVERITY_LABELS[vendor.criticality]}</Badge>,
    },
    {
      id: "status",
      header: "Status",
      nowrap: true,
      sortValue: vendor => STAGES.indexOf(vendor.status),
      cell: vendor => <Badge tone={vendor.status === "active" ? "green" : vendor.status === "prospective" ? "neutral" : "amber"}>
        {VENDOR_STATUS_LABELS[vendor.status]}
      </Badge>,
    },
    {
      id: "assessment",
      header: "Assessment",
      nowrap: true,
      sortValue: vendor => vendor.assessment_status,
      cell: vendor => <Badge tone={ASSESSMENT_TONE[vendor.assessment_status]}>{sentence(vendor.assessment_status)}</Badge>,
    },
    {
      id: "assurance",
      header: "Assurance",
      nowrap: true,
      sortValue: vendor => ASSURANCE_RANK[vendor.assurance.status],
      cell: vendor => <AssuranceBadge assurance={vendor.assurance} required={vendor.assessment_required}/>,
      hideBelow: "md",
    },
    {
      id: "findings",
      header: "Findings",
      nowrap: true,
      sortValue: vendor => vendor.finding_open,
      cell: vendor => vendor.finding_open === 0
        ? <span className="quiet-inline">None open</span>
        : <Badge tone="amber">{vendor.finding_open} open</Badge>,
    },
    {
      id: "review",
      header: "Next review",
      nowrap: true,
      sortValue: vendor => vendor.days_until_review ?? 99999,
      cell: vendor => vendor.days_until_review === null
        ? <span className="quiet-inline">Not scheduled</span>
        : vendor.review_overdue
          ? <span className="expiry-late">{Math.abs(vendor.days_until_review)}d overdue</span>
          : <span className="tr-days">{vendor.days_until_review}d</span>,
      hideBelow: "sm",
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: vendor => <Menu label={`Actions for ${vendor.name}`} actions={[
        { id: "open", label: "Open vendor", onSelect: () => setSelectedId(vendor.id) },
        { id: "assess", label: vendor.can.start_assessment.allowed ? "Start assessment" : `Start assessment: ${vendor.can.start_assessment.reason}`,
          icon: <FileCheck2 size={15}/>, disabled: !vendor.can.start_assessment.allowed,
          onSelect: () => act.mutate({ id: vendor.id, action: "assessment/start" }) },
        { id: "complete", label: vendor.can.complete_assessment.allowed ? "Complete assessment" : `Complete: ${vendor.can.complete_assessment.reason}`,
          icon: <CircleCheck size={15}/>, disabled: !vendor.can.complete_assessment.allowed,
          onSelect: () => act.mutate({ id: vendor.id, action: "assessment/complete" }) },
        { id: "activate", label: vendor.can.activate.allowed ? "Activate" : `Activate: ${vendor.can.activate.reason}`,
          icon: <ShieldCheck size={15}/>, disabled: !vendor.can.activate.allowed,
          onSelect: () => act.mutate({ id: vendor.id, action: "activate" }) },
        { id: "offboard", label: vendor.can.start_offboarding.allowed ? "Start offboarding" : `Offboard: ${vendor.can.start_offboarding.reason}`,
          icon: <LogOut size={15}/>, disabled: !vendor.can.start_offboarding.allowed,
          onSelect: () => act.mutate({ id: vendor.id, action: "offboard" }) },
        { id: "terminate", label: vendor.can.terminate.allowed ? "Terminate" : `Terminate: ${vendor.can.terminate.reason}`,
          icon: <TriangleAlert size={15}/>, tone: "danger", disabled: !vendor.can.terminate.allowed,
          onSelect: () => act.mutate({ id: vendor.id, action: "terminate" }) },
      ]}/>,
    },
  ];

  const pendingAction = act.isPending ? act.variables?.action : null;

  return <Page className="vendors-page tr-page">
    <PageHeader
      eyebrow="Risk"
      title="Vendors"
      description="Third parties, the assurance behind each one, and the findings that must close before a contract ends."
      actions={<Button variant="primary" disabled={!actorCan(session.data, "vendors:write")} onClick={() => setCreating(true)}>
        <Plus size={16}/> Add vendor
      </Button>}
    />

    {vendors.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load vendors</strong><small>{vendors.error instanceof AppApiError ? vendors.error.message : "The API did not respond."}</small></span>
      <Button size="sm" loading={vendors.isFetching} onClick={() => vendors.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid tr-kpis">
      <KpiTile feature label="Active vendors" value={vendors.isPending ? <Skeleton width={54} height={30}/> : vendors.isError ? "–" : active.length} icon={<BriefcaseBusiness size={15}/>} hint={`${rows.length} in this view`}/>
      <KpiTile label="Blocked from going live" value={vendors.isPending ? <Skeleton width={54} height={30}/> : vendors.isError ? "–" : blocked.length} icon={<TriangleAlert size={15}/>} hint="Assessment incomplete" tone={vendors.isError ? "neutral" : blocked.length ? "amber" : "green"}/>
      <KpiTile label="Expired assurance" value={vendors.isPending ? <Skeleton width={54} height={30}/> : vendors.isError ? "–" : expiredAssurance.length} icon={<CalendarClock size={15}/>}
        hint={expiringAssurance.length ? `${expiringAssurance.length} expiring within ${VENDOR_FILE_WARNING_DAYS} days` : "Report past its date"}
        tone={vendors.isError ? "neutral" : expiredAssurance.length ? "red" : expiringAssurance.length ? "amber" : "green"}/>
      <KpiTile label="Open findings" value={vendors.isPending ? <Skeleton width={54} height={30}/> : vendors.isError ? "–" : openFindings} icon={<CircleAlert size={15}/>} hint="Across all vendors" tone={vendors.isError ? "neutral" : openFindings ? "amber" : "green"}/>
    </div>

    <Card className="table-card tr-table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search vendors"/>
        <MultiSelectFilter label="Criticality" options={Object.values(SEVERITY_LABELS)} selected={criticalities} onChange={setCriticalities}/>
        <MultiSelectFilter label="Status" options={Object.values(VENDOR_STATUS_LABELS)} selected={statuses} onChange={setStatuses}/>
        <span className="toolbar-spacer"/>
        <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[
          { id: "current", label: "Current" }, { id: "all", label: "Include terminated" },
        ]}/>
      </div>
      {vendors.isPending
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : <DataTable
            caption="Vendor register"
            columns={columns}
            rows={paged.pageItems}
            rowKey={vendor => vendor.id}
            onRowClick={vendor => setSelectedId(vendor.id)}
            defaultSort={{ columnId: "criticality", direction: "desc" }}
            empty={<EmptyState icon={<BriefcaseBusiness size={26}/>} title="No vendors match" copy="Clear the filters to see the full register."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="vendors" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.name ?? "Vendor"} width={720}>
      {selected && <div className="vendor-detail-v2 tr-detail">
        <div className="drawer-meta">
          <Badge tone={CRIT_TONE[selected.criticality]}>{SEVERITY_LABELS[selected.criticality]} criticality</Badge>
          <Badge tone={ASSESSMENT_TONE[selected.assessment_status]}>Assessment {selected.assessment_status.replace(/_/g, " ")}</Badge>
          <AssuranceBadge assurance={selected.assurance} required={selected.assessment_required} long/>
          {selected.is_subprocessor === 1 && <Badge tone="purple">Subprocessor</Badge>}
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
        </div>

        <Stepper current={STAGES.indexOf(selected.status)}
          steps={STAGES.map(stage => ({ id: stage, label: VENDOR_STATUS_LABELS[stage] }))}/>

        {!selected.can.activate.allowed && selected.status === "prospective" && <Card className="control-note">
          <TriangleAlert size={17}/>
          <span><strong>Not cleared to go live</strong><small>{selected.can.activate.reason}</small></span>
        </Card>}

        <div className="person-lifecycle-actions">
          {([
            ["assessment/start", "Start assessment", selected.can.start_assessment],
            ["assessment/complete", "Complete assessment", selected.can.complete_assessment],
            ["activate", "Activate", selected.can.activate],
            ["offboard", "Start offboarding", selected.can.start_offboarding],
            ["terminate", "Terminate", selected.can.terminate],
          ] as const).map(([action, label, gate]) => <Tooltip key={action} label={gate.allowed ? label : gate.reason}>
            <Button size="sm" variant={action === "terminate" ? "danger" : "default"}
              disabled={!gate.allowed || act.isPending} loading={pendingAction === action}
              onClick={() => act.mutate({ id: selected.id, action })}>{label}</Button>
          </Tooltip>)}
        </div>

        <dl className="detail-list">
          <div><dt>Security owner</dt><dd>{selected.security_owner_name ?? "Unassigned"}</dd></div>
          <div><dt>Business owner</dt><dd>{selected.business_owner_name ?? "Unassigned"}</dd></div>
          <div><dt>Data access</dt><dd>{selected.data_access_list.length ? selected.data_access_list.join(", ") : "None recorded"}</dd></div>
          <div><dt>Assessed</dt><dd>{shortDate(selected.assessed_at)}</dd></div>
          <div><dt>Next review</dt><dd>{shortDate(selected.next_review_at)}</dd></div>
          <div><dt>Contract end</dt><dd>{shortDate(selected.contract_end_at)}</dd></div>
        </dl>

        <section className="tr-section vendor-files" aria-labelledby={filesHeadingId}>
          <header className="tr-section__head--action">
            <div>
              <h3 id={filesHeadingId}>Documents</h3>
              <p>{selected.files.length === 0 ? "None on file" : `${selected.files.length} on file`}</p>
            </div>
            <Tooltip label={selected.can.attach_file.allowed ? "Up to 10 MB" : selected.can.attach_file.reason}>
              <Button size="sm" disabled={!selected.can.attach_file.allowed} onClick={openAttach}>
                <Upload size={15}/> Attach document
              </Button>
            </Tooltip>
          </header>
          <p className={`vendor-assurance is-${assuranceTone(selected.assurance, selected.assessment_required)}`}>
            <ShieldCheck size={16} aria-hidden="true"/>
            <span>{assuranceDetail(selected.assurance)}</span>
          </p>
          {selected.files.length === 0
            ? <EmptyState icon={<FileCheck2 size={24}/>} title="No documents on file"
                copy="Attach the vendor's SOC 2 report or ISO 27001 certificate, its pen test letter, contract, or DPA."/>
            : <ul className="tr-rows vendor-files__list" aria-label={`Documents for ${selected.name}`}>
              {selected.files.map(file => {
                const badge = validityBadge(file);
                return <li className="simple-row" key={file.id}>
                  <FileCheck2 size={16} aria-hidden="true"/>
                  <span className="document-files__name">
                    <a href={vendorFileUrl(selected.id, file.id)} download={file.filename} aria-label={`Download ${file.title}`}>
                      {file.title}
                    </a>
                    <small>
                      {VENDOR_FILE_KIND_LABELS[file.kind]}. {FILE_TYPE_LABEL[file.content_type] ?? file.content_type}, {fileSize(file.size_bytes)}.
                      Added {shortDate(file.uploaded_at)}{file.uploaded_by_name ? ` by ${file.uploaded_by_name}` : ""}.
                    </small>
                  </span>
                  <Badge tone={badge.tone}>{badge.text}</Badge>
                  {(selected.can.edit_file.allowed || selected.can.remove_file.allowed) && <span className="vendor-files__actions">
                    {selected.can.edit_file.allowed && <Tooltip label="Change date">
                      <Button size="sm" variant="ghost"
                        aria-label={`Change the valid until date of ${file.title}`} onClick={() => openEdit(file)}>
                        <CalendarClock size={15} aria-hidden="true"/>
                      </Button>
                    </Tooltip>}
                    {selected.can.remove_file.allowed && <Tooltip label="Remove">
                      <Button size="sm" variant="ghost" aria-label={`Remove ${file.title}`} onClick={() => setRemoving(file)}>
                        <Trash2 size={15} aria-hidden="true"/>
                      </Button>
                    </Tooltip>}
                  </span>}
                </li>;
              })}
            </ul>}
          {!selected.can.attach_file.allowed && selected.status === "terminated"
            && <p className="quiet-line">{selected.can.attach_file.reason}.</p>}
        </section>

        <section className="tr-section">
          <header><h3>Linked evidence</h3><p>{selected.documents.length === 0 ? "None linked" : `${selected.documents.length} from the Documents register`}</p></header>
          {selected.documents.length === 0
            ? <p className="quiet-empty">No evidence documents linked. Link your own review of this vendor from the Documents register.</p>
            : <div className="tr-rows">{selected.documents.map(document => <div className="simple-row" key={document.id}>
                <FileCheck2 size={16}/>
                <span>{document.title}</span>
                <Badge tone={document.is_expired ? "red" : "green"}>
                  {document.is_expired ? "Expired" : `${document.days_until_expiry}d left`}
                </Badge>
              </div>)}</div>}
          <select className="control-link-select" defaultValue="" aria-label="Link an evidence document"
            disabled={!selected.can.edit.allowed || link.isPending}
            onChange={event => {
              if (!event.target.value) return;
              link.mutate({ id: selected.id, documentId: event.target.value });
              event.target.value = "";
            }}>
            <option value="">Link an evidence document</option>
            {(documents.data?.documents ?? [])
              .filter(document => !selected.documents.some(item => item.id === document.id))
              .map(document => <option key={document.id} value={document.id}>{document.title}</option>)}
          </select>
        </section>

        <section className="tr-section">
          <header className="tr-section__head--action">
            <div><h3>Findings</h3><p>{selected.finding_open} open of {selected.finding_total}.</p></div>
            <Button size="sm" disabled={!selected.can.edit.allowed} onClick={() => setAddingFinding(true)}>
              <Plus size={15}/> Add finding
            </Button>
          </header>
          {selected.findings.length === 0
            ? <p className="quiet-empty">No findings recorded for this vendor.</p>
            : selected.findings.map(finding => <Card className="request-card tr-finding" key={finding.id}>
              <header>
                <Badge tone={CRIT_TONE[finding.severity]}>{SEVERITY_LABELS[finding.severity]}</Badge>
                <strong>{finding.title}</strong>
                <Badge tone={finding.status === "open" ? "amber" : finding.status === "remediated" ? "green" : "neutral"}>
                  {sentence(finding.status)}
                </Badge>
              </header>
              {finding.detail && <p>{finding.detail}</p>}
              {finding.decision_reason && <div className="request-rejection">
                <CircleAlert size={15}/>
                <span><strong>{finding.status} by {finding.decided_by_name ?? "unknown"}</strong><small>{finding.decision_reason}</small></span>
              </div>}
              {finding.status === "open" && <footer>
                <Button size="sm" disabled={decide.isPending}
                  loading={decide.isPending && decide.variables?.id === finding.id && decide.variables.outcome === "remediated"}
                  onClick={() => decide.mutate({ id: finding.id, outcome: "remediated" })}>
                  <CircleCheck size={14}/> Remediated
                </Button>
                <Tooltip label={selected.can.accept_findings.allowed ? "Accept the risk" : selected.can.accept_findings.reason}>
                  <Button size="sm" variant="danger" disabled={!selected.can.accept_findings.allowed}
                    onClick={() => { setAccepting(finding); setAcceptReason(""); }}>Accept risk</Button>
                </Tooltip>
              </footer>}
            </Card>)}
        </section>
      </div>}
    </Drawer>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="Add vendor"
      description="Critical and high criticality vendors need a completed assessment before going live."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.name.trim()} loading={create.isPending} onClick={() => create.mutate()}>
          Add as prospective
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label="Vendor name" hint="The legal or trading name. Required.">
          <input value={draft.name} onChange={event => setDraft({ ...draft, name: event.target.value })} placeholder="e.g. Northwind Analytics"/>
        </Field>
        <Field label="Category" hint="What the vendor does for you.">
          <input value={draft.category} onChange={event => setDraft({ ...draft, category: event.target.value })} placeholder="e.g. Analytics"/>
        </Field>
        <Field label="Criticality" hint="Critical and high need an assessment.">
          <select value={draft.criticality} onChange={event => setDraft({ ...draft, criticality: event.target.value })}>
            {Object.entries(SEVERITY_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </Field>
        <label className="checkbox-field">
          <input type="checkbox" checked={draft.is_subprocessor}
            onChange={event => setDraft({ ...draft, is_subprocessor: event.target.checked })}/>
          Processes customer data as a subprocessor
        </label>
        {(draft.criticality === "critical" || draft.criticality === "high") && <p className="tr-form-note">
          <ShieldCheck size={15} aria-hidden="true"/>
          <span>A {draft.criticality} criticality vendor will need a completed assessment with a current assurance document before it can be activated.</span>
        </p>}
      </div>
    </Modal>

    <Modal
      open={addingFinding}
      onClose={() => setAddingFinding(false)}
      title={`Add a finding for ${selected?.name ?? "this vendor"}`}
      description="Open findings block termination until they are remediated or accepted."
      footer={<>
        <Button onClick={() => setAddingFinding(false)}>Cancel</Button>
        <Button variant="primary" disabled={!findingDraft.title.trim()} loading={addFinding.isPending} onClick={() => addFinding.mutate()}>
          Add finding
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label="Finding" hint="A one line statement of the gap. Required.">
          <input value={findingDraft.title} onChange={event => setFindingDraft({ ...findingDraft, title: event.target.value })} placeholder="e.g. No independent assurance report available"/>
        </Field>
        <Field span label="Detail" hint="What was found and where.">
          <textarea value={findingDraft.detail} rows={3} onChange={event => setFindingDraft({ ...findingDraft, detail: event.target.value })}/>
        </Field>
        <Field label="Severity">
          <select value={findingDraft.severity} onChange={event => setFindingDraft({ ...findingDraft, severity: event.target.value })}>
            {Object.entries(SEVERITY_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </Field>
      </div>
    </Modal>

    <Modal
      open={Boolean(accepting)}
      onClose={() => setAccepting(null)}
      title={`Accept "${accepting?.title ?? "finding"}"?`}
      description="Accepting means the finding stays open in reality. The reason is recorded against your name."
      footer={<>
        <Button onClick={() => setAccepting(null)}>Cancel</Button>
        <Button variant="danger" disabled={!acceptReason.trim()} loading={decide.isPending}
          onClick={() => accepting && decide.mutate({ id: accepting.id, outcome: "accepted", reason: acceptReason })}>
          Accept the risk
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label="Why is this acceptable?" hint="Recorded against your name with the decision. Required.">
          <textarea value={acceptReason} rows={4} onChange={event => setAcceptReason(event.target.value)}
            placeholder="e.g. Compensating contractual terms in place, reviewed again in 90 days."/>
        </Field>
      </div>
    </Modal>

    <Modal
      open={attaching && Boolean(selected)}
      onClose={() => setAttaching(false)}
      title={`Attach a document to ${selected?.name ?? "this vendor"}`}
      description="Stored with its checksum. A SOC 2 report or ISO 27001 certificate sets the vendor's assurance status."
      footer={<>
        <Button onClick={() => setAttaching(false)}>Cancel</Button>
        <Button variant="primary" disabled={!attachReady} loading={reading || attachFile.isPending}
          onClick={() => void submitAttach()}>
          Attach document
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field label="Kind" hint="What the document is.">
          <select value={attachDraft.kind}
            onChange={event => setAttachDraft({ ...attachDraft, kind: event.target.value as VendorFileKind })}>
            {VENDOR_FILE_KINDS.map(kind => <option key={kind} value={kind}>{VENDOR_FILE_KIND_LABELS[kind]}</option>)}
          </select>
        </Field>
        <Field label={needsDate ? "Valid until (required)" : "Valid until"}
          hint={needsDate ? "The last day the report or certificate covers." : "Optional. Leave blank if it does not expire."}>
          <input type="date" value={attachDraft.valid_until} min={DATE_BOUNDS.min} max={DATE_BOUNDS.max}
            required={needsDate} onChange={event => setAttachDraft({ ...attachDraft, valid_until: event.target.value })}/>
        </Field>
        <Field span label="Title" hint="Optional. Defaults to the file name.">
          <input value={attachDraft.title} maxLength={200} placeholder="e.g. SOC 2 Type II, 2026"
            onChange={event => setAttachDraft({ ...attachDraft, title: event.target.value })}/>
        </Field>
        <Field span label="File" hint={`${ACCEPTED_FILES_COPY}, up to 10 MB.`}>
          <input type="file" accept={ACCEPTED_FILES} onChange={onPickFile}/>
        </Field>
        {attachError && <p className="tr-field-error" role="alert">{attachError}</p>}
        <p className="tr-form-note">
          <CalendarClock size={15} aria-hidden="true"/>
          <span>The vendor's owners are reminded {VENDOR_FILE_WARNING_DAYS} days before a dated document lapses.</span>
        </p>
      </div>
    </Modal>

    <Modal
      open={Boolean(editing)}
      onClose={() => setEditing(null)}
      title="Change the valid until date"
      description={editing ? `${editing.title}, ${VENDOR_FILE_KIND_LABELS[editing.kind]}.` : ""}
      footer={<>
        <Button onClick={() => setEditing(null)}>Cancel</Button>
        <Button variant="primary" disabled={!editReady} loading={editValidity.isPending}
          onClick={() => editing && selected && editValidity.mutate({ vendorId: selected.id, file: editing, validUntil: editDate || null })}>
          Save date
        </Button>
      </>}
    >
      <div className="form-grid tr-form">
        <Field span label={editNeedsDate ? "Valid until (required)" : "Valid until"}
          hint={editNeedsDate ? "A SOC 2 or ISO 27001 report always carries its date." : "Leave blank if it does not expire."}>
          <input type="date" value={editDate} min={DATE_BOUNDS.min} max={DATE_BOUNDS.max} required={editNeedsDate}
            onChange={event => setEditDate(event.target.value)}/>
        </Field>
        <p className="tr-form-note">
          <ShieldCheck size={15} aria-hidden="true"/>
          <span>Only the date can change. The audit trail records the old and the new date against your name.</span>
        </p>
      </div>
    </Modal>

    <Modal
      open={Boolean(removing)}
      onClose={() => setRemoving(null)}
      title={`Remove ${removing?.title ?? "document"}?`}
      description="The document comes off this vendor. The audit trail still records that it was attached."
      footer={<>
        <Button onClick={() => setRemoving(null)}>Cancel</Button>
        <Button variant="danger" loading={removeFile.isPending}
          onClick={() => removing && selected && removeFile.mutate({ vendorId: selected.id, file: removing })}>
          Remove document
        </Button>
      </>}
    >
      <Card className="delete-note">
        <TriangleAlert size={17}/>
        <span>
          <strong>A replaced report can stay</strong>
          <small>Once a newer document of the same kind is on file, the older one is marked superseded and no longer raises a reminder.</small>
        </span>
      </Card>
    </Modal>
  </Page>;
}
