import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  CircleAlert, CircleCheck, FileText, Layers, Link2, ListChecks, Pencil, Plus,
  ShieldCheck, Sparkles, Trash2, TriangleAlert, Unlink,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, fetchSession, READINESS_LABELS,
} from "../lib/appApi";
import {
  COMMON_CONTROL_DOMAINS, COMMON_CONTROL_READINESS_LABELS, COMMON_CONTROL_READINESS_TONES,
  commonControlsQueryKeys, createCommonControl, deleteCommonControl, fetchCommonControl,
  fetchCommonControls, linkCommonControl, seedCommonControls, unlinkCommonControl,
  updateCommonControl,
} from "../lib/commonControlsApi";
import type {
  CommonControl, CommonControlReadiness, MappedFrameworkControl,
} from "../lib/commonControlsApi";
import { frameworkKey, useAllControls } from "../lib/frameworks";
import { actorCan } from "../lib/permissions";
import { ControlOptions } from "../components/ControlOptions";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Modal, Page,
  PageHeader, Pagination, Ring, SearchField, SegmentedControl, SkeletonText, Tooltip,
  usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

type ReadinessFilter = "all" | CommonControlReadiness;

const MAPPED_READINESS_TONE: Record<
  MappedFrameworkControl["readiness"],
  "green" | "amber" | "blue" | "red" | "neutral"
> = {
  ready: "green",
  unproven: "amber",
  partial: "blue",
  gap: "red",
  excluded: "neutral",
};

interface FormDraft {
  code: string;
  title: string;
  domain: string;
  description: string;
  owner_user_id: string;
  control_ids: string[];
}

const EMPTY_DRAFT: FormDraft = {
  code: "",
  title: "",
  domain: "Identity & Access",
  description: "",
  owner_user_id: "",
  control_ids: [],
};

export function CommonControlsPage() {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [domainFilter, setDomainFilter] = useState("");
  const [readinessFilter, setReadinessFilter] = useState<ReadinessFilter>("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [editingMeta, setEditingMeta] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [draft, setDraft] = useState<FormDraft>(EMPTY_DRAFT);
  const [editDraft, setEditDraft] = useState({ code: "", title: "", domain: "", description: "" });
  const [formError, setFormError] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const canRead = actorCan(session.data, "controls:read");
  const canWrite = actorCan(session.data, "controls:write");

  const list = useQuery({
    queryKey: commonControlsQueryKeys.list(),
    queryFn: () => fetchCommonControls(),
    enabled: canRead,
  });

  const allControls = useAllControls();

  const rows = list.data?.common_controls ?? [];
  const summary = list.data?.summary;
  const users = session.data?.users ?? [];

  const listMatch = selectedId ? rows.find(item => item.id === selectedId) ?? null : null;
  const detailQuery = useQuery({
    queryKey: commonControlsQueryKeys.detail(selectedId ?? ""),
    queryFn: () => fetchCommonControl(selectedId as string),
    enabled: canRead && selectedId !== null,
  });
  const selected: CommonControl | null = detailQuery.data?.common_control ?? listMatch;

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: commonControlsQueryKeys.all });
  };

  const onError = (error: unknown) => {
    const message = error instanceof AppApiError ? error.message : "The action could not be completed.";
    toast.push({ title: "Action refused", body: message, tone: "error" });
  };

  const seedMutation = useMutation({
    mutationFn: () => seedCommonControls(),
    onSuccess: result => {
      refreshAll();
      toast.push({
        title: "Default mappings seeded",
        body: `${result.created} created, ${result.existing} existing, ${result.links_created} framework link(s) added.`,
        tone: "success",
      });
    },
    onError,
  });

  const createMutation = useMutation({
    mutationFn: () => createCommonControl({
      code: draft.code.trim(),
      title: draft.title.trim(),
      domain: draft.domain.trim(),
      description: draft.description.trim(),
      owner_user_id: draft.owner_user_id || null,
      ...(draft.control_ids.length > 0 ? { control_ids: draft.control_ids } : {}),
    }),
    onSuccess: result => {
      refreshAll();
      setCreateOpen(false);
      setDraft(EMPTY_DRAFT);
      setFormError("");
      setSelectedId(result.common_control.id);
      toast.push({
        title: "Common control created",
        body: `${result.common_control.code} added with ${result.common_control.mapped_count} mapped requirement(s).`,
        tone: "success",
      });
    },
    onError: error => {
      setFormError(error instanceof AppApiError ? error.message : "Could not create common control.");
    },
  });

  const updateMutation = useMutation({
    mutationFn: (input: {
      id: string;
      patch: { code?: string; title?: string; domain?: string; description?: string; owner_user_id?: string | null };
      label: string;
    }) => updateCommonControl(input.id, input.patch),
    onSuccess: (result, input) => {
      refreshAll();
      setEditingMeta(false);
      setFormError("");
      toast.push({ title: input.label, body: `${result.common_control.code} updated.`, tone: "success" });
    },
    onError: error => {
      const message = error instanceof AppApiError ? error.message : "Could not update common control.";
      setFormError(message);
      toast.push({ title: "Update failed", body: message, tone: "error" });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteCommonControl(id),
    onSuccess: result => {
      refreshAll();
      setSelectedId(null);
      setConfirmDelete(false);
      toast.push({ title: "Common control deleted", body: `${result.code} was removed.`, tone: "info" });
    },
    onError,
  });

  const linkMutation = useMutation({
    mutationFn: (input: { id: string; controlId: string }) => linkCommonControl(input.id, input.controlId),
    onSuccess: result => {
      refreshAll();
      toast.push({
        title: "Requirement linked",
        body: `${result.common_control.code} now maps ${result.common_control.mapped_count} requirement(s).`,
        tone: "success",
      });
    },
    onError,
  });

  const unlinkMutation = useMutation({
    mutationFn: (input: { id: string; controlId: string }) => unlinkCommonControl(input.id, input.controlId),
    onSuccess: result => {
      refreshAll();
      toast.push({
        title: "Requirement unlinked",
        body: `${result.common_control.code} now maps ${result.common_control.mapped_count} requirement(s).`,
        tone: "info",
      });
    },
    onError,
  });

  const domainOptions = useMemo(() => {
    const merged = new Set<string>(COMMON_CONTROL_DOMAINS);
    for (const item of rows) merged.add(item.domain);
    return Array.from(merged).sort((a, b) => a.localeCompare(b));
  }, [rows]);

  const countsByReadiness = useMemo(() => {
    const byDomain = domainFilter ? rows.filter(item => item.domain === domainFilter) : rows;
    const tally = { all: byDomain.length, ready: 0, partial: 0, gap: 0, unmapped: 0, excluded: 0 };
    for (const item of byDomain) tally[item.readiness] += 1;
    return tally;
  }, [domainFilter, rows]);

  const readinessOptions = useMemo(() => {
    const base: Array<{ id: ReadinessFilter; label: string; count: number }> = [
      { id: "all", label: "All", count: countsByReadiness.all },
      { id: "ready", label: "Ready", count: countsByReadiness.ready },
      { id: "partial", label: "Partial", count: countsByReadiness.partial },
      { id: "gap", label: "Gap", count: countsByReadiness.gap },
      { id: "unmapped", label: "Unmapped", count: countsByReadiness.unmapped },
    ];
    if (countsByReadiness.excluded > 0) {
      base.push({ id: "excluded", label: "Excluded", count: countsByReadiness.excluded });
    }
    return base;
  }, [countsByReadiness]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter(item => {
      if (domainFilter && item.domain !== domainFilter) return false;
      if (readinessFilter !== "all" && item.readiness !== readinessFilter) return false;
      if (!q) return true;
      const haystack = [
        item.code,
        item.title,
        item.domain,
        item.description,
        item.owner_name ?? "",
        ...item.frameworks_covered,
        ...item.check_modules,
        ...item.mapped_controls.map(ctrl => `${ctrl.code} ${ctrl.title}`),
      ].join(" ").toLowerCase();
      return haystack.includes(q);
    });
  }, [domainFilter, query, readinessFilter, rows]);

  const paged = usePaged(visible, 12, `${domainFilter}|${readinessFilter}|${query}`);

  const controlById = useMemo(() => {
    const map = new Map<string, { code: string; title: string; frameworkLabel: string }>();
    for (const group of allControls.groups) {
      for (const ctrl of group.controls) {
        map.set(ctrl.id, { code: ctrl.code, title: ctrl.title, frameworkLabel: group.label });
      }
    }
    return map;
  }, [allControls.groups]);

  const openDetail = (item: CommonControl) => {
    setSelectedId(item.id);
    setEditingMeta(false);
    setConfirmDelete(false);
    setFormError("");
  };

  const closeDetail = () => {
    setSelectedId(null);
    setEditingMeta(false);
    setConfirmDelete(false);
    setFormError("");
  };

  const startEditing = (item: CommonControl) => {
    setEditDraft({
      code: item.code,
      title: item.title,
      domain: item.domain,
      description: item.description,
    });
    setFormError("");
    setEditingMeta(true);
  };

  const columns: Array<DataColumn<CommonControl>> = [
    {
      id: "code",
      header: "Code",
      nowrap: true,
      width: "120px",
      sortValue: row => row.code,
      cell: row => (
        <span className="evidence-chips">
          <strong className="control-code">{row.code}</strong>
          {row.origin === "sample" && <Badge tone="amber">Sample</Badge>}
        </span>
      ),
    },
    {
      id: "title",
      header: "Title",
      width: "28%",
      sortValue: row => row.title,
      cell: row => (
        <>
          <strong>{row.title}</strong>
          <small>{row.owner_name ? `Owner: ${row.owner_name}` : row.description || "Unassigned"}</small>
        </>
      ),
    },
    {
      id: "domain",
      header: "Domain",
      nowrap: true,
      sortValue: row => row.domain,
      cell: row => <Badge tone="neutral">{row.domain}</Badge>,
      hideBelow: "sm",
    },
    {
      id: "frameworks",
      header: "Frameworks covered",
      sortValue: row => row.frameworks_covered.join(", "),
      cell: row => row.frameworks_covered.length === 0
        ? <span className="quiet-inline">None</span>
        : (
          <span className="evidence-chips">
            {row.frameworks_covered.map(fw => <Badge key={fw} tone="purple">{fw}</Badge>)}
          </span>
        ),
    },
    {
      id: "mapped",
      header: "Mapped requirements",
      nowrap: true,
      sortValue: row => row.mapped_count === 0 ? -1 : row.ready_count / Math.max(row.applicable_count, 1),
      cell: row => row.mapped_count === 0
        ? <span className="quiet-inline">0 / 0</span>
        : (
          <Tooltip
            label={`${row.ready_count} ready of ${row.applicable_count} applicable (${row.mapped_count} mapped)`}
          >
            <strong>{row.ready_count} / {row.mapped_count}</strong>
          </Tooltip>
        ),
    },
    {
      id: "checks",
      header: "Automated checks",
      sortValue: row => row.check_modules.length,
      hideBelow: "md",
      cell: row => row.check_modules.length === 0
        ? <span className="quiet-inline">Manual</span>
        : (
          <span className="evidence-chips">
            {row.check_modules.slice(0, 2).map(mod => <Badge key={mod} tone="blue">{mod}</Badge>)}
            {row.check_modules.length > 2 && (
              <Tooltip label={row.check_modules.join(", ")}>
                <Badge tone="neutral">+{row.check_modules.length - 2}</Badge>
              </Tooltip>
            )}
          </span>
        ),
    },
    {
      id: "readiness",
      header: "Readiness",
      nowrap: true,
      sortValue: row => row.readiness,
      cell: row => (
        <Badge tone={COMMON_CONTROL_READINESS_TONES[row.readiness]}>
          {COMMON_CONTROL_READINESS_LABELS[row.readiness]}
        </Badge>
      ),
    },
  ];

  const writeGateLabel = "Requires controls:write permission";
  const selectedPercent = selected && selected.applicable_count > 0
    ? Math.round((selected.ready_count / selected.applicable_count) * 100)
    : 0;
  const linkedIds = selected ? selected.mapped_controls.map(ctrl => ctrl.id) : [];

  return (
    <Page className="controls-page compliance-surface">
      <PageHeader
        eyebrow="Compliance"
        title="Common controls"
        description="Test once, satisfy many: map canonical security controls across your compliance frameworks so shared evidence and automated checks count everywhere."
        actions={
          <>
            <Tooltip label={canWrite ? "Populate 10 canonical controls and map matching framework requirements" : writeGateLabel}>
              <Button
                disabled={!canWrite || seedMutation.isPending}
                loading={seedMutation.isPending}
                onClick={() => seedMutation.mutate()}
              >
                <Sparkles size={15}/> Seed default mappings
              </Button>
            </Tooltip>
            <Tooltip label={canWrite ? "Create a custom common control" : writeGateLabel}>
              <Button
                variant="primary"
                disabled={!canWrite}
                onClick={() => {
                  setDraft(EMPTY_DRAFT);
                  setFormError("");
                  setCreateOpen(true);
                }}
              >
                <Plus size={15}/> New common control
              </Button>
            </Tooltip>
          </>
        }
      />

      {session.isSuccess && !canRead && (
        <EmptyState
          icon={<Layers size={24}/>}
          title="You cannot view common controls"
          copy="Your role does not include controls:read. Ask an administrator for access."
        />
      )}

      {canRead && list.isError && (
        <Card className="policy-error compliance-error" role="alert">
          <CircleAlert size={18}/>
          <span>
            <strong>Could not load common controls</strong>
            <small>{list.error instanceof AppApiError ? list.error.message : "The API did not respond."}</small>
          </span>
          <Button size="sm" onClick={() => list.refetch()}>Retry</Button>
        </Card>
      )}

      {canRead && (
        <>
          <div className="kpi-grid compliance-kpis">
            <KpiTile
              feature
              label="Common controls"
              value={summary?.total ?? 0}
              icon={<Layers size={15}/>}
              hint={summary
                ? `${summary.cross_framework_count} cross-framework, ${summary.unique_controls_mapped} requirements mapped`
                : "Canonical control catalog"}
            />
            <KpiTile
              label="Ready across frameworks"
              value={summary?.ready ?? 0}
              icon={<CircleCheck size={15}/>}
              hint={summary ? `${summary.readiness_percent}% of applicable common controls` : ""}
              tone="green"
            />
            <KpiTile
              label="Partial coverage"
              value={summary?.partial ?? 0}
              icon={<CircleAlert size={15}/>}
              hint={summary ? `${summary.unmapped} unmapped` : ""}
              tone={summary && summary.partial > 0 ? "amber" : "neutral"}
            />
            <KpiTile
              label="Gaps"
              value={summary?.gap ?? 0}
              icon={<TriangleAlert size={15}/>}
              hint={summary ? `${summary.automated_count} with automated checks` : ""}
              tone={summary && summary.gap > 0 ? "red" : "green"}
            />
          </div>

          <Card className="table-card">
            <div className="table-toolbar">
              <SearchField
                value={query}
                onChange={setQuery}
                placeholder="Search code, title, framework, or check"
              />
              <select
                aria-label="Filter by domain"
                className={domainFilter ? "filter-button is-active" : "filter-button"}
                value={domainFilter}
                onChange={event => setDomainFilter(event.target.value)}
              >
                <option value="">All domains</option>
                {domainOptions.map(domain => (
                  <option key={domain} value={domain}>{domain}</option>
                ))}
              </select>
              <SegmentedControl
                label="Filter by readiness"
                value={readinessFilter}
                onChange={setReadinessFilter}
                options={readinessOptions}
              />
              <span className="toolbar-spacer"/>
              {!list.isPending && (
                <span className="toolbar-count">{visible.length} of {rows.length} common controls</span>
              )}
            </div>

            {list.isPending ? (
              <div className="policy-loading"><SkeletonText lines={7}/></div>
            ) : (
              <DataTable
                caption="Cross-framework common controls"
                columns={columns}
                rows={paged.pageItems}
                rowKey={row => row.id}
                onRowClick={openDetail}
                defaultSort={{ columnId: "code", direction: "asc" }}
                empty={rows.length === 0 ? (
                  <EmptyState
                    icon={<Layers size={26}/>}
                    title="No common controls mapped yet"
                    copy="Seed the default canonical controls to link matching framework requirements automatically, or create your own."
                    action={canWrite ? (
                      <Button
                        variant="primary"
                        loading={seedMutation.isPending}
                        onClick={() => seedMutation.mutate()}
                      >
                        <Sparkles size={15}/> Seed default mappings
                      </Button>
                    ) : undefined}
                  />
                ) : (
                  <EmptyState
                    icon={<Layers size={26}/>}
                    title="No common controls match"
                    copy="Adjust or clear your domain, readiness, or search filters to view all mapped controls."
                    action={
                      <Button
                        size="sm"
                        onClick={() => {
                          setDomainFilter("");
                          setReadinessFilter("all");
                          setQuery("");
                        }}
                      >
                        Clear filters
                      </Button>
                    }
                  />
                )}
                footer={
                  <Pagination
                    page={paged.page}
                    totalPages={paged.totalPages}
                    from={paged.from}
                    to={paged.to}
                    total={paged.total}
                    unit="common controls"
                    onPageChange={paged.setPage}
                  />
                }
              />
            )}
          </Card>
        </>
      )}

      <Drawer
        open={selected !== null}
        onClose={closeDetail}
        title={selected ? `${selected.code}: ${selected.title}`.slice(0, 96) : "Common control"}
        width={700}
      >
        {selected && (
          <div className="control-detail compliance-drawer">
            <div className="drawer-meta">
              <Badge tone={COMMON_CONTROL_READINESS_TONES[selected.readiness]}>
                {COMMON_CONTROL_READINESS_LABELS[selected.readiness]}
              </Badge>
              <Badge tone="neutral">{selected.domain}</Badge>
              {selected.origin === "sample" && <Badge tone="amber">Sample data</Badge>}
              {selected.origin === "catalog" && <Badge tone="blue">Canonical catalog</Badge>}
              {selected.origin === "user" && <Badge tone="neutral">Custom</Badge>}
            </div>

            {editingMeta ? (
              <form
                className="compliance-form compliance-form--two"
                onSubmit={event => {
                  event.preventDefault();
                  updateMutation.mutate({
                    id: selected.id,
                    patch: {
                      code: editDraft.code.trim(),
                      title: editDraft.title.trim(),
                      domain: editDraft.domain.trim(),
                      description: editDraft.description.trim(),
                    },
                    label: "Common control updated",
                  });
                }}
              >
                <label>
                  Code
                  <input
                    required
                    maxLength={64}
                    value={editDraft.code}
                    onChange={event => setEditDraft(prev => ({ ...prev, code: event.target.value }))}
                  />
                </label>
                <label>
                  Domain
                  <input
                    required
                    maxLength={120}
                    list="common-control-domain-list"
                    value={editDraft.domain}
                    onChange={event => setEditDraft(prev => ({ ...prev, domain: event.target.value }))}
                  />
                </label>
                <label className="compliance-form__wide">
                  Title
                  <input
                    required
                    maxLength={240}
                    value={editDraft.title}
                    onChange={event => setEditDraft(prev => ({ ...prev, title: event.target.value }))}
                  />
                </label>
                <label className="compliance-form__wide">
                  Description
                  <textarea
                    rows={3}
                    maxLength={4000}
                    value={editDraft.description}
                    onChange={event => setEditDraft(prev => ({ ...prev, description: event.target.value }))}
                  />
                </label>
                {formError && (
                  <p className="compliance-reason compliance-form__wide" role="alert">
                    <CircleAlert size={14}/> {formError}
                  </p>
                )}
                <div className="compliance-inline-actions compliance-form__wide">
                  <Button type="button" size="sm" onClick={() => setEditingMeta(false)}>Cancel</Button>
                  <Button
                    type="submit"
                    size="sm"
                    variant="primary"
                    disabled={!editDraft.code.trim() || !editDraft.title.trim() || !editDraft.domain.trim()}
                    loading={updateMutation.isPending}
                  >
                    Save changes
                  </Button>
                </div>
              </form>
            ) : (
              <p className="control-summary">
                {selected.description || "No description recorded yet."}
              </p>
            )}

            <div className="compliance-drawer__summary">
              <Ring
                value={selectedPercent}
                label="ready"
                tone={selected.readiness === "ready" ? "green" : "purple"}
                size={96}
              />
              <div>
                <div className="drawer-meta">
                  {selected.frameworks_covered.length === 0
                    ? <span className="quiet-inline">No frameworks linked yet</span>
                    : selected.frameworks_covered.map(fw => (
                      <Badge key={fw} tone="purple">{fw}</Badge>
                    ))}
                </div>
                <p>
                  {selected.ready_count} of {selected.applicable_count} applicable requirements ready
                  {selected.mapped_count !== selected.applicable_count
                    ? ` (${selected.mapped_count} total mapped)`
                    : ""}
                </p>
                <p>
                  {selected.proving_evidence_count} proving document(s), {selected.proving_policy_count} proving polic{selected.proving_policy_count === 1 ? "y" : "ies"}
                </p>
              </div>
            </div>

            <section className="compliance-drawer__section">
              <header>
                <h3>Ownership</h3>
                <p>The accountable owner coordinates shared evidence across every mapped framework.</p>
              </header>
              {canWrite ? (
                <label className="control-field">
                  Owner
                  <select
                    value={selected.owner_user_id ?? ""}
                    disabled={updateMutation.isPending}
                    onChange={event => updateMutation.mutate({
                      id: selected.id,
                      patch: { owner_user_id: event.target.value || null },
                      label: "Owner updated",
                    })}
                  >
                    <option value="">Unassigned</option>
                    {users.map(user => (
                      <option key={user.id} value={user.id}>{user.name} ({user.role})</option>
                    ))}
                  </select>
                </label>
              ) : (
                <div className="policy-owner">
                  {selected.owner_name
                    ? <><Avatar name={selected.owner_name}/> {selected.owner_name}</>
                    : <Badge tone="neutral">Unassigned</Badge>}
                </div>
              )}
            </section>

            <section className="compliance-drawer__section">
              <header>
                <h3>Automated check modules</h3>
                <span className="compliance-count">{selected.check_modules.length}</span>
                <p>Registered checks mapped through the linked framework requirements.</p>
              </header>
              {selected.check_modules.length === 0 ? (
                <p className="quiet-empty">No automated check modules are mapped yet. Evidence comes from documents and policies.</p>
              ) : (
                <div className="compliance-rows">
                  {selected.check_modules.map(mod => (
                    <div className="simple-row" key={mod}>
                      <ListChecks size={15}/>
                      <span><code>{mod}</code></span>
                      <Badge tone="blue">Automated</Badge>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="compliance-drawer__section">
              <header>
                <h3>Linked framework requirements</h3>
                <span className="compliance-count">{selected.mapped_controls.length}</span>
                <p>Readiness is derived live from each linked requirement, its proving documents, policies, and checks.</p>
              </header>

              {selected.mapped_controls.length === 0 ? (
                <EmptyState
                  icon={<Link2 size={22}/>}
                  title="No framework requirements linked"
                  copy="Link framework requirements below so shared evidence satisfies each mapped standard."
                />
              ) : (
                <div className="compliance-rows">
                  {selected.mapped_controls.map(ctrl => (
                    <div className="simple-row" key={ctrl.id}>
                      <Badge tone="purple">{ctrl.framework_name}</Badge>
                      <span>
                        <Link
                          to={`/controls?framework=${encodeURIComponent(frameworkKey(ctrl.framework_id))}&control=${encodeURIComponent(ctrl.code)}`}
                          className="inline-link"
                        >
                          <strong className="control-code">{ctrl.code}</strong>
                        </Link>{" "}
                        {ctrl.title}
                        <br/>
                        <small className="evidence-chips">
                          <Badge tone={MAPPED_READINESS_TONE[ctrl.readiness]}>
                            {READINESS_LABELS[ctrl.readiness]}
                          </Badge>
                          {!ctrl.in_scope && <Badge tone="neutral">Out of scope</Badge>}
                          <Badge tone="blue"><FileText size={11}/> {ctrl.proving_evidence_count}</Badge>
                          <Badge tone="purple"><ShieldCheck size={11}/> {ctrl.proving_policy_count}</Badge>
                        </small>
                      </span>
                      {canWrite && (
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={unlinkMutation.isPending && unlinkMutation.variables?.controlId !== ctrl.id}
                          loading={unlinkMutation.isPending && unlinkMutation.variables?.controlId === ctrl.id}
                          onClick={() => unlinkMutation.mutate({ id: selected.id, controlId: ctrl.id })}
                        >
                          <Unlink size={14}/> Unlink
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {canWrite ? (
                <label className="control-field compliance-link-field">
                  <span className="control-field__label"><Link2 size={14}/> Link framework control</span>
                  <select
                    className="control-link-select"
                    defaultValue=""
                    disabled={linkMutation.isPending || allControls.controls.isPending}
                    onChange={event => {
                      const controlId = event.target.value;
                      if (!controlId) return;
                      linkMutation.mutate({ id: selected.id, controlId });
                      event.target.value = "";
                    }}
                  >
                    <option value="">Choose a framework requirement</option>
                    <ControlOptions groups={allControls.groups} exclude={linkedIds}/>
                  </select>
                </label>
              ) : (
                <small className="quiet-inline">{writeGateLabel} to link or unlink requirements.</small>
              )}
            </section>

            {(selected.proving_documents.length > 0 || selected.proving_policies.length > 0) && (
              <section className="compliance-drawer__section">
                <header>
                  <h3>Shared proving artifacts</h3>
                  <span className="compliance-count">
                    {selected.proving_documents.length + selected.proving_policies.length}
                  </span>
                  <p>Deduplicated current evidence and published policies proving the linked requirements.</p>
                </header>
                <div className="compliance-rows">
                  {selected.proving_documents.map(doc => (
                    <div className="simple-row" key={doc.id}>
                      <FileText size={15}/>
                      <span>{doc.title}</span>
                      <Badge tone="green">{doc.status}</Badge>
                    </div>
                  ))}
                  {selected.proving_policies.map(pol => (
                    <div className="simple-row" key={pol.id}>
                      <ShieldCheck size={15}/>
                      <span>{pol.title}</span>
                      <Badge tone="purple">{pol.status}</Badge>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {canWrite && (
              <div className="sticky-drawer-actions">
                {!editingMeta && (
                  <Button size="sm" onClick={() => startEditing(selected)}>
                    <Pencil size={14}/> Edit details
                  </Button>
                )}
                <span className="toolbar-spacer"/>
                {confirmDelete ? (
                  <>
                    <Button size="sm" onClick={() => setConfirmDelete(false)}>Cancel</Button>
                    <Button
                      size="sm"
                      variant="danger"
                      loading={deleteMutation.isPending}
                      onClick={() => deleteMutation.mutate(selected.id)}
                    >
                      Confirm delete
                    </Button>
                  </>
                ) : (
                  <Button size="sm" variant="ghost" onClick={() => setConfirmDelete(true)}>
                    <Trash2 size={14}/> Delete
                  </Button>
                )}
              </div>
            )}
          </div>
        )}
      </Drawer>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="New common control"
        description="Define a canonical security control and optionally link equivalent framework requirements."
        footer={
          <>
            <Button type="button" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button
              type="submit"
              form="new-common-control-form"
              variant="primary"
              loading={createMutation.isPending}
              disabled={!draft.code.trim() || !draft.title.trim() || !draft.domain.trim()}
            >
              Create common control
            </Button>
          </>
        }
      >
        <form
          id="new-common-control-form"
          className="compliance-form compliance-form--two"
          onSubmit={event => {
            event.preventDefault();
            if (!draft.code.trim() || !draft.title.trim() || !draft.domain.trim()) return;
            createMutation.mutate();
          }}
        >
          <label>
            Code
            <input
              required
              maxLength={64}
              placeholder="CC-IAM-06"
              value={draft.code}
              onChange={event => setDraft(prev => ({ ...prev, code: event.target.value }))}
            />
          </label>
          <label>
            Domain
            <input
              required
              maxLength={120}
              list="common-control-domain-list"
              placeholder="Identity & Access"
              value={draft.domain}
              onChange={event => setDraft(prev => ({ ...prev, domain: event.target.value }))}
            />
          </label>
          <label className="compliance-form__wide">
            Title
            <input
              required
              maxLength={240}
              placeholder="Privileged Session Recording & Approval"
              value={draft.title}
              onChange={event => setDraft(prev => ({ ...prev, title: event.target.value }))}
            />
          </label>
          <label className="compliance-form__wide">
            Description
            <textarea
              rows={3}
              maxLength={4000}
              placeholder="Describe the canonical security requirement this control enforces across frameworks."
              value={draft.description}
              onChange={event => setDraft(prev => ({ ...prev, description: event.target.value }))}
            />
          </label>
          <label className="compliance-form__wide">
            Owner (optional)
            <select
              value={draft.owner_user_id}
              onChange={event => setDraft(prev => ({ ...prev, owner_user_id: event.target.value }))}
            >
              <option value="">Unassigned</option>
              {users.map(user => (
                <option key={user.id} value={user.id}>{user.name} ({user.role})</option>
              ))}
            </select>
          </label>
          <label className="compliance-form__wide">
            Initial framework requirements (optional)
            <select
              defaultValue=""
              disabled={allControls.controls.isPending}
              onChange={event => {
                const value = event.target.value;
                if (!value) return;
                setDraft(prev => ({
                  ...prev,
                  control_ids: prev.control_ids.includes(value)
                    ? prev.control_ids
                    : [...prev.control_ids, value],
                }));
                event.target.value = "";
              }}
            >
              <option value="">Add a framework requirement</option>
              <ControlOptions groups={allControls.groups} exclude={draft.control_ids}/>
            </select>
          </label>
          {draft.control_ids.length > 0 && (
            <div className="compliance-form__wide evidence-chips">
              {draft.control_ids.map(cid => {
                const meta = controlById.get(cid);
                return (
                  <Button
                    key={cid}
                    type="button"
                    size="sm"
                    variant="default"
                    onClick={() => setDraft(prev => ({
                      ...prev,
                      control_ids: prev.control_ids.filter(id => id !== cid),
                    }))}
                  >
                    {meta ? `${meta.frameworkLabel}: ${meta.code}` : cid} <Unlink size={12}/>
                  </Button>
                );
              })}
            </div>
          )}
          {formError && (
            <p className="compliance-reason compliance-form__wide" role="alert">
              <CircleAlert size={14}/> {formError}
            </p>
          )}
        </form>
      </Modal>

      <datalist id="common-control-domain-list">
        {domainOptions.map(domain => <option key={domain} value={domain}/>)}
      </datalist>
    </Page>
  );
}
