import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  ArrowRight, BadgeCheck, CircleAlert, CircleCheck, Layers, Library, ShieldCheck, TriangleAlert, UserRoundCheck,
} from "lucide-react";
import {
  AppApiError, complianceQueryKeysV2, fetchControls, fetchFrameworks, fetchSession, updateFramework,
} from "../lib/appApi";
import type { Framework } from "../lib/appApi";
import { frameworkKey, isSoc2 } from "../lib/frameworks";
import { usePermissions } from "../lib/permissions";
import {
  Badge, Button, Card, Drawer, EmptyState, KpiTile, Page, PageHeader, Progress, Ring, SkeletonText,
  Status, Tooltip, trackSpotlight, useToast,
} from "../components/ui";

const STATUS_LABELS = {
  not_started: "Not started", in_scope: "In scope", ready: "Audit ready",
  audit: "Under audit", certified: "Certified", retired: "Retired",
} as const;

/**
 * The label for a framework's program status. SOC 2 is an attestation, never a
 * certification, so the status the other frameworks call "Certified" reads
 * "Report issued" there.
 */
function statusLabel(framework: Pick<Framework, "id">, status: Framework["status"]) {
  return status === "certified" && isSoc2(framework) ? "Report issued" : STATUS_LABELS[status];
}

export function FrameworksPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [scopeDraft, setScopeDraft] = useState("");

  const session = useQuery({ queryKey: ["app", "session"], queryFn: fetchSession });
  const frameworks = useQuery({ queryKey: complianceQueryKeysV2.frameworks, queryFn: fetchFrameworks });
  const selected = frameworks.data?.frameworks.find(item => item.id === selectedId) ?? null;
  const controls = useQuery({
    queryKey: [...complianceQueryKeysV2.controls, selectedId ?? "none"],
    queryFn: () => fetchControls(selectedId as string),
    enabled: Boolean(selectedId),
  });

  const save = useMutation({
    mutationFn: (input: { id: string; patch: Record<string, unknown>; label: string }) =>
      updateFramework(input.id, input.patch),
    onSuccess: (_result, input) => {
      void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.frameworks });
      toast.push({ title: input.label, tone: "success" });
    },
    onError: error => toast.push({
      title: "Action refused",
      body: error instanceof AppApiError ? error.message : "The update could not be saved",
      tone: "error",
    }),
  });

  const open = (framework: Framework) => {
    setSelectedId(framework.id);
    setScopeDraft(framework.scope_note);
  };


  const rows = frameworks.data?.frameworks ?? [];
  const mapped = rows.filter(item => item.control_total > 0);
  const totalReady = mapped.reduce((sum, item) => sum + item.control_ready, 0);
  const totalApplicable = mapped.reduce((sum, item) => sum + item.control_applicable, 0);
  const totalFailing = rows.reduce((sum, item) => sum + item.failing_controls, 0);
  const totalUnowned = rows.reduce((sum, item) => sum + item.unowned_controls, 0);
  const users = session.data?.users ?? [];
  const savingScope = save.isPending && save.variables?.label === "Scope note saved";

  return <Page className="frameworks-page compliance-surface">
    <PageHeader
      eyebrow="Compliance"
      title="Frameworks"
      description="Readiness is computed from control state on every read, so it cannot drift from what the controls actually say."
      actions={<Link to="/controls" className="button button--default button--md"><BadgeCheck size={16}/> Control library</Link>}
    />

    {frameworks.isError && <Card className="policy-error compliance-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load frameworks</strong><small>{frameworks.error instanceof AppApiError ? frameworks.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => frameworks.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid compliance-kpis">
      <KpiTile feature label="Controls ready" value={`${totalReady} / ${totalApplicable}`} icon={<CircleCheck size={15}/>} hint="Across mapped frameworks" tone="green"/>
      <KpiTile label="Frameworks" value={rows.length} icon={<Library size={15}/>} hint={`${mapped.length} with controls mapped`} tone="purple"/>
      <KpiTile label="Failing checks" value={totalFailing} icon={<TriangleAlert size={15}/>} hint="From the evidence database" tone={totalFailing ? "red" : "green"}/>
      <KpiTile label="Unassigned controls" value={totalUnowned} icon={<UserRoundCheck size={15}/>} hint="No accountable owner" tone={totalUnowned ? "amber" : "green"}/>
    </div>

    {frameworks.isPending
      ? <div className="framework-grid-v2" aria-busy="true">
        {[0, 1].map(index => <Card key={index} className="framework-card-v2 is-skeleton"><SkeletonText lines={6}/></Card>)}
      </div>
      : <div className="framework-grid-v2">
        {rows.map(framework => {
          const tone = framework.readiness_percent >= 80 ? "green" : "purple";
          return <Card key={framework.id} className={`framework-card-v2${framework.control_total === 0 ? " is-unmapped" : ""}`} onPointerMove={trackSpotlight}>
            <header>
              <div className="framework-card-v2__title">
                <Badge tone={framework.status === "certified" || framework.status === "ready" ? "green" : framework.status === "not_started" ? "neutral" : "purple"}>
                  {statusLabel(framework, framework.status)}
                </Badge>
                <h2>{framework.name} {framework.version}</h2>
                <p>{framework.description}</p>
              </div>
              <Ring value={framework.readiness_percent} label="ready" size={92} tone={tone}/>
            </header>

            {framework.control_total === 0
              ? <EmptyState icon={<Layers size={22}/>} title="No controls mapped" copy="This framework is available but its controls are not loaded in this workspace yet."/>
              : <>
                <dl className="framework-stats">
                  <div><dt>Ready</dt><dd>{framework.control_ready}</dd></div>
                  <div><dt>Applicable</dt><dd>{framework.control_applicable}</dd></div>
                  <div><dt>Excluded</dt><dd>{framework.control_excluded}</dd></div>
                  <div><dt>Failing</dt><dd className={framework.failing_controls ? "is-bad" : ""}>{framework.failing_controls}</dd></div>
                  <div><dt>Unowned</dt><dd className={framework.unowned_controls ? "is-warn" : ""}>{framework.unowned_controls}</dd></div>
                </dl>
                <div className="framework-meter">
                  <div className="framework-meter__line">
                    <span>Controls ready</span>
                    <strong>{framework.control_ready} of {framework.control_applicable}</strong>
                  </div>
                  <Progress value={framework.readiness_percent} tone={tone} label={`${framework.name} readiness`}/>
                </div>
                <footer>
                  <span><Layers size={14}/> {framework.requirements.length} requirement families</span>
                  <span className="framework-card-v2__actions">
                    <Button size="sm" onClick={() => open(framework)}>Open scope <ArrowRight size={14}/></Button>
                    {can("controls:read")
                      ? <Link to={`/controls?framework=${encodeURIComponent(frameworkKey(framework.id))}`}
                          className="button button--default button--sm" aria-label={`Open ${framework.name} controls`}>
                          Controls <ArrowRight size={14}/>
                        </Link>
                      : <Tooltip label="Your role cannot read controls."><Button size="sm" disabled>Controls</Button></Tooltip>}
                    {isSoc2(framework) && (can("soc2:read")
                      ? <Link to="/soc2" className="button button--default button--sm">SOC 2 program <ArrowRight size={14}/></Link>
                      : <Tooltip label="Your role cannot open the SOC 2 program."><Button size="sm" disabled>SOC 2 program</Button></Tooltip>)}
                  </span>
                </footer>
              </>}
          </Card>;
        })}
      </div>}

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected ? `${selected.name} ${selected.version}`.trim() : "Framework"} width={680}>
      {selected && <div className="framework-detail-v2 compliance-drawer">
        <section className="compliance-drawer__summary">
          <Ring value={selected.readiness_percent} label="ready" size={76} tone={selected.readiness_percent >= 80 ? "green" : "purple"}/>
          <div>
            <div className="drawer-meta">
              <Status state={selected.readiness_percent >= 80 ? "passing" : selected.readiness_percent > 0 ? "review" : "draft"}>
                {selected.readiness_percent}% ready
              </Status>
              <Badge tone="purple">{statusLabel(selected, selected.status)}</Badge>
            </div>
            <p>{selected.control_ready} of {selected.control_applicable} controls</p>
          </div>
        </section>

        <section className="compliance-drawer__section">
          <header><h3>Program</h3><p>Status and ownership apply as soon as you change them.</p></header>
          <div className="compliance-field-grid">
            <label className="control-field">Program status
              <select value={selected.status} disabled={save.isPending} onChange={event => save.mutate({
                id: selected.id, patch: { status: event.target.value }, label: "Framework status updated",
              })}>
                {(Object.keys(STATUS_LABELS) as Array<Framework["status"]>).map(value =>
                  <option key={value} value={value}>{statusLabel(selected, value)}</option>)}
              </select>
            </label>

            <label className="control-field">Program owner
              <select value={selected.owner_user_id ?? ""} disabled={save.isPending} onChange={event => save.mutate({
                id: selected.id, patch: { owner_user_id: event.target.value || null }, label: "Framework owner updated",
              })}>
                <option value="">Unassigned</option>
                {users.map(user => <option key={user.id} value={user.id}>{user.name} ({user.role})</option>)}
              </select>
            </label>
          </div>
        </section>

        <section className="compliance-drawer__section">
          <header><h3>Scope</h3><p>Auditors read this first. Say what is in and out, and why.</p></header>
          <label className="control-field">Scope note
            <textarea value={scopeDraft} rows={5} onChange={event => setScopeDraft(event.target.value)}
              placeholder="What is in and out of scope, and why"/>
          </label>
          <div className="compliance-inline-actions">
            <small>{scopeDraft === selected.scope_note ? "No unsaved changes" : "Unsaved changes"}</small>
            <Button size="sm" disabled={scopeDraft === selected.scope_note || (save.isPending && !savingScope)} loading={savingScope}
              onClick={() => save.mutate({ id: selected.id, patch: { scope_note: scopeDraft }, label: "Scope note saved" })}>
              Save scope note
            </Button>
          </div>
        </section>

        <section className="compliance-drawer__section">
          <header><h3>Requirement families</h3><p>Ready controls over applicable controls, per family.</p></header>
          {selected.requirements.length === 0
            ? <p className="quiet-empty">No requirement families loaded.</p>
            : controls.isPending
              ? <SkeletonText lines={5}/>
              : <div className="requirement-list">
                {selected.requirements.map(requirement => {
                  const family = (controls.data?.controls ?? []).filter(control => control.requirement_id === requirement.id);
                  const applicable = family.filter(control => control.readiness !== "excluded");
                  const ready = applicable.filter(control => control.readiness === "ready");
                  const percent = applicable.length ? Math.round((ready.length / applicable.length) * 100) : 0;
                  return <div className="requirement-row" key={requirement.id}>
                    <span className="requirement-row__code">{requirement.code.replace("req_", "Req ")}</span>
                    <span className="requirement-row__copy">
                      <strong>{requirement.title}</strong>
                      <small>{ready.length} of {applicable.length} ready{family.length !== applicable.length ? `, ${family.length - applicable.length} excluded` : ""}</small>
                    </span>
                    <span className="requirement-row__meter"><Progress value={percent} tone={percent === 100 ? "green" : "purple"} label={`${requirement.title} readiness`}/></span>
                  </div>;
                })}
              </div>}
        </section>

        <div className="sticky-drawer-actions">
          <Link to={`/controls?framework=${encodeURIComponent(frameworkKey(selected.id))}`} className="button button--primary button--md"><ShieldCheck size={15}/> Work the controls</Link>
        </div>
      </div>}
    </Drawer>
  </Page>;
}
