import { useEffect, useState } from "react";
import { Link } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, Timer } from "lucide-react";
import { AppApiError, appQueryKeys, fetchSession } from "../lib/appApi";
import { actorCan } from "../lib/permissions";
import {
  CLOCK_STATES, fetchClockBoard, fetchRegulatoryProfile, fetchRegulatoryRules, formatDeadline, OPEN_CLOCK_STATES,
  RBI_ENTITY_TYPES, regulatoryQueryKeys, SEBI_ENTITY_TYPES, saveRegulatoryProfile,
} from "../lib/regulatoryApi";
import type { BoardClock, RegulatoryProfile, RegulatoryRule } from "../lib/regulatoryApi";
import { Badge, Button, Card, DataTable, EmptyState, Page, PageHeader, SegmentedControl, useToast } from "../components/ui";
import type { DataColumn } from "../components/ui";
import {
  audienceLabel, ClockCountdown, ClockStateChip, RegField, RuleBadges, stampText, triggerLabel, useMinuteClock,
} from "../components/RegulatorClocks";

type Scope = "open" | "all";
type ProfileForm = Omit<RegulatoryProfile, "updated_at">;

const failureText = (error: unknown, fallback: string) => error instanceof AppApiError ? error.message : fallback;

function ProfileCard({ canManage }: { canManage: boolean }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const profile = useQuery({ queryKey: regulatoryQueryKeys.profile, queryFn: fetchRegulatoryProfile });
  const [form, setForm] = useState<ProfileForm | null>(null);
  const [error, setError] = useState("");
  const stored = profile.data?.profile;
  useEffect(() => {
    if (stored) { const { updated_at: _updated, ...fields } = stored; setForm(fields); }
  }, [stored]);
  const save = useMutation({
    mutationFn: saveRegulatoryProfile,
    onSuccess: result => {
      queryClient.setQueryData(regulatoryQueryKeys.profile, result);
      void queryClient.invalidateQueries({ queryKey: regulatoryQueryKeys.board });
      setError("");
      toast.push({ title: "Regulatory profile saved", tone: "success" });
    },
    onError: failure => setError(failureText(failure, "The profile could not be saved")),
  });

  return <Card className="regclock-profile">
    <header className="regclock-card-head">
      <h2>Regulatory profile</h2>
      <p>Which regulators apply to your organization. Rules only start clocks when they apply here.</p>
    </header>
    {profile.isError && <p className="tr-field-error" role="alert">{failureText(profile.error, "The profile could not be loaded")}</p>}
    {form && <form className="form-grid tr-form" aria-label="Regulatory profile"
      onSubmit={event => { event.preventDefault(); if (canManage) save.mutate(form); }}>
      <label className="checkbox-field span-2">
        <input type="checkbox" checked={form.cert_in_applicable} disabled={!canManage}
          onChange={event => setForm({ ...form, cert_in_applicable: event.target.checked })}/>
        <span>CERT-In incident reporting applies</span>
      </label>
      <label className="checkbox-field span-2">
        <input type="checkbox" checked={form.is_data_fiduciary} disabled={!canManage}
          onChange={event => setForm({ ...form, is_data_fiduciary: event.target.checked })}/>
        <span>We are a data fiduciary under the DPDP Act</span>
      </label>
      <label className="checkbox-field span-2">
        <input type="checkbox" checked={form.is_significant_fiduciary} disabled={!canManage}
          onChange={event => setForm({ ...form, is_significant_fiduciary: event.target.checked })}/>
        <span>We have been notified as a significant data fiduciary</span>
      </label>
      <RegField label="RBI entity type">
        <select value={form.rbi_entity_type ?? ""} disabled={!canManage}
          onChange={event => setForm({ ...form, rbi_entity_type: event.target.value || null })}>
          <option value="">Not regulated by RBI</option>
          {RBI_ENTITY_TYPES.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
        </select>
      </RegField>
      <RegField label="SEBI entity type">
        <select value={form.sebi_entity_type ?? ""} disabled={!canManage}
          onChange={event => setForm({ ...form, sebi_entity_type: event.target.value || null })}>
          <option value="">Not regulated by SEBI</option>
          {SEBI_ENTITY_TYPES.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
        </select>
      </RegField>
      <RegField span label="Primary data region" hint="The cloud region where most personal data is held.">
        <input value={form.primary_data_region} disabled={!canManage}
          onChange={event => setForm({ ...form, primary_data_region: event.target.value })}/>
      </RegField>
      {error && <p className="tr-field-error" role="alert">{error}</p>}
      <div className="span-2 regclock-profile__foot">
        {canManage
          ? <Button type="submit" variant="primary" loading={save.isPending}>Save profile</Button>
          : <small className="quiet-inline" role="note">Your role can view the profile but not change it.</small>}
        <small className="quiet-inline">{stored?.updated_at ? `Updated ${stampText(stored.updated_at)}` : "Not saved yet. Defaults shown."}</small>
      </div>
    </form>}
  </Card>;
}

function RulesCard() {
  const rules = useQuery({ queryKey: regulatoryQueryKeys.rules, queryFn: fetchRegulatoryRules });
  const columns: Array<DataColumn<RegulatoryRule>> = [
    {
      id: "rule", header: "Rule",
      cell: row => <span className="regclock-rule"><strong>{row.code}</strong><small>{row.notes}</small></span>,
    },
    { id: "regulator", header: "Regulator", nowrap: true, cell: row => `${row.regulator}, ${audienceLabel(row.audience)}` },
    {
      id: "window", header: "Window", nowrap: true, hideBelow: "sm",
      cell: row => `${formatDeadline(row.deadline_hours)} from ${triggerLabel(row.trigger_basis)}`,
    },
    { id: "effective", header: "In force from", nowrap: true, hideBelow: "md", cell: row => row.effective_from ?? "Now" },
    { id: "source", header: "Source", cell: row => row.source_ref },
    {
      id: "verified", header: "Verification",
      cell: row => <span className="regclock-badges">
        {row.rule_verified ? <Badge tone="green">Verified {row.verified_on ?? ""}</Badge> : <RuleBadges verified={false} placeholder={false}/>}
        {row.placeholder && <Badge tone="purple">Placeholder</Badge>}
      </span>,
    },
  ];
  return <Card className="table-card tr-table-card">
    <header className="regclock-card-head">
      <h2>Rules</h2>
      <p>Every deadline is data with a source. A rule is verified only once counsel has confirmed it.</p>
    </header>
    {rules.isError && <p className="tr-field-error" role="alert">{failureText(rules.error, "The rules could not be loaded")}</p>}
    <DataTable caption="Regulator rules" columns={columns} rows={rules.data?.rules ?? []} rowKey={row => row.code}
      empty={<EmptyState icon={<Timer size={20}/>} title="No rules loaded" copy="Rules appear here once the server has them."/>}/>
  </Card>;
}

export function RegulatoryClocksPage() {
  const now = useMinuteClock();
  const [scope, setScope] = useState<Scope>("open");
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const canManage = actorCan(session.data, "regulatory:manage");
  const states = scope === "open" ? OPEN_CLOCK_STATES : CLOCK_STATES;
  const board = useQuery({
    queryKey: [...regulatoryQueryKeys.board, scope], queryFn: () => fetchClockBoard(states),
  });
  const rows = board.data?.clocks ?? [];

  const columns: Array<DataColumn<BoardClock>> = [
    {
      id: "incident", header: "Incident", sortValue: row => row.incident_ref,
      cell: row => <span className="regclock-incident">
        <Link to={`/incidents?incident=${row.incident_id}`} aria-label={`Open ${row.incident_ref}`}>{row.incident_ref}</Link>
        <small>{row.incident_title}</small>
      </span>,
    },
    { id: "clock", header: "Clock", nowrap: true, cell: row => `${row.regulator}, ${audienceLabel(row.audience)}` },
    {
      id: "state", header: "State", nowrap: true,
      cell: row => <span className="regclock-badges">
        <ClockStateChip state={row.state}/><RuleBadges verified={row.rule_verified} placeholder={row.placeholder}/>
      </span>,
    },
    {
      id: "due", header: "Due", nowrap: true,
      sortValue: row => row.due_at ? Date.parse(row.due_at) : Number.MAX_SAFE_INTEGER,
      cell: row => <span className="regclock-due">
        <ClockCountdown clock={{ ...row, filings: row.filings ?? [] }} now={now}/>
        {row.due_at && <small>{stampText(row.due_at)}</small>}
      </span>,
    },
  ];

  return <Page className="regclock-page tr-page">
    <PageHeader
      eyebrow="Risk & vendors"
      title="Regulator clocks"
      description="Filing deadlines running across your incidents, nearest first. Open an incident to record what you filed."
      actions={<SegmentedControl label="Show" value={scope} onChange={setScope}
        options={[{ id: "open", label: "Open" }, { id: "all", label: "All" }]}/>}
    />

    {board.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load clocks</strong><small>{failureText(board.error, "The API did not respond.")}</small></span>
      <Button size="sm" loading={board.isFetching} onClick={() => board.refetch()}>Retry</Button>
    </Card>}

    <Card className="table-card tr-table-card">
      <DataTable
        caption="Regulator clock board" columns={columns} rows={rows} rowKey={row => `${row.incident_id}:${row.rule_code}`}
        empty={<EmptyState icon={<Timer size={20}/>} title={scope === "open" ? "No open clocks" : "No clocks yet"}
          copy="Clocks start when an incident has a CERT-In category or involves personal data."/>}
      />
    </Card>
    <p className="quiet-inline" role="note">Deadlines are research grade and not yet confirmed by counsel.</p>

    <ProfileCard canManage={canManage}/>
    <RulesCard/>
  </Page>;
}
