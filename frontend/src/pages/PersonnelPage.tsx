import { actorCan } from "../lib/permissions";
import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BadgeCheck, CircleAlert, CircleCheck, ClipboardList, LogOut, Plus, ShieldCheck, TriangleAlert,
  Undo2, Upload, UserPlus, UserRoundCheck, Users,
} from "lucide-react";
import {
  AppApiError, appQueryKeys, complianceQueryKeysV2, createPerson, createTask, EMPLOYMENT_LABELS,
  fetchPeople, fetchRoles, fetchSession, fetchWorkload, peopleQueryKeys, personLifecycle, roleQueryKeys,
  TASK_CATEGORY_LABELS, updatePerson,
} from "../lib/appApi";
import type { EmploymentStatus, Person, PersonImport } from "../lib/appApi";
import { PersonnelImportDialog } from "../components/PersonnelImportDialog";
import {
  Avatar, Badge, Button, Card, DataTable, Drawer, EmptyState, KpiTile, Menu, Modal, MultiSelectFilter,
  Page, PageHeader, Pagination, Progress, SearchField, SegmentedControl, Skeleton, SkeletonText, Status, Stepper,
  Tooltip, usePaged, useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";

const LIFECYCLE: EmploymentStatus[] = ["candidate", "onboarding", "active", "offboarding", "offboarded"];
const STATUS_TONE: Record<EmploymentStatus, "green" | "amber" | "blue" | "neutral" | "red"> = {
  active: "green", onboarding: "blue", candidate: "neutral", offboarding: "amber", offboarded: "neutral",
};
const CHECK_TONE = { cleared: "green", pending: "amber", failed: "red", not_required: "neutral" } as const;

function shortDate(value: string | null) {
  if (!value) return "Not set";
  // A bare date (a CSV import's start date) is a calendar day, not UTC midnight.
  const day = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  const parsed = day ? new Date(Number(day[1]), Number(day[2]) - 1, Number(day[3])) : new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function PersonnelPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [statuses, setStatuses] = useState<string[]>([]);
  const [departments, setDepartments] = useState<string[]>([]);
  const [scope, setScope] = useState<"current" | "all">("current");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [draft, setDraft] = useState({ name: "", email: "", title: "", department: "", role: "employee", employment_type: "employee" });
  const [assigning, setAssigning] = useState(false);
  const [taskDraft, setTaskDraft] = useState({ title: "", category: "evidence", requires_evidence: false });

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  // Built-in and custom roles; one the signed-in user could not grant is shown but disabled.
  const roles = useQuery({ queryKey: roleQueryKeys.roles, queryFn: fetchRoles, enabled: actorCan(session.data, "people:write") });
  const roleOptions = roles.data?.roles ?? [{ key: "employee", name: "Employee", can: { assign: { allowed: true, reason: "" } } }];
  const roleName = (key: string) => roles.data?.roles.find(role => role.key === key)?.name ?? key;
  const people = useQuery({
    queryKey: [...peopleQueryKeys.people, scope],
    queryFn: () => fetchPeople(scope === "all"),
  });
  const workload = useQuery({
    queryKey: peopleQueryKeys.workload(selectedId ?? "none"),
    queryFn: () => fetchWorkload(selectedId as string),
    enabled: Boolean(selectedId),
  });

  const rows = people.data?.people ?? [];
  const selected = rows.find(person => person.id === selectedId) ?? null;

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: peopleQueryKeys.people });
    void queryClient.invalidateQueries({ queryKey: ["app", "workload"] });
    void queryClient.invalidateQueries({ queryKey: appQueryKeys.session });
    void queryClient.invalidateQueries({ queryKey: complianceQueryKeysV2.controls });
  };
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const create = useMutation({
    mutationFn: () => createPerson(draft),
    onSuccess: result => {
      refresh();
      setCreating(false);
      setDraft({ name: "", email: "", title: "", department: "", role: "employee", employment_type: "employee" });
      setSelectedId(result.person.id);
      toast.push({ title: `${result.person.name} added`, body: "Added as a candidate. Start onboarding to generate the checklist.", tone: "success" });
    },
    onError: failed,
  });

  const imported = (result: PersonImport) => {
    refresh();
    const { create, update } = result.totals;
    const count = create + update;
    const notes = [
      create ? `${create} added as ${create === 1 ? "a candidate" : "candidates"}. Start onboarding to generate each checklist.` : "",
      update ? `${update} existing ${update === 1 ? "profile" : "profiles"} updated.` : "",
    ].filter(Boolean);
    toast.push({ title: `${count} ${count === 1 ? "person" : "people"} imported`, body: notes.join(" "), tone: "success" });
  };

  const lifecycle = useMutation({
    mutationFn: (input: { id: string; action: "onboard" | "activate" | "offboard" | "offboard-cancel" | "offboard-complete" }) =>
      personLifecycle(input.id, input.action),
    onSuccess: result => {
      refresh();
      const person = result.person;
      const messages: Record<string, string> = {
        onboarding: `${person.name} is onboarding with ${person.onboarding_open} task(s)`,
        active: `${person.name} is active`,
        offboarding: `${person.name} is offboarding with ${person.offboarding_open} task(s)`,
        offboarded: `${person.name} is offboarded and deactivated`,
        active_cancelled: "",
      };
      toast.push({ title: messages[person.employment_status] ?? "Updated", tone: "success" });
    },
    onError: failed,
  });

  const patch = useMutation({
    mutationFn: (input: { id: string; patch: Record<string, unknown>; label: string }) =>
      updatePerson(input.id, input.patch),
    onSuccess: (_result, input) => { refresh(); toast.push({ title: input.label, tone: "success" }); },
    onError: failed,
  });

  const assign = useMutation({
    mutationFn: () => createTask({ ...taskDraft, user_id: selected!.id }),
    onSuccess: result => {
      refresh();
      setAssigning(false);
      setTaskDraft({ title: "", category: "evidence", requires_evidence: false });
      toast.push({ title: "Task assigned", body: `${result.person.name} has ${result.person.task_open} open task(s).`, tone: "success" });
    },
    onError: failed,
  });

  const departmentOptions = useMemo(
    () => Array.from(new Set(rows.map(person => person.department).filter(Boolean))).sort(), [rows],
  );

  const visible = useMemo(() => rows.filter(person => {
    if (statuses.length > 0 && !statuses.includes(EMPLOYMENT_LABELS[person.employment_status])) return false;
    if (departments.length > 0 && !departments.includes(person.department)) return false;
    return `${person.name} ${person.email} ${person.title} ${person.department}`.toLowerCase().includes(query.toLowerCase());
  }), [departments, query, rows, statuses]);

  const paged = usePaged(visible, 12, `${query}|${scope}|${statuses.join()}|${departments.join()}`);

  const columns: Array<DataColumn<Person>> = [
    {
      id: "name",
      header: "Person",
      width: "28%",
      sortValue: person => person.name,
      cell: person => <div className="request-identity">
        <Avatar name={person.name}/>
        <span><strong>{person.name}</strong><small>{person.origin === "sample" && <Badge tone="amber">Sample</Badge>} {person.title || person.role} · {person.email}</small></span>
      </div>,
    },
    { id: "department", header: "Department", nowrap: true, sortValue: person => person.department, cell: person => person.department || <span className="quiet-inline">None</span>, hideBelow: "sm" },
    {
      id: "status",
      header: "Lifecycle",
      nowrap: true,
      sortValue: person => LIFECYCLE.indexOf(person.employment_status),
      cell: person => <Badge tone={STATUS_TONE[person.employment_status]}>{EMPLOYMENT_LABELS[person.employment_status]}</Badge>,
    },
    {
      id: "tasks",
      header: "Open tasks",
      nowrap: true,
      sortValue: person => person.task_open,
      cell: person => person.task_open === 0
        ? <span className="quiet-inline">None</span>
        : <span className="evidence-chips">
            <Badge tone={person.task_overdue ? "red" : "blue"}>{person.task_open}</Badge>
            {person.task_overdue > 0 && <Badge tone="red">{person.task_overdue} overdue</Badge>}
          </span>,
    },
    {
      id: "attestation",
      header: "Attestation",
      width: "132px",
      sortValue: person => person.attestation_percent,
      cell: person => person.policy_total === 0
        ? <span className="quiet-inline">No policies</span>
        : <span className="acceptance">
            <Progress value={person.attestation_percent} tone={person.attestation_percent === 100 ? "green" : "purple"}/>
            <small>{person.policy_total - person.policy_pending} of {person.policy_total}</small>
          </span>,
    },
    {
      id: "check",
      header: "Background",
      nowrap: true,
      sortValue: person => person.background_check_status,
      cell: person => <Badge tone={CHECK_TONE[person.background_check_status]}>{person.background_check_status.replace(/_/g, " ")}</Badge>,
      hideBelow: "md",
    },
    {
      id: "owns",
      header: "Owns",
      nowrap: true,
      sortValue: person => person.owns_total,
      cell: person => person.owns_total === 0 ? <span className="quiet-inline">Nothing</span> : <Badge>{person.owns_total}</Badge>,
      hideBelow: "md",
    },
    {
      id: "actions",
      header: <span className="visually-hidden">Actions</span>,
      align: "end",
      width: "52px",
      cell: person => <Menu label={`Actions for ${person.name}`} actions={[
        { id: "open", label: "Open record", onSelect: () => setSelectedId(person.id) },
        { id: "onboard", label: person.can.start_onboarding.allowed ? "Start onboarding" : `Start onboarding: ${person.can.start_onboarding.reason}`,
          icon: <UserPlus size={15}/>, disabled: !person.can.start_onboarding.allowed,
          onSelect: () => lifecycle.mutate({ id: person.id, action: "onboard" }) },
        { id: "activate", label: person.can.activate.allowed ? "Activate" : `Activate: ${person.can.activate.reason}`,
          icon: <CircleCheck size={15}/>, disabled: !person.can.activate.allowed,
          onSelect: () => lifecycle.mutate({ id: person.id, action: "activate" }) },
        { id: "offboard", label: person.can.start_offboarding.allowed ? "Start offboarding" : `Start offboarding: ${person.can.start_offboarding.reason}`,
          icon: <LogOut size={15}/>, disabled: !person.can.start_offboarding.allowed,
          onSelect: () => lifecycle.mutate({ id: person.id, action: "offboard" }) },
        { id: "cancel", label: person.can.cancel_offboarding.allowed ? "Cancel offboarding" : `Cancel offboarding: ${person.can.cancel_offboarding.reason}`,
          icon: <Undo2 size={15}/>, disabled: !person.can.cancel_offboarding.allowed,
          onSelect: () => lifecycle.mutate({ id: person.id, action: "offboard-cancel" }) },
        { id: "complete", label: person.can.complete_offboarding.allowed ? "Complete offboarding" : `Complete offboarding: ${person.can.complete_offboarding.reason}`,
          icon: <BadgeCheck size={15}/>, tone: "danger", disabled: !person.can.complete_offboarding.allowed,
          onSelect: () => lifecycle.mutate({ id: person.id, action: "offboard-complete" }) },
      ]}/>,
    },
  ];

  const counts = useMemo(() => ({
    active: rows.filter(person => person.employment_status === "active").length,
    inFlight: rows.filter(person => person.employment_status === "onboarding" || person.employment_status === "offboarding").length,
    overdue: rows.reduce((sum, person) => sum + person.task_overdue, 0),
    pendingAttestation: rows.reduce((sum, person) => sum + person.policy_pending, 0),
  }), [rows]);

  return <Page className="personnel-page ws-page">
    <PageHeader
      eyebrow="People"
      title="Personnel"
      description="The workforce inventory, its onboarding and offboarding checklists, and what each person still owes."
      actions={<>
        {actorCan(session.data, "people:write") && <Button onClick={() => setImporting(true)}>
          <Upload size={16}/> Import CSV
        </Button>}
        <Button variant="primary" disabled={!actorCan(session.data, "people:write")} onClick={() => setCreating(true)}>
          <Plus size={16}/> Add person
        </Button>
      </>}
    />

    {people.isError && <Card className="policy-error ws-error" role="alert">
      <CircleAlert size={18}/>
      <span><strong>Could not load personnel</strong><small>{people.error instanceof AppApiError ? people.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => people.refetch()}>Retry</Button>
    </Card>}

    <div className="kpi-grid">
      <KpiTile feature label="Active" value={people.isPending ? <Skeleton width={54} height={30}/> : people.isError ? "–" : counts.active} icon={<Users size={15}/>} hint={`${rows.length} in this view`} tone={people.isError ? "neutral" : "green"}/>
      <KpiTile label="In transition" value={people.isPending ? <Skeleton width={54} height={30}/> : people.isError ? "–" : counts.inFlight} icon={<UserRoundCheck size={15}/>} hint="Onboarding or offboarding" tone={people.isError ? "neutral" : counts.inFlight ? "blue" : "green"}/>
      <KpiTile label="Overdue tasks" value={people.isPending ? <Skeleton width={54} height={30}/> : people.isError ? "–" : counts.overdue} icon={<TriangleAlert size={15}/>} hint="Past their due date" tone={people.isError ? "neutral" : counts.overdue ? "red" : "green"}/>
      <KpiTile label="Policies unaccepted" value={people.isPending ? <Skeleton width={54} height={30}/> : people.isError ? "–" : counts.pendingAttestation} icon={<ShieldCheck size={15}/>} hint="Across all personnel" tone={people.isError ? "neutral" : counts.pendingAttestation ? "amber" : "green"}/>
    </div>

    <Card className="table-card">
      <div className="table-toolbar">
        <SearchField value={query} onChange={setQuery} placeholder="Search people"/>
        <MultiSelectFilter label="Lifecycle" options={Object.values(EMPLOYMENT_LABELS)} selected={statuses} onChange={setStatuses}/>
        <MultiSelectFilter label="Department" options={departmentOptions} selected={departments} onChange={setDepartments}/>
        <span className="toolbar-spacer"/>
        <SegmentedControl label="Scope" value={scope} onChange={setScope} options={[
          { id: "current", label: "Current" }, { id: "all", label: "Include offboarded" },
        ]}/>
      </div>
      {people.isPending
        ? <div className="policy-loading"><SkeletonText lines={7}/></div>
        : <DataTable
            caption="Personnel directory"
            columns={columns}
            rows={paged.pageItems}
            rowKey={person => person.id}
            onRowClick={person => setSelectedId(person.id)}
            defaultSort={{ columnId: "name", direction: "asc" }}
            empty={<EmptyState icon={<Users size={26}/>} title="No people match" copy="Clear the filters to see the full directory."/>}
            footer={<Pagination page={paged.page} totalPages={paged.totalPages} from={paged.from} to={paged.to} total={paged.total} unit="people" onPageChange={paged.setPage}/>}
          />}
    </Card>

    <Drawer open={Boolean(selected)} onClose={() => setSelectedId(null)} title={selected?.name ?? "Person"} width={720}>
      {selected && <div className="person-detail ws-detail">
        <div className="drawer-meta">
          <Badge tone={STATUS_TONE[selected.employment_status]}>{EMPLOYMENT_LABELS[selected.employment_status]}</Badge>
          <Badge>{selected.employment_type}</Badge>
          {selected.origin === "sample" && <Badge tone="amber">Sample record</Badge>}
          <span>{selected.email}</span>
        </div>

        <section className="ws-section person-lifecycle">
        <h3>Lifecycle</h3>
        <Stepper current={LIFECYCLE.indexOf(selected.employment_status)}
          steps={LIFECYCLE.map(stage => ({ id: stage, label: EMPLOYMENT_LABELS[stage] }))}/>

        <div className="person-lifecycle-actions">
          {(["onboard", "activate", "offboard", "offboard-cancel", "offboard-complete"] as const).map(action => {
            const gate = action === "onboard" ? selected.can.start_onboarding
              : action === "activate" ? selected.can.activate
              : action === "offboard" ? selected.can.start_offboarding
              : action === "offboard-cancel" ? selected.can.cancel_offboarding
              : selected.can.complete_offboarding;
            const labels = {
              onboard: "Start onboarding", activate: "Activate", offboard: "Start offboarding",
              "offboard-cancel": "Cancel offboarding", "offboard-complete": "Complete offboarding",
            };
            return <Tooltip key={action} label={gate.allowed ? labels[action] : gate.reason}>
              <Button size="sm" variant={action === "offboard-complete" ? "danger" : "default"}
                disabled={!gate.allowed || lifecycle.isPending}
                loading={lifecycle.isPending && lifecycle.variables?.action === action}
                onClick={() => lifecycle.mutate({ id: selected.id, action })}>
                {labels[action]}
              </Button>
            </Tooltip>;
          })}
        </div>
        </section>

        {selected.owns_total > 0 && selected.employment_status === "offboarding" && <Card className="control-note">
          <CircleAlert size={17}/>
          <span>
            <strong>Reassign ownership before offboarding completes</strong>
            <small>
              {selected.ownership.controls} control(s), {selected.ownership.policies} policy(ies),
              {" "}{selected.ownership.documents} document(s), {selected.ownership.frameworks} framework(s).
            </small>
          </span>
        </Card>}

        <dl className="detail-list">
          <div><dt>Role</dt><dd>{roleName(selected.role)}</dd></div>
          <div><dt>Department</dt><dd>{selected.department || "None"}</dd></div>
          <div><dt>Manager</dt><dd>{selected.manager_name ?? "None"}</dd></div>
          <div><dt>Started</dt><dd>{shortDate(selected.started_at)}</dd></div>
          <div><dt>Background check</dt><dd>{selected.background_check_status.replace(/_/g, " ")}</dd></div>
          <div><dt>Owns</dt><dd>{selected.owns_total === 0 ? "Nothing" : `${selected.ownership.controls} controls, ${selected.ownership.policies} policies, ${selected.ownership.documents} documents`}</dd></div>
        </dl>

        <section className="ws-section">
        <label className="control-field">Background check
          <select value={selected.background_check_status} disabled={!selected.can.edit.allowed}
            onChange={event => patch.mutate({
              id: selected.id, patch: { background_check_status: event.target.value },
              label: "Background check updated",
            })}>
            {["not_required", "pending", "cleared", "failed"].map(value =>
              <option key={value} value={value}>{value.replace(/_/g, " ")}</option>)}
          </select>
        </label>
        </section>

        <section className="ws-section">
        <header className="card-heading person-task-head">
          <div><h3>Security tasks</h3><p>{selected.task_open} open, {selected.task_overdue} overdue.</p></div>
          <Button size="sm" disabled={!selected.can.edit.allowed} onClick={() => setAssigning(true)}>
            <ClipboardList size={15}/> Assign task
          </Button>
        </header>

        {workload.isPending && <SkeletonText lines={4}/>}
        {(workload.data?.tasks ?? []).length === 0 && !workload.isPending
          && <EmptyState icon={<ClipboardList size={24}/>} title="No tasks" copy="Nothing is assigned to this person."/>}
        {(workload.data?.tasks ?? []).map(task => <div className="person-task-row" key={task.id}>
          <span className="person-task-row__copy">
            <strong>{task.title}</strong>
            <small>
              {TASK_CATEGORY_LABELS[task.category]} · {task.source}
              {task.due_at ? ` · due ${shortDate(task.due_at)}` : ""}
              {task.waived_reason ? ` · waived: ${task.waived_reason}` : ""}
            </small>
          </span>
          {task.status === "open"
            ? <Badge tone={task.is_overdue ? "red" : "blue"}>{task.is_overdue ? "Overdue" : "Open"}</Badge>
            : <Badge tone={task.status === "completed" ? "green" : "neutral"}>{task.status}</Badge>}
        </div>)}

        </section>

        <section className="ws-section">
        <h3 className="person-policy-head">Policy attestation</h3>
        {(workload.data?.policy_assignments ?? []).length === 0
          ? <p className="quiet-empty">No policies are assigned to this person.</p>
          : (workload.data?.policy_assignments ?? []).map(assignment => <div className="person-task-row" key={assignment.id}>
            <span className="person-task-row__copy">
              <strong>{assignment.title}</strong>
              <small>v{assignment.version}{assignment.due_at ? ` · due ${shortDate(assignment.due_at)}` : ""}</small>
            </span>
            {assignment.acknowledged_at
              ? <Status state="passing">Accepted</Status>
              : <Badge tone="amber">Pending</Badge>}
          </div>)}
        </section>
      </div>}
    </Drawer>

    <PersonnelImportDialog open={importing} onClose={() => setImporting(false)} onImported={imported}/>

    <Modal
      open={creating}
      onClose={() => setCreating(false)}
      title="Add person"
      description="Added as an inactive candidate. Starting onboarding generates the checklist."
      footer={<>
        <Button onClick={() => setCreating(false)}>Cancel</Button>
        <Button variant="primary" disabled={!draft.name.trim() || !draft.email.includes("@")} loading={create.isPending}
          onClick={() => create.mutate()}>Add as candidate</Button>
      </>}
    >
      <div className="form-grid ws-form">
        <label>Full name<input value={draft.name} onChange={event => setDraft({ ...draft, name: event.target.value })} placeholder="e.g. Noor Haddad"/></label>
        <label>Work email<input value={draft.email} onChange={event => setDraft({ ...draft, email: event.target.value })} placeholder="name@company.com"/></label>
        <label>Job title<input value={draft.title} onChange={event => setDraft({ ...draft, title: event.target.value })} placeholder="e.g. Platform Engineer"/></label>
        <label>Department<input value={draft.department} onChange={event => setDraft({ ...draft, department: event.target.value })} placeholder="e.g. Engineering"/></label>
        <label>Employment type
          <select value={draft.employment_type} onChange={event => setDraft({ ...draft, employment_type: event.target.value })}>
            {["employee", "contractor", "intern", "service"].map(value => <option key={value} value={value}>{value}</option>)}
          </select>
        </label>
        <label>Workspace role
          <select value={draft.role} onChange={event => setDraft({ ...draft, role: event.target.value })}>
            {roleOptions.map(role => <option key={role.key} value={role.key} disabled={!role.can.assign.allowed}>{role.name}</option>)}
          </select>
        </label>
      </div>
    </Modal>

    <Modal
      open={assigning}
      onClose={() => setAssigning(false)}
      title={`Assign a task to ${selected?.name ?? "this person"}`}
      description="Tasks requiring evidence cannot be completed until a document is attached."
      footer={<>
        <Button onClick={() => setAssigning(false)}>Cancel</Button>
        <Button variant="primary" disabled={!taskDraft.title.trim()} loading={assign.isPending} onClick={() => assign.mutate()}>
          Assign task
        </Button>
      </>}
    >
      <div className="form-grid ws-form">
        <label className="span-2">Task<input value={taskDraft.title} onChange={event => setTaskDraft({ ...taskDraft, title: event.target.value })} placeholder="e.g. Register a second MFA method"/></label>
        <label className="span-2">Category
          <select value={taskDraft.category} onChange={event => setTaskDraft({ ...taskDraft, category: event.target.value })}>
            {Object.entries(TASK_CATEGORY_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label className="checkbox-field">
          <input type="checkbox" checked={taskDraft.requires_evidence}
            onChange={event => setTaskDraft({ ...taskDraft, requires_evidence: event.target.checked })}/>
          Requires evidence before it can be completed
        </label>
      </div>
    </Modal>
  </Page>;
}
