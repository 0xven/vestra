import { actorCan } from "../lib/permissions";
import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  BadgeCheck, Check, CircleAlert, ClipboardList, FileUp, Laptop, LockKeyhole, Paperclip,
  ShieldCheck, ShieldOff, TriangleAlert,
} from "lucide-react";
import {
  acknowledgeAssignment, AppApiError, appQueryKeys, attachTaskEvidence, complianceQueryKeysV2,
  completeTask, fetchDocuments, fetchSession, fetchWorkload, peopleQueryKeys, TASK_CATEGORY_LABELS,
  waiveTask,
} from "../lib/appApi";
import type { SecurityTask } from "../lib/appApi";
import {
  Badge, Button, Card, EmptyState, KpiTile, Modal, Page, PageHeader, Progress, SegmentedControl,
  Skeleton, SkeletonText, Status, Tooltip, useToast,
} from "../components/ui";

const CATEGORY_ICON: Record<SecurityTask["category"], ReactNode> = {
  training: <BadgeCheck size={17}/>,
  policy: <ShieldCheck size={17}/>,
  device: <Laptop size={17}/>,
  access: <LockKeyhole size={17}/>,
  background_check: <BadgeCheck size={17}/>,
  evidence: <FileUp size={17}/>,
  offboarding: <ShieldOff size={17}/>,
};

function shortDate(value: string | null) {
  if (!value) return "no due date";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
}

export function MyTasksPage() {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [filter, setFilter] = useState<"open" | "resolved" | "all">("open");
  const [waiving, setWaiving] = useState<SecurityTask | null>(null);
  const [waiveReason, setWaiveReason] = useState("");

  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const actorId = session.data?.actor.user_id ?? null;
  const workload = useQuery({
    queryKey: peopleQueryKeys.workload(actorId ?? "none"),
    queryFn: () => fetchWorkload(actorId as string),
    enabled: Boolean(actorId),
  });
  const documents = useQuery({ queryKey: complianceQueryKeysV2.documents, queryFn: () => fetchDocuments() });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["app", "workload"] });
    void queryClient.invalidateQueries({ queryKey: peopleQueryKeys.people });
    void queryClient.invalidateQueries({ queryKey: appQueryKeys.policies });
  };
  const failed = (error: unknown) => toast.push({
    title: "Action refused",
    body: error instanceof AppApiError ? error.message : "The action could not be completed",
    tone: "error",
  });

  const complete = useMutation({
    mutationFn: (taskId: number) => completeTask(taskId),
    onSuccess: result => {
      refresh();
      toast.push({ title: "Task complete", body: `${result.person.task_open} task(s) left.`, tone: "success" });
    },
    onError: failed,
  });

  const attach = useMutation({
    mutationFn: (input: { taskId: number; documentId: string }) =>
      attachTaskEvidence(input.taskId, input.documentId),
    onSuccess: () => { refresh(); toast.push({ title: "Evidence attached", tone: "success" }); },
    onError: failed,
  });

  const waive = useMutation({
    mutationFn: (input: { taskId: number; reason: string }) => waiveTask(input.taskId, input.reason),
    onSuccess: () => {
      refresh();
      setWaiving(null);
      setWaiveReason("");
      toast.push({ title: "Task waived", body: "The reason is recorded in the audit trail.", tone: "info" });
    },
    onError: failed,
  });

  const acknowledge = useMutation({
    mutationFn: (assignmentId: number) => acknowledgeAssignment(assignmentId),
    onSuccess: result => {
      refresh();
      toast.push({ title: "Policy accepted", body: `${result.policy.title} at ${result.policy.version}.`, tone: "success" });
    },
    onError: failed,
  });

  const tasks = workload.data?.tasks ?? [];
  const assignments = workload.data?.policy_assignments ?? [];
  const openTasks = tasks.filter(task => task.status === "open");
  const overdue = openTasks.filter(task => task.is_overdue);
  const pendingPolicies = assignments.filter(assignment => !assignment.acknowledged_at);

  const visible = useMemo(() => tasks.filter(task =>
    filter === "all" ? true : filter === "open" ? task.status === "open" : task.status !== "open",
  ), [filter, tasks]);

  const completion = tasks.length
    ? Math.round(((tasks.length - openTasks.length) / tasks.length) * 100)
    : null;

  return <Page className="tasks-page">
    <PageHeader
      eyebrow={`Assigned to ${session.data?.actor.name ?? "you"}`}
      title="My security tasks"
      description="Your onboarding checklist, assigned work, and the policies you still need to accept."
      actions={<SegmentedControl label="Task filter" value={filter} onChange={setFilter} options={[
        { id: "open", label: "Open", count: openTasks.length },
        { id: "resolved", label: "Resolved", count: tasks.length - openTasks.length },
        { id: "all", label: "All", count: tasks.length },
      ]}/>}
    />

    {workload.isError && <Card className="policy-error">
      <CircleAlert size={18}/>
      <span><strong>Could not load your tasks</strong><small>{workload.error instanceof AppApiError ? workload.error.message : "The API did not respond."}</small></span>
      <Button size="sm" onClick={() => workload.refetch()} loading={workload.isFetching}>Retry</Button>
    </Card>}

    <div className="kpi-grid">
      <KpiTile feature label="Open tasks" value={workload.isPending ? <Skeleton width={54} height={34}/> : openTasks.length} icon={<ClipboardList size={15}/>} hint={openTasks.length ? `Assigned to ${session.data?.actor.name ?? "you"}` : "Nothing open right now"}/>
      <KpiTile label="Overdue" value={overdue.length} icon={<TriangleAlert size={15}/>} hint={overdue.length ? "Past the due date" : "Nothing past due"} tone={overdue.length ? "red" : "green"}/>
      <KpiTile label="Policies to accept" value={pendingPolicies.length} icon={<ShieldCheck size={15}/>} hint={`${assignments.length} assigned`} tone={pendingPolicies.length ? "amber" : "green"}/>
      <KpiTile label="Task completion" value={completion === null ? "None" : `${completion}%`} icon={<Check size={15}/>} hint={tasks.length ? `${tasks.length - openTasks.length} of ${tasks.length}` : "Nothing assigned to you"} tone="green"/>
    </div>

    <Card className="tasks-progress">
      <header>
        <span className="tasks-progress__icon"><Check size={17}/></span>
        <div>
          <h2>Your completion</h2>
          <p>
            {tasks.length === 0 ? "No tasks are assigned to you" : `${tasks.length - openTasks.length} of ${tasks.length} tasks resolved`}
            , {pendingPolicies.length} policy acceptance(s) outstanding.
          </p>
        </div>
        <strong>{completion === null ? "" : `${completion}%`}</strong>
      </header>
      {completion !== null && <Progress value={completion} tone={completion === 100 ? "green" : "purple"} label="Task completion"/>}
      {completion === null && !workload.isPending && <Progress value={0} tone="neutral" label="Task completion"/>}
    </Card>

    {workload.isPending && <Card className="policy-loading"><SkeletonText lines={5}/></Card>}

    {!workload.isPending && visible.length === 0
      ? <Card><EmptyState icon={<Check size={26}/>} title={filter === "open" ? "No open tasks" : "Nothing here"}
          copy={filter === "open" ? "Everything assigned to you is resolved." : "Complete a task to see it listed here."}/></Card>
      : <div className="task-list">
        {visible.map(task => {
          const done = task.status !== "open";
          return <Card key={task.id} className={`task-card${done ? " is-done" : ""}`}>
            <span className={`task-card__icon task-card__icon--${task.category}`}>{CATEGORY_ICON[task.category]}</span>
            <div className="task-card__copy">
              <strong>{task.title}</strong>
              {task.description && <p>{task.description}</p>}
              <div className="task-card__meta">
                <Badge>{TASK_CATEGORY_LABELS[task.category]}</Badge>
                <span>Due {shortDate(task.due_at)}</span>
                <span>{task.source}</span>
                {task.evidence_document && <Badge tone="blue"><Paperclip size={12}/> {task.evidence_document.title}</Badge>}
                {Boolean(task.requires_evidence) && !task.evidence_document
                  && <Tooltip label="Attach a document before completing this"><Badge tone="amber">Evidence required</Badge></Tooltip>}
                {task.waived_reason && <Badge tone="neutral">Waived: {task.waived_reason}</Badge>}
              </div>
              {task.can.attach.allowed && <select className="control-link-select task-card__attach" defaultValue="" aria-label={`Attach evidence to ${task.title}`} disabled={attach.isPending}
                onChange={event => {
                  if (!event.target.value) return;
                  attach.mutate({ taskId: task.id, documentId: event.target.value });
                  event.target.value = "";
                }}>
                <option value="">Attach evidence</option>
                {(documents.data?.documents ?? []).map(document =>
                  <option key={document.id} value={document.id}>{document.title}</option>)}
              </select>}
            </div>
            <div className="task-card__actions">
              {done
                ? <Status state={task.status === "completed" ? "passing" : "draft"}>{task.status}</Status>
                : <>
                  {task.is_overdue && <Badge tone="red">Overdue</Badge>}
                  <Tooltip label={task.can.complete.allowed ? "Mark complete" : task.can.complete.reason}>
                    <Button size="sm" variant="primary" disabled={!task.can.complete.allowed || complete.isPending}
                      loading={complete.isPending && complete.variables === task.id}
                      onClick={() => complete.mutate(task.id)}><Check size={15}/> Complete</Button>
                  </Tooltip>
                  {actorCan(session.data, "tasks:approve") && <Button size="sm" onClick={() => { setWaiving(task); setWaiveReason(""); }}>
                    Waive
                  </Button>}
                </>}
            </div>
          </Card>;
        })}
      </div>}

    <Card className="policy-attestation-card">
      <header className="card-heading">
        <div><h2>Policies to accept</h2><p>Published policies assigned to you.</p></div>
        <Link to="/policies" className="text-action">Policy library</Link>
      </header>
      {assignments.length === 0
        ? <EmptyState icon={<ShieldCheck size={24}/>} title="No policies assigned" copy="Published policies are assigned to everyone active."/>
        : assignments.map(assignment => <div className="person-task-row" key={assignment.id}>
          <span className="person-task-row__copy">
            <strong>{assignment.title}</strong>
            <small>v{assignment.version} · due {shortDate(assignment.due_at)}</small>
          </span>
          {assignment.acknowledged_at
            ? <Status state="passing">Accepted</Status>
            : <Button size="sm" variant="primary" disabled={acknowledge.isPending}
                loading={acknowledge.isPending && acknowledge.variables === assignment.id}
                onClick={() => acknowledge.mutate(assignment.id)}>Accept</Button>}
        </div>)}
    </Card>

    <Modal
      open={Boolean(waiving)}
      onClose={() => setWaiving(null)}
      title={`Waive "${waiving?.title ?? "task"}"?`}
      description="Waiving skips a requirement, so the reason is recorded against your name."
      footer={<>
        <Button onClick={() => setWaiving(null)}>Cancel</Button>
        <Button variant="danger" disabled={!waiveReason.trim()} loading={waive.isPending}
          onClick={() => waiving && waive.mutate({ taskId: waiving.id, reason: waiveReason })}>
          Waive with reason
        </Button>
      </>}
    >
      <div className="form-grid">
        <label>Why is this being waived?<textarea value={waiveReason} rows={4}
          onChange={event => setWaiveReason(event.target.value)}
          placeholder="e.g. Covered by an equivalent assessment completed last quarter."/>
          <small className="home-field-hint">Required. The reason is stored in the audit trail against your name.</small></label>
      </div>
    </Modal>
  </Page>;
}
