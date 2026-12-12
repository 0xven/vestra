import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import {
  Activity,
  Bell,
  CheckCircle2,
  CircleAlert,
  Clock3,
  ExternalLink,
  FileClock,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Ticket,
  Trash2,
} from "lucide-react";
import {
  Badge,
  Button,
  Card,
  DataTable,
  Drawer,
  EmptyState,
  EventTimeline,
  InfoHint,
  KpiTile,
  Modal,
  Page,
  PageHeader,
  Pagination,
  Panel,
  SearchField,
  SegmentedControl,
  Skeleton,
  SkeletonText,
  Status,
  Switch,
  Tabs,
  usePaged,
  useToast,
} from "../components/ui";
import type { DataColumn } from "../components/ui";
import { PRODUCT_NAME } from "../lib/brand";
import { complianceQueryKeys, fetchComplianceDashboard } from "../lib/complianceApi";
import { AppApiError, addObservationNote, fetchObservationNotes } from "../lib/appApi";
import { connectorsV2QueryKeys, fetchConnectorsCatalog } from "../lib/connectorsV2Api";
import {
  CUSTOM_TEST_CATEGORIES,
  createCustomTest,
  deleteCustomTest,
  fetchCustomTests,
  programQueryKeys,
  updateCustomTest,
} from "../lib/programApi";
import type { CustomTest } from "../lib/programApi";
import {
  createRemediationTicket,
  fetchRemediationTickets,
  integrationOpsQueryKeys,
  sendSlackAlert,
  updateRemediationTicketStatus,
} from "../lib/integrationOpsApi";
import type {
  AlertSeverity,
  CreateRemediationTicketResponse,
  RemediationTicket,
  RemediationTicketStatus,
  SlackAlertResult,
} from "../lib/integrationOpsApi";
import {
  createTestException,
  fetchJob,
  fetchUnifiedTest,
  fetchUnifiedTests,
  revokeTestException,
  runUnifiedTests,
  testsEngineQueryKeys,
} from "../lib/testsEngineApi";
import type {
  BackgroundJob,
  TestEntity,
  TestException,
  TestKind,
  TestStatus,
  UnifiedTest,
} from "../lib/testsEngineApi";
import { usePermissions } from "../lib/permissions";
import { demoSurfaces } from "../lib/edition";
import { DemoStream, DemoStreamKpi } from "./MonitoringDemoStream";

type TriageTab = "all" | "failing" | "attention" | "passing" | "snoozed" | "not_run";
type KindFilter = "all" | TestKind;
type ProviderFilter = string;

const DEFAULT_PROVIDER_LABELS: Record<string, string> = {
  aws: "AWS",
  entra: "Microsoft Entra ID",
  okta: "Okta",
  gws: "Google Workspace",
  github: "GitHub",
  cloudflare: "Cloudflare",
  jira: "Jira",
  slack: "Slack",
  gcp: "Google Cloud",
  azure: "Microsoft Azure",
  gitlab: "GitLab",
  datadog: "Datadog",
  pagerduty: "PagerDuty",
  snyk: "Snyk",
  crowdstrike: "CrowdStrike",
  sentinelone: "SentinelOne",
  jamf: "Jamf Pro",
  kandji: "Kandji",
  linear: "Linear",
  snowflake: "Snowflake",
  mongodb_atlas: "MongoDB Atlas",
  vercel: "Vercel",
  terraform_cloud: "Terraform Cloud",
  auth0: "Auth0",
  onelogin: "OneLogin",
  jumpcloud: "JumpCloud",
  ping_identity: "Ping Identity",
  bamboohr: "BambooHR",
  rippling: "Rippling",
  gusto: "Gusto",
  zendesk: "Zendesk",
  hubspot: "HubSpot",
  vestra: PRODUCT_NAME,
};

const TICKET_STATUS_OPTIONS: ReadonlyArray<{ value: RemediationTicketStatus; label: string }> = [
  { value: "open", label: "Open" },
  { value: "in_progress", label: "In progress" },
  { value: "resolved", label: "Resolved" },
  { value: "dismissed", label: "Dismissed" },
];

const TICKET_STATUS_META: Record<
  RemediationTicketStatus,
  { label: string; tone: "red" | "blue" | "green" | "neutral" }
> = {
  open: { label: "Open", tone: "red" },
  in_progress: { label: "In progress", tone: "blue" },
  resolved: { label: "Resolved", tone: "green" },
  dismissed: { label: "Dismissed", tone: "neutral" },
};

const FRAMEWORK_LABELS: Record<string, string> = {
  "pci-dss-4": "PCI DSS 4.0.1",
  soc2: "SOC 2",
  "iso-27001": "ISO 27001:2022",
  hipaa: "HIPAA",
  gdpr: "GDPR",
  "nist-csf-2": "NIST CSF 2.0",
  "eu-ai-act": "EU AI Act",
};

const STATUS_META: Record<TestStatus, { label: string; tone: "green" | "red" | "amber" | "purple" | "neutral" }> = {
  passing: { label: "Passing", tone: "green" },
  failing: { label: "Failing", tone: "red" },
  check_failed: { label: "Collection error", tone: "amber" },
  stale: { label: "Stale", tone: "amber" },
  snoozed: { label: "Snoozed", tone: "purple" },
  awaiting_first_run: { label: "Awaiting first run", tone: "neutral" },
  no_data: { label: "No data", tone: "neutral" },
};

const ENTITY_STATUS_META: Record<TestEntity["status"], { label: string; tone: "green" | "red" | "purple" }> = {
  passing: { label: "Passing", tone: "green" },
  failing: { label: "Failing", tone: "red" },
  snoozed: { label: "Snoozed", tone: "purple" },
};

function humanizeProviderId(provider: string): string {
  return provider
    .split(/[_-]+/)
    .filter(Boolean)
    .map(part => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function providerLabel(
  provider: string,
  kind?: TestKind,
  providerNames?: ReadonlyMap<string, string>,
): string {
  if (kind === "internal_monitor") return PRODUCT_NAME;
  return providerNames?.get(provider) ?? DEFAULT_PROVIDER_LABELS[provider] ?? humanizeProviderId(provider);
}

function isSafeExternalUrl(url: string): boolean {
  return /^https?:\/\//i.test(url.trim());
}

function buildDefaultTicketTitle(test: UnifiedTest): string {
  return `Remediate: ${test.title}`.slice(0, 240);
}

function buildDefaultTicketDescription(test: UnifiedTest): string {
  const sections: string[] = [
    `Test: ${test.title} (${test.id})`,
    `Provider: ${providerLabel(test.provider, test.kind)}`,
  ];
  if (test.summary) {
    sections.push(`Latest observation: ${test.summary}`);
  }
  if (test.failing_count > 0) {
    sections.push(`Failing entities: ${test.failing_count} of ${test.total_count}`);
  }
  if (test.remediation_steps.length > 0) {
    sections.push(
      "Remediation steps:\n" +
        test.remediation_steps.map((step, index) => `${index + 1}. ${step}`).join("\n"),
    );
  }
  return sections.join("\n\n").slice(0, 3900);
}

function alertSeverityForTest(test: UnifiedTest): AlertSeverity {
  if (test.status === "failing") return "high";
  if (test.status === "check_failed" || test.status === "stale") return "warning";
  return "info";
}

function buildSlackAlertSummary(test: UnifiedTest): string {
  const parts: string[] = [
    `${providerLabel(test.provider, test.kind)}: ${test.summary || test.description}`,
  ];
  if (test.failing_count > 0) {
    parts.push(`${test.failing_count} of ${test.total_count} entities failing.`);
  }
  if (test.remediation_steps.length > 0) {
    parts.push(`Next step: ${test.remediation_steps[0]}`);
  }
  return parts.join(" ").slice(0, 1900);
}

function frameworkShortLabel(framework: string): string {
  const base = framework.split("::", 1)[0] ?? framework;
  return FRAMEWORK_LABELS[base] ?? base;
}

function isoDateOffset(daysAhead: number): string {
  const target = new Date(Date.now() + daysAhead * 86_400_000);
  return target.toISOString().slice(0, 10);
}

function matchesTriage(status: TestStatus, tab: TriageTab): boolean {
  if (tab === "all") return true;
  if (tab === "failing") return status === "failing";
  if (tab === "attention") return status === "check_failed" || status === "stale";
  if (tab === "passing") return status === "passing";
  if (tab === "snoozed") return status === "snoozed";
  return status === "awaiting_first_run" || status === "no_data";
}

function formatEntitySummary(test: UnifiedTest): string {
  if (test.status === "awaiting_first_run" || test.status === "no_data") {
    return "Not evaluated";
  }
  if (test.total_count === 0) {
    return test.status === "check_failed" ? "Collection error" : "0 entities";
  }
  if (test.failing_count > 0) {
    return `${test.failing_count} failing of ${test.total_count}`;
  }
  if (test.snoozed_count > 0) {
    return `${test.snoozed_count} snoozed of ${test.total_count}`;
  }
  return `${test.passing_count} of ${test.total_count} passing`;
}

function formatDateTime(stamp: string | null | undefined): string {
  if (!stamp) return "Never";
  const parsed = Date.parse(stamp);
  return Number.isNaN(parsed) ? stamp : new Date(parsed).toLocaleString();
}

function errorMessage(error: unknown, fallback: string): string {
  if (error instanceof AppApiError && error.message) return error.message;
  if (error instanceof Error && error.message) return error.message;
  return fallback;
}

function ObservationNotes({ id }: { id: number }) {
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState("");
  const { can } = usePermissions();
  const notes = useQuery({
    queryKey: testsEngineQueryKeys.observationNotes(id),
    queryFn: () => fetchObservationNotes(id),
    enabled: open,
  });
  const save = useMutation({
    mutationFn: () => addObservationNote(id, draft.trim()),
    onSuccess: () => {
      setDraft("");
      void notes.refetch();
    },
  });
  return (
    <details onToggle={event => setOpen(event.currentTarget.open)}>
      <summary>Investigation notes</summary>
      {notes.isError && <p role="alert">Could not load notes.</p>}
      {notes.data?.notes.map(note => (
        <p key={note.id}>
          <strong>{note.author_name}</strong> · {new Date(note.created_at).toLocaleString()}
          <br />
          {note.body}
        </p>
      ))}
      {notes.data?.notes.length === 0 && <p>No notes recorded.</p>}
      {can("evidence:write") && (
        <form
          onSubmit={event => {
            event.preventDefault();
            if (draft.trim() && !save.isPending) save.mutate();
          }}
        >
          <label>
            Investigation note
            <textarea maxLength={1000} value={draft} onChange={event => setDraft(event.target.value)} />
          </label>
          <Button type="submit" disabled={!draft.trim() || save.isPending}>
            Add note
          </Button>
          {save.isError && <p role="alert">Could not save the note.</p>}
        </form>
      )}
    </details>
  );
}

function TestDetailDrawer({
  testId,
  fallbackTest,
  onClose,
  canWrite,
  onRunSingleTest,
  isRunningLive,
  providerNames,
}: {
  testId: string | null;
  fallbackTest: UnifiedTest | undefined;
  onClose: () => void;
  canWrite: boolean;
  onRunSingleTest: (id: string) => void;
  isRunningLive: boolean;
  providerNames: ReadonlyMap<string, string>;
}) {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [snoozingEntity, setSnoozingEntity] = useState<TestEntity | null>(null);
  const [snoozeReason, setSnoozeReason] = useState("");
  const [snoozeExpiresDate, setSnoozeExpiresDate] = useState(() => isoDateOffset(30));
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const [showTicketForm, setShowTicketForm] = useState(false);
  const [ticketTitle, setTicketTitle] = useState("");
  const [ticketDescription, setTicketDescription] = useState("");
  const [ticketResourceKey, setTicketResourceKey] = useState("");
  const [ticketFeedback, setTicketFeedback] = useState<CreateRemediationTicketResponse | null>(null);
  const [updatingTicketId, setUpdatingTicketId] = useState<string | null>(null);
  const [slackFeedback, setSlackFeedback] = useState<SlackAlertResult | null>(null);

  useEffect(() => {
    setSnoozingEntity(null);
    setSnoozeReason("");
    setSnoozeExpiresDate(isoDateOffset(30));
    setShowTicketForm(false);
    setTicketTitle("");
    setTicketDescription("");
    setTicketResourceKey("");
    setTicketFeedback(null);
    setUpdatingTicketId(null);
    setSlackFeedback(null);
  }, [testId]);

  const detailQuery = useQuery({
    queryKey: testsEngineQueryKeys.detail(testId ?? ""),
    queryFn: () => fetchUnifiedTest(testId!),
    enabled: Boolean(testId),
  });

  const ticketsQuery = useQuery({
    queryKey: integrationOpsQueryKeys.tickets(testId ?? ""),
    queryFn: () => fetchRemediationTickets(testId!),
    enabled: Boolean(testId),
    retry: false,
  });

  const createTicketMutation = useMutation({
    mutationFn: async () => {
      if (!testId || !test) {
        throw new Error("No test selected.");
      }
      return createRemediationTicket({
        test_id: testId,
        title: ticketTitle.trim(),
        description: ticketDescription.trim(),
        resource_key: ticketResourceKey,
        provider: "jira",
        is_demo: Boolean(test.is_demo_only || test.sample_based),
      });
    },
    onSuccess: async response => {
      setShowTicketForm(false);
      setTicketFeedback(response);
      if (testId) {
        await queryClient.invalidateQueries({ queryKey: integrationOpsQueryKeys.tickets(testId) });
      }
      toast.push({
        title: response.external_synced
          ? "Remediation ticket synced to Jira"
          : "Remediation ticket tracked internally",
        body:
          response.sync_note ||
          (response.external_synced
            ? `Created in Jira as ${response.ticket.external_key}.`
            : `Tracked internally in ${PRODUCT_NAME} as ${response.ticket.external_key}.`),
        tone: response.external_synced ? "success" : "info",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not create remediation ticket",
        body: errorMessage(error, "Verify the ticket title and try again."),
        tone: "error",
      });
    },
  });

  const updateTicketStatusMutation = useMutation({
    mutationFn: ({ ticketId, status }: { ticketId: string; status: RemediationTicketStatus }) => {
      setUpdatingTicketId(ticketId);
      return updateRemediationTicketStatus(ticketId, status);
    },
    onSuccess: async response => {
      if (testId) {
        await queryClient.invalidateQueries({ queryKey: integrationOpsQueryKeys.tickets(testId) });
      }
      toast.push({
        title: "Ticket status updated",
        body: `${response.ticket.external_key} is now ${TICKET_STATUS_META[response.ticket.status].label}.`,
        tone: "info",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not update ticket status",
        body: errorMessage(error, "Please try again."),
        tone: "error",
      });
    },
    onSettled: () => {
      setUpdatingTicketId(null);
    },
  });

  const sendSlackAlertMutation = useMutation({
    mutationFn: async () => {
      if (!test) {
        throw new Error("No test selected.");
      }
      const label = STATUS_META[test.status].label;
      return sendSlackAlert({
        title: `${test.title} (${label})`.slice(0, 200),
        summary: buildSlackAlertSummary(test),
        severity: alertSeverityForTest(test),
      });
    },
    onSuccess: response => {
      setSlackFeedback(response.alert);
      if (response.alert.delivered) {
        toast.push({
          title: "Slack alert delivered",
          body: response.alert.channel_id
            ? `Posted to channel ${response.alert.channel_id}.`
            : "Posted to the configured compliance channel.",
          tone: "success",
        });
      } else {
        toast.push({
          title: "Slack alert not delivered",
          body: response.alert.reason || "Slack connector is not configured",
          tone: "warning",
        });
      }
    },
    onError: error => {
      toast.push({
        title: "Could not send Slack alert",
        body: errorMessage(error, "Verify Slack connector settings and try again."),
        tone: "error",
      });
    },
  });

  const createExceptionMutation = useMutation({
    mutationFn: async () => {
      if (!testId || !snoozingEntity) {
        throw new Error("No entity selected for snooze.");
      }
      return createTestException(testId, {
        resource_key: snoozingEntity.resource_key,
        resource_label: snoozingEntity.resource_label,
        reason: snoozeReason.trim(),
        expires_at: `${snoozeExpiresDate}T23:59:59Z`,
      });
    },
    onSuccess: async () => {
      const label = snoozingEntity?.resource_label ?? "Resource";
      setSnoozingEntity(null);
      setSnoozeReason("");
      setSnoozeExpiresDate(isoDateOffset(30));
      if (testId) {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: testsEngineQueryKeys.detail(testId) }),
          queryClient.invalidateQueries({ queryKey: testsEngineQueryKeys.all }),
        ]);
      }
      toast.push({
        title: "Exception recorded",
        body: `Snoozed ${label} until ${snoozeExpiresDate}.`,
        tone: "success",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not snooze entity",
        body: errorMessage(error, "Verify the reason and expiry date and try again."),
        tone: "error",
      });
    },
  });

  const revokeExceptionMutation = useMutation({
    mutationFn: (exceptionId: string) => {
      setRevokingId(exceptionId);
      return revokeTestException(exceptionId);
    },
    onSuccess: async () => {
      if (testId) {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: testsEngineQueryKeys.detail(testId) }),
          queryClient.invalidateQueries({ queryKey: testsEngineQueryKeys.all }),
        ]);
      }
      toast.push({
        title: "Exception revoked",
        body: "The resource has been returned to active evaluation.",
        tone: "info",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not revoke exception",
        body: errorMessage(error, "Please try again."),
        tone: "error",
      });
    },
    onSettled: () => {
      setRevokingId(null);
    },
  });

  const test = detailQuery.data ?? fallbackTest;
  const exceptions: TestException[] = detailQuery.data?.exceptions ?? [];
  const activeExceptions = exceptions.filter(item => item.is_active);
  const historicalExceptions = exceptions.filter(item => !item.is_active);
  const recentSnapshots = detailQuery.data?.recent_snapshots ?? [];
  const tickets: RemediationTicket[] = ticketsQuery.data?.tickets ?? [];
  const openTicketsCount = tickets.filter(
    item => item.status === "open" || item.status === "in_progress",
  ).length;
  const failingEntities = test ? test.entities.filter(item => item.status === "failing") : [];
  const statusMeta = test ? STATUS_META[test.status] : null;
  const minExpiryDate = isoDateOffset(1);
  const maxExpiryDate = isoDateOffset(364);
  const reasonTrimmedLength = snoozeReason.trim().length;
  const canSubmitSnooze =
    Boolean(snoozingEntity) &&
    reasonTrimmedLength >= 5 &&
    Boolean(snoozeExpiresDate) &&
    !createExceptionMutation.isPending;
  const canSubmitTicket =
    Boolean(testId) && ticketTitle.trim().length > 0 && !createTicketMutation.isPending;

  const openTicketForm = () => {
    if (!test) return;
    setTicketTitle(buildDefaultTicketTitle(test));
    setTicketDescription(buildDefaultTicketDescription(test));
    setTicketResourceKey("");
    setShowTicketForm(true);
  };

  return (
    <Drawer
      open={Boolean(testId)}
      onClose={onClose}
      title={test?.title ?? "Test detail"}
      width={620}
    >
      {!test && detailQuery.isPending && <SkeletonText lines={6} />}

      {detailQuery.isError && !test && (
        <div className="integration-error-banner" role="alert">
          <CircleAlert size={17} />
          <span>{errorMessage(detailQuery.error, "Could not load test details.")}</span>
          <Button size="sm" onClick={() => void detailQuery.refetch()}>
            Retry
          </Button>
        </div>
      )}

      {test && (
        <div className="home-drawer">
          <div
            className="drawer-meta"
            style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6 }}
          >
            {statusMeta && <Badge tone={statusMeta.tone}>{statusMeta.label}</Badge>}
            <Badge tone="neutral">{providerLabel(test.provider, test.kind, providerNames)}</Badge>
            <Badge tone="neutral">{test.category}</Badge>
            {test.is_demo_only && <Badge tone="amber">Demo only (not audit proof)</Badge>}
            {test.sample_based && <Badge tone="amber">Sample data (not audit proof)</Badge>}
            {test.counts_as_proof && <Badge tone="green">Verified audit proof</Badge>}
          </div>

          <div style={{ display: "grid", gap: 6 }}>
            <p style={{ margin: 0, color: "var(--ink-2)", fontSize: "var(--text-sm)", lineHeight: 1.6 }}>
              {test.description}
            </p>
            {test.summary && (
              <p style={{ margin: 0, color: "var(--muted)", fontSize: "var(--text-xs)", lineHeight: 1.5 }}>
                Latest observation: {test.summary}
              </p>
            )}
          </div>

          <dl className="detail-list">
            <div>
              <dt>Mapped controls</dt>
              <dd>
                {test.controls.length > 0 ? (
                  <span style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                    {test.controls.map(control => (
                      <Badge key={`${control.framework}:${control.control_id}`} tone="neutral">
                        {frameworkShortLabel(control.framework)}: {control.control_id}
                      </Badge>
                    ))}
                  </span>
                ) : (
                  "None mapped"
                )}
              </dd>
            </div>
            <div>
              <dt>SLA window</dt>
              <dd>{test.sla_hours} hours</dd>
            </div>
            {test.stale_after_hours !== null && (
              <div>
                <dt>Stale after</dt>
                <dd>{test.stale_after_hours} hours</dd>
              </div>
            )}
            <div>
              <dt>Last evaluated</dt>
              <dd>{formatDateTime(test.last_run_at)}</dd>
            </div>
            <div>
              <dt>Entities</dt>
              <dd>
                {test.passing_count} passing, {test.failing_count} failing, {test.snoozed_count} snoozed (
                {test.total_count} total)
              </dd>
            </div>
          </dl>

          {test.kind === "vendor_check" && (
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--muted)" }}>
                Run this connector check live to capture a fresh evidence snapshot.
              </span>
              <Button
                size="sm"
                variant="primary"
                disabled={!canWrite || isRunningLive}
                loading={isRunningLive}
                title={canWrite ? "Run this check live" : "Requires evidence:write permission"}
                onClick={() => onRunSingleTest(test.id)}
              >
                <Play size={14} /> Run check
              </Button>
            </div>
          )}

          {canWrite && (
            <div style={{ display: "grid", gap: 8 }}>
              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
                <Button
                  size="sm"
                  onClick={() => (showTicketForm ? setShowTicketForm(false) : openTicketForm())}
                >
                  <Ticket size={14} /> Create remediation ticket
                </Button>
                <Button
                  size="sm"
                  loading={sendSlackAlertMutation.isPending}
                  disabled={sendSlackAlertMutation.isPending}
                  onClick={() => sendSlackAlertMutation.mutate()}
                >
                  <Bell size={14} /> Send Slack alert
                </Button>
              </div>
              {slackFeedback && (
                <div
                  role="status"
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    padding: "8px 12px",
                    border: `1px solid ${slackFeedback.delivered ? "var(--green)" : "var(--amber)"}`,
                    borderRadius: "var(--radius-sm)",
                    background: slackFeedback.delivered ? "var(--green-soft)" : "var(--amber-soft)",
                    color: slackFeedback.delivered ? "var(--green-ink)" : "var(--amber-ink)",
                    fontSize: "var(--text-xs)",
                  }}
                >
                  <span>
                    {slackFeedback.delivered
                      ? `Slack alert sent${slackFeedback.channel_id ? ` to channel ${slackFeedback.channel_id}` : ""}.`
                      : slackFeedback.reason || "Slack connector is not configured"}
                  </span>
                  {!slackFeedback.delivered && (
                    <Link
                      to="/integrations"
                      style={{ color: "inherit", fontWeight: 600, textDecoration: "underline" }}
                    >
                      Configure Slack
                    </Link>
                  )}
                </div>
              )}
            </div>
          )}

          <section className="request-section" aria-label="Remediation tickets">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <h3>Remediation tickets</h3>
              <Badge tone={openTicketsCount > 0 ? "blue" : "neutral"}>
                {tickets.length} tracked
              </Badge>
            </div>

            {ticketFeedback && (
              <div
                role="status"
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  padding: "8px 12px",
                  border: `1px solid ${ticketFeedback.external_synced ? "var(--green)" : "var(--line-strong)"}`,
                  borderRadius: "var(--radius-sm)",
                  background: ticketFeedback.external_synced ? "var(--green-soft)" : "var(--subtle)",
                  color: ticketFeedback.external_synced ? "var(--green-ink)" : "var(--ink-2)",
                  fontSize: "var(--text-xs)",
                }}
              >
                <span>
                  <code>{ticketFeedback.ticket.external_key}</code>: {ticketFeedback.sync_note}
                </span>
                {ticketFeedback.external_synced &&
                  isSafeExternalUrl(ticketFeedback.ticket.external_url) && (
                    <a
                      href={ticketFeedback.ticket.external_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 4,
                        color: "inherit",
                        fontWeight: 600,
                      }}
                    >
                      Open in Jira <ExternalLink size={12} />
                    </a>
                  )}
              </div>
            )}

            {canWrite && showTicketForm && (
              <form
                onSubmit={event => {
                  event.preventDefault();
                  if (canSubmitTicket) createTicketMutation.mutate();
                }}
                style={{
                  display: "grid",
                  gap: 10,
                  padding: 14,
                  border: "1px solid var(--line-strong)",
                  borderRadius: "var(--radius-md)",
                  background: "var(--subtle)",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <strong style={{ fontSize: "var(--text-sm)" }}>New remediation ticket</strong>
                  <Badge tone={test.is_demo_only || test.sample_based ? "amber" : "blue"}>
                    {test.is_demo_only || test.sample_based ? "Demo (internal only)" : "Jira or internal"}
                  </Badge>
                </div>
                <label style={{ display: "grid", gap: 4, fontSize: "var(--text-xs)", fontWeight: 600 }}>
                  Ticket title
                  <input
                    type="text"
                    required
                    maxLength={240}
                    value={ticketTitle}
                    onChange={event => setTicketTitle(event.target.value)}
                    style={{
                      width: "100%",
                      padding: "7px 10px",
                      border: "1px solid var(--line-strong)",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--surface)",
                      font: "inherit",
                      fontSize: "var(--text-sm)",
                    }}
                  />
                </label>
                {failingEntities.length > 0 && (
                  <label style={{ display: "grid", gap: 4, fontSize: "var(--text-xs)", fontWeight: 600 }}>
                    Affected entity (optional)
                    <select
                      value={ticketResourceKey}
                      onChange={event => setTicketResourceKey(event.target.value)}
                      style={{
                        width: "100%",
                        padding: "7px 10px",
                        border: "1px solid var(--line-strong)",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--surface)",
                        font: "inherit",
                        fontSize: "var(--text-sm)",
                      }}
                    >
                      <option value="">All failing entities on this test</option>
                      {failingEntities.map(entity => (
                        <option key={entity.resource_key} value={entity.resource_key}>
                          {entity.resource_label} ({entity.resource_key})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                <label style={{ display: "grid", gap: 4, fontSize: "var(--text-xs)", fontWeight: 600 }}>
                  Description and remediation steps
                  <textarea
                    rows={5}
                    maxLength={4000}
                    value={ticketDescription}
                    onChange={event => setTicketDescription(event.target.value)}
                    style={{
                      width: "100%",
                      padding: "8px 10px",
                      border: "1px solid var(--line-strong)",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--surface)",
                      font: "inherit",
                      fontSize: "var(--text-sm)",
                    }}
                  />
                </label>
                <span style={{ fontSize: "var(--text-xs)", color: "var(--muted)" }}>
                  {test.is_demo_only || test.sample_based
                    ? `Demo or sample test: this ticket is tracked internally in ${PRODUCT_NAME} and will not push to Jira.`
                    : `Syncs to Jira when the Jira connector is configured, or tracks internally as VST-... in ${PRODUCT_NAME}.`}
                </span>
                {createTicketMutation.isError && (
                  <p role="alert" style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--red)" }}>
                    {errorMessage(createTicketMutation.error, "Could not create remediation ticket.")}
                  </p>
                )}
                <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                  <Button type="button" size="sm" onClick={() => setShowTicketForm(false)}>
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    variant="primary"
                    disabled={!canSubmitTicket}
                    loading={createTicketMutation.isPending}
                  >
                    Submit ticket
                  </Button>
                </div>
              </form>
            )}

            {ticketsQuery.isPending ? (
              <SkeletonText lines={2} />
            ) : ticketsQuery.isError ? (
              <p className="quiet-empty">Remediation tickets could not be loaded right now.</p>
            ) : tickets.length === 0 ? (
              <p className="quiet-empty">No remediation tickets linked to this test yet.</p>
            ) : (
              <div style={{ display: "grid", gap: 8 }}>
                {tickets.map(ticket => {
                  const tStatus = TICKET_STATUS_META[ticket.status];
                  const hasJiraLink = ticket.external_synced && isSafeExternalUrl(ticket.external_url);
                  return (
                    <div
                      key={ticket.id}
                      style={{
                        display: "grid",
                        gap: 6,
                        padding: "10px 12px",
                        border: "1px solid var(--line)",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--surface)",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                        }}
                      >
                        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6 }}>
                          <code style={{ fontSize: "var(--text-xs)", fontWeight: 600 }}>
                            {ticket.external_key}
                          </code>
                          {ticket.external_synced ? (
                            <Badge tone="blue">Jira synced</Badge>
                          ) : ticket.is_demo ? (
                            <Badge tone="amber">Demo ticket</Badge>
                          ) : (
                            <Badge tone="neutral">Internal ({PRODUCT_NAME})</Badge>
                          )}
                        </div>
                        {canWrite ? (
                          <select
                            aria-label={`Status for ${ticket.external_key}`}
                            value={ticket.status}
                            disabled={
                              updatingTicketId === ticket.id && updateTicketStatusMutation.isPending
                            }
                            onChange={event =>
                              updateTicketStatusMutation.mutate({
                                ticketId: ticket.id,
                                status: event.target.value as RemediationTicketStatus,
                              })
                            }
                            style={{
                              padding: "4px 8px",
                              border: "1px solid var(--line-strong)",
                              borderRadius: "var(--radius-sm)",
                              background: "var(--subtle)",
                              color: "var(--ink)",
                              font: "inherit",
                              fontSize: "var(--text-xs)",
                            }}
                          >
                            {TICKET_STATUS_OPTIONS.map(opt => (
                              <option key={opt.value} value={opt.value}>
                                {opt.label}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <Badge tone={tStatus.tone}>{tStatus.label}</Badge>
                        )}
                      </div>
                      <strong style={{ fontSize: "var(--text-sm)", overflowWrap: "anywhere" }}>
                        {ticket.title}
                      </strong>
                      <div
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                          fontSize: "var(--text-xs)",
                          color: "var(--muted)",
                        }}
                      >
                        <span>
                          Created by {ticket.created_by_name} on {formatDateTime(ticket.created_at)}
                          {ticket.resource_key ? ` · ${ticket.resource_key}` : ""}
                        </span>
                        {hasJiraLink && (
                          <a
                            href={ticket.external_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 4,
                              color: "var(--accent-dark)",
                              fontWeight: 600,
                            }}
                          >
                            Open in Jira <ExternalLink size={12} />
                          </a>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="request-section" aria-label="Remediation steps">
            <h3>Remediation steps</h3>
            {test.remediation_steps.length > 0 ? (
              <ol
                style={{
                  margin: 0,
                  paddingLeft: 20,
                  display: "grid",
                  gap: 6,
                  fontSize: "var(--text-sm)",
                  color: "var(--ink-2)",
                  lineHeight: 1.55,
                }}
              >
                {test.remediation_steps.map((step, index) => (
                  <li key={index}>{step}</li>
                ))}
              </ol>
            ) : (
              <p className="quiet-empty">No remediation guidance recorded for this test.</p>
            )}
          </section>

          <section className="request-section" aria-label="Monitored entities">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <h3>Failing and monitored entities</h3>
              <Badge tone="neutral">{test.entities.length} shown</Badge>
            </div>

            {detailQuery.isPending && test.entities.length === 0 && <SkeletonText lines={3} />}

            {snoozingEntity && (
              <form
                onSubmit={event => {
                  event.preventDefault();
                  if (canSubmitSnooze) createExceptionMutation.mutate();
                }}
                style={{
                  display: "grid",
                  gap: 10,
                  padding: 14,
                  border: "1px solid var(--line-strong)",
                  borderRadius: "var(--radius-md)",
                  background: "var(--subtle)",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <strong style={{ fontSize: "var(--text-sm)" }}>
                    Snooze exception: {snoozingEntity.resource_label}
                  </strong>
                  <Badge tone="purple">Time-bound waiver</Badge>
                </div>
                <span style={{ fontSize: "var(--text-xs)", color: "var(--muted)" }}>
                  Resource key: <code>{snoozingEntity.resource_key}</code>
                </span>
                <label style={{ display: "grid", gap: 4, fontSize: "var(--text-xs)", fontWeight: 600 }}>
                  Reason (minimum 5 characters)
                  <textarea
                    rows={3}
                    minLength={5}
                    maxLength={1000}
                    required
                    placeholder="Explain why this entity is temporarily waived and what compensating control applies."
                    value={snoozeReason}
                    onChange={event => setSnoozeReason(event.target.value)}
                    style={{
                      width: "100%",
                      padding: "8px 10px",
                      border: "1px solid var(--line-strong)",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--surface)",
                      font: "inherit",
                      fontSize: "var(--text-sm)",
                    }}
                  />
                </label>
                <label style={{ display: "grid", gap: 4, fontSize: "var(--text-xs)", fontWeight: 600 }}>
                  Expires on (UTC end of day)
                  <input
                    type="date"
                    required
                    min={minExpiryDate}
                    max={maxExpiryDate}
                    value={snoozeExpiresDate}
                    onChange={event => setSnoozeExpiresDate(event.target.value)}
                    style={{
                      maxWidth: 220,
                      padding: "7px 10px",
                      border: "1px solid var(--line-strong)",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--surface)",
                      font: "inherit",
                      fontSize: "var(--text-sm)",
                    }}
                  />
                </label>
                {reasonTrimmedLength > 0 && reasonTrimmedLength < 5 && (
                  <p role="alert" style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--red)" }}>
                    Reason must be at least 5 characters.
                  </p>
                )}
                {createExceptionMutation.isError && (
                  <p role="alert" style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--red)" }}>
                    {errorMessage(createExceptionMutation.error, "Could not save exception.")}
                  </p>
                )}
                <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => {
                      setSnoozingEntity(null);
                      setSnoozeReason("");
                    }}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    variant="primary"
                    disabled={!canSubmitSnooze}
                    loading={createExceptionMutation.isPending}
                  >
                    Save snooze
                  </Button>
                </div>
              </form>
            )}

            {test.entities.length === 0 && !detailQuery.isPending ? (
              <p className="quiet-empty">No entities recorded for this test yet.</p>
            ) : (
              <div style={{ display: "grid", gap: 8 }}>
                {test.entities.map(entity => {
                  const entMeta = ENTITY_STATUS_META[entity.status];
                  const isTarget = snoozingEntity?.resource_key === entity.resource_key;
                  return (
                    <div
                      key={entity.resource_key}
                      style={{
                        display: "grid",
                        gap: 6,
                        padding: "10px 12px",
                        border: "1px solid var(--line)",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--surface)",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <div style={{ minWidth: 0 }}>
                          <strong style={{ display: "block", fontSize: "var(--text-sm)", overflowWrap: "anywhere" }}>
                            {entity.resource_label}
                          </strong>
                          <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                            {entity.resource_type} · <code>{entity.resource_key}</code>
                          </small>
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                          <Badge tone={entMeta.tone}>{entMeta.label}</Badge>
                          {entity.status === "failing" && (
                            <Button
                              size="sm"
                              disabled={!canWrite || isTarget}
                              title={canWrite ? "Create a time-bound snooze exception" : "Requires evidence:write permission"}
                              onClick={() => {
                                setSnoozingEntity(entity);
                                setSnoozeReason("");
                                setSnoozeExpiresDate(isoDateOffset(30));
                              }}
                            >
                              Snooze
                            </Button>
                          )}
                        </div>
                      </div>
                      {entity.reason && (
                        <p style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--ink-2)", lineHeight: 1.5 }}>
                          {entity.reason}
                        </p>
                      )}
                      {entity.status === "snoozed" && entity.exception && (
                        <p style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--muted)", lineHeight: 1.5 }}>
                          Snoozed until {formatDateTime(entity.exception.expires_at)} by{" "}
                          {entity.exception.created_by_name}: {entity.exception.reason}
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="request-section" aria-label="Snoozed exceptions">
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <h3>Snoozed exceptions</h3>
              <Badge tone={activeExceptions.length > 0 ? "purple" : "neutral"}>
                {activeExceptions.length} active
              </Badge>
            </div>

            {detailQuery.isPending ? (
              <SkeletonText lines={2} />
            ) : exceptions.length === 0 ? (
              <p className="quiet-empty">No active or historical exceptions recorded for this test.</p>
            ) : (
              <div style={{ display: "grid", gap: 8 }}>
                {activeExceptions.map(exc => (
                  <div
                    key={exc.id}
                    style={{
                      display: "grid",
                      gap: 6,
                      padding: "10px 12px",
                      border: "1px solid var(--line)",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--subtle)",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                      <strong style={{ fontSize: "var(--text-sm)", overflowWrap: "anywhere" }}>
                        {exc.resource_label}
                      </strong>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                        <Badge tone="purple">Active</Badge>
                        {canWrite && (
                          <Button
                            size="sm"
                            variant="danger"
                            loading={revokingId === exc.id && revokeExceptionMutation.isPending}
                            disabled={revokeExceptionMutation.isPending}
                            onClick={() => revokeExceptionMutation.mutate(exc.id)}
                          >
                            Revoke
                          </Button>
                        )}
                      </div>
                    </div>
                    <p style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--ink-2)", lineHeight: 1.5 }}>
                      {exc.reason}
                    </p>
                    <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                      Created by {exc.created_by_name} on {formatDateTime(exc.created_at)} · expires{" "}
                      {formatDateTime(exc.expires_at)}
                    </small>
                  </div>
                ))}

                {historicalExceptions.length > 0 && (
                  <details>
                    <summary style={{ cursor: "pointer", fontSize: "var(--text-xs)", color: "var(--muted)" }}>
                      Historical exceptions ({historicalExceptions.length})
                    </summary>
                    <div style={{ display: "grid", gap: 8, marginTop: 8 }}>
                      {historicalExceptions.map(exc => (
                        <div
                          key={exc.id}
                          style={{
                            display: "grid",
                            gap: 4,
                            padding: "8px 10px",
                            border: "1px solid var(--line)",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--surface)",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                            <strong style={{ fontSize: "var(--text-xs)" }}>{exc.resource_label}</strong>
                            <Badge tone={exc.is_revoked ? "neutral" : "amber"}>
                              {exc.is_revoked ? "Revoked" : "Expired"}
                            </Badge>
                          </div>
                          <p style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--muted)" }}>{exc.reason}</p>
                          <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                            {exc.is_revoked
                              ? `Revoked by ${exc.revoked_by_name ?? "operator"} on ${formatDateTime(exc.revoked_at)}`
                              : `Expired on ${formatDateTime(exc.expires_at)}`}
                          </small>
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </div>
            )}
          </section>

          {recentSnapshots.length > 0 && (
            <section className="request-section" aria-label="Recent evidence snapshots">
              <h3>Recent evidence snapshots</h3>
              <div style={{ display: "grid", gap: 6 }}>
                {recentSnapshots.slice(0, 6).map(snap => (
                  <div
                    key={snap.id}
                    style={{
                      display: "grid",
                      gap: 4,
                      padding: "8px 10px",
                      border: "1px solid var(--line)",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--surface)",
                      fontSize: "var(--text-xs)",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                      <strong>
                        {snap.control_id} · Snapshot {snap.id}
                      </strong>
                      <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                        <Badge tone={snap.is_demo ? "amber" : "neutral"}>
                          {snap.is_demo ? "Demo run" : "Non-demo run"}
                        </Badge>
                        <Badge tone={snap.status === "pass" ? "green" : snap.status === "fail" ? "red" : "amber"}>
                          {snap.status}
                        </Badge>
                      </div>
                    </div>
                    <span style={{ color: "var(--muted)" }}>
                      {formatDateTime(snap.checked_at)}
                      {snap.summary ? ` · ${snap.summary}` : ""}
                    </span>
                    {snap.evidence_sha256 && (
                      <code className="evidence-hash">sha256 {snap.evidence_sha256}</code>
                    )}
                  </div>
                ))}
              </div>
            </section>
          )}

          <div className="sticky-drawer-actions">
            <Button variant="primary" onClick={onClose}>
              Close
            </Button>
          </div>
        </div>
      )}
    </Drawer>
  );
}

type CustomTestDraft = {
  name: string;
  category: (typeof CUSTOM_TEST_CATEGORIES)[number];
  source: string;
  description: string;
};

const EMPTY_CUSTOM_TEST_DRAFT: CustomTestDraft = {
  name: "",
  category: "Access",
  source: "",
  description: "",
};

function CustomTestDefinitionsPanel({ canManage }: { canManage: boolean }) {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<CustomTest | null>(null);
  const [draft, setDraft] = useState<CustomTestDraft>(EMPTY_CUSTOM_TEST_DRAFT);
  const [deletingId, setDeletingId] = useState<number | null>(null);

  const customTestsQuery = useQuery({
    queryKey: programQueryKeys.customTests,
    queryFn: fetchCustomTests,
    retry: false,
  });

  const definitions = customTestsQuery.data?.tests ?? [];

  const openCreate = () => {
    setEditing(null);
    setDraft(EMPTY_CUSTOM_TEST_DRAFT);
    setModalOpen(true);
  };

  const openEdit = (item: CustomTest) => {
    setEditing(item);
    setDraft({
      name: item.name,
      category: item.category,
      source: item.source,
      description: item.description,
    });
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditing(null);
    setDraft(EMPTY_CUSTOM_TEST_DRAFT);
  };

  const saveMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        name: draft.name.trim(),
        category: draft.category,
        source: draft.source.trim(),
        description: draft.description.trim(),
      };
      return editing ? updateCustomTest(editing.id, payload) : createCustomTest(payload);
    },
    onSuccess: async result => {
      await queryClient.invalidateQueries({ queryKey: programQueryKeys.customTests });
      closeModal();
      toast.push({
        title: editing ? "Custom test updated" : "Custom test saved",
        body: `${result.test.name} is saved as a definition and remains Not run until backed by a registered check module.`,
        tone: "success",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not save custom test",
        body: errorMessage(error, "Check the fields and try again."),
        tone: "error",
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => {
      setDeletingId(id);
      return deleteCustomTest(id);
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: programQueryKeys.customTests });
      toast.push({
        title: "Custom test deleted",
        body: "The saved custom test definition was removed.",
        tone: "info",
      });
    },
    onError: error => {
      toast.push({
        title: "Could not delete custom test",
        body: errorMessage(error, "Please try again."),
        tone: "error",
      });
    },
    onSettled: () => setDeletingId(null),
  });

  return (
    <>
      <Panel
        title="Custom test definitions"
        defaultOpen={false}
        summary={
          customTestsQuery.isPending
            ? "Loading saved definitions..."
            : customTestsQuery.isError
              ? "Unavailable while offline"
              : `${definitions.length} saved definition${definitions.length === 1 ? "" : "s"} · specifications only`
        }
        badge={<Badge tone="neutral">Not run</Badge>}
      >
        <div style={{ display: "grid", gap: 14 }}>
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
            <p style={{ margin: 0, color: "var(--muted)", fontSize: "var(--text-sm)", maxWidth: "70ch" }}>
              Document organization-specific checks and target systems. Saved definitions stay marked Not run until a server check module executes them.
            </p>
            <Button
              size="sm"
              variant="primary"
              disabled={!canManage}
              title={canManage ? "Create a custom test definition" : "Requires custom_tests:write permission"}
              onClick={openCreate}
            >
              <Plus size={14} /> New custom test
            </Button>
          </div>

          {customTestsQuery.isPending ? (
            <SkeletonText lines={3} />
          ) : customTestsQuery.isError ? (
            <p className="quiet-empty">
              Custom test definitions could not be loaded right now.{" "}
              <button type="button" className="text-action" onClick={() => void customTestsQuery.refetch()}>
                Retry
              </button>
            </p>
          ) : definitions.length === 0 ? (
            <EmptyState
              icon={<SlidersHorizontal size={22} />}
              title="No custom test definitions yet"
              copy="Add a custom test definition to record manual or planned verification requirements alongside automated checks."
            />
          ) : (
            <div style={{ display: "grid", gap: 8 }}>
              {definitions.map(item => (
                <div
                  key={item.id}
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "flex-start",
                    justifyContent: "space-between",
                    gap: 10,
                    padding: "12px 14px",
                    border: "1px solid var(--line)",
                    borderRadius: "var(--radius-sm)",
                    background: "var(--surface)",
                  }}
                >
                  <div style={{ display: "grid", gap: 4, minWidth: 0, flex: "1 1 280px" }}>
                    <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 6 }}>
                      <strong style={{ fontSize: "var(--text-sm)" }}>{item.name}</strong>
                      <Badge tone="neutral">{item.category}</Badge>
                      <Badge tone="neutral">Not run</Badge>
                    </div>
                    {item.description && (
                      <p style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--ink-2)" }}>
                        {item.description}
                      </p>
                    )}
                    <small style={{ color: "var(--muted)", fontSize: "var(--text-xs)" }}>
                      {item.source ? `Source: ${item.source}` : "No source specified"}
                      {item.control_code ? ` · Control ${item.control_code}` : ""}
                      {item.owner_name ? ` · Owner: ${item.owner_name}` : ""}
                    </small>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    {canManage && item.can.edit.allowed && (
                      <Button size="sm" onClick={() => openEdit(item)}>
                        <Pencil size={13} /> Edit
                      </Button>
                    )}
                    {canManage && item.can.delete.allowed && (
                      <Button
                        size="sm"
                        variant="ghost"
                        loading={deletingId === item.id && deleteMutation.isPending}
                        onClick={() => deleteMutation.mutate(item.id)}
                        aria-label={`Delete ${item.name}`}
                      >
                        <Trash2 size={13} /> Delete
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </Panel>

      <Modal
        open={modalOpen}
        onClose={closeModal}
        title={editing ? "Edit custom test definition" : "New custom test definition"}
        description="Saved definitions document verification scope for your workspace and remain marked Not run."
        footer={
          <>
            <Button onClick={closeModal}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!draft.name.trim() || saveMutation.isPending}
              loading={saveMutation.isPending}
              onClick={() => saveMutation.mutate()}
            >
              {editing ? "Save changes" : "Create definition"}
            </Button>
          </>
        }
      >
        <div className="form-grid ws-form">
          <label className="span-2">
            Test name
            <input
              type="text"
              maxLength={200}
              required
              placeholder="Production database backups verified quarterly"
              value={draft.name}
              onChange={event => setDraft(current => ({ ...current, name: event.target.value }))}
            />
          </label>
          <label>
            Category
            <select
              value={draft.category}
              onChange={event =>
                setDraft(current => ({
                  ...current,
                  category: event.target.value as CustomTestDraft["category"],
                }))
              }
            >
              {CUSTOM_TEST_CATEGORIES.map(category => (
                <option key={category} value={category}>
                  {category}
                </option>
              ))}
            </select>
          </label>
          <label>
            Target system or source
            <input
              type="text"
              maxLength={200}
              placeholder="PostgreSQL production cluster"
              value={draft.source}
              onChange={event => setDraft(current => ({ ...current, source: event.target.value }))}
            />
          </label>
          <label className="span-2">
            Verification description
            <textarea
              rows={3}
              maxLength={2000}
              placeholder="Describe what evidence or procedure satisfies this check."
              value={draft.description}
              onChange={event => setDraft(current => ({ ...current, description: event.target.value }))}
            />
          </label>
        </div>
      </Modal>
    </>
  );
}

export function MonitoringPage() {
  return <Monitoring />;
}

function Monitoring() {
  const queryClient = useQueryClient();
  const toast = useToast();
  const { can } = usePermissions();
  const canWrite = can("evidence:write");
  const canManageCustomTests = can("custom_tests:write");

  const [live, setLive] = useState(true);
  // Only a refresh the person asked for shows a busy button; the 20 second
  // background refetch should not blank the control every time it runs.
  const [manualRefresh, setManualRefresh] = useState(false);

  // Unified tests triage state
  const [triageTab, setTriageTab] = useState<TriageTab>("all");
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [providerFilter, setProviderFilter] = useState<ProviderFilter>("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedTestId, setSelectedTestId] = useState<string | null>(null);

  const handleKindChange = (next: KindFilter) => {
    setKindFilter(next);
    if (next === "vendor_check" && providerFilter === "internal_monitor") {
      setProviderFilter("all");
    } else if (
      next === "internal_monitor" &&
      providerFilter !== "all" &&
      providerFilter !== "internal_monitor"
    ) {
      setProviderFilter("all");
    }
  };

  const handleProviderChange = (next: ProviderFilter) => {
    setProviderFilter(next);
    if (next === "internal_monitor" && kindFilter === "vendor_check") {
      setKindFilter("all");
    } else if (next !== "all" && next !== "internal_monitor" && kindFilter === "internal_monitor") {
      setKindFilter("all");
    }
  };

  // Live check run job state
  const [activeJob, setActiveJob] = useState<BackgroundJob | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (pollTimerRef.current !== null) {
        window.clearTimeout(pollTimerRef.current);
      }
    };
  }, []);

  const dashboardQuery = useQuery({
    queryKey: complianceQueryKeys.dashboard,
    queryFn: ({ signal }) => fetchComplianceDashboard({ signal }),
    ...(live ? { refetchInterval: 20_000 } : {}),
  });

  const testsQuery = useQuery({
    queryKey: testsEngineQueryKeys.list(),
    queryFn: () => fetchUnifiedTests(),
    retry: false,
    ...(live ? { refetchInterval: 20_000 } : {}),
  });

  const connectorsCatalogQuery = useQuery({
    queryKey: connectorsV2QueryKeys.catalog,
    queryFn: fetchConnectorsCatalog,
    retry: false,
    staleTime: 60_000,
  });

  const { data, isPending, isError, isFetching, refetch, dataUpdatedAt } = dashboardQuery;

  const invalidateMonitoringQueries = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: testsEngineQueryKeys.all }),
      queryClient.invalidateQueries({ queryKey: complianceQueryKeys.dashboard }),
    ]);
  }, [queryClient]);

  const pollJobUntilTerminal = useCallback(
    async (jobId: string, attemptsLeft: number) => {
      if (!mountedRef.current) return;
      try {
        const latest = await fetchJob(jobId);
        if (!mountedRef.current) return;
        setActiveJob(latest);

        if (latest.status === "succeeded") {
          setActiveJob(null);
          await invalidateMonitoringQueries();
          const recorded =
            typeof latest.result?.checks_recorded === "number" ? latest.result.checks_recorded : null;
          const hasErrors = Boolean(latest.result?.has_errors);
          toast.push({
            title: hasErrors ? "Live checks finished with errors" : "Live checks completed",
            body:
              recorded !== null
                ? `${recorded} check snapshot(s) recorded in the evidence database.`
                : "Updated test results are now loaded.",
            tone: hasErrors ? "warning" : "success",
          });
          return;
        }

        if (latest.status === "failed" || latest.status === "cancelled") {
          setActiveJob(null);
          await invalidateMonitoringQueries();
          toast.push({
            title: latest.status === "cancelled" ? "Live check run cancelled" : "Live check run failed",
            body: latest.error || "Check connector credentials and try again.",
            tone: "error",
          });
          return;
        }

        if (attemptsLeft <= 1) {
          setActiveJob(null);
          toast.push({
            title: "Live check run still in progress",
            body: "The background job is still running. Refresh in a moment to see finished snapshots.",
            tone: "info",
          });
          return;
        }

        pollTimerRef.current = window.setTimeout(() => {
          void pollJobUntilTerminal(jobId, attemptsLeft - 1);
        }, 1200);
      } catch (error) {
        if (!mountedRef.current) return;
        setActiveJob(null);
        toast.push({
          title: "Lost connection while polling check run",
          body: errorMessage(error, "Refresh the page to inspect updated snapshots."),
          tone: "warning",
        });
      }
    },
    [invalidateMonitoringQueries, toast],
  );

  const runLiveChecksMutation = useMutation({
    mutationFn: (testIds?: string[]) =>
      runUnifiedTests({ mode: "live", ...(testIds && testIds.length > 0 ? { test_ids: testIds } : {}) }),
    onSuccess: job => {
      if (!mountedRef.current) return;
      setActiveJob(job);
      if (job.status === "succeeded" || job.status === "failed" || job.status === "cancelled") {
        void pollJobUntilTerminal(job.id, 1);
        return;
      }
      pollTimerRef.current = window.setTimeout(() => {
        void pollJobUntilTerminal(job.id, 75);
      }, 900);
    },
    onError: error => {
      toast.push({
        title: "Could not start live checks",
        body: errorMessage(error, "Confirm connector access and try again."),
        tone: "error",
      });
    },
  });

  const isJobRunning =
    runLiveChecksMutation.isPending ||
    activeJob?.status === "queued" ||
    activeJob?.status === "running";

  const triggerLiveChecks = (testIds?: string[]) => {
    if (!canWrite || isJobRunning) return;
    runLiveChecksMutation.mutate(testIds);
  };

  const allTests = testsQuery.data?.tests ?? [];
  const summary = testsQuery.data?.summary;
  const testsById = useMemo(() => new Map(allTests.map(item => [item.id, item])), [allTests]);

  const providerNames = useMemo(() => {
    const names = new Map<string, string>(Object.entries(DEFAULT_PROVIDER_LABELS));
    for (const connector of connectorsCatalogQuery.data?.connectors ?? []) {
      names.set(connector.provider_id, connector.name);
    }
    return names;
  }, [connectorsCatalogQuery.data]);

  const providerFilterOptions = useMemo(() => {
    const seen = new Set<string>();
    const dynamicProviders: Array<{ value: string; label: string }> = [];
    for (const connector of connectorsCatalogQuery.data?.connectors ?? []) {
      if (!seen.has(connector.provider_id)) {
        seen.add(connector.provider_id);
        dynamicProviders.push({ value: connector.provider_id, label: connector.name });
      }
    }
    for (const item of allTests) {
      if (item.kind === "vendor_check" && item.provider && !seen.has(item.provider)) {
        seen.add(item.provider);
        dynamicProviders.push({
          value: item.provider,
          label: providerLabel(item.provider, item.kind, providerNames),
        });
      }
    }
    if (dynamicProviders.length === 0) {
      for (const fallbackId of ["aws", "entra", "okta", "gws", "github", "cloudflare", "jira", "slack"]) {
        dynamicProviders.push({
          value: fallbackId,
          label: providerLabel(fallbackId, "vendor_check", providerNames),
        });
      }
    }
    dynamicProviders.sort((a, b) => a.label.localeCompare(b.label));
    return [
      { value: "all", label: "All providers" },
      ...dynamicProviders,
      { value: "internal_monitor", label: "Internal monitors" },
    ];
  }, [allTests, connectorsCatalogQuery.data, providerNames]);

  const scopedTests = useMemo(
    () =>
      allTests.filter(item => {
        if (kindFilter !== "all" && item.kind !== kindFilter) return false;
        if (providerFilter === "all") return true;
        if (providerFilter === "internal_monitor") return item.kind === "internal_monitor";
        return item.provider === providerFilter;
      }),
    [allTests, kindFilter, providerFilter],
  );

  const tabCounts = useMemo(() => {
    const counts: Record<TriageTab, number> = {
      all: scopedTests.length,
      failing: 0,
      attention: 0,
      passing: 0,
      snoozed: 0,
      not_run: 0,
    };
    for (const item of scopedTests) {
      if (item.status === "failing") counts.failing += 1;
      else if (item.status === "check_failed" || item.status === "stale") counts.attention += 1;
      else if (item.status === "passing") counts.passing += 1;
      else if (item.status === "snoozed") counts.snoozed += 1;
      else counts.not_run += 1;
    }
    return counts;
  }, [scopedTests]);

  const vendorCount = useMemo(
    () => allTests.filter(item => item.kind === "vendor_check").length,
    [allTests],
  );
  const monitorCount = useMemo(
    () => allTests.filter(item => item.kind === "internal_monitor").length,
    [allTests],
  );

  const visibleTests = useMemo(() => {
    const needle = searchQuery.trim().toLowerCase();
    return scopedTests.filter(item => {
      if (!matchesTriage(item.status, triageTab)) return false;
      if (!needle) return true;
      const controlText = item.controls.map(c => `${c.framework} ${c.control_id}`).join(" ");
      const haystack =
        `${item.title} ${item.id} ${item.category} ${item.provider} ${providerLabel(item.provider, item.kind, providerNames)} ${item.summary} ${controlText}`.toLowerCase();
      return haystack.includes(needle);
    });
  }, [providerNames, scopedTests, searchQuery, triageTab]);

  const pagedTests = usePaged(visibleTests, 15, `${triageTab}|${kindFilter}|${providerFilter}|${searchQuery}`);

  const verifiedRuns = data?.recent_runs ?? [];
  const verifiedSnapshots = data?.recent_snapshots ?? [];
  const [resultFilter, setResultFilter] = useState("");
  const [controlFilter, setControlFilter] = useState("");
  const snapshots = verifiedSnapshots.filter(
    snapshot =>
      (!resultFilter || snapshot.status === resultFilter) &&
      (!controlFilter || snapshot.control_id.toLowerCase().includes(controlFilter.trim().toLowerCase())),
  );
  const demoRuns = verifiedRuns.filter(run => run.trigger === "demo").length;

  const refreshNow = () => {
    setManualRefresh(true);
    void Promise.allSettled([refetch(), testsQuery.refetch()]).finally(() => setManualRefresh(false));
  };

  const needsAttentionCount = summary ? summary.check_failed + summary.stale : 0;

  const testColumns: Array<DataColumn<UnifiedTest>> = useMemo(
    () => [
      {
        id: "title",
        header: "Test",
        sortValue: row => row.title,
        cell: row => (
          <div style={{ display: "grid", gap: 3 }}>
            <strong>{row.title}</strong>
            <small>{row.summary || row.category}</small>
          </div>
        ),
      },
      {
        id: "provider",
        header: "Source",
        sortValue: row => `${providerLabel(row.provider, row.kind, providerNames)} ${row.category}`,
        hideBelow: "sm",
        cell: row => (
          <div style={{ display: "grid", gap: 2 }}>
            <span>{providerLabel(row.provider, row.kind, providerNames)}</span>
            <small style={{ color: "var(--muted)" }}>{row.category}</small>
          </div>
        ),
      },
      {
        id: "controls",
        header: "Controls",
        hideBelow: "md",
        cell: row =>
          row.controls.length === 0 ? (
            <span style={{ color: "var(--muted)" }}>None</span>
          ) : (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
              {row.controls.slice(0, 3).map(control => (
                <Badge key={`${control.framework}:${control.control_id}`} tone="neutral">
                  {control.control_id}
                </Badge>
              ))}
              {row.controls.length > 3 && (
                <Badge tone="neutral">+{row.controls.length - 3}</Badge>
              )}
            </div>
          ),
      },
      {
        id: "status",
        header: "Status",
        sortValue: row => row.status,
        nowrap: true,
        cell: row => {
          const meta = STATUS_META[row.status];
          return (
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 4 }}>
              <Badge tone={meta.tone}>{meta.label}</Badge>
              {row.is_demo_only && <Badge tone="amber">Demo only</Badge>}
              {row.sample_based && <Badge tone="amber">Sample data</Badge>}
            </div>
          );
        },
      },
      {
        id: "entities",
        header: "Entities",
        align: "end",
        nowrap: true,
        sortValue: row => row.failing_count,
        cell: row => (
          <span style={{ fontVariantNumeric: "tabular-nums", fontSize: "var(--text-sm)" }}>
            {formatEntitySummary(row)}
          </span>
        ),
      },
      {
        id: "inspect",
        header: "",
        align: "end",
        nowrap: true,
        cell: row => (
          <Button
            size="sm"
            onClick={event => {
              event.stopPropagation();
              setSelectedTestId(row.id);
            }}
          >
            Inspect
          </Button>
        ),
      },
    ],
    [providerNames],
  );

  return (
    <Page className="monitoring-page">
      <PageHeader
        eyebrow="Continuous monitoring"
        title="Monitoring"
        description={
          demoSurfaces
            ? "Unified automated tests, recorded check runs, evidence snapshots, and local workspace activity."
            : "Unified automated tests, check runs, and immutable evidence snapshots recorded by the server."
        }
        actions={
          <>
            <div className="monitoring-live-switch">
              <Switch
                checked={live}
                onChange={setLive}
                label="Auto refresh"
                description={live ? "Every 20 seconds" : "Paused"}
              />
            </div>
            <Button
              variant="primary"
              onClick={() => triggerLiveChecks()}
              loading={isJobRunning}
              disabled={!canWrite || isJobRunning}
              title={canWrite ? "Execute live connector checks now" : "Requires evidence:write permission"}
            >
              <Play size={15} /> Run live checks
            </Button>
            <Button
              onClick={refreshNow}
              loading={manualRefresh && (isFetching || testsQuery.isFetching)}
              disabled={isFetching || testsQuery.isFetching}
            >
              <RefreshCw size={16} /> Refresh now
            </Button>
          </>
        }
      >
        <div className="overview-api-state">
          <Status state={isError ? "attention" : data ? "connected" : "draft"}>
            {isError ? "Monitoring API offline" : data ? "Monitoring API connected" : "Connecting"}
          </Status>
          <span>
            {live ? "Auto refresh every 20 seconds" : "Auto refresh paused"}
            {dataUpdatedAt > 0 && ` · updated ${new Date(dataUpdatedAt).toLocaleTimeString()}`}
          </span>
        </div>
      </PageHeader>

      {isJobRunning && (
        <div
          role="status"
          aria-live="polite"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            padding: "12px 16px",
            border: "1px solid var(--line-strong)",
            borderRadius: "var(--radius-md)",
            background: "var(--surface)",
            fontSize: "var(--text-sm)",
          }}
        >
          <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Activity size={16} />
            <strong>Live check run in progress</strong>
            {activeJob?.id && <span style={{ color: "var(--muted)" }}>Job {activeJob.id}</span>}
          </span>
          <Badge tone="blue">{activeJob?.status ?? "queued"}</Badge>
        </div>
      )}

      <div
        className="kpi-grid"
        style={{ gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))" }}
      >
        <KpiTile
          feature
          label="Total tests"
          value={
            testsQuery.isPending ? (
              <Skeleton width={54} height={34} />
            ) : summary ? (
              summary.total
            ) : (
              "-"
            )
          }
          icon={<SlidersHorizontal size={15} />}
          hint={
            summary
              ? `${summary.proof_count} verified as audit proof`
              : "Vendor checks and internal monitors"
          }
        />
        <KpiTile
          label="Passing"
          value={
            testsQuery.isPending ? (
              <Skeleton width={44} height={30} />
            ) : summary ? (
              summary.passing
            ) : (
              "-"
            )
          }
          icon={<CheckCircle2 size={15} />}
          hint="Fresh passing tests"
          tone="green"
        />
        <KpiTile
          label="Failing"
          value={
            testsQuery.isPending ? (
              <Skeleton width={44} height={30} />
            ) : summary ? (
              summary.failing
            ) : (
              "-"
            )
          }
          icon={<ShieldAlert size={15} />}
          hint="Active failing entities"
          tone="red"
        />
        <KpiTile
          label="Needs attention"
          value={
            testsQuery.isPending ? (
              <Skeleton width={44} height={30} />
            ) : summary ? (
              needsAttentionCount
            ) : (
              "-"
            )
          }
          icon={<CircleAlert size={15} />}
          hint="Collection errors and stale"
          tone="amber"
        />
        <KpiTile
          label="Snoozed"
          value={
            testsQuery.isPending ? (
              <Skeleton width={44} height={30} />
            ) : summary ? (
              summary.snoozed
            ) : (
              "-"
            )
          }
          icon={<Clock3 size={15} />}
          hint="Covered by active exceptions"
          tone="purple"
        />
      </div>

      <Card className="table-card">
        <header className="card-heading monitoring-stream__head">
          <div>
            <h2>
              Unified automated tests{" "}
              <InfoHint
                label={`Combines live vendor connector checks with internal ${PRODUCT_NAME} register monitors and active entity exceptions.`}
              />
            </h2>
            <p>
              Inspect passing, failing, stale, and snoozed controls across every registered check and internal monitor.
            </p>
          </div>
          {summary && (
            <Badge tone={summary.proof_count > 0 ? "green" : "neutral"}>
              {summary.proof_count} of {summary.total} audit proof
            </Badge>
          )}
        </header>

        {testsQuery.isError ? (
          <div style={{ padding: "16px 20px" }}>
            <div className="integration-error-banner" role="alert">
              <CircleAlert size={17} />
              <span>Unified automated tests could not be loaded right now.</span>
              <Button size="sm" onClick={() => void testsQuery.refetch()}>
                Retry
              </Button>
            </div>
          </div>
        ) : testsQuery.isPending ? (
          <div style={{ padding: "18px 20px" }}>
            <SkeletonText lines={5} />
          </div>
        ) : (
          <>
            <div style={{ padding: "8px 16px 0", borderBottom: "1px solid var(--line)" }}>
              <Tabs
                idPrefix="unified-tests-triage"
                active={triageTab}
                onChange={next => setTriageTab(next as TriageTab)}
                items={[
                  { id: "all", label: "All", count: tabCounts.all },
                  { id: "failing", label: "Failing", count: tabCounts.failing },
                  { id: "attention", label: "Needs attention", count: tabCounts.attention },
                  { id: "passing", label: "Passing", count: tabCounts.passing },
                  { id: "snoozed", label: "Snoozed", count: tabCounts.snoozed },
                  { id: "not_run", label: "Not run", count: tabCounts.not_run },
                ]}
              />
            </div>

            <div className="table-toolbar">
              <SegmentedControl<KindFilter>
                label="Filter by test source"
                value={kindFilter}
                onChange={handleKindChange}
                options={[
                  { id: "all", label: "All", count: allTests.length },
                  { id: "vendor_check", label: "Vendor checks", count: vendorCount },
                  { id: "internal_monitor", label: "Internal monitors", count: monitorCount },
                ]}
              />
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <span className="visually-hidden">Filter by provider</span>
                <select
                  aria-label="Filter by provider"
                  value={providerFilter}
                  onChange={event => handleProviderChange(event.target.value as ProviderFilter)}
                  style={{
                    height: 36,
                    padding: "0 10px",
                    border: "1px solid var(--line-strong)",
                    borderRadius: "var(--radius-sm)",
                    background: "var(--surface)",
                    color: "var(--ink)",
                    font: "inherit",
                    fontSize: "var(--text-sm)",
                  }}
                >
                  {providerFilterOptions.map(option => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </label>
              <SearchField
                value={searchQuery}
                onChange={setSearchQuery}
                placeholder="Search tests, providers, or controls"
              />
            </div>

            <DataTable
              caption="Unified automated tests"
              columns={testColumns}
              rows={pagedTests.pageItems}
              rowKey={row => row.id}
              onRowClick={row => setSelectedTestId(row.id)}
              empty={
                <EmptyState
                  icon={<ShieldCheck size={24} />}
                  title="No matching tests"
                  copy="Adjust the triage tab, test source, provider filter, or search query to see other tests."
                  action={
                    <Button
                      size="sm"
                      onClick={() => {
                        setTriageTab("all");
                        setKindFilter("all");
                        setProviderFilter("all");
                        setSearchQuery("");
                      }}
                    >
                      Reset filters
                    </Button>
                  }
                />
              }
              footer={
                <Pagination
                  page={pagedTests.page}
                  totalPages={pagedTests.totalPages}
                  from={pagedTests.from}
                  to={pagedTests.to}
                  total={pagedTests.total}
                  unit="tests"
                  onPageChange={pagedTests.setPage}
                />
              }
            />
          </>
        )}
      </Card>

      <CustomTestDefinitionsPanel canManage={canManageCustomTests} />

      <Panel
        title="Recorded runs and evidence snapshots"
        defaultOpen={true}
        summary={
          isPending
            ? "Loading evidence database..."
            : `${verifiedRuns.length} runs · ${data?.evidence_count ?? 0} snapshots`
        }
        badge={<Badge tone="green">Evidence database</Badge>}
      >
        <div style={{ display: "grid", gap: 16 }}>
          <div className={demoSurfaces ? "kpi-grid" : "kpi-grid kpi-grid--verified-only"}>
            <KpiTile
              label="Recorded check runs"
              value={isPending ? <Skeleton width={54} height={30} /> : verifiedRuns.length}
              icon={<Activity size={15} />}
              hint={
                isPending
                  ? "From the evidence database"
                  : verifiedRuns.length
                    ? `From the evidence database, ${demoRuns} of ${verifiedRuns.length} demo triggered`
                    : "None recorded in the evidence database"
              }
            />
            <KpiTile
              label="Evidence snapshots"
              value={isPending ? <Skeleton width={54} height={30} /> : (data?.evidence_count ?? 0)}
              icon={<FileClock size={15} />}
              hint="Immutable and hash referenced"
              tone="green"
            />
            <KpiTile
              label="Monitored controls"
              value={isPending ? <Skeleton width={54} height={30} /> : (data?.metrics.monitored_controls ?? 0)}
              icon={<ShieldCheck size={15} />}
              hint="Controls mapped to registered checks"
              tone="blue"
            />
            {demoSurfaces && <DemoStreamKpi />}
          </div>

          <div className={demoSurfaces ? "monitoring-layout" : "monitoring-layout monitoring-layout--verified-only"}>
            <Card className="monitoring-verified">
              <header className="card-heading">
                <div>
                  <h2>
                    Recorded backend activity{" "}
                    <InfoHint
                      label={
                        demoSurfaces
                          ? "These rows come from the append only evidence database, not demo state."
                          : "These rows come from the append only evidence database."
                      }
                    />
                  </h2>
                  <p>Check runs and evidence snapshots recorded by the Python pipeline.</p>
                </div>
                <Badge tone="green">Evidence database</Badge>
              </header>

              {isError && (
                <div className="integration-error-banner">
                  <CircleAlert size={17} />
                  <span>
                    {demoSurfaces
                      ? "The monitoring API did not respond. The demo stream below is unaffected."
                      : "The monitoring API did not respond."}
                  </span>
                  <Button size="sm" onClick={refreshNow} loading={manualRefresh && isFetching}>
                    Retry
                  </Button>
                </div>
              )}

              {isPending && !isError && (
                <div className="monitoring-loading">
                  <SkeletonText lines={4} />
                </div>
              )}

              {!isPending && !isError && verifiedRuns.length === 0 && verifiedSnapshots.length === 0 && (
                <EmptyState
                  icon={<Activity size={23} />}
                  title="No runs recorded yet"
                  copy={
                    demoSurfaces
                      ? "Run a demo check to record a labeled sample."
                      : "A run and its evidence snapshots appear here each time a registered check executes."
                  }
                  action={
                    demoSurfaces ? (
                      <Link to="/tests" className="button button--primary button--sm">
                        Open tests
                      </Link>
                    ) : null
                  }
                />
              )}

              {verifiedRuns.length > 0 && (
                <>
                  <h3 className="section-heading">Check runs</h3>
                  <EventTimeline
                    items={verifiedRuns.slice(0, 5).map(run => ({
                      id: `run-${run.id}`,
                      time: new Date(run.started_at).toLocaleString(),
                      title: `Run ${run.run_key}`,
                      meta: `${run.trigger} trigger · ${run.checks_completed} of ${run.checks_attempted} checks completed`,
                      tone:
                        run.status === "completed"
                          ? ("green" as const)
                          : run.status === "running"
                            ? ("blue" as const)
                            : ("amber" as const),
                      icon: <Activity size={15} />,
                    }))}
                  />
                </>
              )}

              {verifiedSnapshots.length > 0 && (
                <>
                  <h3 className="section-heading">Evidence snapshots</h3>
                  <div className="actions">
                    <label>
                      Result{" "}
                      <select value={resultFilter} onChange={event => setResultFilter(event.target.value)}>
                        <option value="">All results</option>
                        <option value="pass">Passing</option>
                        <option value="fail">Failing</option>
                        <option value="check_failed">Collection error</option>
                      </select>
                    </label>
                    <label>
                      Control ID{" "}
                      <input
                        type="search"
                        value={controlFilter}
                        onChange={event => setControlFilter(event.target.value)}
                      />
                    </label>
                  </div>
                  <p aria-live="polite">{snapshots.length} matching recent snapshots</p>
                  <EventTimeline
                    items={snapshots.map(snapshot => {
                      const matchedTest = testsById.get(snapshot.check_module);
                      return {
                        id: `snapshot-${snapshot.id}`,
                        time: new Date(snapshot.checked_at).toLocaleString(),
                        title: `${snapshot.control_id} · ${snapshot.check_module}`,
                        meta: (
                          <>
                            {snapshot.is_demo === true
                              ? "Demo run"
                              : snapshot.is_demo === false
                                ? "Non-demo run"
                                : "Run origin unavailable"}{" "}
                            · {snapshot.status}
                            {snapshot.review_due_at && (
                              <span>
                                {" "}
                                ·{" "}
                                {Date.parse(snapshot.checked_at) < Date.parse(snapshot.review_due_at)
                                  ? "Within review window at observation"
                                  : "Review overdue at observation"}{" "}
                                · due {new Date(snapshot.review_due_at).toLocaleString()}
                              </span>
                            )}
                            <br />
                            {snapshot.summary || "No summary recorded"}
                            <details>
                              <summary>Inspect record</summary>
                              <p>
                                Run {snapshot.run_id} · Snapshot {snapshot.id}
                              </p>
                              <code className="evidence-hash">sha256 {snapshot.evidence_sha256}</code>
                              {Boolean(snapshot.resource_findings?.length) && (
                                <>
                                  <strong>Affected resources (up to 50)</strong>
                                  <ul>
                                    {snapshot.resource_findings?.map((item, index) => (
                                      <li key={index}>
                                        {item.resource} · {item.reason}
                                      </li>
                                    ))}
                                  </ul>
                                </>
                              )}
                              {snapshot.error && <p>{snapshot.error}</p>}
                              {snapshot.status === "check_failed" && (
                                <p>Review the collection error and connector access before rerunning.</p>
                              )}
                              {snapshot.status === "fail" && matchedTest && matchedTest.remediation_steps[0] && (
                                <p>{matchedTest.remediation_steps[0]}</p>
                              )}
                              {matchedTest && (
                                <Button size="sm" onClick={() => setSelectedTestId(matchedTest.id)}>
                                  Inspect test and remediation
                                </Button>
                              )}
                            </details>
                            <ObservationNotes id={snapshot.id} />
                          </>
                        ),
                        tone:
                          snapshot.status === "pass"
                            ? ("green" as const)
                            : snapshot.status === "fail"
                              ? ("red" as const)
                              : ("amber" as const),
                        icon: <FileClock size={15} />,
                      };
                    })}
                  />
                </>
              )}
            </Card>

            {demoSurfaces && <DemoStream />}
          </div>
        </div>
      </Panel>

      <TestDetailDrawer
        testId={selectedTestId}
        fallbackTest={selectedTestId ? testsById.get(selectedTestId) : undefined}
        onClose={() => setSelectedTestId(null)}
        canWrite={canWrite}
        onRunSingleTest={id => triggerLiveChecks([id])}
        isRunningLive={isJobRunning}
        providerNames={providerNames}
      />
    </Page>
  );
}
