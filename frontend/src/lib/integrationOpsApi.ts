/**
 * Typed client for Vestra Integration Operations:
 * - GET  /api/v1/integrations/schedules
 * - PUT  /api/v1/integrations/schedules/{provider}
 * - GET  /api/v1/integrations/webhooks
 * - POST /api/v1/integrations/webhooks
 * - POST /api/v1/integrations/webhooks/{webhook_id}/revoke
 * - GET  /api/v1/integrations/webhooks/deliveries
 * - GET  /api/v1/remediation-tickets
 * - POST /api/v1/remediation-tickets
 * - PATCH /api/v1/remediation-tickets/{ticket_id}
 * - POST /api/v1/integrations/alerts/slack
 *
 * Kept separate from `appApi.ts` to protect the entry bundle budget.
 */

import { z } from "zod";
import { request } from "./appApi";

export const syncCadenceSchema = z.enum(["manual", "hourly", "every_6h", "daily"]);
export const remediationTicketStatusSchema = z.enum(["open", "in_progress", "resolved", "dismissed"]);
export const alertSeveritySchema = z.enum(["info", "warning", "high", "critical"]);

const integrationScheduleSchema = z.object({
  provider_id: z.string().min(1).max(80),
  cadence: syncCadenceSchema,
  enabled: z.boolean(),
  alert_on_failure: z.boolean(),
  last_run_at: z.string().max(80).nullable(),
  next_run_at: z.string().max(80).nullable(),
  updated_by_user_id: z.string().max(120).nullable(),
  updated_at: z.string().max(80),
});

const integrationSchedulesResponseSchema = z.object({
  schedules: z.array(integrationScheduleSchema).max(200),
});

const integrationScheduleEnvelopeSchema = z.object({
  schedule: integrationScheduleSchema,
});

const integrationWebhookSchema = z.object({
  id: z.string().min(1).max(120),
  provider_id: z.string().min(1).max(80),
  label: z.string().min(1).max(200),
  secret_hint: z.string().max(16),
  active: z.boolean(),
  event_count: z.number().int().nonnegative(),
  last_received_at: z.string().max(80).nullable(),
  created_by_user_id: z.string().max(120).nullable(),
  created_at: z.string().max(80),
  revoked_at: z.string().max(80).nullable(),
  ingest_path: z.string().min(1).max(240),
});

const integrationWebhooksResponseSchema = z.object({
  webhooks: z.array(integrationWebhookSchema).max(200),
});

const createWebhookResponseSchema = z.object({
  webhook: integrationWebhookSchema,
  secret: z.string().min(1).max(240),
  ingest_path: z.string().min(1).max(240),
  verification: z.object({
    secret_header: z.string().max(120),
    signature_header: z.string().max(120),
    signature_format: z.string().max(240),
  }),
});

const revokeWebhookResponseSchema = z.object({
  webhook: integrationWebhookSchema,
});

const webhookDeliverySchema = z.object({
  id: z.number().int().nonnegative(),
  webhook_id: z.string().min(1).max(120),
  provider_id: z.string().min(1).max(80),
  event_type: z.string().min(1).max(160),
  signature_valid: z.boolean(),
  status: z.string().min(1).max(60),
  summary: z.string().max(500),
  received_at: z.string().max(80),
});

const webhookDeliveriesResponseSchema = z.object({
  deliveries: z.array(webhookDeliverySchema).max(200),
});

const remediationTicketSchema = z.object({
  id: z.string().min(1).max(120),
  test_id: z.string().min(1).max(200),
  resource_key: z.string().max(240),
  provider: z.string().min(1).max(40),
  external_key: z.string().min(1).max(120),
  external_url: z.string().max(500),
  external_synced: z.boolean(),
  title: z.string().min(1).max(240),
  status: remediationTicketStatusSchema,
  is_demo: z.boolean(),
  created_by_user_id: z.string().max(120).nullable(),
  created_by_name: z.string().max(160),
  created_at: z.string().max(80),
  updated_at: z.string().max(80),
  sync_note: z.string().max(400).optional(),
});

const remediationTicketsResponseSchema = z.object({
  tickets: z.array(remediationTicketSchema).max(500),
});

const createRemediationTicketResponseSchema = z.object({
  ticket: remediationTicketSchema,
  external_synced: z.boolean(),
  sync_note: z.string().max(400),
});

const updateRemediationTicketResponseSchema = z.object({
  ticket: remediationTicketSchema,
});

const slackAlertResultSchema = z.object({
  delivered: z.boolean(),
  provider: z.string().max(40),
  severity: alertSeveritySchema,
  title: z.string().max(200),
  reason: z.string().max(500),
  channel_id: z.string().max(120).optional(),
  ts: z.string().max(80).optional(),
  link_url: z.string().max(500).optional(),
});

const sendSlackAlertResponseSchema = z.object({
  alert: slackAlertResultSchema,
});

export type SyncCadence = z.infer<typeof syncCadenceSchema>;
export type RemediationTicketStatus = z.infer<typeof remediationTicketStatusSchema>;
export type AlertSeverity = z.infer<typeof alertSeveritySchema>;
export type IntegrationSchedule = z.infer<typeof integrationScheduleSchema>;
export type IntegrationWebhook = z.infer<typeof integrationWebhookSchema>;
export type CreateWebhookResponse = z.infer<typeof createWebhookResponseSchema>;
export type WebhookDelivery = z.infer<typeof webhookDeliverySchema>;
export type RemediationTicket = z.infer<typeof remediationTicketSchema>;
export type CreateRemediationTicketResponse = z.infer<typeof createRemediationTicketResponseSchema>;
export type SlackAlertResult = z.infer<typeof slackAlertResultSchema>;

export interface SaveIntegrationSchedulePayload {
  cadence: SyncCadence;
  enabled: boolean;
  alert_on_failure: boolean;
}

export interface CreateIntegrationWebhookPayload {
  provider_id: string;
  label: string;
}

export interface CreateRemediationTicketPayload {
  test_id: string;
  title: string;
  description?: string;
  resource_key?: string;
  provider?: "jira" | "vestra";
  is_demo?: boolean;
}

export interface SendSlackAlertPayload {
  title: string;
  summary: string;
  severity?: AlertSeverity;
}

export const SYNC_CADENCE_LABELS: Record<SyncCadence, string> = {
  manual: "Manual",
  hourly: "Hourly",
  every_6h: "Every 6 hours",
  daily: "Daily",
};

export const SYNC_CADENCE_OPTIONS: Array<{ value: SyncCadence; label: string }> = [
  { value: "manual", label: "Manual" },
  { value: "hourly", label: "Hourly" },
  { value: "every_6h", label: "Every 6 hours" },
  { value: "daily", label: "Daily" },
];

export const integrationOpsQueryKeys = Object.freeze({
  schedules: ["app", "integrations", "schedules"] as const,
  webhooks: ["app", "integrations", "webhooks"] as const,
  deliveries: (limit = 50) => ["app", "integrations", "webhooks", "deliveries", limit] as const,
  tickets: (testId?: string) =>
    testId
      ? (["app", "remediation-tickets", testId] as const)
      : (["app", "remediation-tickets"] as const),
});

export const fetchIntegrationSchedules = () =>
  request("/integrations/schedules", "GET", integrationSchedulesResponseSchema);

export const saveIntegrationSchedule = (provider: string, body: SaveIntegrationSchedulePayload) =>
  request(
    `/integrations/schedules/${encodeURIComponent(provider)}`,
    "PUT",
    integrationScheduleEnvelopeSchema,
    body,
  );

export const fetchIntegrationWebhooks = () =>
  request("/integrations/webhooks", "GET", integrationWebhooksResponseSchema);

export const createIntegrationWebhook = (body: CreateIntegrationWebhookPayload) =>
  request("/integrations/webhooks", "POST", createWebhookResponseSchema, body);

export const revokeIntegrationWebhook = (webhookId: string) =>
  request(
    `/integrations/webhooks/${encodeURIComponent(webhookId)}/revoke`,
    "POST",
    revokeWebhookResponseSchema,
    {},
  );

export const fetchWebhookDeliveries = (limit?: number) =>
  request(
    `/integrations/webhooks/deliveries${limit !== undefined ? `?limit=${encodeURIComponent(String(limit))}` : ""}`,
    "GET",
    webhookDeliveriesResponseSchema,
  );

export const fetchRemediationTickets = (testId?: string) =>
  request(
    `/remediation-tickets${testId ? `?test_id=${encodeURIComponent(testId)}` : ""}`,
    "GET",
    remediationTicketsResponseSchema,
  );

export const createRemediationTicket = (payload: CreateRemediationTicketPayload) =>
  request("/remediation-tickets", "POST", createRemediationTicketResponseSchema, payload);

export const updateRemediationTicketStatus = (
  ticketId: string,
  status: RemediationTicketStatus,
) =>
  request(
    `/remediation-tickets/${encodeURIComponent(ticketId)}`,
    "PATCH",
    updateRemediationTicketResponseSchema,
    { status },
  );

export const sendSlackAlert = (payload: SendSlackAlertPayload) =>
  request("/integrations/alerts/slack", "POST", sendSlackAlertResponseSchema, payload);
