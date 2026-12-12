/**
 * Typed client for the self-service Connectors v2 API:
 * - GET /api/v1/connectors/catalog
 * - POST /api/v1/connectors/{provider}/test
 * - POST /api/v1/connectors/{provider}/sync
 *
 * Keeps connector setup schemas, read-only connection diagnostics, and live
 * per-provider sync separated from `appApi.ts` to protect the entry bundle budget.
 */

import { z } from "zod";
import { request } from "./appApi";

const connectorStateSchema = z.enum([
  "declared_only",
  "registered",
  "configured",
  "verified",
  "check_failed",
]);

const connectorConfigFieldSchema = z.object({
  name: z.string().min(1).max(80),
  label: z.string().min(1).max(160),
  placeholder: z.string().max(240),
  required: z.boolean(),
  help_text: z.string().max(600),
});

const connectorSecretFieldSchema = z.object({
  name: z.string().min(1).max(80),
  label: z.string().min(1).max(160),
  placeholder: z.string().max(240),
  help_text: z.string().max(600),
});

const connectorCheckCountsSchema = z.object({
  total: z.number().int().nonnegative(),
  monitored: z.number().int().nonnegative(),
  passing: z.number().int().nonnegative(),
  failing: z.number().int().nonnegative(),
  errored: z.number().int().nonnegative(),
});

const connectorCatalogItemSchema = z.object({
  provider_id: z.string().min(1).max(80),
  name: z.string().min(1).max(160),
  category: z.string().min(1).max(160),
  auth_kind: z.string().min(1).max(80),
  summary: z.string().max(1000),
  docs_url: z.string().url().startsWith("https://"),
  required_scopes: z.array(z.string().max(160)).max(60),
  setup_steps: z.array(z.string().max(600)).max(20),
  config_fields: z.array(connectorConfigFieldSchema).max(20),
  secret_fields: z.array(connectorSecretFieldSchema).max(10),
  check_modules: z.array(z.string().max(120)).max(150),
  configured: z.boolean(),
  state: connectorStateSchema,
  config: z.record(z.string(), z.unknown()),
  secret_set: z.boolean(),
  secret_hint: z.string().max(16).nullable(),
  last_tested_at: z.string().max(80).nullable(),
  last_test_ok: z.boolean().nullable(),
  last_test_error: z.string().max(1000).nullable(),
  last_sync_at: z.string().max(80).nullable(),
  key_version: z.number().int().nonnegative(),
  check_counts: connectorCheckCountsSchema,
  last_real_check_at: z.string().max(80).nullable(),
});

const connectorsCatalogResponseSchema = z.object({
  connectors: z.array(connectorCatalogItemSchema).max(200),
  total_live_providers: z.number().int().nonnegative(),
  total_registered_checks: z.number().int().nonnegative(),
});

const connectorTestResultSchema = z.object({
  ok: z.boolean(),
  provider: z.string().min(1).max(80),
  checked_at: z.string().min(1).max(80),
  latency_ms: z.number().int().nonnegative(),
  message: z.string().max(1000),
  error: z.string().max(1000).nullable(),
  details: z.record(z.string(), z.unknown()),
});

const connectorTestResponseSchema = z.object({
  test: connectorTestResultSchema,
  tested_saved_credentials: z.boolean(),
});

const connectorSyncModeSchema = z.enum(["live", "demo"]);

const connectorSyncRunSchema = z.object({
  id: z.number().int().nonnegative(),
  run_key: z.string().min(1).max(200),
  started_at: z.string().min(1).max(80),
}).passthrough();

const connectorSyncResultRowSchema = z.object({
  control_id: z.string().min(1).max(120),
  check_module: z.string().min(1).max(160),
  status: z.enum(["pass", "fail", "check_failed"]),
  checked_at: z.string().min(1).max(80),
  error: z.string().max(2000).nullable(),
  summary: z.string().max(2000),
}).passthrough();

const connectorSyncResponseSchema = z.object({
  provider: z.string().min(1).max(80),
  mode: connectorSyncModeSchema,
  is_demo: z.boolean(),
  run: connectorSyncRunSchema.nullable(),
  has_errors: z.boolean(),
  snapshots_recorded: z.number().int().nonnegative(),
  check_modules: z.array(z.string().max(160)).max(150),
  counts: z.object({
    pass: z.number().int().nonnegative(),
    fail: z.number().int().nonnegative(),
    check_failed: z.number().int().nonnegative(),
  }),
  results: z.array(connectorSyncResultRowSchema).max(500),
});

export type ConnectorCatalogState = z.infer<typeof connectorStateSchema>;
export type ConnectorConfigField = z.infer<typeof connectorConfigFieldSchema>;
export type ConnectorSecretField = z.infer<typeof connectorSecretFieldSchema>;
export type ConnectorCheckCounts = z.infer<typeof connectorCheckCountsSchema>;
export type ConnectorCatalogItem = z.infer<typeof connectorCatalogItemSchema>;
export type ConnectorsCatalogResponse = z.infer<typeof connectorsCatalogResponseSchema>;
export type ConnectorTestResult = z.infer<typeof connectorTestResultSchema>;
export type ConnectorTestResponse = z.infer<typeof connectorTestResponseSchema>;
export type ConnectorSyncMode = z.infer<typeof connectorSyncModeSchema>;
export type ConnectorSyncResultRow = z.infer<typeof connectorSyncResultRowSchema>;
export type ConnectorSyncResponse = z.infer<typeof connectorSyncResponseSchema>;

export interface TestConnectorBody {
  config?: Record<string, string>;
  secret?: string;
}

export const connectorsV2QueryKeys = Object.freeze({
  catalog: ["app", "connectors", "catalog"] as const,
});

export const LIVE_CONNECTOR_STATE_LABEL: Record<ConnectorCatalogState, string> = {
  declared_only: "Declared only",
  registered: "Registered",
  configured: "Configured",
  verified: "Verified",
  check_failed: "Check failed",
};

export const LIVE_CONNECTOR_STATE_TONE: Record<
  ConnectorCatalogState,
  "neutral" | "amber" | "green" | "red" | "blue"
> = {
  declared_only: "neutral",
  registered: "neutral",
  configured: "amber",
  verified: "green",
  check_failed: "red",
};

export function formatConnectorTimestamp(value: string | null | undefined): string {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
      });
}

export const fetchConnectorsCatalog = () =>
  request("/connectors/catalog", "GET", connectorsCatalogResponseSchema);

export const testConnectorConnection = (provider: string, body?: TestConnectorBody) =>
  request(
    `/connectors/${encodeURIComponent(provider)}/test`,
    "POST",
    connectorTestResponseSchema,
    body ?? {},
  );

export const syncConnectorNow = (provider: string, mode: ConnectorSyncMode = "live") =>
  request(
    `/connectors/${encodeURIComponent(provider)}/sync`,
    "POST",
    connectorSyncResponseSchema,
    { mode },
  );
