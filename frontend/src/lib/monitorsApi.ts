import { z } from "zod";
import { request } from "./appApi";

/** Control monitors (workstream G, docs/design/specs/2026-10-24-soc2-platform.md, D4). */

export const MONITOR_STATUSES = ["passing", "failing", "no_data"] as const;

const failingItemSchema = z.object({
  kind: z.string(),
  id: z.string(),
  label: z.string(),
  reason: z.string(),
});

export const monitorSchema = z.object({
  id: z.string(),
  title: z.string(),
  description: z.string(),
  rationale: z.string(),
  criteria: z.record(z.string(), z.array(z.string())),
  status: z.enum(MONITOR_STATUSES),
  population: z.number().int().nonnegative(),
  failing: z.array(failingItemSchema).max(50),
  failing_count: z.number().int().nonnegative(),
  sample_based: z.boolean(),
  evaluated_at: z.string(),
});

export type Monitor = z.infer<typeof monitorSchema>;
export type MonitorFailingItem = z.infer<typeof failingItemSchema>;

export const monitorQueryKeys = Object.freeze({ list: ["monitors"] as const });

export const fetchMonitors = () =>
  request("/monitors", "GET", z.object({
    monitors: z.array(monitorSchema).max(200),
    evaluated_at: z.string().nullable(),
  }));

export const FRAMEWORK_LABELS: Record<string, string> = { soc2: "SOC 2", "pci-dss-4": "PCI DSS 4.0.1" };
export const STATUS_LABELS: Record<Monitor["status"], string> = {
  passing: "Passing", failing: "Failing", no_data: "No data",
};
