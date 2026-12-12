import { z } from "zod";

/**
 * Pieces of a control object that both API clients validate: the appstore
 * control (`/api/v1/controls`) and the catalog dashboard control
 * (`/api/dashboard`). They describe the same three facts, so one definition
 * keeps the two clients from drifting.
 *
 * Every field defaults to empty. A server that has not shipped multi-check
 * evidence or control monitors yet omits them, and the page must keep working
 * (and say nothing it cannot back) rather than refuse the whole response.
 */

/**
 * One check module mapped to a control. `registered` is false for a module the
 * catalog declares but no server code runs, which never counts as coverage.
 * `state` is the per-module result in whichever vocabulary the endpoint uses
 * (`pass`, `fail`, `check_failed`, `stale`, `not_monitored` on the dashboard;
 * the monitoring states on the control API), so it is kept as bounded text and
 * labelled by `checkStateLabel`, never trusted to be one fixed enum.
 * `demo` marks a result from a demo run, which proves nothing about a vendor.
 */
export const controlCheckSchema = z.object({
  module: z.string().min(1).max(160),
  registered: z.boolean(),
  state: z.string().min(1).max(40),
  checked_at: z.string().max(80).nullable(),
  summary: z.string().max(2000).nullable(),
  demo: z.boolean(),
});

/**
 * A control monitor: a rule evaluated over NullExpert's own records.
 * `sample_based` is true when any record it read is sample data, and such a
 * monitor, like an empty one (`no_data`), is not proof.
 */
export const controlMonitorSchema = z.object({
  id: z.string().min(1).max(160),
  title: z.string().max(300),
  status: z.enum(["passing", "failing", "no_data"]),
  sample_based: z.boolean(),
});

export const controlCheckModulesSchema = z.array(z.string().max(160)).max(150).default([]);
export const controlChecksSchema = z.array(controlCheckSchema).max(150).default([]);
export const controlMonitorsSchema = z.array(controlMonitorSchema).max(100).default([]);

export type ControlCheck = z.infer<typeof controlCheckSchema>;
export type ControlMonitor = z.infer<typeof controlMonitorSchema>;
