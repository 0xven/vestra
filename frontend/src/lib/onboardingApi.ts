/**
 * Typed client for the workspace onboarding checklist (`src/appstore/onboarding.py`).
 *
 * Every response is validated with Zod before reaching a component so schema drift
 * fails cleanly at the API boundary.
 */

import { z } from "zod";
import { request } from "./appApi";

export const onboardingStepSchema = z.object({
  id: z.string().min(1).max(80),
  title: z.string().min(1).max(200),
  description: z.string().max(500),
  completed: z.boolean(),
  cta_label: z.string().min(1).max(80),
  href: z.string().min(1).max(200),
  detail: z.string().max(400),
});

export const onboardingStatusSchema = z.object({
  completed_count: z.number().int().nonnegative(),
  total_count: z.number().int().positive(),
  percent: z.number().int().min(0).max(100),
  all_complete: z.boolean(),
  dismissed: z.boolean(),
  dismissed_at: z.string().max(64).nullable(),
  has_demo_only_runs: z.boolean(),
  steps: z.array(onboardingStepSchema).max(20),
});

export type OnboardingStep = z.infer<typeof onboardingStepSchema>;
export type OnboardingStatus = z.infer<typeof onboardingStatusSchema>;

export const onboardingQueryKeys = Object.freeze({
  status: ["app", "onboarding"] as const,
});

export const fetchOnboardingStatus = () =>
  request("/onboarding", "GET", onboardingStatusSchema);

export const dismissOnboarding = () =>
  request("/onboarding/dismiss", "POST", onboardingStatusSchema, {});

export const restoreOnboarding = () =>
  request("/onboarding/restore", "POST", onboardingStatusSchema, {});
