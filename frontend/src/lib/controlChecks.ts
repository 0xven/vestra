import type { Control } from "./appApi";
import type { ControlCheck } from "./controlSchemas";

/**
 * How a control's checks and monitors are read on the Controls page.
 *
 * Nothing here decides whether a control is proven; the server does, and sends
 * `readiness`. This only labels what the server reported, and refuses to make a
 * result look like more than it is: a module that is not registered is never
 * shown as covering the control, and a demo result is never shown as passing.
 */

type Tone = "green" | "red" | "amber" | "blue" | "neutral" | "purple";

const STATE_LABELS: Record<string, string> = {
  pass: "Passing",
  passing: "Passing",
  fail: "Failing",
  failing: "Failing",
  check_failed: "Check failed",
  stale: "Stale",
  not_monitored: "Not monitored",
  awaiting_first_run: "Awaiting first run",
  declared_only: "Declared, not registered",
  manual: "Manual",
  unknown: "Unknown",
};

const STATE_TONES: Record<string, Tone> = {
  pass: "green", passing: "green",
  fail: "red", failing: "red", check_failed: "red",
  stale: "amber", declared_only: "amber",
  not_monitored: "blue", awaiting_first_run: "blue",
};

/** A readable label for a per-module state, whichever vocabulary the endpoint used. */
export function checkStateLabel(state: string): string {
  const known = STATE_LABELS[state];
  if (known) return known;
  const spaced = state.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function checkStateTone(state: string): Tone {
  return STATE_TONES[state] ?? "neutral";
}

/** Every module mapped to the control, the first being the legacy `check_module`. */
export function controlModules(control: Pick<Control, "check_module" | "check_modules">): string[] {
  if (control.check_modules.length > 0) return control.check_modules;
  return control.check_module ? [control.check_module] : [];
}

/**
 * The control's checks. A server that reports them sends `checks` and that is
 * used as is. One that predates them sends only the module names, so each
 * module is listed from what the control does say: a single module takes the
 * control's own monitoring state, several modules say their individual result
 * is unknown rather than inventing one.
 */
export function effectiveChecks(
  control: Pick<Control, "check_module" | "check_modules" | "checks" | "monitoring_state">,
): ControlCheck[] {
  if (control.checks.length > 0) return control.checks;
  const modules = controlModules(control);
  const single = modules.length === 1;
  return modules.map(module => ({
    module,
    registered: control.monitoring_state !== "declared_only",
    state: single ? control.monitoring_state : "unknown",
    checked_at: null,
    summary: null,
    demo: false,
  }));
}
