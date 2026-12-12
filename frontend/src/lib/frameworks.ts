import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { useSearchParams } from "react-router";
import { complianceQueryKeysV2, fetchControls, fetchFrameworks } from "./appApi";
import type { Control, Framework } from "./appApi";

/**
 * Framework helpers shared by every page that follows a framework.
 *
 * The API names a framework two ways. The org-namespaced row id
 * (`soc2::<org-id>`) is what `/api/v1/controls?framework_id=` filters on, and
 * the catalog id (`soc2`, `pci-dss-4`) is the prefix before `::`, which is what
 * `/api/dashboard?framework=`, readiness history, and every link a person can
 * share use. Nothing here names a particular framework except the SOC 2
 * category rule, which is a fact about that standard.
 */

/** The catalog id: the row id's prefix before `::`. A bare catalog id is returned unchanged. */
export function frameworkKey(id: string): string {
  return id.split("::")[0] ?? id;
}

/**
 * "SOC 2 Type II", "PCI DSS 4.0.1": the name a person reads. A version written
 * as prose (the SOC 2 catalog's is a sentence) is left off so the label stays
 * short enough for a switcher.
 */
export function frameworkLabel(framework: Pick<Framework, "name" | "version">): string {
  const version = framework.version.trim();
  return version.length > LABEL_VERSION_LIMIT ? framework.name.trim() : `${framework.name} ${version}`.trim();
}

const LABEL_VERSION_LIMIT = 16;

export function isSoc2(framework: { id: string } | null | undefined): boolean {
  return framework ? frameworkKey(framework.id) === "soc2" : false;
}

/*
 * Two questions, two rules. A framework's own id is never assumed: row ids are
 * namespaced per org ("pci-dss-4::<org-id>") and a workspace may map any mix of
 * frameworks, or none yet, so every default below comes from the list the API
 * returned.
 *
 *  - Is there a control library to show?  `control_total > 0`. A framework whose
 *    controls are all excluded still has controls to list (and to re-include),
 *    and the Controls page must not jump to another framework the moment the
 *    last applicable control is excluded.
 *  - Is there readiness to report?  `control_applicable > 0`. Readiness is the
 *    share of applicable controls that are ready, so a framework with every
 *    control excluded reads 0% of 0 and counts as not mapped on the dashboard.
 */
const hasControls = (item: Framework) => item.control_total > 0;
export const hasApplicableControls = (item: Framework) => item.control_applicable > 0;

/** The first framework with any controls loaded, excluded or not: where a control library starts. */
export function firstWithControls(frameworks: readonly Framework[]): Framework | null {
  return frameworks.find(hasControls) ?? null;
}

/**
 * The framework with the most applicable controls (ties keep API order): the
 * dashboard's default headline. One whose controls are all excluded is never
 * the headline on its own, and with none applicable there is no headline.
 */
export function largestWithApplicable(frameworks: readonly Framework[]): Framework | null {
  let best: Framework | null = null;
  for (const item of frameworks) {
    if (!hasApplicableControls(item)) continue;
    if (!best || item.control_applicable > best.control_applicable) best = item;
  }
  return best;
}

/* A per-viewer UI preference only: the catalog id of the last framework picked.
 * Never anything sensitive. Storage can be missing or throw (private windows,
 * blocked site data), so every access is guarded and the page works without it. */
const PREFERENCE_KEY = "nullexpert.ui.framework";

export function readFrameworkPreference(): string | null {
  try {
    const value = window.localStorage.getItem(PREFERENCE_KEY);
    return value && /^[a-z0-9._-]{1,40}$/i.test(value) ? value : null;
  } catch {
    return null;
  }
}

export function writeFrameworkPreference(key: string): void {
  try {
    window.localStorage.setItem(PREFERENCE_KEY, key);
  } catch {
    /* preference is optional */
  }
}

/**
 * The framework a page should show: the one requested (by catalog id or row
 * id), else the first with controls (`"first"`, for a control library) or the
 * one with the most applicable controls (`"largest"`, for a readiness
 * headline). An empty framework is never chosen on its own, and an unknown
 * request falls back rather than showing nothing.
 */
export function resolveFramework(
  frameworks: readonly Framework[], requested: string | null, fallback: "first" | "largest" = "first",
): Framework | null {
  if (requested) {
    const wanted = frameworkKey(requested);
    const match = frameworks.find(item => item.id === requested) ?? frameworks.find(item => frameworkKey(item.id) === wanted);
    if (match) return match;
  }
  return fallback === "largest" ? largestWithApplicable(frameworks) : firstWithControls(frameworks);
}

/**
 * Which framework a page follows, kept in the `framework` URL search param so a
 * view can be shared and survives a reload. The param holds the catalog id
 * ("soc2"), never the org-namespaced row id. Changing framework drops the
 * `control` param, because a control code belongs to one framework.
 *
 * `onlyApplicable` keeps only frameworks with at least one applicable control,
 * for a page that reports readiness: it then offers, and defaults to, only
 * frameworks that have readiness to report, and `framework` is null when none do.
 */
export function useFrameworkSelection({ onlyApplicable = false, fallback = "first" }: { onlyApplicable?: boolean; fallback?: "first" | "largest" } = {}) {
  const [params, setParams] = useSearchParams();
  const query = useQuery({ queryKey: complianceQueryKeysV2.frameworks, queryFn: fetchFrameworks });
  const listed = query.data?.frameworks;
  const frameworks = useMemo(
    () => (listed ?? []).filter(item => !onlyApplicable || hasApplicableControls(item)),
    [listed, onlyApplicable],
  );
  // The URL param wins (a shared link); the stored preference only fills in when
  // the URL names none.
  const requested = params.get("framework") ?? readFrameworkPreference();
  const framework = resolveFramework(frameworks, requested, fallback);

  const select = (next: Framework) => {
    writeFrameworkPreference(frameworkKey(next.id));
    setParams(current => {
    const updated = new URLSearchParams(current);
    updated.set("framework", frameworkKey(next.id));
    updated.delete("control");
    return updated;
    }, { replace: true });
  };

  return { query, frameworks, framework, select, params, setParams };
}

/** Controls of every framework in this org, for pickers that link a record to any control. */
export function useAllControls() {
  const frameworks = useQuery({ queryKey: complianceQueryKeysV2.frameworks, queryFn: fetchFrameworks });
  const controls = useQuery({ queryKey: complianceQueryKeysV2.controls, queryFn: () => fetchControls() });
  const rows = controls.data?.controls;
  const listed = frameworks.data?.frameworks;
  const groups = useMemo(() => groupControlsByFramework(rows ?? [], listed ?? []), [rows, listed]);
  return { controls, frameworks, groups };
}

export interface ControlGroup {
  /** The framework row id the controls carry. */
  id: string;
  label: string;
  controls: Control[];
}

const byCode = (a: Control, b: Control) => a.code.localeCompare(b.code, undefined, { numeric: true });

/**
 * Controls grouped under their framework, in the order the API lists the
 * frameworks, each group in natural code order (1.2.1 before 1.10.1, CC6.1
 * before CC6.10). A control whose framework was not listed still appears,
 * under its catalog id, so a failed frameworks request never hides controls.
 */
export function groupControlsByFramework(controls: readonly Control[], frameworks: readonly Framework[]): ControlGroup[] {
  const groups = new Map<string, ControlGroup>();
  for (const framework of frameworks) groups.set(framework.id, { id: framework.id, label: frameworkLabel(framework), controls: [] });
  for (const control of controls) {
    let group = groups.get(control.framework_id);
    if (!group) {
      group = { id: control.framework_id, label: frameworkKey(control.framework_id), controls: [] };
      groups.set(control.framework_id, group);
    }
    group.controls.push(control);
  }
  return [...groups.values()].filter(group => group.controls.length > 0)
    .map(group => ({ ...group, controls: [...group.controls].sort(byCode) }));
}

/* ----------------------------------------------------------- SOC 2 categories */

export const SOC2_CATEGORIES = [
  "Security", "Availability", "Processing integrity", "Confidentiality", "Privacy",
] as const;
export type Soc2Category = (typeof SOC2_CATEGORIES)[number];

/**
 * The Trust Services Category a SOC 2 criterion belongs to, from its code. The
 * prefix order matters: `CC` (Common Criteria, which are Security) before `C`
 * (Confidentiality), and `PI` (Processing integrity) before `P` (Privacy).
 */
export function soc2Category(code: string): Soc2Category | null {
  const value = code.trim().toUpperCase();
  if (value.startsWith("CC")) return "Security";
  if (value.startsWith("PI")) return "Processing integrity";
  if (value.startsWith("A")) return "Availability";
  if (value.startsWith("C")) return "Confidentiality";
  if (value.startsWith("P")) return "Privacy";
  return null;
}
