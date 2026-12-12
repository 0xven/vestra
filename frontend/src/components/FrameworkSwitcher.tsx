import { useId } from "react";
import { frameworkKey, frameworkLabel } from "../lib/frameworks";
import type { Framework } from "../lib/appApi";
import { SegmentedControl } from "./ui";

/** Up to this many frameworks read best as segments; beyond it a menu keeps the header on one line. */
const SEGMENT_LIMIT = 4;

/**
 * Chooses which framework a page shows. Controlled: the page owns the value
 * (see `useFrameworkSelection`, which keeps it in the `framework` search param).
 * One framework is not a choice, so it renders as a plain label rather than a
 * control that does nothing.
 */
export function FrameworkSwitcher({ frameworks, value, onChange, label = "Framework" }: {
  frameworks: readonly Framework[];
  value: Framework | null;
  onChange: (framework: Framework) => void;
  label?: string;
}) {
  const selectId = useId();
  if (frameworks.length === 0) return null;

  const choose = (key: string) => {
    const next = frameworks.find(item => frameworkKey(item.id) === key);
    if (next) onChange(next);
  };
  const current = value ? frameworkKey(value.id) : "";

  if (frameworks.length === 1) {
    const only = frameworks[0]!;
    return <p className="framework-switcher framework-switcher--single">
      <span>{label}</span><strong>{frameworkLabel(only)}</strong>
    </p>;
  }

  if (frameworks.length <= SEGMENT_LIMIT) {
    return <div className="framework-switcher">
      <SegmentedControl label={label} value={current} onChange={choose}
        options={frameworks.map(item => ({ id: frameworkKey(item.id), label: frameworkLabel(item), count: item.control_total }))}/>
    </div>;
  }

  return <div className="framework-switcher framework-switcher--menu">
    <label htmlFor={selectId}>{label}</label>
    <select id={selectId} value={current} onChange={event => choose(event.target.value)}>
      {frameworks.map(item => <option key={item.id} value={frameworkKey(item.id)}>
        {frameworkLabel(item)} ({item.control_total} controls)
      </option>)}
    </select>
  </div>;
}
