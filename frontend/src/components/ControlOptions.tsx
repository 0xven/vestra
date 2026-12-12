import type { ControlGroup } from "../lib/frameworks";

/**
 * The `<option>` list for a "choose a control" select: controls of every
 * framework, grouped and labelled by framework so a SOC 2 criterion and a PCI
 * requirement are never confused. Render inside a `<select>`, after any
 * placeholder option. `exclude` hides controls already linked.
 */
export function ControlOptions({ groups, exclude = [] }: {
  groups: readonly ControlGroup[];
  exclude?: readonly string[];
}) {
  return <>
    {groups.map(group => {
      const available = group.controls.filter(control => !exclude.includes(control.id));
      if (available.length === 0) return null;
      return <optgroup key={group.id} label={group.label}>
        {available.map(control => <option key={control.id} value={control.id}>
          {control.code} {control.title.slice(0, 60)}
        </option>)}
      </optgroup>;
    })}
  </>;
}
