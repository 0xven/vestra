import { useId, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import clsx from "clsx";
import { useMutation } from "@tanstack/react-query";
import { CircleAlert, Download } from "lucide-react";
import {
  AppApiError, importPeopleCsv, PERSON_IMPORT_COLUMNS, PERSON_IMPORT_MAX_BYTES, PERSON_IMPORT_MAX_REQUEST_BYTES,
  PERSON_IMPORT_MAX_ROWS, personImportFromError,
} from "../lib/appApi";
import type { PersonImport, PersonImportRow } from "../lib/appApi";
import { Badge, Button, Modal, SegmentedControl } from "./ui";

/** A header-only file, so the columns are spelled the way the import reads them. */
const TEMPLATE_HREF = `data:text/csv;charset=utf-8,${encodeURIComponent(`${PERSON_IMPORT_COLUMNS.join(",")}\r\n`)}`;

const ACTION_LABELS: Record<PersonImportRow["action"], string> = {
  create: "New", update: "Update", skip: "Skip", error: "Error",
};
const ACTION_TONES = { create: "green", update: "blue", skip: "neutral", error: "red" } as const;

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;

/** The one sentence a screen reader hears when a check finishes, counted by the server. */
export function importSummary(result: PersonImport) {
  const { totals } = result;
  const parts = [
    `${totals.create} new`, plural(totals.update, "update", "updates"), `${totals.skip} skipped`,
    plural(totals.error, "error", "errors"),
  ];
  return `${plural(totals.rows, "row", "rows")} checked: ${parts.join(", ")}.`;
}

const importLabel = (count: number) =>
  count === 0 ? "Nothing to import" : count === 1 ? "Import 1 person" : `Import ${count} people`;

export function PersonnelImportDialog({ open, onClose, onImported }: {
  open: boolean;
  onClose: () => void;
  onImported: (result: PersonImport) => void;
}) {
  const [file, setFile] = useState<{ name: string; text: string } | null>(null);
  const [updateExisting, setUpdateExisting] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [preview, setPreview] = useState<PersonImport | null>(null);
  const [view, setView] = useState<"all" | "errors">("all");
  // Only the newest check may fill the preview, so a slow earlier one never overwrites it.
  const latestCheck = useRef(0);
  const columnsId = useId();
  const updateHintId = useId();

  const check = useMutation({
    mutationFn: (input: { csv: string; update_existing: boolean; ticket: number }) =>
      importPeopleCsv({ csv: input.csv, dry_run: true, update_existing: input.update_existing }),
    onSuccess: (result, input) => {
      if (input.ticket !== latestCheck.current) return;
      setPreview(result);
      setProblem(null);
      setView("all");
    },
    onError: (error, input) => {
      if (input.ticket !== latestCheck.current) return;
      setPreview(null);
      setProblem(error instanceof AppApiError ? error.message : "The file could not be checked.");
    },
  });

  const commit = useMutation({
    mutationFn: (input: { csv: string; update_existing: boolean }) =>
      importPeopleCsv({ csv: input.csv, dry_run: false, update_existing: input.update_existing }),
    onSuccess: result => {
      onImported(result);
      close();
    },
    onError: error => {
      // A refused commit carries the rows again (someone changed Personnel since the check).
      const rows = personImportFromError(error);
      if (rows) setPreview(rows);
      setProblem(error instanceof AppApiError ? error.message : "The import did not complete.");
    },
  });

  const runCheck = (text: string, updating: boolean) => {
    latestCheck.current += 1;
    check.mutate({ csv: text, update_existing: updating, ticket: latestCheck.current });
  };

  function close() {
    latestCheck.current += 1;
    setFile(null);
    setPreview(null);
    setProblem(null);
    setUpdateExisting(false);
    setView("all");
    onClose();
  }

  const refuse = (message: string) => {
    latestCheck.current += 1;
    setFile(null);
    setPreview(null);
    setProblem(message);
  };

  const onFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const input = event.currentTarget;
    const chosen = input.files?.[0];
    input.value = ""; // so choosing the same file again, once fixed, checks it again
    if (!chosen) return;
    if (!chosen.name.toLowerCase().endsWith(".csv")) {
      refuse("Choose a .csv file. In a spreadsheet, use Save as or Download as CSV.");
      return;
    }
    const tooLarge = "The file is larger than 1 MB. Split it into smaller files and import each one.";
    if (chosen.size > PERSON_IMPORT_MAX_BYTES) { refuse(tooLarge); return; }
    let text: string;
    try {
      text = await chosen.text();
    } catch {
      refuse("The browser could not read that file.");
      return;
    }
    if (new TextEncoder().encode(JSON.stringify({ csv: text })).length > PERSON_IMPORT_MAX_REQUEST_BYTES) {
      refuse(tooLarge);
      return;
    }
    setFile({ name: chosen.name, text });
    setPreview(null);
    setProblem(null);
    runCheck(text, updateExisting);
  };

  const onUpdateExisting = (checked: boolean) => {
    setUpdateExisting(checked);
    // Which rows update or skip depends on this, so the preview is checked again.
    if (file) runCheck(file.text, checked);
  };

  const totals = preview?.totals;
  const importable = totals ? totals.create + totals.update : 0;
  const blocked = !file || !preview || check.isPending || (totals?.error ?? 0) > 0 || importable === 0;
  const rows = preview
    ? (view === "errors" ? preview.results.filter(row => row.action === "error") : preview.results)
    : [];

  return <Modal
    open={open}
    onClose={close}
    title="Import people from CSV"
    description="Check the file first. Nothing is saved until you choose Import."
    className="people-import-modal"
    footer={<>
      {totals && totals.error > 0 && <span className="people-import__footnote">
        Fix the rows marked Error in the file, then choose it again.
      </span>}
      <Button onClick={close}>Cancel</Button>
      <Button variant="primary" disabled={blocked} loading={commit.isPending}
        onClick={() => file && commit.mutate({ csv: file.text, update_existing: updateExisting })}>
        {preview ? importLabel(importable) : "Import people"}
      </Button>
    </>}
  >
    <div className="people-import">
      <div className="people-import__source">
        <label className="people-import__file">
          CSV file
          <input type="file" accept=".csv,text/csv" aria-describedby={columnsId}
            onChange={event => void onFile(event)}/>
        </label>
        <a className="button button--default button--sm" href={TEMPLATE_HREF} download="vestra-personnel-template.csv">
          <Download size={15} aria-hidden="true"/> Download template
        </a>
      </div>
      <p className="people-import__columns" id={columnsId}>
        Required columns: <strong>name</strong> and <strong>email</strong>. Optional: <strong>title</strong>,{" "}
        <strong>department</strong>, <strong>manager_email</strong>, <strong>employment_type</strong> (employee,
        contractor, intern, or service), <strong>started_at</strong> (YYYY-MM-DD), and <strong>role</strong> (a role
        key; employee when blank). Up to {PERSON_IMPORT_MAX_ROWS} people and 1 MB per file. New people are added as
        candidates.
      </p>

      <label className="checkbox-field people-import__update">
        <input type="checkbox" checked={updateExisting} aria-describedby={updateHintId}
          onChange={event => onUpdateExisting(event.target.checked)}/>
        <span>
          Update existing people
          <small id={updateHintId}>
            For emails already in Personnel, change title, department, manager, employment type, and start date.
            Roles and lifecycle status never change, and a blank cell keeps the current value.
          </small>
        </span>
      </label>

      {problem && <p className="people-import__problem" role="alert">
        <CircleAlert size={16} aria-hidden="true"/> {problem}
      </p>}

      <p className="visually-hidden" aria-live="polite">
        {check.isPending ? "Checking the file." : preview ? importSummary(preview) : ""}
      </p>
      {check.isPending && <p className="quiet-inline people-import__checking">Checking {file?.name ?? "the file"}...</p>}

      {preview && totals && <section className="people-import__preview" aria-label="Import preview">
        <div className="people-import__totals">
          <strong>{file ? `${file.name}: ` : ""}{plural(totals.rows, "row", "rows")}</strong>
          <Badge tone="green">{totals.create} new</Badge>
          <Badge tone="blue">{plural(totals.update, "update", "updates")}</Badge>
          <Badge>{totals.skip} skipped</Badge>
          <Badge tone={totals.error ? "red" : "neutral"}>{plural(totals.error, "error", "errors")}</Badge>
          {totals.blank > 0 && <span className="quiet-inline">{plural(totals.blank, "blank row", "blank rows")} ignored</span>}
          {totals.error > 0 && <span className="people-import__filter">
            <SegmentedControl label="Rows shown" value={view} onChange={setView} options={[
              { id: "all", label: "All rows", count: totals.rows },
              { id: "errors", label: "Errors", count: totals.error },
            ]}/>
          </span>}
        </div>
        {preview.ignored_columns.length > 0 && <p className="quiet-inline people-import__ignored">
          Ignored columns: {preview.ignored_columns.join(", ")}
        </p>}
        <div className="people-import__table" role="region" aria-label="Rows in the file" tabIndex={0}>
          <table className="data-table">
            <caption className="visually-hidden">Import preview, one row per person in the file</caption>
            <thead>
              <tr><th scope="col">Row</th><th scope="col">Person</th><th scope="col">Action</th><th scope="col">Details</th></tr>
            </thead>
            <tbody>
              {rows.map(row => <tr key={row.row} className={clsx(row.action === "error" && "is-error")}>
                <td className="is-nowrap">{row.row}</td>
                <td>
                  <span className="people-import__person">
                    <strong>{row.name || "No name"}</strong>
                    <small>{row.email || "No email"}</small>
                  </span>
                </td>
                <td className="is-nowrap"><Badge tone={ACTION_TONES[row.action]}>{ACTION_LABELS[row.action]}</Badge></td>
                <td>
                  {row.messages.length === 0
                    ? <span className="quiet-inline">{row.action === "create" ? "Added as a candidate" : "No changes"}</span>
                    : <ul className="people-import__messages">{row.messages.map((message, index) => <li key={index}>{message}</li>)}</ul>}
                </td>
              </tr>)}
            </tbody>
          </table>
        </div>
      </section>}
    </div>
  </Modal>;
}
