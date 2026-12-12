/**
 * The Personnel CSV import for the in-memory people fake, mirroring
 * src/appstore/people_import.py: the same columns, limits, per-row actions, and
 * messages, a dry run that changes nothing, and a commit that applies every row
 * or none. Kept free of `vitest` imports so the design preview can load it.
 */

import type { FakePerson } from "./fakePeople";
import { fail, json } from "./fakeHttp";
import { currentRole, isKnownRole, permissionsForRole, roleNameFor } from "./fakeRoles";

const COLUMNS = ["name", "email", "title", "department", "manager_email", "employment_type", "started_at", "role"];
const LOWERCASE = ["email", "manager_email", "role", "employment_type"];
const EMPLOYMENT_TYPES = ["employee", "contractor", "intern", "service"];
const MAX_BYTES = 1024 * 1024;
const MAX_ROWS = 1000;
const PROFILE_LABELS: Array<[string, string]> = [
  ["title", "title"], ["department", "department"], ["manager_user_id", "manager"],
  ["employment_type", "employment type"], ["started_at", "start date"],
];

type Action = "create" | "update" | "skip" | "error";
type Plan =
  | { kind: "create"; person: FakePerson; manager: string | null }
  | { kind: "update"; id: string; changes: Record<string, string> };
interface Row { row: number; email: string; name: string; action: Action; messages: string[]; plan?: Plan }

/** RFC 4180 records: a quoted cell may hold commas, doubled quotes, and line breaks. */
export function parseCsv(text: string): string[][] {
  const records: string[][] = [];
  let record: string[] = [];
  let cell = "";
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const char = text[index]!;
    if (quoted) {
      if (char === "\"" && text[index + 1] === "\"") { cell += "\""; index++; }
      else if (char === "\"") quoted = false;
      else cell += char;
    } else if (char === "\"") quoted = true;
    else if (char === ",") { record.push(cell); cell = ""; }
    else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[index + 1] === "\n") index++;
      record.push(cell);
      records.push(record);
      record = [];
      cell = "";
    } else cell += char;
  }
  if (cell !== "" || record.length) { record.push(cell); records.push(record); }
  return records;
}

function dateProblem(value: string): string {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return `Start date must be written YYYY-MM-DD, not '${value.slice(0, 40)}'`;
  const [year, month, day] = value.split("-").map(Number) as [number, number, number];
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCMonth() === month - 1 && date.getUTCDate() === day ? "" : `Start date '${value}' is not a real date`;
}

function profileProblems(fields: Record<string, string>): string[] {
  const problems: string[] = [];
  if ((fields.title ?? "").length > 160) problems.push("A job title is at most 160 characters");
  if ((fields.department ?? "").length > 120) problems.push("A department is at most 120 characters");
  const type = fields.employment_type;
  if (type !== undefined && !EMPLOYMENT_TYPES.includes(type)) {
    problems.push(`Employment type must be one of ${EMPLOYMENT_TYPES.join(", ")}, not '${type.slice(0, 40)}'`);
  }
  return problems;
}

export function handlePeopleImport(
  people: FakePerson[], body: Record<string, unknown>, actor: { id: string; role: string },
): Response {
  const held = new Set(permissionsForRole(currentRole(actor.id, actor.role)));
  if (!held.has("people:write")) return fail("forbidden", `Role '${actor.role}' cannot import personnel`, 403);
  const refuse = (message: string) => fail("validation_failed", message, 422);
  const text = body.csv;
  if (typeof text !== "string") return refuse("'csv' must be the text of the file");
  for (const flag of ["dry_run", "update_existing"]) {
    if (body[flag] !== undefined && typeof body[flag] !== "boolean") return refuse(`'${flag}' must be true or false`);
  }
  const dryRun = body.dry_run !== false;
  const updateExisting = body.update_existing === true;
  if (new TextEncoder().encode(text).length > MAX_BYTES) {
    return refuse("The file is larger than 1 MB. Split it into smaller files and import each one.");
  }

  // ------------------------------------------------------------ the file
  const records = parseCsv(text.replace(/^﻿/, ""));
  const isBlank = (cells: string[]) => !cells.some(cell => cell.trim());
  const headerAt = records.findIndex(cells => !isBlank(cells));
  if (headerAt < 0) return refuse("The file is empty. Download the template to see the expected columns.");
  const header = records[headerAt]!;
  const index: Record<string, number> = {};
  const ignored: string[] = [];
  for (const [position, raw] of header.entries()) {
    const label = raw.trim();
    if (!label) continue;
    const key = label.toLowerCase().replace(/[\s-]+/g, "_");
    if (COLUMNS.includes(key)) {
      if (key in index) return refuse(`The column '${key}' appears more than once in the header.`);
      index[key] = position;
    } else if (ignored.length < 50) ignored.push(label.slice(0, 60));
  }
  const missing = ["name", "email"].filter(column => !(column in index));
  if (missing.length) {
    const needs = missing.length === 2 ? "name and email columns" : missing[0] === "name" ? "a name column" : "an email column";
    return refuse(`The header row (row ${headerAt + 1}) needs ${needs}. Download the template to see the expected columns.`);
  }
  const data: Array<[number, string[]]> = [];
  let blank = 0;
  records.slice(headerAt + 1).forEach((cells, offset) => {
    if (isBlank(cells)) blank += 1;
    else data.push([headerAt + 2 + offset, cells]);
  });
  if (data.length > MAX_ROWS) {
    return refuse(`The file has more than ${MAX_ROWS} people. Split it into smaller files and import each one.`);
  }
  if (!data.length) return refuse("The file has a header row but no people in it.");
  const cellOf = (cells: string[], column: string) => {
    const position = index[column];
    const value = position === undefined ? "" : (cells[position] ?? "").trim();
    return LOWERCASE.includes(column) ? value.toLowerCase() : value;
  };

  // ------------------------------------------------------------ the rows
  const existing = new Map(people.map(person => [person.email.toLowerCase(), person]));
  const firstRow = new Map<string, number>();
  for (const [number, cells] of data) {
    const email = cellOf(cells, "email");
    if (email && !firstRow.has(email)) firstRow.set(email, number);
  }
  const created = new Set<string>();
  const taken = new Set(people.map(person => person.id));
  const managerRef = (number: number, own: string, wanted: string): [string | null, string] => {
    if (wanted === own) return [null, "A person cannot manage themselves"];
    const known = existing.get(wanted);
    if (known) return [known.id, ""];
    if (created.has(wanted)) return [`row:${wanted}`, ""];
    const row = firstRow.get(wanted);
    if (row !== undefined && row > number) {
      return [null, `The manager ${wanted} is added on row ${row}, later in the file. Move their row above this one.`];
    }
    if (row !== undefined) return [null, `The manager ${wanted} is on row ${row}, which has an error.`];
    return [null, `No one in Personnel or earlier in the file has the manager email ${wanted}`];
  };
  const roleProblem = (role: string) => {
    if (!isKnownRole(role)) return `Unknown role '${role.slice(0, 60)}'`;
    const lacking = permissionsForRole(role).filter(key => !held.has(key)).sort();
    return lacking.length
      ? `You cannot assign the role '${roleNameFor(role)}', because it grants permissions you do not hold: ${lacking.slice(0, 8).join(", ")}`
      : "";
  };

  const results: Row[] = data.map(([number, cells]) => {
    const name = cellOf(cells, "name");
    const email = cellOf(cells, "email");
    const result: Row = { row: number, email: email.slice(0, 200), name: name.slice(0, 200), action: "error", messages: [] };
    const errors = result.messages;
    if (cells.slice(header.length).some(cell => cell.trim())) {
      errors.push("This row has more cells than the header. Put quotes around any value that contains a comma.");
    }
    const first = firstRow.get(email);
    if (email && first !== undefined && first < number) errors.push(`Row ${first} already has this email address`);
    if (errors.length) return result;

    const startedAt = cellOf(cells, "started_at");
    const managerEmail = cellOf(cells, "manager_email");
    const shared = () => {
      if (startedAt && dateProblem(startedAt)) errors.push(dateProblem(startedAt));
      const [manager, problem] = managerEmail ? managerRef(number, email, managerEmail) : [null, ""];
      if (problem) errors.push(problem);
      return manager;
    };
    const known = email ? existing.get(email) : undefined;

    if (!known) {
      const type = cellOf(cells, "employment_type") || "employee";
      if (!name) errors.push("A person needs a name");
      else if (name.length > 160) errors.push("A name is at most 160 characters");
      if (!email.includes("@")) errors.push("A person needs a valid email address");
      else if (email.length > 200) errors.push("An email address is at most 200 characters");
      errors.push(...profileProblems({ title: cellOf(cells, "title"), department: cellOf(cells, "department"), employment_type: type }));
      const role = cellOf(cells, "role") || "employee";
      const problem = roleProblem(role);
      if (problem) errors.push(problem);
      const manager = shared();
      if (errors.length) return result;
      created.add(email);
      const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "person";
      let id = base;
      for (let suffix = 2; taken.has(id); suffix++) id = `${base}-${suffix}`;
      taken.add(id);
      result.action = "create";
      result.plan = {
        kind: "create", manager,
        person: {
          id, name, email, role, title: cellOf(cells, "title"), active: 0, employment_type: type,
          employment_status: "candidate", department: cellOf(cells, "department"), manager_user_id: null,
          started_at: startedAt || null, ended_at: null,
          background_check_status: type === "service" ? "not_required" : "pending", owns: 0,
        },
      };
      return result;
    }

    if (!updateExisting) {
      result.action = "skip";
      errors.push("Already in Personnel. Choose Update existing people to update their profile.");
      return result;
    }
    // A blank cell keeps the current value; role, status, and active never change.
    const profile: Record<string, string> = {};
    for (const column of ["title", "department", "employment_type"]) {
      const value = cellOf(cells, column);
      if (value) profile[column] = value;
    }
    errors.push(...profileProblems(profile));
    const manager = shared();
    if (errors.length) return result;

    const current: Record<string, unknown> = { ...known };
    const changes: Record<string, string> = {};
    for (const [column, value] of Object.entries(profile)) if (value !== (current[column] ?? "")) changes[column] = value;
    if (startedAt && (known.started_at ?? "").slice(0, 10) !== startedAt) changes.started_at = startedAt;
    if (manager && manager !== known.manager_user_id) changes.manager_user_id = manager;
    const notes: string[] = [];
    const role = cellOf(cells, "role");
    if (role && role !== known.role) notes.push(`Role stays ${roleNameFor(known.role)}. An import never changes a role.`);
    if (name && name !== known.name) notes.push(`Name stays ${known.name}. An import never changes a name.`);
    if (!Object.keys(changes).length) {
      result.action = "skip";
      result.messages = ["Already up to date", ...notes];
      return result;
    }
    const labels = PROFILE_LABELS.filter(([column]) => column in changes).map(([, label]) => label);
    const listed = labels.length === 1 ? labels[0]! : `${labels.slice(0, -1).join(", ")} and ${labels[labels.length - 1]}`;
    result.action = "update";
    result.messages = [`Updates ${listed}`, ...notes];
    result.plan = { kind: "update", id: known.id, changes };
    return result;
  });

  // ------------------------------------------------------------ the answer
  const count = (action: Action) => results.filter(result => result.action === action).length;
  const totals = {
    rows: results.length, create: count("create"), update: count("update"), skip: count("skip"),
    error: count("error"), blank,
  };
  const shape = (applied: boolean) => ({
    dry_run: dryRun, update_existing: updateExisting, applied,
    columns: COLUMNS.filter(column => column in index), ignored_columns: ignored,
    results: results.map(({ row, email, name, action, messages }) => ({ row, email, name, action, messages })),
    totals,
  });
  if (dryRun) return json(shape(false));
  const refused = (message: string) =>
    json({ error: "validation_failed", message, detail: { import: shape(false) } }, 422);
  if (totals.error) {
    return refused(`${totals.error} ${totals.error === 1 ? "row has" : "rows have"} an error. Nothing was imported.`);
  }
  if (!totals.create && !totals.update) return refused("Nothing to import. Every row is already in Personnel or up to date.");

  const newIds = new Map<string, string>();
  const resolve = (reference: string | null) =>
    reference?.startsWith("row:") ? newIds.get(reference.slice(4)) ?? null : reference;
  for (const { plan } of results) {
    if (plan?.kind === "create") {
      people.push({ ...plan.person, manager_user_id: resolve(plan.manager) });
      newIds.set(plan.person.email, plan.person.id);
    } else if (plan?.kind === "update") {
      const person = people.find(entry => entry.id === plan.id)!;
      const changes = { ...plan.changes };
      if (changes.manager_user_id) changes.manager_user_id = resolve(changes.manager_user_id) ?? "";
      Object.assign(person, changes);
    }
  }
  return json(shape(true));
}
