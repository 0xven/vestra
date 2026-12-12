/**
 * In-memory access reviews API (workstream F, docs/design/specs/2026-10-24-soc2-platform.md).
 *
 * Kept free of `vitest` imports so the design preview can load it; composed
 * for the preview by `fakeSoc2Suite.ts`. Mirrors `src/appstore/access_reviews.py`
 * for the rules the screens depend on:
 *
 *   - only the reviewer or an approver decides; nobody decides or confirms
 *     remediation on their own account
 *   - revoke and modify need a reason; changing a decision clears remediation
 *   - the population is built while a draft and frozen by starting
 *   - completing needs every item decided and every revoke or modify remediated
 *   - a CSV needs an account column, at most 1 MB, and one valid row per account
 *   - the export neutralises cells a spreadsheet would run as a formula
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { readActingAs } from "./actingAs";
import { currentRole, permissionsForRole } from "./fakeRoles";
import { fail, json } from "./fakeHttp";

const NOW = "2026-10-20T10:00:00Z";
const MAX_BYTES = 1024 * 1024;
const MAX_ITEMS = 5000;

interface FakeItem {
  id: number; subject_user_id: string | null; subject_name: string; subject_email: string;
  account_identifier: string; access_level: string; hint: string;
  decision: string; reason: string; decided_by: string | null; decided_at: string | null;
  remediation_at: string | null; remediation_by: string | null; remediation_note: string;
}

interface FakeReview {
  id: number; title: string; system_name: string; source: string; reviewer_user_id: string; due_on: string;
  status: string; notes: string; origin: string; cancelled_reason: string;
  started_at: string | null; completed_at: string | null; completed_by: string | null; items: FakeItem[];
}

const permission = (allowed: boolean, reason = "") => ({ allowed, reason: allowed ? "" : reason });
const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;

function inDays(days: number) {
  const date = new Date();
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

export const spreadsheetSafe = (value: string | null) =>
  value && /^[=+\-@\t\r]/.test(value) ? `'${value}` : value ?? "";

const csvCell = (value: string | null) => `"${spreadsheetSafe(value).replace(/"/g, '""')}"`;

/** A small CSV reader: quotes, doubled quotes, and commas or line breaks inside quotes. */
function readCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index]!;
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') { cell += '"'; index += 1; } else if (char === '"') quoted = false; else cell += char;
    } else if (char === '"') quoted = true;
    else if (char === ",") { row.push(cell); cell = ""; } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[index + 1] === "\n") index += 1;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += char;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter(entries => entries.some(value => value.trim()));
}

export class FakeAccessReviewsApi {
  private reviews: FakeReview[] = [];
  private nextReview = 1;
  private nextItem = 1;
  /** Requests observed, so tests can assert what was sent. */
  readonly calls: string[] = [];

  constructor() {
    const review = this.insert({
      title: "Support platform access review", system_name: "Support desk", source: "csv_import",
      reviewer_user_id: "alex-kennedy", due_on: inDays(21), notes: "", origin: "sample",
    });
    review.items = [
      this.item("alex-kennedy", "Alex Kennedy", "a@example.test", "Administrator", "active"),
      this.item("priya-raman", "Priya Raman", "p@example.test", "Administrator", "active"),
      this.item("ben-aldridge", "Ben Aldridge", "b@example.test", "Agent", "active"),
      this.item(null, "Jordan Pike", "jordan.pike@example.test", "Agent", "terminated"),
    ];
    review.status = "in_progress";
    review.started_at = NOW;
  }

  private insert(fields: Pick<FakeReview, "title" | "system_name" | "source" | "reviewer_user_id" | "due_on" | "notes" | "origin">) {
    const review: FakeReview = {
      id: this.nextReview++, ...fields, status: "draft", cancelled_reason: "", started_at: null,
      completed_at: null, completed_by: null, items: [],
    };
    this.reviews.push(review);
    return review;
  }

  private item(userId: string | null, name: string, email: string, level: string, hint: string): FakeItem {
    return {
      id: this.nextItem++, subject_user_id: userId, subject_name: name, subject_email: email,
      account_identifier: email, access_level: level, hint, decision: "pending", reason: "",
      decided_by: null, decided_at: null, remediation_at: null, remediation_by: null, remediation_note: "",
    };
  }

  private actor() {
    const id = readActingAs();
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private name(id: string | null) {
    return id ? [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id)?.name ?? null : null;
  }

  private shapeItem(review: FakeReview, item: FakeItem, actor: ReturnType<FakeAccessReviewsApi["actor"]>, permissions: string[]) {
    const isSelf = item.subject_user_id === actor.id || item.subject_email === actor.email;
    const mayDecide = actor.id === review.reviewer_user_id || permissions.includes("access_reviews:approve");
    const needs = item.decision === "revoke" || item.decision === "modify";
    const reviewer = this.name(review.reviewer_user_id) ?? "the reviewer";
    let decide = permission(true);
    let confirm = permission(true);
    if (review.status !== "in_progress") {
      const why = review.status === "draft" ? "Start the review before recording decisions." : `This review is ${review.status} and read-only.`;
      decide = confirm = permission(false, why);
    } else {
      if (!permissions.includes("access_reviews:write")) decide = confirm = permission(false, "Your role cannot record access review decisions");
      else {
        if (!mayDecide) decide = permission(false, `Only the reviewer (${reviewer}) or an approver can decide`);
        else if (isSelf) decide = permission(false, `Nobody decides on their own access. The reviewer (${reviewer}) or another approver can decide this item.`);
        if (!needs) confirm = permission(false, "Only a revoke or modify decision needs remediation");
        else if (!mayDecide) confirm = permission(false, `Only the reviewer (${reviewer}) or an approver can confirm remediation`);
        else if (isSelf) confirm = permission(false, "Nobody confirms changes to their own access. Another reviewer can.");
        else if (item.decided_by !== null && item.decided_by === actor.id) confirm = permission(false, "You made this decision, so someone else confirms the remediation");
      }
    }
    const live = item.hint === "terminated" || item.hint === "offboarding" ? item.hint : item.subject_user_id ? "active" : null;
    const leaver = item.hint === "terminated" || item.hint === "offboarding" ? item.hint : null;
    return {
      id: item.id, subject_user_id: item.subject_user_id, subject_name: item.subject_name,
      subject_email: item.subject_email, account_identifier: item.account_identifier, access_level: item.access_level,
      subject_status_hint: item.hint, person_status: live, leaver_status: leaver,
      decision: item.decision, decision_reason: item.reason, decided_by_user_id: item.decided_by,
      decided_by_name: this.name(item.decided_by), decided_at: item.decided_at,
      remediation_required: needs, awaiting_remediation: needs && !item.remediation_at,
      remediation_confirmed_at: item.remediation_at, remediation_confirmed_by_name: this.name(item.remediation_by),
      remediation_note: item.remediation_note, flagged: leaver !== null && item.decision === "keep",
      is_self: isSelf, can: { decide, confirm_remediation: confirm },
    };
  }

  private blockers(review: FakeReview) {
    const pending = review.items.filter(item => item.decision === "pending").length;
    const awaiting = review.items.filter(item => (item.decision === "revoke" || item.decision === "modify") && !item.remediation_at).length;
    const blockers: string[] = [];
    if (pending) blockers.push(`${plural(pending, "account is", "accounts are")} still undecided`);
    if (awaiting) blockers.push(`${plural(awaiting, "revoke or modify decision", "revoke or modify decisions")} still need remediation confirmed`);
    return { blockers, pending, awaiting };
  }

  private shape(review: FakeReview, actor: ReturnType<FakeAccessReviewsApi["actor"]>, withItems: boolean) {
    const permissions = permissionsForRole(currentRole(actor.id, actor.role));
    const may = permissions.includes("access_reviews:write");
    const isReviewer = actor.id === review.reviewer_user_id || permissions.includes("access_reviews:approve");
    const { blockers, pending, awaiting } = this.blockers(review);
    const count = (decision: string) => review.items.filter(item => item.decision === decision).length;
    const total = review.items.length;
    const open = review.status === "draft" || review.status === "in_progress";
    const closed = `This review is ${review.status} and read-only.`;
    const reviewer = this.name(review.reviewer_user_id) ?? "the reviewer";
    const draftOnly = (ok: boolean, why = "") => review.status !== "draft" ? permission(false, closed)
      : !may ? permission(false, "Your role cannot change access reviews") : permission(ok, why);
    const underway = (ok: boolean, why: string) => review.status === "draft" ? permission(false, "Start the review before recording decisions.")
      : review.status !== "in_progress" ? permission(false, closed)
        : !may ? permission(false, "Your role cannot change access reviews")
          : !isReviewer ? permission(false, `Only the reviewer (${reviewer}) or an approver can act on this review`) : permission(ok, why);
    const days = Math.round((new Date(`${review.due_on}T00:00:00Z`).getTime() - new Date(`${NOW.slice(0, 10)}T00:00:00Z`).getTime()) / 86_400_000);
    const leavers = review.items.filter(item => item.hint === "terminated" || item.hint === "offboarding");
    return {
      id: review.id, title: review.title, system_name: review.system_name, source: review.source,
      reviewer_user_id: review.reviewer_user_id, reviewer_name: reviewer, due_on: review.due_on, status: review.status,
      started_at: review.started_at, started_by_name: review.started_at ? this.name(review.reviewer_user_id) : null,
      completed_at: review.completed_at, completed_by_name: this.name(review.completed_by),
      cancelled_at: review.status === "cancelled" ? NOW : null, cancelled_by_name: null,
      cancelled_reason: review.cancelled_reason, notes: review.notes, origin: review.origin,
      created_by_name: this.name("venkatesh"), created_at: NOW, updated_at: NOW,
      progress: {
        total, decided: total - pending, percent: total ? Math.round(((total - pending) / total) * 100) : 0,
        pending, keep: count("keep"), revoke: count("revoke"), modify: count("modify"),
      },
      awaiting_remediation: awaiting, flagged_count: leavers.filter(item => item.decision === "keep").length,
      leaver_count: leavers.length, overdue: open && days < 0, days_until_due: open ? days : null,
      blockers: review.status === "in_progress" ? blockers : [],
      can: {
        edit: draftOnly(true), populate: draftOnly(review.source !== "csv_import", "This review takes a CSV file. Use Import accounts instead."),
        import: draftOnly(review.source === "csv_import", "This review is populated automatically. Use Populate instead."),
        start: draftOnly(total > 0, "Add the accounts to review before starting"),
        decide: underway(true, ""), complete: underway(blockers.length === 0, blockers[0] ?? ""),
        cancel: review.status === "draft" ? (may ? permission(true) : permission(false, "Your role cannot change access reviews")) : underway(true, ""),
      },
      ...(withItems ? { items: [...review.items].sort((a, b) => a.subject_name.toLowerCase().localeCompare(b.subject_name.toLowerCase()) || a.id - b.id).map(item => this.shapeItem(review, item, actor, permissions)) } : {}),
    };
  }

  private plan(review: FakeReview, text: string) {
    const rows = readCsv(text.replace(/^﻿/, ""));
    if (rows.length === 0) return { error: "The file is empty. Download the template to see the expected columns." };
    const header = rows[0]!.map(cell => cell.trim().toLowerCase().replace(/[\s-]+/g, "_"));
    const column = (name: string) => header.indexOf(name);
    if (column("account") < 0) return { error: "The header row (row 1) needs an account column. Download the template to see the expected columns." };
    const body = rows.slice(1);
    if (body.length === 0) return { error: "The file has a header row but no accounts in it." };
    if (body.length > MAX_ITEMS) return { error: `The file has more than ${MAX_ITEMS} accounts. Split the system into smaller reviews.` };
    const seen = new Map<string, number>();
    const people = [...FAKE_USERS, FAKE_AUDITOR];
    const cell = (cells: string[], name: string) => (cells[column(name)] ?? "").trim();
    const results = body.map((cells, index) => {
      const account = cell(cells, "account");
      const email = cell(cells, "email").toLowerCase();
      const messages: string[] = [];
      if (!account) messages.push("Every row needs an account");
      else if (seen.has(account.toLowerCase())) messages.push(`Row ${seen.get(account.toLowerCase())} already has this account`);
      else seen.set(account.toLowerCase(), index + 2);
      if (email && !email.includes("@")) messages.push(`The email '${email}' is not a usable address`);
      const person = people.find(entry => entry.email === email || entry.email === account.toLowerCase());
      return {
        row: index + 2, account, name: cell(cells, "name"), email, access_level: cell(cells, "access_level"),
        action: messages.length ? "error" as const : "add" as const,
        status_hint: "unknown" as const, matched: Boolean(person), messages,
      };
    });
    const added = results.filter(result => result.action === "add");
    const known = ["account", "name", "email", "access_level"];
    return {
      results,
      response: {
        dry_run: true, applied: false, columns: known.filter(name => column(name) >= 0),
        ignored_columns: rows[0]!.filter(label => label.trim() && !known.includes(label.trim().toLowerCase().replace(/[\s-]+/g, "_"))),
        results,
        totals: {
          rows: results.length, add: added.length, error: results.length - added.length, blank: 0,
          matched: added.filter(result => result.matched).length, unmatched: added.filter(result => !result.matched).length, leavers: 0,
        },
      },
      items: added.map(result => {
        const person = people.find(entry => entry.email === result.email || entry.email === result.account.toLowerCase());
        return this.item(person?.id ?? null, result.name || person?.name || result.email || result.account, result.email,
          result.access_level, "unknown");
      }).map((entry, index) => ({ ...entry, account_identifier: added[index]!.account })),
    };
  }

  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input).split("?")[0]!;
    const method = (init?.method ?? "GET").toUpperCase();
    const match = url.match(/\/api\/v1\/access-reviews(?:\/(\d+))?(?:\/(populate|import\/preview|import|start|complete|cancel|export|items\/(\d+)\/(decide|remediation)))?$/);
    if (!match) return fail("not_found", `No route for ${method} ${url}`, 404);
    this.calls.push(`${method} ${url.replace(/^.*\/api\/v1/, "")}`);
    const actor = this.actor();
    const permissions = permissionsForRole(currentRole(actor.id, actor.role));
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : {};
    const refuse = (key: string) => fail("forbidden", `Role '${actor.role}' lacks permission '${key}'`, 403);
    if (!permissions.includes("access_reviews:read")) return refuse("access_reviews:read");
    const isRead = method === "GET";
    if (!isRead && !permissions.includes("access_reviews:write")) return refuse("access_reviews:write");

    if (!match[1]) {
      if (isRead) {
        const eligible = [...FAKE_USERS].filter(person => permissionsForRole(currentRole(person.id, person.role)).includes("access_reviews:write"));
        return json({
          reviews: this.reviews.map(review => this.shape(review, actor, false)),
          reviewers: eligible.map(person => ({ user_id: person.id, name: person.name, email: person.email, role_name: person.role })),
          grant_systems: [{ name: "Partner data room", grants: 2 }],
        });
      }
      const fields = body as Record<string, string>;
      if (!String(fields.title ?? "").trim()) return fail("validation_error", "Title is required", 422);
      if (!["nullexpert_users", "access_grants", "csv_import"].includes(String(fields.source))) return fail("validation_error", "Source must be one of nullexpert_users, access_grants, csv_import", 422);
      if (fields.source !== "nullexpert_users" && !String(fields.system_name ?? "").trim()) return fail("validation_error", "System is required", 422);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(String(fields.due_on))) return fail("validation_error", "Due date must be a date like 2026-12-31", 422);
      if (String(fields.due_on) < NOW.slice(0, 10)) return fail("validation_error", "Choose a due date that has not passed", 422);
      if (!FAKE_USERS.some(person => person.id === fields.reviewer_user_id && permissionsForRole(currentRole(person.id, person.role)).includes("access_reviews:write"))) {
        return fail("validation_error", "The reviewer must be an active person whose role can create and edit access reviews", 422);
      }
      const review = this.insert({
        title: String(fields.title).trim(), system_name: String(fields.system_name ?? "").trim() || "NullExpert",
        source: String(fields.source), reviewer_user_id: String(fields.reviewer_user_id), due_on: String(fields.due_on),
        notes: String(fields.notes ?? ""), origin: "user",
      });
      return json({ review: this.shape(review, actor, true) }, 201);
    }

    const review = this.reviews.find(entry => entry.id === Number(match[1]));
    if (!review) return fail("not_found", `No access review with id ${match[1]}`, 404);
    const action = match[2];
    if (!action) return json({ review: this.shape(review, actor, true) });
    const refused = (message: string) => fail("conflict", message, 409);
    const mayAct = actor.id === review.reviewer_user_id || permissions.includes("access_reviews:approve");

    if (action === "export") {
      const lines = [["account", "name", "email", "access_level", "decision", "reason"].join(",")];
      for (const item of review.items) {
        lines.push([item.account_identifier, item.subject_name, item.subject_email, item.access_level, item.decision, item.reason].map(csvCell).join(","));
      }
      return json({
        content: lines.join("\r\n") + "\r\n", format: "csv", filename: `nullexpert-access-review-${review.id}-${NOW.slice(0, 10)}.csv`,
        meta: { note: review.origin === "sample" ? "Sample review. Demonstration data, not audit evidence." : review.status === "completed" ? "Generated from live review records. The review is completed and read-only." : `This review is ${review.status.replace("_", " ")}. Decisions can still change.` },
      });
    }
    if (action === "populate") {
      if (review.status !== "draft") return refused("Only a draft review can be populated.");
      if (review.source === "csv_import") return refused("This review takes a CSV file. Use Import accounts instead.");
      review.items = review.source === "nullexpert_users"
        ? FAKE_USERS.map(person => this.item(person.id, person.name, person.email, `${person.role}, signs in with password`, "active"))
        : ["a@example.test", "p@example.test"].map(email => this.item(null, email, email, "read", "unknown"));
      return json({ review: this.shape(review, actor, true) });
    }
    if (action === "import/preview" || action === "import") {
      if (review.status !== "draft") return refused("Only a draft review can take an import.");
      if (review.source !== "csv_import") return refused("This review is populated automatically. Use Populate instead.");
      const text = body.csv;
      if (typeof text !== "string") return fail("validation_error", "'csv' must be the text of the file", 422);
      if (text.length > MAX_BYTES) return fail("validation_error", "The file is larger than 1 MB. Split it into smaller files.", 422);
      if (text.includes("\u0000")) return fail("validation_error", "The file is not a CSV: it contains binary data.", 422);
      const plan = this.plan(review, text);
      if ("error" in plan) return fail("validation_error", plan.error as string, 422);
      if (action === "import/preview") return json(plan.response);
      if (plan.response.totals.error) return fail("validation_error", `${plural(plan.response.totals.error, "row has", "rows have")} an error. Nothing was imported.`, 422);
      review.items = plan.items;
      return json({ import: { ...plan.response, dry_run: false, applied: true }, review: this.shape(review, actor, false) });
    }
    if (action === "start") {
      if (review.status !== "draft") return refused("Only a draft review can be started.");
      if (review.items.length === 0) return refused("Add the accounts to review before starting. A review with no accounts proves nothing.");
      review.status = "in_progress";
      review.started_at = NOW;
      return json({ review: this.shape(review, actor, true) });
    }
    if (action === "cancel") {
      if (!["draft", "in_progress"].includes(review.status)) return refused(`This review is ${review.status} and read-only.`);
      if (review.status === "in_progress" && !mayAct) return fail("forbidden", "Only the reviewer or an approver can cancel a review in progress.", 403);
      if (!String(body.reason ?? "").trim()) return fail("validation_error", "Reason is required", 422);
      review.status = "cancelled";
      review.cancelled_reason = String(body.reason).trim();
      return json({ review: this.shape(review, actor, true) });
    }
    if (action === "complete") {
      if (!mayAct) return fail("forbidden", "Only the reviewer or someone who can approve access reviews can complete this review.", 403);
      if (review.status !== "in_progress") return refused(`This review is ${review.status} and read-only.`);
      const { blockers } = this.blockers(review);
      if (blockers.length) return refused(`The review cannot be completed yet: ${blockers.join("; ")}.`);
      review.status = "completed";
      review.completed_at = NOW;
      review.completed_by = actor.id;
      return json({ review: this.shape(review, actor, true) });
    }

    // items/{id}/decide and items/{id}/remediation
    const item = review.items.find(entry => entry.id === Number(match[3]));
    if (!item) return fail("not_found", `No item ${match[3]} in access review ${review.id}`, 404);
    if (review.status !== "in_progress") return refused(review.status === "draft" ? "Start the review before recording decisions." : `This review is ${review.status} and read-only.`);
    const isSelf = item.subject_user_id === actor.id || item.subject_email === actor.email;
    if (match[4] === "decide") {
      if (!mayAct) return fail("forbidden", "Only the reviewer or someone who can approve access reviews can decide.", 403);
      if (isSelf) return fail("forbidden", "You cannot decide an item about your own account. The reviewer or another approver can decide this item.", 403);
      const decision = String(body.decision);
      const reason = String(body.reason ?? "").trim();
      if (!["keep", "revoke", "modify"].includes(decision)) return fail("validation_error", "Decision must be one of keep, revoke, modify", 422);
      if (decision !== "keep" && !reason) return fail("validation_error", `Record why access is being ${decision === "revoke" ? "revoked" : "changed"}`, 422);
      if (item.decision !== decision || item.reason !== reason) { item.remediation_at = null; item.remediation_by = null; item.remediation_note = ""; }
      Object.assign(item, { decision, reason, decided_by: actor.id, decided_at: NOW });
    } else {
      if (!mayAct) return fail("forbidden", "Only the reviewer or someone who can approve access reviews can confirm remediation.", 403);
      if (isSelf) return fail("forbidden", "You cannot confirm a change to your own account. Another reviewer can confirm it.", 403);
      if (item.decided_by !== null && item.decided_by === actor.id) return fail("forbidden", "You made this decision, so someone else must confirm the remediation.", 403);
      if (item.decision !== "revoke" && item.decision !== "modify") return refused("Only a revoke or modify decision needs remediation.");
      if (!String(body.note ?? "").trim()) return fail("validation_error", "Remediation note is required", 422);
      Object.assign(item, { remediation_at: NOW, remediation_by: actor.id, remediation_note: String(body.note).trim() });
    }
    return json({ review: this.shape(review, actor, false), item: this.shapeItem(review, item, actor, permissions) });
  };
}
