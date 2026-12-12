/**
 * In-memory stand-in for the customer trust API.
 *
 * Enforces the rules the tests care about:
 *
 *   - a library answer cannot be approved without a source, and rewording an
 *     approved answer withdraws the approval
 *   - questionnaire progress counts approved answers only
 *   - a questionnaire cannot be sent while any answer is unapproved
 *   - only approved library wording can be reused
 *   - the public Trust Center withholds any item its record stops supporting
 *   - the unauthenticated page at /public/trust/{slug} answers only while
 *     published, needs no session, and every miss is the same 404
 *
 * Two traps this file is written against, both of which cost time in earlier
 * phases. Every field the Zod schema requires must be present or the response
 * parses to an empty list and the page silently renders nothing. And route
 * patterns are anchored with the longest alternative first, because a fake
 * router matching leftmost-first will let `approve` match inside `approve-all`.
 */

import { FAKE_AUDITOR, FAKE_USERS } from "./fakeApi";
import { fail, json } from "./fakeHttp";
import { readActingAs } from "./actingAs";

const NOW = "2026-08-22T10:00:00Z";
const FUTURE = "2027-02-01T10:00:00Z";
const PAST = "2026-01-05T10:00:00Z";

const STOPWORDS = new Set(["are", "you", "the", "and", "for", "your", "does", "how", "what", "with", "any", "our"]);

interface FakeAnswer {
  id: string; question: string; answer: string; category: string; status: string;
  owner_user_id: string | null; approved_by: string | null; approved_at: string | null;
  next_review_at: string | null; overdue_review: boolean;
  sources: Array<{ kind: string; ref_id: string; title: string | null; detail: string | null }>;
}

interface FakeItem {
  id: number; questionnaire_id: string; position: number; prompt: string; response: string;
  answer_id: string | null; status: string; drafted_by: string | null;
  approved_by: string | null; approved_at: string | null;
}

interface FakeQuestionnaire {
  id: string; title: string; requester: string; kind: string; owner_user_id: string | null;
  status: string; note: string; due_at: string | null; overdue: boolean;
  submitted_at: string | null; submitted_by: string | null;
}

interface FakeTrustItem { id: number; kind: string; ref_id: string; position: number }

const permission = (allowed: boolean, reason = "") => ({ allowed, reason });

/* Questionnaire import and export, mirroring src/appstore/questionnaires.py. */
const IMPORT_LIMIT = 500;
const MAX_ITEMS = 2000;
const REFERENCE_WORDS = new Set(["id", "number", "no", "ref", "reference", "#"]);
const FORMULA_LEADS = ["=", "+", "-", "@", "\t", "\r"];

/** A small RFC 4180 reader: quoted cells, doubled quotes, CRLF or LF rows. */
function parseCsv(text: string): string[][] {
  const source = text.replace(/^﻿/, "");
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let index = 0; index < source.length; index++) {
    const char = source[index]!;
    if (quoted) {
      if (char === "\"" && source[index + 1] === "\"") { cell += "\""; index++; }
      else if (char === "\"") quoted = false;
      else cell += char;
    } else if (char === "\"") quoted = true;
    else if (char === ",") { row.push(cell); cell = ""; }
    else if (char === "\n" || char === "\r") {
      if (char === "\r" && source[index + 1] === "\n") index++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += char;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

function questionColumn(header: string[]): number | null {
  const names = header.map(cell => cell.toLowerCase().replace(/[^a-z0-9#]+/g, " ").trim());
  const exact = names.findIndex(name => name === "question" || name === "questions");
  if (exact >= 0) return exact;
  const loose = names.findIndex((name, index) => {
    const words = name.replace(/#/g, " # ").split(/\s+/).filter(Boolean);
    return words.some(word => word === "question" || word === "questions") && words.length <= 3
      && !words.some(word => REFERENCE_WORDS.has(word)) && !header[index]!.trim().endsWith("?");
  });
  return loose >= 0 ? loose : null;
}

const questionKey = (text: string) => text.split(/\s+/).filter(Boolean).join(" ").toLowerCase();

const spreadsheetSafe = (value: string | null) => {
  const text = value ?? "";
  return FORMULA_LEADS.some(lead => text.startsWith(lead)) ? `'${text}` : text;
};

const csvCell = (value: string) => /[",\r\n]/.test(value) ? `"${value.replaceAll("\"", "\"\"")}"` : value;

/** Mirrors trust_center.PUBLIC_NOT_FOUND: one body for every miss. */
const PUBLIC_NOT_FOUND = "No published Trust Center was found at this address";
/** Mirrors trust_center._PUBLIC_ITEM_FIELDS: nothing else reaches the public page. */
const PUBLIC_ITEM_FIELDS = [
  "kind", "title", "subtitle", "detail", "readiness_percent", "control_ready", "control_applicable",
] as const;

function stem(word: string) {
  for (const suffix of ["ations", "ation", "ies", "ment", "tion", "ing", "ive", "ity", "ed", "es", "s", "y"]) {
    if (word.length > suffix.length + 2 && word.endsWith(suffix)) return word.slice(0, -suffix.length).replace(/e+$/, "").slice(0, 6);
  }
  return word.replace(/e+$/, "").slice(0, 6);
}

function terms(text: string) {
  const found = new Map<string, string>();
  for (const word of text.toLowerCase().match(/[a-z0-9]+/g) ?? []) {
    if (word.length > 2 && !STOPWORDS.has(word)) {
      const key = stem(word);
      if (!found.has(key)) found.set(key, word);
    }
  }
  return found;
}

export class FakeTrustApi {
  private answers: FakeAnswer[] = [];
  private questionnaires: FakeQuestionnaire[] = [];
  private items: FakeItem[] = [];
  private trustItems: FakeTrustItem[] = [];
  private nextItem = 1;
  private nextTrustItem = 1;
  private published: string | null = NOW;
  private revision = 3;
  private publishedBy: string | null = "alex-kennedy";
  private copy = {
    headline: "Security you can check",
    intro: "Everything here is drawn from the live compliance record.",
    contact_email: "security@example.test",
    accent: "#1d4ed8",
    request_access_note: "Private documents are released after review.",
  };
  /** Requests observed, so tests can assert invalidation actually refetched. */
  readonly calls: string[] = [];
  /** The public address. Test hook: set it directly to serve /trust/{slug}. */
  slug: string | null = null;
  /** Addresses another org already holds, which the real server refuses as a conflict. */
  readonly takenSlugs = new Set(["taken-elsewhere"]);
  readonly companyName = "Example Payments Co";

  constructor() {
    this.answers.push({
      id: "mfa-required", question: "Is multi-factor authentication required for administrative access?",
      answer: "Yes. Administrative access requires multi-factor authentication.",
      category: "Access control", status: "approved", owner_user_id: "security",
      approved_by: "alex-kennedy", approved_at: PAST, next_review_at: FUTURE, overdue_review: false,
      sources: [{ kind: "control", ref_id: "pci-8.4.2", title: "MFA for the CDE", detail: "8.4.2" }],
    });
    this.answers.push({
      id: "encryption-in-transit", question: "How is data encrypted in transit?",
      answer: "All external connections require TLS 1.2 or higher.",
      category: "Data protection", status: "approved", owner_user_id: "engineering",
      approved_by: "alex-kennedy", approved_at: PAST, next_review_at: PAST, overdue_review: true,
      sources: [{ kind: "control", ref_id: "pci-4.2.1", title: "Strong cryptography", detail: "4.2.1" }],
    });
    this.answers.push({
      id: "retention", question: "How long do you retain customer data after termination?",
      answer: "Retention follows the contracted schedule.",
      category: "Data protection", status: "draft", owner_user_id: "privacy",
      approved_by: null, approved_at: null, next_review_at: FUTURE, overdue_review: false,
      sources: [],
    });

    this.questionnaires.push({
      id: "cyber-insurance", title: "Cyber insurance renewal", requester: "Meridian Underwriting",
      kind: "spreadsheet", owner_user_id: "security", status: "in_progress", note: "",
      due_at: FUTURE, overdue: false, submitted_at: null, submitted_by: null,
    });
    this.items.push({
      id: this.nextItem++, questionnaire_id: "cyber-insurance", position: 0,
      prompt: "Is multi-factor authentication required for administrative access?",
      response: "Yes. Administrative access requires multi-factor authentication.",
      answer_id: "mfa-required", status: "approved", drafted_by: "venkatesh",
      approved_by: "alex-kennedy", approved_at: PAST,
    });
    this.items.push({
      id: this.nextItem++, questionnaire_id: "cyber-insurance", position: 1,
      prompt: "Do you carry out disaster recovery testing?",
      response: "Recovery is exercised annually.", answer_id: null, status: "drafted",
      drafted_by: "venkatesh", approved_by: null, approved_at: null,
    });
    this.items.push({
      id: this.nextItem++, questionnaire_id: "cyber-insurance", position: 2,
      prompt: "Do you require MFA for every administrator account?",
      response: "", answer_id: null, status: "unanswered",
      drafted_by: null, approved_by: null, approved_at: null,
    });

    this.questionnaires.push({
      id: "healthcare-review", title: "Healthcare vendor assessment", requester: "Alder Health",
      kind: "document", owner_user_id: "security", status: "submitted", note: "",
      due_at: PAST, overdue: false, submitted_at: PAST, submitted_by: "alex-kennedy",
    });
    this.items.push({
      id: this.nextItem++, questionnaire_id: "healthcare-review", position: 0,
      prompt: "How is data encrypted in transit?",
      response: "All external connections require TLS 1.2 or higher.",
      answer_id: "encryption-in-transit", status: "approved", drafted_by: "venkatesh",
      approved_by: "alex-kennedy", approved_at: PAST,
    });

    this.trustItems.push({ id: this.nextTrustItem++, kind: "framework", ref_id: "pci-dss-4", position: 0 });
    this.trustItems.push({ id: this.nextTrustItem++, kind: "answer", ref_id: "mfa-required", position: 0 });
    this.trustItems.push({ id: this.nextTrustItem++, kind: "document", ref_id: "pentest-2026", position: 0 });
    this.trustItems.push({ id: this.nextTrustItem++, kind: "subprocessor", ref_id: "aws", position: 0 });
  }

  private user(id: string | null) {
    return [...FAKE_USERS, FAKE_AUDITOR].find(person => person.id === id) ?? FAKE_USERS[0]!;
  }

  private answer(id: string) {
    return this.answers.find(record => record.id === id);
  }

  private shapeAnswer(record: FakeAnswer, role: string) {
    const mayAuthor = role !== "employee";
    const mayApprove = role === "admin" || role === "approver";
    const used = this.items.filter(item => item.answer_id === record.id).length;
    const stale = record.status === "approved" && record.overdue_review;
    const live = record.sources.filter(source => source.title !== null).length;
    const unbacked = record.status === "approved" && live === 0;
    const owns = record.owner_user_id !== null && record.owner_user_id === role;

    const approve = !mayApprove
      ? permission(false, "An approver or admin must approve library wording")
      : record.status === "approved"
        ? permission(false, "Answer is already approved")
        : record.status === "archived"
          ? permission(false, "Restore the answer before approving it")
          : !record.answer.trim()
            ? permission(false, "Write the answer before approving it")
            : live === 0
              ? permission(false, record.sources.length === 0
                ? "Link a policy, document, or control that backs this answer"
                : "Every linked record has been deleted. Link one that still exists.")
              : owns
                ? permission(false, "You own this answer. Segregation of duties requires a different approver.")
                : permission(true);

    const deletable = mayAuthor && record.status === "draft" && !record.approved_at && used === 0;
    return {
      id: record.id,
      question: record.question,
      answer: record.answer,
      category: record.category,
      status: record.status,
      library_state: unbacked ? "unbacked" : stale ? "review_due" : record.status,
      owner_user_id: record.owner_user_id,
      owner_name: record.owner_user_id ? this.user(record.owner_user_id).name : null,
      approved_by_user_id: record.approved_by,
      approved_by_name: record.approved_by ? this.user(record.approved_by).name : null,
      approved_at: record.approved_at,
      review_cadence_months: 12,
      next_review_at: record.next_review_at,
      days_until_review: record.overdue_review ? -30 : 120,
      needs_review: stale,
      sources: record.sources.map(source => ({
        kind: source.kind, ref_id: source.ref_id, title: source.title,
        detail: source.detail, linked_at: PAST, missing: source.title === null,
      })),
      source_count: record.sources.length,
      live_source_count: live,
      broken_source_count: record.sources.length - live,
      needs_backing: unbacked,
      used_count: used,
      origin: "sample",
      can: {
        edit: permission(mayAuthor && record.status !== "archived",
          mayAuthor ? "" : "Your role cannot edit library answers"),
        link_source: permission(mayAuthor && record.status !== "archived",
          mayAuthor ? "" : "Your role cannot link sources"),
        approve,
        archive: permission(mayAuthor && record.status !== "archived",
          record.status !== "archived" ? "" : "Answer is already archived"),
        restore: permission(mayAuthor && record.status === "archived",
          record.status === "archived" ? "" : "Answer is not archived"),
        delete: permission(deletable, deletable ? ""
          : record.approved_at ? "Archive it instead, it has been approved before"
            : used ? `It is used by ${used} questionnaire answer(s)` : "Only a draft can be deleted"),
      },
    };
  }

  private shapeItem(item: FakeItem, role: string, locked: boolean) {
    const mayAuthor = role !== "employee";
    const mayApprove = role === "admin" || role === "approver";
    const answered = Boolean(item.response.trim());
    const library = item.answer_id ? this.answer(item.answer_id) : undefined;
    const inLibrary = item.answer_id
      ? undefined
      : this.answers.find(record => record.question === item.prompt);

    return {
      id: item.id,
      questionnaire_id: item.questionnaire_id,
      position: item.position,
      prompt: item.prompt,
      response: item.response,
      answer_id: item.answer_id,
      status: item.status,
      drafted_by_name: item.drafted_by ? this.user(item.drafted_by).name : null,
      approved_by_name: item.approved_by ? this.user(item.approved_by).name : null,
      approved_at: item.approved_at,
      from_library: Boolean(library),
      library: library
        ? {
          id: library.id, question: library.question, status: library.status,
          diverged: library.answer.trim() !== item.response.trim(),
        }
        : null,
      can: {
        answer: mayAuthor && !locked
          ? permission(true)
          : permission(false, !mayAuthor ? "Your role cannot answer questionnaires" : "The questionnaire is submitted"),
        approve: mayApprove && answered && item.status !== "approved" && !locked
          ? permission(true)
          : permission(false, !mayApprove ? "An approver or admin must approve an answer"
            : locked ? "The questionnaire is submitted"
              : !answered ? "Answer the question before approving it" : "Answer is already approved"),
        promote: mayAuthor && answered && !item.answer_id && !inLibrary
          ? permission(true)
          : permission(false, !mayAuthor ? "Your role cannot add library answers"
            : !answered ? "Answer the question first"
              : item.answer_id ? "This answer already came from the library"
                : `The library already holds this question as a ${inLibrary?.status} answer`),
      },
    };
  }

  private shapeQuestionnaire(record: FakeQuestionnaire, role: string) {
    const mayAuthor = role !== "employee";
    const mayApprove = role === "admin" || role === "approver";
    const locked = record.status === "submitted";
    const own = this.items.filter(item => item.questionnaire_id === record.id)
      .sort((first, second) => first.position - second.position);
    const approved = own.filter(item => item.status === "approved").length;
    const drafted = own.filter(item => item.status === "drafted").length;
    const unanswered = own.filter(item => item.status === "unanswered").length;

    const submit = locked
      ? permission(false, "Already submitted")
      : !mayApprove
        ? permission(false, "An approver or admin sends a questionnaire to a customer")
        : own.length === 0
          ? permission(false, "Add the questions first")
          : approved < own.length
            ? permission(false, `${own.length - approved} of ${own.length} answers still need approval`)
            : permission(true);

    return {
      id: record.id,
      title: record.title,
      requester: record.requester,
      kind: record.kind,
      owner_user_id: record.owner_user_id,
      owner_name: record.owner_user_id ? this.user(record.owner_user_id).name : null,
      status: record.status,
      note: record.note,
      due_at: record.due_at,
      submitted_at: record.submitted_at,
      submitted_by_name: record.submitted_by ? this.user(record.submitted_by).name : null,
      items: own.map(item => this.shapeItem(item, role, locked)),
      item_total: own.length,
      item_approved: approved,
      item_drafted: drafted,
      item_unanswered: unanswered,
      from_library_count: own.filter(item => item.answer_id).length,
      progress_percent: own.length ? Math.round((approved / own.length) * 100) : 0,
      days_until_due: record.overdue ? -4 : 30,
      is_overdue: !locked && record.overdue,
      origin: "sample",
      can: {
        edit: permission(mayAuthor && !locked, mayAuthor ? "" : "Your role cannot edit questionnaires"),
        add_item: permission(mayAuthor && !locked, !locked ? "" : "The questionnaire is submitted"),
        submit,
        reopen: permission(mayAuthor && locked, locked ? "" : "The questionnaire has not been submitted"),
        delete: permission(mayAuthor && !locked, !locked ? "" : "A submitted questionnaire is kept as a record"),
      },
    };
  }

  /** Mirrors the server: a reference is resolved on read, never copied. */
  private resolveTrustItem(item: FakeTrustItem) {
    const base = { id: item.id, kind: item.kind, ref_id: item.ref_id, position: item.position };
    if (item.kind === "framework") {
      return {
        ...base, title: "PCI DSS", subtitle: "v4.0.1", detail: "6 of 25 controls ready",
        readiness_percent: 24, control_ready: 6, control_applicable: 25, program_status: "in_scope",
        withheld: false, withheld_reason: "",
      };
    }
    if (item.kind === "document") {
      const archived = this.archivedDocuments.has(item.ref_id);
      return {
        ...base, title: "External penetration test report 2026", subtitle: "Assessment",
        detail: archived ? "Archived" : "Current", expires_at: FUTURE,
        withheld: archived, withheld_reason: archived ? "The document is archived" : "",
      };
    }
    if (item.kind === "answer") {
      const record = this.answer(item.ref_id);
      if (!record) {
        return { ...base, title: item.ref_id, subtitle: "", detail: "", withheld: true, withheld_reason: "The library answer was deleted" };
      }
      const approved = record.status === "approved";
      return {
        ...base, title: record.question, subtitle: record.category, detail: record.answer,
        withheld: !approved,
        withheld_reason: approved ? "" : `The library answer is ${record.status}, not approved`,
      };
    }
    const terminated = this.terminatedVendors.has(item.ref_id);
    return {
      ...base, title: "Amazon Web Services", subtitle: "Cloud provider",
      detail: terminated ? "Terminated" : "Active",
      withheld: terminated, withheld_reason: terminated ? "The vendor is terminated" : "",
    };
  }

  /** Test hooks for making a referenced record stop holding up. */
  readonly archivedDocuments = new Set<string>();
  readonly terminatedVendors = new Set<string>();

  private shapeTrustCenter(role: string) {
    const mayAuthor = role !== "employee";
    const mayApprove = role === "admin" || role === "approver";
    const items = this.trustItems.map(item => this.resolveTrustItem(item));
    return {
      id: "default",
      ...this.copy,
      slug: this.slug,
      revision: this.revision,
      published_at: this.published,
      published_by_name: this.publishedBy ? this.user(this.publishedBy).name : null,
      is_published: Boolean(this.published),
      items,
      item_count: items.length,
      withheld_count: items.filter(item => item.withheld).length,
      can: {
        edit: permission(mayAuthor, mayAuthor ? "" : "Your role cannot edit the Trust Center"),
        select: permission(mayAuthor, mayAuthor ? "" : "Your role cannot choose what is published"),
        publish: mayApprove && items.length
          ? permission(true)
          : permission(false, !mayApprove
            ? "An approver or admin publishes the Trust Center"
            : "Choose at least one framework, document, or answer first"),
        unpublish: permission(mayApprove && Boolean(this.published),
          this.published ? "" : "The page is not published"),
      },
    };
  }

  private shapePublic() {
    const live = this.trustItems.map(item => this.resolveTrustItem(item)).filter(item => !item.withheld);
    const section = (kind: string) => live.filter(item => item.kind === kind).map(item => {
      const { id: _id, withheld: _withheld, withheld_reason: _reason, ...rest } = item;
      return rest;
    });
    if (!this.published) {
      return {
        published: false, headline: "", intro: "", contact_email: "", accent: this.copy.accent,
        request_access_note: "", frameworks: [], documents: [], answers: [], subprocessors: [],
        revision: this.revision, published_at: null,
      };
    }
    return {
      published: true, ...this.copy,
      frameworks: section("framework"), documents: section("document"),
      answers: section("answer"), subprocessors: section("subprocessor"),
      revision: this.revision, published_at: this.published,
    };
  }

  /** The unauthenticated page: the public view narrowed to an allowlist, plus the company name. */
  private shapePublicPage() {
    const view = this.shapePublic();
    const pick = (items: Array<Record<string, unknown>>) => items.map(item => Object.fromEntries(
      PUBLIC_ITEM_FIELDS.filter(field => field in item).map(field => [field, item[field]]),
    ));
    return {
      company_name: this.companyName,
      headline: view.headline, intro: view.intro, contact_email: view.contact_email,
      request_access_note: view.request_access_note, published_at: view.published_at,
      frameworks: pick(view.frameworks), documents: pick(view.documents),
      answers: pick(view.answers), subprocessors: pick(view.subprocessors),
    };
  }

  /** Mirrors trust_center.validate_slug and the uniqueness constraint. */
  private checkSlug(value: unknown): { slug: string | null } | Response {
    if (value === null || value === undefined) return { slug: null };
    if (typeof value !== "string") return fail("validation_failed", "The public address must be text", 422);
    const slug = value.trim().toLowerCase();
    if (!slug) return { slug: null };
    if (slug.length < 3 || slug.length > 60) {
      return fail("validation_failed", "The public address must be 3 to 60 characters long", 422);
    }
    if (!/^[a-z0-9-]+$/.test(slug)) {
      return fail("validation_failed", "The public address can use only lowercase letters, digits, and hyphens", 422);
    }
    if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(slug)) {
      return fail("validation_failed", "The public address must start and end with a letter or digit", 422);
    }
    if (this.takenSlugs.has(slug)) {
      return fail("conflict", `The public address '${slug}' is already in use. Choose another.`, 409);
    }
    return { slug };
  }

  handler = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    this.calls.push(`${method} ${url}`);
    const actor = this.user(readActingAs());
    const role = actor.role;
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    const answerList = () => json({ answers: this.answers.map(record => this.shapeAnswer(record, role)) });
    const questionnaireList = () =>
      json({ questionnaires: this.questionnaires.map(record => this.shapeQuestionnaire(record, role)) });
    const questionnaireOf = (id: string) => {
      const record = this.questionnaires.find(entry => entry.id === id);
      return record ? json({ questionnaire: this.shapeQuestionnaire(record, role) }) : fail("not_found", "No questionnaire", 404);
    };

    /* ------------------------------------------------------------- answers */

    if (/\/answers(\?[^/]*)?$/.test(url) && method === "GET") return answerList();

    if (/\/answers$/.test(url) && method === "POST") {
      const question = String(body.question ?? "").trim();
      if (!question) return fail("validation_failed", "An answer needs the question it answers", 422);
      const id = question.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 120);
      if (this.answer(id)) return fail("validation_failed", "That question is already in the library", 422);
      const record: FakeAnswer = {
        id, question, answer: String(body.answer ?? ""), category: String(body.category ?? "General"),
        status: "draft", owner_user_id: String(body.owner_user_id ?? actor.id),
        approved_by: null, approved_at: null, next_review_at: FUTURE, overdue_review: false, sources: [],
      };
      this.answers.push(record);
      return json({ answer: this.shapeAnswer(record, role) }, 201);
    }

    // Longest alternative first so `sources/remove` cannot be matched by `sources`.
    const answerAction = url.match(
      /\/answers\/([^/?]+)(?:\/(sources\/remove|sources|approve|archive|restore))?$/,
    );
    if (answerAction) {
      const record = this.answer(String(answerAction[1]));
      if (!record) return fail("not_found", "No answer", 404);
      const action = answerAction[2];

      if (!action && method === "GET") return json({ answer: this.shapeAnswer(record, role) });
      if (!action && method === "PATCH") {
        if (role === "employee") return fail("forbidden", "Role 'employee' cannot edit library answers", 403);
        const rewording = typeof body.answer === "string" && body.answer !== record.answer;
        if (typeof body.answer === "string") record.answer = body.answer;
        if (typeof body.category === "string") record.category = body.category;
        if (typeof body.question === "string") record.question = body.question;
        if (rewording && record.status === "approved") {
          record.status = "draft";
          record.approved_by = null;
          record.approved_at = null;
        }
        return json({ answer: this.shapeAnswer(record, role) });
      }
      if (!action && method === "DELETE") {
        const used = this.items.filter(item => item.answer_id === record.id).length;
        if (record.approved_at) return fail("conflict", "Archive it instead of deleting it", 409);
        if (used) return fail("conflict", `It is used by ${used} questionnaire answer(s)`, 409);
        this.answers = this.answers.filter(entry => entry.id !== record.id);
        return json({ deleted: record.id });
      }
      if (action === "sources" && method === "POST") {
        record.sources.push({
          kind: String(body.kind), ref_id: String(body.ref_id),
          title: `Linked ${body.kind}`, detail: String(body.ref_id),
        });
        return json({ answer: this.shapeAnswer(record, role) }, 201);
      }
      if (action === "sources/remove" && method === "POST") {
        record.sources = record.sources.filter(
          source => !(source.kind === body.kind && source.ref_id === body.ref_id),
        );
        if (record.sources.length === 0 && record.status === "approved") {
          record.status = "draft";
          record.approved_by = null;
          record.approved_at = null;
        }
        return json({ answer: this.shapeAnswer(record, role) });
      }
      if (action === "approve" && method === "POST") {
        const gate = this.shapeAnswer(record, role).can.approve;
        if (!gate.allowed) {
          return fail(gate.reason.includes("approver") ? "forbidden" : "conflict", gate.reason,
            gate.reason.includes("approver") ? 403 : 409);
        }
        record.status = "approved";
        record.approved_by = actor.id;
        record.approved_at = NOW;
        record.overdue_review = false;
        return json({ answer: this.shapeAnswer(record, role) });
      }
      if ((action === "archive" || action === "restore") && method === "POST") {
        record.status = action === "archive" ? "archived" : "draft";
        if (action === "restore") { record.approved_by = null; record.approved_at = null; }
        return json({ answer: this.shapeAnswer(record, role) });
      }
    }

    if (/\/answer-matches(\?[^/]*)?$/.test(url) && method === "GET") {
      return json({ matches: this.matches(new URL(url, "http://x").searchParams.get("q") ?? "", role) });
    }

    /* ------------------------------------------------------ questionnaires */

    if (/\/questionnaires(\?[^/]*)?$/.test(url) && method === "GET") return questionnaireList();

    if (/\/questionnaires$/.test(url) && method === "POST") {
      const title = String(body.title ?? "").trim();
      if (!title) return fail("validation_failed", "A questionnaire needs a title", 422);
      const id = title.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 120);
      const record: FakeQuestionnaire = {
        id, title, requester: String(body.requester ?? ""), kind: String(body.kind ?? "document"),
        owner_user_id: String(body.owner_user_id ?? actor.id), status: "draft", note: "",
        due_at: body.due_at ?? null, overdue: false, submitted_at: null, submitted_by: null,
      };
      this.questionnaires.push(record);
      for (const [position, prompt] of (body.prompts ?? []).entries()) {
        this.items.push({
          id: this.nextItem++, questionnaire_id: id, position, prompt: String(prompt),
          response: "", answer_id: null, status: "unanswered",
          drafted_by: null, approved_by: null, approved_at: null,
        });
      }
      return json({ questionnaire: this.shapeQuestionnaire(record, role) }, 201);
    }

    const questionnaireAction = url.match(
      /\/questionnaires\/([^/?]+)(?:\/(submit|reopen|items|import|export))?(?:\?[^/]*)?$/,
    );
    if (questionnaireAction) {
      const record = this.questionnaires.find(entry => entry.id === String(questionnaireAction[1]));
      if (!record) return fail("not_found", "No questionnaire", 404);
      const action = questionnaireAction[2];

      if (action === "import" && method === "POST") {
        if (role === "employee" || role === "auditor") {
          return fail("forbidden", `Role '${role}' cannot add questions`, 403);
        }
        if (typeof body.csv !== "string") return fail("validation_failed", "'csv' must be the text of the file", 422);
        if (record.status === "submitted") return fail("conflict", `'${record.id}' is submitted`, 409);
        let rows = parseCsv(body.csv);
        let column = rows.length ? questionColumn(rows[0]!) : null;
        if (column === null) column = 0;
        else rows = rows.slice(1);
        const held = this.items.filter(item => item.questionnaire_id === record.id);
        const seen = new Set(held.map(item => questionKey(item.prompt)));
        const fresh: string[] = [];
        let blank = 0;
        let duplicates = 0;
        for (const row of rows) {
          const cell = (row[column] ?? "").trim();
          if (!cell) { blank++; continue; }
          if (seen.has(questionKey(cell))) { duplicates++; continue; }
          seen.add(questionKey(cell));
          fresh.push(cell);
        }
        const added = fresh.slice(0, Math.max(0, Math.min(IMPORT_LIMIT, MAX_ITEMS - held.length)));
        const start = held.reduce((last, item) => Math.max(last, item.position), -1) + 1;
        added.forEach((prompt, offset) => this.items.push({
          id: this.nextItem++, questionnaire_id: record.id, position: start + offset, prompt,
          response: "", answer_id: null, status: "unanswered",
          drafted_by: null, approved_by: null, approved_at: null,
        }));
        return json({
          questionnaire: this.shapeQuestionnaire(record, role),
          added: added.length, skipped_duplicates: duplicates, skipped_blank: blank,
          skipped_over_limit: fresh.length - added.length,
        });
      }
      if (action === "export" && method === "GET") {
        if (role === "employee" || role === "auditor") {
          return fail("forbidden", `Role '${role}' cannot read questionnaires`, 403);
        }
        const format = new URL(url, "http://x").searchParams.get("format") ?? "csv";
        if (format !== "csv" && format !== "json") return fail("validation_failed", "Format must be csv or json", 422);
        const shaped = this.shapeQuestionnaire(record, role);
        const rows = shaped.items.map(item => ({
          Question: item.prompt, Answer: item.response, Status: item.status,
          "Approved by": item.approved_by_name, "Approved at": item.approved_at, "Library answer": item.answer_id,
        }));
        const meta = {
          questionnaire_id: record.id, title: record.title, requester: record.requester, status: record.status,
          generated_at: NOW, generated_by: actor.name, row_count: rows.length, approved_count: shaped.item_approved,
          origin: shaped.origin,
          note: "Sample questionnaire. Demonstration data, not a reply to a customer.",
        };
        const header = ["Question", "Answer", "Status", "Approved by", "Approved at", "Library answer"];
        const content = format === "json"
          ? JSON.stringify({ questionnaire: meta, rows }, null, 2)
          : [header, ...rows.map(row => Object.values(row).map(value => spreadsheetSafe(value)))]
            .map(line => line.map(csvCell).join(",")).join("\r\n") + "\r\n";
        return json({
          content, format, filename: `nullexpert-questionnaire-${record.id}-${NOW.slice(0, 10)}.${format}`, meta,
        });
      }

      if (!action && method === "GET") return questionnaireOf(record.id);
      if (!action && method === "PATCH") {
        if (typeof body.title === "string") record.title = body.title;
        if (typeof body.requester === "string") record.requester = body.requester;
        return questionnaireOf(record.id);
      }
      if (!action && method === "DELETE") {
        if (record.status === "submitted") {
          return fail("conflict", "It was sent to a customer and is kept as a record", 409);
        }
        this.questionnaires = this.questionnaires.filter(entry => entry.id !== record.id);
        this.items = this.items.filter(item => item.questionnaire_id !== record.id);
        return json({ deleted: record.id });
      }
      if (action === "items" && method === "POST") {
        if (record.status === "submitted") return fail("conflict", "The questionnaire is submitted", 409);
        const position = this.items.filter(item => item.questionnaire_id === record.id).length;
        this.items.push({
          id: this.nextItem++, questionnaire_id: record.id, position, prompt: String(body.prompt),
          response: "", answer_id: null, status: "unanswered",
          drafted_by: null, approved_by: null, approved_at: null,
        });
        return json({ questionnaire: this.shapeQuestionnaire(record, role) }, 201);
      }
      if (action === "submit" && method === "POST") {
        const gate = this.shapeQuestionnaire(record, role).can.submit;
        if (!gate.allowed) {
          const forbidden = gate.reason.includes("approver or admin");
          return fail(forbidden ? "forbidden" : "conflict", gate.reason, forbidden ? 403 : 409);
        }
        record.status = "submitted";
        record.submitted_at = NOW;
        record.submitted_by = actor.id;
        return questionnaireOf(record.id);
      }
      if (action === "reopen" && method === "POST") {
        if (record.status !== "submitted") return fail("conflict", "It is not submitted", 409);
        record.status = "in_progress";
        record.submitted_at = null;
        record.submitted_by = null;
        return questionnaireOf(record.id);
      }
    }

    const itemAction = url.match(/\/questionnaire-items\/(\d+)\/(suggestions|answer|approve|promote)$/);
    if (itemAction) {
      const item = this.items.find(entry => entry.id === Number(itemAction[1]));
      if (!item) return fail("not_found", "No questionnaire item", 404);
      const parent = this.questionnaires.find(entry => entry.id === item.questionnaire_id)!;
      const action = itemAction[2];

      if (action === "suggestions" && method === "GET") {
        return json({ item_id: item.id, prompt: item.prompt, matches: this.matches(item.prompt, role) });
      }
      if (action === "answer" && method === "POST") {
        if (role === "employee") return fail("forbidden", "Role 'employee' cannot answer questionnaires", 403);
        if (parent.status === "submitted") {
          return fail("conflict", `'${parent.id}' is submitted. Reopen it before changing answers.`, 409);
        }
        if (body.answer_id) {
          const library = this.answer(String(body.answer_id));
          if (!library) return fail("validation_failed", "No library answer", 422);
          if (library.status !== "approved") {
            return fail("conflict", `Library answer is ${library.status}. Only approved wording can be reused.`, 409);
          }
        }
        item.response = String(body.response);
        item.answer_id = body.answer_id ? String(body.answer_id) : null;
        item.status = "drafted";
        item.drafted_by = actor.id;
        item.approved_by = null;
        item.approved_at = null;
        if (parent.status === "draft") parent.status = "in_progress";
        return questionnaireOf(parent.id);
      }
      if (action === "approve" && method === "POST") {
        const gate = this.shapeItem(item, role, parent.status === "submitted").can.approve;
        if (!gate.allowed) {
          const forbidden = gate.reason.includes("approver or admin");
          return fail(forbidden ? "forbidden" : "conflict", gate.reason, forbidden ? 403 : 409);
        }
        item.status = "approved";
        item.approved_by = actor.id;
        item.approved_at = NOW;
        return questionnaireOf(parent.id);
      }
      if (action === "promote" && method === "POST") {
        const gate = this.shapeItem(item, role, parent.status === "submitted").can.promote;
        if (!gate.allowed) return fail("conflict", gate.reason, 409);
        const id = item.prompt.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 120);
        this.answers.push({
          id, question: item.prompt, answer: item.response,
          category: String(body.category ?? "General"), status: "draft", owner_user_id: actor.id,
          approved_by: null, approved_at: null, next_review_at: FUTURE, overdue_review: false, sources: [],
        });
        item.answer_id = id;
        return json({ questionnaire: this.shapeQuestionnaire(parent, role) }, 201);
      }
    }

    /* ------------------------------------------------- public trust center */

    // No session involved: the acting user is never consulted here.
    const publicTrust = url.match(/\/api\/v1\/public\/trust(?:\/([^/?]*))?\/?$/);
    if (publicTrust) {
      if (method !== "GET") return fail("method_not_allowed", `${method} is not allowed`, 405);
      const asked = decodeURIComponent(publicTrust[1] ?? "");
      if (!asked || asked !== this.slug || !this.published) return fail("not_found", PUBLIC_NOT_FOUND, 404);
      return json({ page: this.shapePublicPage() });
    }

    /* -------------------------------------------------------- trust center */

    if (/\/trust-center\/public$/.test(url) && method === "GET") return json({ page: this.shapePublic() });
    if (/\/trust-center\/candidates$/.test(url) && method === "GET") {
      return json({
        frameworks: [{ id: "pci-dss-4", name: "PCI DSS", version: "v4.0.1" }],
        documents: [{ id: "pentest-2026", title: "External penetration test report 2026", category: "Assessment" }],
        answers: this.answers.filter(record => record.status === "approved")
          .map(record => ({ id: record.id, question: record.question, category: record.category })),
        subprocessors: [{ id: "aws", name: "Amazon Web Services", category: "Cloud provider" }],
      });
    }
    if (/\/trust-center\/items\/(\d+)$/.test(url) && method === "DELETE") {
      const id = Number(url.match(/\/items\/(\d+)$/)![1]);
      this.trustItems = this.trustItems.filter(item => item.id !== id);
      return json({ trust_center: this.shapeTrustCenter(role) });
    }
    if (/\/trust-center\/items$/.test(url) && method === "POST") {
      if (role === "employee") return fail("forbidden", "Role 'employee' cannot choose what is published", 403);
      const kind = String(body.kind);
      const refId = String(body.ref_id);
      if (kind === "answer") {
        const record = this.answer(refId);
        if (!record) return fail("validation_failed", "No library answer", 422);
        if (record.status !== "approved") {
          return fail("conflict", `Library answer is ${record.status}. Approve the wording first.`, 409);
        }
      }
      if (this.trustItems.some(item => item.kind === kind && item.ref_id === refId)) {
        return fail("conflict", `'${refId}' is already on the page`, 409);
      }
      this.trustItems.push({ id: this.nextTrustItem++, kind, ref_id: refId, position: 0 });
      return json({ trust_center: this.shapeTrustCenter(role) }, 201);
    }
    if (/\/trust-center\/(publish|unpublish)$/.test(url) && method === "POST") {
      const publishing = url.endsWith("/publish");
      if (role !== "admin" && role !== "approver") {
        return fail("forbidden", `Role '${role}' cannot publish the Trust Center. An approver or admin must.`, 403);
      }
      if (publishing) {
        if (this.trustItems.length === 0) {
          return fail("conflict", "Choose at least one framework, document, or answer before publishing.", 409);
        }
        this.published = NOW;
        this.publishedBy = actor.id;
        this.revision += 1;
      } else {
        if (!this.published) return fail("conflict", "The Trust Center is not published", 409);
        this.published = null;
        this.publishedBy = null;
      }
      return json({ trust_center: this.shapeTrustCenter(role) });
    }
    if (/\/trust-center$/.test(url) && method === "GET") {
      return json({ trust_center: this.shapeTrustCenter(role) });
    }
    if (/\/trust-center$/.test(url) && method === "PATCH") {
      if (role === "employee") return fail("forbidden", "Role 'employee' cannot edit the Trust Center", 403);
      // Checked before anything is applied, so a refused address changes nothing.
      const address = "slug" in body ? this.checkSlug(body.slug) : null;
      if (address instanceof Response) return address;
      for (const key of ["headline", "intro", "contact_email", "accent", "request_access_note"] as const) {
        if (typeof body[key] === "string") this.copy[key] = body[key];
      }
      if (address) this.slug = address.slug;
      return json({ trust_center: this.shapeTrustCenter(role) });
    }

    return fail("not_found", `No fake route for ${url}`, 404);
  };

  private matches(prompt: string, role: string) {
    const asked = terms(prompt);
    if (asked.size === 0) return [];
    const results: Array<Record<string, unknown>> = [];
    for (const record of this.answers) {
      if (record.status !== "approved") continue;
      const candidate = terms(record.question);
      const shared = [...asked.keys()].filter(key => candidate.has(key));
      if (shared.length === 0) continue;
      const score = (2 * shared.length) / (asked.size + candidate.size);
      if (shared.length < 2 && score < 0.25) continue;
      results.push({
        ...this.shapeAnswer(record, role),
        match_score: Math.round(score * 100),
        matched_terms: shared.map(key => candidate.get(key)!).sort(),
      });
    }
    results.sort((first, second) => Number(second.match_score) - Number(first.match_score));
    return results.slice(0, 5);
  }
}
