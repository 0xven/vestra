// Shared by the browser forms (client checks) and the request handler
// (authoritative checks). Pure: no DOM or Worker types.
import { FRAMEWORKS } from "../../src/data/claims";

export const KINDS = ["demo", "pilot", "design_partner", "investor", "contact", "interest"] as const;
export type Kind = (typeof KINDS)[number];

export const KIND_LABELS: Record<Kind, string> = {
  demo: "Demo request",
  pilot: "Pilot request",
  design_partner: "Design partner application",
  investor: "Investor conversation",
  contact: "Contact message",
  interest: "Interest",
};

export const FRAMEWORK_OPTIONS: readonly string[] = [...FRAMEWORKS.map((f) => f.name), "Not sure yet"];

export const LIMITS = { name: 120, email: 254, company: 160, role: 120, message: 2000, item: 80 } as const;

export interface SiteRequest {
  kind: Kind;
  name: string;
  email: string;
  company: string;
  role: string;
  message: string;
  item?: string;
  frameworks: string[];
}

export type FieldErrors = Partial<Record<keyof SiteRequest, string>>;
export type ValidationResult = { ok: true; value: SiteRequest } | { ok: false; fields: FieldErrors };

const EMAIL_RE = /^[^\s@<>",;:()[\]\\]+@[^\s@<>",;:()[\]\\]+\.[^\s@<>",;:()[\]\\]+$/;
const LINE_BREAK_RE = /[\r\n]/;

export function validateSiteRequest(input: unknown, isKnownInterestItem: (id: string) => boolean): ValidationResult {
  const fields: FieldErrors = {};
  const raw = (typeof input === "object" && input !== null ? input : {}) as Record<string, unknown>;

  const kindRaw = raw["kind"];
  const kind = (KINDS as readonly unknown[]).includes(kindRaw) ? (kindRaw as Kind) : undefined;
  if (!kind) fields.kind = "Choose a valid request type.";

  function text(
    key: "name" | "email" | "company" | "role" | "message" | "item",
    label: string,
    max: number,
    required: boolean,
    singleLine: boolean,
  ): string {
    const v = raw[key];
    if (v === undefined || v === null) {
      if (required) fields[key] = `${label} is required.`;
      return "";
    }
    if (typeof v !== "string") {
      fields[key] = `${label} must be text.`;
      return "";
    }
    const s = v.trim();
    if (!s) {
      if (required) fields[key] = `${label} is required.`;
      return "";
    }
    if (singleLine && LINE_BREAK_RE.test(s)) fields[key] = `${label} must be a single line.`;
    else if (s.length > max) fields[key] = `${label} must be ${max} characters or fewer.`;
    return s;
  }

  const name = text("name", "Name", LIMITS.name, kind !== "interest", true);
  const email = text("email", kind === "investor" ? "Email" : "Work email", LIMITS.email, true, true);
  if (email && !fields.email && !EMAIL_RE.test(email)) fields.email = "Enter a valid email address.";
  // Angel investors may have no firm, so company is optional for that kind only.
  const company = text("company", "Company", LIMITS.company, kind !== "investor", true);
  const role = text("role", "Role", LIMITS.role, false, true);
  const message = text("message", "Message", LIMITS.message, false, false);
  const item = text("item", "Item", LIMITS.item, kind === "interest", true);
  if (kind === "interest" && item && !fields.item && !isKnownInterestItem(item)) {
    fields.item = "Choose an item from the roadmap.";
  }

  const frameworks: string[] = [];
  const fw = raw["frameworks"];
  if (fw !== undefined && fw !== null) {
    if (!Array.isArray(fw)) fields.frameworks = "Frameworks must be a list.";
    else {
      for (const entry of fw) {
        if (typeof entry === "string" && FRAMEWORK_OPTIONS.includes(entry.trim())) {
          const v = entry.trim();
          if (!frameworks.includes(v)) frameworks.push(v);
        } else {
          fields.frameworks = "Choose from the listed frameworks.";
        }
      }
    }
  }

  if (Object.keys(fields).length > 0 || !kind) return { ok: false, fields };
  const value: SiteRequest = { kind, name, email, company, role, message, frameworks };
  if (kind === "interest") value.item = item;
  return { ok: true, value };
}
