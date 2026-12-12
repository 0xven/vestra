import { KIND_LABELS, type SiteRequest } from "./validation";

const oneLine = (s: string): string => s.replace(/[\r\n]+/g, " ").trim();

export function emailSubject(v: SiteRequest): string {
  const who = v.name || v.email;
  const item = v.kind === "interest" && v.item ? ` [${v.item}]` : "";
  const company = v.company ? ` (${v.company})` : "";
  return oneLine(`${KIND_LABELS[v.kind]}: ${who}${company}${item}`);
}

export function emailText(v: SiteRequest, submittedAt: string, country: string | null): string {
  return [
    KIND_LABELS[v.kind],
    "",
    `Name: ${v.name || "(not given)"}`,
    `Email: ${v.email}`,
    `Company: ${v.company || "(not given)"}`,
    `Role: ${v.role || "(not given)"}`,
    ...(v.item ? [`Item: ${v.item}`] : []),
    `Frameworks: ${v.frameworks.length ? v.frameworks.join(", ") : "(none selected)"}`,
    `Submitted at: ${submittedAt}`,
    `Country: ${country ?? "(unknown)"}`,
    "",
    "Message:",
    v.message || "(none)",
    "",
  ].join("\n");
}
