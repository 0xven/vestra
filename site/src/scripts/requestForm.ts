// Progressive enhancement for every <form data-request-form>. Bundled by
// Astro (no inline script). Validation is shared with the server.
import { findClaim } from "../data/derived";
import { KINDS, validateSiteRequest, type FieldErrors, type Kind } from "../../server/core/validation";
import { createSender } from "./requestClient";

const ORDER = ["kind", "name", "email", "company", "role", "frameworks", "message", "item"] as const;

const isRoadmapItem = (id: string): boolean => {
  const c = findClaim(id);
  return c !== undefined && c.tier !== "live";
};

function init(form: HTMLFormElement): void {
  const sender = createSender();
  const submit = form.querySelector<HTMLButtonElement>("button[type=submit]");
  const status = form.querySelector<HTMLElement>("[data-status]");
  const success = form.parentElement?.querySelector<HTMLElement>("[data-success]") ?? null;
  // The button ships disabled so a visitor without working JavaScript cannot submit natively.
  if (submit) submit.disabled = false;
  const itemEl = form.elements.namedItem("item");
  const itemRow = form.querySelector<HTMLElement>("[data-item-row]");
  const itemLabel = form.querySelector<HTMLElement>("[data-item-label]");

  // The full variant offers the kind as a radio group; the others send a hidden input.
  const kindGroup = form.querySelector<HTMLElement>("[data-kind-group]");
  const kindRadios = (): HTMLInputElement[] => [...form.querySelectorAll<HTMLInputElement>('input[type="radio"][name="kind"]')];
  const submitLabel = submit?.hasAttribute("data-dynamic-label") ? submit.querySelector<HTMLElement>("[data-submit-label]") : null;
  const syncSubmitLabel = (): void => {
    const chosen = kindRadios().find((r) => r.checked);
    if (submitLabel && chosen?.dataset["submit"]) submitLabel.textContent = chosen.dataset["submit"];
  };

  const field = (name: string): HTMLElement | null => {
    if (name === "frameworks") return form.querySelector<HTMLElement>("[data-frameworks]");
    if (name === "kind" && kindGroup) return kindGroup;
    const el = form.elements.namedItem(name);
    return el instanceof HTMLElement ? el : null;
  };
  const errorEl = (name: string): HTMLElement | null => form.querySelector<HTMLElement>(`[data-error-for="${name}"]`);

  // Contact page: preselect from ?kind= and ?item=. Unknown kind falls back to contact.
  if (form.hasAttribute("data-read-query") && kindGroup) {
    const params = new URLSearchParams(location.search);
    const wanted = params.get("kind") ?? "";
    let kind: Kind = (KINDS as readonly string[]).includes(wanted) ? (wanted as Kind) : "contact";
    const item = params.get("item") ?? "";
    if (kind === "interest" && !(isRoadmapItem(item) && itemEl instanceof HTMLInputElement)) kind = "contact";
    if (kind === "interest") {
      const option = kindGroup.querySelector<HTMLElement>("[data-kind-interest]");
      const radio = option?.querySelector<HTMLInputElement>("input");
      if (option && radio) {
        radio.disabled = false;
        option.hidden = false;
      }
    }
    for (const r of kindRadios()) r.checked = r.value === kind && !r.disabled;
    if (kind === "interest" && itemEl instanceof HTMLInputElement) {
      itemEl.value = item;
      if (itemLabel) itemLabel.textContent = findClaim(item)?.name ?? item;
      if (itemRow) itemRow.hidden = false;
    }
  }
  if (kindGroup) {
    syncSubmitLabel();
    kindGroup.addEventListener("change", syncSubmitLabel);
  }

  function clearErrors(): void {
    for (const el of form.querySelectorAll<HTMLElement>("[data-error-for]")) {
      el.textContent = "";
      el.hidden = true;
    }
    for (const el of form.querySelectorAll<HTMLElement>("[aria-invalid]")) {
      el.removeAttribute("aria-invalid");
      el.removeAttribute("aria-describedby");
    }
  }

  function showErrors(fields: FieldErrors): void {
    let first: HTMLElement | null = null;
    for (const name of ORDER) {
      const message = fields[name];
      if (!message) continue;
      const err = errorEl(name);
      const control = field(name);
      if (err) {
        err.textContent = message;
        err.hidden = false;
      }
      if (control && err) {
        control.setAttribute("aria-invalid", "true");
        control.setAttribute("aria-describedby", err.id);
      }
      first ??= control;
    }
    first?.focus();
  }

  function collect(): Record<string, unknown> {
    const data = new FormData(form);
    const str = (k: string) => (typeof data.get(k) === "string" ? (data.get(k) as string) : "");
    return {
      kind: str("kind"),
      name: str("name"),
      email: str("email"),
      company: str("company"),
      role: str("role"),
      message: str("message"),
      ...(str("item") ? { item: str("item") } : {}),
      frameworks: data.getAll("frameworks").filter((v): v is string => typeof v === "string"),
      website: str("website"),
    };
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (sender.pending) return;
    clearErrors();
    if (status) status.textContent = "";
    const payload = collect();
    const check = validateSiteRequest(payload, isRoadmapItem);
    if (!check.ok) {
      showErrors(check.fields);
      if (status) status.textContent = "Please check the highlighted fields.";
      return;
    }
    if (submit) {
      submit.disabled = true;
      submit.setAttribute("aria-busy", "true");
    }
    if (status) status.textContent = "Sending...";
    const result = await sender.send({ ...check.value, website: payload["website"] });
    if (submit) {
      submit.disabled = false;
      submit.removeAttribute("aria-busy");
    }
    if (result.status === "sent") {
      form.hidden = true;
      if (success) {
        success.hidden = false;
        success.focus();
      }
      return;
    }
    if (result.status === "error") {
      if (status) status.textContent = result.error;
      showErrors(result.fields);
    }
  });
}

for (const form of document.querySelectorAll<HTMLFormElement>("form[data-request-form]")) init(form);
