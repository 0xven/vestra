// MCP client config switcher and clipboard copy controller.
// Bundled by Astro (CSP: script-src 'self').
import { initTabs, type TabsController } from "./tabs";

const wiredRoots = new WeakSet<HTMLElement>();
const RESET_DELAY_MS = 2200;

function findCodeText(root: HTMLElement, button: HTMLButtonElement): string {
  const targetId = button.dataset.copyTarget;
  if (targetId) {
    const target = root.ownerDocument.getElementById(targetId);
    const text = target?.textContent?.trim();
    if (text) return text;
  }

  const enclosingPanel = button.closest<HTMLElement>('[role="tabpanel"]');
  if (enclosingPanel) {
    const code = enclosingPanel.querySelector<HTMLElement>("pre code, pre, code");
    if (code?.textContent) return code.textContent.trim();
  }

  // Find the active visible tabpanel owned directly by this switcher.
  for (const panel of root.querySelectorAll<HTMLElement>('[role="tabpanel"]')) {
    if (panel.closest("[data-tabs]") !== root) continue;
    if (panel.hidden) continue;
    const code = panel.querySelector<HTMLElement>("pre code, pre, code");
    if (code?.textContent) return code.textContent.trim();
  }

  const fallback = root.querySelector<HTMLElement>("pre code");
  return fallback?.textContent?.trim() ?? "";
}

function findStatusElement(root: HTMLElement, button: HTMLButtonElement): HTMLElement | null {
  const enclosingPanel = button.closest<HTMLElement>('[role="tabpanel"]');
  const scoped = enclosingPanel?.querySelector<HTMLElement>("[data-copy-status]");
  if (scoped) return scoped;
  return root.querySelector<HTMLElement>("[data-copy-status]");
}

export function initMcpTabs(root: HTMLElement): TabsController | null {
  if (wiredRoots.has(root)) return null;
  wiredRoots.add(root);

  const timers = new WeakMap<HTMLButtonElement, number>();
  const copyButtons = [...root.querySelectorAll<HTMLButtonElement>("button[data-copy-code]")];

  const resetButton = (btn: HTMLButtonElement): void => {
    const existing = timers.get(btn);
    if (existing) {
      window.clearTimeout(existing);
      timers.delete(btn);
    }
    delete btn.dataset.copied;
  };

  // Initialize any nested sub-tabs inside the MCP workbench (e.g. output preview switcher).
  for (const nested of root.querySelectorAll<HTMLElement>("[data-tabs]")) {
    if (nested !== root) initTabs(nested);
  }

  const controller = initTabs(root, {
    onSelect: () => {
      for (const btn of copyButtons) {
        if (!btn.closest('[role="tabpanel"]')) {
          resetButton(btn);
          const status = findStatusElement(root, btn);
          if (status) status.textContent = "";
        }
      }
    },
  });

  if (!controller) return null;

  for (const btn of copyButtons) {
    btn.addEventListener("click", async () => {
      const codeText = findCodeText(root, btn);
      const status = findStatusElement(root, btn);
      if (!codeText) return;

      const clipboard = typeof navigator !== "undefined" ? navigator.clipboard : undefined;
      if (!clipboard || typeof clipboard.writeText !== "function") {
        if (status) status.textContent = "Clipboard unavailable";
        return;
      }

      try {
        await clipboard.writeText(codeText);
        resetButton(btn);
        btn.dataset.copied = "true";
        if (status) status.textContent = "Copied to clipboard";

        const timeoutId = window.setTimeout(() => {
          delete btn.dataset.copied;
          timers.delete(btn);
          if (status && status.textContent === "Copied to clipboard") {
            status.textContent = "";
          }
        }, RESET_DELAY_MS);
        timers.set(btn, timeoutId);
      } catch {
        delete btn.dataset.copied;
        if (status) status.textContent = "Could not copy to clipboard";
      }
    });
  }

  return controller;
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll<HTMLElement>("[data-mcp-switcher][data-tabs]")) {
    initMcpTabs(root);
  }
}
