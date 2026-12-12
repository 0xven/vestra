// India Privacy Operations tab switcher. Bundled by Astro (CSP: script-src 'self').
import { initTabs, type TabsController } from "./tabs";

const wiredRoots = new WeakSet<HTMLElement>();

export function initPrivacyTabs(root: HTMLElement): TabsController | null {
  if (wiredRoots.has(root)) return null;
  wiredRoots.add(root);
  return initTabs(root);
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll<HTMLElement>("[data-privacy-tabs][data-tabs]")) {
    initPrivacyTabs(root);
  }
}
