// Hero console showcase controller. Bundled by Astro (CSP: script-src 'self').
import { motionAllowed } from "./motion";
import { MOTION_EVENT } from "./prefs";
import { initTabs, type TabsController } from "./tabs";

const wiredRoots = new WeakSet<HTMLElement>();

export function initHeroShowcase(root: HTMLElement): TabsController | null {
  if (wiredRoots.has(root)) return null;
  wiredRoots.add(root);

  const urlDisplay = root.querySelector<HTMLElement>("[data-console-url-display]");
  let timer = 0;
  let paused = false;

  const stopAutoplay = (): void => {
    paused = true;
    if (timer) {
      window.clearInterval(timer);
      timer = 0;
    }
  };

  const controller = initTabs(root, {
    onSelect: ({ tab, userInitiated }) => {
      const nextUrl = tab.dataset.consoleUrl ?? tab.getAttribute("data-console-url");
      if (urlDisplay && nextUrl) {
        urlDisplay.textContent = nextUrl;
      }
      if (userInitiated) stopAutoplay();
    },
  });

  if (!controller) return null;

  // Optional opt-in autoplay pauses permanently on the first user interaction.
  const autoplayAttr = root.getAttribute("data-autoplay");
  if (autoplayAttr && autoplayAttr !== "false" && typeof window !== "undefined") {
    const parsedMs = Number(autoplayAttr);
    const intervalMs = Number.isFinite(parsedMs) && parsedMs >= 2000 ? parsedMs : 7000;

    const pauseEvents = ["pointerdown", "pointerenter", "focusin", "keydown"] as const;
    for (const evt of pauseEvents) {
      root.addEventListener(evt, stopAutoplay, { once: true });
    }

    const syncAutoplay = (): void => {
      if (paused || !motionAllowed()) {
        if (timer) {
          window.clearInterval(timer);
          timer = 0;
        }
        return;
      }
      if (!timer && controller.tabs.length > 1) {
        timer = window.setInterval(() => {
          if (paused || !motionAllowed()) return;
          const next = (controller.currentIndex() + 1) % controller.tabs.length;
          controller.select(next, { focus: false, userInitiated: false });
        }, intervalMs);
      }
    };

    syncAutoplay();
    document.addEventListener("visibilitychange", syncAutoplay);
    document.addEventListener(MOTION_EVENT, syncAutoplay);
  }

  return controller;
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll<HTMLElement>("[data-hero-showcase][data-tabs]")) {
    initHeroShowcase(root);
  }
}
