// Theme controller for Vestra public site. Bundled by Astro (CSP: script-src 'self').
// Default theme on :root is Dark Obsidian; light mode activates via data-theme="light".
import {
  DEFAULT_THEME,
  browserStorage,
  dispatchThemeChange,
  prefKey,
  readThemePref,
  writePref,
  type ThemeMode,
} from "./prefs";

const THEME_COLORS: Record<ThemeMode, string> = {
  dark: "#07090f",
  light: "#f7f8fb",
};

const wiredButtons = new WeakSet<HTMLButtonElement>();
const wiredStorageDocs = new WeakSet<Document>();

function currentTheme(root: HTMLElement): ThemeMode {
  const attr = root.getAttribute("data-theme");
  if (attr === "dark" || attr === "light") return attr;
  return readThemePref(browserStorage());
}

function canTransition(root: HTMLElement, doc: Document): boolean {
  if (root.dataset.motion === "off") return false;
  if (doc.visibilityState !== "visible") return false;
  if (typeof doc.startViewTransition !== "function") return false;
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return false;
  }
  return true;
}

export function initTheme(doc: Document = document): void {
  const root = doc.documentElement;
  const buttons = [...doc.querySelectorAll<HTMLButtonElement>("button[data-theme-toggle]")];
  const themeColorMeta = doc.querySelector<HTMLMetaElement>("meta[data-theme-color]");

  const sync = (mode: ThemeMode): void => {
    if (themeColorMeta) themeColorMeta.setAttribute("content", THEME_COLORS[mode]);
    for (const btn of buttons) {
      btn.dataset.mode = mode;
      btn.setAttribute("aria-pressed", String(mode === "light"));
      btn.setAttribute("aria-label", mode === "dark" ? "Switch to light theme" : "Switch to dark theme");
      const label = btn.querySelector<HTMLElement>("[data-theme-label]");
      if (label) label.textContent = mode === "dark" ? "Dark" : "Light";
      btn.hidden = false;
    }
  };

  const apply = (next: ThemeMode, persist: boolean): void => {
    root.setAttribute("data-theme", next);
    if (persist) writePref(browserStorage(), "theme", next);
    sync(next);
    dispatchThemeChange(next, doc);
  };

  const initial = currentTheme(root) ?? DEFAULT_THEME;
  if (root.getAttribute("data-theme") !== initial) {
    root.setAttribute("data-theme", initial);
  }
  sync(initial);

  for (const btn of buttons) {
    if (wiredButtons.has(btn)) continue;
    wiredButtons.add(btn);

    btn.addEventListener("click", () => {
      const next: ThemeMode = currentTheme(root) === "dark" ? "light" : "dark";
      if (!canTransition(root, doc)) {
        apply(next, true);
        return;
      }

      const rect = btn.getBoundingClientRect();
      const x = rect.left + rect.width / 2;
      const y = rect.top + rect.height / 2;
      const radius = Math.hypot(
        Math.max(x, window.innerWidth - x),
        Math.max(y, window.innerHeight - y),
      );

      root.classList.add("theme-vt");
      let vt: ViewTransition;
      try {
        vt = doc.startViewTransition(() => apply(next, true));
      } catch {
        root.classList.remove("theme-vt");
        apply(next, true);
        return;
      }

      vt.ready
        .then(() => {
          if (typeof root.animate === "function") {
            root.animate(
              { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
              {
                duration: 260,
                easing: "cubic-bezier(0.16, 1, 0.3, 1)",
                pseudoElement: "::view-transition-new(root)",
              },
            );
          }
        })
        .catch(() => undefined);
      vt.finished.catch(() => undefined).finally(() => root.classList.remove("theme-vt"));
    });
  }

  if (typeof window !== "undefined" && !wiredStorageDocs.has(doc)) {
    wiredStorageDocs.add(doc);
    window.addEventListener("storage", (event) => {
      if (event.key !== prefKey("theme")) return;
      const next: ThemeMode = event.newValue === "light" ? "light" : "dark";
      if (currentTheme(root) !== next) apply(next, false);
    });
  }
}

if (typeof document !== "undefined") {
  initTheme(document);
}
