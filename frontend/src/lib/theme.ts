const STORAGE_KEY = "nullexpert-theme";
export type ThemeChoice = "light" | "dark";

/** What the page is actually rendering right now: an explicit choice, or the OS preference. */
export function resolvedTheme(): ThemeChoice {
  const stored = document.documentElement.dataset.theme;
  if (stored === "light" || stored === "dark") return stored;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** Sets an explicit theme and persists it; the index.html bootstrap script reads this back before paint. */
export function setTheme(theme: ThemeChoice) {
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem(STORAGE_KEY, theme); } catch { /* private browsing, etc. - session-only is fine */ }
}
