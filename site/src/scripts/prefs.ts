export type Pref = "theme" | "motion";
export type ThemeMode = "dark" | "light";
export type MotionMode = "on" | "off";

export const STORAGE_PREFIX = "vestra-";
export const DEFAULT_THEME: ThemeMode = "dark";
export const THEME_EVENT = "vestra-themechange";
export const MOTION_EVENT = "vestra-motionchange";

export function prefKey(key: Pref): string {
  return `${STORAGE_PREFIX}${key}`;
}

export function readPref(storage: Pick<Storage, "getItem"> | undefined, key: Pref): string | null {
  try {
    return storage?.getItem(prefKey(key)) ?? null;
  } catch {
    return null;
  }
}

export function writePref(storage: Pick<Storage, "setItem"> | undefined, key: Pref, value: string): void {
  try {
    storage?.setItem(prefKey(key), value);
  } catch {
    // Page-local preferences still work when persistence is unavailable.
  }
}

export function browserStorage(): Storage | undefined {
  if (typeof window === "undefined") return undefined;
  try {
    return window.localStorage;
  } catch {
    return undefined;
  }
}

export function readThemePref(storage: Pick<Storage, "getItem"> | undefined = browserStorage()): ThemeMode {
  const stored = readPref(storage, "theme");
  if (stored === "light" || stored === "dark") return stored;
  return DEFAULT_THEME;
}

export function readMotionPref(storage: Pick<Storage, "getItem"> | undefined = browserStorage()): MotionMode {
  return readPref(storage, "motion") === "off" ? "off" : "on";
}

export function dispatchThemeChange(
  theme: ThemeMode,
  target: EventTarget | undefined = typeof document !== "undefined" ? document : undefined,
): void {
  target?.dispatchEvent(new CustomEvent<ThemeMode>(THEME_EVENT, { detail: theme }));
}

export function dispatchMotionChange(
  motion: MotionMode,
  target: EventTarget | undefined = typeof document !== "undefined" ? document : undefined,
): void {
  target?.dispatchEvent(new CustomEvent<MotionMode>(MOTION_EVENT, { detail: motion }));
}
