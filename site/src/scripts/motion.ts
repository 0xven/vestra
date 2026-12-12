// Motion contract for the Vestra public site. Bundled by Astro (CSP: script-src 'self').
//
//   data-reveal          a block fades and rises in when it scrolls into view
//   data-reveal-stagger  the children of a list reveal in sequence via data-rv-step="0".."7"
//   data-count           an element holding an integer counts up using tabular numerals
//
// The HTML always holds the final state. Pending classes apply only when motion
// is allowed, the document is visible, and the element starts below the fold.
// Without JavaScript, with reduced motion, or in a hidden tab, nothing is hidden.
import {
  browserStorage,
  dispatchMotionChange,
  readMotionPref,
  writePref,
  type MotionMode,
} from "./prefs";

const root = typeof document !== "undefined" ? document.documentElement : null;
const reduceQuery =
  typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : null;

/** True when animation may run right now. */
export const motionAllowed = (): boolean => {
  if (!root || typeof document === "undefined") return false;
  return (
    root.dataset.motion !== "off" &&
    !(reduceQuery?.matches ?? false) &&
    document.visibilityState === "visible"
  );
};

/** True when the element starts below the current viewport. */
export const belowFold = (el: Element): boolean =>
  typeof window !== "undefined" && el.getBoundingClientRect().top > window.innerHeight;

/** True when any part of the element is inside the viewport. */
export const inView = (el: Element): boolean => {
  if (typeof window === "undefined") return false;
  const r = el.getBoundingClientRect();
  return r.bottom > 0 && r.top < window.innerHeight && r.width > 0;
};

/**
 * Calls `run` once, the first time the element is at least `ratio` visible
 * while the document is visible. Used by components for one-time effects.
 */
export function onceVisible(el: Element, run: () => void, ratio = 0.35): void {
  if (typeof window === "undefined" || !("IntersectionObserver" in window)) return;
  let done = false;
  let seen = false;

  const fire = (): void => {
    if (done) return;
    done = true;
    io.disconnect();
    document.removeEventListener("visibilitychange", onShow);
    run();
  };

  const thresholds = [...new Set([0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1, ratio])].sort(
    (a, b) => a - b,
  );

  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        seen =
          entry.isIntersecting &&
          (entry.intersectionRatio >= ratio * 0.9 ||
            entry.intersectionRect.height >= window.innerHeight * 0.4);
        if (seen && document.visibilityState === "visible") fire();
      }
    },
    { threshold: thresholds },
  );

  const onShow = (): void => {
    if (document.visibilityState === "visible" && seen) fire();
  };

  document.addEventListener("visibilitychange", onShow);
  io.observe(el);
}

const easeOut = (t: number): number => 1 - Math.pow(1 - t, 3);

/* ------------------------------------------------------------------ */
/* Scroll reveal (uses data-rv-step="0".."7" with zero inline styles) */
/* ------------------------------------------------------------------ */

const STAGGER_MAX_STEP = 7;
const STEP_CLEANUP_MS = 900;
const pending = new Set<HTMLElement>();
let revealIO: IntersectionObserver | null = null;

const show = (el: HTMLElement, step?: number): void => {
  if (!pending.has(el)) return;
  pending.delete(el);
  revealIO?.unobserve(el);

  if (step !== undefined) {
    const clamped = Math.min(Math.max(step, 0), STAGGER_MAX_STEP);
    el.dataset.rvStep = String(clamped);
    window.setTimeout(() => {
      delete el.dataset.rvStep;
    }, STEP_CLEANUP_MS);
  } else {
    delete el.dataset.rvStep;
  }

  el.classList.remove("rv-pending");
  el.classList.add("rv-in");
};

const showAll = (): void => {
  for (const el of [...pending]) show(el);
};

function initReveal(): void {
  const targetSet = new Set<HTMLElement>();
  for (const el of document.querySelectorAll<HTMLElement>("[data-reveal]")) {
    targetSet.add(el);
  }
  for (const list of document.querySelectorAll<HTMLElement>("[data-reveal-stagger]")) {
    for (const child of list.children) {
      if (child instanceof HTMLElement) targetSet.add(child);
    }
  }

  const targets = [...targetSet].filter((el) => belowFold(el));
  if (!targets.length) return;

  revealIO = new IntersectionObserver(
    (entries) => {
      const entering = entries
        .filter((entry) => entry.isIntersecting)
        .map((entry) => entry.target as HTMLElement)
        .sort(
          (a, b) =>
            a.getBoundingClientRect().top - b.getBoundingClientRect().top ||
            a.getBoundingClientRect().left - b.getBoundingClientRect().left,
        );

      let step = 0;
      for (const el of entering) {
        const staggered = Boolean(el.parentElement?.hasAttribute("data-reveal-stagger"));
        show(el, staggered ? Math.min(step++, STAGGER_MAX_STEP) : undefined);
      }
    },
    { rootMargin: "0px 0px -8% 0px", threshold: 0 },
  );

  for (const el of targets) {
    pending.add(el);
    el.classList.add("rv-pending");
    revealIO.observe(el);
  }
}

/* ------------------------------------------------------------------ */
/* Count up (relies on tabular-nums CSS, zero inline width properties) */
/* ------------------------------------------------------------------ */

const counting = new Map<HTMLElement, { final: string; cancel: () => void }>();

const finishCount = (el: HTMLElement): void => {
  const entry = counting.get(el);
  if (!entry) return;
  entry.cancel();
  el.textContent = entry.final;
  el.classList.remove("count-run");
  counting.delete(el);
};

function initCount(): void {
  const els = [...document.querySelectorAll<HTMLElement>("[data-count]")].filter((el) =>
    belowFold(el),
  );

  for (const el of els) {
    const final = (el.textContent ?? "").trim();
    if (!/^\d{1,7}$/.test(final)) continue;
    const target = Number(final);
    if (target < 2) continue;

    let raf = 0;
    counting.set(el, { final, cancel: () => cancelAnimationFrame(raf) });
    el.classList.add("count-run");

    // Assistive technology reads the real value throughout; only the visible digits run.
    const shown = document.createElement("span");
    shown.setAttribute("aria-hidden", "true");
    shown.textContent = "0";
    const real = document.createElement("span");
    real.className = "sr-only";
    real.textContent = final;
    el.replaceChildren(shown, real);

    onceVisible(
      el,
      () => {
        const startTime = performance.now();
        const duration = Math.min(900, 480 + target * 4);
        const tick = (now: number): void => {
          const t = Math.min(1, (now - startTime) / duration);
          shown.textContent = String(Math.round(easeOut(t) * target));
          if (t < 1) {
            raf = requestAnimationFrame(tick);
          } else {
            finishCount(el);
          }
        };
        raf = requestAnimationFrame(tick);
        const current = counting.get(el);
        if (current) current.cancel = () => cancelAnimationFrame(raf);
      },
      0.6,
    );
  }
}

const finishAllCounts = (): void => {
  for (const el of [...counting.keys()]) finishCount(el);
};

/* ------------------------------------------------------------------ */
/* Lifecycle & motion toggle                                           */
/* ------------------------------------------------------------------ */

let started = false;
const wiredMotionDocs = new WeakSet<Document>();
const wiredMotionButtons = new WeakSet<HTMLButtonElement>();

function start(): void {
  if (
    started ||
    !root ||
    !motionAllowed() ||
    typeof window === "undefined" ||
    !("IntersectionObserver" in window)
  ) {
    return;
  }
  started = true;
  root.classList.add("motion");
  initReveal();
  initCount();
}

export function initMotion(doc: Document = document): void {
  const docRoot = doc.documentElement;
  if (!docRoot.dataset.motion && readMotionPref(browserStorage()) === "off") {
    docRoot.dataset.motion = "off";
  }

  start();

  if (!wiredMotionDocs.has(doc)) {
    wiredMotionDocs.add(doc);

    doc.addEventListener("visibilitychange", () => {
      if (doc.visibilityState === "visible") {
        start();
      } else {
        showAll();
        finishAllCounts();
      }
    });

    reduceQuery?.addEventListener("change", () => {
      if (reduceQuery.matches) {
        showAll();
        finishAllCounts();
      }
    });

    if (typeof window !== "undefined") {
      window.addEventListener("beforeprint", () => {
        showAll();
        finishAllCounts();
      });
    }
  }

  const toggles = [...doc.querySelectorAll<HTMLButtonElement>(".motion-toggle")];
  if (!toggles.length) return;

  const syncToggles = (): void => {
    const enabled = docRoot.dataset.motion !== "off";
    for (const btn of toggles) {
      btn.setAttribute("aria-pressed", String(enabled));
      const label = btn.querySelector<HTMLElement>("[data-motion-label]");
      if (label) label.textContent = enabled ? "On" : "Off";
      btn.hidden = false;
    }
  };

  syncToggles();

  for (const btn of toggles) {
    if (wiredMotionButtons.has(btn)) continue;
    wiredMotionButtons.add(btn);
    btn.addEventListener("click", () => {
      const value: MotionMode = docRoot.dataset.motion === "off" ? "on" : "off";
      docRoot.dataset.motion = value;
      dispatchMotionChange(value, doc);
      writePref(browserStorage(), "motion", value);
      if (value === "off") {
        showAll();
        finishAllCounts();
      } else {
        start();
      }
      syncToggles();
    });
  }
}

if (typeof document !== "undefined") {
  initMotion(document);
}
