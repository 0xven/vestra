// Shared WAI-ARIA tablist controller. Bundled by Astro (CSP: script-src 'self').
// Panel visibility is managed exclusively through the native `hidden` property.

export interface TabSelection {
  tab: HTMLElement;
  panel: HTMLElement | null;
  index: number;
  userInitiated: boolean;
}

export interface TabsOptions {
  onSelect?: (selection: TabSelection) => void;
}

export interface TabsController {
  root: HTMLElement;
  tablist: HTMLElement;
  tabs: HTMLElement[];
  select: (index: number, options?: { focus?: boolean; userInitiated?: boolean }) => void;
  selectById: (id: string, options?: { focus?: boolean; userInitiated?: boolean }) => boolean;
  currentIndex: () => number;
  destroy: () => void;
}

const controllers = new WeakMap<HTMLElement, TabsController>();

function isSelectableTab(tab: HTMLElement): boolean {
  if (tab.hidden) return false;
  if (tab instanceof HTMLButtonElement && tab.disabled) return false;
  if (tab.getAttribute("aria-disabled") === "true") return false;
  return true;
}

function findOwnTablist(root: HTMLElement): HTMLElement | null {
  for (const candidate of root.querySelectorAll<HTMLElement>('[role="tablist"]')) {
    if (candidate.closest("[data-tabs]") === root) return candidate;
  }
  return null;
}

function findPanel(root: HTMLElement, tab: HTMLElement): HTMLElement | null {
  const panelId = tab.getAttribute("aria-controls");
  if (!panelId) return null;
  const doc = root.ownerDocument;
  const byId = doc.getElementById(panelId);
  if (byId) return byId;
  for (const panel of root.querySelectorAll<HTMLElement>('[role="tabpanel"]')) {
    if (panel.id === panelId) return panel;
  }
  return null;
}

function nextSelectableIndex(tabs: HTMLElement[], start: number, step: 1 | -1): number {
  const count = tabs.length;
  for (let offset = 1; offset <= count; offset++) {
    const idx = (start + offset * step + count) % count;
    const candidate = tabs[idx];
    if (candidate && isSelectableTab(candidate)) return idx;
  }
  return start;
}

function edgeSelectableIndex(tabs: HTMLElement[], fromEnd: boolean): number {
  const indices = tabs.map((_, i) => i);
  if (fromEnd) indices.reverse();
  for (const idx of indices) {
    const candidate = tabs[idx];
    if (candidate && isSelectableTab(candidate)) return idx;
  }
  return 0;
}

export function initTabs(root: HTMLElement, options: TabsOptions = {}): TabsController | null {
  const existing = controllers.get(root);
  if (existing) existing.destroy();

  const tablist = findOwnTablist(root);
  if (!tablist) return null;

  const tabs = [...tablist.querySelectorAll<HTMLElement>('[role="tab"]')].filter(
    (tab) => tab.closest('[role="tablist"]') === tablist,
  );
  if (!tabs.length) return null;

  const panels = tabs.map((tab) => findPanel(root, tab));
  let activeIndex = tabs.findIndex(
    (tab) => tab.getAttribute("aria-selected") === "true" && isSelectableTab(tab),
  );
  if (activeIndex < 0) activeIndex = edgeSelectableIndex(tabs, false);

  const select = (
    index: number,
    opts: { focus?: boolean; userInitiated?: boolean } = {},
  ): void => {
    const target = tabs[index];
    if (!target || !isSelectableTab(target)) return;

    activeIndex = index;
    tabs.forEach((tab, idx) => {
      const selected = idx === index;
      tab.setAttribute("aria-selected", String(selected));
      tab.setAttribute("tabindex", selected ? "0" : "-1");
      const panel = panels[idx];
      if (panel) panel.hidden = !selected;
    });

    if (opts.focus) target.focus();

    options.onSelect?.({
      tab: target,
      panel: panels[index] ?? null,
      index,
      userInitiated: Boolean(opts.userInitiated),
    });
  };

  const selectById = (
    id: string,
    opts: { focus?: boolean; userInitiated?: boolean } = {},
  ): boolean => {
    const idx = tabs.findIndex((tab) => tab.id === id);
    if (idx < 0) return false;
    select(idx, opts);
    return true;
  };

  const cleanups: Array<() => void> = [];

  tabs.forEach((tab, index) => {
    const onClick = (): void => {
      select(index, { focus: false, userInitiated: true });
    };
    const onKeyDown = (event: KeyboardEvent): void => {
      let next: number | null = null;
      switch (event.key) {
        case "ArrowRight":
        case "ArrowDown":
          next = nextSelectableIndex(tabs, index, 1);
          break;
        case "ArrowLeft":
        case "ArrowUp":
          next = nextSelectableIndex(tabs, index, -1);
          break;
        case "Home":
          next = edgeSelectableIndex(tabs, false);
          break;
        case "End":
          next = edgeSelectableIndex(tabs, true);
          break;
        default:
          return;
      }
      event.preventDefault();
      select(next, { focus: true, userInitiated: true });
    };

    tab.addEventListener("click", onClick);
    tab.addEventListener("keydown", onKeyDown);
    cleanups.push(() => {
      tab.removeEventListener("click", onClick);
      tab.removeEventListener("keydown", onKeyDown);
    });
  });

  // Synchronize initial ARIA state and native hidden visibility.
  select(activeIndex, { focus: false, userInitiated: false });

  const controller: TabsController = {
    root,
    tablist,
    tabs,
    select,
    selectById,
    currentIndex: () => activeIndex,
    destroy: () => {
      for (const cleanup of cleanups) cleanup();
      controllers.delete(root);
    },
  };

  controllers.set(root, controller);
  return controller;
}
