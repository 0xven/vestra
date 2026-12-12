// Connector explorer & integrations directory controller:
// ARIA tabs, category filter chips, text search, framework filter chips, and hash deep-linking.
// Bundled by Astro (strict CSP: script-src 'self', zero inline styles).
import { initTabs, type TabsController } from "./tabs";

const wiredRoots = new WeakSet<HTMLElement>();
const wiredDirs = new WeakSet<HTMLElement>();

const FRAMEWORK_LABELS: Record<string, string> = {
  all: "All frameworks",
  "pci-dss": "PCI DSS",
  "soc-2": "SOC 2",
};

function normalizeFrameworkToken(raw: string): string {
  const token = raw.trim().toLowerCase();
  if (token === "pci" || token === "pci-dss" || token === "pci_dss") return "pci-dss";
  if (token === "soc2" || token === "soc-2" || token === "soc_2") return "soc-2";
  return token;
}

function rowMatchesFramework(row: HTMLElement, activeFilter: string): boolean {
  if (activeFilter === "all") return true;
  const raw = row.dataset.frameworks ?? row.getAttribute("data-frameworks") ?? "";
  const tokens = raw
    .split(/[\s,]+/)
    .map(normalizeFrameworkToken)
    .filter(Boolean);
  return tokens.includes(activeFilter);
}

function pluralize(count: number, singular: string, plural: string): string {
  return count === 1 ? singular : plural;
}

export function initConnectorExplorer(root: HTMLElement): TabsController | null {
  if (wiredRoots.has(root)) return null;
  wiredRoots.add(root);

  const filterButtons = [...root.querySelectorAll<HTMLButtonElement>("button[data-fw-filter]")];
  const categoryButtons = [...root.querySelectorAll<HTMLButtonElement>("button[data-category-filter]")];
  const searchInput = root.querySelector<HTMLInputElement>("input[data-connector-search]");
  const countReadout = root.querySelector<HTMLElement>("[data-connector-count]");
  const railCountReadout = root.querySelector<HTMLElement>("[data-connector-rail-count]");
  const railEmptyNotice = root.querySelector<HTMLElement>("[data-connector-rail-empty]");

  let activeFramework = "all";
  const initiallyPressed = filterButtons.find((btn) => btn.getAttribute("aria-pressed") === "true");
  if (initiallyPressed) {
    activeFramework = normalizeFrameworkToken(initiallyPressed.dataset.fwFilter ?? "all");
  }

  let activeCategory = "all";
  const initialCategoryBtn = categoryButtons.find((btn) => btn.getAttribute("aria-pressed") === "true");
  if (initialCategoryBtn) {
    activeCategory = (initialCategoryBtn.dataset.categoryFilter ?? "all").trim().toLowerCase();
  }
  let searchQuery = (searchInput?.value ?? "").trim().toLowerCase();

  let activePanel: HTMLElement | null = null;
  let activeTab: HTMLElement | null = null;

  // Initialize any nested sub-tab controllers inside connector inspector panels.
  for (const nested of root.querySelectorAll<HTMLElement>("[data-tabs]")) {
    if (nested !== root) initTabs(nested);
  }

  const updateFilterState = (): void => {
    for (const btn of filterButtons) {
      const value = normalizeFrameworkToken(btn.dataset.fwFilter ?? "all");
      btn.setAttribute("aria-pressed", String(value === activeFramework));
    }

    const allRows = [...root.querySelectorAll<HTMLElement>("[data-check-item][data-frameworks]")];
    let visibleTotal = 0;

    for (const row of allRows) {
      const matches = rowMatchesFramework(row, activeFramework);
      row.hidden = !matches;
      if (matches) visibleTotal += 1;
    }

    let visibleInPanel = visibleTotal;
    let totalInPanel = allRows.length;

    if (activePanel) {
      const panelRows = [...activePanel.querySelectorAll<HTMLElement>("[data-check-item][data-frameworks]")];
      totalInPanel = panelRows.length;
      visibleInPanel = panelRows.filter((row) => !row.hidden).length;

      const emptyNotice = activePanel.querySelector<HTMLElement>("[data-empty-filter]");
      if (emptyNotice) {
        emptyNotice.hidden = visibleInPanel > 0 || totalInPanel === 0;
      }
    }

    if (countReadout) {
      const fwLabel = FRAMEWORK_LABELS[activeFramework] ?? activeFramework.toUpperCase();
      const connectorName =
        activeTab?.dataset.connectorName ??
        activeTab?.querySelector<HTMLElement>("[data-connector-title]")?.textContent?.trim() ??
        "";
      const prefix = connectorName ? `${connectorName}: ` : "";

      if (activeFramework === "all") {
        countReadout.textContent = `${prefix}Showing ${visibleInPanel} of ${totalInPanel} ${pluralize(totalInPanel, "check", "checks")}`;
      } else if (visibleInPanel === 0) {
        countReadout.textContent = `${prefix}No ${fwLabel} checks (${visibleTotal} across all connectors)`;
      } else {
        countReadout.textContent = `${prefix}Showing ${visibleInPanel} of ${totalInPanel} ${fwLabel} ${pluralize(visibleInPanel, "check", "checks")}`;
      }
    }
  };

  const controller = initTabs(root, {
    onSelect: ({ tab, panel }) => {
      activeTab = tab;
      activePanel = panel;
      updateFilterState();
    },
  });

  if (!controller) return null;

  const applyRailFilters = (): void => {
    for (const btn of categoryButtons) {
      const val = (btn.dataset.categoryFilter ?? "all").trim().toLowerCase();
      btn.setAttribute("aria-pressed", String(val === activeCategory));
    }

    let visibleCount = 0;
    let firstVisibleIndex = -1;
    controller.tabs.forEach((tab, idx) => {
      const tabCat = (tab.dataset.category ?? "").trim().toLowerCase();
      const haystack = (tab.dataset.search ?? tab.dataset.connectorName ?? "").trim().toLowerCase();
      const catMatch = activeCategory === "all" || tabCat === activeCategory;
      const queryMatch = !searchQuery || haystack.includes(searchQuery);
      const show = catMatch && queryMatch;
      tab.hidden = !show;
      if (show) {
        visibleCount += 1;
        if (firstVisibleIndex < 0) firstVisibleIndex = idx;
      }
    });

    if (railCountReadout) {
      const total = controller.tabs.length;
      railCountReadout.textContent = `Showing ${visibleCount} of ${total} ${pluralize(total, "connector", "connectors")}`;
    }

    if (railEmptyNotice) {
      railEmptyNotice.hidden = visibleCount > 0;
    }

    const currentTab = controller.tabs[controller.currentIndex()];
    if (currentTab?.hidden && firstVisibleIndex >= 0) {
      controller.select(firstVisibleIndex, { focus: false, userInitiated: false });
    }
  };

  for (const btn of filterButtons) {
    btn.addEventListener("click", () => {
      activeFramework = normalizeFrameworkToken(btn.dataset.fwFilter ?? "all");
      updateFilterState();
    });
  }

  for (const btn of categoryButtons) {
    btn.addEventListener("click", () => {
      activeCategory = (btn.dataset.categoryFilter ?? "all").trim().toLowerCase();
      applyRailFilters();
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      searchQuery = searchInput.value.trim().toLowerCase();
      applyRailFilters();
    });
  }

  // Select matching connector tab when deep-linked via #conn-{slug} or #home-conn-{slug}.
  const syncFromHash = (): void => {
    if (typeof window === "undefined") return;
    const hash = window.location.hash.replace(/^#/, "");
    if (!hash) return;
    const slug = hash.replace(/^(?:home-)?conn-/, "");
    const matchIndex = controller.tabs.findIndex(
      (tab) => tab.id === hash || tab.dataset.connectorSlug === slug,
    );
    if (matchIndex >= 0) {
      if (controller.tabs[matchIndex]?.hidden) {
        activeCategory = "all";
        searchQuery = "";
        if (searchInput) searchInput.value = "";
        applyRailFilters();
      }
      controller.select(matchIndex, { focus: false, userInitiated: false });
    }
  };

  applyRailFilters();
  syncFromHash();
  if (typeof window !== "undefined") {
    window.addEventListener("hashchange", syncFromHash);
  }

  return controller;
}

export function initIntegrationsDirectory(root: HTMLElement): void {
  if (wiredDirs.has(root)) return;
  wiredDirs.add(root);

  const categoryButtons = [...root.querySelectorAll<HTMLButtonElement>("button[data-dir-category]")];
  const searchInput = root.querySelector<HTMLInputElement>("input[data-dir-search]");
  const rows = [...root.querySelectorAll<HTMLElement>("[data-connector-row]")];
  const countReadout = root.querySelector<HTMLElement>("[data-dir-count]");
  const emptyNotice = root.querySelector<HTMLElement>("[data-dir-empty]");

  let activeCategory = "all";
  let query = "";

  const apply = (): void => {
    for (const btn of categoryButtons) {
      const val = (btn.dataset.dirCategory ?? "all").trim().toLowerCase();
      btn.setAttribute("aria-pressed", String(val === activeCategory));
    }

    let visible = 0;
    for (const row of rows) {
      const rowCat = (row.dataset.category ?? "").trim().toLowerCase();
      const hay = (row.dataset.searchText ?? "").trim().toLowerCase();
      const show = (activeCategory === "all" || rowCat === activeCategory) && (!query || hay.includes(query));
      row.hidden = !show;
      if (show) visible += 1;
    }

    if (countReadout) {
      countReadout.textContent = `Showing ${visible} of ${rows.length} ${pluralize(rows.length, "connector", "connectors")}`;
    }
    if (emptyNotice) {
      emptyNotice.hidden = visible > 0;
    }
  };

  for (const btn of categoryButtons) {
    btn.addEventListener("click", () => {
      activeCategory = (btn.dataset.dirCategory ?? "all").trim().toLowerCase();
      apply();
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      query = searchInput.value.trim().toLowerCase();
      apply();
    });
  }

  // Ensure hash deep-links (#conn-{slug}) remain visible even if filtered.
  const ensureHashVisible = (): void => {
    if (typeof window === "undefined") return;
    const hash = window.location.hash.replace(/^#/, "");
    if (!hash || !hash.startsWith("conn-")) return;
    const target = root.querySelector<HTMLElement>(`[data-connector-row] #${CSS.escape(hash)}, [data-connector-row]#${CSS.escape(hash)}`);
    const slot = target?.closest<HTMLElement>("[data-connector-row]");
    if (slot?.hidden) {
      activeCategory = "all";
      query = "";
      if (searchInput) searchInput.value = "";
      apply();
    }
  };

  apply();
  ensureHashVisible();
  if (typeof window !== "undefined") {
    window.addEventListener("hashchange", ensureHashVisible);
  }
}

if (typeof document !== "undefined") {
  for (const root of document.querySelectorAll<HTMLElement>("[data-connector-explorer][data-tabs]")) {
    initConnectorExplorer(root);
  }
  for (const dir of document.querySelectorAll<HTMLElement>("[data-integrations-directory]")) {
    initIntegrationsDirectory(dir);
  }
}
