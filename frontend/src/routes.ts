import { lazy, type ComponentType } from "react";
import { loadTestsPage } from "./lib/edition";

/**
 * One lazily loaded page per route, with its loader exposed so the shell can
 * fetch a page's code before the click lands: on hover or focus of a link, and
 * for every page once the browser is idle after the first render. Navigation
 * then renders from memory instead of waiting on a chunk request.
 */
type Loader = () => Promise<{ default: ComponentType }>;

function page(load: () => Promise<Record<string, unknown>>, name: string): { Component: ComponentType; preload: Loader } {
  let pending: Promise<{ default: ComponentType }> | null = null;
  const preload: Loader = () => {
    pending ??= load()
      .then(module => ({ default: module[name] as ComponentType }))
      // A failed chunk request must not poison later attempts (flaky network, new deploy).
      .catch(error => { pending = null; throw error; });
    return pending;
  };
  return { Component: lazy(preload), preload };
}

export const pages = {
  dashboard: page(() => import("./pages/DashboardPage"), "DashboardPage"),
  overview: page(() => import("./pages/OverviewPage"), "OverviewPage"),
  knowledge: page(() => import("./pages/KnowledgePage"), "KnowledgePage"),
  risks: page(() => import("./pages/RisksPage"), "RisksPage"),
  vendors: page(() => import("./pages/VendorsPage"), "VendorsPage"),
  accessRequests: page(() => import("./pages/AccessRequestsPage"), "AccessRequestsPage"),
  myTasks: page(() => import("./pages/MyTasksPage"), "MyTasksPage"),
  personnel: page(() => import("./pages/PersonnelPage"), "PersonnelPage"),
  audits: page(() => import("./pages/AuditsPage"), "AuditsPage"),
  controls: page(() => import("./pages/ControlsPage"), "ControlsPage"),
  commonControls: page(() => import("./pages/CommonControlsPage"), "CommonControlsPage"),
  documents: page(() => import("./pages/DocumentsPage"), "DocumentsPage"),
  frameworks: page(() => import("./pages/FrameworksPage"), "FrameworksPage"),
  policies: page(() => import("./pages/PoliciesPage"), "PoliciesPage"),
  policyBuilder: page(() => import("./pages/PolicyBuilderPage"), "PolicyBuilderPage"),
  aiInventory: page(() => import("./pages/AiInventoryPage"), "AiInventoryPage"),
  monitoring: page(() => import("./pages/MonitoringPage"), "MonitoringPage"),
  reports: page(() => import("./pages/ReportsPage"), "ReportsPage"),
  roadmap: page(() => import("./pages/RoadmapPage"), "RoadmapPage"),
  calendar: page(() => import("./pages/CalendarPage"), "CalendarPage"),
  vulnerabilities: page(() => import("./pages/VulnerabilitiesPage"), "VulnerabilitiesPage"),
  integrations: page(() => import("./pages/IntegrationsPage"), "IntegrationsPage"),
  mcpIntegrations: page(() => import("./pages/McpIntegrationsPage"), "McpIntegrationsPage"),
  assets: page(() => import("./pages/InventoryPage"), "InventoryPage"),
  privacyRights: page(() => import("./pages/PrivacyRightsPage"), "PrivacyRightsPage"),
  privacyNotices: page(() => import("./pages/PrivacyNoticesPage"), "PrivacyNoticesPage"),
  privacy: page(() => import("./pages/PrivacyPage"), "PrivacyPage"),
  questionnaires: page(() => import("./pages/QuestionnairesPage"), "QuestionnairesPage"),
  trustCenter: page(() => import("./pages/TrustCenterPage"), "TrustCenterPage"),
  answerLibrary: page(() => import("./pages/AnswerLibraryPage"), "AnswerLibraryPage"),
  soc2: page(() => import("./pages/Soc2Page"), "Soc2Page"),
  systemDescription: page(() => import("./pages/SystemDescriptionPage"), "SystemDescriptionPage"),
  monitors: page(() => import("./pages/MonitorsPage"), "MonitorsPage"),
  incidents: page(() => import("./pages/IncidentsPage"), "IncidentsPage"),
  regulatoryClocks: page(() => import("./pages/RegulatoryClocksPage"), "RegulatoryClocksPage"),
  continuity: page(() => import("./pages/ContinuityPage"), "ContinuityPage"),
  accessReviews: page(() => import("./pages/AccessReviewsPage"), "AccessReviewsPage"),
  adminUsers: page(() => import("./pages/admin/AdminUsersPage"), "AdminUsersPage"),
  adminSso: page(() => import("./pages/admin/AdminSsoPage"), "AdminSsoPage"),
  adminOrg: page(() => import("./pages/admin/AdminOrgPage"), "AdminOrgPage"),
  adminAuditLog: page(() => import("./pages/admin/AdminAuditLogPage"), "AdminAuditLogPage"),
  adminConnectors: page(() => import("./pages/admin/AdminConnectorsPage"), "AdminConnectorsPage"),
  adminRoles: page(() => import("./pages/admin/AdminRolesPage"), "AdminRolesPage"),
  // The unauthenticated /trust/:slug page. Not a console destination, so it has no pathToPage entry.
  publicTrust: page(() => import("./pages/PublicTrustPage"), "PublicTrustPage"),
} as const;

/**
 * Pages that exist only in a build with demo surfaces (lib/edition.ts), which
 * holds the loader so a production build never bundles them. `null` means this
 * build has none.
 */
export const demoPages = loadTestsPage
  ? { tests: page(loadTestsPage, "TestsPage") }
  : null;

export type PageKey = keyof typeof pages;

/** Path to page, for preloading from a link's `to`. Detail routes share their list page's chunk. */
export const pathToPage: Record<string, PageKey> = {
  "/dashboard": "dashboard",
  "/overview": "overview",
  "/knowledge": "knowledge",
  "/roadmap": "roadmap",
  "/calendar": "calendar",
  "/reports": "reports",
  "/my-tasks": "myTasks",
  "/access-requests": "accessRequests",
  "/monitoring": "monitoring",
  "/ai-inventory": "aiInventory",
  "/vulnerabilities": "vulnerabilities",
  "/integrations": "integrations",
  "/integrations/mcp": "mcpIntegrations",
  "/frameworks": "frameworks",
  "/controls": "controls",
  "/common-controls": "commonControls",
  "/documents": "documents",
  "/policies": "policies",
  "/policy-builder": "policyBuilder",
  "/audits": "audits",
  "/risks": "risks",
  "/vendors": "vendors",
  "/privacy/rights": "privacyRights",
  "/privacy/notices": "privacyNotices",
  "/privacy": "privacy",
  "/assets": "assets",
  "/personnel": "personnel",
  "/questionnaires": "questionnaires",
  "/answer-library": "answerLibrary",
  "/trust-center": "trustCenter",
  "/soc2": "soc2",
  "/soc2/system-description": "systemDescription",
  "/monitors": "monitors",
  "/incidents": "incidents",
  "/regulatory-clocks": "regulatoryClocks",
  "/continuity": "continuity",
  "/access-reviews": "accessReviews",
  "/admin/users": "adminUsers",
  "/admin/sso": "adminSso",
  "/admin/organization": "adminOrg",
  "/admin/audit-log": "adminAuditLog",
  "/admin/connectors": "adminConnectors",
  "/admin/roles": "adminRoles",
};

export function preloadPath(path: string) {
  const clean = "/" + path.split(/[?#]/)[0]!.split("/").filter(Boolean).join("/");
  const base = "/" + clean.split("/").filter(Boolean).slice(0, (clean.startsWith("/admin") || clean.startsWith("/privacy/")) ? 2 : 1).join("/");
  const key = pathToPage[clean] ?? pathToPage[base];
  if (key) void pages[key].preload().catch(() => undefined);
  else if (demoPages && base === "/tests") void demoPages.tests.preload().catch(() => undefined);
}

/** Warm every page chunk in the background, one at a time, when the main thread is idle. */
export function preloadAllWhenIdle() {
  if (typeof window === "undefined") return () => undefined;
  const queue = [...Object.values(pages), ...(demoPages ? Object.values(demoPages) : [])];
  let cancelled = false;
  const idle = (callback: () => void) => {
    if (typeof window.requestIdleCallback === "function") window.requestIdleCallback(callback, { timeout: 2000 });
    else globalThis.setTimeout(callback, 200);
  };
  const next = () => {
    if (cancelled) return;
    const item = queue.shift();
    if (!item) return;
    item.preload().catch(() => undefined).finally(() => idle(next));
  };
  const start = window.setTimeout(() => idle(next), 1200);
  return () => { cancelled = true; window.clearTimeout(start); };
}
