import { Suspense, type ReactElement } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { AppShell } from "./components/AppShell";
import { ErrorBoundary, ToastProvider } from "./components/ui";
import { demoPages, pages } from "./routes";
import { AppApiError, appQueryKeys, fetchSession } from "./lib/appApi";
import { PRODUCT_NAME } from "./lib/brand";
import { canVisit, toPermissions, type Permissions } from "./lib/permissions";
import { ConsoleWelcomePage } from "./pages/ConsoleWelcomePage";
import LoginPage from "./pages/LoginPage";
import ResetPasswordPage from "./pages/ResetPasswordPage";

const {
  dashboard: { Component: DashboardPage }, overview: { Component: OverviewPage }, knowledge: { Component: KnowledgePage },
  risks: { Component: RisksPage }, vendors: { Component: VendorsPage }, accessRequests: { Component: AccessRequestsPage },
  myTasks: { Component: MyTasksPage }, personnel: { Component: PersonnelPage }, audits: { Component: AuditsPage },
  controls: { Component: ControlsPage }, commonControls: { Component: CommonControlsPage }, documents: { Component: DocumentsPage }, frameworks: { Component: FrameworksPage },
  policies: { Component: PoliciesPage }, policyBuilder: { Component: PolicyBuilderPage }, aiInventory: { Component: AiInventoryPage },
  monitoring: { Component: MonitoringPage }, reports: { Component: ReportsPage }, roadmap: { Component: RoadmapPage },
  calendar: { Component: CalendarPage },
  vulnerabilities: { Component: VulnerabilitiesPage }, integrations: { Component: IntegrationsPage }, mcpIntegrations: { Component: McpIntegrationsPage }, assets: { Component: InventoryPage },
  privacyRights: { Component: PrivacyRightsPage },
  privacyNotices: { Component: PrivacyNoticesPage },
  privacy: { Component: PrivacyPage }, questionnaires: { Component: QuestionnairesPage },
  trustCenter: { Component: TrustCenterPage }, answerLibrary: { Component: AnswerLibraryPage }, adminUsers: { Component: AdminUsersPage },
  adminSso: { Component: AdminSsoPage }, adminOrg: { Component: AdminOrgPage }, adminAuditLog: { Component: AdminAuditLogPage },
  adminConnectors: { Component: AdminConnectorsPage }, adminRoles: { Component: AdminRolesPage },
  publicTrust: { Component: PublicTrustPage },
  soc2: { Component: Soc2Page }, systemDescription: { Component: SystemDescriptionPage },
  monitors: { Component: MonitorsPage }, incidents: { Component: IncidentsPage },
  regulatoryClocks: { Component: RegulatoryClocksPage },
  continuity: { Component: ContinuityPage }, accessReviews: { Component: AccessReviewsPage },
} = pages;

// Only a build with demo surfaces (lib/edition.ts) has a Tests page at all.
const TestsPage = demoPages?.tests.Component;

function guard(permissions: Permissions, path: string, element: ReactElement) {
  return canVisit(permissions, path) ? element : <Navigate to="/overview" replace />;
}

/** `/trust` and anything under it is the public Trust Center, never the console. */
function isPublicTrustPath(pathname: string) {
  return pathname === "/trust" || pathname.startsWith("/trust/");
}

export default function App() {
  const location = useLocation();
  const publicTrust = isPublicTrustPath(location.pathname);
  // Public pages need no session, so they do not wait on one or ask for one.
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession, retry: false, enabled: !publicTrust && location.pathname !== "/welcome" });
  const permissions = toPermissions(session.data?.actor.permissions);

  // Checked before the session, so it renders the same for a visitor with no
  // account and for a signed-in user, and outside the console shell for both.
  if (location.pathname === "/welcome") return <ConsoleWelcomePage/>;
  if (publicTrust) {
    return <ToastProvider>
      <ErrorBoundary resetKey={location.pathname}>
        <Suspense fallback={<RouteLoading/>}>
          <Routes>
            <Route path="/trust/:slug" element={<PublicTrustPage />} />
            {/* No address, or a deeper path: the same not-found state the API gives. */}
            <Route path="*" element={<PublicTrustPage />} />
          </Routes>
        </Suspense>
      </ErrorBoundary>
    </ToastProvider>;
  }

  if (session.isPending) {
    return <ToastProvider><RouteLoading/></ToastProvider>;
  }
  if (session.isError) {
    const unauthenticated = session.error instanceof AppApiError && session.error.status === 401;
    if (!unauthenticated) {
      return <ToastProvider><main className="route-loading" role="alert">
        Could not reach the {PRODUCT_NAME} API. Is the server running?
      </main></ToastProvider>;
    }
    return <ToastProvider><Routes>
      <Route path="/" element={new URLSearchParams(location.search).has("sso_error") ? <LoginPage/> : <ConsoleWelcomePage/>} />
      <Route path="/reset-password" element={<ResetPasswordPage/>} />
      {/* Protected deep links keep their destination through sign-in. */}
      <Route path="*" element={<LoginPage/>} />
    </Routes></ToastProvider>;
  }

  const home = permissions?.has("audits:review_assigned") && !permissions.has("evidence:read") ? "/audits" : "/dashboard";
  return (
    <ToastProvider>
      <AppShell>
      {/* No exit animation between routes: waiting on one delays every click.
          The boundary resets on navigation so one broken page cannot strand the app. */}
      <ErrorBoundary resetKey={location.pathname}>
        <Suspense fallback={<RouteLoading/>}>
          <Routes>
            <Route path="/" element={<Navigate to={home} replace />} />
            {/* The public site's Sign in links to /login; a signed-in visitor goes straight on. */}
            <Route path="/login" element={<Navigate to={home} replace />} />
            <Route path="/dashboard" element={guard(permissions, "/dashboard", <DashboardPage />)} />
            <Route path="/overview" element={<OverviewPage />} />
            <Route path="/knowledge" element={<KnowledgePage />} />
            {/* The Trust agent prototype was removed. Old links land on its replacement. */}
            <Route path="/agent" element={<Navigate to="/knowledge" replace />} />
            <Route path="/roadmap" element={guard(permissions, "/roadmap", <RoadmapPage />)} />
            <Route path="/calendar" element={guard(permissions, "/calendar", <CalendarPage />)} />
            <Route path="/reports" element={guard(permissions, "/reports", <ReportsPage />)} />
            <Route path="/my-tasks" element={guard(permissions, "/my-tasks", <MyTasksPage />)} />
            <Route path="/access-requests" element={guard(permissions, "/access-requests", <AccessRequestsPage />)} />
            <Route path="/monitoring" element={guard(permissions, "/monitoring", <MonitoringPage />)} />
            <Route path="/ai-inventory" element={guard(permissions, "/ai-inventory", <AiInventoryPage />)} />
            <Route path="/vulnerabilities" element={guard(permissions, "/vulnerabilities", <VulnerabilitiesPage />)} />
            {TestsPage ? <>
              <Route path="/tests" element={guard(permissions, "/tests", <TestsPage />)} />
              <Route path="/tests/:testId" element={guard(permissions, "/tests", <TestsPage />)} />
            </> : (
              // The Tests page is a local demo catalog, so a build without demo surfaces
              // has none. Old links and bookmarks, deep links included, land on Monitoring:
              // it needs the same permission (evidence:read) and lists the check runs and
              // evidence snapshots the server really recorded.
              <Route path="/tests/*" element={<Navigate to="/monitoring" replace />} />
            )}
            <Route path="/integrations" element={guard(permissions, "/integrations", <IntegrationsPage />)} />
            <Route path="/integrations/mcp" element={guard(permissions, "/integrations/mcp", <McpIntegrationsPage />)} />
            <Route path="/integrations/:integrationId" element={guard(permissions, "/integrations", <IntegrationsPage />)} />
            <Route path="/frameworks" element={guard(permissions, "/frameworks", <FrameworksPage />)} />
            <Route path="/controls" element={guard(permissions, "/controls", <ControlsPage />)} />
            <Route path="/common-controls" element={guard(permissions, "/common-controls", <CommonControlsPage />)} />
            <Route path="/documents" element={guard(permissions, "/documents", <DocumentsPage />)} />
            <Route path="/policies" element={guard(permissions, "/policies", <PoliciesPage />)} />
            <Route path="/policy-builder" element={guard(permissions, "/policy-builder", <PolicyBuilderPage />)} />
            <Route path="/audits" element={guard(permissions, "/audits", <AuditsPage />)} />
            <Route path="/risks" element={guard(permissions, "/risks", <RisksPage />)} />
            <Route path="/vendors" element={guard(permissions, "/vendors", <VendorsPage />)} />
            <Route path="/privacy/rights" element={guard(permissions, "/privacy/rights", <PrivacyRightsPage />)} />
            <Route path="/privacy/notices" element={guard(permissions, "/privacy/notices", <PrivacyNoticesPage />)} />
            <Route path="/privacy" element={guard(permissions, "/privacy", <PrivacyPage />)} />
            <Route path="/assets" element={guard(permissions, "/assets", <InventoryPage />)} />
            <Route path="/personnel" element={guard(permissions, "/personnel", <PersonnelPage />)} />
            <Route path="/questionnaires" element={guard(permissions, "/questionnaires", <QuestionnairesPage />)} />
            <Route path="/answer-library" element={guard(permissions, "/answer-library", <AnswerLibraryPage />)} />
            <Route path="/trust-center" element={guard(permissions, "/trust-center", <TrustCenterPage />)} />
            <Route path="/soc2" element={guard(permissions, "/soc2", <Soc2Page />)} />
            <Route path="/soc2/system-description" element={guard(permissions, "/soc2/system-description", <SystemDescriptionPage />)} />
            <Route path="/monitors" element={guard(permissions, "/monitors", <MonitorsPage />)} />
            <Route path="/incidents" element={guard(permissions, "/incidents", <IncidentsPage />)} />
            <Route path="/regulatory-clocks" element={guard(permissions, "/regulatory-clocks", <RegulatoryClocksPage />)} />
            <Route path="/continuity" element={guard(permissions, "/continuity", <ContinuityPage />)} />
            <Route path="/access-reviews" element={guard(permissions, "/access-reviews", <AccessReviewsPage />)} />
            <Route path="/admin/users" element={guard(permissions, "/admin/users", <AdminUsersPage />)} />
            <Route path="/admin/sso" element={guard(permissions, "/admin/sso", <AdminSsoPage />)} />
            <Route path="/admin/organization" element={guard(permissions, "/admin/organization", <AdminOrgPage />)} />
            <Route path="/admin/audit-log" element={guard(permissions, "/admin/audit-log", <AdminAuditLogPage />)} />
            <Route path="/admin/connectors" element={guard(permissions, "/admin/connectors", <AdminConnectorsPage />)} />
            <Route path="/admin/roles" element={guard(permissions, "/admin/roles", <AdminRolesPage />)} />
            <Route path="*" element={<Navigate to={home} replace />} />
          </Routes>
        </Suspense>
      </ErrorBoundary>
      </AppShell>
    </ToastProvider>
  );
}

function RouteLoading() {
  return <main className="route-loading" aria-label="Loading page"><span/><span/><span/></main>;
}
