import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useIsFetching, useIsMutating, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useLocation, useNavigate } from "react-router";
import { Activity, BadgeCheck, Bell, BookOpen, Boxes, BrainCircuit, BriefcaseBusiness, Bug, CalendarDays, ChevronRight, CircleCheck, ClipboardCheck, FileCheck2, Files, Gauge, HelpCircle, KeySquare, Keyboard, Layers, LayoutDashboard, Library, LifeBuoy, ListChecks, LockKeyhole, Menu as MenuIcon, Moon, PanelLeftClose, Plug, PlugZap, Radar, RefreshCw, Search, Settings, ShieldCheck, Siren, SquareChartGantt, Sun, Target, Timer, UserCheck, UserRoundCheck, UsersRound, Wand2, X } from "lucide-react";
import clsx from "clsx";
import { AnimatePresence, motion } from "motion/react";
import { Badge, IconButton, Menu, type MenuAction, SearchField, useDialogLifecycle, useToast } from "./ui";
import { preloadAllWhenIdle, preloadPath } from "../routes";
import {
  appQueryKeys, fetchNotifications, fetchSession, notificationDue, notificationQueryKeys,
  type NotificationKind, type NotificationSeverity,
} from "../lib/appApi";
import { logout } from "../lib/authApi";
import { PRODUCT_NAME } from "../lib/brand";
import { demoSurfaces } from "../lib/edition";
import { usePermissions } from "../lib/permissions";
import { resolvedTheme, setTheme, type ThemeChoice } from "../lib/theme";

interface NavItem { label: string; to: string; icon: typeof Gauge; badge?: number | undefined; permission?: string | undefined; }
interface NavGroup {
  label: string;
  icon: typeof Gauge;
  children: NavItem[];
  /** Open on first render. Everything else starts collapsed. */
  defaultOpen?: boolean;
  /** Gated the same way `requireAdmin` gates the routes themselves, so the
   *  filter below never has to match on a group's display label. */
  /** A hairline rule above this group, marking the start of a new cluster
   *  (supporting registers, then system administration) without borrowing
   *  the card-shaped `Panel` disclosure, which is the wrong shape for a
   *  262px rail. */
  sectionBreak?: boolean;
}
type NavEntry = NavItem | NavGroup;

// Daily surfaces stay flat and always visible at the top of the rail, with
// Monitoring and Integrations beside Dashboard for one-click access to the core
// compliance loop. Compliance starts open by default so frameworks, controls,
// policies, documents, and audits are visible immediately; supporting clusters
// stay collapsed until opened. Calendar stays flat beside Roadmap because it
// spans every register and is open to every signed-in person.
const navigation: NavEntry[] = [
  { label: "Dashboard", to: "/dashboard", icon: LayoutDashboard },
  { label: "Monitoring", to: "/monitoring", icon: Activity },
  { label: "Integrations", to: "/integrations", icon: PlugZap },
  { label: "MCP integrations", to: "/integrations/mcp", icon: Plug, permission: "integrations:read" },
  { label: "My work", to: "/overview", icon: CircleCheck },
  { label: "Roadmap", to: "/roadmap", icon: Target },
  { label: "Calendar", to: "/calendar", icon: CalendarDays },
  { label: "Knowledge base", to: "/knowledge", icon: BookOpen },
  // The Tests catalog is a local demo (lib/edition.ts), so only a build with demo surfaces lists it.
  ...(demoSurfaces ? [{ label: "Tests", to: "/tests", icon: ListChecks }] : []),
  { label: "Reports", to: "/reports", icon: SquareChartGantt },
  { label: "Compliance", icon: ClipboardCheck, defaultOpen: true, children: [
    { label: "Frameworks", to: "/frameworks", icon: Library },
    { label: "SOC 2", to: "/soc2", icon: ShieldCheck },
    { label: "Controls", to: "/controls", icon: BadgeCheck },
    { label: "Common controls", to: "/common-controls", icon: Layers, permission: "controls:read" },
    { label: "Control monitors", to: "/monitors", icon: Radar },
    { label: "Policies", to: "/policies", icon: FileCheck2 },
    { label: "Policy builder", to: "/policy-builder", icon: Wand2 },
    { label: "Documents", to: "/documents", icon: Files },
    { label: "Audits", to: "/audits", icon: BriefcaseBusiness },
  ] },
  { label: "Customer trust", icon: ShieldCheck, children: [
    { label: "Trust Center", to: "/trust-center", icon: ShieldCheck },
    { label: "Questionnaires", to: "/questionnaires", icon: FileCheck2 },
    { label: "Answer library", to: "/answer-library", icon: BookOpen },
  ] },
  { label: "Risk & vendors", icon: Gauge, children: [
    { label: "Risk register", to: "/risks", icon: Activity },
    { label: "Vulnerabilities", to: "/vulnerabilities", icon: Bug },
    { label: "Vendors", to: "/vendors", icon: BriefcaseBusiness },
    { label: "AI inventory", to: "/ai-inventory", icon: BrainCircuit },
    { label: "Incidents", to: "/incidents", icon: Siren },
    { label: "Privacy rights requests", to: "/privacy/rights", icon: ClipboardCheck },
    { label: "Privacy notices and consent", to: "/privacy/notices", icon: ClipboardCheck },
    { label: "Regulator clocks", to: "/regulatory-clocks", icon: Timer },
    { label: "Business continuity", to: "/continuity", icon: LifeBuoy },
  ] },
  { label: "Workspace", icon: Boxes, sectionBreak: true, children: [
    { label: "Privacy", to: "/privacy", icon: LockKeyhole },
    { label: "Assets", to: "/assets", icon: Boxes },
    { label: "Personnel", to: "/personnel", icon: UsersRound },
    { label: "Access reviews", to: "/access-reviews", icon: UserCheck },
  ] },
  { label: "Administration", icon: Settings, sectionBreak: true, children: [
    { label: "Users", to: "/admin/users", icon: UsersRound },
    { label: "Roles", to: "/admin/roles", icon: KeySquare },
    { label: "Single sign-on", to: "/admin/sso", icon: LockKeyhole },
    { label: "Organization", to: "/admin/organization", icon: BriefcaseBusiness },
    { label: "Audit log", to: "/admin/audit-log", icon: ClipboardCheck },
    { label: "Connectors", to: "/admin/connectors", icon: PlugZap },
  ] },
];

// The two utility links used to be duplicated between this array and the
// palette's flattened command list - which is exactly how they ended up
// unreachable from Cmd+K. One definition now, real numbers plugged in once
// the shell has fetched them, feeding both surfaces.
const utilityItems: NavItem[] = [
  { label: "My security tasks", to: "/my-tasks", icon: UserRoundCheck },
  { label: "Access requests", to: "/access-requests", icon: LockKeyhole },
];

const NOTIFICATION_ICON: Record<NotificationKind, typeof Gauge> = {
  task: ListChecks, attestation: FileCheck2, policy_review: FileCheck2, document: Files, vendor_review: BriefcaseBusiness,
  vendor_document: FileCheck2, risk_approval: Activity, access_request: LockKeyhole, information_request: ClipboardCheck, vulnerability: Bug,
  incident: Siren, continuity_exercise: LifeBuoy, access_review: UserCheck, soc2_program: BadgeCheck,
};
const NOTIFICATION_TONE: Record<NotificationSeverity, "red" | "amber" | "neutral"> = {
  overdue: "red", due_soon: "amber", open: "neutral",
};
const noop = () => {};

function isGroup(entry: NavEntry): entry is NavGroup { return "children" in entry; }

function matchesRoute(pathname: string, to: string): boolean {
  return pathname === to || pathname.startsWith(`${to}/`);
}

function slugify(label: string): string {
  return label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/(^-|-$)/g, "");
}

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [commandQuery, setCommandQuery] = useState("");
  // Derived from the data, not hand maintained: a group opens by default only
  // if its own entry says so, so adding a group can never silently forget to
  // add it here too.
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(navigation.filter(isGroup).map(group => [group.label, group.defaultOpen ?? false])),
  );
  const toast = useToast();
  const commandPanelRef = useRef<HTMLDivElement>(null);
  useDialogLifecycle(commandOpen, () => setCommandOpen(false), commandPanelRef);
  const [theme, setThemeState] = useState<ThemeChoice>(() => resolvedTheme());
  const toggleTheme = () => {
    const next: ThemeChoice = theme === "dark" ? "light" : "dark";
    setTheme(next);
    setThemeState(next);
  };
  const session = useQuery({ queryKey: appQueryKeys.session, queryFn: fetchSession });
  const actorName = session.data?.actor.name ?? "";
  const { can, canVisit } = usePermissions();
  const canSeeItem = (item: NavItem) => canVisit(item.to) && (!item.permission || can(item.permission));
  // Cosmetic only: the server refuses what a role may not do. A group with no
  // visible child disappears rather than opening onto nothing.
  const visibleNavigation = useMemo(
    () => navigation.flatMap((entry): NavEntry[] => {
      if (!isGroup(entry)) return canSeeItem(entry) ? [entry] : [];
      const children = entry.children.filter(canSeeItem);
      return children.length > 0 ? [{ ...entry, children }] : [];
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [session.data?.actor.permissions],
  );
  const visibleUtility = useMemo(
    () => utilityItems.filter(item => canVisit(item.to)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [session.data?.actor.permissions],
  );
  const initials = actorName.split(/\s+/).filter(Boolean).slice(0, 2).map(part => part[0]?.toUpperCase() ?? "").join("") || "?";
  // One server-derived list of what needs this person (GET /api/v1/notifications),
  // built from live records and filtered there by what they may read, so the
  // badge cannot claim work that does not exist. The shell counts nothing itself.
  const queryClient = useQueryClient();
  const notifications = useQuery({ queryKey: notificationQueryKeys.list, queryFn: fetchNotifications, enabled: !!session.data });
  // Any successful write anywhere may resolve or create an item, so the list
  // refetches after one instead of waiting for the next focus.
  useEffect(() => queryClient.getMutationCache().subscribe(event => {
    if (event.type === "updated" && event.action.type === "success") {
      void queryClient.invalidateQueries({ queryKey: notificationQueryKeys.list });
    }
  }), [queryClient]);
  const notificationItems = notifications.data?.items ?? [];
  const unread = notifications.data?.counts.total ?? 0;
  const overdueCount = notifications.data?.counts.overdue ?? 0;
  const overdueTasks = notificationItems.filter(item => item.kind === "task" && item.severity === "overdue").length;
  const pendingRequests = notificationItems.filter(item => item.kind === "access_request").length;
  const notificationActions: MenuAction[] = notifications.isError
    ? [
      { id: "error", label: "Notifications could not be loaded", disabled: true, onSelect: noop },
      { id: "retry", label: "Try again", icon: <RefreshCw size={15}/>, onSelect: () => { void notifications.refetch(); } },
    ]
    : !notifications.data
      ? [{ id: "loading", label: "Loading what needs you", disabled: true, onSelect: noop }]
      : notificationItems.length === 0
        ? [{ id: "empty", label: "Nothing needs you right now", icon: <CircleCheck size={15}/>, disabled: true, onSelect: noop }]
        : notificationItems.map(item => {
          const Icon = NOTIFICATION_ICON[item.kind];
          return {
            id: item.id, label: item.title, detail: item.detail, icon: <Icon size={15}/>,
            aside: <Badge tone={NOTIFICATION_TONE[item.severity]}>{notificationDue(item)}</Badge>,
            onSelect: () => navigate(item.href),
          };
        });
  const notificationSummary = !notifications.data ? ""
    : unread === 0 ? "All clear"
      : `${unread} ${unread === 1 ? "item" : "items"}${overdueCount ? `, ${overdueCount} overdue` : ""}`;
  // Real counts on the two utility links, read from the same notification
  // list as the bell rather than a second query. Zero renders as no
  // badge at all: an empty pill would read as "checked, nothing found" when
  // it actually means "nothing to show".
  const utilityWithCounts = useMemo(
    () => visibleUtility.map(item => ({
      ...item,
      badge: item.to === "/my-tasks" ? overdueTasks : item.to === "/access-requests" ? pendingRequests : undefined,
    })),
    [visibleUtility, overdueTasks, pendingRequests],
  );
  const commands = useMemo(
    () => [
      ...visibleNavigation.flatMap(entry => isGroup(entry)
        ? entry.children.map(child => ({ ...child, section: entry.label }))
        : [{ ...entry, section: "Workspace" }]),
      ...visibleUtility.map(item => ({ ...item, section: "You" })),
    ],
    [visibleNavigation, visibleUtility],
  );
  // Where the current page sits, read from the same navigation data the rail uses.
  // Longest-prefix matching disambiguates nested routes such as /integrations and /integrations/mcp.
  const activeMatch = useMemo(() => {
    let best: { to: string; trail: string[] } | null = null;
    const consider = (to: string, nextTrail: string[]) => {
      if (!matchesRoute(location.pathname, to)) return;
      if (!best || to.length > best.to.length) best = { to, trail: nextTrail };
    };
    for (const entry of visibleNavigation) {
      if (!isGroup(entry)) { consider(entry.to, [entry.label]); continue; }
      for (const child of entry.children) consider(child.to, [entry.label, child.label]);
    }
    for (const utility of visibleUtility) consider(utility.to, [utility.label]);
    return best as { to: string; trail: string[] } | null;
  }, [location.pathname, visibleNavigation, visibleUtility]);
  const activePath = activeMatch?.to ?? "";
  const trail = activeMatch?.trail ?? [];

  // Page code is fetched before it is needed, so a click renders from memory.
  useEffect(() => (import.meta.env.MODE === "test" ? undefined : preloadAllWhenIdle()), []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setCommandOpen(value => !value); }
      if (event.key === "Escape") { setCommandOpen(false); setMobileOpen(false); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => { setMobileOpen(false); }, [location.pathname]);

  // `commands` belongs in the dependency list: it changes when the session
  // resolves an admin, and omitting it left an admin's empty-query palette
  // missing every Administration destination.
  const filteredCommands = useMemo(
    () => commands.filter(command => `${command.label} ${command.section}`.toLowerCase().includes(commandQuery.toLowerCase().trim())),
    [commandQuery, commands],
  );
  const [commandIndex, setCommandIndex] = useState(0);
  useEffect(() => { setCommandIndex(0); }, [commandQuery, commandOpen]);
  const runCommand = (to: string) => { navigate(to); setCommandOpen(false); setCommandQuery(""); };
  const onCommandKey = (event: React.KeyboardEvent) => {
    if (!filteredCommands.length) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const next = (commandIndex + (event.key === "ArrowDown" ? 1 : -1) + filteredCommands.length) % filteredCommands.length;
      setCommandIndex(next);
      preloadPath(filteredCommands[next]!.to);
      commandPanelRef.current?.querySelector(`[data-command-index="${next}"]`)?.scrollIntoView({ block: "nearest" });
    } else if (event.key === "Enter") {
      const target = event.target as HTMLElement;
      if (target.tagName === "BUTTON" && target.dataset.commandIndex === undefined) return;
      event.preventDefault();
      const focused = target.dataset.commandIndex === undefined ? commandIndex : Number(target.dataset.commandIndex);
      runCommand(filteredCommands[focused]!.to);
    }
  };

  const sidebar = <aside className={clsx("sidebar", collapsed && "is-collapsed", mobileOpen && "is-mobile-open")}>
    <div className="sidebar__brand"><Link to="/dashboard" aria-label={`${PRODUCT_NAME} home`}><span className="brand-glyph"><i/><i/></span><strong>{PRODUCT_NAME}</strong></Link><IconButton label="Close navigation" className="mobile-only" onClick={() => setMobileOpen(false)}><X size={20}/></IconButton></div>
    <button className="global-search" onClick={() => setCommandOpen(true)}><Search size={16}/><span>Jump to…</span><kbd>⌘K</kbd></button>
    <nav className="sidebar__nav" aria-label="Primary navigation">
      {visibleNavigation.map(entry => {
        if (!isGroup(entry)) {
          return <NavLink key={entry.label} item={entry} active={entry.to === activePath}/>;
        }
        const open = openGroups[entry.label] ?? false;
        const childrenId = `nav-group-${slugify(entry.label)}`;
        return <div className={clsx("nav-group", entry.sectionBreak && "nav-group--divider")} key={entry.label}>
          <button
            className={clsx("nav-item nav-item--group", entry.children.some(item => item.to === activePath) && "has-active-child")}
            aria-expanded={open}
            aria-controls={childrenId}
            onClick={() => setOpenGroups(groups => ({ ...groups, [entry.label]: !groups[entry.label] }))}
          >
            <entry.icon size={18}/><span>{entry.label}</span>
            <ChevronRight size={15} className="nav-item__chevron" aria-hidden="true"/>
          </button>
          <AnimatePresence initial={false}>{open && <motion.div id={childrenId} className="nav-group__children" initial={{ height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={{ height: 0, opacity: 0 }}>{entry.children.map(child => <NavLink key={child.to} item={child} active={child.to === activePath}/>)}</motion.div>}</AnimatePresence>
        </div>;
      })}
    </nav>
    <div className="sidebar__utility">
      {utilityWithCounts.map(item => <NavLink key={item.to} item={item} active={item.to === activePath}/>)}
      <button className="collapse-button" onClick={() => setCollapsed(value => !value)}>{collapsed ? <ChevronRight size={17}/> : <><PanelLeftClose size={17}/><span>Collapse</span></>}</button>
    </div>
  </aside>;

  return <div className={clsx("app-shell", collapsed && "has-collapsed-sidebar")}>
    {sidebar}
    {mobileOpen && <button className="mobile-backdrop" aria-label="Close navigation" onClick={() => setMobileOpen(false)}/>} 
    <section className="app-main">
      <header className="app-topbar">
        <IconButton label="Open navigation" className="mobile-only" onClick={() => setMobileOpen(true)}><MenuIcon size={21}/></IconButton>
        <nav
          className="topbar-trail"
          aria-label="Breadcrumb"
          style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flexShrink: 1 }}
        >
          <ol>
            <li style={{ flexShrink: 0 }}><Link to="/dashboard">{PRODUCT_NAME}</Link></li>
            {trail.map((part, index) => <li
              key={part}
              aria-current={index === trail.length - 1 ? "page" : undefined}
              style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}
            >
              <ChevronRight size={14} aria-hidden="true" style={{ flexShrink: 0 }}/>
              <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{part}</span>
            </li>)}
          </ol>
        </nav>
        <button type="button" className="topbar-search" onClick={() => setCommandOpen(true)} aria-label="Search pages">
          <Search size={15}/><span>Search pages</span><kbd>⌘K</kbd>
        </button>
        <div className="topbar-icons">
          <IconButton label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"} onClick={toggleTheme}>
            {theme === "dark" ? <Sun size={18}/> : <Moon size={18}/>}
          </IconButton>
          <IconButton label="Open knowledge base" onClick={() => navigate("/knowledge")}><BookOpen size={18}/></IconButton>
          <span className="hide-below-sm">
          <Menu label="Help" trigger={<HelpCircle size={18}/>} actions={[
            { id: "palette", label: "Open command palette", icon: <Search size={15}/>, onSelect: () => setCommandOpen(true) },
            { id: "shortcuts", label: "Keyboard shortcuts", icon: <Keyboard size={15}/>, onSelect: () => toast.push({ title: "Keyboard shortcuts", body: "Command palette: Cmd or Ctrl plus K. Close any panel: Escape.", tone: "info" }) },
            { id: "knowledge", label: "Search the knowledge base", icon: <BookOpen size={15}/>, onSelect: () => navigate("/knowledge") },
            { id: "guide", label: "Program roadmap", icon: <Target size={15}/>, onSelect: () => navigate("/roadmap") },
          ]}/>
          </span>
          <span className="notification-anchor">
            <Menu label="Notifications" trigger={<Bell size={18}/>} className="popover--notifications"
              heading={<><span>What needs you</span>{notificationSummary && <small>{notificationSummary}</small>}</>}
              actions={notificationActions}/>
            {unread > 0 && <Badge tone={overdueCount > 0 ? "red" : "amber"} className={clsx("notification-count", overdueCount > 0 && "is-overdue")}>
              {unread}<span className="visually-hidden"> {unread === 1 ? "item needs" : "items need"} you{overdueCount ? `, ${overdueCount} overdue` : ""}</span>
            </Badge>}
          </span>
          <span className="hide-below-sm">
          <Menu label="Settings" trigger={<Settings size={18}/>} actions={[
            { id: "integrations", label: "Connected systems", icon: <Plug size={15}/>, disabled: !canVisit("/integrations"), onSelect: () => navigate("/integrations") },
            { id: "people", label: "Personnel directory", icon: <UsersRound size={15}/>, disabled: !canVisit("/personnel"), onSelect: () => navigate("/personnel") },
            { id: "ai", label: "AI inventory", icon: <BrainCircuit size={15}/>, disabled: !canVisit("/ai-inventory"), onSelect: () => navigate("/ai-inventory") },
            { id: "workspace", label: "Workspace settings", icon: <Settings size={15}/>, disabled: !canVisit("/admin/organization"), onSelect: () => navigate("/admin/organization") },
          ]}/>
          </span>
          <Menu label="Account menu" align="end" trigger={<span className="user-avatar">{initials}</span>} actions={[
            { id: "whoami", label: actorName ? `Signed in as ${actorName}` : "Signed in", icon: <UserRoundCheck size={15}/>, disabled: true, onSelect: () => {} },
            { id: "tasks", label: "My security tasks", icon: <UserRoundCheck size={15}/>, onSelect: () => navigate("/my-tasks") },
            { id: "requests", label: "Access requests", icon: <LockKeyhole size={15}/>, onSelect: () => navigate("/access-requests") },
            { id: "support", label: "Contact the security team", icon: <LifeBuoy size={15}/>, onSelect: () => toast.push({ title: "Security contact", body: "Reach the security owner through your internal channel. No mail client is wired up in this build.", tone: "info" }) },
            { id: "signout", label: "Sign out", tone: "danger", onSelect: () => {
              // A full reload, not a cache invalidation: react-query's active
              // observers do not reliably refetch off a plain queryClient.clear()
              // (it only takes effect on next mount), which is why sign-out used
              // to need a manual refresh. Reloading also guarantees nothing
              // cached from this account or environment survives into the next
              // login (see KLR-055's demo/prod split).
              void logout().finally(() => { window.location.reload(); });
            } },
          ]}/>
        </div>
      </header>
      {children}
    </section>

    <RouteProgress/>
    <AnimatePresence>{commandOpen && <div className="command-layer">
      <motion.button className="command-backdrop" aria-label="Close command menu" onClick={() => setCommandOpen(false)} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}/>
      <motion.div ref={commandPanelRef} tabIndex={-1} className="command-menu" role="dialog" aria-modal="true" aria-label={`Navigate ${PRODUCT_NAME}`} onKeyDown={onCommandKey}
        initial={{ opacity: 0, scale: .97, y: -10 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: .98, y: -6 }} transition={{ type: "spring", stiffness: 560, damping: 40 }}>
        <SearchField value={commandQuery} onChange={setCommandQuery} placeholder="Search pages and actions…" className="command-search"/>
        <div className="command-results">
          {filteredCommands.length === 0 && <p className="command-empty">No page matches “{commandQuery}”</p>}
          {filteredCommands.map((command, index) => <div key={command.to} className="command-row">
            {(index === 0 || filteredCommands[index - 1]!.section !== command.section) && <p>{command.section}</p>}
            <button type="button" data-command-index={index} className={clsx(index === commandIndex && "is-active")}
              onMouseMove={() => { if (index !== commandIndex) { setCommandIndex(index); preloadPath(command.to); } }}
              onClick={() => runCommand(command.to)}>
              {index === commandIndex && <motion.i className="command-results__highlight" layoutId="command-highlight" transition={{ type: "spring", stiffness: 700, damping: 48 }}/>}
              <command.icon size={17}/><span>{command.label}</span><kbd>↵</kbd>
            </button>
          </div>)}
        </div>
        <footer><span><kbd>↑</kbd><kbd>↓</kbd> move</span><span><kbd>esc</kbd> close</span></footer>
      </motion.div>
    </div>}</AnimatePresence>
  </div>;
}

/**
 * A hairline progress bar across the top of the window while any request is in
 * flight, so a save or a page load always shows that something is happening.
 */
function RouteProgress() {
  const fetching = useIsFetching();
  const mutating = useIsMutating();
  const busy = fetching + mutating > 0;
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    // Short requests finish before the bar appears, so fast pages never flicker.
    if (busy) { const timer = window.setTimeout(() => setVisible(true), 120); return () => window.clearTimeout(timer); }
    const timer = window.setTimeout(() => setVisible(false), 260);
    return () => window.clearTimeout(timer);
  }, [busy]);
  return <div className={clsx("route-progress", visible && "is-visible", visible && !busy && "is-done")} aria-hidden="true"><i/></div>;
}

function NavLink({ item, active }: { item: NavItem; active: boolean }) {
  return <Link className={clsx("nav-item", active && "is-active")} to={item.to}
    onPointerEnter={() => preloadPath(item.to)} onFocus={() => preloadPath(item.to)}>
    <item.icon size={18}/><span>{item.label}</span>
    {/* aria-hidden keeps the accessible name exactly the label text, so a
        real count here never turns "Access requests" into "Access requests 3"
        for the tests (or anyone else) that look it up by name. */}
    {!!item.badge && <b aria-hidden="true">{item.badge}</b>}
    {active && <motion.i className="nav-item__indicator" layoutId="nav-active-indicator" transition={{ type: "spring", stiffness: 560, damping: 42 }}/>}
  </Link>;
}
