import { Component, createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from "react";
import type { ButtonHTMLAttributes, ErrorInfo, HTMLAttributes, KeyboardEvent as ReactKeyboardEvent, PointerEvent as ReactPointerEvent, ReactNode, RefObject } from "react";
import { createPortal } from "react-dom";
import { AnimatePresence, motion } from "motion/react";
import { ArrowDown, ArrowUp, Check, ChevronDown, ChevronLeft, ChevronRight, ChevronsUpDown, CircleAlert, CircleCheck, Copy, Info, MoreHorizontal, RotateCcw, Search, TriangleAlert, X } from "lucide-react";
import clsx from "clsx";
import { PRODUCT_NAME } from "../lib/brand";

export function Button({ className, variant = "default", size = "md", loading = false, disabled, children, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "default" | "primary" | "ghost" | "danger"; size?: "sm" | "md" | "lg";
  /** Shows an inline spinner and blocks repeat clicks while a request is in flight. */
  loading?: boolean;
}) {
  return <button className={clsx("button", `button--${variant}`, `button--${size}`, loading && "is-loading", className)}
    disabled={disabled || loading} aria-busy={loading || undefined} {...props}>
    {loading && <span className="button__spinner" aria-hidden="true"/>}
    {children}
  </button>;
}

export function IconButton({ className, label, children, ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string }) {
  return <button className={clsx("icon-button", className)} aria-label={label} title={label} {...props}>{children}</button>;
}

export function Badge({ tone = "neutral", children, className }: { tone?: "neutral" | "purple" | "green" | "red" | "amber" | "blue"; children: ReactNode; className?: string }) {
  return <span className={clsx("badge", `badge--${tone}`, className)}>{children}</span>;
}

export function Status({ state, children }: { state: "passing" | "failing" | "overdue" | "draft" | "review" | "connected" | "ready" | "attention"; children?: ReactNode }) {
  const tone = state === "passing" || state === "connected" || state === "ready" ? "green" : state === "overdue" || state === "failing" || state === "attention" ? "red" : state === "review" ? "amber" : "neutral";
  const fallback = state.replace("-", " ");
  return <span className={clsx("status", `status--${tone}`)}><i /><span className="status__label">{children ?? fallback}</span></span>;
}

export function Page({ children, className }: { children: ReactNode; className?: string }) {
  // Enter only, and short: a route change should feel instant, not choreographed.
  // CSS, not JS: it cannot stall part-way when the tab is throttled in the background.
  return <main className={clsx("page", "page--enter", className)}>{children}</main>;
}

export function PageHeader({ eyebrow, title, description, actions, children }: { eyebrow?: string; title: string; description?: string; actions?: ReactNode; children?: ReactNode }) {
  return <header className="page-header">
    <div className="page-header__copy">{eyebrow && <span className="page-eyebrow">{eyebrow}</span>}<h1>{title}</h1>{description && <p>{description}</p>}{children}</div>
    {actions && <div className="page-header__actions">{actions}</div>}
  </header>;
}

/** Ids that tie a tab to its panel. Pass the same prefix to `Tabs` and use these on the panel. */
export const tabButtonId = (prefix: string, id: string) => `${prefix}-tab-${id}`;
export const tabPanelId = (prefix: string, id: string) => `${prefix}-panel-${id}`;

export function Tabs({ items, active, onChange, idPrefix }: { items: Array<{ id: string; label: string; count?: number }>; active: string; onChange: (id: string) => void; idPrefix?: string }) {
  const layoutId = useId();
  const prefix = idPrefix ?? layoutId;
  const move = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    const index = items.findIndex(item => item.id === active);
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!step || index < 0) return;
    event.preventDefault();
    const next = items[(index + step + items.length) % items.length]!;
    onChange(next.id);
    (event.currentTarget.querySelector(`[data-tab-id="${CSS.escape(next.id)}"]`) as HTMLElement | null)?.focus();
  };
  return <div className="tabs" role="tablist" onKeyDown={move}>{items.map(item => {
    const selected = active === item.id;
    return <button key={item.id} role="tab" id={tabButtonId(prefix, item.id)} aria-controls={tabPanelId(prefix, item.id)} data-tab-id={item.id} aria-selected={selected} tabIndex={selected ? 0 : -1} className={selected ? "is-active" : ""} onClick={() => onChange(item.id)}>
      {item.label}{item.count !== undefined && <span>{item.count}</span>}
      {selected && <motion.i className="tabs__indicator" layoutId={`tabs-${layoutId}`} transition={{ type: "spring", stiffness: 520, damping: 42 }}/>}
    </button>;
  })}</div>;
}

export function SearchField({ value, onChange, placeholder = "Search…", className }: { value: string; onChange: (value: string) => void; placeholder?: string; className?: string }) {
  return <label className={clsx("search-field", className)}><Search size={17} aria-hidden="true"/><input value={value} onChange={event => onChange(event.target.value)} placeholder={placeholder}/>{value && <button onClick={() => onChange("")} aria-label="Clear search"><X size={15}/></button>}</label>;
}

/** A filter chip. `toggle` makes it an on/off chip (aria-pressed, no dropdown chevron). */
export function FilterButton({ children, active, onClick, toggle = false }: { children: ReactNode; active?: boolean; onClick?: () => void; toggle?: boolean }) {
  return <button type="button" className={clsx("filter-button", toggle && "filter-button--toggle", active && "is-active")} onClick={onClick}
    {...(toggle ? { "aria-pressed": Boolean(active) } : {})}>{children}{!toggle && <ChevronDown size={15}/>}</button>;
}

export function Progress({ value, tone = "green", label }: { value: number; tone?: "green" | "purple" | "red" | "amber" | "neutral"; label?: string }) {
  const percent = Math.max(0, Math.min(value, 100));
  return <div className="progress" aria-label={label} role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={value}><i className={`progress__bar progress__bar--${tone}`} style={{ width: percent === 0 ? 0 : `max(8px, ${percent}%)` }}/></div>;
}

export function Ring({ value, size = 112, label, tone = "purple" }: { value: number; size?: number; label: string; tone?: "purple" | "green" }) {
  return <div className={clsx("ring", `ring--${tone}`)} role="img" aria-label={`${label}: ${value}%`} style={{ width: size, height: size, "--ring-size": `${size}px`, "--ring-value": `${value * 3.6}deg` } as React.CSSProperties}><div><strong>{value}%</strong><span>{label}</span></div></div>;
}

export function Drawer({ open, onClose, title, children, width = 480, className }: { open: boolean; onClose: () => void; title: string; children: ReactNode; width?: number; className?: string }) {
  const panelRef = useRef<HTMLElement>(null);
  useDialogLifecycle(open, onClose, panelRef);
  if (typeof document === "undefined") return null;
  return createPortal(<AnimatePresence>{open && <>
    <motion.button type="button" className="drawer-backdrop" aria-label="Close panel" onClick={onClose} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}/>
    <motion.aside ref={panelRef} tabIndex={-1} className={clsx("drawer", className)} role="dialog" aria-modal="true" aria-label={title} style={{ width }} initial={{ x: "100%" }} animate={{ x: 0 }} exit={{ x: "100%" }} transition={{ type: "spring", stiffness: 420, damping: 38 }}>
      <header><h2>{title}</h2><IconButton label="Close panel" onClick={onClose}><X size={20}/></IconButton></header>
      <div className="drawer__body">{children}</div>
    </motion.aside>
  </>}</AnimatePresence>, document.body);
}

export function Modal({ open, onClose, title, description, children, footer, className }: { open: boolean; onClose: () => void; title: string; description?: string | undefined; children: ReactNode; footer?: ReactNode; className?: string }) {
  const modalRef = useRef<HTMLElement>(null);
  const titleId = useId();
  useDialogLifecycle(open, onClose, modalRef);
  if (typeof document === "undefined") return null;
  return createPortal(<AnimatePresence>{open && <div className="modal-layer">
    <motion.button type="button" className="modal-backdrop" aria-label="Close dialog" onClick={onClose} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}/>
    <motion.section ref={modalRef} tabIndex={-1} className={clsx("modal", className)} role="dialog" aria-modal="true" aria-labelledby={titleId} initial={{ opacity: 0, scale: .97, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: .98, y: 6 }}>
      <header><div><h2 id={titleId}>{title}</h2>{description && <p>{description}</p>}</div><IconButton label="Close dialog" onClick={onClose}><X size={20}/></IconButton></header>
      <div className="modal__body">{children}</div>{footer && <footer>{footer}</footer>}
    </motion.section>
  </div>}</AnimatePresence>, document.body);
}

/** Shared focus-trap/Escape/scroll-lock/focus-return behavior for anything that
 * asserts role="dialog" aria-modal="true" - Modal, Drawer, and the command palette. */
export function useDialogLifecycle(open: boolean, onClose: () => void, containerRef: RefObject<HTMLElement | null>) {
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open || typeof document === "undefined") return;
    returnFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const container = containerRef.current;
    const focusFrame = window.requestAnimationFrame(() => {
      const firstFocusable = container?.querySelector<HTMLElement>("button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])");
      (firstFocusable ?? container)?.focus();
    });

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab" || !container) return;
      const focusable = Array.from(container.querySelectorAll<HTMLElement>("button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])"));
      if (!focusable.length) {
        event.preventDefault();
        container.focus();
        return;
      }
      const first = focusable[0]!;
      const last = focusable[focusable.length - 1]!;
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      window.cancelAnimationFrame(focusFrame);
      document.body.style.overflow = previousOverflow;
      returnFocusRef.current?.focus();
    };
  }, [containerRef, open]);
}

export function EmptyState({ icon, title, copy, action }: { icon: ReactNode; title: string; copy: string; action?: ReactNode }) {
  return <div className="empty-state"><span>{icon}</span><h3>{title}</h3><p>{copy}</p>{action}</div>;
}

export function CheckLine({ done, children }: { done: boolean; children: ReactNode }) {
  return <div className={clsx("check-line", done && "is-done")}><span>{done && <Check size={13}/>}</span>{children}</div>;
}

export function Card({ className, children, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={clsx("card", className)} {...props}>{children}</div>;
}

/**
 * A collapsible section, built on native `details` and `summary`.
 *
 * No open/closed state, no keyboard handler, no ARIA wiring: the browser
 * already does all of it, including screen-reader announcement and the
 * space/enter toggle. `summary` carries a live figure so a collapsed section
 * still says what is inside it, which is the point of collapsing one.
 */
export function Panel({ title, summary, badge, defaultOpen = true, className, children }: {
  title: string;
  /** One live figure describing the contents, readable while collapsed. */
  summary?: ReactNode;
  badge?: ReactNode;
  defaultOpen?: boolean;
  className?: string;
  children: ReactNode;
}) {
  return <details className={clsx("panel", className)} open={defaultOpen}>
    <summary className="panel__summary">
      <ChevronRight size={16} className="panel__chevron" aria-hidden="true"/>
      <h2>{title}</h2>
      {summary && <span className="panel__meta">{summary}</span>}
      {badge}
    </summary>
    <div className="panel__body">{children}</div>
  </details>;
}

/* ---------------------------------------------------------------------------
   Shared data, feedback, and navigation primitives.
   Added so every product surface renders tables, filters, menus, empty states,
   and progress the same way instead of hand rolling markup per page.
--------------------------------------------------------------------------- */

export interface DataColumn<Row> {
  id: string;
  header: ReactNode;
  cell: (row: Row) => ReactNode;
  sortValue?: (row: Row) => string | number;
  align?: "start" | "end";
  width?: string;
  /** Keeps a short value on one line so it cannot steal width from prose columns. */
  nowrap?: boolean;
  hideBelow?: "sm" | "md";
}

interface SortState { columnId: string; direction: "asc" | "desc" }

export function DataTable<Row>(props: {
  columns: Array<DataColumn<Row>>;
  rows: Row[];
  rowKey: (row: Row) => string;
  caption: string;
  className?: string;
  onRowClick?: (row: Row) => void;
  rowHref?: (row: Row) => string;
  empty?: ReactNode;
  footer?: ReactNode;
  selection?: { selected: string[]; onChange: (next: string[]) => void; label: string };
  defaultSort?: SortState;
}) {
  const { columns, rows, rowKey, caption, className, onRowClick, empty, footer, selection, defaultSort } = props;
  const [sort, setSort] = useState<SortState | null>(defaultSort ?? null);

  const sorted = useMemo(() => {
    if (!sort) return rows;
    const column = columns.find(item => item.id === sort.columnId);
    if (!column?.sortValue) return rows;
    const read = column.sortValue;
    const factor = sort.direction === "asc" ? 1 : -1;
    return [...rows].sort((left, right) => {
      const a = read(left);
      const b = read(right);
      if (typeof a === "number" && typeof b === "number") return (a - b) * factor;
      return String(a).localeCompare(String(b), undefined, { numeric: true }) * factor;
    });
  }, [columns, rows, sort]);

  const toggleSort = (column: DataColumn<Row>) => {
    if (!column.sortValue) return;
    setSort(current => current?.columnId === column.id
      ? { columnId: column.id, direction: current.direction === "asc" ? "desc" : "asc" }
      : { columnId: column.id, direction: "asc" });
  };

  const keys = sorted.map(rowKey);
  const allSelected = Boolean(selection && keys.length > 0 && keys.every(key => selection.selected.includes(key)));

  return <div className={clsx("data-table-shell", className)}>
    <div className="data-table-wrap">
      <table className="data-table">
        <caption className="visually-hidden">{caption}</caption>
        <thead>
          <tr>
            {selection && <th className="data-table__select">
              <input type="checkbox" checked={allSelected} aria-label={allSelected ? `Clear ${selection.label}` : `Select all ${selection.label}`}
                onChange={() => selection.onChange(allSelected ? [] : keys)}/>
            </th>}
            {columns.map(column => {
              const active = sort?.columnId === column.id;
              const ariaSort = active ? (sort?.direction === "asc" ? "ascending" : "descending") : column.sortValue ? "none" : undefined;
              return <th key={column.id} style={column.width ? { width: column.width } : undefined}
                className={clsx(column.align === "end" && "is-end", column.nowrap && "is-nowrap", column.hideBelow && `hide-below-${column.hideBelow}`)}
                {...(ariaSort ? { "aria-sort": ariaSort } : {})}>
                {column.sortValue
                  ? <button type="button" className={clsx("column-sort", active && "is-active")} onClick={() => toggleSort(column)}>
                      {column.header}
                      {active ? (sort?.direction === "asc" ? <ArrowUp size={13}/> : <ArrowDown size={13}/>) : <ChevronsUpDown size={13}/>}
                    </button>
                  : column.header}
              </th>;
            })}
          </tr>
        </thead>
        <tbody>
          {sorted.length === 0
            ? <tr className="data-table__empty-row"><td colSpan={columns.length + (selection ? 1 : 0)}>{empty ?? <p className="table-empty">No matching records</p>}</td></tr>
            : sorted.map((row, index) => {
              const key = rowKey(row);
              const checked = Boolean(selection?.selected.includes(key));
              return <tr key={key} className={clsx(onRowClick && "is-clickable", checked && "is-selected")}
                style={{ "--row-index": index } as React.CSSProperties}
                {...(onRowClick ? { onClick: () => onRowClick(row), tabIndex: 0, role: "link", onKeyDown: (event: React.KeyboardEvent) => { if (event.key === "Enter") onRowClick(row); } } : {})}>
                {selection && <td className="data-table__select" onClick={event => event.stopPropagation()}>
                  <input type="checkbox" checked={checked} aria-label={`Select row ${key}`}
                    onChange={() => selection.onChange(checked ? selection.selected.filter(item => item !== key) : [...selection.selected, key])}/>
                </td>}
                {columns.map(column => <td key={column.id} className={clsx(column.align === "end" && "is-end", column.nowrap && "is-nowrap", column.hideBelow && `hide-below-${column.hideBelow}`)}>{column.cell(row)}</td>)}
              </tr>;
            })}
        </tbody>
      </table>
    </div>
    {footer}
  </div>;
}

/**
 * Client side paging. Pass `resetKey` with a signature of the active filters so
 * the page returns to one when the filter set changes without changing the count.
 */
export function usePaged<Item>(items: Item[], pageSize = 12, resetKey: string | number = "") {
  const [page, setPage] = useState(1);
  const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * pageSize;
  const pageItems = items.slice(start, start + pageSize);
  useEffect(() => { setPage(1); }, [items.length, resetKey]);
  return {
    page: safePage,
    setPage,
    pageItems,
    totalPages,
    total: items.length,
    from: items.length === 0 ? 0 : start + 1,
    to: Math.min(start + pageSize, items.length),
  };
}

export function Pagination({ page, totalPages, from, to, total, onPageChange, unit = "results" }: {
  page: number; totalPages: number; from: number; to: number; total: number;
  onPageChange: (page: number) => void; unit?: string;
}) {
  return <footer className="pagination">
    <span>{total === 0 ? `No ${unit}` : `${from} to ${to} of ${total} ${unit}`}</span>
    <div className="pagination__controls">
      <IconButton label="Previous page" disabled={page <= 1} onClick={() => onPageChange(page - 1)}><ChevronLeft size={17}/></IconButton>
      <span aria-live="polite">Page {page} of {totalPages}</span>
      <IconButton label="Next page" disabled={page >= totalPages} onClick={() => onPageChange(page + 1)}><ChevronRight size={17}/></IconButton>
    </div>
  </footer>;
}

export function Tooltip({ label, children, placement = "top" }: { label: string; children: ReactNode; placement?: "top" | "bottom" }) {
  const id = useId();
  return <span className={clsx("tooltip-anchor", `tooltip-anchor--${placement}`)} aria-describedby={id}>
    {children}
    <span role="tooltip" id={id} className="tooltip-bubble">{label}</span>
  </span>;
}

export function InfoHint({ label }: { label: string }) {
  return <Tooltip label={label}><span className="info-hint" aria-hidden="true"><Info size={14}/></span></Tooltip>;
}

/** Anchored popover used by menus and filters. Closes on outside click and Escape. */
function Popover({ open, onClose, anchorRef, children, align = "start", className }: {
  open: boolean; onClose: () => void; anchorRef: RefObject<HTMLElement | null>;
  children: ReactNode; align?: "start" | "end"; className?: string;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  const [box, setBox] = useState<{ top: number; left: number } | null>(null);

  useEffect(() => {
    if (!open || typeof document === "undefined") return;
    const place = () => {
      const anchor = anchorRef.current?.getBoundingClientRect();
      if (!anchor) return;
      const width = panelRef.current?.offsetWidth ?? 220;
      const height = panelRef.current?.offsetHeight ?? 0;
      const left = align === "end" ? anchor.right - width : anchor.left;
      // Open upward when there is not enough room below, so a trigger near the
      // bottom of the viewport does not push the panel off-screen.
      const top = anchor.bottom + 6 + height > window.innerHeight && anchor.top - height - 6 >= 0
        ? anchor.top - height - 6
        : anchor.bottom + 6;
      setBox({ top: Math.max(8, top), left: Math.max(8, Math.min(left, window.innerWidth - width - 8)) });
    };
    place();
    const onPointer = (event: MouseEvent) => {
      if (panelRef.current?.contains(event.target as Node)) return;
      if (anchorRef.current?.contains(event.target as Node)) return;
      onClose();
    };
    // Escape hands focus back to whatever opened the panel, as a menu button should.
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.stopPropagation();
      onClose();
      anchorRef.current?.focus();
    };
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [align, anchorRef, onClose, open]);

  if (!open || typeof document === "undefined") return null;
  return createPortal(
    <div ref={panelRef} className={clsx("popover", className)} style={box ? { top: box.top, left: box.left } : { visibility: "hidden" }}>{children}</div>,
    document.body,
  );
}

/** Arrow keys, Home, and End move between enabled menu items, as a menu should. */
function moveMenuFocus(event: ReactKeyboardEvent<HTMLElement>) {
  const items = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)'));
  if (!items.length) return;
  const index = items.indexOf(document.activeElement as HTMLButtonElement);
  const target = event.key === "ArrowDown" ? items[(index + 1) % items.length]
    : event.key === "ArrowUp" ? items[(index - 1 + items.length) % items.length]
    : event.key === "Home" ? items[0] : event.key === "End" ? items[items.length - 1] : null;
  if (!target) return;
  event.preventDefault();
  target.focus();
}

function focusFirstItem(node: HTMLDivElement | null) {
  if (!node) return;
  window.requestAnimationFrame(() => node.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')?.focus({ preventScroll: true }));
}

export interface MenuAction {
  id: string; label: string; icon?: ReactNode; tone?: "default" | "danger"; disabled?: boolean; onSelect: () => void;
  /** A second, quieter line under the label. */
  detail?: string;
  /** Trailing content, such as a due badge. Part of the item's accessible name. */
  aside?: ReactNode;
}

export function Menu({ label, actions, trigger, align = "end", heading, className }: {
  label: string; actions: MenuAction[]; trigger?: ReactNode; align?: "start" | "end";
  /** Shown above the items, outside the menu role, for a summary line. */
  heading?: ReactNode;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const anchorRef = useRef<HTMLButtonElement>(null);
  const close = useCallback(() => setOpen(false), []);
  return <>
    <button ref={anchorRef} type="button" className={clsx("menu-trigger", open && "is-open")} aria-haspopup="menu" aria-expanded={open}
      aria-label={label} title={label} onClick={event => { event.stopPropagation(); setOpen(value => !value); }}>
      {trigger ?? <MoreHorizontal size={17}/>}
    </button>
    <Popover open={open} onClose={close} anchorRef={anchorRef} align={align} className={clsx("popover--menu", className)}>
      {heading && <div className="menu-heading">{heading}</div>}
      <div role="menu" aria-label={label} ref={focusFirstItem} onKeyDown={moveMenuFocus}>
        {actions.map(action => <button key={action.id} role="menuitem" type="button" disabled={action.disabled}
          className={clsx("menu-item", action.tone === "danger" && "is-danger", action.detail && "has-detail")}
          onClick={() => { close(); action.onSelect(); }}>
          {action.icon}
          {action.detail
            ? <span className="menu-item__copy"><span className="menu-item__label">{action.label}</span><small>{action.detail}</small></span>
            : <span>{action.label}</span>}
          {action.aside}
        </button>)}
      </div>
    </Popover>
  </>;
}

export function MultiSelectFilter({ label, options, selected, onChange }: {
  label: string; options: string[]; selected: string[]; onChange: (next: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const anchorRef = useRef<HTMLButtonElement>(null);
  const visible = options.filter(option => option.toLowerCase().includes(query.toLowerCase()));
  const toggle = (option: string) => onChange(selected.includes(option) ? selected.filter(item => item !== option) : [...selected, option]);
  return <>
    <button ref={anchorRef} type="button" className={clsx("filter-button", selected.length > 0 && "is-active")}
      aria-haspopup="listbox" aria-expanded={open} onClick={() => setOpen(value => !value)}>
      {label}{selected.length > 0 && <b>{selected.length}</b>}<ChevronDown size={15}/>
    </button>
    <Popover open={open} onClose={() => setOpen(false)} anchorRef={anchorRef} className="popover--filter">
      <SearchField value={query} onChange={setQuery} placeholder={`Filter ${label.toLowerCase()}`}/>
      <div role="listbox" aria-multiselectable="true" aria-label={label} className="filter-options">
        {visible.length === 0 && <p className="filter-options__empty">No options match</p>}
        {visible.map(option => <button key={option} type="button" role="option" aria-selected={selected.includes(option)}
          className={clsx("filter-option", selected.includes(option) && "is-selected")} onClick={() => toggle(option)}>
          <span>{selected.includes(option) && <Check size={13}/>}</span>{option}
        </button>)}
      </div>
      {selected.length > 0 && <button type="button" className="filter-clear" onClick={() => onChange([])}>Clear {label.toLowerCase()}</button>}
    </Popover>
  </>;
}

export function SegmentedControl<Value extends string>({ options, value, onChange, label }: {
  options: Array<{ id: Value; label: string; count?: number }>; value: Value; onChange: (value: Value) => void; label: string;
}) {
  const layoutId = useId();
  return <div className="segmented" role="group" aria-label={label}>
    {options.map(option => <button key={option.id} type="button" aria-pressed={value === option.id}
      className={clsx(value === option.id && "is-active")} onClick={() => onChange(option.id)}>
      {value === option.id && <motion.i className="segmented__thumb" layoutId={`segmented-${layoutId}`} transition={{ type: "spring", stiffness: 560, damping: 44 }}/>}
      <span className="segmented__label">{option.label}{option.count !== undefined && <b>{option.count}</b>}</span>
    </button>)}
  </div>;
}

/** An on/off setting that takes effect immediately. For a choice submitted with a form, use a checkbox. */
export function Switch({ checked, onChange, label, description, disabled, hideLabel }: {
  checked: boolean; onChange: (next: boolean) => void; label: string; description?: string; disabled?: boolean; hideLabel?: boolean;
}) {
  const id = useId();
  return <span className={clsx("switch-field", disabled && "is-disabled")}>
    <button type="button" role="switch" id={id} aria-checked={checked} aria-label={hideLabel ? label : undefined}
      aria-describedby={description ? `${id}-hint` : undefined} disabled={disabled}
      className={clsx("switch", checked && "is-on")} onClick={() => onChange(!checked)}>
      <motion.i className="switch__thumb" layout transition={{ type: "spring", stiffness: 700, damping: 38 }}/>
    </button>
    {!hideLabel && <label htmlFor={id} className="switch-field__copy">
      <strong>{label}</strong>{description && <small id={`${id}-hint`}>{description}</small>}
    </label>}
  </span>;
}

export function AvatarGroup({ names, max = 4 }: { names: string[]; max?: number }) {
  const shown = names.slice(0, max);
  const rest = names.length - shown.length;
  return <span className="avatar-group">
    {shown.map(name => <Tooltip key={name} label={name}><span className="avatar" style={avatarStyle(name)}>{initials(name)}</span></Tooltip>)}
    {rest > 0 && <span className="avatar avatar--rest">+{rest}</span>}
  </span>;
}

export function Avatar({ name, size = 26 }: { name: string; size?: number }) {
  return <span className="avatar" style={{ ...avatarStyle(name), width: size, height: size, fontSize: Math.round(size / 2.4) }}>{initials(name)}</span>;
}

function initials(name: string) {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  const first = parts[0] ?? "";
  // A single word takes its first two letters so every avatar reads as a pair.
  if (parts.length === 1) return first.slice(0, 2).toUpperCase();
  const last = parts[parts.length - 1] ?? "";
  return `${first.charAt(0)}${last.charAt(0)}`.toUpperCase() || "?";
}

/** A stable hue per name, so the same person always gets the same color chip. */
function avatarStyle(name: string): React.CSSProperties {
  let hash = 0;
  for (let index = 0; index < name.length; index++) hash = (hash * 31 + name.charCodeAt(index)) >>> 0;
  return { "--avatar-hue": hash % 360 } as React.CSSProperties;
}

export function Stepper({ steps, current }: { steps: Array<{ id: string; label: string; hint?: string }>; current: number }) {
  return <ol className="stepper">
    {steps.map((step, index) => {
      const state = index < current ? "done" : index === current ? "current" : "todo";
      return <li key={step.id} className={`stepper__step is-${state}`} aria-current={state === "current" ? "step" : undefined}>
        <span className="stepper__marker">{state === "done" ? <Check size={13}/> : index + 1}</span>
        <span className="stepper__copy"><strong>{step.label}</strong>{step.hint && <small>{step.hint}</small>}</span>
      </li>;
    })}
  </ol>;
}

export function Skeleton({ width = "100%", height = 12, radius = 6 }: { width?: number | string; height?: number; radius?: number }) {
  return <span className="skeleton" style={{ width, height, borderRadius: radius }} aria-hidden="true"/>;
}

export function SkeletonText({ lines = 3 }: { lines?: number }) {
  return <span className="skeleton-text" aria-hidden="true">
    {Array.from({ length: lines }, (_, index) => <Skeleton key={index} width={index === lines - 1 ? "62%" : "100%"}/>)}
  </span>;
}

/** Counts up from 0 to a target integer once, respecting reduced-motion. */
function useCountUp(target: number, durationMs = 500) {
  const [value, setValue] = useState(() =>
    typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ? target : 0);
  const reduced = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  useEffect(() => {
    if (reduced) { setValue(target); return; }
    let frame: number;
    const start = performance.now();
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / durationMs);
      setValue(Math.round(target * (1 - (1 - progress) ** 3)));
      if (progress < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target]);
  return value;
}

function KpiValue({ value }: { value: ReactNode }) {
  const animated = useCountUp(typeof value === "number" ? value : 0);
  return typeof value === "number" ? <>{animated}</> : <>{value}</>;
}

/** Tracks the pointer as CSS variables so a surface can draw a soft light under the cursor. */
export function trackSpotlight(event: ReactPointerEvent<HTMLElement>) {
  const box = event.currentTarget.getBoundingClientRect();
  event.currentTarget.style.setProperty("--spot-x", `${event.clientX - box.left}px`);
  event.currentTarget.style.setProperty("--spot-y", `${event.clientY - box.top}px`);
}

export function KpiTile({ label, value, hint, delta, tone = "neutral", icon, feature = false }: {
  label: string; value: ReactNode; hint?: string;
  delta?: { value: string; direction: "up" | "down" | "flat" };
  tone?: "neutral" | "green" | "red" | "amber" | "purple" | "blue";
  icon?: ReactNode;
  /** The one headline figure on a page: rendered on the dark feature surface. */
  feature?: boolean;
}) {
  return <div className={clsx("kpi-tile", `kpi-tile--${tone}`, feature && "kpi-tile--feature")} onPointerMove={trackSpotlight}>
    <header>{icon && <span className="kpi-tile__icon">{icon}</span>}<span>{label}</span></header>
    <strong><KpiValue value={value}/></strong>
    <footer>
      {delta && <span className={`kpi-delta kpi-delta--${delta.direction}`}>
        {delta.direction === "up" ? <ArrowUp size={13}/> : delta.direction === "down" ? <ArrowDown size={13}/> : null}{delta.value}
      </span>}
      {hint && <small>{hint}</small>}
    </footer>
  </div>;
}

export function TrendArea({
  points,
  valueLabel,
  caption,
  ceiling = 1,
  formatValue = value => value.toLocaleString(),
}: {
  /** `at` places a point on a continuous axis (a day number, say), so a gap
   *  between recordings reads as a gap instead of an even step. Without it on
   *  every point, points are spaced evenly by index. */
  points: Array<{ label: string; value: number; at?: number }>;
  valueLabel: string;
  caption: string;
  /** Lowest top of the value axis. A percentage passes 100, so a small change
   *  stays small instead of filling the plot. */
  ceiling?: number;
  formatValue?: (value: number) => string;
}) {
  const [active, setActive] = useState<number | null>(null);
  const values = points.map(point => point.value);
  const max = Math.max(...values, ceiling);
  const min = Math.min(...values, 0);
  const span = max - min || 1;
  const positions = points.map(point => point.at);
  const first = positions[0];
  const last = positions[positions.length - 1];
  const timed = positions.every(value => value !== undefined) && first !== undefined && last !== undefined && last > first;
  // The SVG scales non-uniformly, so strokes use non-scaling-stroke and anything
  // that must stay round (the marker) is positioned in HTML instead.
  const xAt = (index: number) => timed
    ? ((positions[index]! - first!) / (last! - first!)) * 100
    : points.length === 1 ? 0 : (index / (points.length - 1)) * 100;
  const at = (index: number) => ({
    x: xAt(index),
    y: 100 - ((points[index]!.value - min) / span) * 92 - 4,
  });
  const path = points.map((_, index) => { const p = at(index); return `${p.x.toFixed(2)},${p.y.toFixed(2)}`; });
  const marker = active === null ? null : at(active);
  // Evenly spread labels only line up with evenly spaced points, and only a few
  // fit, so a timed or long series labels its two ends. The hidden table below
  // and the keyboard readout still reach every point.
  const axis = timed || points.length > 8
    ? points.filter((_, index) => index === 0 || index === points.length - 1)
    : points;

  const track = (event: ReactPointerEvent<HTMLDivElement>) => {
    const box = event.currentTarget.getBoundingClientRect();
    if (box.width === 0 || points.length === 0) return;
    const ratio = Math.min(Math.max((event.clientX - box.left) / box.width, 0), 1);
    let nearest = 0;
    points.forEach((_, index) => {
      if (Math.abs(xAt(index) - ratio * 100) < Math.abs(xAt(nearest) - ratio * 100)) nearest = index;
    });
    setActive(nearest);
  };
  const step = (delta: number) =>
    setActive(current => Math.min(Math.max((current ?? 0) + delta, 0), points.length - 1));

  return <figure className="trend">
    <div
      className="trend__plot"
      role="group"
      tabIndex={0}
      aria-label={`${caption}. Use the arrow keys to read each point.`}
      onPointerMove={track}
      onPointerLeave={() => setActive(null)}
      onBlur={() => setActive(null)}
      onKeyDown={event => {
        if (event.key === "ArrowRight") { event.preventDefault(); step(1); }
        else if (event.key === "ArrowLeft") { event.preventDefault(); step(-1); }
        else if (event.key === "Escape") setActive(null);
      }}
    >
      <svg className="trend__svg" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
        {[25, 50, 75].map(y => <line key={y} className="trend__grid" x1="0" x2="100" y1={y} y2={y}/>)}
        <polygon className="trend__area" points={`0,100 ${path.join(" ")} 100,100`}/>
        <polyline className="trend__line" points={path.join(" ")}/>
      </svg>
      {/* One direct label, on the last point, so the shape is not the only readout.
          It sits below a high point and above a low one, so it never leaves the plot. */}
      {active === null && points.length > 0 && <span
        className={clsx("trend__end-label", at(points.length - 1).y < 50 && "trend__end-label--below")}
        style={{ top: `${at(points.length - 1).y}%` }}
        aria-hidden="true"
      >{formatValue(points[points.length - 1]!.value)}</span>}
      {marker && <span className="trend__crosshair" style={{ left: `${marker.x}%` }} aria-hidden="true"/>}
      {marker && <span className="trend__marker" style={{ left: `${marker.x}%`, top: `${marker.y}%` }} aria-hidden="true"/>}
      {/* The readout sits in a corner of the plot rather than tracking the pointer,
          so it cannot overflow the card. The crosshair says where; this says what. */}
      {active !== null && <div
        className={clsx("trend__tooltip", at(active).x < 50 && "trend__tooltip--right")}
        role="status"
      >
        <strong>{formatValue(points[active]!.value)}</strong>
        <span>{valueLabel}</span>
        <span className="trend__tooltip-when">{points[active]!.label}</span>
      </div>}
    </div>
    <div className="trend__axis" aria-hidden="true">
      {axis.map(point => <span key={point.label}>{point.label}</span>)}
    </div>
    {/* Every value stays reachable without hovering. */}
    <table className="visually-hidden">
      <caption>{caption}</caption>
      <thead><tr><th scope="col">Date</th><th scope="col">{valueLabel}</th></tr></thead>
      <tbody>
        {points.map(point => <tr key={point.label}>
          <th scope="row">{point.label}</th>
          <td>{formatValue(point.value)}</td>
        </tr>)}
      </tbody>
    </table>
  </figure>;
}

export function EventTimeline({ items }: {
  items: Array<{ id: string; time: string; title: ReactNode; meta?: ReactNode; tone?: "green" | "red" | "amber" | "blue" | "purple" | "gray"; icon?: ReactNode }>;
}) {
  return <ol className="event-timeline">
    {items.map(item => <li key={item.id} className={`event-timeline__item is-${item.tone ?? "gray"}`}>
      <span className="event-timeline__marker">{item.icon}</span>
      <div><strong>{item.title}</strong>{item.meta && <small>{item.meta}</small>}</div>
      <time>{item.time}</time>
    </li>)}
  </ol>;
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const copy = async () => {
    try { await navigator.clipboard?.writeText(value); setCopied(true); } catch { setCopied(false); }
  };
  return <Button size="sm" onClick={copy}>{copied ? <Check size={15}/> : <Copy size={15}/>}{copied ? "Copied" : label}</Button>;
}

/* -------------------------------------------------------------- toast surface */

type ToastTone = "info" | "success" | "warning" | "error";
interface ToastRecord { id: number; title: string; body?: string; tone: ToastTone }
interface ToastApi { push: (toast: { title: string; body?: string; tone?: ToastTone }) => void }

const ToastContext = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastRecord[]>([]);
  const nextId = useRef(1);

  const push = useCallback((toast: { title: string; body?: string; tone?: ToastTone }) => {
    const id = nextId.current++;
    setToasts(current => [...current, { id, title: toast.title, tone: toast.tone ?? "info", ...(toast.body ? { body: toast.body } : {}) }]);
    window.setTimeout(() => setToasts(current => current.filter(item => item.id !== id)), 4600);
  }, []);

  const api = useMemo(() => ({ push }), [push]);

  return <ToastContext.Provider value={api}>
    {children}
    <div className="toast-stack" role="status" aria-live="polite">
      <AnimatePresence initial={false}>
        {toasts.map(toast => <motion.div key={toast.id} className={`toast toast--${toast.tone}`}
          layout initial={{ opacity: 0, y: 14, scale: .96 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, x: 24, scale: .98 }}
          transition={{ type: "spring", stiffness: 520, damping: 36 }}>
          <span className="toast__icon">{toast.tone === "success" ? <CircleCheck size={17}/> : toast.tone === "error" ? <CircleAlert size={17}/> : toast.tone === "warning" ? <TriangleAlert size={17}/> : <Info size={17}/>}</span>
          <div><strong>{toast.title}</strong>{toast.body && <small>{toast.body}</small>}</div>
          <IconButton label="Dismiss notification" onClick={() => setToasts(current => current.filter(item => item.id !== toast.id))}><X size={16}/></IconButton>
          <i className="toast__timer" aria-hidden="true"/>
        </motion.div>)}
      </AnimatePresence>
    </div>
  </ToastContext.Provider>;
}

/** Safe outside a provider so isolated component tests do not need extra setup. */
export function useToast(): ToastApi {
  const context = useContext(ToastContext);
  return context ?? { push: () => {} };
}

/* ------------------------------------------------------------ error boundary */

/**
 * Catches a render error in one page so the shell, navigation, and every other
 * page keep working. `resetKey` (the route) clears it when the person moves on.
 */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) { return { error }; }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("Page failed to render", error, info.componentStack);
  }

  componentDidUpdate(previous: { resetKey?: string }) {
    if (this.state.error && previous.resetKey !== this.props.resetKey) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) return this.props.children;
    return <main className="page page--error" role="alert">
      <div className="error-panel">
        <span className="error-panel__icon"><TriangleAlert size={22}/></span>
        <h1>This page could not be displayed</h1>
        <p>Something in this view failed to render. The rest of {PRODUCT_NAME} still works, and nothing you saved was lost.</p>
        <div className="error-panel__actions">
          <Button variant="primary" onClick={() => this.setState({ error: null })}><RotateCcw size={15}/> Try again</Button>
          <Button onClick={() => window.location.assign("/dashboard")}>Go to the dashboard</Button>
        </div>
      </div>
    </main>;
  }
}
