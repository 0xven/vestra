import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent, RefObject } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router";
import {
  BadgeCheck, BriefcaseBusiness, Bug, CalendarDays, CalendarX2, ChevronLeft, ChevronRight, CircleAlert,
  ClipboardCheck, Clock, Download, FileCheck2, Files, LifeBuoy, ListChecks, LockKeyhole, Siren, Target, TriangleAlert, UserCheck,
} from "lucide-react";
import clsx from "clsx";
import {
  AppApiError, CALENDAR_KIND_LABELS, CALENDAR_STATUS_LABELS, calendarIcsUrl, calendarQueryKeys, fetchCalendar,
} from "../lib/appApi";
import type { CalendarEvent, CalendarKind, CalendarStatus } from "../lib/appApi";
import { PRODUCT_NAME } from "../lib/brand";
import {
  Badge, Button, Card, Drawer, EmptyState, FilterButton, IconButton, KpiTile, Page, PageHeader, SegmentedControl,
  Skeleton, SkeletonText,
} from "../components/ui";

/* ---------------------------------------------------------------- dates
   Days are handled as "YYYY-MM-DD" strings and computed in UTC, the same
   calendar days the server writes, so no time zone or daylight saving change
   can move an event onto a neighbouring day. The week starts on Monday. */

interface Month { year: number; month: number } // month is 0 to 11

const MONTH_PARAM = /^(\d{4})-(0[1-9]|1[0-2])$/;
const pad = (value: number) => String(value).padStart(2, "0");
const isoDay = (year: number, month: number, day: number) => {
  const moment = new Date(Date.UTC(year, month, day));
  return `${moment.getUTCFullYear()}-${pad(moment.getUTCMonth() + 1)}-${pad(moment.getUTCDate())}`;
};
const parts = (day: string) => day.split("-").map(Number) as [number, number, number];
const addDays = (day: string, count: number) => { const [y, m, d] = parts(day); return isoDay(y, m - 1, d + count); };
const monthOf = (day: string): Month => { const [y, m] = parts(day); return { year: y, month: m - 1 }; };
const monthKey = ({ year, month }: Month) => `${year}-${pad(month + 1)}`;
const shiftMonth = ({ year, month }: Month, count: number): Month => {
  const moment = new Date(Date.UTC(year, month + count, 1));
  return { year: moment.getUTCFullYear(), month: moment.getUTCMonth() };
};
const daysIn = ({ year, month }: Month) => new Date(Date.UTC(year, month + 1, 0)).getUTCDate();
/** Monday is 0, Sunday is 6. */
const weekday = (day: string) => { const [y, m, d] = parts(day); return (new Date(Date.UTC(y, m - 1, d)).getUTCDay() + 6) % 7; };
const asDate = (day: string) => { const [y, m, d] = parts(day); return new Date(Date.UTC(y, m - 1, d)); };

function localToday() {
  const now = new Date();
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
}

const MONTH_FORMAT = new Intl.DateTimeFormat(undefined, { month: "long", year: "numeric", timeZone: "UTC" });
const DAY_FORMAT = new Intl.DateTimeFormat(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const WEEKDAY_SHORT = new Intl.DateTimeFormat(undefined, { weekday: "short", timeZone: "UTC" });
const WEEKDAY_LONG = new Intl.DateTimeFormat(undefined, { weekday: "long", timeZone: "UTC" });
// 1 January 2024 was a Monday.
const WEEKDAYS = Array.from({ length: 7 }, (_, index) => {
  const day = new Date(Date.UTC(2024, 0, 1 + index));
  return { short: WEEKDAY_SHORT.format(day), long: WEEKDAY_LONG.format(day) };
});
const monthLabel = (month: Month) => MONTH_FORMAT.format(new Date(Date.UTC(month.year, month.month, 1)));
const dayLabel = (day: string) => DAY_FORMAT.format(asDate(day));

/* --------------------------------------------------------- presentation */

const KIND_ICON: Record<CalendarKind, typeof Clock> = {
  policy_review: FileCheck2, document_expiry: Files, vendor_review: BriefcaseBusiness, task: ListChecks,
  audit: ClipboardCheck, information_request: ClipboardCheck, access_expiry: LockKeyhole, vulnerability: Bug,
  milestone: Target, incident: Siren, continuity_exercise: LifeBuoy, access_review: UserCheck, soc2_program: BadgeCheck,
};
const STATUS_TONE: Record<CalendarStatus, "red" | "amber" | "neutral" | "blue"> = {
  overdue: "red", due_soon: "amber", upcoming: "blue", past: "neutral",
};
const LEGEND: ReadonlyArray<[CalendarStatus, string]> = [
  ["overdue", "The date has passed and the work is still open"],
  ["due_soon", "Inside the register's own warning window"],
  ["upcoming", "Further out"],
  ["past", "Passed, with nothing owed"],
];
const MAX_IN_CELL = 3;

type View = "month" | "agenda";

function plural(count: number, word: string) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function dayAccessibleName(day: string, events: CalendarEvent[], isToday: boolean) {
  const overdue = events.filter(event => event.status === "overdue").length;
  const what = events.length === 0 ? "nothing due" : plural(events.length, "date");
  return `${dayLabel(day)}${isToday ? ", today" : ""}: ${what}${overdue ? `, ${overdue} overdue` : ""}`;
}

export function CalendarPage() {
  const [params, setParams] = useSearchParams();
  const today = localToday();
  const month = useMemo<Month>(() => {
    const match = MONTH_PARAM.exec(params.get("month") ?? "");
    return match ? { year: Number(match[1]), month: Number(match[2]) - 1 } : monthOf(today);
  }, [params, today]);
  const first = isoDay(month.year, month.month, 1);
  const last = isoDay(month.year, month.month, daysIn(month));
  const inMonth = (day: string) => day >= first && day <= last;

  const [view, setView] = useState<View>(() =>
    typeof window !== "undefined" && window.matchMedia?.("(max-width: 767px)").matches ? "agenda" : "month");
  const [hidden, setHidden] = useState<ReadonlySet<CalendarKind>>(() => new Set());
  const [focusDay, setFocusDay] = useState<string | null>(null);
  const [openDay, setOpenDay] = useState<string | null>(null);
  // The day a keyboard move is heading for, until that day is on screen.
  const pendingFocus = useRef<string | null>(null);
  const gridRef = useRef<HTMLTableElement>(null);
  const headingId = useId();

  const calendar = useQuery({ queryKey: calendarQueryKeys.range(first, last), queryFn: () => fetchCalendar(first, last) });
  const kinds = calendar.data?.kinds ?? [];
  const allEvents = useMemo(() => calendar.data?.events ?? [], [calendar.data]);
  const visible = useMemo(() => allEvents.filter(event => !hidden.has(event.kind)), [allEvents, hidden]);
  const byDay = useMemo(() => {
    const grouped = new Map<string, CalendarEvent[]>();
    for (const event of visible) grouped.set(event.date, [...(grouped.get(event.date) ?? []), event]);
    return grouped;
  }, [visible]);
  const kindCounts = useMemo(() => {
    const counts = new Map<CalendarKind, number>();
    for (const event of allEvents) counts.set(event.kind, (counts.get(event.kind) ?? 0) + 1);
    return counts;
  }, [allEvents]);
  const overdue = visible.filter(event => event.status === "overdue").length;
  const dueSoon = visible.filter(event => event.status === "due_soon").length;

  // The one tabbable day: the day last moved to, else today, else the 1st.
  const activeDay = focusDay && inMonth(focusDay) ? focusDay : inMonth(today) ? today : first;

  // After a keyboard move, focus follows once the target day is on screen.
  // A move into another month changes the URL, which the router applies in a
  // transition, so the old month can render once more before the new one does.
  useEffect(() => {
    if (!pendingFocus.current) return;
    const target = gridRef.current?.querySelector<HTMLElement>(`[data-day="${pendingFocus.current}"]`);
    if (!target) return;
    pendingFocus.current = null;
    target.focus();
  });

  const goToMonth = (next: Month) => {
    setParams(previous => {
      const updated = new URLSearchParams(previous);
      updated.set("month", monthKey(next));
      return updated;
    });
  };
  const showMonth = (count: number) => { setFocusDay(null); goToMonth(shiftMonth(month, count)); };
  const showToday = () => { setFocusDay(today); goToMonth(monthOf(today)); };

  const moveTo = (day: string) => {
    const target = monthOf(day);
    if (monthKey(target) !== monthKey(month)) goToMonth(target);
    setFocusDay(day);
    pendingFocus.current = day;
  };

  const onDayKey = (event: ReactKeyboardEvent<HTMLElement>, day: string) => {
    const [y, m, d] = parts(day);
    const moves: Record<string, () => string> = {
      ArrowLeft: () => addDays(day, -1),
      ArrowRight: () => addDays(day, 1),
      ArrowUp: () => addDays(day, -7),
      ArrowDown: () => addDays(day, 7),
      Home: () => addDays(day, -weekday(day)),
      End: () => addDays(day, 6 - weekday(day)),
      PageUp: () => { const target = shiftMonth({ year: y, month: m - 1 }, -1); return isoDay(target.year, target.month, Math.min(d, daysIn(target))); },
      PageDown: () => { const target = shiftMonth({ year: y, month: m - 1 }, 1); return isoDay(target.year, target.month, Math.min(d, daysIn(target))); },
    };
    const move = moves[event.key];
    if (move) {
      event.preventDefault();
      moveTo(move());
    } else if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      setFocusDay(day);
      setOpenDay(day);
    }
  };

  const toggleKind = (kind: CalendarKind) => setHidden(current => {
    const next = new Set(current);
    if (next.has(kind)) next.delete(kind); else next.add(kind);
    return next;
  });

  const label = monthLabel(month);
  const loadingFigure = <Skeleton width={40} height={26}/>;
  const error = calendar.error instanceof AppApiError ? calendar.error.message : "The calendar could not be loaded.";
  const openEvents = openDay ? byDay.get(openDay) ?? [] : [];

  return <Page className="calendar-page">
    <PageHeader
      title="Calendar"
      description="Every dated obligation you can read, across the whole program: reviews, expiries, due dates, and audit periods. Each date comes from its record, and nothing here is scheduled by hand."
      actions={<a className="button button--default button--md" href={calendarIcsUrl(first, last)} download
        aria-describedby={`${headingId}-ics`}>
        <Download size={16} aria-hidden="true"/> Download .ics
      </a>}
    />

    <div className="kpi-grid cal-kpis">
      <KpiTile label={`Dates in ${label}`} value={calendar.isPending ? loadingFigure : visible.length} icon={<CalendarDays size={15}/>}
        hint={hidden.size ? `${plural(hidden.size, "kind")} hidden` : "Every kind you can read"}/>
      <KpiTile label="Overdue" value={calendar.isPending ? loadingFigure : overdue} icon={<TriangleAlert size={15}/>}
        hint={overdue ? "Past the date and still open" : "Nothing late this month"} tone={overdue ? "red" : "green"}/>
      <KpiTile label="Due soon" value={calendar.isPending ? loadingFigure : dueSoon} icon={<Clock size={15}/>}
        hint="Inside each register's warning window" tone={dueSoon ? "amber" : "neutral"}/>
    </div>

    <Card className="cal-card">
      <div className="cal-toolbar">
        <div className="cal-nav">
          <IconButton label="Previous month" onClick={() => showMonth(-1)}><ChevronLeft size={18}/></IconButton>
          <h2 id={headingId} aria-live="polite">{label}</h2>
          <IconButton label="Next month" onClick={() => showMonth(1)}><ChevronRight size={18}/></IconButton>
          <Button size="sm" onClick={showToday} disabled={monthKey(month) === monthKey(monthOf(today))}>Today</Button>
        </div>
        <SegmentedControl<View> label="Calendar view" value={view} onChange={setView}
          options={[{ id: "month", label: "Month" }, { id: "agenda", label: "Agenda" }]}/>
      </div>

      {kinds.length > 0 && <div className="cal-filters" role="group" aria-label="Show dates of these kinds">
        {kinds.map(kind => <FilterButton key={kind} toggle active={!hidden.has(kind)} onClick={() => toggleKind(kind)}>
          {CALENDAR_KIND_LABELS[kind]}<b>{kindCounts.get(kind) ?? 0}</b>
        </FilterButton>)}
        {hidden.size > 0 && <Button size="sm" variant="ghost" onClick={() => setHidden(new Set())}>Show every kind</Button>}
      </div>}

      {calendar.isError
        ? <div className="cal-state" role="alert">
          <EmptyState icon={<CircleAlert size={24}/>} title="The calendar could not be loaded" copy={error}
            action={<Button size="sm" onClick={() => void calendar.refetch()} loading={calendar.isFetching}>Try again</Button>}/>
        </div>
        : <>
          {!calendar.isPending && visible.length === 0 && <div className="cal-state cal-state--empty">
            <EmptyState icon={<CalendarX2 size={24}/>} title={`Nothing falls due in ${label}`}
              copy={hidden.size
                ? "Some kinds are hidden. Show every kind to check again."
                : kinds.length === 0
                  ? "Your role cannot read any register with dates in it."
                  : "No record you can read has a date in this month."}
              action={hidden.size ? <Button size="sm" onClick={() => setHidden(new Set())}>Show every kind</Button> : undefined}/>
          </div>}
          {/* The days are known before the dates arrive, so the grid stays put
              while a month loads and keyboard focus has somewhere to land. */}
          {view === "month"
            ? <MonthGrid month={month} today={today} activeDay={activeDay} byDay={byDay} headingId={headingId}
              loading={calendar.isPending} gridRef={gridRef} onKey={onDayKey}
              onOpen={day => { setFocusDay(day); setOpenDay(day); }}/>
            : calendar.isPending
              ? <div className="cal-state" aria-busy="true" aria-label="Loading dates"><SkeletonText lines={6}/></div>
              : visible.length > 0 && <Agenda events={visible} today={today}/>}
        </>}

      <footer className="cal-legend">
        <ul aria-label="What the colors mean">
          {LEGEND.map(([status, meaning]) => <li key={status}>
            <i className={`cal-swatch cal-swatch--${status}`} aria-hidden="true"/>
            <strong>{CALENDAR_STATUS_LABELS[status]}</strong><span>{meaning}</span>
          </li>)}
        </ul>
        <p id={`${headingId}-ics`}>
          Download .ics saves {label} as a file for your calendar app. It is a copy made now, not a subscription:
          the file needs your {PRODUCT_NAME} sign-in, so a calendar app cannot fetch updates to it.
        </p>
      </footer>
    </Card>

    <Drawer open={openDay !== null} onClose={() => setOpenDay(null)} title={openDay ? dayLabel(openDay) : "Day"} width={440}
      className="cal-drawer">
      {openEvents.length === 0
        ? <EmptyState icon={<CalendarDays size={24}/>} title="Nothing falls due on this day"
          copy={hidden.size ? "Some kinds are hidden by the filters above." : "No record you can read is dated this day."}/>
        : <EventList events={openEvents}/>}
    </Drawer>
  </Page>;
}

function MonthGrid({ month, today, activeDay, byDay, headingId, loading, gridRef, onKey, onOpen }: {
  month: Month; today: string; activeDay: string; byDay: Map<string, CalendarEvent[]>; headingId: string;
  loading: boolean; gridRef: RefObject<HTMLTableElement | null>;
  onKey: (event: ReactKeyboardEvent<HTMLElement>, day: string) => void; onOpen: (day: string) => void;
}) {
  const first = isoDay(month.year, month.month, 1);
  const lead = weekday(first);
  const total = daysIn(month);
  const weeks = Math.ceil((lead + total) / 7);
  const rows = Array.from({ length: weeks }, (_, week) => Array.from({ length: 7 }, (_, column) => {
    const index = week * 7 + column - lead;
    return index >= 0 && index < total ? addDays(first, index) : null;
  }));

  return <div className="cal-grid-wrap">
    <table ref={gridRef} role="grid" className={clsx("cal-grid", loading && "is-loading")} aria-labelledby={headingId}
      aria-busy={loading || undefined}>
      <thead>
        <tr>{WEEKDAYS.map(day => <th key={day.long} scope="col" abbr={day.long}>{day.short}</th>)}</tr>
      </thead>
      <tbody>
        {rows.map((row, index) => <tr key={index}>
          {row.map((day, column) => {
            if (!day) return <td key={`blank-${column}`} role="gridcell" aria-disabled="true" className="cal-day cal-day--blank"/>;
            const events = byDay.get(day) ?? [];
            const isToday = day === today;
            const late = events.some(event => event.status === "overdue");
            return <td key={day} role="gridcell" data-day={day} tabIndex={day === activeDay ? 0 : -1}
              aria-selected={day === activeDay} aria-current={isToday ? "date" : undefined}
              aria-label={loading ? `${dayLabel(day)}${isToday ? ", today" : ""}: loading dates` : dayAccessibleName(day, events, isToday)}
              className={clsx("cal-day", isToday && "is-today", late && "has-overdue", events.length > 0 && "has-events")}
              onClick={() => onOpen(day)} onKeyDown={event => onKey(event, day)}>
              <span className="cal-day__number" aria-hidden="true">{parts(day)[2]}</span>
              {events.length > 0 && <ul className="cal-day__events" aria-hidden="true">
                {events.slice(0, MAX_IN_CELL).map(event => {
                  const Icon = KIND_ICON[event.kind];
                  return <li key={event.id} className={`cal-chip cal-chip--${event.status}`}>
                    <Icon size={12}/><span>{event.title}</span>
                  </li>;
                })}
                {events.length > MAX_IN_CELL && <li className="cal-chip cal-chip--more">+{events.length - MAX_IN_CELL} more</li>}
              </ul>}
            </td>;
          })}
        </tr>)}
      </tbody>
    </table>
    <p className="cal-hint">Arrow keys move between days, Page Up and Page Down change the month, and Enter lists a day.</p>
  </div>;
}

function Agenda({ events, today }: { events: CalendarEvent[]; today: string }) {
  const days: Array<[string, CalendarEvent[]]> = [];
  for (const event of events) {
    const current = days[days.length - 1];
    if (current && current[0] === event.date) current[1].push(event);
    else days.push([event.date, [event]]);
  }
  return <ol className="cal-agenda" aria-label="Dates in order">
    {days.map(([day, items]) => <li key={day} className={clsx("cal-agenda__day", day === today && "is-today")}>
      <h3>{dayLabel(day)}{day === today && <Badge tone="blue">Today</Badge>}</h3>
      <EventList events={items}/>
    </li>)}
  </ol>;
}

function EventList({ events }: { events: CalendarEvent[] }) {
  return <ul className="cal-events">
    {events.map(event => {
      const Icon = KIND_ICON[event.kind];
      return <li key={event.id} className={`cal-event cal-event--${event.status}`}>
        <Link to={event.href} className="cal-event__link">
          <span className="cal-event__icon" aria-hidden="true"><Icon size={15}/></span>
          <span className="cal-event__copy">
            <strong>{event.title}</strong>
            <small>{CALENDAR_KIND_LABELS[event.kind]}{event.owner_name ? `, ${event.owner_name}` : ""}</small>
          </span>
          <Badge tone={STATUS_TONE[event.status]}>{CALENDAR_STATUS_LABELS[event.status]}</Badge>
        </Link>
      </li>;
    })}
  </ul>;
}
