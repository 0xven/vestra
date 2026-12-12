"""Readiness history: one dated record per framework per UTC day.

Current readiness is derived from control state on every read and never
stored (KLR-024). This module keeps what that derivation said on a given day,
so the Dashboard's trend is measured history rather than a sample series.

`record()` does not compute readiness itself. It calls
`controls.framework_summary()` with the same monitoring view
(`evidence.monitoring_view`) and the same registered check modules that
`GET /api/v1/frameworks` uses, so a recorded percent is exactly the percent
the Dashboard and Frameworks pages showed at that moment.

A snapshot is written at the end of every check run (`src/runner.py`) and by
`python3 -m src.appstore.cli snapshot-readiness --org <id>`, meant for a daily
cron so the chart has a point on days nothing ran. `history()` only reads.
"""

from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from src.appstore import controls as control_api
from src.appstore import evidence
from src.appstore.store import Actor, AppStore, utc_now

TRIGGERS = ("check_run", "demo_check_run", "scheduled")
MAX_DAYS = 366


def framework_key(framework_id: str) -> str:
    """The catalog id a framework row stands for.

    `frameworks.id` is namespaced per org (`pci-dss-4::<org-id>`, see
    `seed_compliance._sync_one_catalog`) only because the table's key is
    global. Snapshots carry `org_id`, so they key on the catalog id, the one
    `/api/dashboard?framework=` takes. Either form is accepted here.
    """
    return str(framework_id).split("::", 1)[0]


def _today() -> date:
    return datetime.now(timezone.utc).date()


def record(
    store: AppStore,
    org_id: str,
    trigger: str,
    registered: Optional[List[str]] = None,
    today: Optional[date] = None,
) -> List[Dict[str, Any]]:
    """Upserts today's readiness row for every framework the org has.

    `registered` defaults to the runner's registered check modules, the same
    list the API passes. `today` exists for tests and defaults to the current
    UTC day. Returns the rows written, in framework order.
    """
    if trigger not in TRIGGERS:
        raise ValueError("Invalid readiness snapshot trigger")
    if registered is None:
        # Imported here because the runner imports this module.
        from src.runner import registered_modules
        registered = registered_modules()

    actor = Actor.system()
    frameworks = control_api.framework_summary(
        store, actor, org_id, evidence.monitoring_view(store, org_id), list(registered),
    )
    if not frameworks:
        return []

    taken_on = today or _today()
    recorded_at = utc_now()
    rows = [
        {
            "framework_id": framework_key(framework["id"]),
            "date": taken_on.isoformat(),
            "passing": int(framework["control_ready"]),
            "total": int(framework["control_applicable"]),
            "percent": int(framework["readiness_percent"]),
            "trigger": trigger,
            "recorded_at": recorded_at,
        }
        for framework in frameworks
    ]
    with store.write(
        actor, "readiness.snapshot", "readiness_snapshot", taken_on.isoformat(), org_id=org_id,
        summary="Recorded readiness for %d framework%s" % (len(rows), "" if len(rows) == 1 else "s"),
        detail={"trigger": trigger, "percent": {row["framework_id"]: row["percent"] for row in rows}},
    ) as connection:
        for row in rows:
            connection.execute(
                "INSERT INTO readiness_snapshots "
                "(org_id, framework_id, taken_on, passing, total, percent, recorded_at, trigger) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (org_id, framework_id, taken_on) DO UPDATE SET "
                "passing = EXCLUDED.passing, total = EXCLUDED.total, percent = EXCLUDED.percent, "
                "recorded_at = EXCLUDED.recorded_at, trigger = EXCLUDED.trigger",
                (
                    org_id, row["framework_id"], taken_on, row["passing"], row["total"],
                    row["percent"], row["recorded_at"], row["trigger"],
                ),
            )
    return rows


def history(store: AppStore, org_id: str, framework_id: str, days: int = 30) -> List[Dict[str, Any]]:
    """The last `days` UTC days of one framework's readiness, oldest first.

    The window includes today, so `days=30` is today and the 29 days before
    it. Days with no snapshot are absent, never filled in.
    """
    window = max(1, min(int(days), MAX_DAYS))
    since = _today() - timedelta(days=window - 1)
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT taken_on, passing, total, percent, trigger, recorded_at FROM readiness_snapshots "
            "WHERE org_id = %s AND framework_id = %s AND taken_on >= %s ORDER BY taken_on",
            (org_id, framework_key(framework_id), since),
        ).fetchall()
    return [
        {
            "date": row["taken_on"].isoformat(),
            "passing": row["passing"],
            "total": row["total"],
            "percent": row["percent"],
            "trigger": row["trigger"],
            "recorded_at": row["recorded_at"],
        }
        for row in rows
    ]
