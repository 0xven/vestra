"""Background job execution engine for inline, threaded, and worker-loop runs."""

import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.appstore.errors import AppError, NotFoundError, PermissionError_
from src.appstore.store import Actor, AppStore
from src.config import is_production
from src.integrations.registry import provider_for_check
from src.jobs import queue as job_queue
from src.runner import run_checks
from src.tests_engine.entities import extract_vendor_entities, sync_monitored_resources

JobHandler = Callable[[AppStore, Actor, str, Dict[str, Any], Dict[str, Any]], Dict[str, Any]]

CADENCE_HOURS: Dict[str, int] = {
    "hourly": 1,
    "every_6h": 6,
    "daily": 24,
}
_VALID_TRIGGERS = ("manual", "scheduled", "webhook", "demo")


def _iso_utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _dispatch_slack_alert(
    store: AppStore,
    org_id: str,
    config: Dict[str, Any],
    *,
    title: str,
    summary: str,
    severity: str = "warning",
    link_path: str = "/monitoring",
) -> Dict[str, Any]:
    from src.integrations import outbound

    return outbound.dispatch_slack_alert(
        store,
        org_id,
        config,
        title=title,
        summary=summary,
        severity=severity,
        link_path=link_path,
    )


def _sync_provider_entities(
    store: AppStore,
    org_id: str,
    results: List[Dict[str, Any]],
) -> int:
    """Upsert discovered real entities into `monitored_resources` (best-effort)."""
    resources_synced = 0
    seen_modules = set()
    for result_dict in results:
        module = str(result_dict.get("check_module") or "")
        if not module or module in seen_modules:
            continue
        seen_modules.add(module)
        provider = provider_for_check(module)
        if not provider:
            continue
        try:
            extracted = extract_vendor_entities(module, result_dict)
            resources_synced += sync_monitored_resources(
                store, org_id, provider, extracted["entities"]
            )
        except Exception as exc:
            print(
                "[jobs] resource sync skipped for %s: %s: %s" % (module, type(exc).__name__, exc),
                file=sys.stderr,
            )
    return resources_synced


def _update_schedules_and_alert(
    config: Dict[str, Any],
    store: AppStore,
    org_id: str,
    results: List[Dict[str, Any]],
    synced_providers: List[str],
    moment: datetime,
) -> Tuple[int, int]:
    """Update matching `integration_schedules` timestamps and send Slack drift alerts on failure."""
    if not synced_providers:
        return 0, 0

    now_iso = _iso_utc(moment)
    matched_schedules: List[Dict[str, Any]] = []
    try:
        with store.read(org_id=org_id) as connection:
            rows = connection.execute(
                "SELECT provider_id, cadence, enabled, alert_on_failure "
                "FROM integration_schedules "
                "WHERE org_id = %s AND provider_id = ANY(%s) "
                "ORDER BY provider_id",
                (org_id, synced_providers),
            ).fetchall()
            for row in rows:
                provider_id = str(row["provider_id"])
                cadence = str(row["cadence"] or "manual")
                enabled = bool(row["enabled"])
                next_run_at: Optional[str] = None
                if enabled and cadence in CADENCE_HOURS:
                    next_run_at = _iso_utc(moment + timedelta(hours=CADENCE_HOURS[cadence]))
                connection.execute(
                    "UPDATE integration_schedules "
                    "SET last_run_at = %s, next_run_at = %s, updated_at = %s "
                    "WHERE org_id = %s AND provider_id = %s",
                    (now_iso, next_run_at, now_iso, org_id, provider_id),
                )
                matched_schedules.append({
                    "provider_id": provider_id,
                    "cadence": cadence,
                    "enabled": enabled,
                    "alert_on_failure": bool(row["alert_on_failure"]),
                })
            if matched_schedules:
                connection.commit()
    except Exception as exc:
        print(
            "[jobs] schedule update skipped for org %s: %s: %s" % (org_id, type(exc).__name__, exc),
            file=sys.stderr,
        )
        return 0, 0

    alerts_dispatched = 0
    for sched in matched_schedules:
        if not sched["alert_on_failure"]:
            continue
        pid = sched["provider_id"]
        failing_modules: List[str] = []
        seen_failing = set()
        has_fail = False
        first_detail = ""
        for item in results:
            module = str(item.get("check_module") or "")
            if not module or provider_for_check(module) != pid:
                continue
            status = str(item.get("status") or "")
            if status not in ("fail", "check_failed"):
                continue
            if status == "fail":
                has_fail = True
            if module not in seen_failing:
                seen_failing.add(module)
                failing_modules.append(module)
            if not first_detail:
                first_detail = str(item.get("summary") or item.get("error") or "").strip()

        if not failing_modules:
            continue

        severity = "high" if has_fail else "warning"
        title = "Compliance drift detected on %s" % pid
        listed = ", ".join(failing_modules[:5])
        if len(failing_modules) > 5:
            listed = "%s (+%d more)" % (listed, len(failing_modules) - 5)
        detail_text = first_detail or "Automated checks reported findings requiring attention."
        summary = "%d check(s) require attention on %s (%s): %s" % (
            len(failing_modules),
            pid,
            listed,
            detail_text,
        )
        try:
            alert_result = _dispatch_slack_alert(
                store,
                org_id,
                config,
                title=title,
                summary=summary,
                severity=severity,
                link_path="/monitoring",
            )
            if isinstance(alert_result, dict) and alert_result.get("delivered"):
                alerts_dispatched += 1
        except Exception as exc:
            print(
                "[jobs] Slack drift alert skipped for %s: %s: %s" % (pid, type(exc).__name__, exc),
                file=sys.stderr,
            )

    return len(matched_schedules), alerts_dispatched


def execute_provider_sync(
    config: Dict[str, Any],
    store: AppStore,
    org_id: str,
    providers: Optional[List[str]] = None,
    trigger: str = "manual",
    demo: bool = False,
    *,
    actor: Optional[Actor] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Run provider checks, sync real resources, advance schedules, and send Slack drift alerts.

    Shared by background `tests.run` jobs, `POST /api/v1/connectors/{provider}/sync`,
    and scheduled sync execution. Demo runs strictly preserve the truth boundary:
    they never write to `monitored_resources`, never advance schedules, and never
    dispatch Slack alerts.
    """
    del actor
    if demo and is_production(config):
        raise PermissionError_("Demo check runs are disabled in production")

    clean_providers: Optional[List[str]] = None
    if providers is not None:
        clean_providers = sorted({str(p).strip() for p in providers if isinstance(p, str) and p.strip()})

    raw_trigger = str(trigger or "manual").strip().lower()
    effective_trigger = "demo" if demo else (raw_trigger if raw_trigger in _VALID_TRIGGERS else "manual")
    moment = now or datetime.now(timezone.utc)

    outcome = run_checks(
        config,
        store,
        org_id,
        trigger=effective_trigger,
        demo=demo,
        providers=clean_providers,
    )
    results = list(outcome.get("results") or [])

    resources_synced = 0
    schedules_updated = 0
    alerts_dispatched = 0
    if not demo:
        resources_synced = _sync_provider_entities(store, org_id, results)
        synced_set = {
            provider_for_check(str(item.get("check_module") or ""))
            for item in results
        }
        if clean_providers:
            synced_set.update(clean_providers)
        synced_providers = sorted(pid for pid in synced_set if pid)
        schedules_updated, alerts_dispatched = _update_schedules_and_alert(
            config, store, org_id, results, synced_providers, moment
        )

    return {
        "run": outcome.get("run"),
        "results": results,
        "has_errors": bool(outcome.get("has_errors")),
        "mode": "demo" if demo else "live",
        "is_demo": bool(demo),
        "trigger": effective_trigger,
        "providers": clean_providers,
        "resources_synced": resources_synced,
        "schedules_updated": schedules_updated,
        "alerts_dispatched": alerts_dispatched,
    }


def _run_tests_job(
    store: AppStore,
    actor: Actor,
    org_id: str,
    payload: Dict[str, Any],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    """Execute registered vendor checks for the org and sync real resources."""
    mode = str(payload.get("mode") or "live").strip().lower()
    demo = mode == "demo"
    if demo and is_production(config):
        raise ValueError("Demo check runs are disabled in production")

    providers: Optional[List[str]] = None
    raw_providers = payload.get("providers")
    if isinstance(raw_providers, list) and raw_providers:
        providers = sorted({str(p) for p in raw_providers if isinstance(p, str) and p.strip()})

    raw_test_ids = payload.get("test_ids")
    if isinstance(raw_test_ids, list) and raw_test_ids:
        inferred = {
            provider_for_check(str(tid))
            for tid in raw_test_ids
            if isinstance(tid, str) and provider_for_check(str(tid))
        }
        if inferred:
            providers = sorted(set(providers or ()) | inferred)

    trigger = str(payload.get("trigger") or "manual").strip().lower()
    outcome = execute_provider_sync(
        config,
        store,
        org_id,
        providers=providers,
        trigger="demo" if demo else trigger,
        demo=demo,
        actor=actor,
    )

    results = outcome.get("results") or []
    status_counts: Dict[str, int] = {}
    for item in results:
        st = str(item.get("status") or "unknown")
        status_counts[st] = status_counts.get(st, 0) + 1

    return {
        "mode": "demo" if demo else "live",
        "is_demo": demo,
        "trigger": outcome.get("trigger"),
        "run_id": (outcome.get("run") or {}).get("id"),
        "run_key": (outcome.get("run") or {}).get("run_key"),
        "checks_recorded": len(results),
        "has_errors": bool(outcome.get("has_errors")),
        "status_counts": status_counts,
        "providers": providers,
        "resources_synced": int(outcome.get("resources_synced", 0)),
        "schedules_updated": int(outcome.get("schedules_updated", 0)),
        "alerts_dispatched": int(outcome.get("alerts_dispatched", 0)),
    }


def run_due_schedules(
    config: Dict[str, Any],
    store: AppStore,
    org_id: Optional[str] = None,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Execute enabled `integration_schedules` whose `next_run_at` is due or unset.

    Isolates failures per schedule so one misconfigured or failing provider never
    blocks other schedules or organizations.
    """
    moment = now or datetime.now(timezone.utc)
    now_iso = _iso_utc(moment)
    target_orgs = [str(org_id)] if org_id is not None else job_queue.list_org_ids(store)

    due_rows: List[Dict[str, Any]] = []
    for target_org in target_orgs:
        with store.read(org_id=target_org) as connection:
            rows = connection.execute(
                "SELECT org_id, provider_id, cadence, alert_on_failure, last_run_at, next_run_at "
                "FROM integration_schedules "
                "WHERE org_id = %s "
                "  AND enabled = TRUE "
                "  AND cadence IN ('hourly', 'every_6h', 'daily') "
                "  AND (next_run_at IS NULL OR next_run_at <= %s) "
                "ORDER BY provider_id",
                (target_org, now_iso),
            ).fetchall()
        due_rows.extend(rows)

    runs: List[Dict[str, Any]] = []
    executed = 0
    check_errors = 0
    errors = 0

    for row in due_rows:
        target_org = str(row["org_id"])
        provider_id = str(row["provider_id"])
        cadence = str(row["cadence"])
        try:
            outcome = execute_provider_sync(
                config,
                store,
                target_org,
                providers=[provider_id],
                trigger="scheduled",
                demo=False,
                now=moment,
            )
            executed += 1
            if outcome.get("has_errors"):
                check_errors += 1
            runs.append({
                "org_id": target_org,
                "provider_id": provider_id,
                "cadence": cadence,
                "status": "completed_with_errors" if outcome.get("has_errors") else "completed",
                "has_errors": bool(outcome.get("has_errors")),
                "checks_recorded": len(outcome.get("results") or []),
                "resources_synced": int(outcome.get("resources_synced", 0)),
                "alerts_dispatched": int(outcome.get("alerts_dispatched", 0)),
            })
        except Exception as exc:
            errors += 1
            print(
                "[jobs] scheduled sync failed for org %s provider %s: %s: %s"
                % (target_org, provider_id, type(exc).__name__, exc),
                file=sys.stderr,
            )
            runs.append({
                "org_id": target_org,
                "provider_id": provider_id,
                "cadence": cadence,
                "status": "error",
                "error": type(exc).__name__,
            })

    return {
        "due": len(due_rows),
        "executed": executed,
        "check_errors": check_errors,
        "errors": errors,
        "runs": runs,
    }


def run_worker_loop(
    config: Dict[str, Any],
    store: AppStore,
    *,
    once: bool = False,
    poll_interval: float = 5.0,
    org_id: Optional[str] = None,
    worker_id: Optional[str] = None,
    stop_event: Optional[threading.Event] = None,
    max_iterations: Optional[int] = None,
    max_jobs_per_tick: int = 100,
) -> Dict[str, Any]:
    """Poll background jobs, reclaim expired worker locks, and execute due schedules.

    Runs a single pass when `once=True` or loops until `stop_event` is set,
    `max_iterations` is reached, or `KeyboardInterrupt` arrives.
    """
    interval = max(0.05, float(poll_interval))
    tag = (worker_id or ("worker-" + uuid.uuid4().hex[:8])).strip()[:120]
    totals: Dict[str, Any] = {
        "worker_id": tag,
        "iterations": 0,
        "reclaimed_requeued": 0,
        "reclaimed_failed": 0,
        "jobs_processed": 0,
        "schedules_executed": 0,
        "errors": 0,
    }

    while True:
        totals["iterations"] += 1

        # 1. Reclaim expired locks from crashed or timed-out workers.
        try:
            reclaimed = job_queue.reclaim_stale_jobs(store, org_id=org_id)
            totals["reclaimed_requeued"] += int(reclaimed.get("requeued", 0))
            totals["reclaimed_failed"] += int(reclaimed.get("failed", 0))
        except Exception as exc:
            totals["errors"] += 1
            print("[jobs] stale job reclamation failed: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)

        # 2. Drain queued jobs via FOR UPDATE SKIP LOCKED.
        try:
            org_ids = [org_id] if org_id is not None else job_queue.list_orgs_with_queued_jobs(store)
        except Exception as exc:
            totals["errors"] += 1
            org_ids = []
            print("[jobs] listing orgs with queued jobs failed: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)

        tick_jobs = 0
        for target_org in org_ids:
            while tick_jobs < max_jobs_per_tick:
                if stop_event is not None and stop_event.is_set():
                    break
                try:
                    processed = process_next_job(store, target_org, config, worker_id=tag)
                except Exception as exc:
                    totals["errors"] += 1
                    print(
                        "[jobs] process_next_job failed for org %s: %s: %s"
                        % (target_org, type(exc).__name__, exc),
                        file=sys.stderr,
                    )
                    break
                if processed is None:
                    break
                totals["jobs_processed"] += 1
                tick_jobs += 1

        # 3. Execute enabled connector sync schedules that are due.
        try:
            sched_summary = run_due_schedules(config, store, org_id=org_id)
            totals["schedules_executed"] += int(sched_summary.get("executed", 0))
            totals["errors"] += int(sched_summary.get("errors", 0))
        except Exception as exc:
            totals["errors"] += 1
            print("[jobs] run_due_schedules failed: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)

        if once:
            break
        if max_iterations is not None and totals["iterations"] >= max_iterations:
            break
        if stop_event is not None and stop_event.is_set():
            break

        try:
            if stop_event is not None:
                if stop_event.wait(timeout=interval):
                    break
            else:
                time.sleep(interval)
        except KeyboardInterrupt:
            break

    return totals


JOB_HANDLERS: Dict[str, JobHandler] = {
    "tests.run": _run_tests_job,
}


def _execute_claimed(
    store: AppStore,
    actor: Actor,
    org_id: str,
    job: Dict[str, Any],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    job_id = str(job["id"])
    kind = str(job["kind"])
    handler = JOB_HANDLERS.get(kind)
    if handler is None:
        return job_queue.fail_job(
            store, org_id, job_id, "No handler registered for job kind '%s'" % kind, actor=actor
        )
    try:
        result = handler(store, actor, org_id, dict(job.get("payload") or {}), config)
        return job_queue.complete_job(store, org_id, job_id, result, actor=actor)
    except AppError as exc:
        return job_queue.fail_job(store, org_id, job_id, exc.message, actor=actor)
    except Exception as exc:
        message = "%s: %s" % (type(exc).__name__, str(exc) or "execution failed")
        return job_queue.fail_job(store, org_id, job_id, message, actor=actor)


def execute_job_inline(
    store: AppStore,
    actor: Actor,
    org_id: str,
    job_id: str,
    config: Dict[str, Any],
    *,
    worker_id: str = "inline",
) -> Dict[str, Any]:
    """Claim a specific queued job and execute it synchronously."""
    claimed = job_queue.claim_job_by_id(store, org_id, job_id, worker_id)
    if claimed is None:
        # Either the job does not exist or another worker already claimed/completed it.
        return job_queue.get_job(store, org_id, job_id)
    return _execute_claimed(store, actor, org_id, claimed, config)


def process_next_job(
    store: AppStore,
    org_id: str,
    config: Dict[str, Any],
    *,
    worker_id: str = "worker",
    actor: Optional[Actor] = None,
) -> Optional[Dict[str, Any]]:
    """Claim and run the next ready job for org_id. Returns None when queue is empty."""
    claimed = job_queue.claim_next_job(store, org_id, worker_id)
    if claimed is None:
        return None
    return _execute_claimed(store, actor or Actor.system(), org_id, claimed, config)


_ACTIVE_THREADS_LOCK = threading.Lock()
_ACTIVE_THREADS: set = set()


def spawn_job_thread(
    store: AppStore,
    actor: Actor,
    org_id: str,
    job_id: str,
    config: Dict[str, Any],
    *,
    worker_id: Optional[str] = None,
) -> threading.Thread:
    """Run an already-enqueued job in a background daemon thread."""
    tag = worker_id or ("thread-" + uuid.uuid4().hex[:8])

    def _target() -> None:
        try:
            execute_job_inline(store, actor, org_id, job_id, config, worker_id=tag)
        except NotFoundError:
            return
        except Exception as exc:
            print("[jobs] background worker %s crashed: %s: %s" % (tag, type(exc).__name__, exc), file=sys.stderr)
        finally:
            with _ACTIVE_THREADS_LOCK:
                _ACTIVE_THREADS.discard(threading.current_thread())

    thread = threading.Thread(target=_target, name="vestra-job-%s" % job_id, daemon=True)
    with _ACTIVE_THREADS_LOCK:
        _ACTIVE_THREADS.add(thread)
    thread.start()
    return thread


def wait_for_active_jobs(timeout: float = 10.0) -> None:
    """Wait for any background job threads spawned in this process to finish."""
    with _ACTIVE_THREADS_LOCK:
        threads = list(_ACTIVE_THREADS)
    for thread in threads:
        thread.join(timeout=timeout)
