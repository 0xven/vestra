"""Org-scoped durable background job queue backed by Postgres FOR UPDATE SKIP LOCKED."""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from psycopg.types.json import Jsonb

from src.appstore.errors import ConflictError, NotFoundError, ValidationError
from src.appstore.store import Actor, AppStore, utc_now

VALID_STATUSES = ("queued", "running", "succeeded", "failed", "cancelled")
DEFAULT_LOCK_TTL_SECONDS = 300
DEFAULT_MAX_ATTEMPTS = 3
MAX_LIMIT = 200
MAX_ERROR_LENGTH = 2000


def _new_job_id() -> str:
    return "job_%s" % uuid.uuid4().hex[:16]


def _iso_utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _format_job(row: Dict[str, Any]) -> Dict[str, Any]:
    record = dict(row)
    record["org_id"] = str(record["org_id"])
    if record.get("payload") is None:
        record["payload"] = {}
    return record


def enqueue_job(
    store: AppStore,
    actor: Actor,
    org_id: str,
    kind: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    run_at: Optional[str] = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
) -> Dict[str, Any]:
    """Create a new queued background job inside an audited transaction."""
    if not isinstance(kind, str) or not 1 <= len(kind.strip()) <= 120:
        raise ValidationError("Job kind must be a non-empty string up to 120 characters", detail={"field": "kind"})
    if payload is not None and not isinstance(payload, dict):
        raise ValidationError("Job payload must be a JSON object", detail={"field": "payload"})
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or not 1 <= max_attempts <= 20:
        raise ValidationError("max_attempts must be an integer between 1 and 20", detail={"field": "max_attempts"})

    clean_kind = kind.strip()
    clean_payload = dict(payload or {})
    job_id = _new_job_id()
    now = utc_now()
    scheduled_at = run_at or now

    with store.write(
        actor,
        "job.enqueue",
        "background_job",
        job_id,
        org_id=org_id,
        summary="Queued background job (%s)" % clean_kind,
        detail={"kind": clean_kind},
    ) as connection:
        row = connection.execute(
            "INSERT INTO background_jobs ("
            "  id, org_id, kind, payload, status, created_by_user_id, created_at, run_at, attempts, max_attempts"
            ") VALUES (%s, %s, %s, %s, 'queued', %s, %s, %s, 0, %s) RETURNING *",
            (job_id, org_id, clean_kind, Jsonb(clean_payload), actor.user_id, now, scheduled_at, max_attempts),
        ).fetchone()
    return _format_job(row)


def get_job(store: AppStore, org_id: str, job_id: str) -> Dict[str, Any]:
    """Fetch a single job scoped to org_id."""
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT * FROM background_jobs WHERE org_id = %s AND id = %s",
            (org_id, job_id),
        ).fetchone()
    if row is None:
        raise NotFoundError("Unknown background job '%s'" % str(job_id)[:80])
    return _format_job(row)


def list_jobs(
    store: AppStore,
    org_id: str,
    limit: int = 30,
    *,
    kind: Optional[str] = None,
    status: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List recent background jobs for an org, newest first."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValidationError("'limit' must be a positive integer", detail={"field": "limit"})
    clamped = min(limit, MAX_LIMIT)

    clauses = ["org_id = %s"]
    params: List[Any] = [org_id]
    if kind is not None:
        clauses.append("kind = %s")
        params.append(kind)
    if status is not None:
        if status not in VALID_STATUSES:
            raise ValidationError(
                "Invalid job status '%s'" % status,
                detail={"field": "status", "allowed": list(VALID_STATUSES)},
            )
        clauses.append("status = %s")
        params.append(status)
    params.append(clamped)

    query = (
        "SELECT * FROM background_jobs WHERE "
        + " AND ".join(clauses)
        + " ORDER BY created_at DESC, id DESC LIMIT %s"
    )
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, params).fetchall()
    return [_format_job(row) for row in rows]


def claim_next_job(
    store: AppStore,
    org_id: str,
    worker_id: str,
    *,
    lock_ttl_seconds: int = DEFAULT_LOCK_TTL_SECONDS,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Atomically claim the next ready queued job using FOR UPDATE SKIP LOCKED."""
    if not isinstance(worker_id, str) or not worker_id.strip():
        raise ValidationError("worker_id must be a non-empty string", detail={"field": "worker_id"})
    moment = now or datetime.now(timezone.utc)
    now_iso = _iso_utc(moment)
    locked_until = _iso_utc(moment + timedelta(seconds=max(1, int(lock_ttl_seconds))))
    clean_worker = worker_id.strip()[:120]

    with store.read(org_id=org_id) as connection:
        candidate = connection.execute(
            "SELECT id FROM background_jobs "
            "WHERE org_id = %s AND status = 'queued' AND run_at <= %s "
            "ORDER BY run_at ASC, created_at ASC, id ASC "
            "FOR UPDATE SKIP LOCKED LIMIT 1",
            (org_id, now_iso),
        ).fetchone()
        if candidate is None:
            connection.rollback()
            return None
        row = connection.execute(
            "UPDATE background_jobs "
            "SET status = 'running', started_at = COALESCE(started_at, %s), "
            "    attempts = attempts + 1, locked_by = %s, locked_until = %s "
            "WHERE org_id = %s AND id = %s "
            "RETURNING *",
            (now_iso, clean_worker, locked_until, org_id, candidate["id"]),
        ).fetchone()
        connection.commit()
    return _format_job(row) if row is not None else None


def claim_job_by_id(
    store: AppStore,
    org_id: str,
    job_id: str,
    worker_id: str,
    *,
    lock_ttl_seconds: int = DEFAULT_LOCK_TTL_SECONDS,
    now: Optional[datetime] = None,
) -> Optional[Dict[str, Any]]:
    """Atomically claim one specific queued job using FOR UPDATE SKIP LOCKED."""
    moment = now or datetime.now(timezone.utc)
    now_iso = _iso_utc(moment)
    locked_until = _iso_utc(moment + timedelta(seconds=max(1, int(lock_ttl_seconds))))
    clean_worker = str(worker_id or "inline").strip()[:120]

    with store.read(org_id=org_id) as connection:
        candidate = connection.execute(
            "SELECT id FROM background_jobs "
            "WHERE org_id = %s AND id = %s AND status = 'queued' "
            "FOR UPDATE SKIP LOCKED",
            (org_id, job_id),
        ).fetchone()
        if candidate is None:
            connection.rollback()
            return None
        row = connection.execute(
            "UPDATE background_jobs "
            "SET status = 'running', started_at = COALESCE(started_at, %s), "
            "    attempts = attempts + 1, locked_by = %s, locked_until = %s "
            "WHERE org_id = %s AND id = %s "
            "RETURNING *",
            (now_iso, clean_worker, locked_until, org_id, job_id),
        ).fetchone()
        connection.commit()
    return _format_job(row) if row is not None else None


def complete_job(
    store: AppStore,
    org_id: str,
    job_id: str,
    result: Optional[Dict[str, Any]] = None,
    *,
    actor: Optional[Actor] = None,
) -> Dict[str, Any]:
    """Mark a job succeeded with its JSON result and release its worker lock."""
    finished_at = utc_now()
    with store.write(
        actor or Actor.system(),
        "job.complete",
        "background_job",
        job_id,
        org_id=org_id,
        summary="Completed background job",
        detail={"status": "succeeded"},
    ) as connection:
        row = connection.execute(
            "UPDATE background_jobs "
            "SET status = 'succeeded', result = %s, error = NULL, finished_at = %s, "
            "    locked_by = NULL, locked_until = NULL "
            "WHERE org_id = %s AND id = %s "
            "RETURNING *",
            (Jsonb(result or {}), finished_at, org_id, job_id),
        ).fetchone()
        if row is None:
            raise NotFoundError("Unknown background job '%s'" % str(job_id)[:80])
    return _format_job(row)


def fail_job(
    store: AppStore,
    org_id: str,
    job_id: str,
    error: str,
    *,
    retry: bool = False,
    retry_delay_seconds: int = 30,
    actor: Optional[Actor] = None,
) -> Dict[str, Any]:
    """Mark a job failed, or requeue it when retry=True and attempts remain."""
    message = str(error or "Background job failed")[:MAX_ERROR_LENGTH]
    now_dt = datetime.now(timezone.utc)
    now_iso = _iso_utc(now_dt)

    with store.write(
        actor or Actor.system(),
        "job.fail",
        "background_job",
        job_id,
        org_id=org_id,
        summary="Background job failed",
        detail={"retry_requested": bool(retry)},
    ) as connection:
        existing = connection.execute(
            "SELECT id, attempts, max_attempts FROM background_jobs WHERE org_id = %s AND id = %s",
            (org_id, job_id),
        ).fetchone()
        if existing is None:
            raise NotFoundError("Unknown background job '%s'" % str(job_id)[:80])
        if retry and int(existing["attempts"]) < int(existing["max_attempts"]):
            next_run = _iso_utc(now_dt + timedelta(seconds=max(1, int(retry_delay_seconds))))
            row = connection.execute(
                "UPDATE background_jobs "
                "SET status = 'queued', error = %s, run_at = %s, locked_by = NULL, locked_until = NULL "
                "WHERE org_id = %s AND id = %s "
                "RETURNING *",
                (message, next_run, org_id, job_id),
            ).fetchone()
        else:
            row = connection.execute(
                "UPDATE background_jobs "
                "SET status = 'failed', error = %s, finished_at = %s, locked_by = NULL, locked_until = NULL "
                "WHERE org_id = %s AND id = %s "
                "RETURNING *",
                (message, now_iso, org_id, job_id),
            ).fetchone()
    return _format_job(row)


def cancel_job(store: AppStore, actor: Actor, org_id: str, job_id: str) -> Dict[str, Any]:
    """Cancel a queued job before execution."""
    now_iso = utc_now()
    with store.write(
        actor,
        "job.cancel",
        "background_job",
        job_id,
        org_id=org_id,
        summary="Cancelled background job",
        detail={"status": "cancelled"},
    ) as connection:
        existing = connection.execute(
            "SELECT id, status FROM background_jobs WHERE org_id = %s AND id = %s",
            (org_id, job_id),
        ).fetchone()
        if existing is None:
            raise NotFoundError("Unknown background job '%s'" % str(job_id)[:80])
        if existing["status"] != "queued":
            raise ConflictError("Only queued jobs can be cancelled")
        row = connection.execute(
            "UPDATE background_jobs "
            "SET status = 'cancelled', finished_at = %s, locked_by = NULL, locked_until = NULL "
            "WHERE org_id = %s AND id = %s "
            "RETURNING *",
            (now_iso, org_id, job_id),
        ).fetchone()
    return _format_job(row)


def list_org_ids(store: AppStore) -> List[str]:
    """Return all organization IDs in deterministic order for multi-org workers."""
    with store.read(org_id=None) as connection:
        rows = connection.execute("SELECT id FROM org ORDER BY id").fetchall()
    return [str(row["id"]) for row in rows]


def reclaim_stale_jobs(
    store: AppStore,
    *,
    org_id: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Reclaim running jobs whose worker lock expired.

    Jobs with remaining attempts (`attempts < max_attempts`) are reset to
    `queued` so another worker can pick them up immediately. Jobs that have
    already exhausted `max_attempts` are marked `failed`. When `org_id` is
    omitted, iterates every organization ID and executes under that tenant's
    RLS context (`store.read(org_id=oid)`).
    """
    moment = now or datetime.now(timezone.utc)
    now_iso = _iso_utc(moment)
    target_orgs = [str(org_id)] if org_id is not None else list_org_ids(store)

    requeued_ids: List[str] = []
    failed_ids: List[str] = []
    for target_org in target_orgs:
        with store.read(org_id=target_org) as connection:
            requeued_rows = connection.execute(
                "UPDATE background_jobs "
                "SET status = 'queued', run_at = %s, locked_by = NULL, locked_until = NULL, "
                "    error = COALESCE(NULLIF(error, ''), 'Worker lock expired; requeued automatically') "
                "WHERE org_id = %s AND status = 'running' AND locked_until IS NOT NULL "
                "  AND locked_until <= %s AND attempts < max_attempts "
                "RETURNING id, org_id",
                (now_iso, target_org, now_iso),
            ).fetchall()
            failed_rows = connection.execute(
                "UPDATE background_jobs "
                "SET status = 'failed', finished_at = %s, locked_by = NULL, locked_until = NULL, "
                "    error = COALESCE(NULLIF(error, ''), 'Worker lock expired after maximum attempts') "
                "WHERE org_id = %s AND status = 'running' AND locked_until IS NOT NULL "
                "  AND locked_until <= %s AND attempts >= max_attempts "
                "RETURNING id, org_id",
                (now_iso, target_org, now_iso),
            ).fetchall()
            connection.commit()
        requeued_ids.extend(str(row["id"]) for row in requeued_rows)
        failed_ids.extend(str(row["id"]) for row in failed_rows)

    return {
        "requeued": len(requeued_ids),
        "failed": len(failed_ids),
        "total": len(requeued_ids) + len(failed_ids),
        "requeued_job_ids": requeued_ids,
        "failed_job_ids": failed_ids,
    }


def list_orgs_with_queued_jobs(
    store: AppStore,
    *,
    now: Optional[datetime] = None,
) -> List[str]:
    """Return distinct org IDs that currently have at least one ready queued job.

    Iterates `SELECT id FROM org ORDER BY id` and probes `background_jobs`
    inside each tenant's RLS context (`store.read(org_id=oid)`).
    """
    moment = now or datetime.now(timezone.utc)
    now_iso = _iso_utc(moment)
    ready_orgs: List[str] = []
    for target_org in list_org_ids(store):
        with store.read(org_id=target_org) as connection:
            row = connection.execute(
                "SELECT 1 FROM background_jobs "
                "WHERE org_id = %s AND status = 'queued' AND run_at <= %s "
                "LIMIT 1",
                (target_org, now_iso),
            ).fetchone()
        if row is not None:
            ready_orgs.append(target_org)
    return ready_orgs
