"""Org-scoped persistence for check runs and evidence snapshots.

Every check result belongs to exactly one org. This module is a thin,
org-scoped wrapper over the `check_runs`/`evidence_snapshots` tables (added
in migration 0000, org-scoped with RLS in migration 0011, payload column
added in 0016) using the same `AppStore.read`/`write` every other appstore
module uses. There is no separate evidence database or filesystem writer;
evidence lives in the same Postgres database as everything else.
"""

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Sequence

from psycopg.types.json import Jsonb

from src.appstore.store import Actor, AppStore, utc_now
from src.checks.base import CheckResult


def start_run(store: AppStore, actor: Actor, org_id: str, trigger: str, checks_attempted: int) -> Dict[str, Any]:
    if trigger not in {"manual", "scheduled", "webhook", "demo"}:
        raise ValueError("Invalid run trigger")
    run_key = "%s-%s" % (utc_now().replace(":", "-"), uuid.uuid4().hex[:8])
    started_at = utc_now()
    with store.write(
        actor, "evidence.start_run", "check_run", run_key, org_id=org_id,
        summary="Started a %s check run" % trigger,
    ) as connection:
        row = connection.execute(
            "INSERT INTO check_runs (run_key, trigger, started_at, status, checks_attempted, org_id) "
            "VALUES (%s, %s, %s, 'running', %s, %s) RETURNING id",
            (run_key, trigger, started_at, checks_attempted, org_id),
        ).fetchone()
    return {"id": row["id"], "run_key": run_key, "started_at": started_at}


def finish_run(store: AppStore, actor: Actor, org_id: str, run_id: int, checks_completed: int, has_errors: bool = False) -> None:
    status = "completed_with_errors" if has_errors else "completed"
    with store.write(
        actor, "evidence.finish_run", "check_run", str(run_id), org_id=org_id,
        summary="Finished a check run (%s)" % status,
    ) as connection:
        connection.execute(
            "UPDATE check_runs SET finished_at = %s, status = %s, checks_completed = %s "
            "WHERE id = %s AND org_id = %s",
            (utc_now(), status, checks_completed, run_id, org_id),
        )


def digest_for(payload: Dict[str, Any]) -> str:
    """The sha256 that identifies a result's content, independent of storage.

    Canonical (sorted-key) JSON encoding, so the same logical result always
    hashes the same way regardless of dict insertion order.
    """
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def record_result(
    store: AppStore,
    actor: Actor,
    org_id: str,
    run: Dict[str, Any],
    result: CheckResult,
    expected_interval_hours: int,
    stale_after_hours: int,
) -> int:
    payload = result.as_dict()
    digest = digest_for(payload)
    with store.write(
        actor, "evidence.record_result", "evidence_snapshot", result.control_id, org_id=org_id,
        summary="Recorded a %s result for %s" % (result.status, result.control_id),
    ) as connection:
        row = connection.execute(
            "INSERT INTO evidence_snapshots ("
            "  run_id, control_id, check_module, status, checked_at, payload,"
            "  evidence_sha256, error, summary, expected_interval_hours, stale_after_hours, org_id"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (
                run["id"], result.control_id, result.check_module, result.status,
                result.checked_at, Jsonb(payload), digest, result.error, result.summary,
                expected_interval_hours, stale_after_hours, org_id,
            ),
        ).fetchone()
    return int(row["id"])


_BATCH_INSERT_CHUNK = 500


def record_run_results(
    store: AppStore,
    actor: Actor,
    org_id: str,
    run_id: Any,
    results: Sequence[Any],
    expected_interval_hours: int = 24,
    stale_after_hours: int = 48,
) -> List[int]:
    """Inserts multiple check results for a run in one atomic transaction.

    Each element in `results` may be:
    - a `(CheckResult, expected_interval_hours, stale_after_hours)` 3-tuple,
    - a dict with `"result"` (plus optional `"expected_interval_hours"` / `"stale_after_hours"`), or
    - a bare `CheckResult` (using the default interval/staleness arguments).
    """
    if not results:
        return []
    resolved_run_id = int(run_id["id"]) if isinstance(run_id, dict) else int(run_id)

    rows_data: List[tuple] = []
    for item in results:
        if isinstance(item, tuple) and len(item) == 3:
            check_result, interval, stale_after = item
        elif isinstance(item, dict) and "result" in item:
            check_result = item["result"]
            interval = int(item.get("expected_interval_hours", expected_interval_hours))
            stale_after = int(item.get("stale_after_hours", stale_after_hours))
        else:
            check_result = item
            interval = int(expected_interval_hours)
            stale_after = int(stale_after_hours)
        payload = check_result.as_dict()
        digest = digest_for(payload)
        rows_data.append((
            resolved_run_id, check_result.control_id, check_result.check_module, check_result.status,
            check_result.checked_at, Jsonb(payload), digest, check_result.error, check_result.summary,
            int(interval), int(stale_after), org_id,
        ))

    inserted_ids: List[int] = []
    with store.write(
        actor,
        "evidence.record_run_results",
        "check_run",
        str(resolved_run_id),
        org_id=org_id,
        summary="Recorded %d check result(s) for run %d" % (len(rows_data), resolved_run_id),
        detail={"run_id": resolved_run_id, "count": len(rows_data)},
    ) as connection:
        for offset in range(0, len(rows_data), _BATCH_INSERT_CHUNK):
            chunk = rows_data[offset:offset + _BATCH_INSERT_CHUNK]
            placeholders = ", ".join(["(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"] * len(chunk))
            flat_params = [value for row_tuple in chunk for value in row_tuple]
            inserted = connection.execute(
                "INSERT INTO evidence_snapshots ("
                "  run_id, control_id, check_module, status, checked_at, payload,"
                "  evidence_sha256, error, summary, expected_interval_hours, stale_after_hours, org_id"
                ") VALUES " + placeholders + " RETURNING id",
                flat_params,
            ).fetchall()
            inserted_ids.extend(int(row["id"]) for row in inserted)
    return inserted_ids


#  Latest evidence is keyed by (control_id, check_module). A control mapped to
#  several modules has one latest snapshot per module, and the runner records one
#  snapshot per mapped control from a single module execution (spec D3).
ControlModuleEvidence = Dict[str, Dict[str, Dict[str, Any]]]


def _latest_by_control_module(store: AppStore, org_id: str, trigger_filter: str) -> ControlModuleEvidence:
    """Latest snapshot per (control, module) among the runs `trigger_filter` allows.

    `trigger_filter` is one of three fixed SQL fragments chosen by the public
    callers below, never a caller-supplied string. Each row carries
    `run_trigger` (how the run that wrote it was started) and `is_demo`, so a
    reader can label a demo result instead of mistaking it for the vendor's.
    """
    query = """
        SELECT DISTINCT ON (es.control_id, es.check_module)
               es.*, cr.trigger AS run_trigger
        FROM evidence_snapshots es
        JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
        WHERE es.org_id = %s """ + trigger_filter + """
        ORDER BY es.control_id, es.check_module, es.id DESC
    """
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, (org_id,)).fetchall()
    records: ControlModuleEvidence = {}
    for row in rows:
        record = dict(row)
        record["is_demo"] = record.get("run_trigger") == "demo"
        records.setdefault(str(row["control_id"]), {})[str(row["check_module"])] = record
    return records


def latest_by_control_module(store: AppStore, org_id: str, include_demo: bool = True) -> ControlModuleEvidence:
    """Latest evidence per control and check module, as `{control_id: {module: record}}`.

    Demo runs are included by default so they can be shown (labeled `is_demo`);
    pass `include_demo=False` for anything that is allowed to count as proof.
    """
    return _latest_by_control_module(store, org_id, "" if include_demo else "AND cr.trigger != 'demo'")


def latest_demo_by_control_module(store: AppStore, org_id: str) -> ControlModuleEvidence:
    """Latest demo-run evidence per control and module. Display only, never proof."""
    return _latest_by_control_module(store, org_id, "AND cr.trigger = 'demo'")


def display_view(store: AppStore, org_id: str) -> ControlModuleEvidence:
    """What the dashboard may show: real evidence, with demo filling only the gaps.

    Per (control, module), a real result wins over a demo one however new the
    demo is. A demo result is shown, labeled `is_demo`, only where that module
    has no real result for that control. Display only; the counted view is
    `monitoring_view`.
    """
    query = """
        SELECT DISTINCT ON (es.control_id, es.check_module)
               es.*, cr.trigger AS run_trigger
        FROM evidence_snapshots es
        JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
        WHERE es.org_id = %s
        ORDER BY es.control_id, es.check_module,
                 CASE WHEN cr.trigger = 'demo' THEN 1 ELSE 0 END ASC,
                 es.id DESC
    """
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, (org_id,)).fetchall()
    records: ControlModuleEvidence = {}
    for row in rows:
        record = dict(row)
        record["is_demo"] = record.get("run_trigger") == "demo"
        records.setdefault(str(row["control_id"]), {})[str(row["check_module"])] = record
    return records


def _is_stale(record: Dict[str, Any], now: datetime) -> bool:
    """Whether a snapshot is older than its `stale_after_hours`.

    Fails closed: a `checked_at` that does not parse, or a missing or invalid
    window, is stale, never fresh. The stamp is read with its own UTC offset
    (`Z`, `+00:00`, `+05:30`) and a stamp with no offset is taken as UTC.
    """
    try:
        checked_at = datetime.fromisoformat(str(record["checked_at"]).strip())
        if checked_at.tzinfo is None:
            checked_at = checked_at.replace(tzinfo=timezone.utc)
        return now - checked_at.astimezone(timezone.utc) > timedelta(hours=int(record["stale_after_hours"]))
    except (ValueError, KeyError, TypeError):
        return True


def monitoring_view(store: AppStore, org_id: str) -> ControlModuleEvidence:
    """Latest REAL evidence per control and module, with staleness resolved here rather than stored.

    Shaped `{control_id: {check_module: record}}`. This is the `monitoring`
    argument every control and framework read passes to
    `controls.framework_summary()`. The API builds it per request and the
    readiness history builds it per snapshot, from this one function, so a
    recorded percent and the live percent come from the same inputs.

    Demo runs (`check_runs.trigger = 'demo'`) are left out on purpose. Their
    evidence is deterministic fiction, so it must never make a control passing,
    implemented, or ready (the truth boundary in AGENTS.md). A control that
    only has demo results reads as awaiting its first real run. Use
    `latest_demo_by_control_module` to show demo results, labeled as such.
    """
    now = datetime.now(timezone.utc)
    view: ControlModuleEvidence = {}
    for control_id, by_module in latest_by_control_module(store, org_id, include_demo=False).items():
        resolved: Dict[str, Dict[str, Any]] = {}
        for module, snapshot in by_module.items():
            record = dict(snapshot)
            record["is_stale"] = _is_stale(record, now)
            resolved[module] = record
        view[control_id] = resolved
    return view


def latest_real_run_by_module(store: AppStore, org_id: str) -> Dict[str, Dict[str, Any]]:
    """Latest evidence per check module from a real run, excluding `demo` runs.

    A demo run's evidence is deterministic fiction, not proof a connector
    actually reached its vendor, so it must never count as verification.
    """
    query = """
        SELECT DISTINCT ON (es.check_module) es.*
        FROM evidence_snapshots es
        JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
        WHERE cr.trigger != 'demo' AND es.org_id = %s
        ORDER BY es.check_module, es.id DESC
    """
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, (org_id,)).fetchall()
    return {str(row["check_module"]): dict(row) for row in rows}


def _resource_findings(payload):
    """Expose only resource labels and reasons from the known check result formats."""
    evidence = (payload or {}).get("evidence") or {}
    findings = []
    for field, keys, explanation in (
        ("findings", ("repository", "zone"), ""),
        ("repositories_without_alerts", ("repository",), "Dependabot alerts are disabled"),
        ("users_without_mfa", ("display_name", "id"), "No registered MFA method"),
        ("disabled_accounts_with_privileged_role", ("display_name", "id"), "Disabled account holds a privileged role"),
        ("stale_accounts", ("display_name", "id"), "No recent sign-in"),
        ("non_compliant_devices", ("device_name", "id"), "Device outside compliance policy"),
        ("in_grace_period_devices", ("device_name", "id"), "Device in compliance grace period"),
    ):
        for item in evidence.get(field) or []:
            if not isinstance(item, dict):
                continue
            label = next((item[key] for key in keys if item.get(key)), None)
            if label:
                findings.append({"resource": str(label)[:200], "reason": str(item.get("reason") or explanation)[:400]})
            if len(findings) == 50:
                return findings
    return findings


def recent_snapshots(store: AppStore, org_id: str, limit: int = 24) -> List[Dict[str, Any]]:
    """The newest snapshots, each labeled with the trigger of its run (`is_demo`)."""
    query = """
        WITH recent AS (
            SELECT es.*, cr.trigger AS run_trigger
            FROM evidence_snapshots es
            JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
            WHERE es.org_id = %s
            ORDER BY es.id DESC
            LIMIT %s
        ),
        failing_keys AS (
            SELECT r.control_id, r.check_module, (r.run_trigger = 'demo') AS is_demo_flag, MAX(r.id) AS max_id
            FROM recent r
            JOIN org_settings os ON os.org_id = r.org_id
            WHERE r.status = 'fail'
              AND os.observation_review_window IN ('24h', '72h')
            GROUP BY r.control_id, r.check_module, (r.run_trigger = 'demo')
        ),
        stream_rows AS (
            SELECT es.id, es.control_id, es.check_module, (cr.trigger = 'demo') AS is_demo_flag,
                   es.status, es.checked_at,
                   SUM(CASE WHEN es.status = 'pass' THEN 1 ELSE 0 END) OVER (
                       PARTITION BY es.control_id, es.check_module, (cr.trigger = 'demo')
                       ORDER BY es.id
                       ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                   ) AS pass_group
            FROM evidence_snapshots es
            JOIN check_runs cr ON cr.id = es.run_id AND cr.org_id = es.org_id
            JOIN failing_keys fk
              ON fk.control_id = es.control_id
             AND fk.check_module = es.check_module
             AND fk.is_demo_flag = (cr.trigger = 'demo')
             AND es.id <= fk.max_id
            WHERE es.org_id = %s
              AND es.status IN ('pass', 'fail')
        ),
        streaks AS (
            SELECT id, control_id, check_module, is_demo_flag, pass_group, checked_at,
                   ROW_NUMBER() OVER (
                       PARTITION BY control_id, check_module, is_demo_flag, pass_group
                       ORDER BY id ASC
                   ) AS fail_rn
            FROM stream_rows
            WHERE status = 'fail'
        ),
        first_fails AS (
            SELECT control_id, check_module, is_demo_flag, pass_group,
                   checked_at AS failure_since
            FROM streaks
            WHERE fail_rn = 1
        )
        SELECT r.*, os.observation_review_window,
               CASE WHEN r.status = 'fail' AND os.observation_review_window IN ('24h', '72h')
                    THEN ff.failure_since
               END AS failure_since
        FROM recent r
        LEFT JOIN org_settings os ON os.org_id = r.org_id
        LEFT JOIN streaks s ON s.id = r.id
        LEFT JOIN first_fails ff
          ON ff.control_id = s.control_id
         AND ff.check_module = s.check_module
         AND ff.is_demo_flag = s.is_demo_flag
         AND ff.pass_group = s.pass_group
        ORDER BY r.id DESC
    """
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(query, (org_id, limit, org_id)).fetchall()
    records = []
    for row in rows:
        record = dict(row)
        first_fail = record.pop("failure_since")
        window = record.pop("observation_review_window")
        if first_fail:
            start = datetime.fromisoformat(first_fail.replace("Z", "+00:00"))
            deadline = start + timedelta(hours=24 if window == "24h" else 72)
            record["review_due_at"] = deadline.isoformat()
        record["resource_findings"] = _resource_findings(record.pop("payload", None))
        record["is_demo"] = record.get("run_trigger") == "demo"
        records.append(record)
    return records


def recent_runs(store: AppStore, org_id: str, limit: int = 8) -> List[Dict[str, Any]]:
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT * FROM check_runs WHERE org_id = %s ORDER BY id DESC LIMIT %s",
            (org_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def evidence_count(store: AppStore, org_id: str) -> int:
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS count FROM evidence_snapshots WHERE org_id = %s", (org_id,)
        ).fetchone()
    return int(row["count"] if row else 0)


def demo_evidence_count(store: AppStore, org_id: str) -> int:
    """Snapshots recorded by demo runs. They are evidence of nothing, so the
    dashboard reports them apart from the total instead of inside it."""
    with store.read(org_id=org_id) as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS count FROM evidence_snapshots s JOIN check_runs r ON r.id = s.run_id"
            " WHERE s.org_id = %s AND r.trigger = 'demo'",
            (org_id,),
        ).fetchone()
    return int(row["count"] if row else 0)


def observation_notes(store, actor, org_id, snapshot_id):
    actor.require("evidence:read")
    with store.read(org_id=org_id) as connection:
        rows = connection.execute(
            "SELECT id, author_name, body, created_at FROM observation_notes "
            "WHERE org_id = %s AND snapshot_id = %s ORDER BY id DESC LIMIT 100", (org_id, snapshot_id),
        ).fetchall()
    return [dict(row) for row in rows]


def add_observation_note(store, actor, org_id, snapshot_id, text):
    from src.appstore.errors import NotFoundError, ValidationError
    actor.require("evidence:write")
    if not isinstance(text, str) or not 1 <= len(text.strip()) <= 1000:
        raise ValidationError("Enter a note of 1 to 1000 characters")
    with store.write(actor, "evidence.note", "evidence_snapshot", str(snapshot_id), org_id=org_id,
                     summary="Added an observation note") as connection:
        row = connection.execute(
            "INSERT INTO observation_notes (org_id, snapshot_id, author_name, body, created_at) "
            "SELECT org_id, id, %s, %s, %s FROM evidence_snapshots WHERE org_id = %s AND id = %s "
            "RETURNING id, author_name, body, created_at",
            (actor.name, text.strip(), utc_now(), org_id, snapshot_id),
        ).fetchone()
        if not row:
            raise NotFoundError("Unknown observation")
        return dict(row)
